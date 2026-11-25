import Foundation
import Network
import os

/// Outbound DNS plane (Clash internal DNS client).
///
/// FakeIP answers App queries on the TUN. This type is the only resolver
/// allowed to produce real IPs for node dials and DIRECT destinations.
///
/// Answers are merged across the role's nameservers (Clash-style concurrent
/// querying), cached per answer TTL, and single-flighted per domain. A dial
/// failure should call `markBad` so the next dial re-resolves instead of
/// pinning a dead CDN edge.
public final class DNSClient: Sendable {
    /// Bound for the duration of a splice / probe so outbounds do not fall
    /// back to the system resolver (which is FakeDNS inside the tunnel).
    @TaskLocal public static var current: DNSClient?

    public var settings: DNSSettings { settingsBox.withLock { $0 } }
    private let settingsBox: OSAllocatedUnfairLock<DNSSettings>

    private struct CacheKey: Hashable, Sendable {
        var domain: String
        var role: DNSRole

        var persistKey: String { "\(role.description)|\(domain)" }

        static func from(persistKey: String) -> CacheKey? {
            guard let separator = persistKey.firstIndex(of: "|") else { return nil }
            let role: DNSRole
            switch persistKey[..<separator] {
            case "proxy-server": role = .proxyServer
            case "direct": role = .direct
            default: return nil
            }
            return CacheKey(domain: String(persistKey[persistKey.index(after: separator)...]), role: role)
        }
    }

    private struct CachedEntry<Address: Sendable>: Sendable {
        var addresses: [Address]
        var expires: Date
        var cachedAt: Date = Date()
        var source: String? = nil
        var latencyMs: Int? = nil
    }

    private struct LookupAnswer<Address: Sendable>: Sendable {
        var addresses: [Address]
        var ttl: TimeInterval
        var source: String?
        var latencyMs: Int?
    }

    private let cache = OSAllocatedUnfairLock<[CacheKey: CachedEntry<IPv4Address>]>(initialState: [:])
    /// AAAA answers, kept like `cache`.
    private let cache6 = OSAllocatedUnfairLock<[CacheKey: CachedEntry<IPv6Address>]>(initialState: [:])
    private let inflight = OSAllocatedUnfairLock<[CacheKey: Task<LookupAnswer<IPv4Address>, Error>]>(initialState: [:])
    private let bootstrapCache = OSAllocatedUnfairLock<[String: CachedEntry<IPv4Address>]>(initialState: [:])
    /// Last-known-good addresses per key, most-recent first. Set only on a
    /// *successful dial*, so forged/poisoned answers can never get in.
    private let good = OSAllocatedUnfairLock<[CacheKey: (addresses: [IPv4Address], touched: Date)]>(initialState: [:])
    private let persistenceURL: URL?
    /// Test seam: replaces the nameserver transport factory (the real one
    /// rejects loopback nameservers, which local test responders need).
    var transportFactory: (@Sendable (NameserverEndpoint) -> (any NameserverTransport)?)? {
        get { transportFactoryLock.withLock { $0 } }
        set { transportFactoryLock.withLock { $0 = newValue } }
    }
    private let transportFactoryLock = OSAllocatedUnfairLock<(@Sendable (NameserverEndpoint) -> (any NameserverTransport)?)?>(initialState: nil)
    /// Hostnames resolved in the **app** process (system DNS). First-class
    /// candidates for node dials — the extension must not re-guess them.
    private let pinned: [String: [IPv4Address]]
    /// Per-address blacklist from failed dials. Time-boxed: a "dead" CDN edge
    /// must be retried later — a permanent mark bricks single-A fast-flux
    /// domains (the only answer gets filtered out forever).
    private let bad = OSAllocatedUnfairLock<[CacheKey: [IPv4Address: Date]]>(initialState: [:])
    private let badTTL: TimeInterval
    /// Clean public resolvers queried when every pinned / configured answer
    /// for a node hostname was marked bad — the Clash
    /// `proxy-server-nameserver` safety net. Overrides are a test seam.
    public let lastResortNameservers: [NameserverEndpoint]

    /// CN-public resolvers that answer node hostnames without the carrier's
    /// GeoDNS/poisoned view. UDP only: reachable from the extension without
    /// bootstrap resolution.
    public static var defaultLastResortNameservers: [NameserverEndpoint] {
        ["223.5.5.5", "119.29.29.29"].compactMap { NameserverEndpoint.udp(ip: $0) }
    }

    public init(
        settings: DNSSettings,
        persistenceURL: URL? = nil,
        pinnedNodeAddresses: [String: [IPv4Address]] = [:],
        badTTL: TimeInterval = 60,
        lastResortNameservers: [NameserverEndpoint]? = nil
    ) {
        self.settingsBox = OSAllocatedUnfairLock(initialState: settings)
        self.persistenceURL = persistenceURL
        self.pinned = Dictionary(uniqueKeysWithValues: pinnedNodeAddresses.map {
            ($0.key.lowercased(), $0.value)
        })
        self.badTTL = badTTL
        self.lastResortNameservers = lastResortNameservers ?? Self.defaultLastResortNameservers
        loadPersisted()
    }

    /// Replace LAN nameservers after the physical path changes, then drop
    /// positive cache, dial-failure marks and proven DIRECT addresses from
    /// the old network (another network gets other CDN edges).
    public func applyPhysicalDNS(_ ips: [String]) {
        settingsBox.withLock { $0.applyPhysicalDNS(ips) }
        cache.withLock { $0.removeAll() }
        cache6.withLock { $0.removeAll() }
        bad.withLock { $0.removeAll() }
        good.withLock { map in
            map = map.filter { $0.key.role != .direct }
        }
    }

    /// Profile `hosts`, then `/etc/hosts`.
    public func hostsLookup(_ name: String) -> SystemHosts.Mapping? {
        if let mapped = settings.hosts.lookup(name) { return mapped }
        return SystemHosts.lookup(name)
    }

    /// `hostsLookup` of the bound client, or `/etc/hosts` alone.
    public static func hostsLookup(_ name: String) -> SystemHosts.Mapping? {
        current?.hostsLookup(name) ?? SystemHosts.lookup(name)
    }

    /// All A records for `domain` on the given plane, merged across the
    /// role's nameservers. Cached and single-flighted.
    ///
    /// `/etc/hosts` wins over pins and upstream DNS: a system-proxy client
    /// never asks libc, so this is the only place a hosts edit can land.
    /// An IPv6-only hosts hit does not fall through to public A records.
    ///
    /// Proven (`markGood`) addresses win over App-pinned ones, which win over
    /// a fresh lookup. If any preferred address exists, it is returned
    /// immediately — the union lookup must not block the first dial. Node
    /// hostnames that follow the profile's DNS skip proven addresses.
    public func resolveAll(_ domain: String, role: DNSRole) async throws -> [IPv4Address] {
        if let mapped = hostsLookup(domain) {
            if !mapped.ipv4.isEmpty { return mapped.ipv4 }
            throw DNSError.noRecord(domain)
        }
        let key = CacheKey(domain: domain.lowercased(), role: role)
        let preferred = preferredAddresses(key: key)
        if !preferred.isEmpty {
            Task { _ = try? await lookupCached(key) }
            return preferred
        }
        do {
            let answers = try await lookupCached(key)
            let filtered = answers.filter { !isBad(key, $0) }
            if !filtered.isEmpty {
                return Self.mergeGoodFirst(good: preferred, answers: filtered)
            }
            // Every candidate was marked bad recently. Node planes re-query
            // the clean last-resort resolvers (pin + poisoned channels are
            // bypassed) instead of retrying a dead answer in place.
            if let fresh = try await lastResortAnswers(domain: domain, key: key, role: role) {
                return fresh
            }
            if !answers.isEmpty {
                TunnelLog.write(.debug, "dns \(role) \(domain) all \(answers.count) candidates were marked bad, retrying")
            }
            return Self.mergeGoodFirst(good: preferred, answers: filtered.isEmpty ? answers : filtered)
        } catch {
            // Configured channels failed outright (e.g. a dead DoH): same net.
            if let fresh = try await lastResortAnswers(domain: domain, key: key, role: role) {
                return fresh
            }
            throw error
        }
    }

    func preferredAddresses(domain: String, role: DNSRole) -> [IPv4Address] {
        preferredAddresses(key: CacheKey(domain: domain.lowercased(), role: role))
    }

    private func preferredAddresses(key: CacheKey) -> [IPv4Address] {
        // Following the profile's DNS: a proven address from an earlier
        // session must not outrank a fresh profile answer (the provider may
        // have moved its nodes). App pins were resolved via the profile too.
        let followsProfile = key.role == .proxyServer && settings.resolvesNodesViaProfile
        let goodList: [IPv4Address] = followsProfile ? [] : good.withLock { map in
            guard let entry = map[key] else { return [] }
            // A DIRECT edge proven once is a hint, not an answer: it ages out
            // like a DNS record so the name follows its CDN.
            if key.role == .direct, Date().timeIntervalSince(entry.touched) > Self.directGoodLifetime {
                map[key] = nil
                return []
            }
            return entry.addresses
        }
        let pinList = pinned[key.domain] ?? []
        return Self.mergeGoodFirst(good: goodList, answers: pinList).filter { !isBad(key, $0) }
    }

    private func isBad(_ key: CacheKey, _ address: IPv4Address) -> Bool {
        bad.withLock { map in
            guard let marked = map[key]?[address] else { return false }
            if Date().timeIntervalSince(marked) > badTTL {
                map[key]?[address] = nil
                if map[key]?.isEmpty == true { map[key] = nil }
                return false
            }
            return true
        }
    }

    private func lookupCached(_ key: CacheKey) async throws -> [IPv4Address] {
        if let hit = cache.withLock({ $0[key] }), hit.expires > .now, !hit.addresses.isEmpty {
            return hit.addresses
        }
        let task: Task<LookupAnswer<IPv4Address>, Error> = inflight.withLock { map in
            if let existing = map[key] { return existing }
            let spawned = Task { try await self.lookup(domain: key.domain, role: key.role) }
            map[key] = spawned
            return spawned
        }
        do {
            let answer = try await task.value
            let now = Date()
            store(
                key,
                CachedEntry(
                    addresses: answer.addresses,
                    expires: now.addingTimeInterval(answer.ttl),
                    cachedAt: now,
                    source: answer.source,
                    latencyMs: answer.latencyMs
                ),
                in: cache
            )
            inflight.withLock { $0[key] = nil }
            return answer.addresses
        } catch {
            inflight.withLock { $0[key] = nil }
            throw error
        }
    }

    /// Bounded: expired entries go first, then the oldest half.
    private func store<Address>(
        _ key: CacheKey,
        _ entry: CachedEntry<Address>,
        in table: OSAllocatedUnfairLock<[CacheKey: CachedEntry<Address>]>
    ) {
        table.withLock { map in
            if map.count >= Self.cacheCapacity, map[key] == nil {
                let now = Date()
                map = map.filter { $0.value.expires > now }
                if map.count >= Self.cacheCapacity {
                    let oldest = map.sorted { $0.value.expires < $1.value.expires }.prefix(map.count / 2).map(\.key)
                    for stale in oldest { map[stale] = nil }
                }
            }
            map[key] = entry
        }
    }

    static let cacheCapacity = 4_096
    /// How long a proven DIRECT address keeps outranking fresh answers.
    static let directGoodLifetime: TimeInterval = 300

    /// First A record for single-dial call sites.
    public func resolve(_ domain: String, role: DNSRole) async throws -> IPv4Address {
        guard let first = try await resolveAll(domain, role: role).first else {
            throw DNSError.noRecord(domain)
        }
        return first
    }

    /// All AAAA records for `domain`, merged across the role's nameservers
    /// like `resolveAll` and cached per answer TTL. Asked for
    /// `fake-ip-filter` names when Clash `dns.ipv6` is on, and for names
    /// without an A record (`resolvePreferringIPv4`).
    public func resolveAAAA(_ domain: String, role: DNSRole) async throws -> [IPv6Address] {
        if let mapped = hostsLookup(domain) {
            if !mapped.ipv6.isEmpty { return mapped.ipv6 }
            throw DNSError.noRecord(domain)
        }
        let key = CacheKey(domain: domain.lowercased(), role: role)
        if let hit = cache6.withLock({ $0[key] }), hit.expires > .now, !hit.addresses.isEmpty {
            return hit.addresses
        }
        let endpoints: [NameserverEndpoint]
        switch settings.profilePlan(for: domain, role: role) {
        case .upstreams(let list)?: endpoints = list
        case .withFallback(let main, _)?: endpoints = main
        case nil: endpoints = settings.endpoints(for: role)
        }
        guard !endpoints.isEmpty else { throw DNSError.noNameserver }
        let answer = try await collect(endpoints: endpoints, domain: domain, role: role) {
            try await $0.queryAAAA(domain)
        }
        let now = Date()
        store(
            key,
            CachedEntry(
                addresses: answer.addresses,
                expires: now.addingTimeInterval(answer.ttl),
                cachedAt: now,
                source: answer.source,
                latencyMs: answer.latencyMs
            ),
            in: cache6
        )
        return answer.addresses
    }

    /// Addresses for `domain`, IPv4 first as in mihomo: its A records, or,
    /// for a DIRECT name that has none, its AAAA records while the profile
    /// allows IPv6 (Clash top-level `ipv6`). Node names stay IPv4-only.
    public func resolvePreferringIPv4(_ domain: String, role: DNSRole) async throws -> [Endpoint.Host] {
        do {
            return try await resolveAll(domain, role: role).map { .ipv4($0) }
        } catch DNSError.noRecord(_) where role == .direct && settings.allowsIPv6 {
            return try await resolveAAAA(domain, role: role).map { .ipv6($0) }
        }
    }

    /// Good addresses for a key (test seam + fake-ip-filter callers).
    func goodAddresses(domain: String, role: DNSRole) -> [IPv4Address] {
        good.withLock { $0[CacheKey(domain: domain.lowercased(), role: role)]?.addresses ?? [] }
    }

    /// Good-first, deduplicated candidate ordering.
    static func mergeGoodFirst(good: [IPv4Address], answers: [IPv4Address]) -> [IPv4Address] {
        var merged = good
        for address in answers where !merged.contains(address) {
            merged.append(address)
        }
        return merged
    }

    /// A dial to `address` failed: drop it from the cache so the next dial
    /// re-resolves (CDN edges drift; a dead edge must not be pinned).
    public func markBad(domain: String, role: DNSRole, address: IPv4Address) {
        let key = CacheKey(domain: domain.lowercased(), role: role)
        cache.withLock { map in
            guard var entry = map[key] else { return }
            entry.addresses.removeAll { $0 == address }
            if entry.addresses.isEmpty {
                map[key] = nil
            } else {
                map[key] = entry
            }
        }
        let removed = good.withLock { map -> Bool in
            guard var entry = map[key], entry.addresses.contains(address) else { return false }
            entry.addresses.removeAll { $0 == address }
            entry.touched = Date()
            map[key] = entry.addresses.isEmpty ? nil : entry
            return true
        }
        bad.withLock { map in
            map[key, default: [:]][address] = Date()
            return
        }
        if removed { persist() }
    }

    /// A dial to `address` succeeded: remember it as last-known-good. Only
    /// proven addresses enter this list, so it can prefer a live edge even
    /// when every resolver currently serves a dead generation.
    public func markGood(domain: String, role: DNSRole, address: IPv4Address) {
        let key = CacheKey(domain: domain.lowercased(), role: role)
        let changed = good.withLock { map -> Bool in
            var entry = map[key] ?? (addresses: [], touched: Date())
            guard entry.addresses.first != address else { return false }
            entry.addresses.removeAll { $0 == address }
            entry.addresses.insert(address, at: 0)
            if entry.addresses.count > 3 { entry.addresses = Array(entry.addresses.prefix(3)) }
            entry.touched = Date()
            map[key] = entry
            if map.count > 2048 {
                let cutoff = map.sorted { $0.value.touched < $1.value.touched }.prefix(map.count / 4).map(\.key)
                for stale in cutoff { map[stale] = nil }
            }
            return true
        }
        bad.withLock { map in
            map[key]?[address] = nil
            if map[key]?.isEmpty == true { map[key] = nil }
            return
        }
        if changed { persist() }
    }

    /// Resolve a host for `NWConnection` (first candidate). IP literals pass
    /// through. Domains check `/etc/hosts` first, then `DNSClient.current`.
    /// They never fall back to `getaddrinfo` (FakeDNS inside the tunnel).
    public static func resolve(_ host: Endpoint.Host, role: DNSRole) async throws -> NWEndpoint.Host {
        switch host {
        case .ipv4(let address):
            return NWEndpoint.Host(address.description)
        case .ipv6(let address):
            return NWEndpoint.Host(address.description)
        case .domain(let domain):
            if let mapped = hostsLookup(domain)?.addresses.first {
                return NWEndpoint.Host(mapped.description)
            }
            guard let client = DNSClient.current else { throw DNSError.notConfigured }
            guard let address = try await client.resolvePreferringIPv4(domain, role: role).first else {
                throw DNSError.noRecord(domain)
            }
            TunnelLog.write(.debug, "dns \(role) \(domain) → \(address)")
            return NWEndpoint.Host(address.description)
        }
    }

    /// All candidates for a host. Empty for IP literals (the caller dials the
    /// literal directly); domains produce ordered A records. Hosts-file
    /// addresses are returned even when no `DNSClient` is bound.
    public static func resolveAll(_ host: Endpoint.Host, role: DNSRole) async throws -> [IPv4Address] {
        guard case .domain(let domain) = host else { return [] }
        if let mapped = hostsLookup(domain) {
            if !mapped.ipv4.isEmpty { return mapped.ipv4 }
            throw DNSError.noRecord(domain)
        }
        guard let client = DNSClient.current else { throw DNSError.notConfigured }
        let addresses = try await client.resolveAll(domain, role: role)
        TunnelLog.write(.debug, "dns \(role) \(domain) → \(addresses.map(\.description))")
        return addresses
    }

    // MARK: - Lookup

    /// Last-resort re-query for node hostnames whose pinned / configured
    /// answers all failed. Returns nil when the role is not `.proxyServer`,
    /// no last-resort nameservers exist, or the fresh answers are also all
    /// bad-marked. A successful answer is cached briefly so the next dial
    /// skips the failed-channel timeout dance.
    private func lastResortAnswers(domain: String, key: CacheKey, role: DNSRole) async throws -> [IPv4Address]? {
        guard role == .proxyServer, !lastResortNameservers.isEmpty else { return nil }
        guard let answer = try? await query(
            endpoints: lastResortNameservers,
            domain: domain,
            role: role
        ) else { return nil }
        let clean = answer.addresses.filter { !isBad(key, $0) }
        guard !clean.isEmpty else { return nil }
        TunnelLog.write(.info, "dns \(role) \(domain) last-resort → \(clean.map(\.description))")
        let now = Date()
        cache.withLock {
            $0[key] = CachedEntry(
                addresses: clean,
                expires: now.addingTimeInterval(min(answer.ttl, 120)),
                cachedAt: now,
                source: answer.source,
                latencyMs: answer.latencyMs
            )
        }
        return clean
    }

    private func lookup(domain: String, role: DNSRole) async throws -> LookupAnswer<IPv4Address> {
        let settings = self.settings
        switch settings.profilePlan(for: domain, role: role) {
        case .upstreams(let endpoints)?:
            return try await query(endpoints: endpoints, domain: domain, role: role)
        case .withFallback(let main, let fallback)?:
            return try await queryWithFallback(
                main: main,
                fallback: fallback,
                filter: settings.fallbackFilter,
                domain: domain,
                role: role
            )
        case nil:
            let endpoints = settings.endpoints(for: role)
            guard !endpoints.isEmpty else { throw DNSError.noNameserver }
            return try await query(endpoints: endpoints, domain: domain, role: role)
        }
    }

    /// Clash `fallback`: both sets are asked at once; the `nameserver`
    /// answer stands unless `fallback-filter` rejects one of its addresses
    /// (outside `geoip-code`, inside `ipcidr`), then `fallback`'s is used.
    private func queryWithFallback(
        main: [NameserverEndpoint],
        fallback: [NameserverEndpoint],
        filter: FallbackFilter,
        domain: String,
        role: DNSRole
    ) async throws -> LookupAnswer<IPv4Address> {
        // Unstructured: an accepted `nameserver` answer returns at once
        // instead of waiting out a slow or blocked fallback (an `async let`
        // would be awaited when the scope ends).
        let secondary = Task { try await self.query(endpoints: fallback, domain: domain, role: role) }
        // A do/catch, not `Result { try await … }`: the async Result
        // initializer is missing from the toolchain CI builds with.
        let first: Result<LookupAnswer<IPv4Address>, Error>
        do {
            first = .success(try await query(endpoints: main, domain: domain, role: role))
        } catch {
            first = .failure(error)
        }
        if case .success(let answer) = first,
           !answer.addresses.contains(where: { filter.rejectsAddress?.matches($0) == true }) {
            return answer
        }
        if let answer = try? await secondary.value { return answer }
        return try first.get()
    }

    private func query(
        endpoints: [NameserverEndpoint],
        domain: String,
        role: DNSRole
    ) async throws -> LookupAnswer<IPv4Address> {
        try await collect(endpoints: endpoints, domain: domain, role: role) { try await $0.query(domain) }
    }

    /// Asks every endpoint at once and merges the answers that arrive by
    /// `mergeWindow` after the first one (a CDN name gets every edge the
    /// fast resolvers know). Slow or dead upstreams no longer add up: the
    /// wait is bounded by the slowest *needed* answer, not their sum.
    private func collect<Record: DNSAnswer>(
        endpoints: [NameserverEndpoint],
        domain: String,
        role: DNSRole,
        ask: @escaping @Sendable (any NameserverTransport) async throws -> [Record]
    ) async throws -> LookupAnswer<Record.Address> {
        let transports = endpoints.compactMap { endpoint in makeTransport(endpoint).map { (endpoint, $0) } }
        guard !transports.isEmpty else { throw DNSError.noNameserver }
        let started = ContinuousClock.now
        let collected = await withCheckedContinuation { (continuation: CheckedContinuation<QueryCollector<Record>.Result, Never>) in
            let collector = QueryCollector(expected: transports.count, continuation: continuation)
            for (endpoint, transport) in transports {
                Task {
                    do {
                        collector.add(.records(try await ask(transport), source: endpoint.description))
                    } catch DNSError.timeout {
                        TunnelLog.write(.debug, "dns \(role) \(domain) via \(endpoint) timeout")
                        collector.add(.timeout)
                    } catch {
                        TunnelLog.write(.debug, "dns \(role) \(domain) via \(endpoint) failed: \(error.localizedDescription)")
                        collector.add(.failure(error))
                    }
                }
            }
        }
        let elapsed = started.duration(to: .now)
        let latencyMs = max(1, Int((Double(elapsed.components.seconds) * 1000) + (Double(elapsed.components.attoseconds) / 1e15)))
        guard !collected.records.isEmpty else {
            if collected.sawTimeout { throw DNSError.timeout }
            if let error = collected.lastError { throw error }
            throw DNSError.noRecord(domain)
        }
        var merged: [Record.Address] = []
        var minTTL: UInt32?
        for record in collected.records {
            if !merged.contains(record.address) { merged.append(record.address) }
            minTTL = min(minTTL ?? record.ttl, record.ttl)
        }
        // Clamp: keep entries long enough to matter, short enough to follow
        // fast-flux CDN edges.
        let ttl = TimeInterval(min(max(minTTL ?? 30, 15), 300))
        return LookupAnswer(
            addresses: merged,
            ttl: ttl,
            source: collected.firstSource,
            latencyMs: latencyMs
        )
    }

    private func makeTransport(_ endpoint: NameserverEndpoint) -> (any NameserverTransport)? {
        if let override = transportFactory { return override(endpoint) }
        switch endpoint {
        case .udp:
            return try? NameserverFactory.make(endpoint)
        case .doh(let urlString):
            guard let url = URL(string: urlString) else { return nil }
            return DoHNameserver(url: url) { [weak self] host in
                guard let self else { throw DNSError.notConfigured }
                return try await self.bootstrapResolve(host)
            }
        }
    }

    /// Resolves a DoH server's hostname via the bootstrap (`default-`)
    /// nameservers only — never the system resolver, never the role plane.
    private func bootstrapResolve(_ host: String) async throws -> [IPv4Address] {
        if let literal = IPv4Address(parsing: host) { return [literal] }
        let key = host.lowercased()
        if let hit = bootstrapCache.withLock({ $0[key] }), hit.expires > .now, !hit.addresses.isEmpty {
            return hit.addresses
        }
        var lastError: Error = DNSError.noNameserver
        for endpoint in settings.defaultNameservers {
            guard case .udp = endpoint, let transport = try? NameserverFactory.make(endpoint) else { continue }
            do {
                let records = try await transport.query(key)
                let addresses = records.map(\.address)
                if !addresses.isEmpty {
                    let ttl = TimeInterval(min(max(records.map(\.ttl).min() ?? 60, 30), 600))
                    bootstrapCache.withLock {
                        $0[key] = CachedEntry(addresses: addresses, expires: Date().addingTimeInterval(ttl))
                    }
                    return addresses
                }
            } catch {
                TunnelLog.write(.debug, "dns bootstrap \(key) via \(endpoint) failed: \(error.localizedDescription)")
                lastError = error
            }
        }
        throw lastError
    }

    /// Snapshot of currently cached (non-expired) DNS answers and pinned
    /// node hostnames, newest first.
    public func cacheSnapshot(now: Date = Date()) -> [DNSCacheEntry] {
        struct Acc {
            var addresses: [String]
            var hasV4: Bool
            var hasV6: Bool
            var expiresAt: Date?
            var cachedAt: Date?
            var source: String?
            var latencyMs: Int?
        }
        var merged: [CacheKey: Acc] = [:]

        let v4Entries: [(CacheKey, [String], Date, Date, String?, Int?)] = cache.withLock { map in
            map.compactMap { key, entry in
                guard entry.expires > now, !entry.addresses.isEmpty else { return nil }
                return (key, entry.addresses.map(\.description), entry.expires, entry.cachedAt, entry.source, entry.latencyMs)
            }
        }
        for (key, addresses, expires, cachedAt, source, latencyMs) in v4Entries {
            merged[key] = Acc(
                addresses: addresses,
                hasV4: true,
                hasV6: false,
                expiresAt: expires,
                cachedAt: cachedAt,
                source: source,
                latencyMs: latencyMs
            )
        }

        let v6Entries: [(CacheKey, [String], Date, Date, String?, Int?)] = cache6.withLock { map in
            map.compactMap { key, entry in
                guard entry.expires > now, !entry.addresses.isEmpty else { return nil }
                return (key, entry.addresses.map(\.description), entry.expires, entry.cachedAt, entry.source, entry.latencyMs)
            }
        }
        for (key, v6, expires, cachedAt, source, latencyMs) in v6Entries {
            if var existing = merged[key] {
                existing.addresses.append(contentsOf: v6)
                existing.hasV6 = true
                if let currentExp = existing.expiresAt {
                    existing.expiresAt = max(currentExp, expires)
                } else {
                    existing.expiresAt = expires
                }
                if let currentCached = existing.cachedAt {
                    existing.cachedAt = max(currentCached, cachedAt)
                } else {
                    existing.cachedAt = cachedAt
                }
                if existing.source == nil { existing.source = source }
                if existing.latencyMs == nil { existing.latencyMs = latencyMs }
                merged[key] = existing
            } else {
                merged[key] = Acc(
                    addresses: v6,
                    hasV4: false,
                    hasV6: true,
                    expiresAt: expires,
                    cachedAt: cachedAt,
                    source: source,
                    latencyMs: latencyMs
                )
            }
        }

        var entries: [DNSCacheEntry] = merged.map { key, value in
            let recordType: String = switch (value.hasV4, value.hasV6) {
            case (true, true): "A+AAAA"
            case (false, true): "AAAA"
            default: "A"
            }
            return DNSCacheEntry(
                domain: key.domain,
                addresses: value.addresses,
                recordType: recordType,
                role: key.role.description,
                source: value.source,
                cachedAt: value.cachedAt,
                latencyMs: value.latencyMs,
                expiresAt: value.expiresAt
            )
        }

        let existingProxyDomains = Set(
            entries.filter { $0.role == DNSRole.proxyServer.description }.map(\.domain)
        )
        for (host, addrs) in pinned where !addrs.isEmpty {
            let domain = host.lowercased()
            guard !existingProxyDomains.contains(domain) else { continue }
            entries.append(DNSCacheEntry(
                domain: domain,
                addresses: addrs.map(\.description),
                recordType: "A",
                role: "pinned",
                source: "App DNS Pin",
                cachedAt: nil,
                latencyMs: nil,
                expiresAt: nil
            ))
        }

        entries.sort {
            switch ($0.cachedAt, $1.cachedAt) {
            case let (lhs?, rhs?) where lhs != rhs: return lhs > rhs
            case (_?, nil): return true
            case (nil, _?): return false
            default:
                if $0.domain != $1.domain { return $0.domain < $1.domain }
                return $0.role < $1.role
            }
        }
        return entries
    }
}

/// Read-only snapshot of a cached DNS entry from `DNSClient`.
public struct DNSCacheEntry: Sendable, Codable, Hashable, Identifiable {
    public var domain: String
    public var addresses: [String]
    /// `"A"`, `"AAAA"`, or `"A+AAAA"`.
    public var recordType: String
    /// `"direct"`, `"proxy-server"`, or `"pinned"`.
    public var role: String
    public var source: String?
    public var cachedAt: Date?
    public var latencyMs: Int?
    public var expiresAt: Date?

    public var id: String { "\(role)|\(domain)" }

    public init(
        domain: String,
        addresses: [String],
        recordType: String = "A",
        role: String,
        source: String? = nil,
        cachedAt: Date? = nil,
        latencyMs: Int? = nil,
        expiresAt: Date? = nil
    ) {
        self.domain = domain
        self.addresses = addresses
        self.recordType = recordType
        self.role = role
        self.source = source
        self.cachedAt = cachedAt
        self.latencyMs = latencyMs
        self.expiresAt = expiresAt
    }
}

// MARK: - Persistence

extension DNSClient {
    /// Reads the persisted last-known-good node addresses (proxy-server
    /// plane) written by the tunnel extension after successful dials.
    /// The app's pin refresh leads with these: DNS answers are just
    /// candidates — a proven address survives rotation / poisoning.
    public static func persistedGoodNodeAddresses(
        url: URL? = defaultPersistenceURL
    ) -> [String: [IPv4Address]] {
        guard let url,
              let data = try? Data(contentsOf: url),
              let dict = try? JSONDecoder().decode([String: [String]].self, from: data) else { return [:] }
        var result: [String: [IPv4Address]] = [:]
        for (key, raw) in dict {
            guard key.hasPrefix("proxy-server|") else { continue }
            let addresses = raw.compactMap { IPv4Address(parsing: $0) }
                .filter { NameserverAddress.isUsableIPv4($0.description) }
            if !addresses.isEmpty {
                result[String(key.dropFirst("proxy-server|".count))] = addresses
            }
        }
        return result
    }

    /// App Group persistence used by the tunnel providers (survives process
    /// restarts; a proven edge outlives any single tunnel session).
    public static var defaultPersistenceURL: URL? {
        if let kitRoot = TunnelLog.kitRoot {
            return kitRoot.appendingPathComponent("dns-good.json")
        }
        return FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: TunnelLog.defaultAppGroupIdentifier)?
            .appendingPathComponent(TunnelLog.defaultDirectoryName, isDirectory: true)
            .appendingPathComponent("dns-good.json")
    }

    private func persist() {
        guard let persistenceURL else { return }
        // Node addresses only: DIRECT edges are per network and short-lived,
        // and a file of every directly visited name is not worth keeping.
        let snapshot: [String: [String]] = good.withLock { map in
            Dictionary(uniqueKeysWithValues: map.filter { $0.key.role == .proxyServer }.map {
                ($0.key.persistKey, $0.value.addresses.map(\.description))
            })
        }
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        // May run as root (macOS system extension) inside the user kit.
        try? SafeFileWriter.replace(data, at: persistenceURL)
    }

    private func loadPersisted() {
        guard let persistenceURL,
              let data = try? Data(contentsOf: persistenceURL),
              let dict = try? JSONDecoder().decode([String: [String]].self, from: data) else { return }
        var loaded: [CacheKey: (addresses: [IPv4Address], touched: Date)] = [:]
        for (persistKey, addresses) in dict {
            guard let key = CacheKey.from(persistKey: persistKey), key.role == .proxyServer else { continue }
            let parsed = addresses.compactMap { IPv4Address(parsing: $0) }
            if !parsed.isEmpty {
                loaded[key] = (addresses: parsed, touched: Date())
            }
        }
        let final = loaded
        good.withLock { $0 = final }
    }
}

/// An A or AAAA answer, as `DNSClient.collect` merges them.
private protocol DNSAnswer: Sendable {
    associatedtype Address: Equatable & Sendable
    var address: Address { get }
    var ttl: UInt32 { get }
}

extension DNSWire.Record: DNSAnswer {}
extension DNSWire.AAAARecord: DNSAnswer {}

/// Gathers one parallel query: resumes when every endpoint answered, or
/// `mergeWindow` after the first non-empty answer, whichever comes first.
/// Late answers are dropped.
private final class QueryCollector<Record: Sendable>: @unchecked Sendable {
    enum Outcome {
        case records([Record], source: String)
        case timeout
        case failure(Error)
    }

    struct Result: Sendable {
        var records: [Record] = []
        var firstSource: String?
        var sawTimeout = false
        var lastError: (any Error)?
    }

    static var mergeWindow: Duration { .milliseconds(150) }

    private let lock = NSLock()
    private var continuation: CheckedContinuation<Result, Never>?
    private var result = Result()
    private var remaining: Int
    private var windowStarted = false

    init(expected: Int, continuation: CheckedContinuation<Result, Never>) {
        self.remaining = expected
        self.continuation = continuation
    }

    func add(_ outcome: Outcome) {
        lock.lock()
        remaining -= 1
        var startWindow = false
        switch outcome {
        case .records(let records, let source):
            result.records += records
            if !records.isEmpty {
                if result.firstSource == nil { result.firstSource = source }
                if !windowStarted {
                    windowStarted = true
                    startWindow = true
                }
            }
        case .timeout:
            result.sawTimeout = true
        case .failure(let error):
            result.lastError = error
        }
        let done = remaining == 0
        lock.unlock()
        if done {
            finish()
        } else if startWindow {
            Task {
                try? await Task.sleep(for: Self.mergeWindow)
                self.finish()
            }
        }
    }

    private func finish() {
        lock.lock()
        let pending = continuation
        continuation = nil
        let snapshot = result
        lock.unlock()
        pending?.resume(returning: snapshot)
    }
}
