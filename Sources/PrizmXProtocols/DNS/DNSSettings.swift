import Foundation
#if os(macOS)
import SystemConfiguration
#endif

/// Which outbound plane is asking for a real A record.
///
/// Mirrors Clash Meta's split: node hostnames vs DIRECT destinations.
/// App queries never use this type — those stay on FakeIP.
public enum DNSRole: Sendable, Hashable, CustomStringConvertible {
    /// Clash `proxy-server-nameserver` — resolve a proxy node's hostname.
    case proxyServer
    /// Clash `direct-nameserver` — resolve a DIRECT destination (and the real
    /// answer for fake-ip-filtered App queries).

    case direct

    public var description: String {
        switch self {
        case .proxyServer: "proxy-server"
        case .direct: "direct"
        }
    }
}

/// A nameserver the outbound DNS plane may query.
///
/// Addresses for `.udp` must be IP literals (Clash `default-nameserver`
/// rule). `.doh` hosts are resolved via the bootstrap nameservers.
public enum NameserverEndpoint: Sendable, Hashable, Codable, CustomStringConvertible {
    case udp(address: String, port: UInt16)
    case doh(url: String)

    public var description: String {
        switch self {
        case .udp(let address, let port): "udp://\(address):\(port)"
        case .doh(let url): "doh://\(url)"
        }
    }

    /// UDP nameserver at `ip:port`. Returns nil when `ip` is not a usable
    /// IPv4 literal (loopback, FakeIP range, non-IP).
    public static func udp(ip: String, port: UInt16 = 53) -> NameserverEndpoint? {
        guard NameserverAddress.isUsableIPv4(ip) else { return nil }
        return .udp(address: ip, port: port)
    }

    /// Clash `nameserver`-style value: `223.5.5.5`, `udp://1.1.1.1:53`,
    /// `https://dns.example/dns-query`. Unsupported transports
    /// (`tls://`, `quic://`, `dhcp://`, `system`) return nil.
    public static func parse(_ raw: String) -> NameserverEndpoint? {
        let value = raw.trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty else { return nil }
        if value.hasPrefix("https://") {
            guard URL(string: value) != nil else { return nil }
            return .doh(url: value)
        }
        if value.hasPrefix("udp://") {
            let rest = String(value.dropFirst("udp://".count))
            let (host, port) = splitHostPort(rest, defaultPort: 53)
            return udp(ip: host, port: port)
        }
        if value.hasPrefix("tcp://") || value.hasPrefix("tls://") || value.hasPrefix("quic://")
            || value.hasPrefix("dhcp://") || value == "system" || value.hasPrefix("system://") {
            return nil
        }
        return udp(ip: value)
    }

    private static func splitHostPort(_ text: String, defaultPort: UInt16) -> (String, UInt16) {
        guard let colon = text.lastIndex(of: ":"), text[text.index(after: colon)...].allSatisfy(\.isNumber),
              let port = UInt16(text[text.index(after: colon)...]) else {
            return (text, defaultPort)
        }
        return (String(text[..<colon]), port)
    }
}

/// Clash-shaped outbound DNS configuration.
///
/// Empty role lists fall back the same way Mihomo does: proxy-server →
/// `nameservers` → `defaultNameservers`; direct → `defaultNameservers`.
public struct DNSSettings: Sendable, Hashable {
    /// Clash `default-nameserver`. IP-only bootstrap / default upstreams.
    public var defaultNameservers: [NameserverEndpoint]
    /// Clash `nameserver` — general upstreams (often DoH).
    public var nameservers: [NameserverEndpoint]
    /// Clash `proxy-server-nameserver`. Empty → `nameservers`.
    public var proxyServerNameservers: [NameserverEndpoint]
    /// Clash `direct-nameserver`. Empty → `systemNameservers`.
    public var directNameservers: [NameserverEndpoint]
    /// The machine's effective resolver captured before FakeDNS is installed.
    /// Tracks fast-flux DNS generations fastest (mDNSResponder re-queries on
    /// short TTLs); appended as a tail source to both roles.
    public var systemNameservers: [NameserverEndpoint]
    /// Clash `fake-ip-filter` — these domains never receive fake IPs.
    public var fakeIPFilter: [String]
    /// Clash `dns.ipv6`. When false (default), FakeDNS answers AAAA with
    /// NODATA so clients use IPv4 FakeIP. When true, PROXY and DIRECT names
    /// get FakeIPv6 (`fd11:4514:1919:6472::/64`); filter / node hosts still
    /// get a real AAAA.
    public var ipv6: Bool
    /// Clash top-level `ipv6` (default true). A DIRECT name without an A
    /// record then resolves to its AAAA records, for IP rules and the dial.
    public var allowsIPv6: Bool
    /// Fallback positive-cache lifetime when the answer carries no TTL.
    public var cacheTTL: TimeInterval
    /// Node hostnames resolve through the profile's own
    /// `proxy-server-nameserver` / `nameserver` only — Clash clients with
    /// "DNS override" off. Tail resolvers and proven addresses stay out of
    /// the answer; public resolvers step in only after the profile's
    /// answers fail. Ignored while both lists are empty.
    public var nodeDNSFromProfile: Bool
    /// Clash `dns.enable`: the profile's resolver (`nameserver-policy`,
    /// `nameserver`, `fallback`) answers app traffic too: DIRECT dials,
    /// fake-ip-filter names and the lookups IP rules need. Off: the
    /// machine's resolver does, as before.
    public var appDNSFromProfile: Bool
    /// Clash `nameserver-policy`, in profile order (first match wins).
    public var nameserverPolicies: [NameserverPolicy]
    /// Clash `fallback` and `fallback-filter`.
    public var fallbackNameservers: [NameserverEndpoint]
    public var fallbackFilter: FallbackFilter
    /// Clash top-level `hosts` (with `dns.use-hosts`).
    public var hosts: ProfileHosts

    public init(
        defaultNameservers: [NameserverEndpoint],
        nameservers: [NameserverEndpoint] = [],
        proxyServerNameservers: [NameserverEndpoint] = [],
        directNameservers: [NameserverEndpoint] = [],
        systemNameservers: [NameserverEndpoint] = [],
        fakeIPFilter: [String] = [],
        ipv6: Bool = false,
        allowsIPv6: Bool = true,
        cacheTTL: TimeInterval = 60,
        nodeDNSFromProfile: Bool = false,
        appDNSFromProfile: Bool = false,
        nameserverPolicies: [NameserverPolicy] = [],
        fallbackNameservers: [NameserverEndpoint] = [],
        fallbackFilter: FallbackFilter = FallbackFilter(),
        hosts: ProfileHosts = .empty
    ) {
        self.defaultNameservers = defaultNameservers
        self.nameservers = nameservers
        self.proxyServerNameservers = proxyServerNameservers
        self.directNameservers = directNameservers
        self.systemNameservers = systemNameservers
        self.fakeIPFilter = fakeIPFilter
        self.ipv6 = ipv6
        self.allowsIPv6 = allowsIPv6
        self.cacheTTL = cacheTTL
        self.nodeDNSFromProfile = nodeDNSFromProfile
        self.appDNSFromProfile = appDNSFromProfile
        self.nameserverPolicies = nameserverPolicies
        self.fallbackNameservers = fallbackNameservers
        self.fallbackFilter = fallbackFilter
        self.hosts = hosts
    }

    /// How the profile's resolver answers `domain`, or nil when the role
    /// uses its fixed list (`endpoints(for:)`): an explicit
    /// `direct-` / `proxy-server-nameserver`, or the profile's DNS is off.
    public enum ProfilePlan: Sendable, Equatable {
        /// One set of upstreams (a `nameserver-policy` hit, or `nameserver`).
        case upstreams([NameserverEndpoint])
        /// `nameserver` and `fallback` together; `fallback-filter` picks.
        case withFallback(main: [NameserverEndpoint], fallback: [NameserverEndpoint])
    }

    public func profilePlan(for domain: String, role: DNSRole) -> ProfilePlan? {
        switch role {
        case .direct:
            guard appDNSFromProfile, directNameservers.isEmpty else { return nil }
        case .proxyServer:
            guard resolvesNodesViaProfile, proxyServerNameservers.isEmpty else { return nil }
        }
        if let policy = nameserverPolicies.first(where: { $0.domains.matches(domain) }),
           !policy.nameservers.isEmpty {
            return .upstreams(policy.nameservers)
        }
        if !fallbackNameservers.isEmpty {
            if fallbackFilter.domains?.matches(domain) == true {
                return .upstreams(fallbackNameservers)
            }
            guard !nameservers.isEmpty else { return .upstreams(fallbackNameservers) }
            return .withFallback(main: nameservers, fallback: fallbackNameservers)
        }
        return nameservers.isEmpty ? nil : .upstreams(nameservers)
    }

    /// True when node hostnames are answered by the profile's nameservers
    /// alone (`nodeDNSFromProfile` and the profile actually lists some).
    public var resolvesNodesViaProfile: Bool {
        nodeDNSFromProfile && !(proxyServerNameservers.isEmpty && nameservers.isEmpty)
    }

    /// Freeze effective DNS IPs captured **before** tunnel settings apply.
    /// Public resolvers are used only when that list is empty — they are not
    /// raced against the local resolver (different CDNs, poisoned edges).
    public static func bootstrap(
        physicalIPs: [String],
        fallbackIPs: [String] = ["223.5.5.5"]
    ) -> DNSSettings {
        let physical = physicalIPs.compactMap { NameserverEndpoint.udp(ip: $0) }
        let fallback = fallbackIPs.compactMap { NameserverEndpoint.udp(ip: $0) }
        return DNSSettings(
            defaultNameservers: physical.isEmpty ? fallback : physical,
            systemNameservers: physical
        )
    }

    /// Swap LAN resolvers after a NIC / Wi-Fi / hotspot change. Public
    /// nameservers stay; an empty capture drops private IPs so last-resort
    /// public DNS can take over instead of querying a dead gateway.
    public mutating func applyPhysicalDNS(_ ips: [String]) {
        let fresh = ips.compactMap { NameserverEndpoint.udp(ip: $0) }
        systemNameservers = fresh
        defaultNameservers = Self.rebase(defaultNameservers, physical: fresh)
        directNameservers = Self.rebase(directNameservers, physical: fresh)
        nameservers = Self.rebase(nameservers, physical: fresh)
        proxyServerNameservers = Self.rebase(proxyServerNameservers, physical: fresh)
        if defaultNameservers.isEmpty {
            defaultNameservers = ["223.5.5.5", "119.29.29.29"].compactMap {
                NameserverEndpoint.udp(ip: $0)
            }
        }
    }

    private static func rebase(
        _ endpoints: [NameserverEndpoint],
        physical: [NameserverEndpoint]
    ) -> [NameserverEndpoint] {
        let publicOnes = endpoints.filter { endpoint in
            guard case .udp(let address, _) = endpoint else { return true }
            return !NameserverAddress.isPrivateIPv4(address)
        }
        let hadPrivate = publicOnes.count != endpoints.count
        guard hadPrivate else { return endpoints }
        return Self.deduplicate(physical + publicOnes)
    }

    public func endpoints(for role: DNSRole) -> [NameserverEndpoint] {
        switch role {
        case .proxyServer:
            // Clash: proxy-server-nameserver → nameserver → default.
            let primary = !proxyServerNameservers.isEmpty ? proxyServerNameservers : nameservers
            if resolvesNodesViaProfile { return Self.deduplicate(primary) }
            // Override: append bootstrap + system as tail sources. Answers
            // are merged, and a dead CDN edge from the provider's DoH must not
            // starve the dial when another resolver already has a live one.
            return Self.deduplicate(primary + defaultNameservers + systemNameservers)
        case .direct:
            let primary = !directNameservers.isEmpty ? directNameservers : systemNameservers
            return Self.deduplicate(primary + defaultNameservers)
        }
    }

    private static func deduplicate(_ endpoints: [NameserverEndpoint]) -> [NameserverEndpoint] {
        var seen = Set<NameserverEndpoint>()
        return endpoints.filter { seen.insert($0).inserted }
    }
}

public enum DNSError: Error, Sendable, Equatable, LocalizedError {
    case notConfigured
    case noNameserver
    case noRecord(String)
    case timeout
    case nameserverMustBeIP(String)
    case transportNotImplemented(NameserverKind)

    public enum NameserverKind: Sendable, Equatable {
        case doh
    }

    public var errorDescription: String? {
        switch self {
        case .notConfigured: "outbound DNS is not configured"
        case .noNameserver: "no usable nameserver"
        case .noRecord(let domain): "no A record: \(domain)"
        case .timeout: "DNS query timed out"
        case .nameserverMustBeIP(let value): "nameserver must be an IP: \(value)"
        case .transportNotImplemented(let kind): "DNS transport not implemented: \(kind)"
        }
    }
}

/// Snapshot of the effective DNS **before** FakeDNS is installed. Reading
/// SCDynamicStore after `setTunnelNetworkSettings` returns the tunnel's
/// FakeDNS (198.18.0.2) and must not be used for outbound dials.
public enum PhysicalDNSSnapshot: Sendable {
    /// Precedence matches mDNSResponder: manual DNS on the primary service
    /// (Setup scope) beats the DHCP-provided State lists.
    public static func capture() -> [String] {
        #if os(macOS)
        guard let store = SCDynamicStoreCreate(nil, "PrizmX.DNS" as CFString, nil, nil) else {
            return []
        }
        let primary = (SCDynamicStoreCopyValue(
            store,
            "State:/Network/Global/IPv4" as CFString
        ) as? [String: Any])?["PrimaryService"] as? String
        if let primary,
           let dns = SCDynamicStoreCopyValue(
               store,
               "Setup:/Network/Service/\(primary)/DNS" as CFString
           ) as? [String: Any],
           let addresses = dns["ServerAddresses"] as? [String] {
            let usable = addresses.filter { NameserverAddress.isUsableIPv4($0) }
            TunnelLog.write(.debug, "dns snapshot Setup service=\(addresses)")
            if !usable.isEmpty { return usable }
        }
        if let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any],
           let addresses = global["ServerAddresses"] as? [String] {
            let usable = addresses.filter { NameserverAddress.isUsableIPv4($0) }
            TunnelLog.write(.debug, "dns snapshot Global/DNS=\(addresses)")
            if !usable.isEmpty { return usable }
        }
        if let primary,
           let dns = SCDynamicStoreCopyValue(
               store,
               "State:/Network/Service/\(primary)/DNS" as CFString
           ) as? [String: Any],
           let addresses = dns["ServerAddresses"] as? [String] {
            let usable = addresses.filter { NameserverAddress.isUsableIPv4($0) }
            TunnelLog.write(.debug, "dns snapshot State service=\(addresses)")
            if !usable.isEmpty { return usable }
        }
        // A VPN that holds the default route (TUN "Route All Traffic") is the
        // primary service, so every lookup above sees only its FakeDNS. The
        // active physical services still carry their resolvers; take the
        // first in the user's service order.
        let order = (SCDynamicStoreCopyValue(
            store,
            "Setup:/Network/Global/IPv4" as CFString
        ) as? [String: Any])?["ServiceOrder"] as? [String] ?? []
        for service in order where service != primary {
            guard SCDynamicStoreCopyValue(store, "State:/Network/Service/\(service)/IPv4" as CFString) != nil else {
                continue
            }
            for scope in ["Setup", "State"] {
                guard let dns = SCDynamicStoreCopyValue(
                    store,
                    "\(scope):/Network/Service/\(service)/DNS" as CFString
                ) as? [String: Any],
                    let addresses = dns["ServerAddresses"] as? [String]
                else { continue }
                let usable = addresses.filter { NameserverAddress.isUsableIPv4($0) }
                TunnelLog.write(.debug, "dns snapshot \(scope) service order=\(addresses)")
                if !usable.isEmpty { return usable }
            }
        }
        TunnelLog.write(.debug, "dns snapshot empty")
        return []
        #else
        return []
        #endif
    }

    /// Private IPv4 resolvers for LAN reverse DNS: DHCP-assigned DNS and the
    /// active physical router, even when the user overrode Setup DNS with a
    /// public resolver (e.g. 114.114.114.114) or the VPN holds PrimaryService.
    public static func capturePrivateResolvers() -> [String] {
        #if os(macOS)
        guard let store = SCDynamicStoreCreate(nil, "PrizmX.DNS" as CFString, nil, nil) else {
            return []
        }
        var results: [String] = []
        var seen: Set<String> = []
        func appendIfPrivate(_ address: String?) {
            guard let address,
                  NameserverAddress.isUsableIPv4(address),
                  NameserverAddress.isPrivateIPv4(address),
                  seen.insert(address).inserted else { return }
            results.append(address)
        }
        func collect(service: String) {
            if let dns = SCDynamicStoreCopyValue(
                store,
                "State:/Network/Service/\(service)/DNS" as CFString
            ) as? [String: Any],
               let addresses = dns["ServerAddresses"] as? [String] {
                for address in addresses { appendIfPrivate(address) }
            }
            if let ipv4 = SCDynamicStoreCopyValue(
                store,
                "State:/Network/Service/\(service)/IPv4" as CFString
            ) as? [String: Any] {
                appendIfPrivate(ipv4["Router"] as? String)
            }
        }
        let globalIPv4 = SCDynamicStoreCopyValue(
            store,
            "State:/Network/Global/IPv4" as CFString
        ) as? [String: Any]
        let primary = globalIPv4?["PrimaryService"] as? String
        if let primary {
            collect(service: primary)
        }
        appendIfPrivate(globalIPv4?["Router"] as? String)
        let order = (SCDynamicStoreCopyValue(
            store,
            "Setup:/Network/Global/IPv4" as CFString
        ) as? [String: Any])?["ServiceOrder"] as? [String] ?? []
        for service in order where service != primary {
            guard SCDynamicStoreCopyValue(
                store,
                "State:/Network/Service/\(service)/IPv4" as CFString
            ) != nil else { continue }
            collect(service: service)
        }
        return results
        #else
        return []
        #endif
    }
}

public enum NameserverAddress: Sendable {
    /// 198.18.0.0/16 — FakeIP pool / tunnel subnet. Never a nameserver.
    static let fakeIPNetwork = IPv4Address(198, 18, 0, 0).rawValue
    static let fakeIPMask: UInt32 = 0xFFFF_0000

    public static func isUsableIPv4(_ text: String) -> Bool {
        guard let address = IPv4Address(parsing: text) else { return false }
        if address.rawValue == 0 { return false }
        if (address.rawValue >> 24) == 127 { return false }
        if (address.rawValue & fakeIPMask) == fakeIPNetwork { return false }
        return true
    }

    /// Link-local / RFC1918 — dies when the LAN or hotspot changes.
    public static func isPrivateIPv4(_ text: String) -> Bool {
        guard let address = IPv4Address(parsing: text) else { return false }
        let value = address.rawValue
        let octet1 = value >> 24
        let octet2 = (value >> 16) & 0xff
        if octet1 == 10 { return true }
        if octet1 == 192 && octet2 == 168 { return true }
        if octet1 == 172 && (16...31).contains(octet2) { return true }
        if octet1 == 169 && octet2 == 254 { return true }
        return false
    }
}

/// Clash `fake-ip-filter` matching: exact, `*.suffix`, `+.suffix`, and
/// general `*` wildcards (ordered parts, e.g. `time.*.com`).
public enum FakeIPFilter: Sendable {
    public static func matches(_ domain: String, patterns: [String]) -> Bool {
        let lower = domain.lowercased()
        return patterns.contains { match(lower, pattern: $0.lowercased()) }
    }

    static func match(_ domain: String, pattern: String) -> Bool {
        var pattern = pattern
        if pattern.hasPrefix("+.") { pattern = "*." + pattern.dropFirst(2) }
        guard pattern.contains("*") else { return domain == pattern }
        if pattern.hasPrefix("*.") && pattern.components(separatedBy: "*").count == 2 {
            let suffix = String(pattern.dropFirst(2))
            return domain == suffix || domain.hasSuffix("." + suffix)
        }
        let parts = pattern.components(separatedBy: "*")
        var cursor = domain.startIndex
        for (index, part) in parts.enumerated() {
            guard !part.isEmpty else { continue }
            guard let range = domain.range(of: part, range: cursor..<domain.endIndex) else { return false }
            if index == 0, !pattern.hasPrefix("*"), range.lowerBound != domain.startIndex { return false }
            if index == parts.count - 1, !pattern.hasSuffix("*"), range.upperBound != domain.endIndex { return false }
            cursor = range.upperBound
        }
        return true
    }
}
