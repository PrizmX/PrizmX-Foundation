import Foundation
import PrizmXCore
import PrizmXNodes
import PrizmXProtocols
import PrizmXRules

/// Builds an `Engine` from Packet Tunnel `providerConfiguration` values.
public enum EngineFactory: Sendable {
    /// `systemDNS`: resolver IPs captured in the **app** (not the extension).
    /// `pinnedNodeAddresses`: node hostnames already resolved in the app.
    /// `overrideDNS`: nil reads the stored "Override DNS" switch.
    public static func make(
        configText: String?,
        geoIPURL: URL? = nil,
        geositeURL: URL? = nil,
        asnURL: URL? = nil,
        geositeJSON: String? = nil,
        systemDNS: [String] = [],
        pinnedNodeAddresses: [String: [IPv4Address]] = [:],
        outboundMode: OutboundMode? = nil,
        globalGroup: String? = nil,
        overlay: ProfileOverlay = .empty,
        flowAttributor: (any FlowAttributing)? = nil,
        dnsPersistenceURL: URL? = DNSClient.defaultPersistenceURL,
        overrideDNS: Bool? = nil,
        traffic: TrafficCounter? = nil
    ) throws -> Engine {
        let parsed: (Router, NodeManager)
        var allowsIPv6 = true
        if let configText {
            let trimmed = configText.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                parsed = try overlay.apply(to: Self.directOnly())
            } else {
                let result = try ConfigAdapter.parseWithWarnings(rawString: trimmed, overlay: overlay)
                parsed = result.tuple
                allowsIPv6 = result.allowsIPv6
                if !result.warnings.isEmpty {
                    TunnelLog.write(.warn, "config import skipped \(result.warnings.count) item(s)")
                    for warning in result.warnings.prefix(50) {
                        TunnelLog.write(.warn, "config skip: \(warning)")
                    }
                }
            }
        } else {
            parsed = try overlay.apply(to: Self.directOnly())
        }

        let dnsSection = configText.flatMap { ClashDNSSection.parse(from: $0) }
        let dnsPrefs = DNSPreferenceStore.load()
        let overrideDNS = overrideDNS ?? dnsPrefs.overrideDNS

        // Geo data first: the DNS section (nameserver-policy, fallback-filter)
        // uses it as well as the rules. Nested rules count too: AND / OR /
        // NOT and classical rule sets.
        let geoIP = Self.loadGeoIP(geoIPURL)
        let ruleTags = parsed.0.rules.flatMap(\.matcher.flattened).compactMap { matcher -> String? in
            if case .geosite(let tag) = matcher { return tag }
            return nil
        }
        let geositeTags = Set(ruleTags + (dnsSection?.geositeTags ?? []))
        let geosite = Self.loadGeosite(url: geositeURL, json: geositeJSON, tags: geositeTags)
        let dnsRuleSets = configText.map {
            ClashConfigParser.ruleSets(named: dnsSection?.ruleSetNames ?? [], configText: $0)
        } ?? [:]

        var mergedDNSSection = dnsSection
        if !overlay.hosts.isEmpty {
            var section = mergedDNSSection ?? ClashDNSSection()
            for (domain, addrs) in overlay.hosts {
                section.hosts[domain] = addrs
            }
            mergedDNSSection = section
        }
        var dnsSettings = DNSSettings.fromClash(
            section: mergedDNSSection,
            systemDNS: systemDNS,
            overrideDNS: overrideDNS,
            matchers: DNSMatchers(geoIP: geoIP, geosite: geosite, ruleSets: dnsRuleSets)
        )
        // `ipv6: false` turns AAAA answers off whatever `dns.ipv6` says.
        if !allowsIPv6 { dnsSettings.ipv6 = false }
        dnsSettings.allowsIPv6 = allowsIPv6
        Self.logNodeDNS(section: dnsSection, settings: dnsSettings, overrideDNS: overrideDNS)
        // Node server domains never receive fake IPs: an app-side lookup
        // (node ping, subscription refresh) must not loop into the tunnel.
        let nodeHosts = parsed.1.nodesByID.values.compactMap { node -> String? in
            guard case .domain(let domain) = node.probeEndpoint?.host else { return nil }
            return domain.lowercased()
        }
        var seenFilters = Set(dnsSettings.fakeIPFilter)
        let customFilters = (dnsPrefs.fakeIPFilters + overlay.fakeIPFilters)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        dnsSettings.fakeIPFilter.append(
            contentsOf: (nodeHosts + customFilters).filter { seenFilters.insert($0).inserted }
        )
        let dns = DNSClient(
            settings: dnsSettings,
            persistenceURL: dnsPersistenceURL,
            pinnedNodeAddresses: pinnedNodeAddresses
        )

        let router = Router(
            rules: parsed.0.rules,
            default: parsed.0.defaultPolicy,
            geoIP: geoIP,
            geosite: geosite,
            asn: Self.loadASN(asnURL)
        )
        let nodeManager = parsed.1
        let selections = PolicySelectionStore.load()
        nodeManager.applySelections(selections)
        if !selections.isEmpty {
            TunnelLog.write(.info, "policy selections \(selections)")
        }
        let stored = OutboundModeStore.load()
        let mode = outboundMode ?? stored.mode
        let group = globalGroup ?? stored.globalGroup
        if mode != .rule {
            TunnelLog.write(.info, "outbound mode \(mode.rawValue) group=\(group ?? "-")")
        }
        return Engine(
            router: router,
            nodeManager: nodeManager,
            dns: dns,
            traffic: traffic ?? TrafficCounter(),
            outboundMode: mode,
            globalGroup: group,
            flowAttributor: flowAttributor,
            allowsIPv6: allowsIPv6
        )
    }

    /// Resolver for app-side work outside an engine (UI delay tests): the
    /// profile's DNS section over the app-captured system resolvers, with
    /// the pinned node addresses.
    public static func makeAppDNS(
        configText: String?,
        systemDNS: [String],
        pinnedNodeAddresses: [String: [IPv4Address]]
    ) -> DNSClient {
        let section = configText.flatMap { ClashDNSSection.parse(from: $0) }
        let settings = DNSSettings.fromClash(
            section: section,
            systemDNS: systemDNS,
            overrideDNS: DNSPreferenceStore.load().overrideDNS
        )
        return DNSClient(settings: settings, persistenceURL: nil, pinnedNodeAddresses: pinnedNodeAddresses)
    }

    /// One line naming who resolves node hostnames, plus profile
    /// nameservers dropped for an unsupported transport (`tls://`, …).
    private static func logNodeDNS(section: ClashDNSSection?, settings: DNSSettings, overrideDNS: Bool) {
        if let section {
            // Loopback (Clash's own listener) is dropped on purpose; only
            // transports we cannot speak are worth a warning.
            let declared = section.proxyServerNameservers + section.nameservers + section.defaultNameservers
            let dropped = declared.filter { raw in
                guard let separator = raw.range(of: "://") else { return raw == "system" }
                return !["udp", "https"].contains(raw[..<separator.lowerBound].lowercased())
            }
            if !dropped.isEmpty {
                let labels = dropped.map { raw in
                    URL(string: raw).map { "\($0.scheme ?? "")://\($0.host ?? "?")" } ?? raw
                }
                TunnelLog.write(.warn, "dns profile nameservers skipped (unsupported): \(labels)")
            }
        }
        let source = settings.resolvesNodesViaProfile
            ? "profile"
            : (overrideDNS ? "prizmx (override)" : "prizmx (profile DNS off or no usable nameserver)")
        let resolvers = settings.endpoints(for: .proxyServer).map { endpoint in
            // Host only: DoH paths often carry the provider's access token.
            guard case .doh(let url) = endpoint else { return endpoint.description }
            return "doh://\(URL(string: url)?.host ?? "?")"
        }
        TunnelLog.write(.info, "dns node hostnames via \(source) \(resolvers)")
    }

    private static func directOnly() -> (Router, NodeManager) {
        (
            Router(
                rules: [RouteRule(.matchAll, policy: .direct)],
                default: .direct
            ),
            NodeManager(nodes: [], groups: [])
        )
    }

    private static func loadGeoIP(_ url: URL?) -> GeoIPMatcher? {
        guard let url else { return nil }
        do {
            let matcher = try GeoIPMatcher(contentsOf: url)
            TunnelLog.write(.info, "geoip loaded \(url.lastPathComponent)")
            return matcher
        } catch {
            TunnelLog.write(.error, "geoip load failed: \(error.localizedDescription)")
            return nil
        }
    }

    private static func loadASN(_ url: URL?) -> ASNMatcher? {
        guard let url else { return nil }
        do {
            let matcher = try ASNMatcher(contentsOf: url)
            TunnelLog.write(.info, "asn loaded \(url.lastPathComponent)")
            return matcher
        } catch {
            TunnelLog.write(.error, "asn load failed: \(error.localizedDescription)")
            return nil
        }
    }

    private static func loadGeosite(url: URL?, json: String?, tags: Set<String>) -> GeositeMatcher? {
        if let json {
            do {
                return try parseGeosite(json)
            } catch {
                TunnelLog.write(.error, "geosite json failed: \(error.localizedDescription)")
            }
        }
        guard let url, !tags.isEmpty else { return nil }
        do {
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            if data.first == UInt8(ascii: "{") {
                return try parseGeosite(String(decoding: data, as: UTF8.self))
            }
            let matcher = try GeositeDatParser.parse(data: data, includeTags: tags)
            TunnelLog.write(.info, "geosite loaded \(url.lastPathComponent) tags=\(tags.sorted())")
            return matcher
        } catch {
            TunnelLog.write(.error, "geosite load failed: \(error.localizedDescription)")
            return nil
        }
    }

    private static func parseGeosite(_ json: String) throws -> GeositeMatcher {
        struct File: Decodable {
            var exact: [String]?
            var suffixes: [String]?
            var keywords: [String]?
        }
        let decoded = try JSONDecoder().decode([String: File].self, from: Data(json.utf8))
        var groups: [String: GeositeGroup] = [:]
        for (tag, file) in decoded {
            groups[tag] = GeositeGroup(
                exact: file.exact ?? [],
                suffixes: file.suffixes ?? [],
                keywords: file.keywords ?? []
            )
        }
        return GeositeMatcher(groups: groups)
    }
}
