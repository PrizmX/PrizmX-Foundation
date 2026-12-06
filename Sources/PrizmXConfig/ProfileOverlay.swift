import Foundation
import PrizmXNodes
import PrizmXProtocols
import PrizmXRules

/// Local overlay merged onto a profile body at parse time.
///
/// The subscription / local YAML is never rewritten. Overlay rules are
/// prepended (first match wins). Overlay groups replace a same-name body
/// group (mode / members / test URL) or append when the name is new.
public struct ProfileOverlay: Sendable, Hashable, Codable, Equatable {
    public static let currentVersion = 1
    public static let empty = ProfileOverlay()

    public var version: Int
    public var rules: [OverlayRule]
    /// Raw Clash/Surge rule lines contributed by Modules (supports full
    /// matcher syntax: no-resolve, DOMAIN-WILDCARD, DST-PORT, IP-ASN, AND/OR/NOT).
    public var rawRules: [String]
    public var groups: [OverlayGroup]
    /// User-added outbound nodes merged on top of the profile body.
    public var nodes: [OverlayNode]
    /// Static host overrides contributed by enabled Modules.
    public var hosts: [String: [String]]
    /// Extra FakeIP bypass patterns contributed by enabled Modules.
    public var fakeIPFilters: [String]

    public var isEmpty: Bool {
        rules.isEmpty && rawRules.isEmpty && groups.isEmpty && nodes.isEmpty && hosts.isEmpty && fakeIPFilters.isEmpty
    }

    public init(
        version: Int = ProfileOverlay.currentVersion,
        rules: [OverlayRule] = [],
        rawRules: [String] = [],
        groups: [OverlayGroup] = [],
        nodes: [OverlayNode] = [],
        hosts: [String: [String]] = [:],
        fakeIPFilters: [String] = []
    ) {
        self.version = version
        self.rules = rules
        self.rawRules = rawRules
        self.groups = groups
        self.nodes = nodes
        self.hosts = hosts
        self.fakeIPFilters = fakeIPFilters
    }

    enum CodingKeys: String, CodingKey {
        case version, rules, rawRules, groups, nodes, hosts, fakeIPFilters
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(Int.self, forKey: .version) ?? Self.currentVersion
        rules = try c.decodeIfPresent([OverlayRule].self, forKey: .rules) ?? []
        rawRules = try c.decodeIfPresent([String].self, forKey: .rawRules) ?? []
        groups = try c.decodeIfPresent([OverlayGroup].self, forKey: .groups) ?? []
        nodes = try c.decodeIfPresent([OverlayNode].self, forKey: .nodes) ?? []
        hosts = try c.decodeIfPresent([String: [String]].self, forKey: .hosts) ?? [:]
        fakeIPFilters = try c.decodeIfPresent([String].self, forKey: .fakeIPFilters) ?? []
    }

    /// Combines two overlays where `self` takes precedence over `other`.
    public func merging(_ other: ProfileOverlay) -> ProfileOverlay {
        var mergedHosts = other.hosts
        for (domain, addrs) in hosts {
            mergedHosts[domain] = addrs
        }
        var seen = Set<String>()
        let mergedFilters = (fakeIPFilters + other.fakeIPFilters).filter { seen.insert($0).inserted }
        return ProfileOverlay(
            version: max(version, other.version),
            rules: rules + other.rules,
            rawRules: rawRules + other.rawRules,
            groups: other.groups + groups,
            nodes: other.nodes + nodes,
            hosts: mergedHosts,
            fakeIPFilters: mergedFilters
        )
    }

    /// Prepends overlay rules and merges overlay nodes & groups onto a parsed body.
    public func apply(to parsed: (Router, NodeManager)) throws -> (Router, NodeManager) {
        guard !isEmpty else { return parsed }
        let parser = ClashConfigParser()
        let compiledLocal = try rules.map { try $0.compile() }
        let compiledRaw = rawRules.flatMap { (try? parser.parseRule($0)) ?? [] }
        let compiledRules = compiledLocal + compiledRaw

        var nodesByID = parsed.1.nodesByID
        var groupInjections: [(nodeID: String, groups: [String])] = []
        for item in self.nodes {
            guard let compiled = try? item.compile() else { continue }
            switch compiled.id.uppercased() {
            case "DIRECT", "REJECT", "REJECT-DROP":
                continue
            default:
                nodesByID[compiled.id] = compiled
                if !item.groupNames.isEmpty {
                    groupInjections.append((compiled.id, item.groupNames))
                }
            }
        }

        var groups = parsed.1.groups
        for item in self.groups {
            let compiled = item.compile()
            guard !compiled.name.isEmpty, !compiled.nodeIDs.isEmpty else { continue }
            switch compiled.name.uppercased() {
            case "DIRECT", "REJECT", "REJECT-DROP":
                continue
            default:
                merge(compiled, into: &groups)
            }
        }

        for injection in groupInjections {
            for targetGroup in injection.groups {
                guard let index = groups.firstIndex(where: { $0.name == targetGroup }) else { continue }
                let existing = groups[index]
                guard !existing.nodeIDs.contains(injection.nodeID) else { continue }
                let nextIDs = existing.nodeIDs + [injection.nodeID]
                groups[index] = PolicyGroup(
                    name: existing.name,
                    mode: existing.mode,
                    nodeIDs: nextIDs,
                    selectedNodeID: existing.selectedNodeID ?? injection.nodeID,
                    iconURL: existing.iconURL,
                    testURL: existing.testURL,
                    interval: existing.interval,
                    tolerance: existing.tolerance,
                    loadBalanceStrategy: existing.loadBalanceStrategy
                )
            }
        }

        let router = Router(
            rules: compiledRules + parsed.0.rules,
            default: parsed.0.defaultPolicy
        )
        return (router, NodeManager(nodes: Array(nodesByID.values), groups: groups))
    }

    private func merge(_ compiled: PolicyGroup, into groups: inout [PolicyGroup]) {
        if let index = groups.firstIndex(where: { $0.name == compiled.name }) {
            let previous = groups[index]
            groups[index] = PolicyGroup(
                name: compiled.name,
                mode: compiled.mode,
                nodeIDs: compiled.nodeIDs,
                selectedNodeID: compiled.selectedNodeID ?? previous.selectedNodeID,
                iconURL: previous.iconURL,
                testURL: compiled.testURL,
                interval: compiled.interval,
                tolerance: compiled.tolerance,
                loadBalanceStrategy: compiled.loadBalanceStrategy
            )
        } else {
            groups.append(compiled)
        }
    }
}

/// One user-owned routing rule. Compiled with the same matchers as Clash YAML.
public struct OverlayRule: Sendable, Hashable, Codable, Equatable, Identifiable {
    public enum Kind: String, Sendable, Codable, Hashable, CaseIterable, Identifiable {
        case domain
        case domainSuffix
        case domainKeyword
        case ipCIDR
        case geoIP
        case geosite
        /// Executable name (`Telegram`, `curl`): route one app.
        case processName
        case matchAll

        public var id: String { rawValue }

        public var clashType: String {
            switch self {
            case .domain: "DOMAIN"
            case .domainSuffix: "DOMAIN-SUFFIX"
            case .domainKeyword: "DOMAIN-KEYWORD"
            case .ipCIDR: "IP-CIDR"
            case .geoIP: "GEOIP"
            case .geosite: "GEOSITE"
            case .processName: "PROCESS-NAME"
            case .matchAll: "MATCH"
            }
        }
    }

    public var id: UUID
    public var type: Kind
    public var payload: String
    public var policy: String
    public var noResolve: Bool

    public init(
        id: UUID = UUID(),
        type: Kind,
        payload: String,
        policy: String,
        noResolve: Bool = false
    ) {
        self.id = id
        self.type = type
        self.payload = payload
        self.policy = policy
        self.noResolve = noResolve
    }

    public func compile() throws -> RouteRule {
        let mapped = ConfigMapping.policy(named: policy)
        let value = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        switch type {
        case .domain, .domainSuffix, .domainKeyword, .geoIP, .geosite, .processName:
            guard !value.isEmpty else { throw ConfigError.malformedRule(type.clashType) }
            fallthrough
        case .matchAll, .ipCIDR:
            do {
                return try RouteRule(type: ruleType(value), policy: mapped, noResolve: noResolve)
            } catch is RuleCompileError {
                throw ConfigError.malformedRule("\(type.clashType) \(value)")
            }
        }
    }

    /// Rebuilds the `RuleType` for the shared throwing compiler.
    private func ruleType(_ value: String) -> RuleType {
        switch type {
        case .domain: .domain(value)
        case .domainSuffix: .domainSuffix(value)
        case .domainKeyword: .domainKeyword(value)
        case .geoIP: .geoIP(code: value)
        case .geosite: .geosite(tag: value)
        case .processName: .processName(value)
        case .matchAll: .matchAll
        case .ipCIDR: .ipCIDR(value)
        }
    }
}

/// One user-owned policy group. Same-name overlay groups replace the body group.
public struct OverlayGroup: Sendable, Hashable, Codable, Equatable, Identifiable {
    public var id: UUID
    public var name: String
    public var mode: String
    public var members: [String]
    public var selectedMember: String?
    public var testURL: String?
    public var intervalSeconds: Int?
    public var toleranceMilliseconds: Int?

    public init(
        id: UUID = UUID(),
        name: String,
        mode: String = "select",
        members: [String],
        selectedMember: String? = nil,
        testURL: String? = nil,
        intervalSeconds: Int? = nil,
        toleranceMilliseconds: Int? = nil
    ) {
        self.id = id
        self.name = name
        self.mode = mode
        self.members = members
        self.selectedMember = selectedMember
        self.testURL = testURL
        self.intervalSeconds = intervalSeconds
        self.toleranceMilliseconds = toleranceMilliseconds
    }

    /// Snapshot a live group so the overlay can override mode or members.
    public init(from group: PolicyGroup) {
        self.init(
            name: group.name,
            mode: group.mode.clashType,
            members: group.nodeIDs,
            selectedMember: group.selectedNodeID,
            testURL: group.testURL
        )
    }

    public func compile() -> PolicyGroup {
        let nodeIDs = members.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return PolicyGroup(
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            mode: ConfigMapping.groupMode(clashType: mode),
            nodeIDs: nodeIDs,
            selectedNodeID: selectedMember ?? nodeIDs.first,
            testURL: testURL ?? PolicyGroup.defaultTestURL,
            interval: .seconds(max(1, intervalSeconds ?? 300)),
            tolerance: .milliseconds(max(0, toleranceMilliseconds ?? 50))
        )
    }
}

/// Active overlay JSON next to `tunnel/active.conf` (App Group).
public enum ProfileOverlayStore: Sendable {
    public static let activeRelativePath = "tunnel/overlay.json"

    public static func write(
        _ overlay: ProfileOverlay,
        relativePath: String = activeRelativePath,
        appGroupIdentifier: String = TunnelConfigStorage.defaultAppGroupIdentifier,
        directoryName: String = TunnelConfigStorage.defaultDirectoryName
    ) throws -> String {
        guard let root = TunnelConfigStorage.containerURL(
            appGroupIdentifier: appGroupIdentifier,
            directoryName: directoryName
        ) else {
            throw TunnelConfigStorageError.appGroupUnavailable
        }
        let url = root.appendingPathComponent(relativePath)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try encoder.encode(overlay).write(to: url, options: .atomic)
        return relativePath
    }

    public static func read(
        relativePath: String,
        appGroupIdentifier: String = TunnelConfigStorage.defaultAppGroupIdentifier,
        directoryName: String = TunnelConfigStorage.defaultDirectoryName
    ) -> ProfileOverlay {
        guard let root = TunnelConfigStorage.containerURL(
            appGroupIdentifier: appGroupIdentifier,
            directoryName: directoryName
        ) else {
            return .empty
        }
        let url = root.appendingPathComponent(relativePath)
        guard let data = try? Data(contentsOf: url),
              let overlay = try? JSONDecoder().decode(ProfileOverlay.self, from: data)
        else {
            return .empty
        }
        return overlay
    }

    public static func load(from provider: [String: Any]) -> ProfileOverlay {
        guard let path = provider[TunnelProviderKeys.overlayPath] as? String else {
            return .empty
        }
        return read(relativePath: path)
    }
}
