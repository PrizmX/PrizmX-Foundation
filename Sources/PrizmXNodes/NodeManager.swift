import Foundation
import os
import PrizmXProtocols

// MARK: - Protocol configuration

/// Concrete outbound protocol parameters bound to a node (not to a destination).
@frozen
public enum ProtocolConfig: Sendable, Hashable {
    case shadowsocks(server: Endpoint, password: String, cipher: ShadowsocksCipher, plugin: ShadowsocksPlugin? = nil)
    case vless(
        server: Endpoint,
        uuid: String,
        sni: String?,
        tls: Bool,
        reality: REALITYConfig?,
        flow: String? = nil,
        skipCertVerify: Bool = false,
        alpn: [String]? = nil,
        network: StreamTransport = .tcp
    )
    case trojan(
        server: Endpoint,
        password: String,
        sni: String?,
        skipCertVerify: Bool = false,
        network: StreamTransport = .tcp
    )
    case anytls(
        server: Endpoint,
        password: String,
        sni: String,
        skipCertVerify: Bool,
        session: AnyTLSSessionConfig
    )
    /// VMess AEAD (`alterId: 0`) over TCP / TLS / WebSocket-style transports.
    case vmess(
        server: Endpoint,
        uuid: String,
        security: VMessSecurity,
        tls: TLSSettings?,
        network: StreamTransport = .tcp
    )
    /// Upstream HTTP proxy (`CONNECT`); `tls` makes it an `https` proxy.
    case http(
        server: Endpoint,
        credentials: ProxyCredentials?,
        tls: TLSSettings?,
        headers: [String: String] = [:]
    )
    /// Upstream SOCKS5 proxy; `udp` enables UDP ASSOCIATE relay.
    case socks5(server: Endpoint, credentials: ProxyCredentials?, tls: TLSSettings?, udp: Bool = true)
    /// ShadowsocksR (stream cipher + protocol plugin + obfs); TCP only.
    case shadowsocksR(server: Endpoint, password: String, settings: ShadowsocksRSettings)
    /// Unproxied TCP; `NodeFactory` ignores the node server and dials the target.
    case direct
}

extension ProtocolConfig {
    /// Lowercase protocol name as Clash / mihomo `type` and `exclude-type`
    /// spell it (`shadowsocks`, `vmess`, `socks5`, …).
    public var typeName: String {
        switch self {
        case .shadowsocks: "shadowsocks"
        case .vmess: "vmess"
        case .vless: "vless"
        case .trojan: "trojan"
        case .anytls: "anytls"
        case .http: "http"
        case .socks5: "socks5"
        case .shadowsocksR: "ssr"
        case .direct: "direct"
        }
    }

    /// Short label for node lists (`SS`, `VMess`, `HTTPS`, …). Hosts show
    /// this instead of switching over the cases themselves, so a new
    /// protocol needs no app change.
    public var displayName: String {
        switch self {
        case .shadowsocks: "SS"
        case .vmess: "VMess"
        case .vless: "VLESS"
        case .trojan: "Trojan"
        case .anytls: "AnyTLS"
        case .http(_, _, let tls, _): tls == nil ? "HTTP" : "HTTPS"
        case .socks5: "SOCKS5"
        case .shadowsocksR: "SSR"
        case .direct: "Direct"
        }
    }

    /// Upstream server endpoint for proxy protocols, or `nil` for `.direct`.
    public var serverEndpoint: Endpoint? {
        switch self {
        case .shadowsocks(let server, _, _, _),
             .vless(let server, _, _, _, _, _, _, _, _),
             .trojan(let server, _, _, _, _),
             .anytls(let server, _, _, _, _),
             .vmess(let server, _, _, _, _),
             .http(let server, _, _, _),
             .socks5(let server, _, _, _),
             .shadowsocksR(let server, _, _):
            server
        case .direct:
            nil
        }
    }
}

/// A named outbound node (one Shadowsocks / VLESS / Direct configuration).
public struct OutboundNode: Sendable, Hashable, Identifiable {
    public let id: String
    public let name: String
    public let protocolConfig: ProtocolConfig

    public init(id: String, name: String, protocolConfig: ProtocolConfig) {
        self.id = id
        self.name = name
        self.protocolConfig = protocolConfig
    }
}

// MARK: - Policy group

/// A selectable set of nodes. `Router.Policy.proxy(targetGroup:)` names this group.
public struct PolicyGroup: Sendable, Hashable {
    public enum Mode: Sendable, Hashable {
        /// Use `selectedNodeID` (or the first member if unset).
        case select
        /// Lowest HTTP RTT to `testURL`, with `tolerance` hysteresis.
        case urlTest
        /// First member that last probed successfully (list order).
        case fallback
        /// Spread flows across live members (`loadBalanceStrategy`).
        case loadBalance

        public var clashType: String {
            switch self {
            case .select: "select"
            case .urlTest: "url-test"
            case .fallback: "fallback"
            case .loadBalance: "load-balance"
            }
        }
    }

    public enum LoadBalanceStrategy: Sendable, Hashable {
        case consistentHashing
        case roundRobin
    }

    public static let defaultTestURL = "http://www.gstatic.com/generate_204"

    public let name: String
    public let mode: Mode
    public let nodeIDs: [String]
    /// Initial selection for `.select` groups.
    public let selectedNodeID: String?
    /// Optional Clash `icon` URL for the group.
    public let iconURL: URL?
    /// Clash `url` — HTTP(S) endpoint probed through each member.
    public let testURL: String
    /// Clash `interval`.
    public let interval: Duration
    /// Clash `tolerance` (url-test hysteresis).
    public let tolerance: Duration
    public let loadBalanceStrategy: LoadBalanceStrategy

    public var usesHealthCheck: Bool {
        switch mode {
        case .urlTest, .fallback, .loadBalance: true
        case .select: false
        }
    }

    /// An http(s) URL with a host and, when given, a port in 1…65535. A
    /// profile's `url: http://host:99999/` must not reach the prober.
    static func isUsableTestURL(_ raw: String) -> Bool {
        guard let url = URL(string: raw),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty
        else { return false }
        guard let port = url.port else { return true }
        return (1...65_535).contains(port)
    }

    public init(
        name: String,
        mode: Mode,
        nodeIDs: [String],
        selectedNodeID: String? = nil,
        iconURL: URL? = nil,
        testURL: String = PolicyGroup.defaultTestURL,
        interval: Duration = .seconds(300),
        tolerance: Duration = .milliseconds(50),
        loadBalanceStrategy: LoadBalanceStrategy = .consistentHashing
    ) {
        self.name = name
        self.mode = mode
        self.nodeIDs = nodeIDs
        self.selectedNodeID = selectedNodeID
        self.iconURL = iconURL
        self.testURL = Self.isUsableTestURL(testURL) ? testURL : PolicyGroup.defaultTestURL
        self.interval = interval
        self.tolerance = tolerance
        self.loadBalanceStrategy = loadBalanceStrategy
    }
}

// MARK: - Errors

@frozen
public enum NodeError: Error, Equatable, Sendable {
    case unknownGroup(String)
    case unknownNode(String)
    case emptyGroup(String)
    /// A `REJECT` policy was hit while resolving a group member.
    case rejected(String)
}

// MARK: - Factory

/// Builds an unopened `OutboundConnection` for a node and destination.
public enum NodeFactory: Sendable {
    public static func makeConnection(
        from node: OutboundNode,
        to target: Endpoint,
        command: VLESSCommand = .tcp
    ) throws -> any OutboundConnection {
        switch node.protocolConfig {
        case .shadowsocks(let server, let password, let cipher, let plugin) where cipher.is2022:
            return try Shadowsocks2022OutboundConnection(
                server: server,
                keys: try Shadowsocks2022Keys(cipher: cipher, password: password),
                target: target,
                plugin: plugin
            )
        case .shadowsocks(let server, let password, let cipher, let plugin):
            return ShadowsocksOutboundConnection(
                server: server,
                password: password,
                cipher: cipher,
                target: target,
                plugin: plugin
            )
        case .vless(let server, let uuid, let sni, let tls, let reality, let flow, let skipCertVerify, let alpn, let network):
            return try VLESSOutboundConnection(
                server: server,
                uuid: uuid,
                target: target,
                sni: sni,
                tls: tls,
                reality: reality,
                flow: flow,
                command: command,
                skipCertVerify: skipCertVerify,
                alpn: alpn,
                network: network
            )
        case .trojan(let server, let password, let sni, let skipCertVerify, let network):
            return TrojanOutboundConnection(
                server: server,
                password: password,
                target: target,
                sni: sni,
                command: command == .udp ? .udpAssociate : .connect,
                skipCertVerify: skipCertVerify,
                network: network
            )
        case .anytls(let server, let password, let sni, let skipCertVerify, let session):
            return AnyTLSOutboundConnection(
                server: server,
                password: password,
                target: target,
                sni: sni,
                skipCertVerify: skipCertVerify,
                sessionConfig: session
            )
        case .vmess(let server, let uuid, let security, let tls, let network):
            return try VMessOutboundConnection(
                server: server,
                uuid: uuid,
                security: security,
                target: target,
                command: command == .udp ? .udp : .tcp,
                settings: StreamSettings(tls: tls, transport: network)
            )
        case .http(let server, let credentials, let tls, let headers):
            return HTTPConnectOutboundConnection(
                server: server,
                target: target,
                credentials: credentials,
                headers: headers,
                settings: StreamSettings(tls: tls)
            )
        case .socks5(let server, let credentials, let tls, _):
            return SOCKS5OutboundConnection(
                server: server,
                target: target,
                credentials: credentials,
                settings: StreamSettings(tls: tls)
            )
        case .shadowsocksR(let server, let password, let settings):
            return try SSROutboundConnection(server: server, password: password, settings: settings, target: target)
        case .direct:
            return DirectOutboundConnection(endpoint: target)
        }
    }
}

extension NodeFactory {
    /// Builds an unopened UDP relay through `node` for a flow whose first
    /// datagram goes to `target`. `nil` when the protocol carries no UDP
    /// (AnyTLS, ShadowsocksR) or the node is `direct` (the TUN relay dials
    /// it natively).
    public static func makeDatagramOutbound(
        from node: OutboundNode,
        to target: Endpoint
    ) throws -> (any DatagramOutbound)? {
        switch node.protocolConfig {
        case .shadowsocks(let server, let password, let cipher, _) where cipher.is2022:
            return Shadowsocks2022DatagramOutbound(server: server, keys: try Shadowsocks2022Keys(cipher: cipher, password: password))
        case .shadowsocks(let server, let password, let cipher, _):
            // Plugins carry TCP only; UDP goes to the server port natively.
            return ShadowsocksDatagramOutbound(server: server, password: password, cipher: cipher)
        case .vless(let server, let uuid, let sni, let tls, let reality, let flow, let skipCertVerify, let alpn, let network):
            guard VLESSVision.isEnabled(flow) else {
                let stream = try makeConnection(from: node, to: target, command: .udp)
                return StreamDatagramOutbound(connection: stream, framing: LengthPrefixedDatagramFraming())
            }
            // Vision users carry UDP as XUDP inside a mux session.
            let stream = try VLESSOutboundConnection(
                server: server,
                uuid: uuid,
                target: VLESSHeader.muxDestination,
                sni: sni,
                tls: tls,
                reality: reality,
                flow: flow,
                command: .mux,
                skipCertVerify: skipCertVerify,
                alpn: alpn,
                network: network
            )
            return StreamDatagramOutbound(connection: stream, framing: XUDPFraming())
        case .trojan:
            let stream = try makeConnection(from: node, to: target, command: .udp)
            return StreamDatagramOutbound(connection: stream, framing: TrojanUDPFraming())
        case .vmess(let server, let uuid, let security, let tls, let network):
            // `zero` has no chunk boundaries to carry datagrams.
            guard security != .zero else { return nil }
            return VMessDatagramOutbound(connection: try VMessOutboundConnection(
                server: server,
                uuid: uuid,
                security: security,
                target: target,
                command: .udp,
                settings: StreamSettings(tls: tls, transport: network)
            ))
        case .socks5(let server, let credentials, let tls, let udp):
            guard udp else { return nil }
            return SOCKS5DatagramOutbound(server: server, credentials: credentials, settings: StreamSettings(tls: tls))
        case .anytls, .http, .shadowsocksR, .direct:
            return nil
        }
    }
}

// MARK: - Manager

/// Registry of outbound nodes and policy groups.
///
/// Group selection (manual `select` / `urlTest` winner) is stored separately
/// so the catalog itself stays immutable and `Sendable`.
public final class NodeManager: Sendable {

    public let nodesByID: [String: OutboundNode]
    public let groupsByName: [String: PolicyGroup]
    /// The groups in profile order, which `groupsByName` loses.
    public let groups: [PolicyGroup]

    private struct GroupRuntime: Sendable {
        var selectedNodeID: String?
        var latencies: [String: Duration]
        var rrIndex: UInt64 = 0
        /// Members whose dial failed recently. Skipped until `failureTTL`
        /// passes or a probe succeeds, so one dead member does not stall
        /// every new flow until the next scheduled url-test.
        var failedAt: [String: ContinuousClock.Instant] = [:]

        func hasFailed(_ member: String, now: ContinuousClock.Instant) -> Bool {
            guard let at = failedAt[member] else { return false }
            return now - at < NodeManager.failureTTL
        }
    }

    /// How long a failed dial keeps a member out of fallback / url-test /
    /// load-balance picks when no probe has cleared it.
    static let failureTTL: Duration = .seconds(60)
    /// Least time between dial-failure rechecks of the same group.
    static let recheckSpacing: Duration = .seconds(10)

    private let runtime: OSAllocatedUnfairLock<[String: GroupRuntime]>
    /// Health-check groups a dial failure asked to re-probe early, and when
    /// each was last forced (`recheckSpacing`).
    private let rechecks = OSAllocatedUnfairLock(
        initialState: (pending: Set<String>(), lastForced: [String: ContinuousClock.Instant]())
    )

    public init(nodes: [OutboundNode], groups: [PolicyGroup]) {
        var nodesByID: [String: OutboundNode] = [:]
        for node in nodes {
            nodesByID[node.id] = node
        }
        var groupsByName: [String: PolicyGroup] = [:]
        var order: [String] = []
        var runtime: [String: GroupRuntime] = [:]
        for group in groups {
            if groupsByName.updateValue(group, forKey: group.name) == nil {
                order.append(group.name)
            }
            runtime[group.name] = GroupRuntime(
                selectedNodeID: group.selectedNodeID,
                latencies: [:],
                rrIndex: 0
            )
        }
        self.nodesByID = nodesByID
        self.groupsByName = groupsByName
        self.groups = order.compactMap { groupsByName[$0] }
        self.runtime = OSAllocatedUnfairLock(initialState: runtime)
    }

    public func node(id: String) -> OutboundNode? {
        nodesByID[id]
    }

    public func group(named name: String) -> PolicyGroup? {
        groupsByName[name]
    }

    /// Resolved leaf of a policy group after walking nested `select` members.
    public enum LeafPolicy: Sendable, Equatable {
        case node(OutboundNode)
        case direct
        case reject
    }

    /// Currently chosen **leaf** node in `groupName` (select / urlTest).
    /// Nested groups (e.g. Google → Proxies → HK01) are walked; DIRECT/REJECT
    /// members yield `nil`.
    public func selectedNode(inGroup groupName: String) -> OutboundNode? {
        if case .node(let node) = selectedLeaf(inGroup: groupName) { return node }
        return nil
    }

    /// Group members that resolve without a node or group: DIRECT and the
    /// REJECT variants (`resolveLeaf` / `resolveChain`).
    public static func isBuiltinMember(_ name: String) -> Bool {
        switch name.uppercased() {
        case "DIRECT", "REJECT", "REJECT-DROP": true
        default: false
        }
    }

    /// Like `selectedNode`, but preserves built-in DIRECT / REJECT leaves.
    public func selectedLeaf(inGroup groupName: String) -> LeafPolicy? {
        var visited = Set<String>()
        return resolveLeaf(name: groupName, visited: &visited)
    }

    private func resolveLeaf(name: String, visited: inout Set<String>) -> LeafPolicy? {
        switch name.uppercased() {
        case "DIRECT":
            return .direct
        case "REJECT", "REJECT-DROP":
            return .reject
        default:
            break
        }
        if let node = nodesByID[name] { return .node(node) }
        guard let group = groupsByName[name] else { return nil }
        guard visited.insert(name).inserted else { return nil }
        guard let next = pickNodeID(in: group, target: Endpoint(domain: group.name, port: 0), advance: false) else { return nil }
        return resolveLeaf(name: next, visited: &visited)
    }

    /// The route `selectedLeaf` follows, exit first (`FlowRoute.chain`):
    /// `["DIRECT", "🎯Direct"]`, `["JP 03", "Proxies", "AI"]`.
    public func selectedChain(inGroup groupName: String) -> [String] {
        var visited = Set<String>()
        return resolveChain(name: groupName, visited: &visited)
    }

    private func resolveChain(name: String, visited: inout Set<String>) -> [String] {
        switch name.uppercased() {
        case "DIRECT":
            return [FlowRoute.direct]
        case "REJECT", "REJECT-DROP":
            return [name.uppercased()]
        default:
            break
        }
        // Same lookup order as `resolveLeaf`: a node name ends the chain.
        guard nodesByID[name] == nil,
              let group = groupsByName[name],
              visited.insert(name).inserted,
              let next = pickNodeID(in: group, target: Endpoint(domain: group.name, port: 0), advance: false)
        else { return [name] }
        return resolveChain(name: next, visited: &visited) + [name]
    }

    public func select(nodeID: String, inGroup groupName: String) throws {
        guard let group = groupsByName[groupName] else {
            throw NodeError.unknownGroup(groupName)
        }
        guard group.nodeIDs.contains(nodeID) else {
            throw NodeError.unknownNode(nodeID)
        }
        runtime.withLock { state in
            state[groupName, default: GroupRuntime(selectedNodeID: nil, latencies: [:], rrIndex: 0)]
                .selectedNodeID = nodeID
        }
    }

    /// Overlay persisted Policies selections (nested groups and DIRECT allowed).
    public func applySelections(_ map: [String: String]) {
        for (groupName, member) in map {
            try? select(nodeID: member, inGroup: groupName)
        }
    }

    /// Currently chosen member id (node, nested group, or DIRECT) in `groupName`.
    /// Display-only: never advances load-balance state.
    public func selectedMemberID(inGroup groupName: String) -> String? {
        guard let group = groupsByName[groupName] else { return nil }
        return pickNodeID(in: group, target: Endpoint(domain: group.name, port: 0), advance: false)
    }

    /// Member each url-test / fallback group routes through right now, for
    /// hosts that show it (load-balance picks per destination, so it is
    /// left out).
    public func autoSelections() -> [String: String] {
        var result: [String: String] = [:]
        for group in groupsByName.values where group.mode == .urlTest || group.mode == .fallback {
            if let member = selectedMemberID(inGroup: group.name) {
                result[group.name] = member
            }
        }
        return result
    }

    /// Records a probe RTT used by `.urlTest` groups. A successful probe
    /// also clears an earlier dial failure.
    public func recordLatency(_ latency: Duration, nodeID: String, inGroup groupName: String) {
        runtime.withLock { state in
            state[groupName, default: GroupRuntime(selectedNodeID: nil, latencies: [:], rrIndex: 0)]
                .latencies[nodeID] = latency
            state[groupName]?.failedAt[nodeID] = nil
        }
    }

    public func clearLatency(nodeID: String, inGroup groupName: String) {
        runtime.withLock { state in
            state[groupName]?.latencies[nodeID] = nil
        }
    }

    /// A node failed to open a flow: it is taken out of every
    /// health-checked group that lists it (its latency is dropped) until a
    /// probe succeeds or `failureTTL` passes, and those groups are queued
    /// for an early re-probe. Nested groups and built-ins are not marked:
    /// their own nodes report themselves, and probes never test a group.
    public func reportDialFailure(member: String, inGroup groupName: String) {
        guard let node = nodesByID[member] else { return }
        // A `type: direct` node failing says nothing about it; the target was down.
        if case .direct = node.protocolConfig { return }
        let now = ContinuousClock.now
        let affected = runtime.withLock { state -> Set<String> in
            var affected: Set<String> = []
            for group in groupsByName.values where group.usesHealthCheck && group.nodeIDs.contains(member) {
                state[group.name]?.latencies[member] = nil
                state[group.name]?.failedAt[member] = now
                affected.insert(group.name)
            }
            return affected
        }
        guard !affected.isEmpty else { return }
        rechecks.withLock { $0.pending.formUnion(affected) }
    }

    /// The node answered but the target did not: SOCKS5 "network / host
    /// unreachable, refused, TTL expired", or an HTTP proxy's 502 / 503 / 504.
    static func isTargetFailure(_ error: any Error) -> Bool {
        switch error as? ProxyHandshakeError {
        case .socksRequestFailed(let reply)?:
            return (3...6).contains(reply)
        case .httpStatus(let code)?:
            return [502, 503, 504].contains(code)
        default:
            return false
        }
    }

    /// Groups to re-probe now because a dial failed, at most once per
    /// `recheckSpacing` each. The url-test loop drains this every tick.
    public func takePendingRechecks() -> Set<String> {
        let now = ContinuousClock.now
        return rechecks.withLock { state in
            var ready: Set<String> = []
            for name in state.pending {
                if let last = state.lastForced[name], now - last < Self.recheckSpacing { continue }
                ready.insert(name)
                state.lastForced[name] = now
            }
            state.pending.subtract(ready)
            return ready
        }
    }

    /// Builds an unopened connection to `target` through the group's selected node.
    /// Members may be nodes, built-in policies (`DIRECT` / `REJECT`), or other
    /// policy groups (nested like Clash).
    public func connection(
        forGroup groupName: String,
        target: Endpoint,
        command: VLESSCommand = .tcp
    ) throws -> any OutboundConnection {
        try resolveConnection(name: groupName, target: target, command: command, visited: [])
    }

    private func resolveConnection(
        name: String,
        target: Endpoint,
        command: VLESSCommand,
        visited: Set<String>
    ) throws -> any OutboundConnection {
        switch name.uppercased() {
        case "DIRECT":
            return DirectOutboundConnection(endpoint: target)
        case "REJECT", "REJECT-DROP":
            throw NodeError.rejected(name)
        default:
            break
        }
        if let node = nodesByID[name] {
            return try NodeFactory.makeConnection(from: node, to: target, command: command)
        }
        guard let group = groupsByName[name] else {
            throw NodeError.unknownGroup(name)
        }
        guard !visited.contains(name) else {
            throw NodeError.emptyGroup(name)
        }
        let members = orderedMembers(in: group, target: target)
        guard !members.isEmpty else {
            throw NodeError.emptyGroup(name)
        }
        let nextVisited = visited.union([name])
        // Clash `select` is sticky (no per-flow failover). url-test / fallback
        // / load-balance still wrap extra members so a dead dial can retry.
        let makers: [(String, () throws -> any OutboundConnection)] = members.map { member in
            (member, { [self] in
                try resolveConnection(name: member, target: target, command: command, visited: nextVisited)
            })
        }
        return FailoverGroupConnection(target: target, groupName: name, makers: makers) { [weak self] member, error in
            guard !Self.isTargetFailure(error) else { return }
            self?.reportDialFailure(member: member, inGroup: name)
        }
    }

    /// Selected / first member first, then other members with a **distinct**
    /// server:port (display-only aliases that clone the same endpoint are skipped).
    private func orderedMembers(in group: PolicyGroup, target: Endpoint) -> [String] {
        guard let picked = pickNodeID(in: group, target: target) else { return [] }
        if group.mode == .select { return [picked] }
        var seen: Set<String> = []
        var result: [String] = []
        for id in [picked] + group.nodeIDs.filter({ $0 != picked }) {
            let key: String
            if let node = nodesByID[id], let endpoint = node.probeEndpoint {
                key = endpoint.description
            } else {
                key = "name:\(id)"
            }
            if seen.contains(key) { continue }
            seen.insert(key)
            result.append(id)
            if result.count >= 8 { break }
        }
        return result
    }

    public func healthCheckGroups() -> [PolicyGroup] {
        groupsByName.values.filter(\.usesHealthCheck).sorted { $0.name < $1.name }
    }

    /// Probe jobs keyed by `(nodeID, testURL)` so two groups sharing a node
    /// and URL only dial once.
    func urlTestProbeTargets(
        groupNames: Set<String>? = nil
    ) -> [(nodeID: String, url: URL, members: [(group: String, nodeID: String)])] {
        var order: [String] = []
        var byKey: [String: (nodeID: String, url: URL, members: [(group: String, nodeID: String)])] = [:]
        for group in healthCheckGroups() {
            if let groupNames, !groupNames.contains(group.name) { continue }
            guard let url = URL(string: group.testURL), url.host != nil else { continue }
            for nodeID in group.nodeIDs {
                guard nodesByID[nodeID] != nil else { continue }
                let key = "\(nodeID)|\(group.testURL)"
                if byKey[key] == nil {
                    order.append(key)
                    byKey[key] = (nodeID: nodeID, url: url, members: [])
                }
                byKey[key]?.members.append((group.name, nodeID))
            }
        }
        return order.compactMap { byKey[$0] }
    }

    /// HTTP(S) url-test through each member (Clash `url` / `interval`).
    public func probeURLTestGroups(
        groupNames: Set<String>? = nil,
        maxConcurrent: Int = 6
    ) async {
        let targets = urlTestProbeTargets(groupNames: groupNames)
        guard !targets.isEmpty else { return }

        await withTaskGroup(of: (Int, Duration?).self) { group in
            var next = 0
            var inFlight = 0
            func enqueue() {
                while inFlight < maxConcurrent, !Task.isCancelled, next < targets.count {
                    let index = next
                    next += 1
                    inFlight += 1
                    group.addTask {
                        guard let node = self.nodesByID[targets[index].nodeID] else {
                            return (index, nil)
                        }
                        let latency = await URLTestProber.probe(node: node, url: targets[index].url)
                        return (index, latency)
                    }
                }
            }
            enqueue()
            for await (index, latency) in group {
                inFlight -= 1
                for member in targets[index].members {
                    if let latency {
                        recordLatency(latency, nodeID: member.nodeID, inGroup: member.group)
                    } else {
                        clearLatency(nodeID: member.nodeID, inGroup: member.group)
                    }
                }
                enqueue()
            }
        }
    }

    private func pickNodeID(in group: PolicyGroup, target: Endpoint, advance: Bool = true) -> String? {
        let snapshot = runtime.withLock { $0[group.name] }
        let now = ContinuousClock.now
        switch group.mode {
        case .select:
            if let selected = snapshot?.selectedNodeID, group.nodeIDs.contains(selected) {
                return selected
            }
            return group.nodeIDs.first
        case .urlTest:
            return pickURLTest(group: group, snapshot: snapshot, now: now)
        case .fallback:
            let latencies = snapshot?.latencies ?? [:]
            let failed = { (member: String) in snapshot?.hasFailed(member, now: now) == true }
            // Before the first probe lands, take members in order; after it,
            // a node counts only once probed alive. Nested groups and
            // built-ins are never probed and count unless they just failed.
            if latencies.isEmpty {
                return group.nodeIDs.first { !failed($0) } ?? group.nodeIDs.first
            }
            return group.nodeIDs.first { member in
                !failed(member) && (nodesByID[member] == nil || latencies[member] != nil)
            } ?? group.nodeIDs.first
        case .loadBalance:
            return pickLoadBalance(group: group, snapshot: snapshot, target: target, advance: advance, now: now)
        }
    }

    private func pickURLTest(group: PolicyGroup, snapshot: GroupRuntime?, now: ContinuousClock.Instant) -> String? {
        let latencies = snapshot?.latencies ?? [:]
        let ranked = group.nodeIDs.compactMap { id -> (String, Duration)? in
            guard let latency = latencies[id], snapshot?.hasFailed(id, now: now) != true else { return nil }
            return (id, latency)
        }
        guard let best = ranked.min(by: { $0.1 < $1.1 }) else {
            return group.nodeIDs.first { snapshot?.hasFailed($0, now: now) != true } ?? group.nodeIDs.first
        }
        if let current = snapshot?.selectedNodeID,
           group.nodeIDs.contains(current),
           let currentRTT = latencies[current],
           currentRTT <= best.1 + group.tolerance {
            return current
        }
        runtime.withLock { $0[group.name]?.selectedNodeID = best.0 }
        return best.0
    }

    private func pickLoadBalance(
        group: PolicyGroup,
        snapshot: GroupRuntime?,
        target: Endpoint,
        advance: Bool,
        now: ContinuousClock.Instant
    ) -> String? {
        let latencies = snapshot?.latencies ?? [:]
        let notFailed = group.nodeIDs.filter { snapshot?.hasFailed($0, now: now) != true }
        let alive = notFailed.filter { latencies[$0] != nil }
        let pool = !alive.isEmpty ? alive : (!notFailed.isEmpty ? notFailed : group.nodeIDs)
        guard !pool.isEmpty else { return nil }
        switch group.loadBalanceStrategy {
        case .roundRobin:
            let index = runtime.withLock { state -> Int in
                let current = state[group.name] ?? GroupRuntime(
                    selectedNodeID: nil,
                    latencies: [:],
                    rrIndex: 0
                )
                let slot = Int(current.rrIndex % UInt64(pool.count))
                if advance {
                    var next = current
                    next.rrIndex += 1
                    state[group.name] = next
                }
                return slot
            }
            return pool[index]
        case .consistentHashing:
            // Display calls pass the group name as `target`; show the first
            // live member instead of hashing a placeholder.
            guard advance else { return pool.first }
            let hash = Self.fnv(target.host.description)
            return pool[Int(hash % UInt64(pool.count))]
        }
    }

    private static func fnv(_ string: String) -> UInt64 {
        var hash: UInt64 = 14695981039346656037
        for byte in string.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 1099511628211
        }
        return hash
    }
}

extension OutboundNode {
    /// Server used for url-test TCP probes. `direct` nodes are skipped.
    public var probeEndpoint: Endpoint? {
        switch protocolConfig {
        case .shadowsocks(let server, _, _, _):
            return server
        case .vless(let server, _, _, _, _, _, _, _, _):
            return server
        case .trojan(let server, _, _, _, _):
            return server
        case .anytls(let server, _, _, _, _):
            return server
        case .vmess(let server, _, _, _, _), .http(let server, _, _, _), .socks5(let server, _, _, _),
             .shadowsocksR(let server, _, _):
            return server
        case .direct:
            return nil
        }
    }
}
