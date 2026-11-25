import Foundation
import os
import PrizmXProtocols

/// Per-label byte counts (cumulative since tunnel start).
public struct TrafficByteCount: Sendable, Hashable, Codable, Equatable {
    public var up: UInt64
    public var down: UInt64

    public init(up: UInt64 = 0, down: UInt64 = 0) {
        self.up = up
        self.down = down
    }

    public static func + (lhs: TrafficByteCount, rhs: TrafficByteCount) -> TrafficByteCount {
        TrafficByteCount(up: lhs.up &+ rhs.up, down: lhs.down &+ rhs.down)
    }
}

/// One 1-second throughput sample captured inside the tunnel/engine process.
public struct RateSample: Sendable, Hashable, Codable, Equatable {
    public var timestamp: Date
    public var uploadBytesPerSecond: Double
    public var downloadBytesPerSecond: Double

    public init(
        timestamp: Date,
        uploadBytesPerSecond: Double,
        downloadBytesPerSecond: Double
    ) {
        self.timestamp = timestamp
        self.uploadBytesPerSecond = uploadBytesPerSecond
        self.downloadBytesPerSecond = downloadBytesPerSecond
    }
}

/// Throughput snapshot exchanged over tunnel IPC.
public struct TrafficSnapshot: Sendable, Hashable, Codable, Equatable {
    public var uploadBytesPerSecond: Double
    public var downloadBytesPerSecond: Double
    public var uplinkBytes: UInt64
    public var downlinkBytes: UInt64
    public var activeConnections: Int
    /// Live TCP splices. `activeConnections` is TCP + UDP.
    public var tcpConnections: Int
    /// Live UDP sessions (TUN 4-tuple table).
    public var udpConnections: Int
    /// Bytes that went DIRECT (proxy = uplink/downlink minus these).
    public var directUplinkBytes: UInt64
    public var directDownlinkBytes: UInt64
    /// Direct / Proxy directional bytes split by transport (TCP vs UDP).
    public var directTCPUplinkBytes: UInt64
    public var directTCPDownlinkBytes: UInt64
    public var directUDPUplinkBytes: UInt64
    public var directUDPDownlinkBytes: UInt64
    public var proxyTCPUplinkBytes: UInt64
    public var proxyTCPDownlinkBytes: UInt64
    public var proxyUDPUplinkBytes: UInt64
    public var proxyUDPDownlinkBytes: UInt64
    /// Cumulative bytes per rule policy (`FlowRoute.policy`, proxied traffic
    /// only: direct is in the direct counters) / domain, capped to the top
    /// entries so the 1s IPC poll stays small.
    public var policyBytes: [String: TrafficByteCount]
    public var domainBytes: [String: TrafficByteCount]
    /// Cumulative bytes per app accounting key (bundle ID or process name).
    public var appBytes: [String: TrafficByteCount]
    /// Display name for each app key (process name).
    public var appNames: [String: String]
    /// Open TCP splices, newest first. Bounded per engine; when there are more
    /// open splices than this list holds, it has fewer rows than `tcpConnections`.
    public var activeFlows: [FlowRecord]
    /// Most recently closed TCP splices. A window per poll, not the history:
    /// the app accumulates Inspector rows itself (`FlowHistory`).
    public var recentFlows: [FlowRecord]
    /// Per-key TCP / UDP totals for ranking bars.
    public var appTCPBytes: [String: UInt64]
    public var appUDPBytes: [String: UInt64]
    public var domainTCPBytes: [String: UInt64]
    public var domainUDPBytes: [String: UInt64]
    public var policyTCPBytes: [String: UInt64]
    public var policyUDPBytes: [String: UInt64]
    /// Per-policy directional TCP / UDP bytes (for per-group Traffic cards).
    public var policyTCPTraffic: [String: TrafficByteCount]
    public var policyUDPTraffic: [String: TrafficByteCount]
    /// Cumulative bytes per exit (`FlowRoute.exit`: `DIRECT` or a node),
    /// direct included.
    public var exitBytes: [String: TrafficByteCount]
    public var exitTCPBytes: [String: UInt64]
    public var exitUDPBytes: [String: UInt64]
    /// Member each url-test / fallback group currently routes through, as
    /// the engine decided it (the app does not probe and cannot know).
    public var groupSelections: [String: String]
    /// Rolling 60-second throughput samples retained inside the engine so
    /// newly launched or resumed UI surfaces immediately render real history.
    public var rateHistory: [RateSample]

    public init(
        uploadBytesPerSecond: Double = 0,
        downloadBytesPerSecond: Double = 0,
        uplinkBytes: UInt64 = 0,
        downlinkBytes: UInt64 = 0,
        activeConnections: Int = 0,
        tcpConnections: Int = 0,
        udpConnections: Int = 0,
        directUplinkBytes: UInt64 = 0,
        directDownlinkBytes: UInt64 = 0,
        directTCPUplinkBytes: UInt64 = 0,
        directTCPDownlinkBytes: UInt64 = 0,
        directUDPUplinkBytes: UInt64 = 0,
        directUDPDownlinkBytes: UInt64 = 0,
        proxyTCPUplinkBytes: UInt64 = 0,
        proxyTCPDownlinkBytes: UInt64 = 0,
        proxyUDPUplinkBytes: UInt64 = 0,
        proxyUDPDownlinkBytes: UInt64 = 0,
        policyBytes: [String: TrafficByteCount] = [:],
        domainBytes: [String: TrafficByteCount] = [:],
        appBytes: [String: TrafficByteCount] = [:],
        appNames: [String: String] = [:],
        activeFlows: [FlowRecord] = [],
        recentFlows: [FlowRecord] = [],
        appTCPBytes: [String: UInt64] = [:],
        appUDPBytes: [String: UInt64] = [:],
        domainTCPBytes: [String: UInt64] = [:],
        domainUDPBytes: [String: UInt64] = [:],
        policyTCPBytes: [String: UInt64] = [:],
        policyUDPBytes: [String: UInt64] = [:],
        policyTCPTraffic: [String: TrafficByteCount] = [:],
        policyUDPTraffic: [String: TrafficByteCount] = [:],
        exitBytes: [String: TrafficByteCount] = [:],
        exitTCPBytes: [String: UInt64] = [:],
        exitUDPBytes: [String: UInt64] = [:],
        groupSelections: [String: String] = [:],
        rateHistory: [RateSample] = []
    ) {
        self.uploadBytesPerSecond = uploadBytesPerSecond
        self.downloadBytesPerSecond = downloadBytesPerSecond
        self.uplinkBytes = uplinkBytes
        self.downlinkBytes = downlinkBytes
        self.activeConnections = activeConnections
        self.tcpConnections = tcpConnections
        self.udpConnections = udpConnections
        self.directUplinkBytes = directUplinkBytes
        self.directDownlinkBytes = directDownlinkBytes
        self.directTCPUplinkBytes = directTCPUplinkBytes
        self.directTCPDownlinkBytes = directTCPDownlinkBytes
        self.directUDPUplinkBytes = directUDPUplinkBytes
        self.directUDPDownlinkBytes = directUDPDownlinkBytes
        self.proxyTCPUplinkBytes = proxyTCPUplinkBytes
        self.proxyTCPDownlinkBytes = proxyTCPDownlinkBytes
        self.proxyUDPUplinkBytes = proxyUDPUplinkBytes
        self.proxyUDPDownlinkBytes = proxyUDPDownlinkBytes
        self.policyBytes = policyBytes
        self.domainBytes = domainBytes
        self.appBytes = appBytes
        self.appNames = appNames
        self.activeFlows = activeFlows
        self.recentFlows = recentFlows
        self.appTCPBytes = appTCPBytes
        self.appUDPBytes = appUDPBytes
        self.domainTCPBytes = domainTCPBytes
        self.domainUDPBytes = domainUDPBytes
        self.policyTCPBytes = policyTCPBytes
        self.policyUDPBytes = policyUDPBytes
        self.policyTCPTraffic = policyTCPTraffic
        self.policyUDPTraffic = policyUDPTraffic
        self.exitBytes = exitBytes
        self.exitTCPBytes = exitTCPBytes
        self.exitUDPBytes = exitUDPBytes
        self.groupSelections = groupSelections
        self.rateHistory = rateHistory
    }

    public static let zero = TrafficSnapshot()

    /// Combine tunnel IPC counters with the in-app mixed-port engine.
    /// The two paths are disjoint (FakeIP TUN vs HTTP/SOCKS listener).
    /// Flow lists are concatenated, not cut: each side is already bounded by
    /// its own counter, and a cut here would drop closes the app never sees.
    public func merging(_ other: TrafficSnapshot) -> TrafficSnapshot {
        func mergeMap(
            _ lhs: [String: TrafficByteCount],
            _ rhs: [String: TrafficByteCount]
        ) -> [String: TrafficByteCount] {
            var merged = lhs
            for (key, value) in rhs {
                merged[key] = (merged[key] ?? TrafficByteCount()) + value
            }
            return merged
        }
        func mergeCount(
            _ lhs: [String: UInt64],
            _ rhs: [String: UInt64]
        ) -> [String: UInt64] {
            var merged = lhs
            for (key, value) in rhs {
                merged[key, default: 0] &+= value
            }
            return merged
        }
        var names = appNames
        for (key, name) in other.appNames where names[key] == nil {
            names[key] = name
        }
        return TrafficSnapshot(
            uploadBytesPerSecond: uploadBytesPerSecond + other.uploadBytesPerSecond,
            downloadBytesPerSecond: downloadBytesPerSecond + other.downloadBytesPerSecond,
            uplinkBytes: uplinkBytes &+ other.uplinkBytes,
            downlinkBytes: downlinkBytes &+ other.downlinkBytes,
            activeConnections: activeConnections + other.activeConnections,
            tcpConnections: tcpConnections + other.tcpConnections,
            udpConnections: udpConnections + other.udpConnections,
            directUplinkBytes: directUplinkBytes &+ other.directUplinkBytes,
            directDownlinkBytes: directDownlinkBytes &+ other.directDownlinkBytes,
            directTCPUplinkBytes: directTCPUplinkBytes &+ other.directTCPUplinkBytes,
            directTCPDownlinkBytes: directTCPDownlinkBytes &+ other.directTCPDownlinkBytes,
            directUDPUplinkBytes: directUDPUplinkBytes &+ other.directUDPUplinkBytes,
            directUDPDownlinkBytes: directUDPDownlinkBytes &+ other.directUDPDownlinkBytes,
            proxyTCPUplinkBytes: proxyTCPUplinkBytes &+ other.proxyTCPUplinkBytes,
            proxyTCPDownlinkBytes: proxyTCPDownlinkBytes &+ other.proxyTCPDownlinkBytes,
            proxyUDPUplinkBytes: proxyUDPUplinkBytes &+ other.proxyUDPUplinkBytes,
            proxyUDPDownlinkBytes: proxyUDPDownlinkBytes &+ other.proxyUDPDownlinkBytes,
            policyBytes: mergeMap(policyBytes, other.policyBytes),
            domainBytes: mergeMap(domainBytes, other.domainBytes),
            appBytes: mergeMap(appBytes, other.appBytes),
            appNames: names,
            activeFlows: (activeFlows + other.activeFlows)
                .sorted { $0.startedAt > $1.startedAt },
            recentFlows: (recentFlows + other.recentFlows)
                .sorted { $0.startedAt > $1.startedAt },
            appTCPBytes: mergeCount(appTCPBytes, other.appTCPBytes),
            appUDPBytes: mergeCount(appUDPBytes, other.appUDPBytes),
            domainTCPBytes: mergeCount(domainTCPBytes, other.domainTCPBytes),
            domainUDPBytes: mergeCount(domainUDPBytes, other.domainUDPBytes),
            policyTCPBytes: mergeCount(policyTCPBytes, other.policyTCPBytes),
            policyUDPBytes: mergeCount(policyUDPBytes, other.policyUDPBytes),
            policyTCPTraffic: mergeMap(policyTCPTraffic, other.policyTCPTraffic),
            policyUDPTraffic: mergeMap(policyUDPTraffic, other.policyUDPTraffic),
            exitBytes: mergeMap(exitBytes, other.exitBytes),
            exitTCPBytes: mergeCount(exitTCPBytes, other.exitTCPBytes),
            exitUDPBytes: mergeCount(exitUDPBytes, other.exitUDPBytes),
            // Both engines probe the same groups; this side's (the tunnel's) wins.
            groupSelections: other.groupSelections.merging(groupSelections) { _, mine in mine },
            rateHistory: Self.mergeRateHistory(rateHistory, other.rateHistory)
        )
    }

    private static func mergeRateHistory(
        _ primary: [RateSample],
        _ secondary: [RateSample]
    ) -> [RateSample] {
        if primary.isEmpty { return secondary }
        if secondary.isEmpty { return primary }
        let count = max(primary.count, secondary.count)
        let primaryOffset = count - primary.count
        let secondaryOffset = count - secondary.count
        var merged: [RateSample] = []
        merged.reserveCapacity(count)
        for idx in 0..<count {
            let p = idx >= primaryOffset ? primary[idx - primaryOffset] : nil
            let s = idx >= secondaryOffset ? secondary[idx - secondaryOffset] : nil
            let timestamp = p?.timestamp ?? s?.timestamp ?? Date()
            merged.append(RateSample(
                timestamp: timestamp,
                uploadBytesPerSecond: (p?.uploadBytesPerSecond ?? 0) + (s?.uploadBytesPerSecond ?? 0),
                downloadBytesPerSecond: (p?.downloadBytesPerSecond ?? 0) + (s?.downloadBytesPerSecond ?? 0)
            ))
        }
        return Array(merged.suffix(60))
    }

    enum CodingKeys: String, CodingKey {
        case uploadBytesPerSecond, downloadBytesPerSecond
        case uplinkBytes, downlinkBytes, activeConnections
        case tcpConnections, udpConnections
        case directUplinkBytes, directDownlinkBytes
        case directTCPUplinkBytes, directTCPDownlinkBytes
        case directUDPUplinkBytes, directUDPDownlinkBytes
        case proxyTCPUplinkBytes, proxyTCPDownlinkBytes
        case proxyUDPUplinkBytes, proxyUDPDownlinkBytes
        case policyBytes, domainBytes, appBytes, appNames
        case activeFlows, recentFlows
        case appTCPBytes, appUDPBytes, domainTCPBytes, domainUDPBytes
        case policyTCPBytes, policyUDPBytes
        case policyTCPTraffic, policyUDPTraffic
        case exitBytes, exitTCPBytes, exitUDPBytes
        case groupSelections, rateHistory
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        uploadBytesPerSecond = try container.decode(Double.self, forKey: .uploadBytesPerSecond)
        downloadBytesPerSecond = try container.decode(Double.self, forKey: .downloadBytesPerSecond)
        uplinkBytes = try container.decode(UInt64.self, forKey: .uplinkBytes)
        downlinkBytes = try container.decode(UInt64.self, forKey: .downlinkBytes)
        activeConnections = try container.decode(Int.self, forKey: .activeConnections)
        udpConnections = try container.decodeIfPresent(Int.self, forKey: .udpConnections) ?? 0
        // Older Packet Tunnel dumps only had `activeConnections` (TCP). Treat
        // a missing TCP key as that total so Home does not show 0/0.
        if let tcp = try container.decodeIfPresent(Int.self, forKey: .tcpConnections) {
            tcpConnections = tcp
        } else {
            tcpConnections = max(0, activeConnections - udpConnections)
        }
        directUplinkBytes = try container.decode(UInt64.self, forKey: .directUplinkBytes)
        directDownlinkBytes = try container.decode(UInt64.self, forKey: .directDownlinkBytes)
        directTCPUplinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .directTCPUplinkBytes) ?? 0
        directTCPDownlinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .directTCPDownlinkBytes) ?? 0
        directUDPUplinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .directUDPUplinkBytes) ?? 0
        directUDPDownlinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .directUDPDownlinkBytes) ?? 0
        proxyTCPUplinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .proxyTCPUplinkBytes) ?? 0
        proxyTCPDownlinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .proxyTCPDownlinkBytes) ?? 0
        proxyUDPUplinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .proxyUDPUplinkBytes) ?? 0
        proxyUDPDownlinkBytes = try container.decodeIfPresent(UInt64.self, forKey: .proxyUDPDownlinkBytes) ?? 0
        policyBytes = try container.decodeIfPresent([String: TrafficByteCount].self, forKey: .policyBytes) ?? [:]
        domainBytes = try container.decodeIfPresent([String: TrafficByteCount].self, forKey: .domainBytes) ?? [:]
        appBytes = try container.decodeIfPresent([String: TrafficByteCount].self, forKey: .appBytes) ?? [:]
        appNames = try container.decodeIfPresent([String: String].self, forKey: .appNames) ?? [:]
        activeFlows = try container.decodeIfPresent([FlowRecord].self, forKey: .activeFlows) ?? []
        recentFlows = try container.decodeIfPresent([FlowRecord].self, forKey: .recentFlows) ?? []
        appTCPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .appTCPBytes) ?? [:]
        appUDPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .appUDPBytes) ?? [:]
        domainTCPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .domainTCPBytes) ?? [:]
        domainUDPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .domainUDPBytes) ?? [:]
        policyTCPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .policyTCPBytes) ?? [:]
        policyUDPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .policyUDPBytes) ?? [:]
        policyTCPTraffic = try container.decodeIfPresent([String: TrafficByteCount].self, forKey: .policyTCPTraffic) ?? [:]
        policyUDPTraffic = try container.decodeIfPresent([String: TrafficByteCount].self, forKey: .policyUDPTraffic) ?? [:]
        exitBytes = try container.decodeIfPresent([String: TrafficByteCount].self, forKey: .exitBytes) ?? [:]
        exitTCPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .exitTCPBytes) ?? [:]
        exitUDPBytes = try container.decodeIfPresent([String: UInt64].self, forKey: .exitUDPBytes) ?? [:]
        groupSelections = try container.decodeIfPresent([String: String].self, forKey: .groupSelections) ?? [:]
        rateHistory = try container.decodeIfPresent([RateSample].self, forKey: .rateHistory) ?? []
    }
}

/// One TCP splice for Inspector (open or closed).
public struct FlowRecord: Sendable, Hashable, Codable, Equatable, Identifiable {
    public var id: UUID
    public var startedAt: Date
    public var endpoint: Endpoint
    public var route: FlowRoute
    public var uplinkBytes: UInt64
    public var downlinkBytes: UInt64
    public var milliseconds: Int
    public var clientEnd: String
    public var remoteEnd: String
    public var closed: Bool
    public var rule: String
    public var attribution: FlowAttribution?
    /// Session number for Inspector (Surge-style ID). Optional so older snapshots decode.
    public var serial: UInt64?
    /// Remote socket of the inbound connection (mixed-port client). Optional
    /// so older tunnel snapshots still decode.
    public var sourceHost: String?
    /// Outbound dial / handshake duration in milliseconds (`outbound.open()`).
    public var handshakeMilliseconds: Int?
    /// Rule matching duration in microseconds (`resolveAndDispatch`).
    public var ruleMatchMicroseconds: Int?
    /// Resolved destination or dialed IP address, when known.
    public var remoteAddress: String?
    /// Physical egress interface name (e.g. `"en0"`, `"pdp_ip0"`).
    public var interfaceName: String?
    /// Negotiated TLS version and cipher suite (e.g. `"TLS 1.3 TLS_AES_128_GCM_SHA256"`).
    public var tlsInfo: String?
    /// Session reuse count for multiplexed protocols (e.g. AnyTLS stream index > 1).
    public var reuseCount: Int?
    /// Protocol name for reused sessions (e.g. `"AnyTLS"`).
    public var reuseProtocol: String?

    public init(
        id: UUID = UUID(),
        startedAt: Date = Date(),
        endpoint: Endpoint,
        route: FlowRoute,
        uplinkBytes: UInt64 = 0,
        downlinkBytes: UInt64 = 0,
        milliseconds: Int = 0,
        clientEnd: String = "",
        remoteEnd: String = "",
        closed: Bool = true,
        rule: String = "",
        attribution: FlowAttribution? = nil,
        serial: UInt64? = nil,
        sourceHost: String? = nil,
        handshakeMilliseconds: Int? = nil,
        ruleMatchMicroseconds: Int? = nil,
        remoteAddress: String? = nil,
        interfaceName: String? = nil,
        tlsInfo: String? = nil,
        reuseCount: Int? = nil,
        reuseProtocol: String? = nil
    ) {
        self.id = id
        self.startedAt = startedAt
        self.endpoint = endpoint
        self.route = route
        self.uplinkBytes = uplinkBytes
        self.downlinkBytes = downlinkBytes
        self.milliseconds = milliseconds
        self.clientEnd = clientEnd
        self.remoteEnd = remoteEnd
        self.closed = closed
        self.rule = rule
        self.attribution = attribution
        self.serial = serial
        self.sourceHost = sourceHost
        self.handshakeMilliseconds = handshakeMilliseconds
        self.ruleMatchMicroseconds = ruleMatchMicroseconds
        self.remoteAddress = remoteAddress
        self.interfaceName = interfaceName
        self.tlsInfo = tlsInfo
        self.reuseCount = reuseCount
        self.reuseProtocol = reuseProtocol
    }
}

/// Process-wide counters owned by `Engine`. TUN splice records here; the
/// Packet Tunnel snapshots it for the app.
public final class TrafficCounter: Sendable {
    private struct State {
        var uplinkBytes: UInt64 = 0
        var downlinkBytes: UInt64 = 0
        var active: Int = 0
        var udpActive: Int = 0
        var sampleAt: ContinuousClock.Instant = .now
        var sampleUp: UInt64 = 0
        var sampleDown: UInt64 = 0
        var recent: [FlowRecord] = []
        var open: [UUID: FlowRecord] = [:]
        var directUp: UInt64 = 0
        var directDown: UInt64 = 0
        var directTCPUp: UInt64 = 0
        var directTCPDown: UInt64 = 0
        var directUDPUp: UInt64 = 0
        var directUDPDown: UInt64 = 0
        var proxyTCPUp: UInt64 = 0
        var proxyTCPDown: UInt64 = 0
        var proxyUDPUp: UInt64 = 0
        var proxyUDPDown: UInt64 = 0
        var policy: [String: TrafficByteCount] = [:]
        var domains: [String: TrafficByteCount] = [:]
        var apps: [String: TrafficByteCount] = [:]
        var appNames: [String: String] = [:]
        var appTCP: [String: UInt64] = [:]
        var appUDP: [String: UInt64] = [:]
        var domainTCP: [String: UInt64] = [:]
        var domainUDP: [String: UInt64] = [:]
        var policyTCP: [String: UInt64] = [:]
        var policyUDP: [String: UInt64] = [:]
        var policyTCPTraffic: [String: TrafficByteCount] = [:]
        var policyUDPTraffic: [String: TrafficByteCount] = [:]
        var exits: [String: TrafficByteCount] = [:]
        var exitTCP: [String: UInt64] = [:]
        var exitUDP: [String: UInt64] = [:]
        var nextSerial: UInt64 = 0
        var rateHistory: [RateSample] = []
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    /// Closed splices per snapshot. The app keeps the Inspector history, so
    /// this only has to cover the closes between two 1s polls.
    private let recentCap = 64
    /// Open splices per snapshot (newest first).
    private let activeFlowCap = 256
    /// Distinct domains kept for ranking; the map is cumulative so a hard cap
    /// keeps long sessions bounded (top entries survive — they keep growing).
    private let domainCap = 1024
    /// IPC payload bound per snapshot for the ranking maps.
    private let snapshotMapCap = 32
    /// Rolling 1-second samples retained in the engine process.
    private let rateHistoryCap = 60

    public init() {}

    public func flowDidOpen() {
        lock.withLock { $0.active += 1 }
    }

    public func flowDidBegin(_ record: FlowRecord) {
        lock.withLock { state in
            state.active += 1
            var record = record
            if record.serial == nil {
                state.nextSerial += 1
                record.serial = state.nextSerial
            }
            state.open[record.id] = record
        }
    }

    public func addFlowBytes(id: UUID, up: UInt64, down: UInt64) {
        lock.withLock { state in
            guard var record = state.open[id] else { return }
            record.uplinkBytes &+= up
            record.downlinkBytes &+= down
            state.open[id] = record
        }
    }

    /// Datagram / splice bytes with the route of the pipe they crossed. The
    /// exit decides direct or proxied (a rule on a group that selects DIRECT
    /// is direct); proxied bytes rank under the rule's policy, and every
    /// byte ranks under its exit.
    public func addBytes(
        up: UInt64,
        down: UInt64,
        route: FlowRoute,
        app: FlowAttribution? = nil,
        transport: FlowTransport? = nil,
        domain: String? = nil
    ) {
        let added = up &+ down
        lock.withLock { state in
            state.uplinkBytes &+= up
            state.downlinkBytes &+= down
            if route.isDirect {
                state.directUp &+= up
                state.directDown &+= down
                switch transport {
                case .tcp:
                    state.directTCPUp &+= up
                    state.directTCPDown &+= down
                case .udp:
                    state.directUDPUp &+= up
                    state.directUDPDown &+= down
                case nil:
                    break
                }
            } else {
                switch transport {
                case .tcp:
                    state.proxyTCPUp &+= up
                    state.proxyTCPDown &+= down
                    var p = state.policyTCPTraffic[route.policy] ?? TrafficByteCount()
                    p.up &+= up
                    p.down &+= down
                    state.policyTCPTraffic[route.policy] = p
                case .udp:
                    state.proxyUDPUp &+= up
                    state.proxyUDPDown &+= down
                    var p = state.policyUDPTraffic[route.policy] ?? TrafficByteCount()
                    p.up &+= up
                    p.down &+= down
                    state.policyUDPTraffic[route.policy] = p
                case nil:
                    break
                }
                var count = state.policy[route.policy] ?? TrafficByteCount()
                count.up &+= up
                count.down &+= down
                state.policy[route.policy] = count
                Self.addProtocol(added, transport: transport, tcp: &state.policyTCP, udp: &state.policyUDP, key: route.policy)
            }
            var exit = state.exits[route.exit] ?? TrafficByteCount()
            exit.up &+= up
            exit.down &+= down
            state.exits[route.exit] = exit
            Self.addProtocol(added, transport: transport, tcp: &state.exitTCP, udp: &state.exitUDP, key: route.exit)
            if let app {
                Self.addApp(app, up: up, down: down, transport: transport, to: &state)
            }
            if let domain, !domain.isEmpty {
                Self.addProtocol(
                    added,
                    transport: transport,
                    tcp: &state.domainTCP,
                    udp: &state.domainUDP,
                    key: domain,
                    cap: domainCap
                )
            }
        }
    }

    /// Late attribution (`FlowAttributing.attributeLate`) of a TCP flow that
    /// began without one, open or already closed. The bytes it has moved so
    /// far are credited to the app; later ones arrive with `addBytes`.
    public func flowDidAttribute(id: UUID, _ attribution: FlowAttribution) {
        lock.withLock { state in
            let record: FlowRecord
            if var open = state.open[id], open.attribution == nil {
                open.attribution = attribution
                state.open[id] = open
                record = open
            } else if let index = state.recent.lastIndex(where: { $0.id == id }),
                      state.recent[index].attribution == nil {
                state.recent[index].attribution = attribution
                record = state.recent[index]
            } else {
                return
            }
            Self.addApp(
                attribution,
                up: record.uplinkBytes,
                down: record.downlinkBytes,
                transport: .tcp,
                to: &state
            )
        }
    }

    public func udpDidOpen() {
        lock.withLock { $0.udpActive += 1 }
    }

    public func udpDidClose() {
        lock.withLock { state in
            state.udpActive = max(0, state.udpActive - 1)
        }
    }

    public func flowDidClose(_ record: FlowRecord) {
        lock.withLock { state in
            state.active = max(0, state.active - 1)
            let open = state.open[record.id]
            state.open[record.id] = nil
            var closed = record
            closed.closed = true
            if closed.serial == nil {
                closed.serial = open?.serial
            }
            // Keep a late attribution that landed after the relay built this record.
            if closed.attribution == nil {
                closed.attribution = open?.attribution
            }
            if closed.serial == nil {
                state.nextSerial += 1
                closed.serial = state.nextSerial
            }
            state.recent.append(closed)
            if state.recent.count > recentCap {
                state.recent.removeFirst(state.recent.count - recentCap)
            }
            if case .domain(let domain) = record.endpoint.host,
               state.domains[domain] != nil || state.domains.count < domainCap {
                var count = state.domains[domain] ?? TrafficByteCount()
                count.up &+= record.uplinkBytes
                count.down &+= record.downlinkBytes
                state.domains[domain] = count
                let added = record.uplinkBytes &+ record.downlinkBytes
                Self.addProtocol(
                    added,
                    transport: .tcp,
                    tcp: &state.domainTCP,
                    udp: &state.domainUDP,
                    key: domain,
                    cap: domainCap
                )
            }
        }
    }

    /// Records one 1-second throughput sample into `rateHistory` without
    /// copying flow lists or sorting ranking maps. Keeps Packet Tunnel
    /// background wakeups near zero while preserving a full 60s waveform.
    public func sampleRate() {
        lock.withLock { state in
            _ = recordRateSampleLocked(&state)
        }
    }

    private func recordRateSampleLocked(_ state: inout State) -> (upRate: Double, downRate: Double) {
        let now = ContinuousClock.now
        let elapsed = now - state.sampleAt
        let seconds = max(durationSeconds(elapsed), 0.001)
        let upRate = Double(state.uplinkBytes &- state.sampleUp) / seconds
        let downRate = Double(state.downlinkBytes &- state.sampleDown) / seconds
        state.sampleAt = now
        state.sampleUp = state.uplinkBytes
        state.sampleDown = state.downlinkBytes
        state.rateHistory.append(RateSample(
            timestamp: Date(),
            uploadBytesPerSecond: upRate,
            downloadBytesPerSecond: downRate
        ))
        if state.rateHistory.count > rateHistoryCap {
            state.rateHistory.removeFirst(state.rateHistory.count - rateHistoryCap)
        }
        return (upRate, downRate)
    }

    public func snapshot(recordSample: Bool = true) -> TrafficSnapshot {
        lock.withLock { state in
            let upRate: Double
            let downRate: Double
            if recordSample || state.rateHistory.isEmpty {
                (upRate, downRate) = recordRateSampleLocked(&state)
            } else if let latest = state.rateHistory.last {
                upRate = latest.uploadBytesPerSecond
                downRate = latest.downloadBytesPerSecond
            } else {
                upRate = 0
                downRate = 0
            }
            let topApps = Self.top(state.apps, cap: snapshotMapCap)
            let topDomains = Self.top(state.domains, cap: snapshotMapCap)
            let topPolicies = Self.top(state.policy, cap: snapshotMapCap)
            let topExits = Self.top(state.exits, cap: snapshotMapCap)
            return TrafficSnapshot(
                uploadBytesPerSecond: upRate,
                downloadBytesPerSecond: downRate,
                uplinkBytes: state.uplinkBytes,
                downlinkBytes: state.downlinkBytes,
                activeConnections: state.active + state.udpActive,
                tcpConnections: state.active,
                udpConnections: state.udpActive,
                directUplinkBytes: state.directUp,
                directDownlinkBytes: state.directDown,
                directTCPUplinkBytes: state.directTCPUp,
                directTCPDownlinkBytes: state.directTCPDown,
                directUDPUplinkBytes: state.directUDPUp,
                directUDPDownlinkBytes: state.directUDPDown,
                proxyTCPUplinkBytes: state.proxyTCPUp,
                proxyTCPDownlinkBytes: state.proxyTCPDown,
                proxyUDPUplinkBytes: state.proxyUDPUp,
                proxyUDPDownlinkBytes: state.proxyUDPDown,
                policyBytes: topPolicies,
                domainBytes: topDomains,
                appBytes: topApps,
                appNames: state.appNames.filter { topApps[$0.key] != nil },
                activeFlows: Array(state.open.values.sorted { $0.startedAt > $1.startedAt }.prefix(activeFlowCap)),
                recentFlows: Array(state.recent.reversed()),
                appTCPBytes: Self.slice(state.appTCP, keys: Set(topApps.keys)),
                appUDPBytes: Self.slice(state.appUDP, keys: Set(topApps.keys)),
                domainTCPBytes: Self.slice(state.domainTCP, keys: Set(topDomains.keys)),
                domainUDPBytes: Self.slice(state.domainUDP, keys: Set(topDomains.keys)),
                policyTCPBytes: Self.slice(state.policyTCP, keys: Set(topPolicies.keys)),
                policyUDPBytes: Self.slice(state.policyUDP, keys: Set(topPolicies.keys)),
                policyTCPTraffic: Self.slice(state.policyTCPTraffic, keys: Set(topPolicies.keys)),
                policyUDPTraffic: Self.slice(state.policyUDPTraffic, keys: Set(topPolicies.keys)),
                exitBytes: topExits,
                exitTCPBytes: Self.slice(state.exitTCP, keys: Set(topExits.keys)),
                exitUDPBytes: Self.slice(state.exitUDP, keys: Set(topExits.keys)),
                rateHistory: state.rateHistory
            )
        }
    }

    private static func addApp(
        _ app: FlowAttribution,
        up: UInt64,
        down: UInt64,
        transport: FlowTransport?,
        to state: inout State
    ) {
        let key = app.accountingKey
        var count = state.apps[key] ?? TrafficByteCount()
        count.up &+= up
        count.down &+= down
        state.apps[key] = count
        if state.appNames[key] == nil {
            state.appNames[key] = app.processName
        }
        addProtocol(up &+ down, transport: transport, tcp: &state.appTCP, udp: &state.appUDP, key: key)
    }

    private static func addProtocol(
        _ bytes: UInt64,
        transport: FlowTransport?,
        tcp: inout [String: UInt64],
        udp: inout [String: UInt64],
        key: String,
        cap: Int = .max
    ) {
        guard bytes > 0, let transport else { return }
        switch transport {
        case .tcp:
            // Bounded like `domains`: a new key only enters below `cap`.
            guard tcp[key] != nil || tcp.count < cap else { return }
            tcp[key, default: 0] &+= bytes
        case .udp:
            guard udp[key] != nil || udp.count < cap else { return }
            udp[key, default: 0] &+= bytes
        }
    }

    private static func slice<V>(_ map: [String: V], keys: Set<String>) -> [String: V] {
        map.filter { keys.contains($0.key) }
    }

    private static func top(
        _ map: [String: TrafficByteCount],
        cap: Int
    ) -> [String: TrafficByteCount] {
        guard map.count > cap else { return map }
        let keys = map.sorted { $0.value.up &+ $0.value.down > $1.value.up &+ $1.value.down }
            .prefix(cap)
            .map(\.key)
        return map.filter { keys.contains($0.key) }
    }

    public func recentFlows() -> [FlowRecord] {
        lock.withLock { $0.recent }
    }

    public func clearRecent() {
        lock.withLock { $0.recent = [] }
    }
}

private func durationSeconds(_ duration: Duration) -> Double {
    let parts = duration.components
    return Double(parts.seconds) + Double(parts.attoseconds) / 1e18
}
