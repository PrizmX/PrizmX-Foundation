import Foundation
import Testing
import PrizmXCore
import PrizmXProtocols

@Test func trafficCounterRetainsRolling60SecondRateHistoryAndMerges() {
    let counter = TrafficCounter()
    for i in 0..<70 {
        counter.addBytes(up: UInt64(i + 1) * 10, down: UInt64(i + 1) * 20, route: FlowRoute(["Proxies"]))
        _ = counter.snapshot()
    }
    let snapshot = counter.snapshot()
    #expect(snapshot.rateHistory.count == 60)
    #expect(snapshot.rateHistory.last?.uploadBytesPerSecond ?? 0 >= 0)

    let a = TrafficSnapshot(rateHistory: [
        RateSample(timestamp: Date(timeIntervalSince1970: 10), uploadBytesPerSecond: 100, downloadBytesPerSecond: 200),
        RateSample(timestamp: Date(timeIntervalSince1970: 11), uploadBytesPerSecond: 300, downloadBytesPerSecond: 400),
    ])
    let b = TrafficSnapshot(rateHistory: [
        RateSample(timestamp: Date(timeIntervalSince1970: 11), uploadBytesPerSecond: 50, downloadBytesPerSecond: 60),
    ])
    let merged = a.merging(b)
    #expect(merged.rateHistory.count == 2)
    #expect(merged.rateHistory[0].uploadBytesPerSecond == 100)
    #expect(merged.rateHistory[1].uploadBytesPerSecond == 350)
    #expect(merged.rateHistory[1].downloadBytesPerSecond == 460)
}

@Test func trafficCounterSplitsDirectAndPolicy() {
    let counter = TrafficCounter()
    counter.addBytes(up: 100, down: 900, route: FlowRoute([FlowRoute.direct]))
    counter.addBytes(up: 50, down: 450, route: FlowRoute(["Proxies"]))
    counter.addBytes(up: 25, down: 75, route: FlowRoute(["proxy"]))

    let snapshot = counter.snapshot()
    #expect(snapshot.uplinkBytes == 175)
    #expect(snapshot.downlinkBytes == 1425)
    #expect(snapshot.directUplinkBytes == 100)
    #expect(snapshot.directDownlinkBytes == 900)
    #expect(snapshot.policyBytes["Proxies"] == TrafficByteCount(up: 50, down: 450))
    #expect(snapshot.policyBytes["proxy"] == TrafficByteCount(up: 25, down: 75))
    #expect(snapshot.policyBytes["direct"] == nil)
}

@Test func trafficCounterRanksDomainsFromClosedFlows() {
    let counter = TrafficCounter()
    let endpoint = Endpoint(host: .domain("github.com"), port: 443)
    counter.flowDidOpen()
    counter.flowDidClose(FlowRecord(
        endpoint: endpoint,
        route: FlowRoute(["Proxies"]),
        uplinkBytes: 1_000,
        downlinkBytes: 9_000,
        milliseconds: 42,
        clientEnd: "eof",
        remoteEnd: "eof"
    ))
    // IP-literal endpoints never enter domain ranking.
    counter.flowDidOpen()
    counter.flowDidClose(FlowRecord(
        endpoint: Endpoint(host: .ipv4(IPv4Address(1, 1, 1, 1)), port: 443),
        route: FlowRoute(["Proxies"]),
        uplinkBytes: 5,
        downlinkBytes: 5,
        milliseconds: 1,
        clientEnd: "eof",
        remoteEnd: "eof"
    ))

    let snapshot = counter.snapshot()
    #expect(snapshot.domainBytes == ["github.com": TrafficByteCount(up: 1_000, down: 9_000)])
    #expect(snapshot.activeConnections == 0)
    #expect(snapshot.recentFlows.count == 2)
    #expect(snapshot.activeFlows.isEmpty)
}

@Test func trafficCounterRanksApps() {
    let counter = TrafficCounter()
    let safari = FlowAttribution(
        pid: 1,
        processName: "Safari",
        bundleID: "com.apple.Safari"
    )
    counter.addBytes(up: 10, down: 90, route: FlowRoute(["Proxies"]), app: safari)
    counter.addBytes(up: 5, down: 5, route: FlowRoute([FlowRoute.direct]), app: safari)
    let snapshot = counter.snapshot()
    #expect(snapshot.appBytes["com.apple.Safari"] == TrafficByteCount(up: 15, down: 95))
    #expect(snapshot.appNames["com.apple.Safari"] == "Safari")
}

@Test func trafficCounterTracksOpenAndClearsRecent() {
    let counter = TrafficCounter()
    let open = FlowRecord(
        endpoint: Endpoint(domain: "example.com", port: 443),
        route: FlowRoute(["Proxies"]),
        closed: false
    )
    counter.flowDidBegin(open)
    counter.addFlowBytes(id: open.id, up: 10, down: 20)
    var snapshot = counter.snapshot()
    #expect(snapshot.activeFlows.count == 1)
    #expect(snapshot.activeFlows[0].uplinkBytes == 10)
    #expect(snapshot.activeFlows[0].serial == 1)
    #expect(snapshot.activeConnections == 1)
    #expect(snapshot.tcpConnections == 1)
    #expect(snapshot.udpConnections == 0)

    counter.flowDidClose(
        FlowRecord(
            id: open.id,
            startedAt: open.startedAt,
            endpoint: open.endpoint,
            route: FlowRoute(["Proxies"]),
            uplinkBytes: 10,
            downlinkBytes: 20,
            milliseconds: 5,
            clientEnd: "eof",
            remoteEnd: "eof"
        )
    )
    snapshot = counter.snapshot()
    #expect(snapshot.activeFlows.isEmpty)
    #expect(snapshot.recentFlows.count == 1)
    counter.clearRecent()
    #expect(counter.snapshot().recentFlows.isEmpty)
}

@Test func trafficSnapshotMergesTunnelAndMixedPort() {
    let tunnel = TrafficSnapshot(
        uploadBytesPerSecond: 10,
        downloadBytesPerSecond: 20,
        uplinkBytes: 100,
        downlinkBytes: 200,
        activeConnections: 1,
        tcpConnections: 1,
        directUplinkBytes: 5,
        policyBytes: ["Proxies": TrafficByteCount(up: 100, down: 200)],
        activeFlows: [
            FlowRecord(endpoint: Endpoint(domain: "a.example", port: 443), route: FlowRoute(["Proxies"]))
        ]
    )
    let mixed = TrafficSnapshot(
        uploadBytesPerSecond: 3,
        downloadBytesPerSecond: 7,
        uplinkBytes: 30,
        downlinkBytes: 70,
        activeConnections: 2,
        tcpConnections: 2,
        directUplinkBytes: 1,
        policyBytes: ["Proxies": TrafficByteCount(up: 10, down: 20)],
        activeFlows: [
            FlowRecord(endpoint: Endpoint(domain: "b.example", port: 443), route: FlowRoute(["Proxies"]))
        ]
    )
    let merged = tunnel.merging(mixed)
    #expect(merged.uploadBytesPerSecond == 13)
    #expect(merged.downloadBytesPerSecond == 27)
    #expect(merged.uplinkBytes == 130)
    #expect(merged.downlinkBytes == 270)
    #expect(merged.activeConnections == 3)
    #expect(merged.tcpConnections == 3)
    #expect(merged.udpConnections == 0)
    #expect(merged.directUplinkBytes == 6)
    #expect(merged.policyBytes["Proxies"] == TrafficByteCount(up: 110, down: 220))
    #expect(merged.activeFlows.count == 2)
}

@Test func trafficCounterBoundsFlowWindowsPerSnapshot() {
    let counter = TrafficCounter()
    let base = Date()
    let flows = (0..<300).map { index in
        FlowRecord(
            startedAt: base.addingTimeInterval(Double(index)),
            endpoint: Endpoint(domain: "host-\(index).example", port: 443),
            route: FlowRoute(["Proxies"]),
            closed: false
        )
    }
    flows.forEach(counter.flowDidBegin)
    var snapshot = counter.snapshot()
    // Newest-started open splices; the cut shows as fewer rows than TCP.
    #expect(snapshot.activeFlows.count == 256)
    #expect(snapshot.tcpConnections == 300)
    #expect(snapshot.activeFlows.first?.id == flows.last?.id)

    flows.prefix(100).forEach(counter.flowDidClose)
    snapshot = counter.snapshot()
    #expect(snapshot.activeFlows.count == 200)
    #expect(snapshot.tcpConnections == 200)
    // Newest-closed first.
    #expect(snapshot.recentFlows.count == 64)
    #expect(snapshot.recentFlows.first?.id == flows[99].id)
}

@Test func trafficSnapshotMergeKeepsEveryFlow() {
    func closed(_ count: Int) -> [FlowRecord] {
        (0..<count).map { _ in
            FlowRecord(endpoint: Endpoint(domain: "example.com", port: 443), route: FlowRoute(["Proxies"]))
        }
    }
    let tunnel = TrafficSnapshot(recentFlows: closed(64))
    let mixed = TrafficSnapshot(recentFlows: closed(64))
    #expect(tunnel.merging(mixed).recentFlows.count == 128)
}

@Test func trafficSnapshotDecodesLegacyActiveConnectionsAsTCP() throws {
    let json = Data("""
        {"uploadBytesPerSecond":0,"downloadBytesPerSecond":0,"uplinkBytes":0,"downlinkBytes":0,"activeConnections":39,"directUplinkBytes":0,"directDownlinkBytes":0}
        """.utf8)
    let snapshot = try JSONDecoder().decode(TrafficSnapshot.self, from: json)
    #expect(snapshot.tcpConnections == 39)
    #expect(snapshot.udpConnections == 0)
}

@Test func trafficCounterTracksUDPSessions() {
    let counter = TrafficCounter()
    counter.udpDidOpen()
    counter.udpDidOpen()
    var snapshot = counter.snapshot()
    #expect(snapshot.udpConnections == 2)
    #expect(snapshot.tcpConnections == 0)
    #expect(snapshot.activeConnections == 2)
    counter.udpDidClose()
    snapshot = counter.snapshot()
    #expect(snapshot.udpConnections == 1)
    #expect(snapshot.activeConnections == 1)
}

@Test func trafficCounterSplitsDirectAndProxyByTCPAndUDP() {
    let counter = TrafficCounter()
    counter.addBytes(up: 10, down: 90, route: FlowRoute([FlowRoute.direct]), transport: .tcp)
    counter.addBytes(up: 5, down: 15, route: FlowRoute([FlowRoute.direct]), transport: .udp)
    counter.addBytes(up: 20, down: 180, route: FlowRoute(["HK-01", "Proxies"]), transport: .tcp)
    counter.addBytes(up: 8, down: 32, route: FlowRoute(["HK-01", "Proxies"]), transport: .udp)

    let snapshot = counter.snapshot()
    #expect(snapshot.directTCPUplinkBytes == 10)
    #expect(snapshot.directTCPDownlinkBytes == 90)
    #expect(snapshot.directUDPUplinkBytes == 5)
    #expect(snapshot.directUDPDownlinkBytes == 15)
    #expect(snapshot.proxyTCPUplinkBytes == 20)
    #expect(snapshot.proxyTCPDownlinkBytes == 180)
    #expect(snapshot.proxyUDPUplinkBytes == 8)
    #expect(snapshot.proxyUDPDownlinkBytes == 32)
    #expect(snapshot.policyTCPTraffic["Proxies"] == TrafficByteCount(up: 20, down: 180))
    #expect(snapshot.policyUDPTraffic["Proxies"] == TrafficByteCount(up: 8, down: 32))

    let merged = snapshot.merging(snapshot)
    #expect(merged.directTCPUplinkBytes == 20)
    #expect(merged.directTCPDownlinkBytes == 180)
    #expect(merged.directUDPUplinkBytes == 10)
    #expect(merged.directUDPDownlinkBytes == 30)
    #expect(merged.proxyTCPUplinkBytes == 40)
    #expect(merged.proxyTCPDownlinkBytes == 360)
    #expect(merged.proxyUDPUplinkBytes == 16)
    #expect(merged.proxyUDPDownlinkBytes == 64)
    #expect(merged.policyTCPTraffic["Proxies"] == TrafficByteCount(up: 40, down: 360))
    #expect(merged.policyUDPTraffic["Proxies"] == TrafficByteCount(up: 16, down: 64))
}
