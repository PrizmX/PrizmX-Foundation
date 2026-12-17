import Foundation
import os
import PrizmXCore
import PrizmXProtocols
import PrizmXRules
import SwiftTCP

public struct TUNStreamError: Error, Sendable, Equatable {
    public static let closed = TUNStreamError()
}

/// Bidirectional byte stream for one SwiftTCP TCP flow.
/// Conforms to `InboundStream` so `EngineTCPRelay` splices it.
public final class TUNTCPStream: InboundStream, @unchecked Sendable {
    public let endpoint: Endpoint
    public var clientAddress: String { flow.src.description }
    public var clientPort: UInt16 { flow.srcPort }
    public var isTunnelInbound: Bool { true }
    public var socketRemote: (address: String, port: UInt16)? { (flow.dst.description, flow.dstPort) }
    let flow: FlowKey
    private let byteStream: any TCPByteStream
    private let lock = NSLock()
    private var buffer = Data()
    private var waiter: CheckedContinuation<Data?, Error>?
    private var closed = false
    /// Ended without the app's FIN: reads fail instead of reaching EOF.
    private var reset = false
    private var finSent = false

    init(endpoint: Endpoint, flow: FlowKey, byteStream: any TCPByteStream) {
        self.endpoint = endpoint
        self.flow = flow
        self.byteStream = byteStream
    }

    /// The buffered bytes, then nil after the app's FIN, or
    /// `TUNStreamError.closed` once the flow was reset.
    public func read() async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            takeForRead(continuation)
        }
    }

    public func write(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        var offset = 0
        while offset < data.count {
            let slice = data.subdata(in: offset..<data.count)
            let written = await byteStream.send(flow: flow, data: slice)
            if written <= 0 {
                throw TUNStreamError.closed
            }
            offset += written
        }
    }

    /// Full close: ends local reads and sends FIN (once).
    public func close() async {
        finish()
        await sendFIN()
    }

    /// Half-close: FIN toward the app; its remaining upload is still read.
    public var supportsHalfClose: Bool { true }

    /// True once the flow was reset before delivering any buffered data.
    public var isAborted: Bool {
        lock.withLock { reset && buffer.isEmpty }
    }

    public func closeWrite() async {
        await sendFIN()
    }

    private func sendFIN() async {
        let first = lock.withLock {
            defer { finSent = true }
            return !finSent
        }
        guard first else { return }
        await byteStream.close(flow: flow)
    }

    func ingest(_ data: Data) {
        lock.lock()
        if let waiter {
            self.waiter = nil
            lock.unlock()
            waiter.resume(returning: data)
            creditAppReceive(data.count)
            return
        }
        buffer.append(data)
        lock.unlock()
    }

    func finish() {
        lock.lock()
        closed = true
        let waiter = self.waiter
        self.waiter = nil
        lock.unlock()
        waiter?.resume(returning: nil)
    }

    /// The flow is gone before the app's FIN (a RST either way, a timeout, a
    /// network reset): once the buffered bytes are read, reads fail, so the
    /// relay drops the outbound instead of half-closing it and lingering.
    func abort() {
        lock.lock()
        if !closed { reset = true }
        closed = true
        let waiter = self.waiter
        self.waiter = nil
        lock.unlock()
        waiter?.resume(throwing: TUNStreamError.closed)
    }

    private func takeForRead(_ continuation: CheckedContinuation<Data?, Error>) {
        lock.lock()
        if !buffer.isEmpty {
            let data = buffer
            buffer.removeAll(keepingCapacity: true)
            lock.unlock()
            creditAppReceive(data.count)
            continuation.resume(returning: data)
            return
        }
        if closed {
            let reset = self.reset
            lock.unlock()
            if reset {
                continuation.resume(throwing: TUNStreamError.closed)
            } else {
                continuation.resume(returning: nil)
            }
            return
        }
        waiter = continuation
        lock.unlock()
    }

    private func creditAppReceive(_ bytes: Int) {
        guard bytes > 0 else { return }
        let flow = self.flow
        let stream = byteStream
        Task {
            await stream.creditAppReceive(flow: flow, bytes: bytes)
        }
    }
}

/// Reassembled UDP datagram from the TUN (destination is the original remote).
public struct TUNUDPDatagram: Sendable {
    public let destination: Endpoint
    public let source: Endpoint
    public let payload: Data
    /// Original client→server flow; replies are sent back on it directly, so
    /// no reply-key lookup (which cannot distinguish same-port destinations)
    /// is involved.
    let flow: FlowKey
}

/// Swift façade over SwiftTCP. FakeIP DNS is intercepted here; everything else
/// is demuxed by `SwiftStack` (TCP / UDP / ICMP).
public actor TUNStack {
    public let fakeIP: FakeIPAllocator?
    private let mailbox: TUNMailbox
    private var fakeIPFilter: [String]
    private var dns: DNSClient?
    /// FakeDNS: filter → real; REJECT → NODATA; anything else (nil:
    /// undecided without a lookup) → FakeIP.
    private let dnsPolicy: (@Sendable (String) async -> Policy?)?
    /// Clash `dns.ipv6`: AAAA queries get FakeIPv6 answers.
    private let answersAAAA: Bool
    /// IPv6 that reaches the tunnel is relayed like IPv4 (TCP, UDP, DNS to
    /// any server). Off (Clash `ipv6: false`), it is refused: TCP gets a
    /// RST, anything else ICMPv6 unreachable.
    private var carriesIPv6: Bool
    /// TCP SYN/FIN hooks; nil on iOS.
    private var stack: SwiftStack?
    private var started = false
    private var pendingIngest: [Data] = []
    private var drainingIngest = false

    public init(
        fakeIP: FakeIPAllocator?,
        fakeIPFilter: [String] = [],
        dns: DNSClient? = nil,
        dnsPolicy: (@Sendable (String) async -> Policy?)? = nil,
        ipv6: Bool = false,
        carriesIPv6: Bool? = nil,
        onOutput: @escaping @Sendable ([Data]) -> Void
    ) {
        self.fakeIP = fakeIP
        self.fakeIPFilter = fakeIPFilter
        self.dns = dns
        self.dnsPolicy = dnsPolicy
        self.answersAAAA = ipv6
        // Without a say from the caller, IPv6 is carried exactly when it is
        // routed here for FakeIPv6 answers.
        self.carriesIPv6 = carriesIPv6 ?? ipv6
        self.mailbox = TUNMailbox(fakeIP: fakeIP, onOutput: onOutput)
    }

    /// A reloaded engine's filter, resolver and Clash `ipv6`. The FakeIP
    /// table and every open flow are kept.
    public func updateResolution(fakeIPFilter: [String], dns: DNSClient?, carriesIPv6: Bool? = nil) {
        self.fakeIPFilter = fakeIPFilter
        self.dns = dns
        if let carriesIPv6 { self.carriesIPv6 = carriesIPv6 }
    }

    public func start() {
        guard !started else { return }
        started = true
        // No absolute lifetime: a flow lasts as long as the app keeps it (an
        // SSH session, a long download). Idle, keepalive and close timers
        // still reap dead ones.
        let tcp = TCPStackConfig(
            loopCount: max(1, min(2, ProcessInfo.processInfo.activeProcessorCount)),
            receiveWindow: MemoryWatchdog.maxBufferPerSession,
            timers: TCPTimerConfig(maxLifetime: .zero),
            maxConnections: MemoryWatchdog.maxTCPSessions,
            sendBufferLimit: MemoryWatchdog.sendBufferLimit
        )
        let config = SwiftStackConfig(
            tcp: tcp,
            udpMaxLifetime: .zero,
            udpMaxSessions: MemoryWatchdog.maxUDPSessions
        )
        let swift = SwiftStack(
            config: config,
            sink: mailbox,
            streams: mailbox,
            datagrams: mailbox
        )
        mailbox.attach(byteStream: swift)
        stack = swift
    }

    public func stop() async {
        mailbox.finishAll()
        await stack?.shutdown()
        stack = nil
        started = false
    }

    /// Resets every open flow and keeps the stack: TCP flows get a RST
    /// toward the app, UDP sessions are dropped, and the relay closes the
    /// outbound of each. After a network change the outbounds sit on the
    /// old path; apps reconnect over the new one instead of waiting on them.
    @discardableResult
    public func resetFlows() async -> (tcp: Int, udp: Int) {
        await stack?.resetAllFlows() ?? (0, 0)
    }

    /// Async sequence of accepted TCP connections (already reassembled).
    public func tcpConnections() -> AsyncStream<TUNTCPStream> {
        let stream = AsyncStream.makeStream(of: TUNTCPStream.self)
        mailbox.setTCPContinuation(stream.continuation)
        return stream.stream
    }

    /// Async sequence of reassembled UDP datagrams (DNS :53 is intercepted earlier).
    /// Bounded: when the relay falls behind, the oldest datagrams are dropped.
    public func udpDatagrams() -> AsyncStream<TUNUDPDatagram> {
        let stream = AsyncStream.makeStream(
            of: TUNUDPDatagram.self,
            bufferingPolicy: .bufferingNewest(MemoryWatchdog.udpIngestBuffer)
        )
        mailbox.setUDPContinuation(stream.continuation)
        return stream.stream
    }

    /// Flows whose SwiftTCP UDP session ended (expired / evicted / closed).
    func setUDPSessionClosedHandler(_ handler: (@Sendable (FlowKey) -> Void)?) {
        mailbox.setUDPClosedHandler(handler)
    }

    /// Drops SwiftTCP's UDP session for `flow` (relay evicted its side).
    func closeUDPSession(flow: FlowKey) async {
        await stack?.closeDatagramSession(flow: flow)
    }

    /// ICMP port-unreachable so QUIC / HTTP3 fails immediately (TCP fallback).
    public func sendICMPPortUnreachable(
        client: IPv4Address,
        destination: IPv4Address,
        sourcePort: UInt16,
        destinationPort: UInt16
    ) {
        mailbox.write(
            bytes: ICMPReply.portUnreachable(
                client: client,
                destination: destination,
                sourcePort: sourcePort,
                destinationPort: destinationPort
            ),
            protocolFamily: AddressFamily.inet
        )
    }

    /// ICMPv6 port-unreachable for a dropped IPv6 UDP datagram.
    public func sendICMPv6PortUnreachable(
        client: IPv6Address,
        destination: IPv6Address,
        sourcePort: UInt16,
        destinationPort: UInt16
    ) {
        mailbox.write(
            bytes: ICMPReply.ipv6PortUnreachable(
                client: client,
                destination: destination,
                sourcePort: sourcePort,
                destinationPort: destinationPort
            ),
            protocolFamily: 30
        )
    }

    /// Send a UDP payload back toward the TUN client on the original flow.
    public func sendUDP(flow: FlowKey, payload: Data) async {
        guard !payload.isEmpty else { return }
        await stack?.sendDatagram(flow: flow, payload: payload)
    }

    /// Feed `packetFlow.readPackets` datagrams into SwiftTCP.
    public func input(packets: [Data]) async {
        if !started { start() }
        var forwarded: [Data] = []
        forwarded.reserveCapacity(packets.count)
        for packet in packets {
            if packet.first.map({ $0 >> 4 }) == 6 {
                if carriesIPv6 {
                    if await handleDNSIPv6IfNeeded(packet) { continue }
                    forwarded.append(packet)
                } else if let reply = ICMPReply.ipv6Refusal(original: packet) {
                    mailbox.write(bytes: reply, protocolFamily: 30)
                }
                continue
            }
            if await handleDNSIfNeeded(packet) { continue }
            forwarded.append(packet)
        }
        guard !forwarded.isEmpty else { return }
        pendingIngest.append(contentsOf: forwarded)
        if pendingIngest.count > 512 {
            pendingIngest.removeFirst(pendingIngest.count - 512)
        }
        // FakeDNS must not wait on the TCP engine. A stuck ingest used to
        // freeze the packet pump — no DNS, no proxy, no Direct answers.
        if !drainingIngest {
            drainingIngest = true
            Task { await self.drainIngest() }
        }
    }

    private func drainIngest() async {
        while true {
            let batch = pendingIngest
            pendingIngest.removeAll(keepingCapacity: true)
            if batch.isEmpty {
                drainingIngest = false
                return
            }
            await stack?.ingestBatch(batch)
        }
    }

    /// One intercepted DNS query: wire id/question plus the UDP 4-tuple to
    /// answer back on. `client` is the TUN-side source, `server` the FakeDNS.
    private struct DNSQuery: Sendable {
        var id: UInt16
        var question: DNSMessage.Question
        var client: Endpoint
        var server: Endpoint
        /// Wire query as received (forwarded verbatim for other types).
        var raw: Data

        var isIPv6: Bool {
            if case .ipv6 = server.host { return true }
            return false
        }
    }

    private func handleDNSIfNeeded(_ packet: Data) async -> Bool {
        guard let fakeIP, packet.count >= 28, packet[0] >> 4 == 4 else { return false }
        let ihl = Int(packet[0] & 0x0F) << 2
        guard packet[9] == 17, packet.count >= ihl + 8 else { return false }
        let destPort = UInt16(packet[ihl + 2]) << 8 | UInt16(packet[ihl + 3])
        guard destPort == 53 else { return false }
        let srcPort = UInt16(packet[ihl]) << 8 | UInt16(packet[ihl + 1])
        let payload = Data(packet[(ihl + 8)...])
        guard let parsed = DNSMessage.parseQuestion(payload) else { return false }
        let query = DNSQuery(
            id: parsed.id,
            question: parsed.question,
            client: Endpoint(
                host: .ipv4(IPv4Address(packet[12], packet[13], packet[14], packet[15])),
                port: srcPort
            ),
            server: Endpoint(
                host: .ipv4(IPv4Address(packet[16], packet[17], packet[18], packet[19])),
                port: destPort
            ),
            raw: payload
        )
        await answer(query: query, fakeIP: fakeIP)
        return true
    }

    /// Any IPv6 UDP :53, like IPv4: the FakeIPv6 resolver, or a server an
    /// app picked when the tunnel carries all IPv6.
    private func handleDNSIPv6IfNeeded(_ packet: Data) async -> Bool {
        guard let fakeIP, packet.count >= 48, packet[0] >> 4 == 6, packet[6] == 17 else {
            return false
        }
        let dest = ipv6(packet, at: 24)
        let destPort = UInt16(packet[42]) << 8 | UInt16(packet[43])
        guard destPort == 53 else { return false }
        let srcPort = UInt16(packet[40]) << 8 | UInt16(packet[41])
        let payload = Data(packet[48...])
        guard let parsed = DNSMessage.parseQuestion(payload) else { return false }
        let query = DNSQuery(
            id: parsed.id,
            question: parsed.question,
            client: Endpoint(host: .ipv6(ipv6(packet, at: 8)), port: srcPort),
            server: Endpoint(host: .ipv6(dest), port: destPort),
            raw: payload
        )
        await answer(query: query, fakeIP: fakeIP)
        return true
    }

    /// Surge-style FakeIP capture: filter / node hosts → real record (stay off
    /// TUN); REJECT → NODATA; PROXY and DIRECT → FakeIP so the flow enters
    /// TUN and is spliced in userspace. AAAA is NODATA unless `dns.ipv6` is on.
    private func answer(query: DNSQuery, fakeIP: FakeIPAllocator) async {
        let type = query.question.type
        let isA = type == 1
        let isAAAA = type == 28
        guard isA || isAAAA else {
            answerOther(query: query)
            return
        }
        let name = query.question.name
        // libc checks /etc/hosts before querying FakeDNS. A client that
        // queries us directly still needs the real record — FakeIP would
        // hide the hosts edit.
        if let mapping = dns?.hostsLookup(name) ?? SystemHosts.lookup(name), !mapping.isEmpty {
            if await policyFor(name) == .reject {
                writeDNSReply(DNSMessage.response(id: query.id, question: query.question), to: query)
                return
            }
            if isA, let address = mapping.ipv4.first {
                writeDNSReply(
                    DNSMessage.response(id: query.id, question: query.question, ipv4: address),
                    to: query
                )
                return
            }
            if isAAAA, let address = mapping.ipv6.first {
                writeDNSReply(
                    DNSMessage.response(id: query.id, question: query.question, ipv6: address),
                    to: query
                )
                return
            }
            writeDNSReply(DNSMessage.response(id: query.id, question: query.question), to: query)
            return
        }
        if FakeIPFilter.matches(name, patterns: fakeIPFilter), let dns {
            if isAAAA, !answersAAAA {
                writeDNSReply(DNSMessage.response(id: query.id, question: query.question), to: query)
                return
            }
            replyReal(domain: name, aaaa: isAAAA, query: query, dns: dns)
            return
        }
        if await policyFor(name) == .reject {
            writeDNSReply(DNSMessage.response(id: query.id, question: query.question), to: query)
            return
        }
        if isA {
            let address = fakeIP.allocate(domain: query.question.name)
            writeDNSReply(
                DNSMessage.response(id: query.id, question: query.question, ipv4: address),
                to: query
            )
            return
        }
        if answersAAAA {
            let address = fakeIP.allocateIPv6(domain: query.question.name)
            writeDNSReply(
                DNSMessage.response(id: query.id, question: query.question, ipv6: address),
                to: query
            )
            return
        }
        writeDNSReply(DNSMessage.response(id: query.id, question: query.question), to: query)
    }

    /// SRV / TXT / MX / PTR …: forwarded to the direct plane (like mihomo's
    /// fake-ip mode). FakeIP reverse lookups get a local NODATA, and so does
    /// everything when there is no DNS client. REJECT is enforced when the
    /// flow opens, not here.
    ///
    /// HTTPS / SVCB always get NODATA: a real record advertises `alpn=h3`
    /// (QUIC to the FakeIP, which TCP-only proxies black-hole) and carries
    /// real-address hints that bypass FakeIP.
    ///
    /// Never awaits on the packet path: a slow upstream would otherwise
    /// queue every FakeDNS answer behind it.
    private func answerOther(query: DNSQuery) {
        let local = DNSMessage.response(id: query.id, question: query.question)
        let type = query.question.type
        let name = query.question.name
        guard type != 64,
              type != 65,
              let dns,
              !DNSForwarder.isFakeIPReverseName(name),
              !DNSForwarder.isLocalOnlyReverseName(name) else {
            writeDNSReply(local, to: query)
            return
        }
        let mailbox = self.mailbox
        let settings = dns.settings
        Task {
            let answer = await DNSForwarder.forward(
                query.raw,
                question: query.question,
                settings: settings
            ) ?? local
            let reply = Self.encode(answer, to: query)
            mailbox.write(bytes: reply, protocolFamily: query.isIPv6 ? 30 : AddressFamily.inet)
        }
    }

    /// Only REJECT is decided at DNS time; filter names never reach this
    /// (`answer` handles them first), and DIRECT no longer needs DNS-time
    /// resolution — the rule runs again when the flow arrives.
    private func policyFor(_ name: String) async -> Policy? {
        guard let dnsPolicy else { return nil }
        return await dnsPolicy(name)
    }

    /// Upstream-resolves fake-ip-filter / node hosts off the packet path.
    private func replyReal(domain: String, aaaa: Bool, query: DNSQuery, dns: DNSClient) {
        let mailbox = self.mailbox
        Task {
            let answer = await Self.realAnswer(domain: domain, aaaa: aaaa, query: query, dns: dns)
            let reply = Self.encode(answer, to: query)
            mailbox.write(bytes: reply, protocolFamily: query.isIPv6 ? 30 : AddressFamily.inet)
        }
    }

    private static func realAnswer(
        domain: String,
        aaaa: Bool,
        query: DNSQuery,
        dns: DNSClient
    ) async -> Data {
        if aaaa {
            let addresses = (try? await dns.resolveAAAA(domain, role: .direct)) ?? []
            return DNSMessage.response(id: query.id, question: query.question, ipv6: addresses.first)
        }
        let addresses = (try? await dns.resolveAll(domain, role: .direct)) ?? []
        return DNSMessage.response(id: query.id, question: query.question, ipv4: addresses.first)
    }

    private func writeDNSReply(_ answer: Data, to query: DNSQuery) {
        let reply = Self.encode(answer, to: query)
        mailbox.write(bytes: reply, protocolFamily: query.isIPv6 ? 30 : AddressFamily.inet)
    }

    /// UDP reply from the FakeDNS server back to the client (v4 or v6).
    private static func encode(_ answer: Data, to query: DNSQuery) -> Data {
        let datagram = UDPDatagram(
            sourcePort: query.server.port,
            destinationPort: query.client.port,
            payload: answer
        )
        switch (query.server.host, query.client.host) {
        case (.ipv4(let server), .ipv4(let client)):
            return datagram.encode(source: server, destination: client)
        case (.ipv6(let server), .ipv6(let client)):
            return datagram.encode(source: server, destination: client)
        default:
            return Data()
        }
    }

    private func ipv6(_ packet: Data, at offset: Int) -> IPv6Address {
        func word(_ index: Int) -> UInt64 {
            var value: UInt64 = 0
            for byte in 0..<8 {
                value = (value << 8) | UInt64(packet[offset + index + byte])
            }
            return value
        }
        return IPv6Address(high: word(0), low: word(8))
    }
}
