import Foundation
import os
import PrizmXProtocols
import PrizmXRules

/// Byte stream accepted by `EngineTCPRelay.pipe`.
///
/// Packet Tunnel SwiftTCP stream (`TUNTCPStream`) and mixed-port
/// (`NWInboundStream`) both conform so splice logic stays in Core.
public protocol InboundStream: Sendable {
    var endpoint: Endpoint { get }
    /// Client (app) address/port of the original socket, when known.
    var clientAddress: String { get }
    var clientPort: UInt16 { get }
    /// True for Packet Tunnel flows (SwiftTCP). Their source address is the
    /// tunnel interface, not a remote LAN client, so they keep process
    /// attribution even though the address is not loopback.
    var isTunnelInbound: Bool { get }
    /// Mixed-port listen port. Process attribution looks up the socket to
    /// this port, not the ultimate destination port.
    var listenPort: UInt16? { get }
    /// The destination as the client's socket sees it (TUN: the original
    /// IP, FakeIP included). nil: attribution matches on `listenPort`.
    var socketRemote: (address: String, port: UInt16)? { get }
    func read() async throws -> Data?
    func write(_ data: Data) async throws
    func close() async
    /// Half-close: send end-of-stream to the client (TCP FIN) while `read`
    /// keeps delivering its remaining upload. Only called when
    /// `supportsHalfClose` is true.
    func closeWrite() async
    /// True when the inbound stream was already reset/aborted with no
    /// buffered client data left to relay.
    var isAborted: Bool { get }
    var supportsHalfClose: Bool { get }
}

extension InboundStream {
    public func closeWrite() async { await close() }
    public var isAborted: Bool { false }
    public var supportsHalfClose: Bool { false }
    public var clientAddress: String { "" }
    public var clientPort: UInt16 { 0 }
    public var isTunnelInbound: Bool { false }
    public var listenPort: UInt16? { nil }
    public var socketRemote: (address: String, port: UInt16)? { nil }
}

/// Splices an inbound TCP stream through `Engine.dispatch`, recording traffic
/// (`TrafficCounter`) and one `FlowRecord` per closed flow. Used by both the
/// Packet Tunnel (SwiftTCP) and mixed-port paths.
public enum EngineTCPRelay: Sendable {
    public static func pipe(stream: some InboundStream, engine: Engine) async {
        // A stream already aborted before relay starts (e.g. client RST or
        // wake resetFlows while queued) has no live socket to attribute and
        // no bytes to forward: skip dialing and do not pollute Inspector.
        if stream.isAborted {
            await stream.close()
            return
        }
        // Before sniffing: the client socket is surely still open now, while
        // a sniff can wait for its first bytes (or the budget) and a client
        // that gives up meanwhile leaves no socket to match.
        // Mixed-port LAN clients are remote sockets: their ephemeral port
        // says nothing about apps on this Mac. TUN flows match the client
        // socket by its wire destination; mixed-port ones by the listener.
        let attribution: FlowAttribution?
        let lookedUpAt = Date()
        let isLocalClient = stream.isTunnelInbound || Self.isLoopbackClient(stream.clientAddress)
        if isLocalClient {
            let remote = stream.socketRemote
            attribution = engine.flowAttributor?.attributeFresh(
                transport: .tcp,
                localAddress: stream.clientAddress,
                localPort: stream.clientPort,
                remoteAddress: remote?.address ?? "",
                remotePort: remote?.port ?? stream.listenPort ?? stream.endpoint.port
            )
        } else {
            attribution = nil
        }
        // With the default route in the tunnel, a dial of this process that
        // still went into it arrives here. Relaying it would dial again and
        // loop, so it is refused.
        if attribution == nil, stream.isTunnelInbound, TunnelEgress.isActive,
           let remote = stream.socketRemote,
           TunnelEgress.wasRefused(localPort: stream.clientPort, remoteAddress: remote.address, remotePort: remote.port)
               || engine.flowAttributor?.ownsSocket(
                   transport: .tcp,
                   localPort: stream.clientPort,
                   remoteAddress: remote.address,
                   remotePort: remote.port
               ) == true {
            TunnelEgress.noteLoop("PrizmX's own TCP to \(stream.endpoint) came in through the tunnel")
            await stream.close()
            return
        }
        if attribution == nil, stream.isTunnelInbound, let remote = stream.socketRemote {
            TunnelLog.write(
                .debug,
                "attribution miss tcp \(stream.clientAddress):\(stream.clientPort) -> \(remote.address):\(remote.port) (\(stream.endpoint))"
            )
        }
        // A mixed-port client the local table cannot see (a root / system
        // account process, from the app) gets a later lookup. Start it now so
        // the XPC read runs in parallel with sniffing / DNS / outbound open,
        // before a short-lived or failing flow closes its client socket.
        let lateResult = OSAllocatedUnfairLock<FlowAttribution?>(initialState: nil)
        let lateTask: Task<FlowAttribution?, Never>?
        if attribution == nil, isLocalClient, !stream.isTunnelInbound,
           stream.clientPort > 0, let listenPort = stream.listenPort,
           let attributor = engine.flowAttributor {
            let clientPort = stream.clientPort
            lateTask = Task {
                let resolved = await attributor.attributeLate(
                    transport: .tcp,
                    localPort: clientPort,
                    remotePort: listenPort,
                    since: lookedUpAt
                )
                if let resolved {
                    lateResult.withLock { $0 = resolved }
                }
                return resolved
            }
        } else {
            lateTask = nil
        }
        let prepared = await Self.prepare(stream: stream)
        let inbound = prepared.stream
        if inbound.isAborted {
            lateTask?.cancel()
            await inbound.close()
            return
        }
        let target = prepared.endpoint
        let outbound: any OutboundConnection
        let rule: String
        let policy: String
        let ruleMatchMicroseconds: Int
        let handshakeMilliseconds: Int
        do {
            let resolvedApp = attribution ?? lateResult.withLock { $0 }
            let context = RouteContext(
                network: .tcp,
                sourceHost: Self.sourceHost(inbound.clientAddress),
                sourcePort: inbound.clientPort == 0 ? nil : inbound.clientPort,
                inboundPort: inbound.listenPort,
                processName: resolvedApp?.processName,
                processPath: resolvedApp?.executablePath,
                destinationAddress: prepared.dialedAddress
            )
            let dispatchStart = ContinuousClock.now
            let dispatched = try await engine.resolveAndDispatch(
                target: target,
                remoteClient: !isLocalClient,
                context: context
            )
            ruleMatchMicroseconds = max(0, Int(dispatchStart.duration(to: .now) / .microseconds(1)))
            outbound = dispatched.connection
            rule = dispatched.rule
            policy = dispatched.policy
            let openStart = ContinuousClock.now
            try await DNSClient.$current.withValue(engine.dns) {
                try await outbound.open()
            }
            handshakeMilliseconds = max(0, Int(openStart.duration(to: .now) / .milliseconds(1)))
        } catch {
            lateTask?.cancel()
            TunnelLog.write(.error, "open \(target) failed: \(error.localizedDescription)")
            await inbound.close()
            return
        }
        // A rule naming a node directly opens a bare node connection, which
        // does not know its name: the rule's policy is it.
        let route = FlowRoute(outbound.chain.isEmpty ? [policy] : outbound.chain)
        let flowID = UUID()
        let startedAt = Date()
        let sourceHost = inbound.clientAddress.isEmpty ? nil : inbound.clientAddress
        // If a TUN flow missed attribution at entry (e.g. during the ~150ms
        // window right after utun / Skywalk flowswitch attaches on start or
        // wake), re-check once now that outbound setup has elapsed.
        let retriedTUNAttribution: FlowAttribution?
        if attribution == nil, stream.isTunnelInbound, let attributor = engine.flowAttributor {
            let remote = stream.socketRemote
            retriedTUNAttribution = attributor.attributeFresh(
                transport: .tcp,
                localAddress: stream.clientAddress,
                localPort: stream.clientPort,
                remoteAddress: remote?.address ?? "",
                remotePort: remote?.port ?? stream.listenPort ?? stream.endpoint.port
            )
        } else {
            retriedTUNAttribution = nil
        }
        let initialAttribution = attribution ?? retriedTUNAttribution ?? lateResult.withLock { $0 }
        let outboundMeta = outbound.connectionMetadata
        let remoteAddress = outboundMeta.remoteIP ?? prepared.dialedAddress?.description
        engine.traffic.flowDidBegin(
            FlowRecord(
                id: flowID,
                startedAt: startedAt,
                endpoint: target,
                route: route,
                closed: false,
                rule: rule,
                attribution: initialAttribution,
                sourceHost: sourceHost,
                handshakeMilliseconds: handshakeMilliseconds,
                ruleMatchMicroseconds: ruleMatchMicroseconds,
                remoteAddress: remoteAddress,
                interfaceName: outboundMeta.interfaceName,
                tlsInfo: outboundMeta.tlsInfo,
                reuseCount: outboundMeta.reuseCount,
                reuseProtocol: outboundMeta.reuseProtocol
            )
        )
        TunnelLog.write(
            .debug,
            "flow opened \(target) via \(route)\(initialAttribution.map { " app=\($0.accountingKey)" } ?? "")"
        )
        // Read per chunk, so bytes after a late attribution count for the app.
        let app = OSAllocatedUnfairLock(initialState: initialAttribution)
        if initialAttribution == nil, let lateTask {
            Task {
                guard let late = await lateTask.value else { return }
                engine.traffic.flowDidAttribute(id: flowID, late)
                app.withLock { $0 = late }
                TunnelLog.write(.debug, "flow attributed late \(target) app=\(late.accountingKey)")
            }
        } else if initialAttribution == nil, stream.isTunnelInbound, let attributor = engine.flowAttributor {
            let clientAddress = stream.clientAddress
            let clientPort = stream.clientPort
            let remoteAddress = stream.socketRemote?.address ?? ""
            let remotePort = stream.socketRemote?.port ?? stream.listenPort ?? stream.endpoint.port
            Task {
                try? await Task.sleep(for: .milliseconds(150))
                guard let late = attributor.attributeFresh(
                    transport: .tcp,
                    localAddress: clientAddress,
                    localPort: clientPort,
                    remoteAddress: remoteAddress,
                    remotePort: remotePort
                ) else { return }
                engine.traffic.flowDidAttribute(id: flowID, late)
                app.withLock { $0 = late }
                TunnelLog.write(.debug, "flow attributed late (tun) \(target) app=\(late.accountingKey)")
            }
        }
        let started = ContinuousClock.now
        let snapshot = await splice(inbound: inbound, outbound: outbound) { up, down in
            engine.traffic.addBytes(up: up, down: down, route: route, app: app.withLock { $0 }, transport: .tcp)
            engine.traffic.addFlowBytes(id: flowID, up: up, down: down)
        }
        let elapsed = started.duration(to: ContinuousClock.now)
        let ms = Int(elapsed / .milliseconds(1))
        engine.traffic.flowDidClose(
            FlowRecord(
                id: flowID,
                startedAt: startedAt,
                endpoint: target,
                route: route,
                uplinkBytes: UInt64(snapshot.up),
                downlinkBytes: UInt64(snapshot.down),
                milliseconds: ms,
                clientEnd: snapshot.client,
                remoteEnd: snapshot.remote,
                closed: true,
                rule: rule,
                attribution: app.withLock { $0 },
                sourceHost: sourceHost,
                handshakeMilliseconds: handshakeMilliseconds,
                ruleMatchMicroseconds: ruleMatchMicroseconds,
                remoteAddress: remoteAddress,
                interfaceName: outboundMeta.interfaceName,
                tlsInfo: outboundMeta.tlsInfo,
                reuseCount: outboundMeta.reuseCount,
                reuseProtocol: outboundMeta.reuseProtocol
            )
        )
        TunnelLog.write(
            .debug,
            "flow closed \(target) via \(route) up=\(snapshot.up) down=\(snapshot.down) client=\(snapshot.client) remote=\(snapshot.remote) ms=\(ms)"
        )
    }

    /// Bidirectional copy until both directions end. Inbound EOF half-closes
    /// the outbound when it supports that (else closes it); outbound EOF
    /// half-closes the inbound likewise. Once one side has finished, the
    /// other is bounded by `LingerWatch`.
    static func splice(
        inbound: any InboundStream,
        outbound: any OutboundConnection,
        record: @escaping @Sendable (_ up: UInt64, _ down: UInt64) -> Void
    ) async -> FlowTally.Snapshot {
        let tally = FlowTally()
        let linger = LingerWatch()
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                do {
                    while let chunk = try await inbound.read() {
                        tally.touch()
                        guard !chunk.isEmpty else { continue }
                        try await outbound.writeAll(chunk)
                        tally.addUp(chunk.count)
                        record(UInt64(chunk.count), 0)
                    }
                    tally.clientEnded("eof")
                    if outbound.supportsHalfClose {
                        // Keep the downlink until the remote finishes too
                        // (bounded by the linger watch).
                        await outbound.closeWrite()
                        linger.start(tally: tally, outbound: outbound, inbound: inbound)
                        return
                    }
                } catch {
                    tally.clientEnded("write-error")
                }
                await outbound.close()
            }
            group.addTask {
                // Pipelined: the next outbound read overlaps the previous
                // client write. Protocols that return one small record per
                // read (Shadowsocks, VMess) otherwise wait out every write.
                let pipe = RelayPipe(capacity: Self.downlinkPipeBytes)
                let reader = Task {
                    do {
                        while true {
                            let data = try await outbound.readData(upTo: Self.readChunkBytes)
                            tally.touch()
                            guard !data.isEmpty else {
                                pipe.finish()
                                return
                            }
                            guard await pipe.push(data) else { return }
                        }
                    } catch {
                        pipe.finish(throwing: error)
                    }
                }
                do {
                    while var data = try await pipe.pop() {
                        // Coalesce what the reader queued meanwhile: each
                        // client write has a fixed cost, small records add up.
                        while data.count < Self.downlinkPipeBytes, let more = pipe.tryPop() {
                            data.append(more)
                        }
                        try await inbound.write(data)
                        tally.addDown(data.count)
                        record(0, UInt64(data.count))
                    }
                    tally.remoteEnded("eof")
                    if inbound.supportsHalfClose {
                        // FIN toward the client; its remaining upload still flows.
                        await inbound.closeWrite()
                        linger.start(tally: tally, outbound: outbound, inbound: inbound)
                        return
                    }
                } catch {
                    tally.remoteEnded("error")
                    // A failed client write leaves the reader parked in an
                    // outbound read; closing the outbound releases it.
                    pipe.cancel()
                    await outbound.close()
                }
                _ = await reader.result
                await inbound.close()
            }
            await group.waitForAll()
        }
        linger.cancel()
        await outbound.close()
        await inbound.close()
        return tally.snapshot()
    }

    /// Largest outbound read per relay step (matches the inbound reads).
    static let readChunkBytes = 64 * 1024
    /// Downlink bytes read ahead of the client while a write is pending.
    static let downlinkPipeBytes = 256 * 1024

    /// Client address for SRC-IP-CIDR (scope id and IPv4-mapped prefix dropped).
    static func sourceHost(_ address: String) -> Endpoint.Host? {
        var host = address
        if let percent = host.firstIndex(of: "%") { host = String(host[..<percent]) }
        if host.lowercased().hasPrefix("::ffff:"), let v4 = IPv4Address(parsing: host.dropFirst(7)) {
            return .ipv4(v4)
        }
        if let v4 = IPv4Address(parsing: host) { return .ipv4(v4) }
        if let v6 = IPv6Address(parsing: host) { return .ipv6(v6) }
        return nil
    }

    static func isLoopbackClient(_ address: String) -> Bool {
        if address.isEmpty { return true }
        var host = address
        if let percent = host.firstIndex(of: "%") {
            host = String(host[..<percent])
        }
        let lowered = host.lowercased()
        if lowered.hasPrefix("::ffff:") {
            host = String(host.dropFirst(7))
        }
        return host == "127.0.0.1" || host.hasPrefix("127.") || lowered == "::1" || lowered == "localhost"
    }

    /// Total sniff budget. Server-speaks-first protocols (SSH, SMTP, MySQL)
    /// send nothing, so the wait must end on time without losing a late read.
    static let sniffBudget: Duration = .milliseconds(400)

    /// Peek at the first client bytes on IP destinations so DOMAIN / GEOSITE
    /// rules can match (Clash sniffing). Domain endpoints (FakeIP) skip this.
    ///
    /// `read()` implementations ignore task cancellation, so a timed-out read
    /// is never abandoned: it keeps running and the returned stream's first
    /// `read()` awaits it, so bytes arriving after the budget are not lost.
    static func prepare(
        stream: some InboundStream,
        budget: Duration = sniffBudget
    ) async -> PreparedStream {
        if case .domain = stream.endpoint.host {
            return PreparedStream(stream: stream, endpoint: stream.endpoint)
        }
        var prefix = Data()
        var pending: Task<Result<Data?, Error>, Never>?
        let deadline = ContinuousClock.now + budget
        sniffing: while prefix.count < TrafficSniffer.maxPrefix {
            if case .needMore = TrafficSniffer.sniff(prefix) {} else { break }
            let remaining = deadline - ContinuousClock.now
            if remaining <= .zero { break }
            let read = pending ?? Task {
                do { return .success(try await stream.read()) } catch { return .failure(error) }
            }
            pending = read
            guard let outcome = await Self.value(of: read, within: remaining) else { break }
            switch outcome {
            case .success(let chunk?) where !chunk.isEmpty:
                pending = nil
                prefix.append(chunk)
            case .success(let chunk?) where chunk.isEmpty:
                pending = nil
            default:
                // EOF / error: keep the finished task so the relay sees it.
                break sniffing
            }
        }
        let wrapped = PrefixedInboundStream(inner: stream, prefix: prefix, pending: pending)
        if case .hostname(let name) = TrafficSniffer.sniff(prefix),
           let endpoint = sniffedEndpoint(name, port: stream.endpoint.port) {
            // A FakeIP whose name was forgotten (the tunnel restarted) is
            // no address to match IP rules against.
            let dialed = TunnelEgress.isTunnelRange(stream.endpoint.host) ? nil : stream.endpoint.host
            return PreparedStream(stream: wrapped, endpoint: endpoint, dialedAddress: dialed)
        }
        return PreparedStream(stream: wrapped, endpoint: stream.endpoint)
    }

    /// A sniffed name becomes the routing target only when it is a real
    /// domain. IP literals (`Host: 192.168.1.1`, `[::1]`) keep the original
    /// IP endpoint so IP-CIDR / GEOIP rules and the direct dial still work.
    static func sniffedEndpoint(_ name: String, port: UInt16) -> Endpoint? {
        var host = name
        if host.hasPrefix("["), host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        if host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty,
              IPv4Address(parsing: host) == nil,
              IPv6Address(parsing: host) == nil
        else { return nil }
        return Endpoint(domain: host, port: port)
    }

    /// Waits for `task` up to `timeout` without cancelling or awaiting it
    /// past the deadline. `nil` means the deadline won.
    static func value<T: Sendable>(of task: Task<T, Never>, within timeout: Duration) async -> T? {
        await withCheckedContinuation { (continuation: CheckedContinuation<T?, Never>) in
            let slot = OSAllocatedUnfairLock<CheckedContinuation<T?, Never>?>(initialState: continuation)
            let take: @Sendable () -> CheckedContinuation<T?, Never>? = { slot.withLock { current in
                let value = current
                current = nil
                return value
            } }
            let timer = Task {
                try? await Task.sleep(for: timeout)
                take()?.resume(returning: nil)
            }
            Task {
                let value = await task.value
                timer.cancel()
                take()?.resume(returning: value)
            }
        }
    }
}

struct PreparedStream: Sendable {
    var stream: any InboundStream
    var endpoint: Endpoint
    /// The IP the client dialed, when `endpoint` is the name sniffed for it.
    var dialedAddress: Endpoint.Host?
}

/// Replays the sniffed prefix, then the read still in flight from sniffing
/// (if any), then the inner stream.
final class PrefixedInboundStream: InboundStream, @unchecked Sendable {
    let endpoint: Endpoint
    var clientAddress: String { inner.clientAddress }
    var clientPort: UInt16 { inner.clientPort }
    var isTunnelInbound: Bool { inner.isTunnelInbound }
    var listenPort: UInt16? { inner.listenPort }
    var socketRemote: (address: String, port: UInt16)? { inner.socketRemote }
    var isAborted: Bool { buffered.withLock { $0.prefix.isEmpty } && inner.isAborted }
    var supportsHalfClose: Bool { inner.supportsHalfClose }
    private let inner: any InboundStream
    private struct Buffered {
        var prefix: Data
        var pending: Task<Result<Data?, Error>, Never>?
    }
    private let buffered: OSAllocatedUnfairLock<Buffered>

    init(inner: some InboundStream, prefix: Data, pending: Task<Result<Data?, Error>, Never>? = nil) {
        self.endpoint = inner.endpoint
        self.inner = inner
        self.buffered = OSAllocatedUnfairLock(initialState: Buffered(prefix: prefix, pending: pending))
    }

    func read() async throws -> Data? {
        let (prefix, pending) = buffered.withLock { state -> (Data, Task<Result<Data?, Error>, Never>?) in
            if !state.prefix.isEmpty {
                let data = state.prefix
                state.prefix = Data()
                return (data, nil)
            }
            let task = state.pending
            state.pending = nil
            return (Data(), task)
        }
        if !prefix.isEmpty { return prefix }
        if let pending { return try await pending.value.get() }
        return try await inner.read()
    }

    func write(_ data: Data) async throws { try await inner.write(data) }
    func close() async { await inner.close() }
    func closeWrite() async { await inner.closeWrite() }
}

/// Bounded single-producer / single-consumer byte queue between the relay's
/// downlink reader and writer. `push` waits while `capacity` bytes are
/// queued; `cancel` (consumer gone) makes pushes return `false`.
final class RelayPipe: @unchecked Sendable {
    private struct State {
        var chunks: [Data] = []
        var head = 0
        var bytes = 0
        var finished = false
        var cancelled = false
        var failure: Error?
        var consumer: CheckedContinuation<Data?, Error>?
        var producer: CheckedContinuation<Bool, Never>?
    }

    let capacity: Int
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(capacity: Int) {
        self.capacity = capacity
    }

    /// Queues `data`; `false` once the consumer cancelled.
    func push(_ data: Data) async -> Bool {
        enum Step { case delivered(CheckedContinuation<Data?, Error>), queued, full, cancelled }
        let step: Step = state.withLock { current in
            if current.cancelled { return .cancelled }
            if let consumer = current.consumer {
                current.consumer = nil
                return .delivered(consumer)
            }
            current.chunks.append(data)
            current.bytes += data.count
            return current.bytes >= capacity ? .full : .queued
        }
        switch step {
        case .delivered(let consumer):
            consumer.resume(returning: data)
            return true
        case .queued:
            return true
        case .cancelled:
            return false
        case .full:
            return await withCheckedContinuation { continuation in
                let resumeNow: Bool? = state.withLock { current in
                    if current.cancelled { return false }
                    if current.bytes < capacity { return true }
                    current.producer = continuation
                    return nil
                }
                if let resumeNow { continuation.resume(returning: resumeNow) }
            }
        }
    }

    /// No more data; `error` is rethrown by `pop` after the queued data.
    func finish(throwing error: Error? = nil) {
        let consumer = state.withLock { current -> CheckedContinuation<Data?, Error>? in
            current.finished = true
            current.failure = error
            defer { current.consumer = nil }
            return current.consumer
        }
        if let error {
            consumer?.resume(throwing: error)
        } else {
            consumer?.resume(returning: nil)
        }
    }

    /// A queued chunk without waiting; `nil` when none is queued.
    func tryPop() -> Data? {
        let (data, producer): (Data?, CheckedContinuation<Bool, Never>?) = state.withLock { current in
            guard current.head < current.chunks.count else { return (nil, nil) }
            let data = current.chunks[current.head]
            current.head += 1
            current.bytes -= data.count
            if current.head == current.chunks.count {
                current.chunks.removeAll(keepingCapacity: true)
                current.head = 0
            }
            guard current.bytes < capacity else { return (data, nil) }
            defer { current.producer = nil }
            return (data, current.producer)
        }
        producer?.resume(returning: true)
        return data
    }

    /// Next chunk; `nil` once finished and drained.
    func pop() async throws -> Data? {
        enum Step { case chunk(Data, CheckedContinuation<Bool, Never>?), end, failed(Error), wait }
        let step: Step = state.withLock { current in
            if current.head < current.chunks.count {
                let data = current.chunks[current.head]
                current.head += 1
                current.bytes -= data.count
                if current.head == current.chunks.count {
                    current.chunks.removeAll(keepingCapacity: true)
                    current.head = 0
                }
                var producer: CheckedContinuation<Bool, Never>?
                if current.bytes < capacity {
                    producer = current.producer
                    current.producer = nil
                }
                return .chunk(data, producer)
            }
            if current.finished {
                return current.failure.map(Step.failed) ?? .end
            }
            return .wait
        }
        switch step {
        case .chunk(let data, let producer):
            producer?.resume(returning: true)
            return data
        case .end:
            return nil
        case .failed(let error):
            throw error
        case .wait:
            return try await withCheckedThrowingContinuation { continuation in
                enum Late { case chunk(Data, CheckedContinuation<Bool, Never>?), end, failed(Error), parked }
                let late: Late = state.withLock { current in
                    if current.head < current.chunks.count {
                        let data = current.chunks[current.head]
                        current.head += 1
                        current.bytes -= data.count
                        let producer = current.producer
                        current.producer = nil
                        return .chunk(data, producer)
                    }
                    if current.finished {
                        return current.failure.map(Late.failed) ?? .end
                    }
                    current.consumer = continuation
                    return .parked
                }
                switch late {
                case .chunk(let data, let producer):
                    producer?.resume(returning: true)
                    continuation.resume(returning: data)
                case .end:
                    continuation.resume(returning: nil)
                case .failed(let error):
                    continuation.resume(throwing: error)
                case .parked:
                    break
                }
            }
        }
    }

    /// The consumer stops: queued data is dropped, a waiting producer wakes.
    func cancel() {
        let producer = state.withLock { current -> CheckedContinuation<Bool, Never>? in
            current.cancelled = true
            current.chunks.removeAll()
            current.head = 0
            current.bytes = 0
            defer { current.producer = nil }
            return current.producer
        }
        producer?.resume(returning: false)
    }
}

/// Bounds a half-closed flow: once one direction has finished, the flow is
/// torn down after `limit` without activity on the other.
final class LingerWatch: @unchecked Sendable {
    static let limit: Duration = .seconds(60)
    private let task = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)

    func start(tally: FlowTally, outbound: any OutboundConnection, inbound: any InboundStream) {
        task.withLock { current in
            guard current == nil else { return }
            current = Task {
                while !Task.isCancelled {
                    let idle = ContinuousClock.now - tally.lastActivity
                    if idle >= Self.limit {
                        await outbound.close()
                        await inbound.close()
                        return
                    }
                    try? await Task.sleep(for: Self.limit - idle)
                }
            }
        }
    }

    func cancel() {
        task.withLock { current in
            current?.cancel()
            current = Task {}
        }
    }
}

final class FlowTally: @unchecked Sendable {
    private let lock = NSLock()
    private var up = 0
    private var down = 0
    private var client = "eof"
    private var remote = "eof"
    private var activity = ContinuousClock.now

    var lastActivity: ContinuousClock.Instant {
        lock.lock(); defer { lock.unlock() }
        return activity
    }

    func touch() {
        lock.lock(); activity = ContinuousClock.now; lock.unlock()
    }

    func addUp(_ count: Int) {
        lock.lock(); up += count; lock.unlock()
    }

    func addDown(_ count: Int) {
        lock.lock(); down += count; lock.unlock()
    }

    func clientEnded(_ reason: String) {
        lock.lock(); client = reason; lock.unlock()
    }

    func remoteEnded(_ reason: String) {
        lock.lock(); remote = reason; lock.unlock()
    }

    func snapshot() -> Snapshot {
        lock.lock()
        defer { lock.unlock() }
        return Snapshot(up: up, down: down, client: client, remote: remote)
    }

    struct Snapshot: Sendable {
        var up: Int
        var down: Int
        var client: String
        var remote: String
    }
}
