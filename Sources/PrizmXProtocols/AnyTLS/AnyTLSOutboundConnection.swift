import Foundation
import Network
import os
import Security

// MARK: - Factory

/// Dials an AnyTLS server (TLS 1.3 + password SHA-256 auth + session frames).
public struct AnyTLSOutboundFactory: OutboundConnectionFactory, Sendable {
    public let server: Endpoint
    public let password: String
    public let sni: String

    public init(server: Endpoint, password: String, sni: String) {
        self.server = server
        self.password = password
        self.sni = sni
    }

    public func connect(to endpoint: Endpoint) async throws -> any OutboundConnection {
        AnyTLSOutboundConnection(
            server: server,
            password: password,
            target: endpoint,
            sni: sni
        )
    }
}

// MARK: - Outbound connection (stream adapter)

/// One AnyTLS stream, presented as an `OutboundConnection`.
///
/// The TLS session is shared per server identity via `AnyTLSSessionPool`:
/// `open()` acquires/creates the session and opens a stream (SYN + target
/// PSH + SYNACK wait); `close()` FINs only this stream. Session
/// establishment dials with failover across all resolved A records.
public final class AnyTLSOutboundConnection: OutboundConnection, @unchecked Sendable {

    public let endpoint: Endpoint
    public let identity: AnyTLSServerIdentity

    public var server: Endpoint { identity.server }
    public var sni: String { identity.sni }
    public var skipCertVerify: Bool { identity.skipCertVerify }
    public var passwordSHA256: [UInt8] { auth.passwordSHA256 }
    public var tlsMinimumProtocol: tls_protocol_version_t { .TLSv13 }
    public var tlsMaximumProtocol: tls_protocol_version_t { .TLSv13 }

    public var state: OutboundConnectionState {
        lifecycle.withLock { $0.state }
    }

    public var connectionMetadata: OutboundConnectionMetadata {
        lifecycle.withLock { $0.stream?.metadata ?? OutboundConnectionMetadata() }
    }

    /// Exposed so tests can inspect the exact `NWParameters.tls` configuration.
    public func makeTLSParameters() -> NWParameters {
        TLSClient.parameters(
            serverName: sni,
            minimum: tlsMinimumProtocol,
            maximum: tlsMaximumProtocol,
            skipVerification: skipCertVerify
        )
    }

    private let auth: AnyTLSAuth
    private let lifecycle = OSAllocatedUnfairLock(initialState: Lifecycle())
    private var leftover = Data()

    private struct Lifecycle {
        var state: OutboundConnectionState = .idle
        var openTask: Task<Void, Error>?
        var stream: AnyTLSSessionStream?
    }

    /// - Parameters:
    ///   - server: AnyTLS server host and port.
    ///   - password: Shared secret; sent as SHA-256 after TLS.
    ///   - target: SOCKS5 destination carried on the first stream.
    ///   - sni: TLS 1.3 server name (required).
    ///   - skipCertVerify: Clash `skip-cert-verify`; accepts self-signed certs.
    ///   - sessionConfig: Clash `idle-session-*` reuse knobs.
    public init(
        server: Endpoint,
        password: String,
        target: Endpoint,
        sni: String,
        skipCertVerify: Bool = false,
        sessionConfig: AnyTLSSessionConfig = AnyTLSSessionConfig()
    ) {
        self.endpoint = target
        self.identity = AnyTLSServerIdentity(
            server: server,
            password: password,
            sni: sni,
            skipCertVerify: skipCertVerify,
            sessionConfig: sessionConfig
        )
        self.auth = AnyTLSAuth(password: password)
    }

    public convenience init(
        host: String,
        port: UInt16,
        password: String,
        target: Endpoint,
        sni: String
    ) {
        let server = Endpoint(hostname: host, port: port)
            ?? Endpoint(domain: host, port: port)
        self.init(server: server, password: password, target: target, sni: sni)
    }

    // MARK: OutboundConnection

    public func open() async throws {
        let task: Task<Void, Error> = lifecycle.withLock { life in
            switch life.state {
            case .established:
                return Task {}
            case .closed:
                return Task { throw OutboundError.alreadyClosed(self.endpoint) }
            case .connecting:
                return life.openTask!
            case .idle:
                life.state = .connecting
                let task = Task {
                    TunnelLog.write(.debug, "anytls open \(self.identity.server) → \(self.endpoint)")
                    let stream = try await AnyTLSSessionPool.shared.openStream(
                        identity: self.identity,
                        to: self.endpoint
                    )
                    self.lifecycle.withLock { $0.stream = stream }
                }
                life.openTask = task
                return task
            }
        }
        do {
            try await task.value
            // A close() racing the in-flight open wins: stay closed and shut
            // the stream that just arrived instead of resurrecting the
            // connection back to `.established`.
            let orphaned: AnyTLSSessionStream? = lifecycle.withLock { life in
                switch life.state {
                case .connecting:
                    life.state = .established
                    return nil
                case .closed:
                    let stream = life.stream
                    life.stream = nil
                    return stream
                case .idle, .established:
                    return nil
                }
            }
            await orphaned?.close()
        } catch {
            lifecycle.withLock { life in
                if life.state == .connecting { life.state = .idle }
            }
            throw error
        }
    }

    public func write(_ buffer: UnsafeRawBufferPointer) async throws -> Int {
        if buffer.isEmpty { return 0 }
        try await ensureOpen()
        guard let stream = lifecycle.withLock({ $0.stream }) else {
            throw OutboundError.alreadyClosed(endpoint)
        }
        try await stream.write(buffer)
        return buffer.count
    }

    public func read(into buffer: UnsafeMutableRawBufferPointer) async throws -> Int {
        if buffer.isEmpty { return 0 }
        try await ensureOpen()
        guard let stream = lifecycle.withLock({ $0.stream }) else {
            throw OutboundError.alreadyClosed(endpoint)
        }
        if leftover.isEmpty {
            guard let data = try await stream.readData() else { return 0 }
            leftover = data
        }
        let take = min(buffer.count, leftover.count)
        leftover.prefix(take).withUnsafeBytes { raw in
            buffer.copyMemory(from: raw)
        }
        leftover.removeFirst(take)
        return take
    }

    public func close() async {
        let current: AnyTLSSessionStream? = lifecycle.withLock { life in
            if life.state == .closed { return nil }
            life.state = .closed
            let stream = life.stream
            life.stream = nil
            return stream
        }
        await current?.close()
    }

    /// AnyTLS has no half-close: its stream FIN closes both directions
    /// (sing-anytls drops the stream). Ending the uplink therefore sends
    /// nothing and keeps the downlink, which the relay's linger bounds;
    /// reporting no half-close would make the relay drop the response.
    public func closeWrite() async {}

    public var supportsHalfClose: Bool { true }

    // MARK: Helpers

    private func ensureOpen() async throws {
        switch state {
        case .established: return
        case .closed: throw OutboundError.alreadyClosed(endpoint)
        case .idle, .connecting: try await open()
        }
    }
}
