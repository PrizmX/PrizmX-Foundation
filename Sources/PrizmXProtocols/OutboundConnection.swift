import Foundation
import Network
import Security

/// Transport and session metadata captured once an outbound connection is open.
public struct OutboundConnectionMetadata: Sendable, Hashable, Codable, Equatable {
    /// Physical egress interface name (e.g. `"en0"`, `"pdp_ip0"`).
    public var interfaceName: String?
    /// Resolved remote IP address dialed by the outbound socket.
    public var remoteIP: String?
    /// Negotiated TLS version and cipher suite (e.g. `"TLS 1.3 TLS_AES_128_GCM_SHA256"`).
    public var tlsInfo: String?
    /// Session reuse count for multiplexed protocols (e.g. AnyTLS stream index > 1).
    public var reuseCount: Int?
    /// Protocol name for reused sessions (e.g. `"AnyTLS"`).
    public var reuseProtocol: String?

    public init(
        interfaceName: String? = nil,
        remoteIP: String? = nil,
        tlsInfo: String? = nil,
        reuseCount: Int? = nil,
        reuseProtocol: String? = nil
    ) {
        self.interfaceName = interfaceName
        self.remoteIP = remoteIP
        self.tlsInfo = tlsInfo
        self.reuseCount = reuseCount
        self.reuseProtocol = reuseProtocol
    }

    /// Extracts interface name, resolved remote IP, and negotiated TLS details
    /// from a ready `NWConnection`.
    public static func from(_ connection: NWConnection) -> OutboundConnectionMetadata {
        let path = connection.currentPath
        let interfaceName = path?.availableInterfaces.first?.name
        let remoteIP: String? = {
            guard case .hostPort(let host, _)? = path?.remoteEndpoint else { return nil }
            var text = "\(host)".trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            if let scope = text.firstIndex(of: "%") {
                text = String(text[..<scope])
            }
            return text.isEmpty ? nil : text
        }()
        let tlsInfo: String? = {
            guard let metadata = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else {
                return nil
            }
            let sec = metadata.securityProtocolMetadata
            let version = Self.tlsVersionName(sec_protocol_metadata_get_negotiated_tls_protocol_version(sec))
            let suite = Self.tlsCipherSuiteName(sec_protocol_metadata_get_negotiated_tls_ciphersuite(sec))
            switch (version, suite) {
            case let (v?, s?): return "\(v) \(s)"
            case let (v?, nil): return v
            case let (nil, s?): return s
            default: return nil
            }
        }()
        return OutboundConnectionMetadata(
            interfaceName: interfaceName,
            remoteIP: remoteIP,
            tlsInfo: tlsInfo
        )
    }

    private static func tlsVersionName(_ version: tls_protocol_version_t) -> String? {
        switch version {
        case .TLSv13: "TLS 1.3"
        case .TLSv12: "TLS 1.2"
        case .TLSv11: "TLS 1.1"
        case .TLSv10: "TLS 1.0"
        case .DTLSv12: "DTLS 1.2"
        case .DTLSv10: "DTLS 1.0"
        @unknown default: nil
        }
    }

    private static func tlsCipherSuiteName(_ suite: tls_ciphersuite_t) -> String? {
        switch suite {
        case .AES_128_GCM_SHA256: "TLS_AES_128_GCM_SHA256"
        case .AES_256_GCM_SHA384: "TLS_AES_256_GCM_SHA384"
        case .CHACHA20_POLY1305_SHA256: "TLS_CHACHA20_POLY1305_SHA256"
        case .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        case .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        case .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        case .ECDHE_RSA_WITH_AES_128_GCM_SHA256: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        case .ECDHE_RSA_WITH_AES_256_GCM_SHA384: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        case .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        case .ECDHE_ECDSA_WITH_AES_128_CBC_SHA: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"
        case .ECDHE_ECDSA_WITH_AES_256_CBC_SHA: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"
        case .ECDHE_RSA_WITH_AES_128_CBC_SHA: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
        case .ECDHE_RSA_WITH_AES_256_CBC_SHA: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
        default:
            suite.rawValue == 0 ? nil : String(format: "0x%04X", suite.rawValue)
        }
    }
}

/// The state of an outbound connection over its lifetime.
@frozen
public enum OutboundConnectionState: Hashable, Sendable {
    /// Created but not yet connected.
    case idle
    /// Connection is being established.
    case connecting
    /// Connection is established and ready for reads/writes.
    case established
    /// Closed (normally or due to an error).
    case closed
}

/// Common reasons an outbound connection fails.
@frozen
public enum OutboundError: Error, Sendable {
    /// The peer refused the connection.
    case refused(Endpoint)
    /// Connection or read/write timed out.
    case timedOut(Endpoint)
    /// Network unreachable / no route to the peer.
    case unreachable(Endpoint)
    /// Invalid endpoint (e.g. reserved port, empty domain).
    case invalidEndpoint(Endpoint)
    /// Read/write attempted on a closed connection.
    case alreadyClosed(Endpoint)
}

extension OutboundError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .refused(let endpoint): "connection refused: \(endpoint)"
        case .timedOut(let endpoint): "timed out: \(endpoint)"
        case .unreachable(let endpoint): "unreachable: \(endpoint)"
        case .invalidEndpoint(let endpoint): "invalid endpoint: \(endpoint)"
        case .alreadyClosed(let endpoint): "already closed: \(endpoint)"
        }
    }
}

/// A unified asynchronous connection abstraction for proxy outbound traffic.
///
/// Design notes:
/// - Reads and writes use raw buffers (`UnsafeRawBufferPointer`) as the core
///   interface; the caller owns the memory and no redundant copies are made on
///   the transfer path. Convenience methods (array versions) copy only once at
///   the boundary.
/// - Implementations **must not** retain the passed-in pointers after
///   `write` / `read` return (pointers are valid only for the duration of the
///   call, including across `await`).
public protocol OutboundConnection: Sendable {

    /// The peer endpoint.
    var endpoint: Endpoint { get }

    /// The current connection state (must be safe to read from any thread).
    var state: OutboundConnectionState { get }

    /// The route this connection took, exit first (`FlowRoute.chain`). Read
    /// once open: a group only knows its member then. Empty for a node
    /// connection, which does not know its own name; the group or rule that
    /// picked it supplies it.
    var chain: [String] { get }

    /// Establishes the connection. Idempotent: returns immediately if already
    /// established.
    func open() async throws

    /// Best-effort write of `buffer`; returns the number of bytes actually
    /// written (may be less than `buffer.count`).
    ///
    /// - Important: `buffer` is valid only for the duration of this call;
    ///   implementations must not keep it beyond the call.
    func write(_ buffer: UnsafeRawBufferPointer) async throws -> Int

    /// Reads into the caller-provided buffer and returns the number of bytes
    /// actually read. Returns `0` when the peer has gracefully closed with no
    /// remaining data.
    ///
    /// - Important: `buffer` is valid only for the duration of this call;
    ///   implementations must not keep it beyond the call.
    func read(into buffer: UnsafeMutableRawBufferPointer) async throws -> Int

    /// Closes the connection and releases underlying resources. Idempotent.
    func close() async

    /// Half-close: no more `write`s will follow. Implementations that
    /// support it flush pending protocol bytes and signal end-of-stream to
    /// the peer (TCP FIN, AnyTLS stream FIN, TLS close_notify + FIN) while
    /// `read` keeps delivering the downlink. Idempotent; never throws.
    ///
    /// The default is a no-op: check `supportsHalfClose` and fall back to
    /// `close()` (after draining reads, if desired) when it is `false`.
    func closeWrite() async

    /// `true` when `closeWrite()` actually signals end-of-stream.
    var supportsHalfClose: Bool { get }

    /// Transport and session metadata populated once the connection is open.
    var connectionMetadata: OutboundConnectionMetadata { get }
}

// MARK: - Convenience API (copy once at the boundary; use the raw-buffer
//          versions on hot paths)

extension OutboundConnection {
    public var chain: [String] { [] }

    public func closeWrite() async {}

    public var supportsHalfClose: Bool { false }

    public var connectionMetadata: OutboundConnectionMetadata { OutboundConnectionMetadata() }

    /// Writes a byte array and returns the number of bytes written.
    ///
    /// Convenience: the array is copied into a caller-owned scratch buffer
    /// before crossing `await`, so it does not rely on pointer-escape
    /// semantics of array storage. Prefer the raw-buffer version on hot paths.
    public func write(_ bytes: [UInt8]) async throws -> Int {
        guard !bytes.isEmpty else { return 0 }
        let scratch = UnsafeMutableRawBufferPointer.allocate(
            byteCount: bytes.count,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer { scratch.deallocate() }
        bytes.withUnsafeBytes { raw in scratch.copyMemory(from: raw) }
        return try await write(UnsafeRawBufferPointer(scratch))
    }

    /// Loops until all bytes are written (also through one scratch-buffer copy).
    public func writeAll(_ bytes: [UInt8]) async throws {
        guard !bytes.isEmpty else { return }
        let scratch = UnsafeMutableRawBufferPointer.allocate(
            byteCount: bytes.count,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer { scratch.deallocate() }
        bytes.withUnsafeBytes { raw in scratch.copyMemory(from: raw) }

        let whole = UnsafeRawBufferPointer(scratch)
        var offset = 0
        while offset < whole.count {
            let chunk = UnsafeRawBufferPointer(rebasing: whole[offset...])
            let written = try await write(chunk)
            guard written > 0 else { throw OutboundError.alreadyClosed(endpoint) }
            offset += written
        }
    }

    /// Loops until all bytes of `data` are written (one scratch copy).
    public func writeAll(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        let scratch = UnsafeMutableRawBufferPointer.allocate(
            byteCount: data.count,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer { scratch.deallocate() }
        data.withUnsafeBytes { raw in scratch.copyMemory(from: raw) }

        let whole = UnsafeRawBufferPointer(scratch)
        var offset = 0
        while offset < whole.count {
            let chunk = UnsafeRawBufferPointer(rebasing: whole[offset...])
            let written = try await write(chunk)
            guard written > 0 else { throw OutboundError.alreadyClosed(endpoint) }
            offset += written
        }
    }

    /// Reads up to `maximum` bytes into a fresh `Data`. Empty means the peer closed.
    public func readData(upTo maximum: Int) async throws -> Data {
        precondition(maximum > 0, "maximum must be positive")
        let scratch = UnsafeMutableRawBufferPointer.allocate(
            byteCount: maximum,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer { scratch.deallocate() }
        let count = try await read(into: scratch)
        guard count > 0 else { return Data() }
        return Data(UnsafeRawBufferPointer(rebasing: scratch.prefix(count)))
    }

    /// Reads up to `maximum` bytes and copies them into a fresh array.
    /// An empty array means the peer has closed.
    public func read(upTo maximum: Int) async throws -> [UInt8] {
        precondition(maximum > 0, "maximum must be positive")
        let scratch = UnsafeMutableRawBufferPointer.allocate(
            byteCount: maximum,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer { scratch.deallocate() }
        let count = try await read(into: scratch)
        guard count > 0 else { return [] }
        let view = UnsafeRawBufferPointer(rebasing: scratch.prefix(count))
        return Array(view.bindMemory(to: UInt8.self))
    }
}

/// The decoupling point between proxy policy and the concrete network stack
/// (direct / remote proxy / pooled connections).
public protocol OutboundConnectionFactory: Sendable {

    /// Returns an unopened outbound connection to `endpoint`.
    /// Call `open()` before the first read or write.
    func connect(to endpoint: Endpoint) async throws -> any OutboundConnection
}
