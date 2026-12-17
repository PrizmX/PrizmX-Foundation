import Foundation
import Network
import os
import PrizmXProtocols

/// Relays non-A/AAAA FakeDNS queries (SRV, TXT, MX, PTR, HTTPS, …) verbatim
/// to the DNS client's `direct`-role nameservers — the same plane
/// fake-ip-filter names use — so the answer is real instead of NODATA.
///
/// Only plain-UDP nameservers can carry a raw message here; with a
/// DoH-only direct plane the query stays unanswered upstream (NODATA)
/// rather than leaking through some other resolver.
enum DNSForwarder {
    static let timeout: Duration = .seconds(3)
    static let privatePTRTimeout: Duration = .milliseconds(800)

    /// UDP targets from the direct plane, in configured order.
    static func targets(_ settings: DNSSettings) -> [(address: String, port: UInt16)] {
        settings.endpoints(for: .direct).compactMap { endpoint in
            guard case .udp(let address, let port) = endpoint,
                  NameserverAddress.isUsableIPv4(address) else { return nil }
            return (address, port)
        }
    }

    /// Private UDP targets for LAN reverse DNS (RFC1918 / ULA PTR):
    /// private direct DNS first, then active physical DHCP DNS / router,
    /// then the queried subnet's `.1` gateway as a fallback (iOS).
    /// Public DNS servers are never queried for private reverse names.
    static func privateTargets(
        for privateIPv4: String?,
        settings: DNSSettings,
        physicalResolvers: [String] = PhysicalDNSSnapshot.capturePrivateResolvers()
    ) -> [(address: String, port: UInt16)] {
        var result: [(address: String, port: UInt16)] = []
        var seen: Set<String> = []
        func append(_ address: String, port: UInt16 = 53) {
            guard NameserverAddress.isUsableIPv4(address),
                  NameserverAddress.isPrivateIPv4(address) else { return }
            let key = "\(address):\(port)"
            guard seen.insert(key).inserted else { return }
            result.append((address, port))
        }
        for target in targets(settings) where NameserverAddress.isPrivateIPv4(target.address) {
            append(target.address, port: target.port)
        }
        for address in physicalResolvers {
            append(address)
        }
        if let privateIPv4 {
            let parts = privateIPv4.split(separator: ".")
            if parts.count == 4 {
                append("\(parts[0]).\(parts[1]).\(parts[2]).1")
            }
        }
        return result
    }

    /// First well-formed answer (same ID, QR set, QDCOUNT >= 1) from the targets, or nil.
    static func forward(
        _ query: Data,
        question: DNSMessage.Question? = nil,
        settings: DNSSettings
    ) async -> Data? {
        guard query.count >= 12 else { return nil }
        if let question, question.type == 12 {
            let privateIPv4 = privateReverseIPv4(question.name)
            if privateIPv4 != nil || isPrivateIPv6ReverseName(question.name) {
                for target in privateTargets(for: privateIPv4, settings: settings) {
                    if let answer = await exchange(
                        query,
                        address: target.address,
                        port: target.port,
                        timeout: privatePTRTimeout
                    ), isAnswer(answer, to: query) {
                        return answer
                    }
                }
                return nil
            }
        }
        for target in targets(settings) {
            if let answer = await exchange(
                query,
                address: target.address,
                port: target.port,
                timeout: timeout
            ), isAnswer(answer, to: query) {
                return answer
            }
        }
        return nil
    }

    static func isAnswer(_ answer: Data, to query: Data) -> Bool {
        guard answer.count >= 12, query.count >= 2 else { return false }
        let a = [UInt8](answer.prefix(6))
        let q = [UInt8](query.prefix(2))
        let hasQuestion = a[4] != 0 || a[5] != 0
        return a[0] == q[0] && a[1] == q[1] && (a[2] & 0x80) != 0 && hasQuestion
    }

    /// PTR names under the FakeIP ranges are answered locally (NODATA):
    /// asking upstream would leak which fake addresses are in use.
    static func isFakeIPReverseName(_ name: String) -> Bool {
        let lowered = normalizedName(name)
        if lowered.hasSuffix(".18.198.in-addr.arpa") || lowered == "18.198.in-addr.arpa" { return true }
        // fd11:4514:1919:6472::/64 nibbles, reversed.
        return lowered.hasSuffix("2.7.4.6.9.1.9.1.4.1.5.4.1.1.d.f.ip6.arpa")
    }

    /// Loopback, unspecified, and link-local PTR names have no meaningful
    /// upstream resolver; return local NODATA immediately.
    static func isLocalOnlyReverseName(_ name: String) -> Bool {
        let lowered = normalizedName(name)
        if lowered.hasSuffix(".127.in-addr.arpa") || lowered == "127.in-addr.arpa" { return true }
        if lowered.hasSuffix(".254.169.in-addr.arpa") || lowered == "254.169.in-addr.arpa" { return true }
        if lowered.hasSuffix(".0.in-addr.arpa") || lowered == "0.in-addr.arpa" { return true }
        if lowered == "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa" {
            return true
        }
        // fe80::/10 link-local IPv6
        for nibble in ["8", "9", "a", "b"] {
            if lowered.hasSuffix(".\(nibble).e.f.ip6.arpa") || lowered == "\(nibble).e.f.ip6.arpa" {
                return true
            }
        }
        return false
    }

    /// Parses an RFC1918 IPv4 reverse name (`1.31.168.192.in-addr.arpa`) back
    /// into its dotted-quad address (`192.168.31.1`), or nil for non-RFC1918 names.
    static func privateReverseIPv4(_ name: String) -> String? {
        let lowered = normalizedName(name)
        let suffix = ".in-addr.arpa"
        guard lowered.hasSuffix(suffix) else { return nil }
        let labels = lowered.dropLast(suffix.count).split(separator: ".")
        guard labels.count == 4 else { return nil }
        let octets = labels.reversed().compactMap { UInt8($0) }
        guard octets.count == 4 else { return nil }
        let first = octets[0]
        let second = octets[1]
        let isRFC1918 = first == 10
            || (first == 192 && second == 168)
            || (first == 172 && (16...31).contains(second))
        guard isRFC1918 else { return nil }
        return "\(octets[0]).\(octets[1]).\(octets[2]).\(octets[3])"
    }

    /// IPv6 ULA (`fc00::/7`) reverse names.
    static func isPrivateIPv6ReverseName(_ name: String) -> Bool {
        let lowered = normalizedName(name)
        return lowered.hasSuffix(".c.f.ip6.arpa") || lowered == "c.f.ip6.arpa"
            || lowered.hasSuffix(".d.f.ip6.arpa") || lowered == "d.f.ip6.arpa"
    }

    private static func normalizedName(_ name: String) -> String {
        name.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    private static func exchange(
        _ query: Data,
        address: String,
        port: UInt16,
        timeout: Duration
    ) async -> Data? {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let parameters = NWParameters.udp
        parameters.preferNoProxies = true
        TunnelEgress.prepare(parameters)
        let connection = NWConnection(host: NWEndpoint.Host(address), port: nwPort, using: parameters)
        let result = await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
            let slot = OSAllocatedUnfairLock<CheckedContinuation<Data?, Never>?>(initialState: continuation)
            let finish: @Sendable (Data?) -> Void = { value in
                slot.withLock { current -> CheckedContinuation<Data?, Never>? in
                    defer { current = nil }
                    return current
                }?.resume(returning: value)
            }
            let timer = Task {
                try? await Task.sleep(for: timeout)
                finish(nil)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    guard TunnelEgress.admits(connection.currentPath, peer: "DNS \(address)") else {
                        finish(nil)
                        return
                    }
                    connection.send(content: query, completion: .contentProcessed { error in
                        if error != nil { finish(nil) }
                    })
                    connection.receiveMessage { data, _, _, _ in
                        timer.cancel()
                        finish(data)
                    }
                case .failed, .cancelled:
                    finish(nil)
                default:
                    break
                }
            }
            connection.start(queue: .global(qos: .userInitiated))
        }
        connection.cancel()
        return result
    }
}
