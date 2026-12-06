import Foundation
import PrizmXNodes
import PrizmXProtocols

/// Failure when parsing a proxy share link into an `OverlayNode`.
public enum OverlayNodeURIError: Error, Equatable, Sendable, LocalizedError {
    case empty
    case invalidFormat
    case unsupportedProtocol(String)
    case subscriptionURL(URL)

    public var errorDescription: String? {
        switch self {
        case .empty:
            "Empty input."
        case .invalidFormat:
            "Not a recognized proxy link."
        case .unsupportedProtocol(let proto):
            "Protocol \"\(proto)\" is not supported yet."
        case .subscriptionURL:
            "This looks like a subscription URL rather than a single proxy node."
        }
    }
}

/// Result of parsing a block of text (single link, multi-line list, or Base64 list).
public struct OverlayNodeBatchParseResult: Sendable, Equatable {
    public var nodes: [OverlayNode]
    public var unsupportedProtocols: [String]
    public var subscriptionURL: URL?
    public var skippedLines: Int

    public init(
        nodes: [OverlayNode] = [],
        unsupportedProtocols: [String] = [],
        subscriptionURL: URL? = nil,
        skippedLines: Int = 0
    ) {
        self.nodes = nodes
        self.unsupportedProtocols = unsupportedProtocols
        self.subscriptionURL = subscriptionURL
        self.skippedLines = skippedLines
    }
}

/// One user-owned outbound node stored inside `ProfileOverlay`.
///
/// The subscription / local YAML is never rewritten. Same-name overlay nodes
/// replace the body node; new names are appended and optionally injected into
/// the listed `groupNames`.
public struct OverlayNode: Sendable, Hashable, Codable, Equatable, Identifiable {
    public enum Kind: String, Sendable, Codable, Hashable, CaseIterable, Identifiable {
        case shadowsocks
        case vless
        case trojan
        case vmess
        case anytls
        case http
        case socks5
        case shadowsocksR

        public var id: String { rawValue }

        public var displayName: String {
            switch self {
            case .shadowsocks: "Shadowsocks"
            case .vless: "VLESS"
            case .trojan: "Trojan"
            case .vmess: "VMess"
            case .anytls: "AnyTLS"
            case .http: "HTTP / HTTPS"
            case .socks5: "SOCKS5"
            case .shadowsocksR: "ShadowsocksR"
            }
        }

        public var shortLabel: String {
            switch self {
            case .shadowsocks: "SS"
            case .vless: "VLESS"
            case .trojan: "Trojan"
            case .vmess: "VMess"
            case .anytls: "AnyTLS"
            case .http: "HTTP"
            case .socks5: "SOCKS5"
            case .shadowsocksR: "SSR"
            }
        }

        public var defaultPort: Int {
            switch self {
            case .shadowsocks, .shadowsocksR: 8388
            case .vless, .trojan, .vmess, .anytls: 443
            case .http: 8080
            case .socks5: 1080
            }
        }
    }

    public enum TransportKind: String, Sendable, Codable, Hashable, CaseIterable, Identifiable {
        case tcp
        case ws
        case httpUpgrade
        case grpc

        public var id: String { rawValue }

        public var displayName: String {
            switch self {
            case .tcp: "TCP"
            case .ws: "WebSocket"
            case .httpUpgrade: "HTTPUpgrade"
            case .grpc: "gRPC"
            }
        }
    }

    public enum ShadowsocksPluginKind: String, Sendable, Codable, Hashable, CaseIterable, Identifiable {
        case none
        case obfsHTTP
        case obfsTLS
        case v2rayWS

        public var id: String { rawValue }

        public var displayName: String {
            switch self {
            case .none: "None"
            case .obfsHTTP: "simple-obfs (HTTP)"
            case .obfsTLS: "simple-obfs (TLS)"
            case .v2rayWS: "v2ray-plugin (WS)"
            }
        }
    }

    public var id: UUID
    public var name: String
    public var kind: Kind
    public var server: String
    public var port: Int

    // Credentials / cipher
    public var password: String
    public var uuid: String
    public var username: String
    public var cipher: String

    // TLS & REALITY
    public var tls: Bool
    public var sni: String
    public var skipCertVerify: Bool
    public var alpn: [String]
    public var flow: String
    public var realityEnabled: Bool
    public var realityPublicKey: String
    public var realityShortID: String
    public var realitySpiderX: String

    // Stream transport (VLESS / Trojan / VMess)
    public var transport: TransportKind
    public var wsPath: String
    public var wsHost: String
    public var grpcServiceName: String

    // Shadowsocks plugin
    public var ssPlugin: ShadowsocksPluginKind
    public var ssPluginHost: String
    public var ssPluginPath: String
    public var ssPluginTLS: Bool
    public var ssPluginMux: Bool

    // ShadowsocksR
    public var ssrProtocol: String
    public var ssrProtocolParam: String
    public var ssrObfs: String
    public var ssrObfsParam: String

    // SOCKS5
    public var udp: Bool

    /// Policy groups that should also include this node when applied.
    public var groupNames: [String]

    public init(
        id: UUID = UUID(),
        name: String = "",
        kind: Kind = .vless,
        server: String = "",
        port: Int? = nil,
        password: String = "",
        uuid: String = "",
        username: String = "",
        cipher: String = "",
        tls: Bool = false,
        sni: String = "",
        skipCertVerify: Bool = false,
        alpn: [String] = [],
        flow: String = "",
        realityEnabled: Bool = false,
        realityPublicKey: String = "",
        realityShortID: String = "",
        realitySpiderX: String = "",
        transport: TransportKind = .tcp,
        wsPath: String = "/",
        wsHost: String = "",
        grpcServiceName: String = "",
        ssPlugin: ShadowsocksPluginKind = .none,
        ssPluginHost: String = "",
        ssPluginPath: String = "/",
        ssPluginTLS: Bool = false,
        ssPluginMux: Bool = true,
        ssrProtocol: String = SSRProtocolKind.origin.rawValue,
        ssrProtocolParam: String = "",
        ssrObfs: String = SSRObfsKind.plain.rawValue,
        ssrObfsParam: String = "",
        udp: Bool = true,
        groupNames: [String] = []
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.server = server
        self.port = port ?? kind.defaultPort
        self.password = password
        self.uuid = uuid
        self.username = username
        self.cipher = cipher.isEmpty ? Self.defaultCipher(for: kind) : cipher
        self.tls = tls
        self.sni = sni
        self.skipCertVerify = skipCertVerify
        self.alpn = alpn
        self.flow = flow
        self.realityEnabled = realityEnabled
        self.realityPublicKey = realityPublicKey
        self.realityShortID = realityShortID
        self.realitySpiderX = realitySpiderX
        self.transport = transport
        self.wsPath = wsPath
        self.wsHost = wsHost
        self.grpcServiceName = grpcServiceName
        self.ssPlugin = ssPlugin
        self.ssPluginHost = ssPluginHost
        self.ssPluginPath = ssPluginPath
        self.ssPluginTLS = ssPluginTLS
        self.ssPluginMux = ssPluginMux
        self.ssrProtocol = ssrProtocol
        self.ssrProtocolParam = ssrProtocolParam
        self.ssrObfs = ssrObfs
        self.ssrObfsParam = ssrObfsParam
        self.udp = udp
        self.groupNames = groupNames
    }

    public static func defaultCipher(for kind: Kind) -> String {
        switch kind {
        case .shadowsocks: ShadowsocksCipher.aes256GCM.rawValue
        case .vmess: VMessSecurity.auto.rawValue
        case .shadowsocksR: SSRCipher.aes256CFB.rawValue
        default: ""
        }
    }

    // MARK: - Compile to OutboundNode

    public func compile() throws -> OutboundNode {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedServer = server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedServer.isEmpty else {
            throw ConfigError.missingField("server")
        }
        guard (1...65535).contains(port),
              let endpoint = Endpoint(hostname: trimmedServer, port: UInt16(port))
        else {
            throw ConfigError.invalidPort("\(port)")
        }
        let resolvedName = trimmedName.isEmpty ? "\(trimmedServer):\(port)" : trimmedName

        let protocolConfig: ProtocolConfig
        switch kind {
        case .shadowsocks:
            let resolvedCipherName = cipher.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let ssCipher = ShadowsocksCipher(rawValue: resolvedCipherName.lowercased()) else {
                throw ConfigError.unsupportedCipher(resolvedCipherName)
            }
            guard !password.isEmpty else { throw ConfigError.missingField("password") }
            protocolConfig = .shadowsocks(
                server: endpoint,
                password: password,
                cipher: ssCipher,
                plugin: compiledSSPlugin()
            )

        case .vless:
            let trimmedUUID = uuid.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedUUID.isEmpty else { throw ConfigError.missingField("uuid") }
            let trimmedSNI = nonEmpty(sni)
            var realityConfig: REALITYConfig?
            if realityEnabled {
                let pubKey = realityPublicKey.trimmingCharacters(in: .whitespacesAndNewlines)
                let realitySNI = trimmedSNI ?? trimmedServer
                do {
                    realityConfig = try REALITYConfig(
                        publicKey: pubKey,
                        shortId: realityShortID.trimmingCharacters(in: .whitespacesAndNewlines),
                        serverName: realitySNI,
                        spiderX: realitySpiderX.trimmingCharacters(in: .whitespacesAndNewlines)
                    )
                } catch {
                    throw ConfigError.unsupportedValue("REALITY: \(error)")
                }
            }
            let effectiveTLS = tls || realityEnabled
            let cleanedALPN = alpn.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            protocolConfig = .vless(
                server: endpoint,
                uuid: trimmedUUID,
                sni: trimmedSNI,
                tls: effectiveTLS,
                reality: realityConfig,
                flow: nonEmpty(flow),
                skipCertVerify: skipCertVerify,
                alpn: cleanedALPN.isEmpty ? nil : cleanedALPN,
                network: compiledTransport()
            )

        case .trojan:
            guard !password.isEmpty else { throw ConfigError.missingField("password") }
            protocolConfig = .trojan(
                server: endpoint,
                password: password,
                sni: nonEmpty(sni),
                skipCertVerify: skipCertVerify,
                network: compiledTransport()
            )

        case .vmess:
            let trimmedUUID = uuid.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedUUID.isEmpty else { throw ConfigError.missingField("uuid") }
            let secName = cipher.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let security = VMessSecurity(rawValue: secName.isEmpty ? "auto" : secName) ?? .auto
            let cleanedALPN = alpn.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            let tlsSettings: TLSSettings? = tls ? TLSSettings(
                serverName: nonEmpty(sni),
                skipCertVerify: skipCertVerify,
                alpn: cleanedALPN.isEmpty ? nil : cleanedALPN
            ) : nil
            protocolConfig = .vmess(
                server: endpoint,
                uuid: trimmedUUID,
                security: security,
                tls: tlsSettings,
                network: compiledTransport()
            )

        case .anytls:
            guard !password.isEmpty else { throw ConfigError.missingField("password") }
            protocolConfig = .anytls(
                server: endpoint,
                password: password,
                sni: nonEmpty(sni) ?? trimmedServer,
                skipCertVerify: skipCertVerify,
                session: AnyTLSSessionConfig()
            )

        case .http:
            let creds: ProxyCredentials? = nonEmpty(username).map {
                ProxyCredentials(username: $0, password: password)
            }
            let tlsSettings: TLSSettings? = tls ? TLSSettings(
                serverName: nonEmpty(sni),
                skipCertVerify: skipCertVerify
            ) : nil
            protocolConfig = .http(
                server: endpoint,
                credentials: creds,
                tls: tlsSettings,
                headers: [:]
            )

        case .socks5:
            let creds: ProxyCredentials? = nonEmpty(username).map {
                ProxyCredentials(username: $0, password: password)
            }
            let tlsSettings: TLSSettings? = tls ? TLSSettings(
                serverName: nonEmpty(sni),
                skipCertVerify: skipCertVerify
            ) : nil
            protocolConfig = .socks5(
                server: endpoint,
                credentials: creds,
                tls: tlsSettings,
                udp: udp
            )

        case .shadowsocksR:
            guard !password.isEmpty else { throw ConfigError.missingField("password") }
            let cipherName = cipher.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard let ssrCipher = SSRCipher(rawValue: cipherName) else {
                throw ConfigError.unsupportedCipher(cipherName)
            }
            guard let proto = SSRProtocolKind(rawValue: ssrProtocol.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) else {
                throw ConfigError.unsupportedValue("SSR protocol \(ssrProtocol)")
            }
            guard let obfsKind = SSRObfsKind(rawValue: ssrObfs.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) else {
                throw ConfigError.unsupportedValue("SSR obfs \(ssrObfs)")
            }
            let settings = ShadowsocksRSettings(
                cipher: ssrCipher,
                protocolKind: proto,
                protocolParam: ssrProtocolParam.trimmingCharacters(in: .whitespacesAndNewlines),
                obfs: obfsKind,
                obfsParam: ssrObfsParam.trimmingCharacters(in: .whitespacesAndNewlines)
            )
            protocolConfig = .shadowsocksR(server: endpoint, password: password, settings: settings)
        }

        return OutboundNode(id: resolvedName, name: resolvedName, protocolConfig: protocolConfig)
    }

    private func compiledTransport() -> StreamTransport {
        switch transport {
        case .tcp:
            return .tcp
        case .ws:
            return .webSocket(WebSocketSettings.parsing(
                path: wsPath.isEmpty ? "/" : wsPath,
                host: nonEmpty(wsHost)
            ))
        case .httpUpgrade:
            return .httpUpgrade(HTTPUpgradeSettings(
                path: wsPath.isEmpty ? "/" : wsPath,
                host: nonEmpty(wsHost)
            ))
        case .grpc:
            return .grpc(GRPCSettings(serviceName: grpcServiceName.trimmingCharacters(in: .whitespacesAndNewlines)))
        }
    }

    private func compiledSSPlugin() -> ShadowsocksPlugin? {
        switch ssPlugin {
        case .none:
            return nil
        case .obfsHTTP:
            return .obfs(SimpleObfsSettings(
                mode: .http,
                host: nonEmpty(ssPluginHost) ?? "bing.com",
                path: ssPluginPath.isEmpty ? "/" : ssPluginPath
            ))
        case .obfsTLS:
            return .obfs(SimpleObfsSettings(
                mode: .tls,
                host: nonEmpty(ssPluginHost) ?? "bing.com"
            ))
        case .v2rayWS:
            let ws = WebSocketSettings(
                path: ssPluginPath.isEmpty ? "/" : ssPluginPath,
                host: nonEmpty(ssPluginHost)
            )
            let tlsSettings: TLSSettings? = ssPluginTLS ? TLSSettings(
                serverName: nonEmpty(ssPluginHost),
                skipCertVerify: skipCertVerify
            ) : nil
            return .v2ray(webSocket: ws, tls: tlsSettings, mux: ssPluginMux)
        }
    }

    private func nonEmpty(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    // MARK: - Snapshot from OutboundNode

    public init?(from node: OutboundNode, groupNames: [String] = []) {
        switch node.protocolConfig {
        case .direct:
            return nil

        case .shadowsocks(let server, let password, let cipher, let plugin):
            var pluginKind: ShadowsocksPluginKind = .none
            var pluginHost = ""
            var pluginPath = "/"
            var pluginTLS = false
            var pluginMux = true
            var skipVerify = false
            if let plugin {
                switch plugin {
                case .obfs(let opts):
                    pluginKind = opts.mode == .tls ? .obfsTLS : .obfsHTTP
                    pluginHost = opts.host
                    pluginPath = opts.path
                case .v2ray(let ws, let tls, let mux):
                    pluginKind = .v2rayWS
                    pluginHost = ws.host ?? tls?.serverName ?? ""
                    pluginPath = ws.path
                    pluginTLS = tls != nil
                    skipVerify = tls?.skipCertVerify ?? false
                    pluginMux = mux
                }
            }
            self.init(
                name: node.name,
                kind: .shadowsocks,
                server: server.host.description,
                port: Int(server.port),
                password: password,
                cipher: cipher.rawValue,
                skipCertVerify: skipVerify,
                ssPlugin: pluginKind,
                ssPluginHost: pluginHost,
                ssPluginPath: pluginPath,
                ssPluginTLS: pluginTLS,
                ssPluginMux: pluginMux,
                groupNames: groupNames
            )

        case .vless(let server, let uuid, let sni, let tls, let reality, let flow, let skipCertVerify, let alpn, let network):
            let (tKind, wsPath, wsHost, grpcSvc) = Self.decompose(transport: network)
            self.init(
                name: node.name,
                kind: .vless,
                server: server.host.description,
                port: Int(server.port),
                uuid: uuid,
                tls: tls,
                sni: sni ?? reality?.serverName ?? "",
                skipCertVerify: skipCertVerify,
                alpn: alpn ?? [],
                flow: flow ?? "",
                realityEnabled: reality != nil,
                realityPublicKey: reality?.publicKey ?? "",
                realityShortID: reality?.shortId ?? "",
                realitySpiderX: reality?.spiderX ?? "",
                transport: tKind,
                wsPath: wsPath,
                wsHost: wsHost,
                grpcServiceName: grpcSvc,
                groupNames: groupNames
            )

        case .trojan(let server, let password, let sni, let skipCertVerify, let network):
            let (tKind, wsPath, wsHost, grpcSvc) = Self.decompose(transport: network)
            self.init(
                name: node.name,
                kind: .trojan,
                server: server.host.description,
                port: Int(server.port),
                password: password,
                tls: true,
                sni: sni ?? "",
                skipCertVerify: skipCertVerify,
                transport: tKind,
                wsPath: wsPath,
                wsHost: wsHost,
                grpcServiceName: grpcSvc,
                groupNames: groupNames
            )

        case .vmess(let server, let uuid, let security, let tls, let network):
            let (tKind, wsPath, wsHost, grpcSvc) = Self.decompose(transport: network)
            self.init(
                name: node.name,
                kind: .vmess,
                server: server.host.description,
                port: Int(server.port),
                uuid: uuid,
                cipher: security.rawValue,
                tls: tls != nil,
                sni: tls?.serverName ?? "",
                skipCertVerify: tls?.skipCertVerify ?? false,
                alpn: tls?.alpn ?? [],
                transport: tKind,
                wsPath: wsPath,
                wsHost: wsHost,
                grpcServiceName: grpcSvc,
                groupNames: groupNames
            )

        case .anytls(let server, let password, let sni, let skipCertVerify, _):
            self.init(
                name: node.name,
                kind: .anytls,
                server: server.host.description,
                port: Int(server.port),
                password: password,
                tls: true,
                sni: sni,
                skipCertVerify: skipCertVerify,
                groupNames: groupNames
            )

        case .http(let server, let credentials, let tls, _):
            self.init(
                name: node.name,
                kind: .http,
                server: server.host.description,
                port: Int(server.port),
                password: credentials?.password ?? "",
                username: credentials?.username ?? "",
                tls: tls != nil,
                sni: tls?.serverName ?? "",
                skipCertVerify: tls?.skipCertVerify ?? false,
                groupNames: groupNames
            )

        case .socks5(let server, let credentials, let tls, let udp):
            self.init(
                name: node.name,
                kind: .socks5,
                server: server.host.description,
                port: Int(server.port),
                password: credentials?.password ?? "",
                username: credentials?.username ?? "",
                tls: tls != nil,
                sni: tls?.serverName ?? "",
                skipCertVerify: tls?.skipCertVerify ?? false,
                udp: udp,
                groupNames: groupNames
            )

        case .shadowsocksR(let server, let password, let settings):
            self.init(
                name: node.name,
                kind: .shadowsocksR,
                server: server.host.description,
                port: Int(server.port),
                password: password,
                cipher: settings.cipher.rawValue,
                ssrProtocol: settings.protocolKind.rawValue,
                ssrProtocolParam: settings.protocolParam,
                ssrObfs: settings.obfs.rawValue,
                ssrObfsParam: settings.obfsParam,
                groupNames: groupNames
            )
        }
    }

    private static func decompose(transport: StreamTransport) -> (TransportKind, String, String, String) {
        switch transport {
        case .tcp:
            return (.tcp, "/", "", "")
        case .webSocket(let ws):
            return (.ws, ws.path, ws.host ?? "", "")
        case .httpUpgrade(let hu):
            return (.httpUpgrade, hu.path, hu.host ?? "", "")
        case .grpc(let grpc):
            return (.grpc, "/", "", grpc.serviceName)
        }
    }

    // MARK: - Share URI Parsing

    /// Parses a single proxy share link (`ss://`, `vless://`, `vmess://`,
    /// `trojan://`, `anytls://`, `socks5://`, `http://`, `https://`, `ssr://`).
    public static func parseURI(_ raw: String) -> Result<OverlayNode, OverlayNodeURIError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .failure(.empty) }
        guard let schemeRange = trimmed.range(of: "://") else {
            return .failure(.invalidFormat)
        }
        let scheme = trimmed[..<schemeRange.lowerBound].lowercased()

        // Distinguish subscription URLs (`https://example.com/sub?token=...`) from HTTP(S) proxy URIs.
        if scheme == "http" || scheme == "https" {
            if let httpProxy = parseHTTPProxyURI(trimmed, isTLS: scheme == "https") {
                return .success(httpProxy)
            }
            if let url = URL(string: trimmed), url.host != nil {
                return .failure(.subscriptionURL(url))
            }
            return .failure(.invalidFormat)
        }

        switch scheme {
        case "hysteria2", "hy2":
            return .failure(.unsupportedProtocol("Hysteria2"))
        case "hysteria":
            return .failure(.unsupportedProtocol("Hysteria"))
        case "tuic":
            return .failure(.unsupportedProtocol("TUIC"))
        case "wireguard", "wg":
            return .failure(.unsupportedProtocol("WireGuard"))
        default:
            break
        }

        // Reuse the battle-tested `ProxyURIList` -> `ClashConfigParser` pipeline
        // so all edge cases (SIP002, SS 2022, REALITY, VMess JSON, SSR, plugins)
        // stay 100% consistent with subscription imports.
        guard let yaml = ProxyURIList.clashYAML(from: trimmed) else {
            return .failure(.invalidFormat)
        }
        do {
            let parsed = try ClashConfigParser().parseWithWarnings(rawString: yaml)
            if let outbound = parsed.nodeManager.nodesByID.values.first,
               let overlayNode = OverlayNode(from: outbound)
            {
                return .success(overlayNode)
            }
            if let proxyWarning = parsed.warnings.first(where: { $0.kind == .proxy }) {
                return .failure(.unsupportedProtocol(proxyWarning.reason))
            }
            return .failure(.invalidFormat)
        } catch {
            return .failure(.invalidFormat)
        }
    }

    /// Parses one or more share links (newline-separated or Base64-wrapped).
    public static func parseURIList(_ text: String) -> OverlayNodeBatchParseResult {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return OverlayNodeBatchParseResult() }

        let expanded: String
        if !trimmed.contains("://"),
           let decoded = ProxyURIList.decodeBase64(trimmed),
           decoded.contains("://")
        {
            expanded = decoded
        } else {
            expanded = trimmed
        }

        let lines = expanded
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }

        if lines.count == 1, case .failure(.subscriptionURL(let url)) = parseURI(lines[0]) {
            return OverlayNodeBatchParseResult(subscriptionURL: url)
        }

        var result = OverlayNodeBatchParseResult()
        var unsupportedSet = Set<String>()
        for line in lines {
            switch parseURI(line) {
            case .success(let node):
                result.nodes.append(node)
            case .failure(.unsupportedProtocol(let proto)):
                if unsupportedSet.insert(proto).inserted {
                    result.unsupportedProtocols.append(proto)
                }
            case .failure(.subscriptionURL(let url)):
                if result.subscriptionURL == nil { result.subscriptionURL = url }
                result.skippedLines += 1
            case .failure:
                result.skippedLines += 1
            }
        }
        return result
    }

    /// Accepts `http://user:pass@host:port#name` or `https://host:port#name` only
    /// when it has an explicit port and no subscription path/query.
    private static func parseHTTPProxyURI(_ raw: String, isTLS: Bool) -> OverlayNode? {
        guard let components = URLComponents(string: raw),
              let host = components.host, !host.isEmpty,
              let port = components.port, (1...65535).contains(port)
        else { return nil }

        // A real subscription URL usually carries a non-empty path or query.
        let path = components.path
        let hasPath = !path.isEmpty && path != "/"
        let hasQuery = !(components.query ?? "").isEmpty
        if hasPath || hasQuery {
            return nil
        }

        let name = components.fragment?.removingPercentEncoding
            .flatMap { $0.isEmpty ? nil : $0 } ?? "\(host):\(port)"
        return OverlayNode(
            name: name,
            kind: .http,
            server: host,
            port: port,
            password: components.password ?? "",
            username: components.user ?? "",
            tls: isTLS
        )
    }

    // MARK: - Share URI Serialization

    /// Encodes this node as a standard share URI (`ss://`, `vless://`, `trojan://`,
    /// `vmess://`, `anytls://`, `http(s)://`, `socks5://`, `ssr://`).
    public var shareURI: String? {
        let host = server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, (1...65535).contains(port) else { return nil }
        let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        let displayName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let fragment = percentEncodeFragment(displayName.isEmpty ? "\(host):\(port)" : displayName)

        switch kind {
        case .shadowsocks:
            let method = cipher.isEmpty ? Self.defaultCipher(for: .shadowsocks) : cipher
            let userInfo: String
            if ShadowsocksCipher(rawValue: method.lowercased())?.is2022 == true {
                userInfo = "\(percentEncodeUserInfo(method)):\(percentEncodeUserInfo(password))"
            } else {
                userInfo = Data("\(method):\(password)".utf8).base64EncodedString()
            }
            var query = ""
            if let pluginValue = encodedSSPluginQuery() {
                query = "/?plugin=\(percentEncodeQueryValue(pluginValue))"
            }
            return "ss://\(userInfo)@\(formattedHost):\(port)\(query)#\(fragment)"

        case .vless:
            guard !uuid.isEmpty else { return nil }
            var items: [(String, String)] = [("encryption", "none")]
            if realityEnabled {
                items.append(("security", "reality"))
                if !realityPublicKey.isEmpty { items.append(("pbk", realityPublicKey)) }
                if !realityShortID.isEmpty { items.append(("sid", realityShortID)) }
                if !realitySpiderX.isEmpty { items.append(("spx", realitySpiderX)) }
            } else if tls {
                items.append(("security", "tls"))
            } else {
                items.append(("security", "none"))
            }
            if !sni.isEmpty { items.append(("sni", sni)) }
            if !flow.isEmpty { items.append(("flow", flow)) }
            if skipCertVerify { items.append(("allowInsecure", "1")) }
            if !alpn.isEmpty { items.append(("alpn", alpn.joined(separator: ","))) }
            items += encodedTransportQuery()
            return "vless://\(percentEncodeUserInfo(uuid))@\(formattedHost):\(port)?\(buildQuery(items))#\(fragment)"

        case .trojan:
            guard !password.isEmpty else { return nil }
            var items: [(String, String)] = []
            if !sni.isEmpty { items.append(("sni", sni)) }
            if skipCertVerify { items.append(("allowInsecure", "1")) }
            if !alpn.isEmpty { items.append(("alpn", alpn.joined(separator: ","))) }
            items += encodedTransportQuery()
            let query = items.isEmpty ? "" : "?\(buildQuery(items))"
            return "trojan://\(percentEncodeUserInfo(password))@\(formattedHost):\(port)\(query)#\(fragment)"

        case .vmess:
            guard !uuid.isEmpty else { return nil }
            var payload: [String: Any] = [
                "v": "2",
                "ps": displayName.isEmpty ? "\(host):\(port)" : displayName,
                "add": host,
                "port": String(port),
                "id": uuid,
                "aid": "0",
                "scy": cipher.isEmpty ? "auto" : cipher,
                "tls": tls ? "tls" : "",
            ]
            if tls && !sni.isEmpty { payload["sni"] = sni }
            if tls && !alpn.isEmpty { payload["alpn"] = alpn.joined(separator: ",") }
            switch transport {
            case .tcp:
                payload["net"] = "tcp"
                payload["type"] = "none"
            case .ws:
                payload["net"] = "ws"
                payload["path"] = wsPath.isEmpty ? "/" : wsPath
                if !wsHost.isEmpty { payload["host"] = wsHost }
            case .httpUpgrade:
                payload["net"] = "httpupgrade"
                payload["path"] = wsPath.isEmpty ? "/" : wsPath
                if !wsHost.isEmpty { payload["host"] = wsHost }
            case .grpc:
                payload["net"] = "grpc"
                payload["path"] = grpcServiceName
            }
            guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else {
                return nil
            }
            return "vmess://\(data.base64EncodedString())"

        case .anytls:
            guard !password.isEmpty else { return nil }
            var items: [(String, String)] = []
            if !sni.isEmpty { items.append(("sni", sni)) }
            if skipCertVerify { items.append(("insecure", "1")) }
            let query = items.isEmpty ? "" : "?\(buildQuery(items))"
            return "anytls://\(percentEncodeUserInfo(password))@\(formattedHost):\(port)\(query)#\(fragment)"

        case .http:
            let scheme = tls ? "https" : "http"
            let auth = username.isEmpty ? "" : "\(percentEncodeUserInfo(username)):\(percentEncodeUserInfo(password))@"
            return "\(scheme)://\(auth)\(formattedHost):\(port)#\(fragment)"

        case .socks5:
            let auth = username.isEmpty ? "" : "\(percentEncodeUserInfo(username)):\(percentEncodeUserInfo(password))@"
            return "socks5://\(auth)\(formattedHost):\(port)#\(fragment)"

        case .shadowsocksR:
            let method = cipher.isEmpty ? Self.defaultCipher(for: .shadowsocksR) : cipher
            let base = "\(host):\(port):\(ssrProtocol):\(method):\(ssrObfs):\(base64URL(password))"
            var params: [String] = []
            if !ssrObfsParam.isEmpty { params.append("obfsparam=\(base64URL(ssrObfsParam))") }
            if !ssrProtocolParam.isEmpty { params.append("protoparam=\(base64URL(ssrProtocolParam))") }
            if !displayName.isEmpty { params.append("remarks=\(base64URL(displayName))") }
            let full = params.isEmpty ? base : "\(base)/?\(params.joined(separator: "&"))"
            return "ssr://\(base64URL(full))"
        }
    }

    private func encodedTransportQuery() -> [(String, String)] {
        switch transport {
        case .tcp:
            return [("type", "tcp")]
        case .ws:
            var out: [(String, String)] = [("type", "ws"), ("path", wsPath.isEmpty ? "/" : wsPath)]
            if !wsHost.isEmpty { out.append(("host", wsHost)) }
            return out
        case .httpUpgrade:
            var out: [(String, String)] = [("type", "httpupgrade"), ("path", wsPath.isEmpty ? "/" : wsPath)]
            if !wsHost.isEmpty { out.append(("host", wsHost)) }
            return out
        case .grpc:
            var out: [(String, String)] = [("type", "grpc")]
            if !grpcServiceName.isEmpty { out.append(("serviceName", grpcServiceName)) }
            return out
        }
    }

    private func encodedSSPluginQuery() -> String? {
        switch ssPlugin {
        case .none:
            return nil
        case .obfsHTTP:
            var parts = ["obfs-local", "obfs=http"]
            if !ssPluginHost.isEmpty { parts.append("obfs-host=\(ssPluginHost)") }
            if !ssPluginPath.isEmpty && ssPluginPath != "/" { parts.append("obfs-uri=\(ssPluginPath)") }
            return parts.joined(separator: ";")
        case .obfsTLS:
            var parts = ["obfs-local", "obfs=tls"]
            if !ssPluginHost.isEmpty { parts.append("obfs-host=\(ssPluginHost)") }
            return parts.joined(separator: ";")
        case .v2rayWS:
            var parts = ["v2ray-plugin", "mode=websocket"]
            if ssPluginTLS { parts.append("tls") }
            if !ssPluginHost.isEmpty { parts.append("host=\(ssPluginHost)") }
            if !ssPluginPath.isEmpty { parts.append("path=\(ssPluginPath)") }
            if !ssPluginMux { parts.append("mux=0") }
            return parts.joined(separator: ";")
        }
    }

    private func buildQuery(_ items: [(String, String)]) -> String {
        items.map { "\($0.0)=\(percentEncodeQueryValue($0.1))" }.joined(separator: "&")
    }

    private func percentEncodeUserInfo(_ text: String) -> String {
        var allowed = CharacterSet.urlUserAllowed
        allowed.remove(charactersIn: ":@/?#")
        return text.addingPercentEncoding(withAllowedCharacters: allowed) ?? text
    }

    private func percentEncodeQueryValue(_ text: String) -> String {
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "&=?+#")
        return text.addingPercentEncoding(withAllowedCharacters: allowed) ?? text
    }

    private func percentEncodeFragment(_ text: String) -> String {
        text.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? text
    }

    private func base64URL(_ text: String) -> String {
        Data(text.utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

public extension OutboundNode {
    /// Shareable proxy URI (`ss://`, `vless://`, …), or `nil` for `DIRECT`.
    var shareURI: String? {
        OverlayNode(from: self)?.shareURI
    }
}
