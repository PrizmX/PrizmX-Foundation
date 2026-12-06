import Foundation
import Testing
@testable import PrizmXConfig
import PrizmXNodes
import PrizmXProtocols

@Suite("OverlayNode")
struct OverlayNodeTests {

    @Test("Compiles and round-trips Shadowsocks, VLESS, Trojan, VMess, AnyTLS, HTTP, SOCKS5, SSR")
    func roundTripsAllProtocols() throws {
        let realityPubKey = Data(repeating: 0x42, count: 32).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        let samples: [OverlayNode] = [
            OverlayNode(
                name: "SS Tokyo",
                kind: .shadowsocks,
                server: "ss.example.com",
                port: 8388,
                password: "secret-pass",
                cipher: "aes-256-gcm"
            ),
            OverlayNode(
                name: "SS Obfs",
                kind: .shadowsocks,
                server: "obfs.example.com",
                port: 443,
                password: "pass",
                cipher: "chacha20-ietf-poly1305",
                ssPlugin: .obfsHTTP,
                ssPluginHost: "bing.com",
                ssPluginPath: "/test"
            ),
            OverlayNode(
                name: "VLESS Reality",
                kind: .vless,
                server: "vless.example.com",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                tls: true,
                sni: "www.apple.com",
                flow: "xtls-rprx-vision",
                realityEnabled: true,
                realityPublicKey: realityPubKey,
                realityShortID: "01234567"
            ),
            OverlayNode(
                name: "Trojan gRPC",
                kind: .trojan,
                server: "trojan.example.com",
                port: 443,
                password: "trojan-password",
                tls: true,
                sni: "cdn.example.com",
                transport: .grpc,
                grpcServiceName: "my-grpc"
            ),
            OverlayNode(
                name: "VMess WS",
                kind: .vmess,
                server: "vmess.example.com",
                port: 443,
                uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                cipher: "aes-128-gcm",
                tls: true,
                sni: "ws.example.com",
                transport: .ws,
                wsPath: "/ws",
                wsHost: "ws.example.com"
            ),
            OverlayNode(
                name: "AnyTLS SG",
                kind: .anytls,
                server: "anytls.example.com",
                port: 8443,
                password: "anytls-password",
                tls: true,
                sni: "anytls.example.com",
                skipCertVerify: true
            ),
            OverlayNode(
                name: "HTTPS Proxy",
                kind: .http,
                server: "proxy.example.com",
                port: 8080,
                password: "p",
                username: "u",
                tls: true
            ),
            OverlayNode(
                name: "SOCKS5 Home",
                kind: .socks5,
                server: "127.0.0.1",
                port: 1080,
                password: "p",
                username: "u"
            ),
            OverlayNode(
                name: "SSR Legacy",
                kind: .shadowsocksR,
                server: "ssr.example.com",
                port: 8389,
                password: "ssr-pass",
                cipher: "aes-256-cfb",
                ssrProtocol: "auth_aes128_md5",
                ssrProtocolParam: "123:abc",
                ssrObfs: "tls1.2_ticket_auth",
                ssrObfsParam: "cloudflare.com"
            ),
        ]

        for sample in samples {
            let compiled = try sample.compile()
            #expect(compiled.name == sample.name)
            let uri = try #require(compiled.shareURI, "Missing shareURI for \(sample.name)")
            let reparsed = try OverlayNode.parseURI(uri).get()
            let recompiled = try reparsed.compile()
            #expect(recompiled.name == compiled.name)
            #expect(recompiled.protocolConfig.typeName == compiled.protocolConfig.typeName)
            #expect(recompiled.protocolConfig.serverEndpoint == compiled.protocolConfig.serverEndpoint)
        }
    }

    @Test("Distinguishes subscription URLs and unsupported protocols in URI batch parsing")
    func parsesBatchAndSubscriptionURL() {
        let sub = OverlayNode.parseURIList("https://panel.example.com/api/v1/client/subscribe?token=abc")
        #expect(sub.nodes.isEmpty)
        #expect(sub.subscriptionURL?.host == "panel.example.com")

        let rawList = """
        ss://YWVzLTI1Ni1nY206cGFzcw==@ss.example.com:8388#NodeA
        hysteria2://secret@hy.example.com:443#HY2
        trojan://pwd@tr.example.com:443?sni=tr.example.com#NodeB
        not-a-link
        """
        let batch = OverlayNode.parseURIList(rawList)
        #expect(batch.nodes.count == 2)
        #expect(batch.nodes.map(\.name) == ["NodeA", "NodeB"])
        #expect(batch.unsupportedProtocols == ["Hysteria2"])
        #expect(batch.skippedLines == 1)

        let base64 = Data(rawList.utf8).base64EncodedString()
        let decodedBatch = OverlayNode.parseURIList(base64)
        #expect(decodedBatch.nodes.count == 2)
    }

    @Test("ProfileOverlay applies overlay nodes and injects them into target groups")
    func overlayAppliesNodesAndGroups() throws {
        let baseYAML = """
        proxies:
          - name: BaseNode
            type: ss
            server: 1.1.1.1
            port: 8388
            cipher: aes-256-gcm
            password: base
        proxy-groups:
          - name: Proxy
            type: select
            proxies:
              - BaseNode
              - DIRECT
        rules:
          - MATCH,Proxy
        """

        let manual = OverlayNode(
            name: "ManualJP",
            kind: .trojan,
            server: "jp.example.com",
            port: 443,
            password: "pwd",
            tls: true,
            sni: "jp.example.com",
            groupNames: ["Proxy"]
        )
        let overlay = ProfileOverlay(nodes: [manual])

        let parsed = try ConfigAdapter.parse(rawString: baseYAML, overlay: overlay)
        #expect(parsed.1.node(id: "ManualJP") != nil)
        let proxyGroup = try #require(parsed.1.group(named: "Proxy"))
        #expect(proxyGroup.nodeIDs == ["BaseNode", "DIRECT", "ManualJP"])

        // Legacy overlay JSON without `nodes` still decodes cleanly.
        let legacyJSON = Data(#"{"version":1,"rules":[],"groups":[]}"#.utf8)
        let decodedLegacy = try JSONDecoder().decode(ProfileOverlay.self, from: legacyJSON)
        #expect(decodedLegacy.nodes.isEmpty)
    }
}
