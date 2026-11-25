import Foundation
import PrizmXProtocols

/// Autonomous system numbers from a GeoLite2-ASN database (mihomo's
/// `ASN.mmdb`), for `IP-ASN` / `SRC-IP-ASN` rules.
public final class ASNMatcher: Sendable {
    private let database: GeoIPMatcher

    public convenience init(contentsOf url: URL) throws {
        try self.init(database: GeoIPMatcher(contentsOf: url))
    }

    public convenience init(data: Data) throws {
        try self.init(database: GeoIPMatcher(data: data))
    }

    private init(database: GeoIPMatcher) throws {
        // A country database reads fine but holds no ASN.
        guard database.databaseType?.contains("ASN") == true else { throw GeoIPError.invalidMetadata }
        self.database = database
    }

    public func lookup(ipv4 address: IPv4Address) -> UInt32? {
        database.record(ipv4: address) { GeoIPMatcher.readASNumber(&$0) }
    }

    public func lookup(ipv6 address: IPv6Address) -> UInt32? {
        database.record(ipv6: address) { GeoIPMatcher.readASNumber(&$0) }
    }

    public func lookupRecord(ip: String) -> ASNRecord? {
        if let v4 = IPv4Address(parsing: ip) {
            return database.record(ipv4: v4) { GeoIPMatcher.readASRecord(&$0) }
        }
        if let v6 = IPv6Address(parsing: ip) {
            return database.record(ipv6: v6) { GeoIPMatcher.readASRecord(&$0) }
        }
        return nil
    }
}

/// Autonomous system number and organization name from `ASN.mmdb`.
public struct ASNRecord: Sendable, Hashable {
    public var number: UInt32
    public var organization: String?

    public init(number: UInt32, organization: String? = nil) {
        self.number = number
        self.organization = organization
    }
}
