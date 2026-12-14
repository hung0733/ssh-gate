import Foundation

public enum ConnectionState: Equatable {
    case disconnected
    case connecting
    case connected
}

public struct AccessRequest: Codable, Identifiable, Equatable {
    public let id: String
    public let serverId: String
    public let host: String
    public let port: Int
    public let targetLinuxUser: String
    public let principal: String
    public let publicKey: String
    public let keyFingerprint: String
    public let reason: String
    public let ttlSeconds: Int
    public let status: String
    public let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case id
        case serverId = "server_id"
        case host
        case port
        case targetLinuxUser = "target_linux_user"
        case principal
        case publicKey = "public_key"
        case keyFingerprint = "key_fingerprint"
        case reason
        case ttlSeconds = "ttl_seconds"
        case status
        case expiresAt = "expires_at"
    }

    public var expiresAtEpochSec: TimeInterval {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = fmt.date(from: expiresAt) {
            return d.timeIntervalSince1970
        }
        fmt.formatOptions = [.withInternetDateTime]
        return fmt.date(from: expiresAt)?.timeIntervalSince1970 ?? 0
    }
}

public struct WsEnvelope: Codable {
    public let type: String
    public let request: AccessRequest?
    public let requests: [AccessRequest]?
    public let requestId: String?
    public let message: String?

    enum CodingKeys: String, CodingKey {
        case type
        case request
        case requests
        case requestId = "request_id"
        case message
    }
}

public struct CaEntry: Codable {
    public let id: String
    public let label: String
    public let fingerprint: String
}

public struct CaListResponse: Codable {
    public let cas: [CaEntry]
}
