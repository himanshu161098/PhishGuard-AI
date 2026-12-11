import Foundation

public enum ThreatClassification: String, Codable, Sendable {
    case safe
    case phishing
    case uncertain
    case unavailable

    public init(fromRaw raw: String) {
        self = ThreatClassification(rawValue: raw.lowercased()) ?? .unavailable
    }
}

public enum PolicyDecision: String, Codable, Sendable {
    case allow
    case block
    case warn
    case notChecked = "not_checked"

    public init(fromRaw raw: String) {
        self = PolicyDecision(rawValue: raw.lowercased()) ?? .notChecked
    }
}

public struct HealthResponse: Codable, Equatable, Sendable {
    public let status: String
    public let modelLoaded: Bool
    public let modelVersion: String
    public let tiProviders: [String: String]
    public let apiVersion: String
    public let serverTime: String

    enum CodingKeys: String, CodingKey {
        case status
        case modelLoaded = "model_loaded"
        case modelVersion = "model_version"
        case tiProviders = "ti_providers"
        case apiVersion = "api_version"
        case serverTime = "server_time"
    }

    public init(
        status: String = "unavailable",
        modelLoaded: Bool = false,
        modelVersion: String = "none",
        tiProviders: [String: String] = [:],
        apiVersion: String = "v1",
        serverTime: String = ""
    ) {
        self.status = status
        self.modelLoaded = modelLoaded
        self.modelVersion = modelVersion
        self.tiProviders = tiProviders
        self.apiVersion = apiVersion
        self.serverTime = serverTime
    }
}

public struct ScanRequest: Codable, Sendable {
    public let url: String

    public init(url: String) {
        self.url = url
    }
}

public struct ScanResponse: Codable, Equatable, Sendable {
    public let requestId: String
    public let url: String
    public let classification: String
    public let decision: String
    public let reasonCodes: [String]
    public let modelVersion: String
    public let checkedAt: String
    public let userMessage: String
    public let confidenceNote: String?

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case url
        case classification
        case decision
        case reasonCodes = "reason_codes"
        case modelVersion = "model_version"
        case checkedAt = "checked_at"
        case userMessage = "user_message"
        case confidenceNote = "confidence_note"
    }

    public var threatClassification: ThreatClassification {
        ThreatClassification(fromRaw: classification)
    }

    public var policyDecision: PolicyDecision {
        PolicyDecision(fromRaw: decision)
    }
}

public struct HistoryEntry: Codable, Equatable, Identifiable, Sendable {
    public let requestId: String
    public let url: String
    public let classification: String
    public let decision: String
    public let reasonCodes: [String]
    public let modelVersion: String
    public let checkedAt: String

    public var id: String { requestId }

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case url
        case classification
        case decision
        case reasonCodes = "reason_codes"
        case modelVersion = "model_version"
        case checkedAt = "checked_at"
    }
}

public struct HistoryResponse: Codable, Equatable, Sendable {
    public let entries: [HistoryEntry]
    public let total: Int
    public let limit: Int
    public let offset: Int
}

public struct DeleteHistoryResponse: Codable, Equatable, Sendable {
    public let message: String
    public let deletedCount: Int

    enum CodingKeys: String, CodingKey {
        case message
        case deletedCount = "deleted_count"
    }
}

public struct ThreatRuleItem: Codable, Equatable, Identifiable, Sendable {
    public let id: Int
    public let domain: String
    public let reason: String
    public let source: String
    public let expiresAt: String?

    enum CodingKeys: String, CodingKey {
        case id
        case domain
        case reason
        case source
        case expiresAt = "expires_at"
    }
}

public struct ThreatRulesResponse: Codable, Equatable, Sendable {
    public let rules: [ThreatRuleItem]
    public let count: Int
}

public struct ApiErrorEnvelope: Codable, Equatable, Sendable {
    public let error: String
    public let message: String
    public let statusCode: Int
    public let requestId: String?

    enum CodingKeys: String, CodingKey {
        case error
        case message
        case statusCode = "status_code"
        case requestId = "request_id"
    }
}
