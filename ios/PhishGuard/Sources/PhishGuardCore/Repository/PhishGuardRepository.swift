import Foundation

/// High-level repository shared by the iOS SwiftUI App and Safari Web Extension native handler.
public final class PhishGuardRepository: Sendable {
    private let apiClient: PhishGuardAPIClient
    private let preferences: PreferencesStore
    private let tokenStore: TokenStore

    public init(
        apiClient: PhishGuardAPIClient = PhishGuardAPIClient(),
        preferences: PreferencesStore = AppGroupPreferences(),
        tokenStore: TokenStore = KeychainTokenStore()
    ) {
        self.apiClient = apiClient
        self.preferences = preferences
        self.tokenStore = tokenStore
    }

    public func fetchHealth() async -> APIResult<HealthResponse> {
        await apiClient.fetchHealth(baseURL: preferences.backendURL)
    }

    public func scanURL(_ url: String) async -> APIResult<ScanResponse> {
        await apiClient.scanURL(
            targetURL: url,
            baseURL: preferences.backendURL,
            token: tokenStore.getToken(),
            consentAccepted: preferences.consentAccepted
        )
    }

    public func fetchHistory(limit: Int = 50, offset: Int = 0) async -> APIResult<HistoryResponse> {
        await apiClient.fetchHistory(
            baseURL: preferences.backendURL,
            token: tokenStore.getToken(),
            limit: limit,
            offset: offset
        )
    }

    public func clearHistory() async -> APIResult<DeleteHistoryResponse> {
        await apiClient.clearHistory(
            baseURL: preferences.backendURL,
            token: tokenStore.getToken()
        )
    }

    public func fetchThreatRules() async -> APIResult<ThreatRulesResponse> {
        guard preferences.consentAccepted && !preferences.extensionPaused else {
            return .consentRequired("Consent is required and extension protection must be active.")
        }
        return await apiClient.fetchThreatRules(
            baseURL: preferences.backendURL,
            token: tokenStore.getToken()
        )
    }
}
