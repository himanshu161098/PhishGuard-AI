import Foundation
import PhishGuardCore

@MainActor
final class MainViewModel: ObservableObject {
    @Published var initialized = false
    @Published var onboardingCompleted = false
    @Published var consentAccepted: Bool
    @Published var extensionPaused: Bool
    @Published var notificationsEnabled: Bool
    @Published var backendURL: String
    @Published var hasToken: Bool

    @Published var healthLoading = false
    @Published var backendAvailable = false
    @Published var health: HealthResponse?
    @Published var healthError: String?

    @Published var scanInput = ""
    @Published var scanLoading = false
    @Published var lastScanResult: ScanResponse?
    @Published var scanError: String?

    @Published var historyLoading = false
    @Published var historyEntries: [HistoryEntry] = []
    @Published var historySearchQuery = ""
    @Published var historyFilter = "all"
    @Published var historyError: String?

    @Published var settingsMessage: String?

    private let repository: PhishGuardRepository
    private let preferences: PreferencesStore
    private let tokenStore: TokenStore

    init(
        repository: PhishGuardRepository = PhishGuardRepository(),
        preferences: PreferencesStore = AppGroupPreferences(),
        tokenStore: TokenStore = KeychainTokenStore()
    ) {
        self.repository = repository
        self.preferences = preferences
        self.tokenStore = tokenStore

        self.consentAccepted = preferences.consentAccepted
        self.onboardingCompleted = preferences.consentAccepted
        self.extensionPaused = preferences.extensionPaused
        self.notificationsEnabled = preferences.notificationsEnabled
        self.backendURL = preferences.backendURL
        self.hasToken = !tokenStore.getToken().isEmpty
    }

    var filteredHistory: [HistoryEntry] {
        historyEntries.filter { entry in
            let matchesFilter = historyFilter == "all" ||
                entry.classification.caseInsensitiveCompare(historyFilter) == .orderedSame
            let query = historySearchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            let matchesQuery = query.isEmpty ||
                entry.url.localizedCaseInsensitiveContains(query) ||
                entry.classification.localizedCaseInsensitiveContains(query)
            return matchesFilter && matchesQuery
        }
    }

    func initializeApp() async {
        await refreshHealth()
        if consentAccepted && hasToken {
            await refreshHistory()
        }
        initialized = true
    }

    func completeOnboarding() {
        onboardingCompleted = true
    }

    func acceptConsent() {
        preferences.consentAccepted = true
        consentAccepted = true
        onboardingCompleted = true
        scanError = nil
    }

    func revokeConsent() {
        preferences.consentAccepted = false
        consentAccepted = false
        settingsMessage = "Privacy consent revoked. App and Safari extension scanning paused."
    }

    func toggleExtensionPaused(_ paused: Bool) {
        preferences.extensionPaused = paused
        extensionPaused = paused
    }

    func refreshHealth() async {
        healthLoading = true
        healthError = nil
        switch await repository.fetchHealth() {
        case let .success(resp):
            backendAvailable = true
            health = resp
            healthError = nil
        case let .unavailable(msg), let .validationError(msg):
            backendAvailable = false
            health = nil
            healthError = msg
        default:
            backendAvailable = false
        }
        healthLoading = false
    }

    func scanCurrentInput() async -> Bool {
        scanLoading = true
        scanError = nil
        defer { scanLoading = false }

        switch await repository.scanURL(scanInput) {
        case let .success(result):
            lastScanResult = result
            await refreshHistory()
            return true
        case let .consentRequired(msg),
             let .validationError(msg),
             let .authError(msg),
             let .unavailable(msg):
            scanError = msg
            return false
        }
    }

    func refreshHistory() async {
        historyLoading = true
        historyError = nil
        switch await repository.fetchHistory() {
        case let .success(resp):
            historyEntries = resp.entries
        case let .authError(msg), let .unavailable(msg), let .validationError(msg):
            historyError = msg
        default:
            break
        }
        historyLoading = false
    }

    func clearHistory() async {
        switch await repository.clearHistory() {
        case .success:
            historyEntries = []
            historyError = nil
        case let .authError(msg), let .unavailable(msg), let .validationError(msg):
            historyError = msg
        default:
            break
        }
    }

    func saveSettings(url: String, newToken: String, notifications: Bool, paused: Bool) async {
        switch URLValidator.validateBackendURL(url) {
        case let .invalid(reason):
            settingsMessage = reason
        case let .valid(cleanURL):
            preferences.backendURL = cleanURL
            preferences.notificationsEnabled = notifications
            preferences.extensionPaused = paused
            backendURL = cleanURL
            notificationsEnabled = notifications
            extensionPaused = paused

            let trimmedToken = newToken.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedToken.isEmpty {
                _ = tokenStore.saveToken(trimmedToken)
            }
            hasToken = !tokenStore.getToken().isEmpty
            settingsMessage = "Configuration saved to App Group & Keychain."
            await refreshHealth()
        }
    }

    func clearLocalSettings() {
        preferences.clearAll()
        _ = tokenStore.clearToken()
        consentAccepted = false
        extensionPaused = false
        notificationsEnabled = true
        backendURL = preferences.backendURL
        hasToken = false
        settingsMessage = "Local preferences and Keychain token cleared."
    }
}
