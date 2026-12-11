import Foundation

public protocol PreferencesStore: AnyObject, Sendable {
    var backendURL: String { get set }
    var consentAccepted: Bool { get set }
    var extensionPaused: Bool { get set }
    var notificationsEnabled: Bool { get set }
    func clearAll()
}

/// App Group UserDefaults wrapper shared between the iOS App and Safari Web Extension native handler.
public final class AppGroupPreferences: PreferencesStore, @unchecked Sendable {
    public static let defaultAppGroupSuite = "group.com.phishguard.ai"
    public static let defaultBackendURL = "http://127.0.0.1:5000"

    private let defaults: UserDefaults

    private enum Keys {
        static let backendURL = "backend_url"
        static let consentAccepted = "consent_accepted"
        static let extensionPaused = "extension_paused"
        static let notificationsEnabled = "notifications_enabled"
    }

    public init(suiteName: String? = AppGroupPreferences.defaultAppGroupSuite) {
        self.defaults = (suiteName.flatMap { UserDefaults(suiteName: $0) }) ?? .standard
    }

    public var backendURL: String {
        get { defaults.string(forKey: Keys.backendURL) ?? Self.defaultBackendURL }
        set { defaults.set(newValue.trimmingCharacters(in: .whitespacesAndNewlines), forKey: Keys.backendURL) }
    }

    public var consentAccepted: Bool {
        get { defaults.bool(forKey: Keys.consentAccepted) }
        set { defaults.set(newValue, forKey: Keys.consentAccepted) }
    }

    public var extensionPaused: Bool {
        get { defaults.bool(forKey: Keys.extensionPaused) }
        set { defaults.set(newValue, forKey: Keys.extensionPaused) }
    }

    public var notificationsEnabled: Bool {
        get {
            if defaults.object(forKey: Keys.notificationsEnabled) == nil { return true }
            return defaults.bool(forKey: Keys.notificationsEnabled)
        }
        set { defaults.set(newValue, forKey: Keys.notificationsEnabled) }
    }

    public func clearAll() {
        defaults.removeObject(forKey: Keys.backendURL)
        defaults.removeObject(forKey: Keys.consentAccepted)
        defaults.removeObject(forKey: Keys.extensionPaused)
        defaults.removeObject(forKey: Keys.notificationsEnabled)
    }
}

/// In-memory PreferencesStore for XCTest unit tests.
public final class InMemoryPreferencesStore: PreferencesStore, @unchecked Sendable {
    public var backendURL: String
    public var consentAccepted: Bool
    public var extensionPaused: Bool
    public var notificationsEnabled: Bool

    public init(
        backendURL: String = AppGroupPreferences.defaultBackendURL,
        consentAccepted: Bool = false,
        extensionPaused: Bool = false,
        notificationsEnabled: Bool = true
    ) {
        self.backendURL = backendURL
        self.consentAccepted = consentAccepted
        self.extensionPaused = extensionPaused
        self.notificationsEnabled = notificationsEnabled
    }

    public func clearAll() {
        backendURL = AppGroupPreferences.defaultBackendURL
        consentAccepted = false
        extensionPaused = false
        notificationsEnabled = true
    }
}
