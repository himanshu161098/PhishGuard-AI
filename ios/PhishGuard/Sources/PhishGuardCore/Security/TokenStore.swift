import Foundation
import Security

public protocol TokenStore: Sendable {
    func getToken() -> String
    func saveToken(_ token: String) -> Bool
    func clearToken() -> Bool
}

/// Keychain-backed Bearer API token storage shared between the iOS App and Safari Extension native handler.
/// Never exposes API_AUTH_TOKEN to extension JavaScript or web pages.
public final class KeychainTokenStore: TokenStore, @unchecked Sendable {
    private let service: String
    private let account: String
    private let accessGroup: String?

    public init(
        service: String = "com.phishguard.ai.auth",
        account: String = "api_auth_token",
        accessGroup: String? = nil
    ) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    public func getToken() -> String {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              let token = String(data: data, encoding: .utf8) else {
            return ""
        }
        return token
    }

    @discardableResult
    public func saveToken(_ token: String) -> Bool {
        let cleaned = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = cleaned.data(using: .utf8) else { return false }

        _ = clearToken()

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    @discardableResult
    public func clearToken() -> Bool {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

/// In-memory TokenStore for XCTest unit tests.
public final class InMemoryTokenStore: TokenStore, @unchecked Sendable {
    private var token: String

    public init(initialToken: String = "") {
        self.token = initialToken
    }

    public func getToken() -> String { token }

    @discardableResult
    public func saveToken(_ token: String) -> Bool {
        self.token = token.trimmingCharacters(in: .whitespacesAndNewlines)
        return true
    }

    @discardableResult
    public func clearToken() -> Bool {
        self.token = ""
        return true
    }
}
