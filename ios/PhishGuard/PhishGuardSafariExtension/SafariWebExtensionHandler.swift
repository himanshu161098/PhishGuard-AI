import Foundation
import PhishGuardCore
import SafariServices

/// Native bridge between Safari Web Extension background script and PhishGuardCore.
/// Handles `browser.runtime.sendNativeMessage` calls without exposing Keychain tokens to JS.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    private let preferences = AppGroupPreferences()
    private let tokenStore = KeychainTokenStore(
        accessGroup: "$(AppIdentifierPrefix)com.phishguard.ai"
    )
    private lazy var repository = PhishGuardRepository(
        preferences: preferences,
        tokenStore: tokenStore
    )

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey] as? [String: Any] ?? [:]
        let action = message["action"] as? String ?? ""

        Task {
            let replyPayload = await handleAction(action, payload: message)
            let responseItem = NSExtensionItem()
            responseItem.userInfo = [SFExtensionMessageKey: replyPayload]
            context.completeRequest(returningItems: [responseItem], completionHandler: nil)
        }
    }

    private func handleAction(_ action: String, payload: [String: Any]) async -> [String: Any] {
        switch action {
        case "get_status":
            return [
                "ok": true,
                "consent_accepted": preferences.consentAccepted,
                "paused": preferences.extensionPaused,
                "has_token": !tokenStore.getToken().isEmpty
            ]

        case "set_paused":
            let paused = payload["paused"] as? Bool ?? false
            preferences.extensionPaused = paused
            return [
                "ok": true,
                "paused": preferences.extensionPaused
            ]

        case "scan_url":
            guard preferences.consentAccepted else {
                return [
                    "ok": false,
                    "classification": "unavailable",
                    "decision": "not_checked",
                    "error": "Privacy consent is required in the PhishGuard AI app."
                ]
            }
            guard !preferences.extensionPaused else {
                return [
                    "ok": false,
                    "classification": "unavailable",
                    "decision": "not_checked",
                    "error": "Extension scanning is currently paused."
                ]
            }
            let url = payload["url"] as? String ?? ""
            switch await repository.scanURL(url) {
            case let .success(res):
                return [
                    "ok": true,
                    "url": res.url,
                    "classification": res.classification,
                    "decision": res.decision,
                    "reason_codes": res.reasonCodes,
                    "user_message": res.userMessage,
                    "checked_at": res.checkedAt
                ]
            case let .consentRequired(msg),
                 let .validationError(msg),
                 let .authError(msg),
                 let .unavailable(msg):
                return [
                    "ok": false,
                    "classification": "unavailable",
                    "decision": "not_checked",
                    "error": msg
                ]
            }

        case "sync_rules":
            switch await repository.fetchThreatRules() {
            case let .success(rulesResp):
                let serialized = rulesResp.rules.map {
                    ["id": $0.id, "domain": $0.domain, "reason": $0.reason] as [String: Any]
                }
                return ["ok": true, "rules": serialized]
            case let .consentRequired(msg),
                 let .validationError(msg),
                 let .authError(msg),
                 let .unavailable(msg):
                return ["ok": false, "rules": [], "error": msg]
            }

        default:
            return ["ok": false, "error": "Unsupported native action."]
        }
    }
}
