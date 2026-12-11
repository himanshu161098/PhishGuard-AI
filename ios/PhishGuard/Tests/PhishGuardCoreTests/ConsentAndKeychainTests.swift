import XCTest
@testable import PhishGuardCore

final class ConsentAndKeychainTests: XCTestCase {
    func testConsentGatingBlocksScanAndThreatRulesWhenRevoked() async {
        let prefs = InMemoryPreferencesStore(consentAccepted: false)
        let tokens = InMemoryTokenStore(initialToken: "secret-token")
        let repo = PhishGuardRepository(preferences: prefs, tokenStore: tokens)

        if case .consentRequired = await repo.scanURL("https://example.com") {
            // Expected
        } else {
            XCTFail("Scan must be blocked when consentAccepted is false")
        }

        prefs.consentAccepted = true
        prefs.extensionPaused = true
        if case .consentRequired = await repo.fetchThreatRules() {
            // Expected
        } else {
            XCTFail("Threat rules sync must stop when extension is paused")
        }
    }

    func testTokenStoreSaveAndClear() {
        let store = InMemoryTokenStore()
        XCTAssertTrue(store.saveToken("  my-token-123  "))
        XCTAssertEqual(store.getToken(), "my-token-123")
        XCTAssertTrue(store.clearToken())
        XCTAssertEqual(store.getToken(), "")
    }
}
