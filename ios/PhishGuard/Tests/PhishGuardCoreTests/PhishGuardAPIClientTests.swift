import XCTest
@testable import PhishGuardCore

final class PhishGuardAPIClientTests: XCTestCase {
    private var client: PhishGuardAPIClient!

    override func setUp() {
        super.setUp()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        client = PhishGuardAPIClient(session: URLSession(configuration: config))
    }

    func testHealthParsesUnavailableTIProvidersHonestly() async {
        let json = """
        {
          "status": "degraded",
          "model_loaded": false,
          "model_version": "none",
          "ti_providers": {
            "google_safe_browsing": "disabled",
            "virustotal": "disabled",
            "urlhaus": "available"
          },
          "api_version": "v1",
          "server_time": "2026-12-10T01:00:00Z"
        }
        """.data(using: .utf8)!

        MockURLProtocol.requestHandler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, json)
        }

        let res = await client.fetchHealth(baseURL: "http://127.0.0.1:5000")
        guard case let .success(health) = res else {
            return XCTFail("Expected success health response")
        }
        XCTAssertFalse(health.modelLoaded)
        XCTAssertEqual(health.tiProviders["google_safe_browsing"], "disabled")
    }

    func testScanHandlesSafePhishingUncertainAndAuthFailure() async {
        let payloads = [
            (200, #"{"request_id":"1","url":"https://example.com","classification":"safe","decision":"allow","reason_codes":["model_low_risk"],"model_version":"rf-9-live-v1","checked_at":"2026-12-10T01:00:00Z","user_message":"Low risk"}"#),
            (200, #"{"request_id":"2","url":"https://bad.invalid","classification":"phishing","decision":"block","reason_codes":["ti_malicious"],"model_version":"rf-9-live-v1","checked_at":"2026-12-10T01:00:00Z","user_message":"Malicious"}"#),
            (200, #"{"request_id":"3","url":"https://maybe.invalid","classification":"uncertain","decision":"warn","reason_codes":["model_uncertain"],"model_version":"rf-9-live-v1","checked_at":"2026-12-10T01:00:00Z","user_message":"Uncertain"}"#),
            (401, #"{"error":"unauthorized","message":"Invalid API authentication token.","status_code":401}"#)
        ]

        var idx = 0
        MockURLProtocol.requestHandler = { req in
            let (code, body) = payloads[idx]
            idx += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: code, httpVersion: nil, headerFields: nil)!
            return (resp, body.data(using: .utf8)!)
        }

        if case let .success(r1) = await client.scanURL(targetURL: "https://example.com", baseURL: "http://127.0.0.1:5000", token: "tok", consentAccepted: true) {
            XCTAssertEqual(r1.threatClassification, .safe)
        } else { XCTFail("Expected safe") }

        if case let .success(r2) = await client.scanURL(targetURL: "https://bad.invalid", baseURL: "http://127.0.0.1:5000", token: "tok", consentAccepted: true) {
            XCTAssertEqual(r2.threatClassification, .phishing)
            XCTAssertEqual(r2.policyDecision, .block)
        } else { XCTFail("Expected phishing") }

        if case let .success(r3) = await client.scanURL(targetURL: "https://maybe.invalid", baseURL: "http://127.0.0.1:5000", token: "tok", consentAccepted: true) {
            XCTAssertEqual(r3.threatClassification, .uncertain)
            XCTAssertEqual(r3.policyDecision, .warn)
        } else { XCTFail("Expected uncertain") }

        if case .authError = await client.scanURL(targetURL: "https://example.com", baseURL: "http://127.0.0.1:5000", token: "bad", consentAccepted: true) {
            // Expected
        } else { XCTFail("Expected 401 authError") }
    }

    func testScanHandlesMalformedJSONAndTimeout() async {
        MockURLProtocol.requestHandler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, "{bad-json".data(using: .utf8)!)
        }
        if case .unavailable = await client.scanURL(targetURL: "https://example.com", baseURL: "http://127.0.0.1:5000", token: "tok", consentAccepted: true) {
            // Expected
        } else { XCTFail("Malformed JSON must map to unavailable") }

        MockURLProtocol.requestHandler = { _ in throw URLError(.timedOut) }
        if case .unavailable = await client.scanURL(targetURL: "https://example.com", baseURL: "http://127.0.0.1:5000", token: "tok", consentAccepted: true) {
            // Expected
        } else { XCTFail("Timeout must map to unavailable") }
    }
}
