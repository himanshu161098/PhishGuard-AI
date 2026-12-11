import XCTest
@testable import PhishGuardCore

final class URLValidatorTests: XCTestCase {
    func testValidHTTPAndHTTPSURLs() {
        XCTAssertEqual(
            URLValidator.validateScanURL("https://example.com/login"),
            .valid("https://example.com/login")
        )
        XCTAssertEqual(
            URLValidator.validateScanURL("http://example.org"),
            .valid("http://example.org")
        )
    }

    func testRejectsEmptyAndUnsupportedSchemes() {
        if case .invalid = URLValidator.validateScanURL("") {} else {
            XCTFail("Empty URL should be invalid")
        }
        if case .invalid = URLValidator.validateScanURL("javascript:alert(1)") {} else {
            XCTFail("javascript: scheme should be rejected")
        }
        if case .invalid = URLValidator.validateScanURL("ftp://example.com/file") {} else {
            XCTFail("ftp: scheme should be rejected")
        }
    }

    func testBackendURLRequiresHTTPSExceptLocalhost() {
        XCTAssertEqual(
            URLValidator.validateBackendURL("https://api.phishguard.example.com/"),
            .valid("https://api.phishguard.example.com")
        )
        XCTAssertEqual(
            URLValidator.validateBackendURL("http://127.0.0.1:5000"),
            .valid("http://127.0.0.1:5000")
        )
        XCTAssertEqual(
            URLValidator.validateBackendURL("http://localhost:5000"),
            .valid("http://localhost:5000")
        )
        if case .invalid = URLValidator.validateBackendURL("http://api.phishguard.example.com") {} else {
            XCTFail("Remote HTTP backend must be rejected")
        }
    }

    func testSanitizeForDisplayStripsQueryParams() {
        XCTAssertEqual(
            URLValidator.sanitizeForDisplay("https://example.com/reset?token=secret#frag"),
            "example.com/reset"
        )
    }
}
