import Foundation

public enum APIResult<T: Sendable>: Sendable {
    case success(T)
    case authError(String)
    case validationError(String)
    case unavailable(String)
    case consentRequired(String)
}

/// Async/await URLSession client communicating with the shared PhishGuard AI Flask backend.
/// Never logs Bearer tokens or fabricates Safe verdicts.
public final class PhishGuardAPIClient: Sendable {
    private let session: URLSession
    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public func fetchHealth(baseURL: String) async -> APIResult<HealthResponse> {
        guard case let .valid(cleanBase) = URLValidator.validateBackendURL(baseURL),
              let url = URL(string: "\(cleanBase)/api/v1/health") else {
            return .validationError("Invalid backend URL configuration.")
        }

        var request = URLRequest(url: url, timeoutInterval: 5)
        request.httpMethod = "GET"

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return .unavailable("Invalid network response.")
            }
            guard http.statusCode == 200 else {
                return .unavailable("Backend health check failed (HTTP \(http.statusCode)).")
            }
            let decoded = try decoder.decode(HealthResponse.self, from: data)
            return .success(decoded)
        } catch is DecodingError {
            return .unavailable("Malformed health response from backend.")
        } catch let err as URLError where err.code == .timedOut {
            return .unavailable("Backend health check timed out.")
        } catch {
            return .unavailable("Cannot connect to PhishGuard backend.")
        }
    }

    public func scanURL(
        targetURL: String,
        baseURL: String,
        token: String,
        consentAccepted: Bool
    ) async -> APIResult<ScanResponse> {
        guard consentAccepted else {
            return .consentRequired("Privacy consent is required before sending URLs to the backend.")
        }
        guard case let .valid(cleanTarget) = URLValidator.validateScanURL(targetURL) else {
            if case let .invalid(reason) = URLValidator.validateScanURL(targetURL) {
                return .validationError(reason)
            }
            return .validationError("Invalid URL.")
        }
        guard !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .authError("API authentication token is not configured.")
        }
        guard case let .valid(cleanBase) = URLValidator.validateBackendURL(baseURL),
              let endpoint = URL(string: "\(cleanBase)/api/v1/scan") else {
            return .validationError("Invalid backend URL configuration.")
        }

        var request = URLRequest(url: endpoint, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        do {
            request.httpBody = try encoder.encode(ScanRequest(url: cleanTarget))
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return .unavailable("Invalid network response.")
            }

            switch http.statusCode {
            case 200:
                let decoded = try decoder.decode(ScanResponse.self, from: data)
                if decoded.requestId.isEmpty || decoded.classification.isEmpty || decoded.decision.isEmpty {
                    return .unavailable("Backend returned an incomplete scan response.")
                }
                return .success(decoded)
            case 401:
                return .authError(parseErrorMessage(data, fallback: "Invalid or missing API authentication token."))
            case 400:
                return .validationError(parseErrorMessage(data, fallback: "Submitted URL was rejected by backend validation."))
            case 429:
                return .unavailable("Rate limit exceeded. Please wait before scanning again.")
            default:
                return .unavailable("Scan failed (HTTP \(http.statusCode)).")
            }
        } catch is DecodingError {
            return .unavailable("Malformed scan response from backend.")
        } catch let err as URLError where err.code == .timedOut {
            return .unavailable("Scan request timed out. Backend may be busy or offline.")
        } catch {
            return .unavailable("Cannot reach PhishGuard backend.")
        }
    }

    public func fetchHistory(
        baseURL: String,
        token: String,
        limit: Int = 50,
        offset: Int = 0
    ) async -> APIResult<HistoryResponse> {
        guard !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .authError("API authentication token is not configured.")
        }
        guard case let .valid(cleanBase) = URLValidator.validateBackendURL(baseURL),
              let endpoint = URL(string: "\(cleanBase)/api/v1/history?limit=\(limit)&offset=\(offset)") else {
            return .validationError("Invalid backend URL configuration.")
        }

        var request = URLRequest(url: endpoint, timeoutInterval: 5)
        request.httpMethod = "GET"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return .unavailable("Invalid network response.")
            }
            if http.statusCode == 401 {
                return .authError("Unauthorized: check your API authentication token.")
            }
            guard http.statusCode == 200 else {
                return .unavailable("Failed to load history (HTTP \(http.statusCode)).")
            }
            return .success(try decoder.decode(HistoryResponse.self, from: data))
        } catch is DecodingError {
            return .unavailable("Malformed history response from backend.")
        } catch {
            return .unavailable("Cannot connect to backend for scan history.")
        }
    }

    public func clearHistory(baseURL: String, token: String) async -> APIResult<DeleteHistoryResponse> {
        guard !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .authError("API authentication token is not configured.")
        }
        guard case let .valid(cleanBase) = URLValidator.validateBackendURL(baseURL),
              let endpoint = URL(string: "\(cleanBase)/api/v1/history") else {
            return .validationError("Invalid backend URL configuration.")
        }

        var request = URLRequest(url: endpoint, timeoutInterval: 5)
        request.httpMethod = "DELETE"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return .unavailable("Invalid network response.")
            }
            if http.statusCode == 401 {
                return .authError("Unauthorized: check your API authentication token.")
            }
            guard http.statusCode == 200 else {
                return .unavailable("Failed to clear history (HTTP \(http.statusCode)).")
            }
            return .success(try decoder.decode(DeleteHistoryResponse.self, from: data))
        } catch {
            return .unavailable("Cannot connect to backend.")
        }
    }

    public func fetchThreatRules(baseURL: String, token: String) async -> APIResult<ThreatRulesResponse> {
        guard !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .authError("API authentication token is not configured.")
        }
        guard case let .valid(cleanBase) = URLValidator.validateBackendURL(baseURL),
              let endpoint = URL(string: "\(cleanBase)/api/v1/threat-rules") else {
            return .validationError("Invalid backend URL configuration.")
        }

        var request = URLRequest(url: endpoint, timeoutInterval: 5)
        request.httpMethod = "GET"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                return .unavailable("Invalid network response.")
            }
            if http.statusCode == 401 {
                return .authError("Unauthorized: check your API authentication token.")
            }
            guard http.statusCode == 200 else {
                return .unavailable("Failed to fetch threat rules (HTTP \(http.statusCode)).")
            }
            return .success(try decoder.decode(ThreatRulesResponse.self, from: data))
        } catch {
            return .unavailable("Cannot connect to backend for threat rules.")
        }
    }

    private func parseErrorMessage(_ data: Data, fallback: String) -> String {
        guard let envelope = try? decoder.decode(ApiErrorEnvelope.self, from: data),
              !envelope.message.isEmpty else {
            return fallback
        }
        return envelope.message
    }
}
