import Foundation

public enum URLValidationResult: Equatable, Sendable {
    case valid(String)
    case invalid(String)
}

/// Validates target scan URLs and configured backend endpoints.
/// Enforces HTTPS for remote backends and permits HTTP only for localhost/127.0.0.1 development.
public enum URLValidator {
    public static let maxURLLength = 2048
    private static let localDevHosts: Set<String> = ["localhost", "127.0.0.1"]

    public static func validateScanURL(_ raw: String?) -> URLValidationResult {
        let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !trimmed.isEmpty else {
            return .invalid("Please enter a URL to scan.")
        }
        guard trimmed.count <= maxURLLength else {
            return .invalid("URL exceeds maximum length of \(maxURLLength) characters.")
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            return .invalid("Only http:// and https:// URLs are supported.")
        }
        guard let host = components.host?.trimmingCharacters(in: .whitespacesAndNewlines),
              !host.isEmpty else {
            return .invalid("URL must include a valid domain or host.")
        }
        return .valid(trimmed)
    }

    public static func validateBackendURL(_ raw: String?) -> URLValidationResult {
        let trimmed = (raw ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else {
            return .invalid("Backend URL cannot be empty.")
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty else {
            return .invalid("Backend URL must include a valid hostname.")
        }
        switch scheme {
        case "https":
            return .valid(trimmed)
        case "http":
            if localDevHosts.contains(host) {
                return .valid(trimmed)
            }
            return .invalid("Remote backend URLs must use HTTPS. HTTP is only allowed for localhost or 127.0.0.1.")
        default:
            return .invalid("Backend URL must use https:// (or http:// for localhost development).")
        }
    }

    /// Strips query strings and fragments before displaying URLs in logs or notifications.
    public static func sanitizeForDisplay(_ rawURL: String) -> String {
        guard let components = URLComponents(string: rawURL),
              let host = components.host, !host.isEmpty else {
            return "submitted URL"
        }
        let path = components.path.isEmpty ? "/" : components.path
        let truncatedPath = path.count > 32 ? String(path.prefix(32)) + "..." : path
        return "\(host)\(truncatedPath)"
    }
}
