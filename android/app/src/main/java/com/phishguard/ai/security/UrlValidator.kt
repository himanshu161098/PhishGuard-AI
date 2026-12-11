package com.phishguard.ai.security

import java.net.URI

sealed class UrlValidationResult {
    data class Valid(val normalizedUrl: String) : UrlValidationResult()
    data class Invalid(val reason: String) : UrlValidationResult()
}

/**
 * Validates scan target URLs, backend API URLs, and shared text payloads.
 * Pure Kotlin (no Android framework dependency) for reliable JVM unit testing.
 */
object UrlValidator {
    private const val MAX_URL_LENGTH = 2048
    private val LOCAL_DEV_HOSTS = setOf("localhost", "127.0.0.1", "10.0.2.2")
    private val URL_EXTRACT_REGEX = Regex("""https?://[^\s<>"'\]\)]+""", RegexOption.IGNORE_CASE)

    /**
     * Validate a URL submitted for phishing scanning.
     * Allows only http:// or https:// URLs with a non-empty host and length <= 2048.
     */
    fun validateScanUrl(raw: String?): UrlValidationResult {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return UrlValidationResult.Invalid("Please enter a URL to scan.")
        }
        if (trimmed.length > MAX_URL_LENGTH) {
            return UrlValidationResult.Invalid("URL exceeds maximum length of $MAX_URL_LENGTH characters.")
        }
        return try {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase().orEmpty()
            if (scheme != "http" && scheme != "https") {
                return UrlValidationResult.Invalid("Only http:// and https:// URLs are supported.")
            }
            val host = uri.host?.trim().orEmpty()
            if (host.isEmpty()) {
                return UrlValidationResult.Invalid("URL must include a valid domain or host.")
            }
            UrlValidationResult.Valid(trimmed)
        } catch (_: Exception) {
            UrlValidationResult.Invalid("Malformed URL format.")
        }
    }

    /**
     * Validate the configured PhishGuard AI backend URL.
     * Requires HTTPS for remote hosts; permits HTTP only for localhost / 127.0.0.1 / 10.0.2.2.
     */
    fun validateBackendUrl(raw: String?): UrlValidationResult {
        val trimmed = raw?.trim()?.trimEnd('/').orEmpty()
        if (trimmed.isEmpty()) {
            return UrlValidationResult.Invalid("Backend URL cannot be empty.")
        }
        return try {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase().orEmpty()
            val host = uri.host?.lowercase().orEmpty()
            if (host.isEmpty()) {
                return UrlValidationResult.Invalid("Backend URL must include a valid hostname.")
            }
            when (scheme) {
                "https" -> UrlValidationResult.Valid(trimmed)
                "http" -> {
                    if (host in LOCAL_DEV_HOSTS) {
                        UrlValidationResult.Valid(trimmed)
                    } else {
                        UrlValidationResult.Invalid(
                            "Remote backend URLs must use HTTPS. HTTP is only allowed for localhost or 10.0.2.2."
                        )
                    }
                }
                else -> UrlValidationResult.Invalid("Backend URL must use https:// (or http:// for local development).")
            }
        } catch (_: Exception) {
            UrlValidationResult.Invalid("Malformed backend URL.")
        }
    }

    /**
     * Extract and validate the first HTTP/HTTPS URL from Android Sharesheet text.
     */
    fun extractSharedUrl(sharedText: String?): UrlValidationResult {
        val text = sharedText?.trim().orEmpty()
        if (text.isEmpty()) {
            return UrlValidationResult.Invalid("Shared content is empty.")
        }
        val match = URL_EXTRACT_REGEX.find(text)?.value
            ?: return UrlValidationResult.Invalid("No http:// or https:// URL found in shared content.")
        return validateScanUrl(match)
    }

    /**
     * Strip query parameters and fragments before showing a URL in notifications
     * so sensitive tokens/parameters are not exposed on lock screens.
     */
    fun sanitizeUrlForNotification(rawUrl: String): String {
        return try {
            val uri = URI(rawUrl)
            val host = uri.host ?: return "unknown-host"
            val path = uri.path.orEmpty().ifEmpty { "/" }
            val truncatedPath = if (path.length > 32) path.take(32) + "..." else path
            "$host$truncatedPath"
        } catch (_: Exception) {
            "submitted URL"
        }
    }
}
