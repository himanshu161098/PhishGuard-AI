package com.phishguard.ai.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlValidatorTest {

    @Test
    fun `validates http and https scan URLs`() {
        val httpsResult = UrlValidator.validateScanUrl("https://example.com/login")
        assertTrue(httpsResult is UrlValidationResult.Valid)
        assertEquals("https://example.com/login", (httpsResult as UrlValidationResult.Valid).normalizedUrl)

        val httpResult = UrlValidator.validateScanUrl("http://example.org")
        assertTrue(httpResult is UrlValidationResult.Valid)
    }

    @Test
    fun `rejects empty malformed and unsupported schemes`() {
        assertTrue(UrlValidator.validateScanUrl("") is UrlValidationResult.Invalid)
        assertTrue(UrlValidator.validateScanUrl("   ") is UrlValidationResult.Invalid)
        assertTrue(UrlValidator.validateScanUrl("javascript:alert(1)") is UrlValidationResult.Invalid)
        assertTrue(UrlValidator.validateScanUrl("ftp://example.com/file") is UrlValidationResult.Invalid)
        assertTrue(UrlValidator.validateScanUrl("not a url") is UrlValidationResult.Invalid)
    }

    @Test
    fun `requires https for remote backend and permits http only for local dev`() {
        assertTrue(UrlValidator.validateBackendUrl("https://api.phishguard.example.com") is UrlValidationResult.Valid)
        assertTrue(UrlValidator.validateBackendUrl("http://10.0.2.2:5000") is UrlValidationResult.Valid)
        assertTrue(UrlValidator.validateBackendUrl("http://127.0.0.1:5000") is UrlValidationResult.Valid)
        assertTrue(UrlValidator.validateBackendUrl("http://localhost:5000") is UrlValidationResult.Valid)

        assertTrue(UrlValidator.validateBackendUrl("http://api.phishguard.example.com") is UrlValidationResult.Invalid)
    }

    @Test
    fun `extracts shared URL from text and rejects empty or invalid text`() {
        val extracted = UrlValidator.extractSharedUrl("Check this link: https://example.com/path?token=secret")
        assertTrue(extracted is UrlValidationResult.Valid)
        assertEquals(
            "https://example.com/path?token=secret",
            (extracted as UrlValidationResult.Valid).normalizedUrl
        )

        assertTrue(UrlValidator.extractSharedUrl("") is UrlValidationResult.Invalid)
        assertTrue(UrlValidator.extractSharedUrl("plain text without url") is UrlValidationResult.Invalid)
    }

    @Test
    fun `sanitizes notification URL by removing query params`() {
        val sanitized = UrlValidator.sanitizeUrlForNotification("https://example.com/reset?token=secret123#frag")
        assertEquals("example.com/reset", sanitized)
    }
}
