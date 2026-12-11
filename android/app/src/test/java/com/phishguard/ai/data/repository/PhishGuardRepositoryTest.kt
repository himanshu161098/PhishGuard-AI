package com.phishguard.ai.data.repository

import com.phishguard.ai.data.preferences.InMemoryPreferencesStore
import com.phishguard.ai.data.remote.ApiClientFactory
import com.phishguard.ai.security.InMemoryTokenStorage
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class PhishGuardRepositoryTest {

    private lateinit var server: MockWebServer
    private lateinit var prefs: InMemoryPreferencesStore
    private lateinit var tokenStorage: InMemoryTokenStorage
    private lateinit var repository: PhishGuardRepository

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        val baseUrl = server.url("/").toString().trimEnd('/')
        prefs = InMemoryPreferencesStore(backendUrl = baseUrl, consentAccepted = true)
        tokenStorage = InMemoryTokenStorage("test-bearer-token")
        repository = PhishGuardRepository(
            preferences = prefs,
            tokenStorage = tokenStorage,
            apiProvider = { url, storage -> ApiClientFactory.create(url, storage, readTimeoutSeconds = 1L) }
        )
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun `fetchHealth parses missing TI keys honestly without assuming safe`() = runTest {
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(
                    """
                    {
                      "status": "healthy",
                      "model_loaded": false,
                      "model_version": "none",
                      "ti_providers": {
                        "google_safe_browsing": "disabled",
                        "virustotal": "disabled",
                        "urlhaus": "disabled"
                      }
                    }
                    """.trimIndent()
                )
        )

        val result = repository.fetchHealth()
        assertTrue(result is RepoResult.Success)
        val health = (result as RepoResult.Success).data
        assertFalse(health.modelLoaded)
        assertEquals("disabled", health.tiProviders["google_safe_browsing"])
    }

    @Test
    fun `scanUrl blocks transmission when consent is not accepted`() = runTest {
        prefs.consentAccepted = false
        val result = repository.scanUrl("https://example.com")
        assertTrue(result is RepoResult.ConsentRequired)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `scanUrl handles safe phishing uncertain and ml unavailable responses`() = runTest {
        val payloads = listOf(
            """{"request_id":"1","url":"https://example.com","classification":"safe","decision":"allow","reason_codes":["model_low_risk"]}""",
            """{"request_id":"2","url":"https://bad.invalid","classification":"phishing","decision":"block","reason_codes":["ti_malicious"]}""",
            """{"request_id":"3","url":"https://maybe.invalid","classification":"uncertain","decision":"warn","reason_codes":["model_uncertain","features_unavailable"]}"""
        )

        payloads.forEach { body ->
            server.enqueue(MockResponse().setResponseCode(200).setBody(body))
        }

        val r1 = repository.scanUrl("https://example.com") as RepoResult.Success
        assertEquals("safe", r1.data.classification)

        val r2 = repository.scanUrl("https://bad.invalid") as RepoResult.Success
        assertEquals("phishing", r2.data.classification)
        assertEquals("block", r2.data.decision)

        val r3 = repository.scanUrl("https://maybe.invalid") as RepoResult.Success
        assertEquals("uncertain", r3.data.classification)
        assertEquals("warn", r3.data.decision)
    }

    @Test
    fun `scanUrl handles 401 auth failure malformed json incomplete fields and timeout`() = runTest {
        server.enqueue(MockResponse().setResponseCode(401).setBody("""{"message":"Invalid token"}"""))
        val authRes = repository.scanUrl("https://example.com")
        assertTrue(authRes is RepoResult.AuthError)

        server.enqueue(MockResponse().setResponseCode(200).setBody("{not-valid-json"))
        val malformedRes = repository.scanUrl("https://example.com")
        assertTrue(malformedRes is RepoResult.Unavailable)

        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"url":"https://example.com"}"""))
        val incompleteRes = repository.scanUrl("https://example.com")
        assertTrue(incompleteRes is RepoResult.Unavailable)

        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
        val timeoutRes = repository.scanUrl("https://example.com")
        assertTrue(timeoutRes is RepoResult.Unavailable)
    }
}
