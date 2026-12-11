package com.phishguard.ai.viewmodel

import com.phishguard.ai.data.preferences.InMemoryPreferencesStore
import com.phishguard.ai.data.remote.ApiClientFactory
import com.phishguard.ai.data.repository.PhishGuardRepository
import com.phishguard.ai.security.InMemoryTokenStorage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModelTest {

    private val testDispatcher = UnconfinedTestDispatcher()
    private lateinit var server: MockWebServer
    private lateinit var prefs: InMemoryPreferencesStore
    private lateinit var tokenStorage: InMemoryTokenStorage
    private lateinit var viewModel: MainViewModel

    private suspend fun awaitUntil(predicate: () -> Boolean) {
        withTimeout(3000L) {
            while (!predicate()) {
                delay(15L)
            }
        }
    }

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
        server = MockWebServer()
        server.start()
        val baseUrl = server.url("/").toString().trimEnd('/')
        prefs = InMemoryPreferencesStore(backendUrl = baseUrl, consentAccepted = false)
        tokenStorage = InMemoryTokenStorage("secret-token-value")
        val repo = PhishGuardRepository(
            preferences = prefs,
            tokenStorage = tokenStorage,
            apiProvider = { url, storage -> ApiClientFactory.create(url, storage) }
        )
        viewModel = MainViewModel(repo, prefs, tokenStorage)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        server.shutdown()
    }

    @Test
    fun `consent acceptance and revocation control scanning`() = runBlocking {
        assertFalse(viewModel.uiState.value.consentAccepted)
        viewModel.scanUrl("https://example.com")
        awaitUntil { viewModel.uiState.value.scanError != null }
        assertTrue(viewModel.uiState.value.scanError?.contains("consent", ignoreCase = true) == true)

        viewModel.acceptConsent()
        assertTrue(viewModel.uiState.value.consentAccepted)

        viewModel.revokeConsent()
        assertFalse(viewModel.uiState.value.consentAccepted)
    }

    @Test
    fun `share to scan requires explicit confirmation and supports cancellation`() = runBlocking {
        viewModel.acceptConsent()
        viewModel.handleSharedText("Visit https://shared-demo.invalid/login")
        assertEquals("https://shared-demo.invalid/login", viewModel.uiState.value.pendingSharedUrl)

        viewModel.cancelSharedScan()
        assertNull(viewModel.uiState.value.pendingSharedUrl)
        assertEquals(0, server.requestCount)

        viewModel.handleSharedText("https://shared-demo.invalid/login")
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"request_id":"9","url":"https://shared-demo.invalid/login","classification":"uncertain","decision":"warn","reason_codes":["advisory_ml_only"]}"""
            )
        )
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"entries":[],"total":0}"""))
        viewModel.confirmSharedScan()
        awaitUntil { viewModel.uiState.value.lastScanResult != null }

        assertEquals("uncertain", viewModel.uiState.value.lastScanResult?.classification)
    }

    @Test
    fun `history search and filter work on fetched records`() = runBlocking {
        viewModel.acceptConsent()
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"status":"healthy","model_loaded":true}"""))
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """
                {
                  "entries": [
                    {"request_id":"1","url":"https://safe.example","classification":"safe","decision":"allow","checked_at":"2026-12-09T10:00:00Z"},
                    {"request_id":"2","url":"https://bad.invalid","classification":"phishing","decision":"block","checked_at":"2026-12-09T10:01:00Z"}
                  ],
                  "total": 2
                }
                """.trimIndent()
            )
        )

        viewModel.initializeApp()
        awaitUntil { viewModel.uiState.value.filteredHistory.size == 2 }

        assertEquals(2, viewModel.uiState.value.filteredHistory.size)
        viewModel.updateHistoryFilter("phishing")
        assertEquals(1, viewModel.uiState.value.filteredHistory.size)
        assertEquals("https://bad.invalid", viewModel.uiState.value.filteredHistory.first().url)

        viewModel.updateHistoryFilter("all")
        viewModel.updateHistorySearch("safe.example")
        assertEquals(1, viewModel.uiState.value.filteredHistory.size)
    }

    @Test
    fun `settings clear removes token and resets consent`() = runBlocking {
        viewModel.acceptConsent()
        viewModel.clearLocalSettings()
        assertFalse(viewModel.uiState.value.consentAccepted)
        assertFalse(viewModel.uiState.value.hasToken)
        assertEquals("", tokenStorage.getToken())
    }
}
