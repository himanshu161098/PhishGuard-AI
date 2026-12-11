package com.phishguard.ai.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.phishguard.ai.data.model.HealthResponse
import com.phishguard.ai.data.model.HistoryEntry
import com.phishguard.ai.data.model.ScanResponse
import com.phishguard.ai.data.preferences.PreferencesStore
import com.phishguard.ai.data.repository.PhishGuardRepository
import com.phishguard.ai.data.repository.RepoResult
import com.phishguard.ai.security.TokenStorage
import com.phishguard.ai.security.UrlValidationResult
import com.phishguard.ai.security.UrlValidator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class MainUiState(
    val initialized: Boolean = false,
    val consentAccepted: Boolean = false,
    val backendUrl: String = "",
    val hasToken: Boolean = false,
    val notificationsEnabled: Boolean = true,

    val healthLoading: Boolean = false,
    val backendAvailable: Boolean = false,
    val health: HealthResponse? = null,
    val healthError: String? = null,

    val scanInput: String = "",
    val scanLoading: Boolean = false,
    val lastScanResult: ScanResponse? = null,
    val scanError: String? = null,

    val pendingSharedUrl: String? = null,
    val shareError: String? = null,

    val historyLoading: Boolean = false,
    val historyEntries: List<HistoryEntry> = emptyList(),
    val historySearchQuery: String = "",
    val historyFilter: String = "all",
    val historyError: String? = null,

    val settingsMessage: String? = null
) {
    val filteredHistory: List<HistoryEntry>
        get() = historyEntries.filter { entry ->
            val matchesFilter = historyFilter == "all" ||
                entry.classification.equals(historyFilter, ignoreCase = true)
            val q = historySearchQuery.trim()
            val matchesSearch = q.isEmpty() ||
                entry.url.contains(q, ignoreCase = true) ||
                entry.classification.contains(q, ignoreCase = true)
            matchesFilter && matchesSearch
        }
}

class MainViewModel(
    private val repository: PhishGuardRepository,
    private val preferences: PreferencesStore,
    private val tokenStorage: TokenStorage,
    private val onPhishingAlert: (String, Boolean) -> Unit = { _, _ -> },
    private val onBackendOfflineAlert: (Boolean) -> Unit = { _ -> }
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        MainUiState(
            consentAccepted = preferences.consentAccepted,
            backendUrl = preferences.backendUrl,
            hasToken = tokenStorage.getToken().isNotBlank(),
            notificationsEnabled = preferences.notificationsEnabled
        )
    )
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    fun initializeApp() {
        viewModelScope.launch {
            refreshHealth()
            if (preferences.consentAccepted && tokenStorage.getToken().isNotBlank()) {
                refreshHistory()
            }
            _uiState.update { it.copy(initialized = true) }
        }
    }

    fun acceptConsent() {
        preferences.consentAccepted = true
        _uiState.update { it.copy(consentAccepted = true, scanError = null) }
    }

    fun revokeConsent() {
        preferences.consentAccepted = false
        _uiState.update {
            it.copy(
                consentAccepted = false,
                pendingSharedUrl = null,
                settingsMessage = "Privacy consent revoked. Automatic/manual backend scanning disabled until re-accepted."
            )
        }
    }

    fun updateScanInput(value: String) {
        _uiState.update { it.copy(scanInput = value, scanError = null) }
    }

    fun refreshHealth() {
        viewModelScope.launch {
            _uiState.update { it.copy(healthLoading = true, healthError = null) }
            when (val res = repository.fetchHealth()) {
                is RepoResult.Success -> {
                    _uiState.update {
                        it.copy(
                            healthLoading = false,
                            backendAvailable = true,
                            health = res.data,
                            healthError = null
                        )
                    }
                }
                is RepoResult.Unavailable -> {
                    onBackendOfflineAlert(_uiState.value.notificationsEnabled)
                    _uiState.update {
                        it.copy(
                            healthLoading = false,
                            backendAvailable = false,
                            health = null,
                            healthError = res.message
                        )
                    }
                }
                is RepoResult.ValidationError -> {
                    _uiState.update {
                        it.copy(
                            healthLoading = false,
                            backendAvailable = false,
                            health = null,
                            healthError = res.message
                        )
                    }
                }
                else -> _uiState.update { it.copy(healthLoading = false) }
            }
        }
    }

    fun scanUrl(url: String = _uiState.value.scanInput, onSuccessNavigate: () -> Unit = {}) {
        viewModelScope.launch {
            _uiState.update { it.copy(scanLoading = true, scanError = null) }
            when (val res = repository.scanUrl(url)) {
                is RepoResult.Success -> {
                    if (res.data.classification.equals("phishing", ignoreCase = true)) {
                        onPhishingAlert(res.data.url, _uiState.value.notificationsEnabled)
                    }
                    _uiState.update {
                        it.copy(
                            scanLoading = false,
                            lastScanResult = res.data,
                            scanError = null
                        )
                    }
                    refreshHistory()
                    onSuccessNavigate()
                }
                is RepoResult.ConsentRequired -> {
                    _uiState.update { it.copy(scanLoading = false, scanError = res.message) }
                }
                is RepoResult.ValidationError -> {
                    _uiState.update { it.copy(scanLoading = false, scanError = res.message) }
                }
                is RepoResult.AuthError -> {
                    _uiState.update { it.copy(scanLoading = false, scanError = res.message) }
                }
                is RepoResult.Unavailable -> {
                    _uiState.update { it.copy(scanLoading = false, scanError = res.message) }
                }
            }
        }
    }

    /**
     * Handle incoming Android Sharesheet ACTION_SEND text.
     * Validates URL and stores it in pendingSharedUrl so the user MUST confirm before scanning.
     */
    fun handleSharedText(sharedText: String?) {
        when (val result = UrlValidator.extractSharedUrl(sharedText)) {
            is UrlValidationResult.Valid -> {
                _uiState.update {
                    it.copy(
                        pendingSharedUrl = result.normalizedUrl,
                        shareError = null
                    )
                }
            }
            is UrlValidationResult.Invalid -> {
                _uiState.update {
                    it.copy(
                        pendingSharedUrl = null,
                        shareError = result.reason
                    )
                }
            }
        }
    }

    fun confirmSharedScan(onSuccessNavigate: () -> Unit = {}) {
        val url = _uiState.value.pendingSharedUrl ?: return
        _uiState.update { it.copy(pendingSharedUrl = null, scanInput = url) }
        scanUrl(url, onSuccessNavigate = onSuccessNavigate)
    }

    fun cancelSharedScan() {
        _uiState.update { it.copy(pendingSharedUrl = null, shareError = null) }
    }

    fun dismissShareError() {
        _uiState.update { it.copy(shareError = null) }
    }

    fun refreshHistory() {
        viewModelScope.launch {
            _uiState.update { it.copy(historyLoading = true, historyError = null) }
            when (val res = repository.fetchHistory()) {
                is RepoResult.Success -> {
                    _uiState.update {
                        it.copy(
                            historyLoading = false,
                            historyEntries = res.data.entries,
                            historyError = null
                        )
                    }
                }
                is RepoResult.AuthError -> {
                    _uiState.update {
                        it.copy(historyLoading = false, historyError = res.message)
                    }
                }
                is RepoResult.Unavailable, is RepoResult.ValidationError -> {
                    val msg = if (res is RepoResult.Unavailable) res.message else (res as RepoResult.ValidationError).message
                    _uiState.update {
                        it.copy(historyLoading = false, historyError = msg)
                    }
                }
                else -> _uiState.update { it.copy(historyLoading = false) }
            }
        }
    }

    fun updateHistorySearch(query: String) {
        _uiState.update { it.copy(historySearchQuery = query) }
    }

    fun updateHistoryFilter(filter: String) {
        _uiState.update { it.copy(historyFilter = filter) }
    }

    fun clearHistory() {
        viewModelScope.launch {
            when (val res = repository.clearHistory()) {
                is RepoResult.Success -> {
                    _uiState.update { it.copy(historyEntries = emptyList(), historyError = null) }
                }
                is RepoResult.AuthError -> _uiState.update { it.copy(historyError = res.message) }
                is RepoResult.Unavailable -> _uiState.update { it.copy(historyError = res.message) }
                else -> Unit
            }
        }
    }

    fun saveSettings(backendUrl: String, newToken: String?, notificationsEnabled: Boolean) {
        when (val urlCheck = UrlValidator.validateBackendUrl(backendUrl)) {
            is UrlValidationResult.Invalid -> {
                _uiState.update { it.copy(settingsMessage = urlCheck.reason) }
                return
            }
            is UrlValidationResult.Valid -> {
                preferences.backendUrl = urlCheck.normalizedUrl
                preferences.notificationsEnabled = notificationsEnabled
                if (!newToken.isNullOrBlank()) {
                    tokenStorage.saveToken(newToken)
                }
                _uiState.update {
                    it.copy(
                        backendUrl = urlCheck.normalizedUrl,
                        notificationsEnabled = notificationsEnabled,
                        hasToken = tokenStorage.getToken().isNotBlank(),
                        settingsMessage = "Settings saved securely."
                    )
                }
                refreshHealth()
            }
        }
    }

    fun clearLocalSettings() {
        preferences.clearAll()
        tokenStorage.clearToken()
        _uiState.update {
            MainUiState(
                initialized = true,
                consentAccepted = false,
                backendUrl = preferences.backendUrl,
                hasToken = false,
                notificationsEnabled = true,
                settingsMessage = "Local configuration and API token cleared."
            )
        }
    }
}
