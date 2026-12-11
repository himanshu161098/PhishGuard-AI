package com.phishguard.ai.data.repository

import com.google.gson.Gson
import com.google.gson.JsonSyntaxException
import com.phishguard.ai.data.model.ApiErrorEnvelope
import com.phishguard.ai.data.model.DeleteHistoryResponse
import com.phishguard.ai.data.model.HealthResponse
import com.phishguard.ai.data.model.HistoryResponse
import com.phishguard.ai.data.model.ScanRequest
import com.phishguard.ai.data.model.ScanResponse
import com.phishguard.ai.data.preferences.PreferencesStore
import com.phishguard.ai.data.remote.ApiClientFactory
import com.phishguard.ai.data.remote.PhishGuardApi
import com.phishguard.ai.security.TokenStorage
import com.phishguard.ai.security.UrlValidationResult
import com.phishguard.ai.security.UrlValidator
import java.io.IOException
import java.net.SocketTimeoutException

sealed class RepoResult<out T> {
    data class Success<T>(val data: T) : RepoResult<T>()
    data class AuthError(val message: String) : RepoResult<Nothing>()
    data class ValidationError(val message: String) : RepoResult<Nothing>()
    data class Unavailable(val message: String) : RepoResult<Nothing>()
    data class ConsentRequired(val message: String) : RepoResult<Nothing>()
}

/**
 * Coordinates validated REST communication with the shared PhishGuard AI Flask backend.
 * Never fabricates Safe results when backend, ML, or TI providers are unavailable.
 */
class PhishGuardRepository(
    private val preferences: PreferencesStore,
    private val tokenStorage: TokenStorage,
    private val apiProvider: (String, TokenStorage) -> PhishGuardApi = { url, storage ->
        ApiClientFactory.create(url, storage)
    }
) {
    private val gson = Gson()

    private fun currentApi(): PhishGuardApi? {
        return when (val check = UrlValidator.validateBackendUrl(preferences.backendUrl)) {
            is UrlValidationResult.Valid -> apiProvider(check.normalizedUrl, tokenStorage)
            is UrlValidationResult.Invalid -> null
        }
    }

    suspend fun fetchHealth(): RepoResult<HealthResponse> {
        val api = currentApi()
            ?: return RepoResult.ValidationError("Invalid backend URL configuration.")

        return try {
            val resp = api.getHealth()
            if (resp.isSuccessful) {
                val body = resp.body()
                    ?: return RepoResult.Unavailable("Backend returned an empty health payload.")
                RepoResult.Success(body)
            } else {
                RepoResult.Unavailable("Backend health check failed (HTTP ${resp.code()}).")
            }
        } catch (_: SocketTimeoutException) {
            RepoResult.Unavailable("Backend health check timed out.")
        } catch (_: IOException) {
            RepoResult.Unavailable("Cannot connect to PhishGuard backend.")
        } catch (_: JsonSyntaxException) {
            RepoResult.Unavailable("Malformed health response from backend.")
        } catch (_: Exception) {
            RepoResult.Unavailable("Unexpected error checking backend health.")
        }
    }

    suspend fun scanUrl(rawUrl: String): RepoResult<ScanResponse> {
        if (!preferences.consentAccepted) {
            return RepoResult.ConsentRequired(
                "Privacy consent is required before sending URLs to the backend."
            )
        }
        val urlCheck = UrlValidator.validateScanUrl(rawUrl)
        if (urlCheck is UrlValidationResult.Invalid) {
            return RepoResult.ValidationError(urlCheck.reason)
        }
        val cleanUrl = (urlCheck as UrlValidationResult.Valid).normalizedUrl

        if (tokenStorage.getToken().isBlank()) {
            return RepoResult.AuthError("API authentication token is not configured.")
        }
        val api = currentApi()
            ?: return RepoResult.ValidationError("Invalid backend URL configuration.")

        return try {
            val resp = api.scanUrl(ScanRequest(cleanUrl))
            when {
                resp.isSuccessful -> {
                    val body = resp.body()
                    if (body == null ||
                        body.requestId.isNullOrBlank() ||
                        body.classification.isNullOrBlank() ||
                        body.decision.isNullOrBlank() ||
                        body.classification == "unavailable"
                    ) {
                        RepoResult.Unavailable("Backend returned an incomplete or unavailable scan response.")
                    } else {
                        RepoResult.Success(body)
                    }
                }
                resp.code() == 401 -> RepoResult.AuthError(
                    parseErrorMessage(resp.errorBody()?.string(), "Invalid or missing API authentication token.")
                )
                resp.code() == 400 -> RepoResult.ValidationError(
                    parseErrorMessage(resp.errorBody()?.string(), "Submitted URL was rejected by backend validation.")
                )
                resp.code() == 429 -> RepoResult.Unavailable("Rate limit exceeded. Please wait before scanning again.")
                else -> RepoResult.Unavailable("Scan failed (HTTP ${resp.code()}).")
            }
        } catch (_: SocketTimeoutException) {
            RepoResult.Unavailable("Scan request timed out. Backend may be busy or offline.")
        } catch (_: IOException) {
            RepoResult.Unavailable("Cannot reach PhishGuard backend.")
        } catch (_: JsonSyntaxException) {
            RepoResult.Unavailable("Malformed scan response from backend.")
        } catch (_: Exception) {
            RepoResult.Unavailable("Unexpected error during scan.")
        }
    }

    suspend fun fetchHistory(limit: Int = 50, offset: Int = 0): RepoResult<HistoryResponse> {
        if (tokenStorage.getToken().isBlank()) {
            return RepoResult.AuthError("API authentication token is not configured.")
        }
        val api = currentApi()
            ?: return RepoResult.ValidationError("Invalid backend URL configuration.")

        return try {
            val resp = api.getHistory(limit = limit, offset = offset)
            when {
                resp.isSuccessful -> {
                    val body = resp.body()
                        ?: return RepoResult.Unavailable("Empty scan history response.")
                    RepoResult.Success(body)
                }
                resp.code() == 401 -> RepoResult.AuthError("Unauthorized: check your API authentication token.")
                else -> RepoResult.Unavailable("Failed to load history (HTTP ${resp.code()}).")
            }
        } catch (_: SocketTimeoutException) {
            RepoResult.Unavailable("History request timed out.")
        } catch (_: IOException) {
            RepoResult.Unavailable("Cannot connect to backend for scan history.")
        } catch (_: JsonSyntaxException) {
            RepoResult.Unavailable("Malformed history response from backend.")
        }
    }

    suspend fun clearHistory(): RepoResult<DeleteHistoryResponse> {
        if (tokenStorage.getToken().isBlank()) {
            return RepoResult.AuthError("API authentication token is not configured.")
        }
        val api = currentApi()
            ?: return RepoResult.ValidationError("Invalid backend URL configuration.")

        return try {
            val resp = api.clearHistory()
            when {
                resp.isSuccessful -> RepoResult.Success(resp.body() ?: DeleteHistoryResponse("Cleared.", 0))
                resp.code() == 401 -> RepoResult.AuthError("Unauthorized: check your API authentication token.")
                else -> RepoResult.Unavailable("Failed to clear history (HTTP ${resp.code()}).")
            }
        } catch (_: IOException) {
            RepoResult.Unavailable("Cannot connect to backend.")
        }
    }

    private fun parseErrorMessage(rawJson: String?, fallback: String): String {
        if (rawJson.isNullOrBlank()) return fallback
        return try {
            val parsed = gson.fromJson(rawJson, ApiErrorEnvelope::class.java)
            parsed?.message?.takeIf { it.isNotBlank() } ?: fallback
        } catch (_: Exception) {
            fallback
        }
    }
}
