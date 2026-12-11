package com.phishguard.ai.data.model

import com.google.gson.annotations.SerializedName

data class HealthResponse(
    val status: String = "unavailable",
    @SerializedName("model_loaded") val modelLoaded: Boolean = false,
    @SerializedName("model_version") val modelVersion: String = "none",
    @SerializedName("ti_providers") val tiProviders: Map<String, String> = emptyMap(),
    @SerializedName("api_version") val apiVersion: String = "v1",
    @SerializedName("server_time") val serverTime: String = ""
)

data class ScanRequest(
    val url: String
)

data class ScanResponse(
    @SerializedName("request_id") val requestId: String = "",
    val url: String = "",
    val classification: String = "unavailable",
    val decision: String = "not_checked",
    @SerializedName("reason_codes") val reasonCodes: List<String> = emptyList(),
    @SerializedName("model_version") val modelVersion: String = "none",
    @SerializedName("checked_at") val checkedAt: String = "",
    @SerializedName("user_message") val userMessage: String = "",
    @SerializedName("confidence_note") val confidenceNote: String? = null
)

data class HistoryEntry(
    @SerializedName("request_id") val requestId: String = "",
    val url: String = "",
    val classification: String = "unavailable",
    val decision: String = "not_checked",
    @SerializedName("reason_codes") val reasonCodes: List<String> = emptyList(),
    @SerializedName("model_version") val modelVersion: String = "none",
    @SerializedName("checked_at") val checkedAt: String = ""
)

data class HistoryResponse(
    val entries: List<HistoryEntry> = emptyList(),
    val total: Int = 0,
    val limit: Int = 50,
    val offset: Int = 0
)

data class DeleteHistoryResponse(
    val message: String = "",
    @SerializedName("deleted_count") val deletedCount: Int = 0
)

data class ApiErrorEnvelope(
    val error: String = "unknown_error",
    val message: String = "Request failed.",
    @SerializedName("status_code") val statusCode: Int = 0,
    @SerializedName("request_id") val requestId: String? = null
)
