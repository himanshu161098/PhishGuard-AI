package com.phishguard.ai.data.remote

import com.phishguard.ai.data.model.DeleteHistoryResponse
import com.phishguard.ai.data.model.HealthResponse
import com.phishguard.ai.data.model.HistoryResponse
import com.phishguard.ai.data.model.ScanRequest
import com.phishguard.ai.data.model.ScanResponse
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.DELETE
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.Query

interface PhishGuardApi {

    @GET("api/v1/health")
    suspend fun getHealth(): Response<HealthResponse>

    @POST("api/v1/scan")
    suspend fun scanUrl(@Body request: ScanRequest): Response<ScanResponse>

    @GET("api/v1/history")
    suspend fun getHistory(
        @Query("limit") limit: Int = 50,
        @Query("offset") offset: Int = 0
    ): Response<HistoryResponse>

    @DELETE("api/v1/history")
    suspend fun clearHistory(): Response<DeleteHistoryResponse>
}
