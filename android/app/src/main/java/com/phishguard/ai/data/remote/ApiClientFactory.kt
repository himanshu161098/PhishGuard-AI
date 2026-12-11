package com.phishguard.ai.data.remote

import com.phishguard.ai.security.TokenStorage
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

/**
 * Builds Retrofit/OkHttp clients for the configured PhishGuard AI backend.
 * Never logs Authorization headers or Bearer tokens.
 */
object ApiClientFactory {

    fun create(
        baseUrl: String,
        tokenStorage: TokenStorage,
        readTimeoutSeconds: Long = 15L
    ): PhishGuardApi {
        val normalizedBase = baseUrl.trim().trimEnd('/') + "/"

        val authInterceptor = Interceptor { chain ->
            val original = chain.request()
            val token = tokenStorage.getToken()
            val req = if (token.isNotBlank() && !original.url.encodedPath.endsWith("/health")) {
                original.newBuilder()
                    .header("Authorization", "Bearer $token")
                    .build()
            } else {
                original
            }
            chain.proceed(req)
        }

        val okHttp = OkHttpClient.Builder()
            .connectTimeout(5L, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSeconds, TimeUnit.SECONDS)
            .writeTimeout(10L, TimeUnit.SECONDS)
            .addInterceptor(authInterceptor)
            .build()

        return Retrofit.Builder()
            .baseUrl(normalizedBase)
            .client(okHttp)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(PhishGuardApi::class.java)
    }
}
