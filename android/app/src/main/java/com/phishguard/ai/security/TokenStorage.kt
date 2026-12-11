package com.phishguard.ai.security

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Abstraction for local Bearer API token storage.
 */
interface TokenStorage {
    fun getToken(): String
    fun saveToken(token: String)
    fun clearToken()
}

/**
 * Android Keystore-backed encrypted token storage using EncryptedSharedPreferences (AES256-GCM).
 * Never logs token contents.
 */
class EncryptedTokenStorage(context: Context) : TokenStorage {

    private val prefs: SharedPreferences by lazy {
        val masterKey = MasterKey.Builder(context.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        EncryptedSharedPreferences.create(
            context.applicationContext,
            FILE_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    override fun getToken(): String = prefs.getString(KEY_API_TOKEN, "").orEmpty()

    override fun saveToken(token: String) {
        prefs.edit().putString(KEY_API_TOKEN, token.trim()).apply()
    }

    override fun clearToken() {
        prefs.edit().remove(KEY_API_TOKEN).apply()
    }

    companion object {
        private const val FILE_NAME = "phishguard_secure_prefs"
        private const val KEY_API_TOKEN = "api_auth_token"
    }
}

/**
 * In-memory TokenStorage for unit tests without Android Keystore hardware/context.
 */
class InMemoryTokenStorage(initialToken: String = "") : TokenStorage {
    private var token: String = initialToken

    override fun getToken(): String = token
    override fun saveToken(token: String) {
        this.token = token.trim()
    }

    override fun clearToken() {
        this.token = ""
    }
}
