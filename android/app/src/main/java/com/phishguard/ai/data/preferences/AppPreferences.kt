package com.phishguard.ai.data.preferences

import android.content.Context
import android.content.SharedPreferences

/**
 * Non-secret user settings and privacy consent store.
 */
interface PreferencesStore {
    var backendUrl: String
    var consentAccepted: Boolean
    var notificationsEnabled: Boolean
    fun clearAll()
}

class SharedPreferencesStore(context: Context) : PreferencesStore {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override var backendUrl: String
        get() = prefs.getString(KEY_BACKEND_URL, DEFAULT_BACKEND_URL) ?: DEFAULT_BACKEND_URL
        set(value) {
            prefs.edit().putString(KEY_BACKEND_URL, value.trim()).apply()
        }

    override var consentAccepted: Boolean
        get() = prefs.getBoolean(KEY_CONSENT_ACCEPTED, false)
        set(value) {
            prefs.edit().putBoolean(KEY_CONSENT_ACCEPTED, value).apply()
        }

    override var notificationsEnabled: Boolean
        get() = prefs.getBoolean(KEY_NOTIFICATIONS_ENABLED, true)
        set(value) {
            prefs.edit().putBoolean(KEY_NOTIFICATIONS_ENABLED, value).apply()
        }

    override fun clearAll() {
        prefs.edit().clear().apply()
    }

    companion object {
        private const val PREFS_NAME = "phishguard_app_prefs"
        private const val KEY_BACKEND_URL = "backend_url"
        private const val KEY_CONSENT_ACCEPTED = "consent_accepted"
        private const val KEY_NOTIFICATIONS_ENABLED = "notifications_enabled"
        const val DEFAULT_BACKEND_URL = "http://10.0.2.2:5000"
    }
}

class InMemoryPreferencesStore(
    override var backendUrl: String = SharedPreferencesStore.DEFAULT_BACKEND_URL,
    override var consentAccepted: Boolean = false,
    override var notificationsEnabled: Boolean = true
) : PreferencesStore {
    override fun clearAll() {
        backendUrl = SharedPreferencesStore.DEFAULT_BACKEND_URL
        consentAccepted = false
        notificationsEnabled = true
    }
}
