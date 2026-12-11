package com.phishguard.ai.notifications

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.phishguard.ai.R
import com.phishguard.ai.security.UrlValidator

/**
 * Handles Android local notifications for confirmed phishing alerts and backend status changes.
 * Respects user preferences, runtime permissions, deduplication cooldown, and strips sensitive URL query params.
 */
class PhishGuardNotifier(private val context: Context) {

    private var lastAlertKey: String? = null
    private var lastAlertTimeMs: Long = 0L

    fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = context.getString(R.string.notification_channel_desc)
            }
            val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            mgr.createNotificationChannel(channel)
        }
    }

    fun notifyPhishingDetected(url: String, enabled: Boolean) {
        val safeHostPath = UrlValidator.sanitizeUrlForNotification(url)
        sendAlert(
            key = "phishing:$safeHostPath",
            title = "PhishGuard Security Alert",
            body = "Confirmed phishing indicators detected for $safeHostPath. Do not open this link.",
            enabled = enabled
        )
    }

    fun notifyBackendUnavailable(enabled: Boolean) {
        sendAlert(
            key = "backend_unavailable",
            title = "PhishGuard Backend Offline",
            body = "Unable to reach the configured PhishGuard AI backend.",
            enabled = enabled
        )
    }

    private fun sendAlert(key: String, title: String, body: String, enabled: Boolean) {
        if (!enabled) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }

        val now = System.currentTimeMillis()
        if (key == lastAlertKey && (now - lastAlertTimeMs) < COOLDOWN_MS) {
            return
        }
        lastAlertKey = key
        lastAlertTimeMs = now

        ensureChannel()
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        NotificationManagerCompat.from(context).notify(key.hashCode(), notification)
    }

    companion object {
        private const val CHANNEL_ID = "phishguard_security_alerts"
        private const val COOLDOWN_MS = 60_000L
    }
}
