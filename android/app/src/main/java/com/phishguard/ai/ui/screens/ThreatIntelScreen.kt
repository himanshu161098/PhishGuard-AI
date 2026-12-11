package com.phishguard.ai.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.phishguard.ai.ui.theme.PhishGuardColors
import com.phishguard.ai.viewmodel.MainUiState

@Composable
fun ThreatIntelScreen(
    state: MainUiState,
    onRefresh: () -> Unit
) {
    val providers = state.health?.tiProviders.orEmpty()
    val trackedProviders = listOf(
        "google_safe_browsing" to "Google Safe Browsing",
        "virustotal" to "VirusTotal",
        "urlhaus" to "URLhaus",
        "passive_dns" to "Passive DNS",
        "rdap" to "RDAP Registration",
        "tls_cert" to "TLS Certificate Inspection"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PhishGuardColors.NavyBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "Threat Intelligence",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = PhishGuardColors.TextPrimary
        )
        Text(
            text = "Displays actual backend provider availability. Missing API keys remain Not Configured / Unavailable and are never treated as Safe.",
            style = MaterialTheme.typography.bodySmall,
            color = PhishGuardColors.TextMuted
        )

        OutlinedButton(onClick = onRefresh, modifier = Modifier.fillMaxWidth()) {
            Text(if (state.healthLoading) "Refreshing..." else "Refresh Provider Status")
        }

        if (!state.backendAvailable) {
            Card(colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavyCard)) {
                Text(
                    text = state.healthError ?: "Backend unavailable — provider status cannot be retrieved.",
                    color = PhishGuardColors.PhishingRed,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(14.dp)
                )
            }
        }

        trackedProviders.forEach { (key, label) ->
            val rawStatus = providers[key] ?: if (state.backendAvailable) "not_configured" else "unavailable"
            val isAvailable = rawStatus.equals("available", ignoreCase = true) ||
                rawStatus.equals("configured", ignoreCase = true)
            val statusLabel = when {
                isAvailable -> "Available"
                rawStatus.equals("disabled", ignoreCase = true) ||
                    rawStatus.equals("not_configured", ignoreCase = true) -> "Not Configured / Disabled"
                else -> "Unavailable"
            }
            val color = if (isAvailable) PhishGuardColors.SafeGreen else PhishGuardColors.WarningAmber

            Card(
                colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavySurface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = PhishGuardColors.TextPrimary
                    )
                    Text(
                        text = "Status: $statusLabel",
                        style = MaterialTheme.typography.bodySmall,
                        color = color
                    )
                }
            }
        }

        state.health?.serverTime?.takeIf { it.isNotBlank() }?.let { checked ->
            Text(
                text = "Last backend check: $checked",
                style = MaterialTheme.typography.labelSmall,
                color = PhishGuardColors.TextMuted
            )
        }
    }
}
