package com.phishguard.ai.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.phishguard.ai.ui.theme.PhishGuardColors
import com.phishguard.ai.viewmodel.MainUiState

@Composable
fun DashboardScreen(
    state: MainUiState,
    onScanInputChange: (String) -> Unit,
    onScanClick: () -> Unit,
    onRefreshHealth: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenThreatIntel: () -> Unit,
    onOpenSettings: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PhishGuardColors.NavyBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "PhishGuard AI",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = PhishGuardColors.TextPrimary
        )
        Text(
            text = "Android Mobile Companion",
            style = MaterialTheme.typography.bodySmall,
            color = PhishGuardColors.CyanAccent
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            StatusCard(
                title = "Protection Mode",
                value = if (state.consentAccepted) "Manual + Share" else "Consent Required",
                accent = if (state.consentAccepted) PhishGuardColors.CyanAccent else PhishGuardColors.WarningAmber,
                modifier = Modifier.weight(1f)
            )
            StatusCard(
                title = "Backend",
                value = if (state.backendAvailable) "Connected" else "Unavailable",
                accent = if (state.backendAvailable) PhishGuardColors.SafeGreen else PhishGuardColors.PhishingRed,
                modifier = Modifier.weight(1f)
            )
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavySurface),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Quick URL Scanner",
                    style = MaterialTheme.typography.titleMedium,
                    color = PhishGuardColors.TextPrimary,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedTextField(
                    value = state.scanInput,
                    onValueChange = onScanInputChange,
                    label = { Text("https://example.com") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (!state.scanError.isNullOrBlank()) {
                    Text(
                        text = state.scanError,
                        color = PhishGuardColors.PhishingRed,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Button(
                    onClick = onScanClick,
                    enabled = !state.scanLoading,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = PhishGuardColors.BlueAccent)
                ) {
                    Text(if (state.scanLoading) "Scanning..." else "Scan URL")
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavySurface),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "Recent Scans (${state.historyEntries.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = PhishGuardColors.TextPrimary,
                    fontWeight = FontWeight.SemiBold
                )
                if (state.historyEntries.isEmpty()) {
                    Text(
                        text = state.historyError ?: "No scan records loaded yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = PhishGuardColors.TextMuted
                    )
                } else {
                    state.historyEntries.take(3).forEach { entry ->
                        Text(
                            text = "${entry.classification.uppercase()} • ${entry.url}",
                            style = MaterialTheme.typography.bodySmall,
                            color = PhishGuardColors.TextPrimary
                        )
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onOpenHistory, modifier = Modifier.weight(1f)) {
                        Text("History")
                    }
                    OutlinedButton(onClick = onOpenThreatIntel, modifier = Modifier.weight(1f)) {
                        Text("Threat Intel")
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onRefreshHealth, modifier = Modifier.weight(1f)) {
                        Text("Refresh Backend")
                    }
                    OutlinedButton(onClick = onOpenSettings, modifier = Modifier.weight(1f)) {
                        Text("Settings")
                    }
                }
            }
        }
    }
}

@Composable
private fun StatusCard(
    title: String,
    value: String,
    accent: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavyCard),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium,
                color = PhishGuardColors.TextMuted
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = accent
            )
        }
    }
}
