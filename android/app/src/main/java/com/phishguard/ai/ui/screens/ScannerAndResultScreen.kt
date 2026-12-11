package com.phishguard.ai.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.phishguard.ai.data.model.ScanResponse
import com.phishguard.ai.ui.theme.PhishGuardColors
import com.phishguard.ai.viewmodel.MainUiState

@Composable
fun UrlScannerScreen(
    state: MainUiState,
    onScanInputChange: (String) -> Unit,
    onScanClick: () -> Unit,
    onViewResult: () -> Unit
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
            text = "URL Scanner",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = PhishGuardColors.TextPrimary
        )
        Text(
            text = "Validate and inspect any HTTP/HTTPS URL using the PhishGuard AI backend.",
            style = MaterialTheme.typography.bodySmall,
            color = PhishGuardColors.TextMuted
        )

        OutlinedTextField(
            value = state.scanInput,
            onValueChange = onScanInputChange,
            label = { Text("Enter URL (https://...)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Button(
            onClick = onScanClick,
            enabled = !state.scanLoading,
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(containerColor = PhishGuardColors.BlueAccent)
        ) {
            Text(if (state.scanLoading) "Scanning..." else "Scan URL")
        }

        if (state.scanLoading) {
            CircularProgressIndicator(color = PhishGuardColors.CyanAccent)
        }

        if (!state.scanError.isNullOrBlank()) {
            Card(colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavyCard)) {
                Text(
                    text = state.scanError,
                    color = PhishGuardColors.PhishingRed,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(14.dp)
                )
            }
        }

        state.lastScanResult?.let { result ->
            ScanResultCard(result = result)
            OutlinedButton(onClick = onViewResult, modifier = Modifier.fillMaxWidth()) {
                Text("Open Full Result View")
            }
        }
    }
}

@Composable
fun ScanResultScreen(
    result: ScanResponse?,
    mlLoaded: Boolean,
    onBack: () -> Unit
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
            text = "Scan Result",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = PhishGuardColors.TextPrimary
        )

        if (result == null) {
            Text(
                text = "No scan result available yet.",
                color = PhishGuardColors.TextMuted
            )
        } else {
            ScanResultCard(result = result, mlLoaded = mlLoaded)
        }

        OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
            Text("Back")
        }
    }
}

@Composable
private fun ScanResultCard(result: ScanResponse, mlLoaded: Boolean? = null) {
    val badgeColor = when (result.classification.lowercase()) {
        "phishing" -> PhishGuardColors.PhishingRed
        "safe" -> PhishGuardColors.SafeGreen
        "suspicious", "uncertain" -> PhishGuardColors.WarningAmber
        else -> PhishGuardColors.UnavailableSlate
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavySurface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = result.classification.uppercase(),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = badgeColor
            )
            Text(
                text = "URL: ${result.url}",
                style = MaterialTheme.typography.bodyMedium,
                color = PhishGuardColors.TextPrimary
            )
            Text(
                text = "Policy Decision: ${result.decision}",
                style = MaterialTheme.typography.bodyMedium,
                color = PhishGuardColors.CyanAccent
            )
            Text(
                text = "Explanation: ${result.userMessage.ifBlank { "No additional explanation provided." }}",
                style = MaterialTheme.typography.bodySmall,
                color = PhishGuardColors.TextMuted
            )
            if (mlLoaded != null) {
                Text(
                    text = "ML Status: ${if (mlLoaded) "Advisory (${result.modelVersion})" else "Unavailable"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = PhishGuardColors.TextMuted
                )
            }
            if (result.reasonCodes.isNotEmpty()) {
                Text(
                    text = "Reason Codes: ${result.reasonCodes.joinToString(", ")}",
                    style = MaterialTheme.typography.bodySmall,
                    color = PhishGuardColors.TextMuted
                )
            }
            Text(
                text = "Checked At: ${result.checkedAt.ifBlank { "N/A" }}",
                style = MaterialTheme.typography.labelSmall,
                color = PhishGuardColors.TextMuted
            )
        }
    }
}

@Composable
fun ShareConfirmDialog(
    sharedUrl: String,
    consentAccepted: Boolean,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Scan Shared URL?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Do you want PhishGuard AI to scan this shared URL?")
                Text(
                    text = sharedUrl,
                    color = PhishGuardColors.CyanAccent,
                    style = MaterialTheme.typography.bodySmall
                )
                if (!consentAccepted) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Privacy consent must be accepted before scanning.",
                        color = PhishGuardColors.WarningAmber,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = onConfirm, enabled = consentAccepted) {
                Text("Scan Now")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}
