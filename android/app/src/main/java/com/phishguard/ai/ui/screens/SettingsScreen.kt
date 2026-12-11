package com.phishguard.ai.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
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
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.phishguard.ai.ui.theme.PhishGuardColors
import com.phishguard.ai.viewmodel.MainUiState

@Composable
fun SettingsScreen(
    state: MainUiState,
    onSaveSettings: (String, String?, Boolean) -> Unit,
    onRevokeConsent: () -> Unit,
    onClearSettings: () -> Unit
) {
    var backendUrlInput by remember(state.backendUrl) { mutableStateOf(state.backendUrl) }
    var tokenInput by remember { mutableStateOf("") }
    var notificationsInput by remember(state.notificationsEnabled) {
        mutableStateOf(state.notificationsEnabled)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PhishGuardColors.NavyBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "Settings & Privacy",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = PhishGuardColors.TextPrimary
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavySurface),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Backend Configuration",
                    style = MaterialTheme.typography.titleMedium,
                    color = PhishGuardColors.TextPrimary
                )
                OutlinedTextField(
                    value = backendUrlInput,
                    onValueChange = { backendUrlInput = it },
                    label = { Text("Backend URL (https://... or http://10.0.2.2:5000)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = tokenInput,
                    onValueChange = { tokenInput = it },
                    label = { Text(if (state.hasToken) "API Token (Configured — enter to replace)" else "Bearer API Token") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Security Alert Notifications",
                        color = PhishGuardColors.TextPrimary,
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Switch(
                        checked = notificationsInput,
                        onCheckedChange = { notificationsInput = it }
                    )
                }
                Button(
                    onClick = {
                        onSaveSettings(backendUrlInput, tokenInput.takeIf { it.isNotBlank() }, notificationsInput)
                        tokenInput = ""
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = PhishGuardColors.BlueAccent)
                ) {
                    Text("Save Configuration")
                }
            }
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
                    text = "Privacy & Permissions",
                    style = MaterialTheme.typography.titleMedium,
                    color = PhishGuardColors.TextPrimary
                )
                Text(
                    text = "Permissions used: INTERNET (backend API calls) and optional POST_NOTIFICATIONS (security alerts). API tokens are stored in Android Keystore-backed EncryptedSharedPreferences.",
                    style = MaterialTheme.typography.bodySmall,
                    color = PhishGuardColors.TextMuted
                )
                OutlinedButton(onClick = onRevokeConsent, modifier = Modifier.fillMaxWidth()) {
                    Text("Revoke Privacy Consent")
                }
                OutlinedButton(onClick = onClearSettings, modifier = Modifier.fillMaxWidth()) {
                    Text("Clear Local Settings & Token")
                }
            }
        }

        if (!state.settingsMessage.isNullOrBlank()) {
            Text(
                text = state.settingsMessage,
                color = PhishGuardColors.CyanAccent,
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}
