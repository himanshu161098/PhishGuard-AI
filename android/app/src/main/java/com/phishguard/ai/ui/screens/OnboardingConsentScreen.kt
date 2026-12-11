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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.phishguard.ai.ui.theme.PhishGuardColors

@Composable
fun OnboardingConsentScreen(
    onAcceptConsent: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PhishGuardColors.NavyBg)
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = "Welcome to PhishGuard AI",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = PhishGuardColors.TextPrimary
        )
        Text(
            text = "Privacy & Protection Disclosure",
            style = MaterialTheme.typography.titleMedium,
            color = PhishGuardColors.CyanAccent
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavySurface),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "How Scanning Works",
                    style = MaterialTheme.typography.titleSmall,
                    color = PhishGuardColors.TextPrimary,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "• Only URLs you explicitly submit or confirm via Android Share-to-Scan are sent to your configured PhishGuard AI backend.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = PhishGuardColors.TextMuted
                )
                Text(
                    text = "• The backend may query configured Threat Intelligence providers (such as RDAP, DNS, TLS inspection, or external threat feeds) for the submitted domain.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = PhishGuardColors.TextMuted
                )
                Text(
                    text = "• Android OS Limitations: This app does not intercept device-wide network traffic, does not run a VPN or Accessibility monitor, and does not read private browsing history.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = PhishGuardColors.TextMuted
                )
                Text(
                    text = "• You can revoke consent or clear local settings at any time in Settings & Privacy.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = PhishGuardColors.TextMuted
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        Button(
            onClick = onAcceptConsent,
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(containerColor = PhishGuardColors.BlueAccent)
        ) {
            Text("Accept & Continue", fontWeight = FontWeight.SemiBold)
        }
    }
}
