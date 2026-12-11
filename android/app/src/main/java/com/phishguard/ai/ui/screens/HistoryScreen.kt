package com.phishguard.ai.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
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
fun HistoryScreen(
    state: MainUiState,
    onSearchChange: (String) -> Unit,
    onFilterChange: (String) -> Unit,
    onRefresh: () -> Unit,
    onClearHistory: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PhishGuardColors.NavyBg)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(
            text = "Scan History",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = PhishGuardColors.TextPrimary
        )

        OutlinedTextField(
            value = state.historySearchQuery,
            onValueChange = onSearchChange,
            label = { Text("Search URL or status") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("all", "safe", "phishing", "uncertain").forEach { filter ->
                FilterChip(
                    selected = state.historyFilter == filter,
                    onClick = { onFilterChange(filter) },
                    label = { Text(filter.replaceFirstChar { it.uppercase() }) }
                )
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onRefresh, modifier = Modifier.weight(1f)) {
                Text("Refresh")
            }
            OutlinedButton(onClick = onClearHistory, modifier = Modifier.weight(1f)) {
                Text("Clear History")
            }
        }

        if (!state.historyError.isNullOrBlank()) {
            Text(
                text = state.historyError,
                color = PhishGuardColors.PhishingRed,
                style = MaterialTheme.typography.bodySmall
            )
        }

        val itemsList = state.filteredHistory
        if (itemsList.isEmpty()) {
            Text(
                text = if (state.historyLoading) "Loading history..." else "No scan history records found.",
                color = PhishGuardColors.TextMuted,
                style = MaterialTheme.typography.bodyMedium
            )
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(itemsList) { entry ->
                    val statusColor = when (entry.classification.lowercase()) {
                        "phishing" -> PhishGuardColors.PhishingRed
                        "safe" -> PhishGuardColors.SafeGreen
                        "uncertain", "suspicious" -> PhishGuardColors.WarningAmber
                        else -> PhishGuardColors.UnavailableSlate
                    }
                    Card(
                        colors = CardDefaults.cardColors(containerColor = PhishGuardColors.NavySurface),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = "${entry.classification.uppercase()} (${entry.decision})",
                                color = statusColor,
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.labelLarge
                            )
                            Text(
                                text = entry.url,
                                color = PhishGuardColors.TextPrimary,
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                text = entry.checkedAt,
                                color = PhishGuardColors.TextMuted,
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                }
            }
        }
    }
}
