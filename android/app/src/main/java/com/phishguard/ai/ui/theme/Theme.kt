package com.phishguard.ai.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object PhishGuardColors {
    val NavyBg = Color(0xFF0B1222)
    val NavySurface = Color(0xFF111D35)
    val NavyCard = Color(0xFF162442)
    val Border = Color(0xFF24365C)
    val BlueAccent = Color(0xFF3B82F6)
    val CyanAccent = Color(0xFF06B6D4)
    val TextPrimary = Color(0xFFF1F5F9)
    val TextMuted = Color(0xFF94A3B8)

    val SafeGreen = Color(0xFF22C55E)
    val PhishingRed = Color(0xFFEF4444)
    val WarningAmber = Color(0xFFF59E0B)
    val UnavailableSlate = Color(0xFF64748B)
}

private val DarkCyberColorScheme = darkColorScheme(
    primary = PhishGuardColors.CyanAccent,
    secondary = PhishGuardColors.BlueAccent,
    background = PhishGuardColors.NavyBg,
    surface = PhishGuardColors.NavySurface,
    surfaceVariant = PhishGuardColors.NavyCard,
    onPrimary = Color(0xFF04101D),
    onSecondary = Color.White,
    onBackground = PhishGuardColors.TextPrimary,
    onSurface = PhishGuardColors.TextPrimary,
    onSurfaceVariant = PhishGuardColors.TextMuted,
    outline = PhishGuardColors.Border,
    error = PhishGuardColors.PhishingRed
)

@Composable
fun PhishGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkCyberColorScheme,
        content = content
    )
}
