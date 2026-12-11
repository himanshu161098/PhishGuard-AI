package com.phishguard.ai

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.phishguard.ai.data.preferences.SharedPreferencesStore
import com.phishguard.ai.data.repository.PhishGuardRepository
import com.phishguard.ai.notifications.PhishGuardNotifier
import com.phishguard.ai.security.EncryptedTokenStorage
import com.phishguard.ai.ui.screens.DashboardScreen
import com.phishguard.ai.ui.screens.HistoryScreen
import com.phishguard.ai.ui.screens.OnboardingConsentScreen
import com.phishguard.ai.ui.screens.ScanResultScreen
import com.phishguard.ai.ui.screens.SettingsScreen
import com.phishguard.ai.ui.screens.ShareConfirmDialog
import com.phishguard.ai.ui.screens.SplashScreen
import com.phishguard.ai.ui.screens.ThreatIntelScreen
import com.phishguard.ai.ui.screens.UrlScannerScreen
import com.phishguard.ai.ui.theme.PhishGuardColors
import com.phishguard.ai.ui.theme.PhishGuardTheme
import com.phishguard.ai.viewmodel.MainViewModel

class MainActivity : ComponentActivity() {

    private lateinit var viewModel: MainViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val prefs = SharedPreferencesStore(applicationContext)
        val tokenStorage = EncryptedTokenStorage(applicationContext)
        val notifier = PhishGuardNotifier(applicationContext)
        val repository = PhishGuardRepository(prefs, tokenStorage)

        viewModel = MainViewModel(
            repository = repository,
            preferences = prefs,
            tokenStorage = tokenStorage,
            onPhishingAlert = { url, enabled -> notifier.notifyPhishingDetected(url, enabled) },
            onBackendOfflineAlert = { enabled -> notifier.notifyBackendUnavailable(enabled) }
        )

        handleShareIntent(intent)

        setContent {
            PhishGuardTheme {
                val state by viewModel.uiState.collectAsState()
                val navController = rememberNavController()
                val backStack by navController.currentBackStackEntryAsState()
                val currentRoute = backStack?.destination?.route

                val showBottomBar = currentRoute in setOf(
                    "dashboard", "scanner", "history", "threat_intel", "settings"
                )

                Scaffold(
                    containerColor = PhishGuardColors.NavyBg,
                    bottomBar = {
                        if (showBottomBar) {
                            NavigationBar(containerColor = PhishGuardColors.NavySurface) {
                                NavigationBarItem(
                                    selected = currentRoute == "dashboard",
                                    onClick = { navController.navigate("dashboard") },
                                    icon = { Icon(Icons.Default.Home, contentDescription = "Home") },
                                    label = { Text("Home") }
                                )
                                NavigationBarItem(
                                    selected = currentRoute == "scanner",
                                    onClick = { navController.navigate("scanner") },
                                    icon = { Icon(Icons.Default.Search, contentDescription = "Scan") },
                                    label = { Text("Scan") }
                                )
                                NavigationBarItem(
                                    selected = currentRoute == "history",
                                    onClick = {
                                        viewModel.refreshHistory()
                                        navController.navigate("history")
                                    },
                                    icon = { Icon(Icons.Default.History, contentDescription = "History") },
                                    label = { Text("History") }
                                )
                                NavigationBarItem(
                                    selected = currentRoute == "threat_intel",
                                    onClick = { navController.navigate("threat_intel") },
                                    icon = { Icon(Icons.Default.Security, contentDescription = "Intel") },
                                    label = { Text("Intel") }
                                )
                                NavigationBarItem(
                                    selected = currentRoute == "settings",
                                    onClick = { navController.navigate("settings") },
                                    icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                                    label = { Text("Settings") }
                                )
                            }
                        }
                    }
                ) { padding ->
                    NavHost(
                        navController = navController,
                        startDestination = "splash",
                        modifier = Modifier.padding(padding)
                    ) {
                        composable("splash") {
                            SplashScreen(
                                consentAccepted = state.consentAccepted,
                                onInitialize = { viewModel.initializeApp() },
                                onFinished = { accepted ->
                                    val target = if (accepted) "dashboard" else "onboarding"
                                    navController.navigate(target) {
                                        popUpTo("splash") { inclusive = true }
                                    }
                                }
                            )
                        }
                        composable("onboarding") {
                            OnboardingConsentScreen(
                                onAcceptConsent = {
                                    viewModel.acceptConsent()
                                    navController.navigate("dashboard") {
                                        popUpTo("onboarding") { inclusive = true }
                                    }
                                }
                            )
                        }
                        composable("dashboard") {
                            DashboardScreen(
                                state = state,
                                onScanInputChange = viewModel::updateScanInput,
                                onScanClick = {
                                    viewModel.scanUrl { navController.navigate("result") }
                                },
                                onRefreshHealth = viewModel::refreshHealth,
                                onOpenHistory = { navController.navigate("history") },
                                onOpenThreatIntel = { navController.navigate("threat_intel") },
                                onOpenSettings = { navController.navigate("settings") }
                            )
                        }
                        composable("scanner") {
                            UrlScannerScreen(
                                state = state,
                                onScanInputChange = viewModel::updateScanInput,
                                onScanClick = {
                                    viewModel.scanUrl { navController.navigate("result") }
                                },
                                onViewResult = { navController.navigate("result") }
                            )
                        }
                        composable("result") {
                            ScanResultScreen(
                                result = state.lastScanResult,
                                mlLoaded = state.health?.modelLoaded == true,
                                onBack = { navController.popBackStack() }
                            )
                        }
                        composable("history") {
                            HistoryScreen(
                                state = state,
                                onSearchChange = viewModel::updateHistorySearch,
                                onFilterChange = viewModel::updateHistoryFilter,
                                onRefresh = viewModel::refreshHistory,
                                onClearHistory = viewModel::clearHistory
                            )
                        }
                        composable("threat_intel") {
                            ThreatIntelScreen(
                                state = state,
                                onRefresh = viewModel::refreshHealth
                            )
                        }
                        composable("settings") {
                            SettingsScreen(
                                state = state,
                                onSaveSettings = viewModel::saveSettings,
                                onRevokeConsent = {
                                    viewModel.revokeConsent()
                                    navController.navigate("onboarding") {
                                        popUpTo("dashboard") { inclusive = true }
                                    }
                                },
                                onClearSettings = viewModel::clearLocalSettings
                            )
                        }
                    }

                    state.pendingSharedUrl?.let { sharedUrl ->
                        ShareConfirmDialog(
                            sharedUrl = sharedUrl,
                            consentAccepted = state.consentAccepted,
                            onConfirm = {
                                viewModel.confirmSharedScan { navController.navigate("result") }
                            },
                            onDismiss = viewModel::cancelSharedScan
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleShareIntent(intent)
    }

    private fun handleShareIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
            viewModel.handleSharedText(sharedText)
        }
    }
}
