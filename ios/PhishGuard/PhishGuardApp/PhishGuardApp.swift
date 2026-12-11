import SwiftUI

@main
struct PhishGuardApp: App {
    @StateObject private var viewModel = MainViewModel()

    var body: some Scene {
        WindowGroup {
            RootRouterView(viewModel: viewModel)
        }
    }
}

private struct RootRouterView: View {
    @ObservedObject var viewModel: MainViewModel

    var body: some View {
        Group {
            if !viewModel.initialized {
                SplashView(viewModel: viewModel)
            } else if !viewModel.onboardingCompleted {
                OnboardingView(viewModel: viewModel)
            } else if !viewModel.consentAccepted {
                PrivacyConsentView(viewModel: viewModel)
            } else {
                MainTabView(viewModel: viewModel)
            }
        }
    }
}

private struct MainTabView: View {
    @ObservedObject var viewModel: MainViewModel

    var body: some View {
        TabView {
            DashboardView(viewModel: viewModel)
                .tabItem {
                    Label("Dashboard", systemImage: "shield.lefthalf.filled")
                }

            ScannerView(viewModel: viewModel)
                .tabItem {
                    Label("Scanner", systemImage: "magnifyingglass")
                }

            HistoryView(viewModel: viewModel)
                .tabItem {
                    Label("History", systemImage: "clock.arrow.circlepath")
                }

            ThreatIntelView(viewModel: viewModel)
                .tabItem {
                    Label("Intel", systemImage: "network")
                }

            SettingsView(viewModel: viewModel)
                .tabItem {
                    Label("Settings", systemImage: "gearshape")
                }
        }
        .tint(PhishGuardTheme.cyanAccent)
    }
}
