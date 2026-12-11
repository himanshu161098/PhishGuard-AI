import SwiftUI

struct SplashView: View {
    @ObservedObject var viewModel: MainViewModel
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        ZStack {
            PhishGuardTheme.screenBackground(for: colorScheme)
                .ignoresSafeArea()

            VStack(spacing: 16) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: 64))
                    .foregroundStyle(PhishGuardTheme.cyanAccent)
                    .accessibilityHidden(true)

                Text("PhishGuard AI")
                    .font(.largeTitle.bold())

                Text("iOS & Safari Phishing Protection")
                    .font(.subheadline)
                    .foregroundStyle(PhishGuardTheme.cyanAccent)

                ProgressView()
                    .tint(PhishGuardTheme.cyanAccent)
                    .padding(.top, 12)
            }
        }
        .task {
            await viewModel.initializeApp()
        }
    }
}

struct OnboardingView: View {
    @ObservedObject var viewModel: MainViewModel
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text("Welcome to PhishGuard AI")
                        .font(.title.bold())

                    Text("Intelligent URL inspection for iOS and Safari.")
                        .font(.subheadline)
                        .foregroundStyle(PhishGuardTheme.cyanAccent)

                    VStack(alignment: .leading, spacing: 12) {
                        Label("Scan suspicious URLs before opening them.", systemImage: "magnifyingglass")
                        Label("Enable the Safari Web Extension in iOS Settings for browser warnings.", systemImage: "safari")
                        Label("Back-end powered by Threat Intelligence and advisory ML.", systemImage: "server.rack")
                    }
                    .padding()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(PhishGuardTheme.cardBackground(for: colorScheme))
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    Text("Platform Note: iOS apps cannot intercept traffic inside third-party apps. Safari protection operates strictly within Apple's Safari Web Extension sandbox.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                    Button {
                        viewModel.completeOnboarding()
                    } label: {
                        Text("Continue to Privacy Consent")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                            .padding()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(PhishGuardTheme.blueAccent)
                }
                .padding()
            }
            .background(PhishGuardTheme.screenBackground(for: colorScheme))
        }
    }
}

struct PrivacyConsentView: View {
    @ObservedObject var viewModel: MainViewModel
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Privacy & Data Disclosure")
                        .font(.title2.bold())

                    VStack(alignment: .leading, spacing: 10) {
                        Text("Before scanning URLs, please review how data is processed:")
                            .font(.headline)

                        Text("• Submitted URLs (manual scans or consented Safari extension checks) are sent to your configured PhishGuard AI backend.")
                        Text("• Configured Threat Intelligence providers on the backend may inspect the submitted domain.")
                        Text("• Your Bearer API token is stored in the iOS Keychain and never shared with extension JavaScript or web pages.")
                        Text("• You can pause Safari scanning or revoke consent at any time in Settings & Privacy.")
                    }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(PhishGuardTheme.cardBackground(for: colorScheme))
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    Button {
                        viewModel.acceptConsent()
                    } label: {
                        Text("Accept & Enable PhishGuard AI")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                            .padding()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(PhishGuardTheme.blueAccent)
                }
                .padding()
            }
            .background(PhishGuardTheme.screenBackground(for: colorScheme))
        }
    }
}
