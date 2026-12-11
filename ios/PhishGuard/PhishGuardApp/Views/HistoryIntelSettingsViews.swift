import PhishGuardCore
import SwiftUI

struct HistoryView: View {
    @ObservedObject var viewModel: MainViewModel
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        NavigationStack {
            List {
                Picker("Filter", selection: $viewModel.historyFilter) {
                    Text("All").tag("all")
                    Text("Safe").tag("safe")
                    Text("Phishing").tag("phishing")
                    Text("Uncertain").tag("uncertain")
                }
                .pickerStyle(.segmented)

                if let err = viewModel.historyError {
                    Text(err)
                        .font(.footnote)
                        .foregroundStyle(PhishGuardTheme.phishingRed)
                }

                if viewModel.filteredHistory.isEmpty {
                    Text(viewModel.historyLoading ? "Loading scan history..." : "No scan records found.")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(viewModel.filteredHistory) { entry in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(entry.classification.uppercased()) (\(entry.decision))")
                                .font(.caption.bold())
                                .foregroundStyle(entryColor(entry.classification))
                            Text(entry.url)
                                .font(.subheadline)
                            Text(entry.checkedAt)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .searchable(text: $viewModel.historySearchQuery, prompt: "Search URL or classification")
            .navigationTitle("Scan History")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button("Refresh") { Task { await viewModel.refreshHistory() } }
                    Button("Clear", role: .destructive) { Task { await viewModel.clearHistory() } }
                }
            }
            .task {
                await viewModel.refreshHistory()
            }
        }
    }

    private func entryColor(_ classification: String) -> Color {
        switch ThreatClassification(fromRaw: classification) {
        case .safe: return PhishGuardTheme.safeGreen
        case .phishing: return PhishGuardTheme.phishingRed
        case .uncertain: return PhishGuardTheme.warningAmber
        case .unavailable: return PhishGuardTheme.unavailableSlate
        }
    }
}

struct ThreatIntelView: View {
    @ObservedObject var viewModel: MainViewModel
    @Environment(\.colorScheme) private var colorScheme

    private let providers: [(String, String)] = [
        ("google_safe_browsing", "Google Safe Browsing"),
        ("virustotal", "VirusTotal"),
        ("urlhaus", "URLhaus"),
        ("passive_dns", "Passive DNS"),
        ("rdap", "RDAP Registration"),
        ("tls_cert", "TLS Certificate Inspection")
    ]

    var body: some View {
        NavigationStack {
            List {
                if !viewModel.backendAvailable {
                    Text(viewModel.healthError ?? "Backend unavailable — provider statuses cannot be verified.")
                        .font(.footnote)
                        .foregroundStyle(PhishGuardTheme.phishingRed)
                }

                ForEach(providers, id: \.0) { key, label in
                    let raw = viewModel.health?.tiProviders[key] ?? (viewModel.backendAvailable ? "not_configured" : "unavailable")
                    let available = raw.caseInsensitiveCompare("available") == .orderedSame ||
                        raw.caseInsensitiveCompare("configured") == .orderedSame
                    let statusText = available ? "Available" :
                        (raw.caseInsensitiveCompare("disabled") == .orderedSame || raw.caseInsensitiveCompare("not_configured") == .orderedSame
                            ? "Not Configured / Disabled" : "Unavailable")

                    HStack {
                        Text(label)
                        Spacer()
                        Text(statusText)
                            .font(.caption.bold())
                            .foregroundStyle(available ? PhishGuardTheme.safeGreen : PhishGuardTheme.warningAmber)
                    }
                }
            }
            .navigationTitle("Threat Intelligence")
            .toolbar {
                Button("Refresh") { Task { await viewModel.refreshHealth() } }
            }
        }
    }
}

struct SettingsView: View {
    @ObservedObject var viewModel: MainViewModel
    @State private var urlInput = ""
    @State private var tokenInput = ""
    @State private var notificationsInput = true
    @State private var pausedInput = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Backend Configuration") {
                    TextField("https://... or http://127.0.0.1:5000", text: $urlInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    SecureField(
                        viewModel.hasToken ? "API Token (Stored in Keychain — enter to replace)" : "Bearer API Token",
                        text: $tokenInput
                    )

                    Toggle("Security Alert Notifications", isOn: $notificationsInput)
                    Toggle("Pause Safari Extension Scanning", isOn: $pausedInput)

                    Button("Save Configuration") {
                        Task {
                            await viewModel.saveSettings(
                                url: urlInput,
                                newToken: tokenInput,
                                notifications: notificationsInput,
                                paused: pausedInput
                            )
                            tokenInput = ""
                        }
                    }
                }

                Section("Privacy & Consent") {
                    Button("Revoke Privacy Consent", role: .destructive) {
                        viewModel.revokeConsent()
                    }
                    Button("Clear Local Settings & Keychain", role: .destructive) {
                        viewModel.clearLocalSettings()
                    }
                }

                Section {
                    NavigationLink("About PhishGuard AI") {
                        AboutView()
                    }
                }

                if let msg = viewModel.settingsMessage {
                    Section("Status") {
                        Text(msg)
                            .font(.footnote)
                            .foregroundStyle(PhishGuardTheme.cyanAccent)
                    }
                }
            }
            .navigationTitle("Settings & Privacy")
            .onAppear {
                urlInput = viewModel.backendURL
                notificationsInput = viewModel.notificationsEnabled
                pausedInput = viewModel.extensionPaused
            }
        }
    }
}

struct AboutView: View {
    var body: some View {
        List {
            Section("Application") {
                LabeledContent("Name", value: "PhishGuard AI")
                LabeledContent("Platform", value: "iOS 16.0+ & Safari Web Extension")
                LabeledContent("Version", value: "1.0.0")
            }
            Section("Architecture & Security") {
                Text("All URL classification and Threat Intelligence lookups run on the shared PhishGuard AI Flask backend. The 9-feature live ML model is advisory only, and API tokens remain inside the iOS Keychain.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Section("Limitations") {
                Text("Safari Web Extensions cannot intercept URLs outside Safari or synchronously cancel every unknown navigation before an asynchronous backend check completes.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("About PhishGuard AI")
    }
}
