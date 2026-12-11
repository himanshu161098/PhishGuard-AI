import PhishGuardCore
import SwiftUI

struct DashboardView: View {
    @ObservedObject var viewModel: MainViewModel
    @Environment(\.colorScheme) private var colorScheme
    @State private var navigateToResult = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 12) {
                        StatusTile(
                            title: "Backend",
                            value: viewModel.backendAvailable ? "Connected" : "Unavailable",
                            color: viewModel.backendAvailable ? PhishGuardTheme.safeGreen : PhishGuardTheme.phishingRed
                        )
                        StatusTile(
                            title: "Safari Extension",
                            value: viewModel.extensionPaused ? "Paused" : "Ready in Safari",
                            color: viewModel.extensionPaused ? PhishGuardTheme.warningAmber : PhishGuardTheme.cyanAccent
                        )
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        Text("Quick URL Scan")
                            .font(.headline)

                        TextField("https://example.com", text: $viewModel.scanInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                            .textFieldStyle(.roundedBorder)

                        if let err = viewModel.scanError {
                            Text(err)
                                .font(.footnote)
                                .foregroundStyle(PhishGuardTheme.phishingRed)
                        }

                        Button {
                            Task {
                                if await viewModel.scanCurrentInput() {
                                    navigateToResult = true
                                }
                            }
                        } label: {
                            HStack {
                                if viewModel.scanLoading {
                                    ProgressView().tint(.white)
                                }
                                Text(viewModel.scanLoading ? "Scanning..." : "Scan URL")
                                    .fontWeight(.semibold)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(PhishGuardTheme.blueAccent)
                        .disabled(viewModel.scanLoading)
                    }
                    .padding()
                    .background(PhishGuardTheme.cardBackground(for: colorScheme))
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Recent Scans (\(viewModel.historyEntries.count))")
                                .font(.headline)
                            Spacer()
                            Button("Refresh") {
                                Task { await viewModel.refreshHealth() }
                            }
                            .font(.subheadline)
                        }

                        if viewModel.historyEntries.isEmpty {
                            Text(viewModel.historyError ?? "No scan history loaded yet.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(viewModel.historyEntries.prefix(3)) { entry in
                                Text("\(entry.classification.uppercased()) • \(entry.url)")
                                    .font(.footnote)
                                    .lineLimit(1)
                            }
                        }
                    }
                    .padding()
                    .background(PhishGuardTheme.cardBackground(for: colorScheme))
                    .clipShape(RoundedRectangle(cornerRadius: 14))
                }
                .padding()
            }
            .background(PhishGuardTheme.screenBackground(for: colorScheme))
            .navigationTitle("PhishGuard AI")
            .navigationDestination(isPresented: $navigateToResult) {
                ScanResultView(result: viewModel.lastScanResult)
            }
        }
    }
}

struct ScannerView: View {
    @ObservedObject var viewModel: MainViewModel
    @Environment(\.colorScheme) private var colorScheme
    @State private var showResult = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Validate and scan any HTTP or HTTPS URL using the PhishGuard AI backend.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    TextField("Enter URL (https://...)", text: $viewModel.scanInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .textFieldStyle(.roundedBorder)

                    Button {
                        Task {
                            if await viewModel.scanCurrentInput() {
                                showResult = true
                            }
                        }
                    } label: {
                        Text(viewModel.scanLoading ? "Scanning..." : "Scan URL")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(PhishGuardTheme.blueAccent)
                    .disabled(viewModel.scanLoading)

                    if let err = viewModel.scanError {
                        Text(err)
                            .font(.subheadline)
                            .foregroundStyle(PhishGuardTheme.phishingRed)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(PhishGuardTheme.cardBackground(for: colorScheme))
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    }

                    if let result = viewModel.lastScanResult {
                        ScanResultCard(result: result)
                        Button("View Full Result") {
                            showResult = true
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding()
            }
            .background(PhishGuardTheme.screenBackground(for: colorScheme))
            .navigationTitle("URL Scanner")
            .navigationDestination(isPresented: $showResult) {
                ScanResultView(result: viewModel.lastScanResult)
            }
        }
    }
}

struct ScanResultView: View {
    let result: ScanResponse?
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let result {
                    ScanResultCard(result: result)
                } else {
                    Text("No scan result available.")
                        .foregroundStyle(.secondary)
                }
            }
            .padding()
        }
        .background(PhishGuardTheme.screenBackground(for: colorScheme))
        .navigationTitle("Scan Result")
    }
}

private struct ScanResultCard: View {
    let result: ScanResponse
    @Environment(\.colorScheme) private var colorScheme

    private var statusColor: Color {
        switch result.threatClassification {
        case .safe: return PhishGuardTheme.safeGreen
        case .phishing: return PhishGuardTheme.phishingRed
        case .uncertain: return PhishGuardTheme.warningAmber
        case .unavailable: return PhishGuardTheme.unavailableSlate
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(result.classification.uppercased())
                .font(.title2.bold())
                .foregroundStyle(statusColor)

            Text("URL: \(result.url)")
                .font(.subheadline)

            Text("Policy Decision: \(result.decision)")
                .font(.subheadline)
                .foregroundStyle(PhishGuardTheme.cyanAccent)

            Text(result.userMessage)
                .font(.footnote)
                .foregroundStyle(.secondary)

            if let note = result.confidenceNote, !note.isEmpty {
                Text("Note: \(note)")
                    .font(.footnote)
                    .foregroundStyle(PhishGuardTheme.warningAmber)
            }

            if !result.reasonCodes.isEmpty {
                Text("Reason Codes: \(result.reasonCodes.joined(separator: ", "))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Text("ML Model: \(result.modelVersion) (Advisory) • Checked: \(result.checkedAt)")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(PhishGuardTheme.cardBackground(for: colorScheme))
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }
}

private struct StatusTile: View {
    let title: String
    let value: String
    let color: Color
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.headline.bold())
                .foregroundStyle(color)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(PhishGuardTheme.cardBackground(for: colorScheme))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}
