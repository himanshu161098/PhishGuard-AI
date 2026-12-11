import SwiftUI

enum PhishGuardTheme {
    static let cyanAccent = Color(red: 0.024, green: 0.714, blue: 0.831)
    static let blueAccent = Color(red: 0.231, green: 0.510, blue: 0.965)
    static let safeGreen = Color(red: 0.133, green: 0.773, blue: 0.369)
    static let phishingRed = Color(red: 0.937, green: 0.267, blue: 0.267)
    static let warningAmber = Color(red: 0.961, green: 0.620, blue: 0.043)
    static let unavailableSlate = Color(red: 0.392, green: 0.455, blue: 0.545)

    static let darkNavyBg = Color(red: 0.043, green: 0.071, blue: 0.133)
    static let darkNavyCard = Color(red: 0.067, green: 0.114, blue: 0.208)

    static func cardBackground(for colorScheme: ColorScheme) -> Color {
        colorScheme == .dark ? darkNavyCard : Color(.secondarySystemBackground)
    }

    static func screenBackground(for colorScheme: ColorScheme) -> Color {
        colorScheme == .dark ? darkNavyBg : Color(.systemBackground)
    }
}
