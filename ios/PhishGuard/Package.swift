// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "PhishGuard",
    platforms: [
        .iOS(.v16),
        .macOS(.v13)
    ],
    products: [
        .library(
            name: "PhishGuardCore",
            targets: ["PhishGuardCore"]
        )
    ],
    targets: [
        .target(
            name: "PhishGuardCore",
            path: "Sources/PhishGuardCore"
        ),
        .testTarget(
            name: "PhishGuardCoreTests",
            dependencies: ["PhishGuardCore"],
            path: "Tests/PhishGuardCoreTests"
        )
    ]
)
