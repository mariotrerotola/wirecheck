// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WirecheckApp",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "WirecheckCore", path: "Sources/WirecheckCore"),
        .executableTarget(name: "WirecheckApp", dependencies: ["WirecheckCore"], path: "Sources/WirecheckApp"),
        .testTarget(name: "WirecheckCoreTests", dependencies: ["WirecheckCore"], path: "Tests/WirecheckCoreTests"),
    ]
)
