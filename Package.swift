// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CheMCPKit",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "CheMCPKit", targets: ["CheMCPKit"])
    ],
    dependencies: [
        .package(url: "https://github.com/modelcontextprotocol/swift-sdk.git", .upToNextMajor(from: "1.0.0"))
    ],
    targets: [
        .target(
            name: "CheMCPKit",
            dependencies: [
                .product(name: "MCP", package: "swift-sdk")
            ]
        ),
        .executableTarget(
            name: "StdioServerFixture",
            dependencies: ["CheMCPKit"],
            path: "Tests/StdioServerFixture"
        ),
        .testTarget(
            name: "CheMCPKitTests",
            dependencies: ["CheMCPKit", "StdioServerFixture"]
        )
    ]
)
