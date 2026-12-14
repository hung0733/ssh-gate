// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SshGateMac",
    defaultLocalization: "zh-Hant",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "SshGateMac", targets: ["SshGateMac"])
    ],
    targets: [
        .executableTarget(
            name: "SshGateMac",
            resources: [
                .process("Resources")
            ]
        ),
        .testTarget(
            name: "SshGateMacTests",
            dependencies: ["SshGateMac"]
        )
    ]
)
