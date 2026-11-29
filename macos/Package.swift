// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let menuBarInfoPlist = "\(packageDir)/Sources/MacBioMenuBar/Info.plist"

let package = Package(
    name: "MacBioAgent",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "MacBioAgentCore", targets: ["MacBioAgentCore"]),
        .executable(name: "macbio-agent", targets: ["MacBioAgentCLI"]),
        .executable(name: "MacBioMenuBar", targets: ["MacBioMenuBar"])
    ],
    targets: [
        .target(
            name: "MacBioAgentCore",
            dependencies: [],
            path: "Sources/MacBioAgentCore"
        ),
        .executableTarget(
            name: "MacBioAgentCLI",
            dependencies: ["MacBioAgentCore"],
            path: "Sources/MacBioAgentCLI"
        ),
        .executableTarget(
            name: "MacBioMenuBar",
            dependencies: ["MacBioAgentCore"],
            path: "Sources/MacBioMenuBar",
            exclude: ["Info.plist"],
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", "-sectcreate",
                    "-Xlinker", "__TEXT",
                    "-Xlinker", "__info_plist",
                    "-Xlinker", menuBarInfoPlist
                ])
            ]
        ),
        .testTarget(
            name: "MacBioAgentTests",
            dependencies: ["MacBioAgentCore"],
            path: "Tests/MacBioAgentTests"
        )
    ]
)
