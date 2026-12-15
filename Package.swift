// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "OmadaDock",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "OmadaDock", path: "Sources/OmadaDock")
    ]
)
