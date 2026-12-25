// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "StentorSDK",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "StentorSDK",
            targets: ["StentorSDK"]
        ),
    ],
    targets: [
        // C module exposing the UniFFI-generated header and modulemap.
        // For device/simulator builds, add a `.binaryTarget` pointing to the
        // built `StentorClientFFI.xcframework` containing `libstentor_client_ffi.a`.
        .target(
            name: "StentorFFI",
            path: "Sources/StentorFFI",
            sources: [],
            publicHeadersPath: ".",
            exclude: ["stentor_client_ffi.swift"]
        ),
        .target(
            name: "StentorSDK",
            dependencies: ["StentorFFI"],
            path: "Sources/StentorSDK"
        ),
    ]
)
