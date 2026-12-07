// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "FerryKit",
    platforms: [.iOS(.v27), .macOS(.v27)],
    products: [
        .library(name: "FerryBLE", targets: ["FerryBLE"]),
    ],
    targets: [
        .target(name: "FerryBLE"),
        .testTarget(name: "FerryBLETests", dependencies: ["FerryBLE"]),
    ]
)
