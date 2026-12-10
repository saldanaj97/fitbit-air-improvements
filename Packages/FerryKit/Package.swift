// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "FerryKit",
    platforms: [.iOS(.v27), .macOS(.v27)],
    products: [
        .library(name: "FerryBLE", targets: ["FerryBLE"]),
        .library(name: "FerryHealth", targets: ["FerryHealth"]),
        .library(name: "FerryLink", targets: ["FerryLink"]),
    ],
    targets: [
        .target(name: "FerryBLE"),
        .testTarget(name: "FerryBLETests", dependencies: ["FerryBLE"]),
        .target(name: "FerryHealth"),
        .testTarget(name: "FerryHealthTests", dependencies: ["FerryHealth"]),
        // Vendored Golden Gate (Gattlink, NIP, DTLS, CoAP) and Mbed TLS, plus Ferry's bridge.
        // Regenerate the vendor tree with scripts/vendor-golden-gate. See THIRD_PARTY.md.
        .target(
            name: "GoldenGateCore",
            exclude: [
                "THIRD_PARTY.md",
                "patches",
                "vendor/golden-gate/LICENSE",
                "vendor/golden-gate/NOTICE",
                "vendor/mbedtls/LICENSE",
            ],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("vendor/golden-gate"),
                .headerSearchPath("vendor/golden-gate/xp/mbedtls/configs"),
                .headerSearchPath("vendor/mbedtls/include"),
                .headerSearchPath("vendor/mbedtls/library"),
                .headerSearchPath("config"),
                .define("MBEDTLS_CONFIG_FILE", to: "\"gg_dtls_default_config_v3.h\""),
                .define("MBEDTLS_USER_CONFIG_FILE", to: "\"ferry_mbedtls_user_config.h\""),
                .define("_THREAD_SAFE"),
                .define("GG_CONFIG_ENABLE_THREAD_GUARDS"),
                .define("GG_CONFIG_THREAD_GUARDS_ASSERT"),
                .define("GG_CONFIG_DEFAULT_SOCKETS_MODULE", to: "Nip"),
                .define("GG_CONFIG_MODULE_INIT_COMMON"),
                .define("GG_CONFIG_MODULE_INIT_NIP"),
            ],
            linkerSettings: [.linkedFramework("Security"), .linkedFramework("Foundation")]
        ),
        .target(name: "FerryLink", dependencies: ["GoldenGateCore", "FerryBLE"]),
    ]
)
