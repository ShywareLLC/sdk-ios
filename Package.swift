// swift-tools-version: 5.9
// Shyware SDK — Swift/iOS client
import PackageDescription

let package = Package(
    name: "ShywareSDK",
    platforms: [
        // Ballots and device keys are ML-DSA-65 only: CryptoKit MLDSA65 on 26+,
        // the bundled JavaScriptCore engine (Resources/mldsa) below it.
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "ShywareSDK", targets: ["ShywareSDK"]),
        .library(name: "DPIAHelpers", targets: ["DPIAHelpers"]),
    ],
    targets: [
        // The zk membership prover (core zk/membership, `make apple`).
        .binaryTarget(name: "ShywareMembershipFFI", path: "Frameworks/ShywareMembership.xcframework"),
        .target(
            name: "ShywareSDK",
            dependencies: ["ShywareMembershipFFI"],
            path: "Sources/ShywareSDK",
            resources: [
                // wasm_exec.js, zk-prover.html, zk-prover.wasm (cmd/zk-prover-wasm,
                // unchanged) -- hosted in a WKWebView's real JavaScriptCore JIT,
                // not WasmKit's pure interpreter, which measured 3000x+ too slow
                // for a real Groth16 Prove() call (see
                // ShywareLLC/core/cmd/zk-prover-wasi/main.go's doc comment).
                // .copy, not .process: these are consumed as literal files by
                // WKWebView.loadFileURL, not compiled as app resources.
                .copy("Resources/zkweb"),
                // noble-mldsa65.js (scripts/mldsa-js/build.sh): VoterKey's
                // ML-DSA-65 engine below iOS/macOS 26, run in JavaScriptCore.
                .copy("Resources/mldsa")
            ]
        ),
        .target(
            name: "DPIAHelpers",
            path: "Sources/DPIAHelpers",
            exclude: ["dpia_test_helpers.kt"]
        ),
        .testTarget(
            name: "ShywareSDKTests",
            dependencies: ["ShywareSDK"],
            path: "Tests/ShywareSDKTests"
        ),
    ]
)
