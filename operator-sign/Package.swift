// swift-tools-version:5.9
import PackageDescription

// credential-enclave-operator-sign: the tool that makes one operator signature with the Secure Enclave key of this Mac.
let package = Package(
    name: "operator-sign",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "OperatorSign"),
        .executableTarget(name: "credential-enclave-operator-sign", dependencies: ["OperatorSign"]),
        .testTarget(name: "OperatorSignTests", dependencies: ["OperatorSign"]),
    ]
)
