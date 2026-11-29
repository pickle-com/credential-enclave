// credential-enclave-operator-sign makes one operator signature with the Secure Enclave key of this Mac.
//
//   create-key                          creates the key and writes the key file; fails when a key file exists
//   public-key                          writes the identifier and the public key of the key of the key file
//   sign --statement FILE --env ENV     signs the approval of the release of FILE for ENV and writes the operator
//                                       signature
//
// --key-file PATH names the key file (default: ~/Library/Application Support/credential-enclave-operator-sign/key).
//
// The private key never leaves the Secure Enclave. The key file holds the form of the key that only the Secure Enclave
// of this Mac can use, and every signature needs a fingerprint of the set that was enrolled when the key was created.
// The tool sends no request, and it reads no file but the key file and the statement file.
import CryptoKit
import Foundation
import LocalAuthentication
import OperatorSign

func fail(_ text: String) -> Never {
    FileHandle.standardError.write(Data("credential-enclave-operator-sign: \(text)\n".utf8))
    exit(1)
}

func note(_ text: String) {
    FileHandle.standardError.write(Data((text + "\n").utf8))
}

let usage = "usage: create-key | public-key | sign --statement FILE --env ENV   (each with an optional --key-file PATH)"

var arguments = Array(CommandLine.arguments.dropFirst())

/// Takes the value of an option out of the arguments.
func option(_ name: String) -> String? {
    guard let index = arguments.firstIndex(of: name) else { return nil }
    guard index + 1 < arguments.count else { fail("\(name) needs a value") }
    let value = arguments[index + 1]
    arguments.removeSubrange(index...(index + 1))
    return value
}

let keyFile = URL(fileURLWithPath: option("--key-file") ?? (NSHomeDirectory()
    + "/Library/Application Support/credential-enclave-operator-sign/key"))

func loadKey(context: LAContext?) -> SecureEnclave.P256.Signing.PrivateKey {
    guard let blob = try? Data(contentsOf: keyFile) else { fail("no key file at \(keyFile.path)") }
    do {
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
    } catch {
        fail("the Secure Enclave of this Mac does not take the key file: \(error)")
    }
}

/// Writes the identifier and the public key: the element of `operator_keys` of `protocol/trust/trust.json` on the
/// standard output, and the key file on the standard error.
func describe(_ publicKey: P256.Signing.PublicKey) {
    note("key file    \(keyFile.path)")
    print(Encoding.operatorKey(x963: publicKey.x963Representation))
}

guard let command = arguments.first else { fail(usage) }
arguments.removeFirst()

switch command {
case "create-key":
    guard arguments.isEmpty else { fail(usage) }
    guard SecureEnclave.isAvailable else { fail("this Mac has no Secure Enclave") }
    guard !FileManager.default.fileExists(atPath: keyFile.path) else {
        fail("a key file is already at \(keyFile.path); this command does not replace a key")
    }
    // Every use of the key asks for a fingerprint of the set that is enrolled now. There is no way to use the key
    // with the login password of the Mac: a program that knows a password can enter it without a person.
    var failure: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &failure)
    else { fail("access control: \(String(describing: failure?.takeRetainedValue()))") }
    let key: SecureEnclave.P256.Signing.PrivateKey
    do {
        key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access)
    } catch {
        fail("the Secure Enclave did not create the key: \(error)")
    }
    do {
        try FileManager.default.createDirectory(
            at: keyFile.deletingLastPathComponent(), withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
    } catch {
        fail("the directory of the key file could not be created: \(error)")
    }
    // The file is created only when no file of that name exists: a key file is never written over.
    let descriptor = open(keyFile.path, O_WRONLY | O_CREAT | O_EXCL, 0o400)
    guard descriptor >= 0 else {
        fail("the key file could not be created at \(keyFile.path): \(String(cString: strerror(errno)))")
    }
    let blob = key.dataRepresentation
    let written = blob.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
    close(descriptor)
    guard written == blob.count else { fail("the key file could not be written at \(keyFile.path)") }
    note("created a key in the Secure Enclave of this Mac")
    describe(key.publicKey)

case "public-key":
    guard arguments.isEmpty else { fail(usage) }
    describe(loadKey(context: nil).publicKey)

case "sign":
    guard let statementPath = option("--statement"), let env = option("--env"), arguments.isEmpty else {
        fail(usage)
    }
    guard let statementBytes = try? Data(contentsOf: URL(fileURLWithPath: statementPath)) else {
        fail("cannot read \(statementPath)")
    }
    let statement: ReleaseStatement
    let signed: Data
    do {
        statement = try ReleaseStatement(json: statementBytes)
        signed = try statement.signedBytes(env: env)
    } catch {
        fail("\(error)")
    }
    let context = LAContext()
    context.localizedReason = statement.reason(env: env)
    let key = loadKey(context: context)
    note("")
    note("  OPERATOR SIGNATURE")
    for line in statement.shown(env: env) { note("  " + line) }
    note("  signing key \(Encoding.keyId(x963: key.publicKey.x963Representation))")
    note("")
    note("  A fingerprint on this Mac approves \(statement.kind.rawValue) release \(statement.release)"
        + " for env \(env.uppercased()).")
    note("")
    let signature: P256.Signing.ECDSASignature
    do {
        signature = try key.signature(for: signed)
    } catch {
        fail("no signature was made: \(error)")
    }
    guard key.publicKey.isValidSignature(signature, for: signed) else {
        fail("the signature the Secure Enclave returned does not verify")
    }
    print(Encoding.operatorSignature(
        env: env, x963: key.publicKey.x963Representation, der: signature.derRepresentation))

default:
    fail("unknown command \(command)\n\(usage)")
}
