// The part of the operator signature that does not touch the Secure Enclave: reading a release statement, the bytes an
// operator signature signs, the text shown to the person who signs, the identifier of a public key, and the JSON
// objects the tool writes.
//
// An operator signature is the approval of one release for one env:
//
//   operator_signature = JSON {"v":4,"env":"prod","key":"<identifier of the key>","sig":b64u(signature)}
//   signed bytes       = UTF-8("pickle.secure.v4.operator-approval\n" + env + "\n" + kind + "\n" + release + "\n"
//                              + git_commit + "\n" + subject + "\n")
//   subject            = node release: pcr0 + "." + pcr1 + "." + pcr2
//                        program release: the version in decimal + "." + sha256
//                        definition release: sha256
//   signature          = ECDSA P-256 SHA-256 (ASN.1 DER)
//   identifier         = hex(the first 8 bytes of SHA-256(the 65 bytes of the uncompressed point of the public key))
//
// A verifier makes the signed bytes of the release statement it verified and of its own env
// (protocol/src/release.rs). The bytes this file makes are those bytes: the tests compare them with
// protocol/vectors.json.
import CryptoKit
import Foundation

public enum OperatorSignError: Error, CustomStringConvertible, Equatable {
    case statement(String)
    case env(String)

    public var description: String {
        switch self {
        case let .statement(text): return "statement: \(text)"
        case let .env(text): return "env: \(text)"
        }
    }
}

/// The kind of a release.
public enum ReleaseKind: String {
    case node
    case program
    case definitions
}

/// A release statement: what one release is. It exists only when the statement has the form of its kind.
///
/// | kind          | keys                                                                                      | tag |
/// | node          | release, git_commit (40 hex), pcr0, pcr1, pcr2 (96 hex each, none all zero)                | v{digits}.{digits}.{digits}, or that and -rc.{digits} |
/// | program       | release, git_commit, version (an integer), sha256 (64 hex)                                 | secure-program-v{version} |
/// | definitions   | release, git_commit, sha256 (64 hex)                                                       | definitions-v{digits} |
///
/// Hexadecimal is lower case. Other keys are not read.
public struct ReleaseStatement: Equatable {
    /// The envs an operator signature is made for. There is no operator signature for the env local.
    public static let environments = ["prod", "dev", "alpha"]

    /// The first line of the bytes an operator signature signs.
    public static let purpose = "pickle.secure.v4.operator-approval\n"

    public let kind: ReleaseKind
    /// The name of the release: its tag.
    public let release: String
    /// The commit of that tag.
    public let gitCommit: String
    /// What the release is, as the signed bytes state it.
    public let subject: String
    /// The values of the kind, for the person who signs: a name and a value each.
    public let values: [(name: String, value: String)]

    public static func == (left: ReleaseStatement, right: ReleaseStatement) -> Bool {
        left.kind == right.kind && left.release == right.release && left.gitCommit == right.gitCommit
            && left.subject == right.subject
    }

    /// Reads the bytes of a `statement.json`.
    public init(json: Data) throws {
        guard let object = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else {
            throw OperatorSignError.statement("the file is not a JSON object")
        }
        func text(_ key: String) throws -> String {
            guard let value = object[key] as? String else {
                throw OperatorSignError.statement("\(key) is not a text")
            }
            return value
        }
        guard let kind = ReleaseKind(rawValue: try text("kind")) else {
            throw OperatorSignError.statement("kind is not node, program or definitions")
        }
        let release = try text("release")
        let gitCommit = try text("git_commit")
        guard Self.isHex(gitCommit, 40) else {
            throw OperatorSignError.statement("git_commit is not 40 lower-case hexadecimal characters")
        }
        switch kind {
        case .node:
            let pcrs = try ["pcr0", "pcr1", "pcr2"].map { key -> String in
                let pcr = try text(key)
                // A PCR that is all zero is the value of an enclave in debug mode, and the measurement of no release.
                guard Self.isHex(pcr, 96), pcr != String(repeating: "0", count: 96) else {
                    throw OperatorSignError.statement(
                        "\(key) is not 96 lower-case hexadecimal characters that are not all zero")
                }
                return pcr
            }
            guard Self.isNodeTag(release) else {
                throw OperatorSignError.statement("release is not the tag of a node release")
            }
            subject = pcrs.joined(separator: ".")
            values = [("pcr0", pcrs[0]), ("pcr1", pcrs[1]), ("pcr2", pcrs[2])]
        case .program:
            guard let version = Self.integer(object["version"]) else {
                throw OperatorSignError.statement("version is not an integer")
            }
            let sha256 = try text("sha256")
            guard Self.isHex(sha256, 64) else {
                throw OperatorSignError.statement("sha256 is not 64 lower-case hexadecimal characters")
            }
            guard release == "secure-program-v\(version)" else {
                throw OperatorSignError.statement("release is not secure-program-v{version}")
            }
            subject = "\(version).\(sha256)"
            values = [("version", "\(version)"), ("sha256", sha256)]
        case .definitions:
            let sha256 = try text("sha256")
            guard Self.isHex(sha256, 64) else {
                throw OperatorSignError.statement("sha256 is not 64 lower-case hexadecimal characters")
            }
            let prefix = "definitions-v"
            guard release.hasPrefix(prefix), Self.isDigits(release.dropFirst(prefix.count)) else {
                throw OperatorSignError.statement("release is not the tag of a definition release")
            }
            subject = sha256
            values = [("sha256", sha256)]
        }
        self.kind = kind
        self.release = release
        self.gitCommit = gitCommit
    }

    /// The bytes an operator signature signs for this release and the env `env`. An env that is not `prod`, `dev` or
    /// `alpha` has no operator signature.
    public func signedBytes(env: String) throws -> Data {
        guard Self.environments.contains(env) else {
            throw OperatorSignError.env("the env is not prod, dev or alpha")
        }
        return Data("\(Self.purpose)\(env)\n\(kind.rawValue)\n\(release)\n\(gitCommit)\n\(subject)\n".utf8)
    }

    /// What the person who signs approves: the env in upper case, the tag, the kind, the commit and the values of the
    /// kind.
    public func shown(env: String) -> [String] {
        var lines = [
            "env         \(env.uppercased())",
            "release     \(release)",
            "kind        \(kind.rawValue) release",
            "git_commit  \(gitCommit)",
        ]
        for (name, value) in values {
            lines.append(name.padding(toLength: 12, withPad: " ", startingAt: 0) + value)
        }
        return lines
    }

    /// The text of the Touch ID window.
    public func reason(env: String) -> String {
        "approve \(kind.rawValue) \(release) for env \(env.uppercased())"
    }

    static func isHex(_ text: String, _ count: Int) -> Bool {
        text.utf8.count == count && text.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }

    /// One ASCII digit or more.
    static func isDigits<S: StringProtocol>(_ text: S) -> Bool {
        !text.isEmpty && text.utf8.allSatisfy { $0 >= 48 && $0 <= 57 }
    }

    /// `v{digits}.{digits}.{digits}`, or that followed by `-rc.{digits}`.
    static func isNodeTag(_ release: String) -> Bool {
        guard release.hasPrefix("v") else { return false }
        var numbers = Substring(release.dropFirst())
        if let candidate = numbers.range(of: "-rc.") {
            guard isDigits(numbers[candidate.upperBound...]) else { return false }
            numbers = numbers[..<candidate.lowerBound]
        }
        let parts = numbers.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 3 && parts.allSatisfy { isDigits($0) }
    }

    /// A JSON number that is an integer from 0 to 2^53 - 1. A JSON boolean and a number written with a fraction or an
    /// exponent are no integer.
    static func integer(_ value: Any?) -> UInt64? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              !CFNumberIsFloatType(number), isDigits(number.stringValue),
              let integer = UInt64(number.stringValue), integer <= 9_007_199_254_740_991
        else { return nil }
        return integer
    }
}

public enum Encoding {
    public static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    /// base64url without padding (RFC 4648 section 5).
    public static func b64u(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// The identifier of a public key: the first 8 bytes of the SHA-256 of its 65 bytes (the uncompressed X9.63 point),
    /// as 16 lower-case hexadecimal characters.
    public static func keyId(x963: Data) -> String {
        hex(Data(SHA256.hash(data: x963).prefix(8)))
    }

    /// One element of `operator_keys` of `protocol/trust/trust.json`: the keys key and public in this order, without
    /// white space.
    public static func operatorKey(x963: Data) -> String {
        "{\"key\":\"\(keyId(x963: x963))\",\"public\":\"\(b64u(x963))\"}"
    }

    /// An operator signature: the keys v, env, key and sig in this order, without white space.
    public static func operatorSignature(env: String, x963: Data, der: Data) -> String {
        "{\"v\":4,\"env\":\"\(env)\",\"key\":\"\(keyId(x963: x963))\",\"sig\":\"\(b64u(der))\"}"
    }
}
