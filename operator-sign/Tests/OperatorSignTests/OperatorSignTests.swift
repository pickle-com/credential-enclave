import CryptoKit
import XCTest
@testable import OperatorSign

/// The bytes this tool signs are the bytes a verifier makes, and the identifier it writes for a key is the one the
/// trust names that key by. Both are compared with the files of the repository the verifiers are built from.
final class OperatorSignTests: XCTestCase {
    /// The root of the repository: this file is `operator-sign/Tests/OperatorSignTests/OperatorSignTests.swift`.
    static let repository = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    func json(_ path: String) throws -> [String: Any] {
        let data = try Data(contentsOf: Self.repository.appendingPathComponent(path))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    func testTheSignedBytesAreTheOnesOfTheTestVectors() throws {
        let approval = try XCTUnwrap(try json("protocol/vectors.json")["operator_approval"] as? [String: Any])
        let cases = try XCTUnwrap(approval["cases"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        var kinds = Set<String>()
        for item in cases {
            let env = try XCTUnwrap(item["env"] as? String)
            let stated = try XCTUnwrap(item["statement"])
            let statement = try ReleaseStatement(json: JSONSerialization.data(withJSONObject: stated))
            XCTAssertEqual(statement.subject, item["subject_text"] as? String)
            XCTAssertEqual(
                String(decoding: try statement.signedBytes(env: env), as: UTF8.self), item["signed_text"] as? String)
            kinds.insert(statement.kind.rawValue)
        }
        XCTAssertEqual(kinds, ["node", "program", "definitions"])
        // A statement a verifier does not read is not signed.
        let refused = try XCTUnwrap(approval["refused_statements"] as? [[String: Any]])
        XCTAssertFalse(refused.isEmpty)
        for item in refused {
            let stated = try XCTUnwrap(item["statement"])
            XCTAssertThrowsError(
                try ReleaseStatement(json: JSONSerialization.data(withJSONObject: stated)), "\(item["name"] ?? "")")
        }
    }

    func testThereIsNoSignatureForAnEnvThatIsNotProdDevOrAlpha() throws {
        let statement = try ReleaseStatement(json: Data(
            #"{"kind":"definitions","release":"definitions-v1","git_commit":"0123456789abcdef0123456789abcdef01234567","sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}"#
                .utf8))
        for env in ["prod", "dev", "alpha"] {
            XCTAssertNoThrow(try statement.signedBytes(env: env))
        }
        for env in ["local", "PROD", "", "prod\n"] {
            XCTAssertThrowsError(try statement.signedBytes(env: env), env)
        }
        XCTAssertEqual(statement.reason(env: "prod"), "approve definitions definitions-v1 for env PROD")
        // A version that is no JSON integer.
        for version in ["44.0", "\"44\"", "true", "-1", "9007199254740992"] {
            let program = Data(
                #"{"kind":"program","release":"secure-program-v44","git_commit":"0123456789abcdef0123456789abcdef01234567","version":\#(version),"sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}"#
                    .utf8)
            XCTAssertThrowsError(try ReleaseStatement(json: program), version)
        }
    }

    func testTheIdentifierOfAKeyIsTheOneTheTrustNamesItBy() throws {
        let keys = try XCTUnwrap(try json("protocol/trust/trust.json")["operator_keys"] as? [[String: String]])
        XCTAssertFalse(keys.isEmpty)
        for key in keys {
            var text = try XCTUnwrap(key["public"]).replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            text += String(repeating: "=", count: (4 - text.count % 4) % 4)
            let point = try XCTUnwrap(Data(base64Encoded: text))
            XCTAssertEqual(point.count, 65)
            XCTAssertEqual(Encoding.keyId(x963: point), key["key"])
            XCTAssertEqual(
                Encoding.operatorKey(x963: point),
                "{\"key\":\"\(key["key"] ?? "")\",\"public\":\"\(key["public"] ?? "")\"}")
        }
    }

    func testAnOperatorSignatureHasTheFormAVerifierReads() throws {
        let key = P256.Signing.PrivateKey()
        let der = try key.signature(for: Data("x".utf8)).derRepresentation
        let written = Encoding.operatorSignature(env: "dev", x963: key.publicKey.x963Representation, der: der)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(written.utf8)) as? [String: Any])
        XCTAssertEqual(object["v"] as? Int, 4)
        XCTAssertEqual(object["env"] as? String, "dev")
        XCTAssertEqual(object["key"] as? String, Encoding.keyId(x963: key.publicKey.x963Representation))
        XCTAssertEqual(object["sig"] as? String, Encoding.b64u(der))
        XCTAssertTrue(written.hasPrefix("{\"v\":4,\"env\":\"dev\",\"key\":\""))
    }
}
