import CryptoKit
import Foundation
import Testing
@testable import XipperKit

/// Known-answer vectors for XIZ 1.15 kem 2 and kem 3 (§26.1), written by libxiz/tests/kem_vectors.c
/// from mlkem-native, Monocypher and BearSSL with fixed randomness, checked here with CryptoKit: two
/// independent implementations agree on keys, ciphertexts, shared secrets and KEKs.
@Suite("XIZ 1.15 KEM vectors")
struct XizKEMVectorTests {
    static let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../libxiz/tests/fixtures/kem-vectors.json").standardized

    func vectors() throws -> [String: [String: [UInt8]]] {
        let o = try JSONSerialization.jsonObject(with: Data(contentsOf: Self.url)) as! [String: [String: String]]
        return o.mapValues { $0.mapValues { h in stride(from: 0, to: h.count, by: 2).map { UInt8(h[h.index(h.startIndex, offsetBy: $0)...].prefix(2), radix: 16)! } } }
    }

    @Test func kem2() throws {
        let v = try vectors()["kem2"]!
        let k = try XizKEM.Kem2Key(seed: v["seed"]!)
        #expect(k.publicKey == v["public_key"]!)
        let ct = v["ciphertext"]!
        let ssM = try k.mlkem.decapsulate(ct[0..<1568])
        #expect(ssM.withUnsafeBytes { Array($0) } == v["ss_mlkem"]!)
        let ctX = Array(ct[1568...])
        let ssX = try k.x25519.sharedSecretFromKeyAgreement(with: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ctX))
        #expect(ssX.withUnsafeBytes { Array($0) } == v["ss_x25519"]!)
        let ss = XizKEM.combine(ssM, ssX, ctX: ctX, pkX: Array(k.publicKey[1569...]))
        #expect(ss.withUnsafeBytes { Array($0) } == v["shared_secret"]!)
        #expect(Array(Xiz.sha256(k.publicKey).prefix(8)) == v["key_id"]!)
        #expect(XizKEM.kek(ss, keyID: v["key_id"]!, kem: 2).withUnsafeBytes { Array($0) } == v["kek"]!)
    }

    @Test func kem3() throws {
        let v = try vectors()["kem3"]!
        let m = try MLKEM1024.PrivateKey(seedRepresentation: v["mlkem_seed_dz"]!, publicKey: nil)
        let p = try P256.KeyAgreement.PrivateKey(rawRepresentation: v["p256_static_scalar"]!)
        let pk = [XizKEM.mlkem1024P256] + Array(m.publicKey.rawRepresentation) + Array(p.publicKey.x963Representation)
        #expect(pk == v["public_key"]! && XizKEM.isValidKEMPublicKey(pk))
        let ct = v["ciphertext"]!
        let ssM = try m.decapsulate(ct[0..<1568])
        #expect(ssM.withUnsafeBytes { Array($0) } == v["ss_mlkem"]!)
        let ctP = Array(ct[1568...])
        let e = try P256.KeyAgreement.PrivateKey(rawRepresentation: v["p256_ephemeral_scalar"]!)
        #expect(Array(e.publicKey.x963Representation) == ctP)
        let ssP = try p.sharedSecretFromKeyAgreement(with: try P256.KeyAgreement.PublicKey(x963Representation: ctP))
        #expect(ssP.withUnsafeBytes { Array($0) } == v["ss_p256"]!)
        let ss = XizKEM.combine(ssM, ssP, ctX: ctP, pkX: Array(pk[1569...]), label: XizKEM.kem3Label)
        #expect(ss.withUnsafeBytes { Array($0) } == v["shared_secret"]!)
        #expect(Array(Xiz.sha256(pk).prefix(8)) == v["key_id"]!)
        #expect(XizKEM.kek(ss, keyID: v["key_id"]!, kem: 3).withUnsafeBytes { Array($0) } == v["kek"]!)
    }
}
