import CryptoKit
import Foundation
import Testing
@testable import XipperKit

/// XIZ 1.15 (§26.2): composite segment signatures (algorithm 6), Ed25519 + ML-DSA-87; valid only
/// when every component is, with at least one post-quantum component.
@Suite("XIZ 1.15 composite signatures")
struct XizCompositeSignatureTests {
    func tree(_ t: TempDir) {
        t.write("src/a.txt", "uno\n")
        t.write("src/dati/b.bin", sampleData(150_000))
    }

    func signed(_ t: TempDir, key: XizSigningKey, label: String = "Alice", password: String? = nil) throws -> URL {
        tree(t)
        var o = CreateOptions()
        o.format = .xiz
        o.password = password
        o.xizSigner = XizSigner(key: key, label: label)
        let a = t.url("c-\(UUID().uuidString).xiz")
        _ = try Xipper.create(from: [t.url("src")], to: a, options: o)
        return a
    }

    @Test func keysRoundTrip() throws {
        let k = XizSigningKey.highLevel()
        #expect(k.isPostQuantum && k.isHighLevel && k.recordAlgorithm == 6 && k.publicKey.count == 32)
        #expect(k.recordKey.count == 1 + 3 + 32 + 3 + 2592)
        let comps = try XizComposite.parseKey(k.recordKey)
        #expect(comps.map(\.id) == [1, 17] && comps[0].key == k.publicKey)
        #expect(k.publicText.hasPrefix("xizsigc1") && k.secretText.hasPrefix("XIZ-SIGNING-KEY-C-1-"))
        let back = try XizSigningKey(secretText: k.fileText)
        #expect(back.isHighLevel && back.recordKey == k.recordKey)
        #expect(XizSigningKey.displayText(k.recordKey).hasPrefix("xizsigc1:") && XizSigningKey.displayText(k.recordKey).count == 9 + 32)
        #expect(XizComposite.isKey(k.recordKey) && !XizComposite.isKey(XizSigningKey(postQuantum: true).recordKey))
        // A secret with other components: this version cannot use it.
        #expect(throws: XipperError.self) { _ = try XizSigningKey(secretText: "XIZ-SIGNING-KEY-C-1-" + Base64URL.encode([2, 1] + [UInt8](repeating: 1, count: 32) + [33] + [UInt8](repeating: 2, count: 32))) }
    }

    @Test func signsChainsAndVerifies() throws {
        let t = TempDir()
        let alice = XizSigningKey.highLevel(), bob = XizSigningKey(postQuantum: true)
        let a = try signed(t, key: alice)
        #expect(try XizArchive(path: a.path).superblock.minor == 15)
        t.write("extra/n.txt", "nuovo\n")
        var b = CreateOptions()
        b.xizSigner = XizSigner(key: bob, label: "Bob")
        try Xipper.edit(a, changes: [.add(t.url("extra/n.txt"), as: "src/n.txt")], options: b)
        var c = CreateOptions()
        c.xizSigner = XizSigner(key: alice, label: "Alice")
        try Xipper.edit(a, changes: [.delete("src/n.txt")], options: c)
        let h = try Xipper.xizHistory(a)
        #expect(h.count == 3 && h.allSatisfy { $0.signed && $0.valid && $0.chained }, "\(h.map { ($0.valid, $0.chained) })")
        #expect(h[0].algorithm == 6 && h[0].components == [1, 17] && h[0].isPostQuantum && !h[0].isUnknownAlgorithm)
        #expect(h[0].publicKey == alice.recordKey && h[0].publicKeyDisplay.hasPrefix("xizsigc1:"))
        #expect(h[1].algorithm == 4 && h[2].algorithm == 6)
        #expect(try Xipper.test(a).isOK)
        // Encrypted: no key is needed to check.
        let t2 = TempDir()
        let e = try signed(t2, key: alice, password: "segreto")
        #expect(try Xipper.xizHistory(e).first?.valid == true)
    }

    /// Every component counts; a classical-only composite, an unknown component, an altered byte
    /// anywhere, or a component dropped fail it.
    @Test func componentRules() throws {
        let ed = Curve25519.Signing.PrivateKey(), d87 = try MLDSA87.PrivateKey(), p = P256.Signing.PrivateKey()
        let m = Array("messaggio del segmento".utf8)
        func key(_ c: [(UInt8, [UInt8])]) -> [UInt8] { XizComposite.encodeKey(c.map { .init(id: $0.0, key: $0.1) }) }
        let edPub = Array(ed.publicKey.rawRepresentation), dPub = Array(d87.publicKey.rawRepresentation)
        let edSig = Array(try ed.signature(for: m)), dSig = Array(try d87.signature(for: m, context: XizComposite.context(17)))
        let good = key([(1, edPub), (17, dPub)])
        #expect(XizComposite.verify(key: good, signature: XizComposite.encodeSignature([edSig, dSig]), message: m).valid)
        // The context binds the component: ML-DSA-87 with the §22 context, or none, fails.
        let wrongCtx = Array(try d87.signature(for: m, context: XizSigningKey.mldsaContext))
        #expect(!XizComposite.verify(key: good, signature: XizComposite.encodeSignature([edSig, wrongCtx]), message: m).valid)
        for i in [3, 4000] {
            var s = XizComposite.encodeSignature([edSig, dSig])
            s[i] ^= 1
            #expect(!XizComposite.verify(key: good, signature: s, message: m).valid, "byte \(i)")
        }
        var k = good
        k[10] ^= 1
        #expect(!XizComposite.verify(key: k, signature: XizComposite.encodeSignature([edSig, dSig]), message: m).valid)
        // Classical only: Ed25519 + P-256, both valid, still refused.
        let pSig = Array(try p.signature(for: m).rawRepresentation)
        let classical = key([(1, edPub), (4, Array(p.publicKey.x963Representation))])
        #expect(!XizComposite.verify(key: classical, signature: XizComposite.encodeSignature([edSig, pSig]), message: m).valid)
        // Unknown component (SLH-DSA, reserved): reported, not valid.
        let withSLH = key([(1, edPub), (17, dPub), (32, [UInt8](repeating: 9, count: 32))])
        let v = XizComposite.verify(key: withSLH, signature: XizComposite.encodeSignature([edSig, dSig, [1, 2, 3]]), message: m)
        #expect(!v.valid && v.unknown == [32] && v.verified == [1, 17])
        // Out of order, one component, five: not a key.
        #expect(throws: XipperError.self) { _ = try XizComposite.parseKey(key([(17, dPub), (1, edPub)])) }
        #expect(throws: XipperError.self) { _ = try XizComposite.parseKey(key([(17, dPub)])) }
        #expect(throws: XipperError.self) { _ = try XizComposite.parseKey(key((0..<5).map { (UInt8(1 + $0), [UInt8(0)]) })) }
        // Fewer signatures than components, or trailing bytes: refused.
        #expect(!XizComposite.verify(key: good, signature: XizComposite.encodeSignature([edSig]), message: m).valid)
        #expect(!XizComposite.verify(key: good, signature: XizComposite.encodeSignature([edSig, dSig]) + [0], message: m).valid)
    }

    @Test func recordRoundTrip() throws {
        let k = XizSigningKey.highLevel()
        let r = XizSignature.Record(algorithm: 6, publicKey: k.recordKey, label: "Lab", time: 1_765_000_000,
                                    previous: [UInt8](repeating: 3, count: 32), signature: try k.recordSignature([1, 2, 3]), token: [9, 9])
        let back = try XizSignature.Record.decode(r.encode())
        #expect(back.algorithm == 6 && back.publicKey == r.publicKey && back.signature == r.signature && back.token == [9, 9] && back.label == "Lab")
        #expect(back.verify([1, 2, 3]) && !back.verify([1, 2, 4]))
        #expect(throws: (any Error).self) { _ = try XizSignature.Record.decode(Array(r.encode().dropLast(3))) }
    }

    /// An Ed25519 signature with the Ed25519 component of a composite key is flagged (§25.2).
    @Test func downgradeFlagged() throws {
        let t = TempDir()
        let alice = XizSigningKey.highLevel()
        let a = try signed(t, key: alice)
        let half = try XizSigningKey(secretText: "XIZ-SIGNING-KEY-1-" + Base64URL.encode(Array(alice.privateKey.rawRepresentation)))
        t.write("extra/n.txt", "nuovo\n")
        var b = CreateOptions()
        b.xizSigner = XizSigner(key: half, label: "Alice")
        try Xipper.edit(a, changes: [.add(t.url("extra/n.txt"), as: "src/n.txt")], options: b)
        let r = XizPQReport.signatures(try Xipper.xizHistory(a), knownHybridKeys: [])
        #expect(r.pq == [0] && r.classical == [1] && r.downgraded == [1])
        #expect(XizPQReport.hybridKeys(fromTexts: [alice.publicText]) == [alice.recordKey])
    }
}
