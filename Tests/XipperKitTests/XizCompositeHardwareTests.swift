import CryptoKit
import Foundation
import Testing
@testable import XipperKit

/// XIZ 1.15 composite signatures (§26.2, algorithm 6) made with keys that never leave their device:
/// a certificate (Keychain or smart card, component 2 or 3) next to a post-quantum key, and a Secure
/// Enclave key of the high level (P-256 raw and ML-DSA-87, components 4 and 17).
@Suite("XIZ composite signatures with certificates and the Secure Enclave")
struct XizCompositeHardwareTests {
    let helpers = XizAccessTests()

    func signed(_ t: TempDir, _ signer: XizSigner, password: String? = nil) throws -> URL {
        t.write("src/a.txt", "uno\n")
        t.write("src/dati/b.bin", sampleData(200_000))
        var o = CreateOptions()
        o.format = .xiz
        o.password = password
        o.xizSigner = signer
        let a = t.url("c-\(UUID().uuidString).xiz")
        try Xipper.create(from: [t.url("src")], to: a, options: o)
        return a
    }

    // MARK: certificate + post-quantum key

    @Test(arguments: [(false, true), (true, true), (false, false)])
    func certificateWithPostQuantumKey(rsa: Bool, high: Bool) throws {
        let t = TempDir()
        let cert = try XizCertificateTests.identity(rsa: rsa, cn: "Mario Rossi")
        let key = high ? XizSigningKey.highLevel() : XizSigningKey(postQuantum: true)
        let signer = XizSigner(key: key, label: "Mario Rossi", certificate: cert)
        #expect(signer.recordAlgorithm == 6 && signer.isPostQuantum)
        let a = try signed(t, signer)
        #expect(try XizArchive(path: a.path).superblock.minor == 15)
        let h = try Xipper.xizHistory(a)
        #expect(h.count == 1 && h[0].valid && h[0].chained && h[0].algorithm == 6, "\(h)")
        #expect(h[0].components == [UInt8(rsa ? 3 : 2), UInt8(high ? 17 : 16)] && h[0].unknownComponents.isEmpty)
        #expect(h[0].isPostQuantum)
        // The certificate is shown as for algorithms 2 and 3.
        #expect(h[0].chain == cert.chain && h[0].certificate?.subject == "Mario Rossi")
        // A change signed by the certificate alone chains on.
        t.write("extra/n.txt", "nuovo\n")
        var o = CreateOptions()
        o.xizSigner = XizSigner(key: XizSigningKey(), label: "Mario Rossi", certificate: cert)
        try Xipper.edit(a, changes: [.add(t.url("extra/n.txt"), as: "src/n.txt")], options: o)
        let h2 = try Xipper.xizHistory(a)
        #expect(h2.count == 2 && h2.allSatisfy { $0.valid && $0.chained } && h2[1].algorithm == (rsa ? 3 : 2) && !h2[1].isPostQuantum)
        #expect(try Xipper.test(a).isOK)
    }

    @Test func certificateAloneOrWithEd25519StaysClassical() throws {
        let cert = try XizCertificateTests.identity(rsa: false, cn: "A")
        #expect(XizSigner(key: XizSigningKey(), label: "A", certificate: cert).recordAlgorithm == 2)
        let t = TempDir()
        let a = try signed(t, XizSigner(key: XizSigningKey(), label: "A", certificate: cert))
        #expect(try XizArchive(path: a.path).superblock.minor < 15)
        #expect(try Xipper.xizHistory(a)[0].algorithm == 2)
    }

    /// Either component broken: the signature is invalid (both must hold).
    @Test func certificateCompositeTamperedComponent() throws {
        let cert = try XizCertificateTests.identity(rsa: false, cn: "Mario Rossi")
        let key = XizSigningKey.highLevel()
        let m = Array("messaggio".utf8)
        let field = try #require(try XizSigner(key: key, label: "x", certificate: cert).compositeKeyField())
        let good = XizComposite.encodeSignature([try cert.sign(m), try key.postQuantumComponentSignature(m)])
        #expect(XizComposite.verify(key: field, signature: good, message: m).valid)
        // ECDSA from another key with the same certificate: refused.
        let other = try XizCertificateTests.identity(rsa: false, cn: "Altro")
        let swapped = XizComposite.encodeSignature([try other.sign(m), try key.postQuantumComponentSignature(m)])
        #expect(!XizComposite.verify(key: field, signature: swapped, message: m).valid)
        // ML-DSA over another message: refused.
        let wrongPQ = XizComposite.encodeSignature([try cert.sign(m), try key.postQuantumComponentSignature(m + [0])])
        #expect(!XizComposite.verify(key: field, signature: wrongPQ, message: m).valid)
        // The ML-DSA half with the hybrid context of §22 instead of "XIZ115c" ‖ 17: refused.
        let h = try MLDSA87.PrivateKey()
        let k2 = XizSigningKey(ed: Curve25519.Signing.PrivateKey(), high: h)
        let field2 = try #require(try XizSigner(key: k2, label: "x", certificate: cert).compositeKeyField())
        let badCtx = XizComposite.encodeSignature([try cert.sign(m), Array(try h.signature(for: m, context: Array("XIZ112hybrid".utf8)))])
        #expect(!XizComposite.verify(key: field2, signature: badCtx, message: m).valid)
    }

    // MARK: Secure Enclave, high level

    @Test(.enabled(if: XizEnclaveSigningKey.isAvailable))
    func enclaveHighLevelKeys() throws {
        let k = try XizEnclaveSigningKey(highLevel: true)
        #expect(k.isHighLevel && k.recordAlgorithm == 6)
        #expect(k.publicText.hasPrefix("xizsigc1") && k.secretText.hasPrefix("XIZ-SIGNING-KEY-SE-C-1-"))
        let comps = try XizComposite.parseKey(k.recordKey)
        #expect(comps.map(\.id) == [4, 17] && comps[0].key.count == 65 && comps[1].key.count == 2592)
        let back = try XizEnclaveSigningKey(secretText: k.fileText)
        #expect(back.recordKey == k.recordKey && back.isHighLevel)
        let s = try XizSigner(secretText: k.secretText, label: "x")
        #expect(s.enclave?.recordKey == k.recordKey && s.recordAlgorithm == 6)
        // The level-3 key keeps algorithm 5.
        #expect(try XizEnclaveSigningKey().recordAlgorithm == 5)
        #expect(throws: XipperError.self) { _ = try XizEnclaveSigningKey(secretText: "XIZ-SIGNING-KEY-SE-C-1-AAAAAAAA") }
    }

    @Test(.enabled(if: XizEnclaveSigningKey.isAvailable))
    func enclaveHighLevelSignsAndVerifies() throws {
        let t = TempDir()
        let se = try XizEnclaveSigningKey(highLevel: true)
        let a = try signed(t, XizSigner(enclave: se, label: "Mac di Ada"))
        #expect(try XizArchive(path: a.path).superblock.minor == 15)
        t.write("extra/n.txt", "nuovo\n")
        var o = CreateOptions()
        o.xizSigner = XizSigner(enclave: se, label: "Mac di Ada")
        try Xipper.edit(a, changes: [.add(t.url("extra/n.txt"), as: "src/n.txt")], options: o)
        let h = try Xipper.xizHistory(a)
        #expect(h.count == 2 && h.allSatisfy { $0.valid && $0.chained && $0.algorithm == 6 && $0.components == [4, 17] && $0.isPostQuantum })
        #expect(h[0].publicKey == se.recordKey && h[0].publicKeyDisplay.hasPrefix("xizsigc1:"))
        // Encrypted: checked without the password.
        let t2 = TempDir()
        let e = try signed(t2, XizSigner(enclave: se, label: "x"), password: "segreto")
        #expect(try Xipper.xizHistory(e)[0].valid)
        // Apple Archive cannot carry it.
        var aa = CreateOptions()
        aa.format = .appleArchive
        aa.xizSigner = XizSigner(enclave: se, label: "x")
        #expect(throws: (any Error).self) { try Xipper.create(from: [t.url("src")], to: t.url("a.aar"), options: aa) }
    }

    @Test(.enabled(if: XizEnclaveSigningKey.isAvailable))
    func keychainMarksEnclaveKeys() throws {
        let name = "xipper-test-se-c-\(UUID().uuidString)"
        defer { XizKeychain.delete(.signing, name: name) }
        let pub = try XizKeychain.generateEnclaveSigningKey(name: name, highLevel: true)
        #expect(pub.hasPrefix("xizsigc1"))
        let item = try #require(XizKeychain.list(.signing).first { $0.name == name })
        #expect(item.isSecureEnclave && item.publicKey == pub)
        let soft = "xipper-test-c-\(UUID().uuidString)"
        defer { XizKeychain.delete(.signing, name: soft) }
        try XizKeychain.generate(.signing, name: soft, highLevel: true)
        #expect(XizKeychain.list(.signing).first { $0.name == soft }?.isSecureEnclave == false)
    }

    // MARK: libxiz vectors

    static let fixtures = XizHybridSignatureTests.fixtures

    /// libxiz's vectors (XIPPER_WRITE_LIBXIZ_VECTORS=1): a certificate (ECDSA P-256) + ML-DSA-87
    /// archive, its tampered copy (one bit of the ML-DSA half), and a high-level Secure Enclave one.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["XIPPER_WRITE_LIBXIZ_VECTORS"] == "1"))
    func writeLibxizVectors() throws {
        let t = TempDir()
        let cert = try XizCertificateTests.identity(rsa: false, cn: "Mario Rossi")
        let a = try signed(t, XizSigner(key: XizSigningKey.highLevel(), label: "Mario Rossi", certificate: cert))
        let good = try [UInt8](Data(contentsOf: a))
        try Data(good).write(to: URL(fileURLWithPath: Self.fixtures + "/signed-cert-c.xiz"))
        let d = try helpers.firstDirectory(good)
        var bad = good
        bad[d.dir + d.len - 200] ^= 0x10  // inside the ML-DSA-87 signature (the record ends the directory)
        try helpers.refresh(&bad, d)
        #expect(try !Xipper.xizHistory(URL(fileURLWithPath: { try! Data(bad).write(to: t.url("bad.xiz")); return t.url("bad.xiz").path }()))[0].valid)
        try Data(bad).write(to: URL(fileURLWithPath: Self.fixtures + "/signed-cert-c-tampered.xiz"))
        if XizEnclaveSigningKey.isAvailable {
            let t3 = TempDir()
            let se = try signed(t3, XizSigner(enclave: try XizEnclaveSigningKey(highLevel: true), label: "Mac di Ada"))
            try Data(contentsOf: se).write(to: URL(fileURLWithPath: Self.fixtures + "/signed-se-c.xiz"))
        }
    }

    @Test func libxizVectorsReadAlike() throws {
        let f = Self.fixtures
        guard FileManager.default.fileExists(atPath: f + "/signed-cert-c.xiz") else { return }
        let good = try Xipper.xizHistory(URL(fileURLWithPath: f + "/signed-cert-c.xiz"))
        #expect(good.count == 1 && good[0].valid && good[0].components == [2, 17] && good[0].certificate?.subject == "Mario Rossi")
        #expect(try !Xipper.xizHistory(URL(fileURLWithPath: f + "/signed-cert-c-tampered.xiz"))[0].valid)
        if FileManager.default.fileExists(atPath: f + "/signed-se-c.xiz") {
            let se = try Xipper.xizHistory(URL(fileURLWithPath: f + "/signed-se-c.xiz"))
            #expect(se.count == 1 && se[0].valid && se[0].components == [4, 17])
        }
    }

    /// libxiz (C, BearSSL and mldsa-native) checks certificate composites independently.
    @Test(arguments: [false, true])
    func libxizVerifiesCertificateComposites(rsa: Bool) throws {
        let xiz = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("libxiz/build/xiz").path
        try #require(FileManager.default.isExecutableFile(atPath: xiz), "build libxiz first (cmake --build libxiz/build)")
        let t = TempDir()
        let cert = try XizCertificateTests.identity(rsa: rsa, cn: "Mario Rossi")
        let a = try signed(t, XizSigner(key: XizSigningKey.highLevel(), label: "Mario Rossi", certificate: cert))
        let p = Process(); p.executableURL = URL(fileURLWithPath: xiz); p.arguments = ["history", a.path]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        try p.run(); let d = pipe.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
        let text = String(decoding: d, as: UTF8.self)
        let fp = Xiz.sha256(cert.chain[0]).map { String(format: "%02x", $0) }.joined()
        #expect(p.terminationStatus == 0 && text.contains("(\(rsa ? "RSA" : "ECDSA P-256") + X.509 + ML-DSA-87)") && text.contains("x509:\(fp)")
                && text.contains("signature valid"), "\(text)")
    }
}
