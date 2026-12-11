import CryptoKit
import Foundation
import Testing
@testable import XipperKit

/// XIZ 1.15 (§26.1) kem 3: ML-KEM-1024 + P-256, both secret keys in a Mac's Secure Enclave. Anyone
/// encapsulates to the public key; only that Mac decapsulates.
@Suite("XIZ 1.15 kem 3 (Secure Enclave)", .serialized, .sharedCredentials)
struct XizKEM3Tests {
    let kem2 = XizKEMTests()

    /// The construction, checked with software keys of the same algorithms: what the writer
    /// encapsulates, the combiner over ML-KEM-1024 and P-256 decapsulates.
    @Test func encapsulationMatchesTheCombiner() throws {
        let m = try MLKEM1024.PrivateKey(), p = P256.KeyAgreement.PrivateKey()
        let pk = [XizKEM.mlkem1024P256] + Array(m.publicKey.rawRepresentation) + Array(p.publicKey.x963Representation)
        #expect(pk.count == 1634 && XizKEM.isKEMPublicKey(pk) && XizKEM.isValidKEMPublicKey(pk))
        let r = try XizKEM.encapsulate(pk)
        #expect(r.ciphertext.count == 1633 && r.ciphertext[1568] == 0x04)
        let ssM = try m.decapsulate(r.ciphertext[0..<1568])
        let ctP = Array(r.ciphertext[1568...])
        let ssP = try p.sharedSecretFromKeyAgreement(with: try P256.KeyAgreement.PublicKey(x963Representation: ctP))
        let mine = XizKEM.combine(ssM, ssP, ctX: ctP, pkX: Array(pk[1569...]), label: XizKEM.kem3Label)
        #expect(mine == r.shared)
        // The kem 2 label gives another secret: the two kems cannot be confused.
        #expect(XizKEM.combine(ssM, ssP, ctX: ctP, pkX: Array(pk[1569...])) != r.shared)
        // A point off the curve is not a key; its text is refused.
        var bad = pk
        bad[1600] ^= 1
        #expect(!XizKEM.isValidKEMPublicKey(bad))
        #expect(throws: XipperError.self) { _ = try XizIdentity.publicKey(fromText: XizIdentity.publicText(bad)) }
        #expect(throws: (any Error).self) { _ = try XizKEM.encapsulate(bad) }
        #expect(try XizIdentity.publicKey(fromText: XizIdentity.publicText(pk)) == pk)
        #expect(XizIdentity.publicText(pk).hasPrefix("xizkem1"))
    }

    @Test(.enabled(if: XizIdentity.secureEnclaveAvailable))
    func keysAndTexts() throws {
        let k = try XizIdentity.secureEnclave()
        #expect(k.isSecureEnclave && k.isHighLevel && k.isPostQuantum)
        #expect(k.publicKey.count == 1634 && k.publicKey[0] == 3 && k.publicText.hasPrefix("xizkem1"))
        #expect(k.secretText.hasPrefix("XIZ-SECRET-KEY-KEM-SE-1-"))
        let back = try XizIdentity(secretText: k.fileText)
        #expect(back.publicKey == k.publicKey && back.isSecureEnclave)
        #expect(k.fileText.contains("Secure Enclave"))
        #expect(throws: XipperError.self) { _ = try XizIdentity(secretText: "XIZ-SECRET-KEY-KEM-SE-1-AwAAAA") }
        // Kind 9 in the secret text: refused with "newer Xipper".
        #expect(throws: XipperError.self) { _ = try XizIdentity(secretText: "XIZ-SECRET-KEY-KEM-SE-1-" + Base64URL.encode([9] + Array(k.secretText.utf8.prefix(20)))) }
        // Decapsulation in the Secure Enclave agrees with the writer.
        guard case let .kem3(key) = k.key else { Issue.record("not kem 3"); return }
        let r = try XizKEM.encapsulate(k.publicKey)
        #expect(try key.decapsulate(r.ciphertext) == r.shared)
        // A damaged ML-KEM part gives another secret; a damaged point is refused.
        var c1 = r.ciphertext
        c1[100] ^= 1
        #expect(try key.decapsulate(c1) != r.shared)
        var c2 = r.ciphertext
        c2[1600] ^= 1
        #expect((try? key.decapsulate(c2)) == nil)
        var c3 = r.ciphertext
        c3[1568] = 0x02  // compressed form: not allowed
        #expect((try? key.decapsulate(c3)) == nil)
    }

    @Test(.enabled(if: XizIdentity.secureEnclaveAvailable))
    func archiveRoundTrip() throws {
        let t = TempDir()
        kem2.tree(t)
        let me = try XizIdentity.secureEnclave(), cust = try XizIdentity.secureEnclave(), other = XizIdentity.highLevel()
        let access = XizAccess(
            recipients: [.init(label: "Mac", credential: .publicKey(me.publicKey))],
            thresholds: [.init(label: "Custodi", k: 2, custodians: [
                .init(label: "SE", credential: .publicKey(cust.publicKey)),
                .init(label: "K2", credential: .publicKey(other.publicKey)),
                .init(label: "P", credential: .password("custode tre")),
            ])])
        let a = try kem2.archive(t, access)
        #expect(try kem2.minor(a) == 15)
        let info = try Xipper.xizInfo(a)
        #expect(info.postQuantum.encryption == .complete)
        #expect(info.recipients.filter { $0.kem == 3 }.count == 2 && info.recipients.filter { $0.kem == 2 }.count == 1)
        let all: Set = ["src/indice.txt", "src/referti/r1.txt", "src/dati/g.bin"]
        try kem2.withCredentials(identities: [me]) { () throws in let f = try kem2.files(a); #expect(f == all) }
        try kem2.withCredentials(passwords: ["custode tre"], identities: [cust]) { () throws in let f = try kem2.files(a); #expect(f == all) }
        try kem2.withCredentials(identities: [cust, other]) { () throws in let f = try kem2.files(a); #expect(f == all) }
        try kem2.withCredentials(identities: [cust]) { #expect(throws: XipperError.self) { _ = try kem2.files(a) } }
        // Another Secure Enclave key opens nothing.
        try kem2.withCredentials(identities: [try XizIdentity.secureEnclave()]) { #expect(throws: XipperError.self) { _ = try kem2.files(a) } }
    }

    /// A kem 3 stanza with a kem 2 length is refused as a stanza; a reader with a kem 2 key of the
    /// same id would not get there (the ids differ by the kem byte).
    @Test(.enabled(if: XizIdentity.secureEnclaveAvailable))
    func wrongLengthRefusesTheStanza() throws {
        let me = try XizIdentity.secureEnclave()
        let groupKey = SymmetricKey(size: .bits256)
        let archiveID = [UInt8](repeating: 7, count: 16)
        var stanzas = try XizAccessKeys.prepare(
            XizAccess(recipients: [.init(label: "K", credential: .publicKey(me.publicKey)), .init(label: "P", credential: .password("pw"))]),
            groupIDs: ["": 0], groupKeys: [0: groupKey], archiveID: archiveID, kdf: .init(memoryKiB: 19456, iterations: 1, parallelism: 1))
        var sb = [UInt8](repeating: 0, count: 64)
        sb.replaceSubrange(16..<32, with: archiveID)
        #expect(stanzas[0].type == .kemRecipient && stanzas[0].header[0] == 3 && stanzas[0].header[1] == 0x61 && stanzas[0].header[2] == 0x06)
        let good = try XizAccessKeys.open(try XizAccessKeys.seal(stanzas, superblock: sb), superblock: sb, passwords: [], identities: [me])
        #expect(good.groupKeys[0] == groupKey)
        var h = stanzas[0].header
        h.replaceSubrange(1..<3, with: [0x60, 0x06])
        h.remove(at: 3)
        stanzas[0].header = h
        let b = try XizAccessKeys.seal(stanzas, superblock: sb)
        #expect(try XizAccessKeys.open(b, superblock: sb, passwords: [], identities: [me]).groupKeys.isEmpty)
        #expect(try XizAccessKeys.open(b, superblock: sb, passwords: ["pw"], identities: [me]).groupKeys[0] == groupKey)
    }

    @Test(.enabled(if: XizIdentity.secureEnclaveAvailable))
    func keychainMarksIt() throws {
        let name = "xipper-test-kem3-\(UUID().uuidString)"
        defer { XizKeychain.delete(.identity, name: name) }
        let pub = try XizKeychain.generateEnclaveIdentity(name: name)
        let item = try #require(XizKeychain.list(.identity).first { $0.name == name })
        #expect(item.isSecureEnclave && item.publicKey == pub && pub.hasPrefix("xizkem1"))
        let text = try #require(XizKeychain.secret(.identity, name: name))
        #expect(try XizIdentity(secretText: text).publicText == pub)
    }

    /// libxiz writes to a kem 3 key (`xiz create --to`, ML-KEM-1024 with mlkem-native and P-256 with
    /// BearSSL); Xipper opens it with the Secure Enclave.
    @Test(.enabled(if: XizIdentity.secureEnclaveAvailable && XizPQCLITests.libxiz != nil))
    func libxizWritesXipperOpens() throws {
        let t = TempDir()
        kem2.tree(t)
        let me = try XizIdentity.secureEnclave()
        let a = t.path + "/l.xiz"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: XizPQCLITests.libxiz!)
        p.arguments = ["create", "--to", me.publicText, a, t.path + "/src"]
        let err = Pipe()
        p.standardError = err
        try p.run(); p.waitUntilExit()
        #expect(p.terminationStatus == 0, "\(String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))")
        let url = URL(fileURLWithPath: a)
        #expect(try kem2.minor(url) == 15 && Xipper.xizInfo(url).recipients.map(\.kem) == [3])
        try kem2.withCredentials(identities: [me]) { () throws in
            #expect(try kem2.files(url) == ["src/indice.txt", "src/referti/r1.txt", "src/dati/g.bin"])
            #expect(try Xipper.test(url).isOK)
        }
        try kem2.withCredentials(identities: [try XizIdentity.secureEnclave()]) { #expect(throws: XipperError.self) { _ = try kem2.files(url) } }
    }
}
