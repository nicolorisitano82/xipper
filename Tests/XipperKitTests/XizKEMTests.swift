import CryptoKit
import Foundation
import Testing
@testable import XipperKit

/// XIZ 1.15 (§26.1): KEM recipients and custodians, kem 2 = ML-KEM-1024 + X25519.
@Suite("XIZ 1.15 KEM recipients", .serialized, .sharedCredentials)
struct XizKEMTests {
    func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

    func tree(_ t: TempDir) {
        t.write("src/indice.txt", "indice del caso\n")
        t.write("src/referti/r1.txt", "referto uno\n")
        t.write("src/dati/g.bin", sampleData(200_000, seed: 5))
    }

    func archive(_ t: TempDir, _ access: XizAccess) throws -> URL {
        var o = CreateOptions()
        o.format = .xiz
        o.xizAccess = access
        let a = t.url("a-\(UUID().uuidString.prefix(6)).xiz")
        _ = try Xipper.create(from: [t.url("src")], to: a, options: o)
        return a
    }

    /// Runs `body` with only these credentials registered.
    func withCredentials(passwords: [String] = [], identities: [XizIdentity], _ body: () throws -> Void) throws {
        XizCredentials.shared.removeAll()
        defer { XizCredentials.shared.removeAll() }
        for p in passwords { XizCredentials.shared.add(password: p) }
        for i in identities { XizCredentials.shared.add(identity: i) }
        try body()
    }

    /// The superblock's version_minor.
    func minor(_ a: URL) throws -> UInt16 {
        let b = Array(try Data(contentsOf: a).prefix(Xiz.superblockSize))
        let at = Xiz.superMagic.count + 2
        return UInt16(b[at]) | UInt16(b[at + 1]) << 8
    }

    func files(_ a: URL) throws -> Set<String> {
        Set(try Xipper.list(a).filter { $0.kind == .file }.map(\.path))
    }

    /// FIPS 202 SHAKE-256: Python's hashlib vectors, one block, several blocks, a long output.
    @Test func shake256() {
        #expect(hex(Keccak.shake256([], count: 32)) == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
        #expect(hex(Keccak.shake256(Array("abc".utf8), count: 32)) == "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
        #expect(hex(Array(Keccak.shake256([UInt8](repeating: 0xA3, count: 200), count: 300).suffix(32)))
                == "a5e4fa0514ae974d8c2648513b5db494cea847156d277ad0e141c24c7839064c")
        #expect(hex(Keccak.shake256(Array(0..<136), count: 32)) == "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a")
    }

    /// The seed expansion is X-Wing's: CryptoKit's X-Wing key from a seed equals ML-KEM-768(d ‖ z)
    /// and X25519(sk_X) from SHAKE-256(seed, 96). So CryptoKit's ML-KEM seed is FIPS 203's d ‖ z.
    @Test func expansionMatchesXWing() throws {
        var seed = [UInt8](repeating: 0, count: 32)
        arc4random_buf(&seed, 32)
        let xw = Array(try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation)
        let e = Keccak.shake256(seed, count: 96)
        let m = try MLKEM768.PrivateKey(seedRepresentation: e[0..<64], publicKey: nil)
        let x = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: e[64..<96])
        #expect(Array(xw[0..<1184]) == Array(m.publicKey.rawRepresentation))
        #expect(Array(xw[1184...]) == Array(x.publicKey.rawRepresentation))
    }

    @Test func encapsulation() throws {
        let k = XizKEM.Kem2Key.generate()
        #expect(k.publicKey.count == 1601 && k.publicKey[0] == 2)
        let r = try XizKEM.encapsulate(k.publicKey)
        #expect(r.ciphertext.count == 1600)
        let ss = try k.decapsulate(r.ciphertext)
        #expect(ss == r.shared)
        // Another key, or a flipped X25519 half, gives another secret.
        #expect(try XizKEM.Kem2Key.generate().decapsulate(r.ciphertext) != r.shared)
        var bad = r.ciphertext
        bad[1599] ^= 1
        #expect((try? k.decapsulate(bad)) != r.shared)
        // Same seed, same key.
        #expect(try XizKEM.Kem2Key(seed: k.seed).publicKey == k.publicKey)
    }

    @Test func keyTexts() throws {
        let k = XizIdentity.highLevel()
        #expect(k.isPostQuantum && k.isHighLevel && k.publicKey.count == 1601)
        #expect(k.publicText.hasPrefix("xizkem1") && k.secretText.hasPrefix("XIZ-SECRET-KEY-KEM-1-"))
        let back = try XizIdentity(secretText: k.fileText)
        #expect(back.isHighLevel && back.publicKey == k.publicKey)
        #expect(try XizIdentity.publicKey(fromText: k.publicText) == k.publicKey)
        #expect(k.fileText.contains("ML-KEM-1024 + X25519"))
        // Unknown kem, truncated key, X-Wing bytes under the KEM prefix: refused.
        var other = k.publicKey
        other[0] = 3
        #expect(throws: XipperError.self) { _ = try XizIdentity.publicKey(fromText: "xizkem1" + Base64URL.encode(other)) }
        #expect(throws: XipperError.self) { _ = try XizIdentity.publicKey(fromText: String(k.publicText.dropLast(8))) }
        let xw = XizIdentity(postQuantum: true)
        #expect(throws: XipperError.self) { _ = try XizIdentity.publicKey(fromText: "xizkem1" + Base64URL.encode([2] + xw.publicKey)) }
        #expect(throws: XipperError.self) { _ = try XizIdentity(secretText: "XIZ-SECRET-KEY-KEM-1-" + Base64URL.encode([3] + [UInt8](repeating: 1, count: 32))) }
    }

    /// Fixed vector, shared with libxiz (security.c): seed 00…1f → SHA-256 of the 1601-byte public key.
    @Test func fixedVector() throws {
        let k = try XizKEM.Kem2Key(seed: (0..<32).map { UInt8($0) })
        #expect(k.publicKey.count == 1601 && k.publicKey[0] == 2)
        #expect(hex(Array(SHA256.hash(data: k.publicKey))) == "d221634928e05e0393caf17bbf687dfa873d0dbf32b556fcbaf83c1ad69f2f53")
    }

    /// Review of 11/12/2026: an all-zero X25519 result is refused both ways (§26.1), and key texts are
    /// canonical (one text per key).
    @Test func lowOrderAndCanonicalTexts() throws {
        let k = XizKEM.Kem2Key.generate()
        var weak = k.publicKey
        weak.replaceSubrange(1569..<1601, with: [UInt8](repeating: 0, count: 32))
        #expect(throws: (any Error).self) { _ = try XizKEM.encapsulate(weak) }
        var (ct, _) = try XizKEM.encapsulate(k.publicKey)
        ct.replaceSubrange(1568..<1600, with: [UInt8](repeating: 0, count: 32))
        #expect(throws: (any Error).self) { _ = try k.decapsulate(ct) }
        let id = XizIdentity.highLevel()
        var t = Array(id.publicText.utf8)
        // the last character carries 2 unused bits: set one
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)
        let v = alphabet.firstIndex(of: t[t.count - 1])!
        t[t.count - 1] = alphabet[v ^ 1]
        #expect(throws: XipperError.self) { _ = try XizIdentity.publicKey(fromText: String(decoding: t, as: UTF8.self)) }
        let plus = id.publicText.replacingOccurrences(of: "-", with: "+")
        if plus != id.publicText { #expect(throws: XipperError.self) { _ = try XizIdentity.publicKey(fromText: plus) } }
        #expect(throws: XipperError.self) { _ = try XizIdentity(secretText: id.secretText + "A") }
    }

    /// A kem 2 recipient and a 2-of-3 group with a kem 2 custodian: the archive is XIZ 1.15, opens
    /// with each credential, and its status is complete.
    @Test func archiveRoundTrip() throws {
        let t = TempDir()
        tree(t)
        let me = XizIdentity.highLevel(), cust = XizIdentity.highLevel(), xw = XizIdentity(postQuantum: true)
        let access = XizAccess(
            recipients: [.init(label: "Alto", credential: .publicKey(me.publicKey))],
            thresholds: [.init(label: "Custodi", k: 2, custodians: [
                .init(label: "K", credential: .publicKey(cust.publicKey)),
                .init(label: "X", credential: .publicKey(xw.publicKey)),
                .init(label: "P", credential: .password("custode tre")),
            ])])
        let a = try archive(t, access)
        let info = try Xipper.xizInfo(a)
        #expect(try minor(a) == 15)
        #expect(info.postQuantum.encryption == .complete)
        #expect(info.recipients.filter { $0.kem == 2 }.count == 2)
        let all: Set = ["src/indice.txt", "src/referti/r1.txt", "src/dati/g.bin"]
        try withCredentials(identities: [me]) { () throws in let f = try files(a); #expect(f == all) }
        try withCredentials(passwords: ["custode tre"], identities: [cust]) { () throws in let f = try files(a); #expect(f == all) }
        try withCredentials(passwords: ["custode tre"], identities: [xw]) { () throws in let f = try files(a); #expect(f == all) }
        try withCredentials(identities: [cust]) { #expect(throws: XipperError.self) { _ = try files(a) } }
        // Another kind of key (a new X-Wing identity) opens nothing here.
        try withCredentials(identities: [XizIdentity(postQuantum: true)]) { #expect(throws: XipperError.self) { _ = try files(a) } }
        try withCredentials(identities: [me]) { () throws in _ = try Xipper.test(a) }
    }

    /// A known kem with the wrong ciphertext length is refused as a stanza (the others still open the
    /// archive); an unknown kem is skipped and reported.
    @Test func malformedAndUnknownKEM() throws {
        let me = XizIdentity.highLevel()
        let groupKey = SymmetricKey(size: .bits256)
        let archiveID = [UInt8](repeating: 7, count: 16)
        var stanzas = try XizAccessKeys.prepare(
            XizAccess(recipients: [.init(label: "K", credential: .publicKey(me.publicKey)), .init(label: "P", credential: .password("pw"))]),
            groupIDs: ["": 0], groupKeys: [0: groupKey], archiveID: archiveID, kdf: .init(memoryKiB: 19456, iterations: 1, parallelism: 1))
        var sb = [UInt8](repeating: 0, count: 64)
        sb.replaceSubrange(16..<32, with: archiveID)
        #expect(stanzas[0].type == .kemRecipient && stanzas[0].header[0] == 2)
        let good = try XizAccessKeys.open(try XizAccessKeys.seal(stanzas, superblock: sb), superblock: sb, passwords: [], identities: [me])
        #expect(good.groupKeys[0] == groupKey)
        // ct_length 1599 for kem 2: the KEM stanza is refused, the password still opens.
        var h = stanzas[0].header
        h.replaceSubrange(1..<3, with: [0x3F, 0x06])
        h.remove(at: 3)
        stanzas[0].header = h
        let b = try XizAccessKeys.seal(stanzas, superblock: sb)
        #expect(try XizAccessKeys.open(b, superblock: sb, passwords: [], identities: [me]).groupKeys.isEmpty)
        #expect(try XizAccessKeys.open(b, superblock: sb, passwords: ["pw"], identities: [me]).groupKeys[0] == groupKey)
        // kem 9: unknown, skipped, reported.
        stanzas[0].header[0] = 9
        let u = try XizAccessKeys.open(try XizAccessKeys.seal(stanzas, superblock: sb), superblock: sb, passwords: [], identities: [me])
        #expect(u.groupKeys.isEmpty && u.unknownKEMs == [9])
    }
}
