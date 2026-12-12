import CryptoKit
import Foundation
import Testing
@testable import XipperKit

/// A time-stamp authority made with OpenSSL, for tests: answers our requests (SHA-256, -384, -512).
final class LocalTSA: @unchecked Sendable {
    static let openssl = ["/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"].first(where: toolExists)
    let dir = TempDir()
    private var requests = 0
    private let lock = NSLock()

    init(name: String = "Xipper Test TSA", days: Int = 2) {
        dir.write("tsa.cnf", """
            [ req ]
            distinguished_name = dn
            prompt = no
            [ dn ]
            CN = \(name)
            [ ext ]
            basicConstraints = CA:FALSE
            keyUsage = critical, digitalSignature
            extendedKeyUsage = critical, timeStamping
            [ tsa ]
            default_tsa = tsa1
            [ tsa1 ]
            dir = .
            serial = ./serial
            crypto_device = builtin
            signer_digest = sha256
            default_policy = 1.2.3.4.1
            digests = sha256, sha384, sha512
            accuracy = secs:1
            ordering = yes
            tsa_name = no
            ess_cert_id_chain = no
            ess_cert_id_alg = sha256
            """)
        dir.write("serial", "01\n")
        _ = run(Self.openssl!, ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "tsa.key",
                                "-out", "tsa.pem", "-days", "\(days)", "-config", "tsa.cnf", "-extensions", "ext"], cwd: dir.path)
    }

    var source: TimestampSource {
        .custom { [self] imprint in
            lock.lock(); defer { lock.unlock() }
            requests += 1
            let q = "q\(requests).tsq", r = "r\(requests).tsr"
            try Data(RFC3161.requestDER(imprint: imprint, nonce: [0x01, UInt8(requests & 0x7F)])).write(to: dir.url(q))
            let out = run(Self.openssl!, ["ts", "-reply", "-queryfile", q, "-signer", "tsa.pem", "-inkey", "tsa.key", "-config", "tsa.cnf",
                                          "-section", "tsa1", "-out", r], cwd: dir.path)
            guard out.status == 0 else { throw XipperError.io(out.output, path: nil, errno: EIO) }
            return try RFC3161.tokenFromResponse([UInt8](try Data(contentsOf: dir.url(r))))
        }
    }
}

@Suite("Evidence records (RFC 4998)", .enabled(if: LocalTSA.openssl != nil))
struct EvidenceRecordTests {
    func archive(_ t: TempDir) throws -> URL {
        t.write("src/a.txt", "alpha\n")
        t.write("src/b.bin", sampleData(50_000))
        let out = t.url("a.xiz")
        var o = CreateOptions()
        o.format = .xiz
        _ = try Xipper.create(from: [t.url("src")], to: out, options: o)
        return out
    }

    @Test func stampVerifyAndTamper() throws {
        let t = TempDir(), tsa = LocalTSA()
        let a = try archive(t)
        let r = try Xipper.stampEvidence(a, timestamp: tsa.source)
        #expect(r.valid && r.wholeFile, "\(r.problems)")
        #expect(r.coveredSegments == 1 && r.segmentCount == 1)
        #expect(r.digest == .sha256 && r.chains.count == 1 && r.chains[0].count == 1)
        #expect(abs(r.since!.timeIntervalSinceNow) < 120)
        #expect(r.chains[0][0].authority.contains("Xipper Test TSA") && !r.chains[0][0].trusted)
        #expect(FileManager.default.fileExists(atPath: t.path + "/a.xiz.ers"))
        // The same state twice: renew instead.
        #expect(throws: XipperError.self) { try Xipper.stampEvidence(a, timestamp: tsa.source) }

        // One byte of the archive changed: the record matches no state of it.
        var bytes = [UInt8](try Data(contentsOf: a))
        bytes[100] ^= 1
        try Data(bytes).write(to: a)
        let bad = try Xipper.verifyEvidence(a)[0]
        #expect(!bad.valid && bad.coveredBytes == nil)
        bytes[100] ^= 1
        try Data(bytes).write(to: a)
        #expect(try Xipper.verifyEvidence(a)[0].valid)

        // One byte of the token changed.
        let ers = Xipper.evidencePath(for: a)
        var e = [UInt8](try Data(contentsOf: ers))
        e[e.count - 40] ^= 1
        try Data(e).write(to: ers)
        #expect((try? Xipper.verifyEvidence(a))?.first?.valid != true)
    }

    @Test func appendsKeepTheOldRecord() throws {
        let t = TempDir(), tsa = LocalTSA()
        let a = try archive(t)
        try Xipper.stampEvidence(a, timestamp: tsa.source)
        t.write("more.txt", "beta\n")
        try Xipper.edit(a, changes: [.add(t.url("more.txt"), as: "src/more.txt")])
        let after = try Xipper.verifyEvidence(a)
        #expect(after.count == 1 && after[0].valid && !after[0].wholeFile, "\(after[0].problems)")
        #expect(after[0].coveredSegments == 1 && after[0].segmentCount == 2)
        // A new record for the archive as it is now.
        let r = try Xipper.stampEvidence(a, timestamp: tsa.source)
        #expect(r.valid && r.wholeFile && r.coveredSegments == 2)
        #expect(try Xipper.verifyEvidence(a).count == 2)
    }

    @Test func renewalsWithTheSameAndAStrongerHash() throws {
        let t = TempDir(), tsa = LocalTSA()
        let a = try archive(t)
        try Xipper.stampEvidence(a, timestamp: tsa.source)
        // Same hash: a new stamp over the previous one, then over the two (a hash tree).
        var r = try Xipper.renewEvidence(a, timestamp: tsa.source)[0]
        #expect(r.valid && r.chains.count == 1 && r.chains[0].count == 2, "\(r.problems)")
        r = try Xipper.renewEvidence(a, timestamp: tsa.source)[0]
        #expect(r.valid && r.chains[0].count == 3, "\(r.problems)")
        let records = try EvidenceRecords.read(a)
        #expect(records[0].chains[0][1].reducedHashtree == nil && records[0].chains[0][2].reducedHashtree?.first?.count == 2)
        // A stronger hash: a new chain over the data and every chain before.
        r = try Xipper.renewEvidence(a, timestamp: tsa.source, digest: .sha512)[0]
        #expect(r.valid && r.chains.count == 2 && r.digest == .sha512, "\(r.problems)")
        r = try Xipper.renewEvidence(a, timestamp: tsa.source)[0]
        #expect(r.valid && r.chains[1].count == 2 && r.digest == .sha512, "\(r.problems)")
        // Any byte of the first chain changed breaks the binding of the second.
        var recs = try EvidenceRecords.read(a)
        recs[0].chains[0].removeLast()
        try EvidenceRecords.write(recs, for: a)
        #expect(!(try Xipper.verifyEvidence(a)[0].valid))
    }

    @Test func expiryAndRenewalWindow() throws {
        let t = TempDir(), tsa = LocalTSA(days: 2)
        let a = try archive(t)
        let r = try Xipper.stampEvidence(a, timestamp: tsa.source)
        #expect(r.needsRenewal(within: 90 * 86400) && !r.needsRenewal(within: 3600))
        let later = try EvidenceRecords.verify(a, now: Date().addingTimeInterval(5 * 86400))[0]
        #expect(!later.valid && later.problems.contains { $0.contains("expired") })
    }

    @Test func anyFileNotOnlyXIZ() throws {
        let t = TempDir(), tsa = LocalTSA()
        t.write("report.pdf", sampleData(10_000, seed: 3))
        let f = t.url("report.pdf")
        let r = try Xipper.stampEvidence(f, timestamp: tsa.source, digest: .sha384)
        #expect(r.valid && r.wholeFile && r.coveredSegments == nil && r.digest == .sha384)
        t.write("report.pdf", sampleData(10_001, seed: 3))
        #expect(!(try Xipper.verifyEvidence(f)[0].valid))
    }

    @Test func derRoundTripAndTreeRule() throws {
        let t = TempDir(), tsa = LocalTSA()
        let a = try archive(t)
        try Xipper.stampEvidence(a, timestamp: tsa.source)
        try Xipper.renewEvidence(a, timestamp: tsa.source)
        try Xipper.renewEvidence(a, timestamp: tsa.source)
        let bytes = [UInt8](try Data(contentsOf: Xipper.evidencePath(for: a)))
        let records = try EvidenceRecord.decodeAll(bytes)
        #expect(records.flatMap(\.encoded) == bytes)
        // Version 1, the hash listed, implicit tags [0] and [2] on the third stamp.
        let top = try DER.children(of: try DER.element(bytes, at: 0))
        let listed = try DER.children(of: top[1]).first?.raw
        #expect(top[0].content == [1] && listed == EvidenceDigest.sha256.algorithmIdentifier)
        let third = try DER.children(of: try DER.children(of: try DER.children(of: top[2])[0])[2])
        #expect(third.map(\.tag) == [0xA0, 0xA2, 0x30])
        // Nodes: sorted by unsigned bytes, the shorter first.
        let x: [UInt8] = [0x80, 1], y: [UInt8] = [0x7F, 9], d = EvidenceDigest.sha256
        #expect(EvidenceRecord.nodeHash([x, y], d) == d.hash(y + x))
        #expect(EvidenceRecord.root([[x], [y]], d) == d.hash(y + x))
        #expect(EvidenceRecord.precedes([1], [1, 0]))
    }

    /// `xipper ers verify` on a record made here (the CLI stamps over HTTP, like `--timestamp`
    /// elsewhere: same request code).
    @Test(.enabled(if: CLITests.exe != nil)) func cli() throws {
        let t = TempDir(), tsa = LocalTSA()
        let a = try archive(t)
        func xipper(_ args: [String]) -> ToolResult { run(CLITests.exe!, args, cwd: t.path) }
        #expect(xipper(["ers", "verify", "a.xiz"]).status != 0)  // no record yet
        #expect(xipper(["ers", "stamp", "a.xiz"]).status == 2)   // no authority
        try Xipper.stampEvidence(a, timestamp: tsa.source)
        let v = xipper(["ers", "verify", "a.xiz"])
        #expect(v.status == 0 && v.output.contains("record 1: valid, covers segments 1–1 of 1"), "\(v.output)")
        let j = xipper(["ers", "verify", "--json", "a.xiz"])
        let list = try JSONSerialization.jsonObject(with: Data(j.output.utf8)) as? [[String: Any]]
        #expect(list?.first?["valid"] as? Bool == true && list?.first?["coveredSegments"] as? Int == 1)
        t.write("a.xiz", "not the archive")
        #expect(xipper(["ers", "verify", "a.xiz"]).status == 1)
    }
}
