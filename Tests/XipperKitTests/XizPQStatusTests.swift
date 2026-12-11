import Foundation
import Testing
@testable import XipperKit

/// Post-quantum status of an archive (STUDIO_XIZ_POSTQUANTUM phase 0): weakest link over every path,
/// classical and post-quantum signatures, the Ed25519 half of a hybrid key signing alone.
@Suite("XIZ post-quantum status", .serialized, .sharedCredentials)
struct XizPQStatusTests {
    func archive(_ t: TempDir, _ access: XizAccess? = nil, password: String? = nil, signer: XizSigner? = nil) throws -> URL {
        t.write("src/a.txt", "uno\n")
        t.write("src/b/c.txt", "due\n")
        var o = CreateOptions()
        o.format = .xiz
        o.xizKDF = .minimum
        o.xizAccess = access
        o.password = password
        o.xizSigner = signer
        let a = t.url("a-\(UUID().uuidString.prefix(6)).xiz")
        try Xipper.create(from: [t.url("src")], to: a, options: o)
        return a
    }

    func pq() -> [UInt8] { XizIdentity(postQuantum: true).publicKey }
    func classic() -> [UInt8] { XizIdentity().publicKey }

    @Test func recipients() throws {
        let t = TempDir()
        func status(_ r: [XizAccess.Recipient], _ th: [XizAccess.Threshold] = []) throws -> XizPQReport {
            try Xipper.xizInfo(archive(t, XizAccess(recipients: r, thresholds: th))).postQuantum
        }
        #expect(try Xipper.xizInfo(archive(t)).postQuantum.encryption == .none)
        #expect(try status([.init(label: "Lab", credential: .password("p"))]).encryption == .complete)
        #expect(try status([.init(label: "A", credential: .publicKey(pq()))]).encryption == .complete)
        let mixed = try status([.init(label: "A", credential: .publicKey(pq())), .init(label: "Vecchio", credential: .publicKey(classic()))])
        #expect(mixed.encryption == .partial && mixed.exposed.map(\.label) == ["Vecchio"])
        let pw = try status([.init(label: "Lab", credential: .password("p")), .init(label: "B", credential: .publicKey(classic()))])
        #expect(pw.encryption == .partial)
        #expect(try status([.init(label: "B", credential: .publicKey(classic()))]).encryption == .classical)
    }

    /// A k-of-n group is exposed when its classical custodians alone reach k.
    @Test func thresholds() throws {
        let t = TempDir()
        func group(_ classical: Int) throws -> XizPQReport {
            let custodians: [XizAccess.Recipient] = (0..<3).map { i in
                .init(label: "C\(i)", credential: i < classical ? .publicKey(classic()) : (i % 2 == 0 ? .publicKey(pq()) : .password("c\(i)")))
            }
            let a = try archive(t, XizAccess(recipients: [.init(label: "Lab", credential: .password("p"))],
                                             thresholds: [.init(label: "Custodi", k: 2, custodians: custodians)]))
            return try Xipper.xizInfo(a).postQuantum
        }
        #expect(try group(0).encryption == .complete)
        #expect(try group(1).encryption == .complete)
        let two = try group(2)
        #expect(two.encryption == .partial && two.exposed.map(\.label) == ["Custodi"])
        // The writer side says the same before the archive exists.
        let policy = XizAccess(recipients: [.init(label: "B", credential: .publicKey(classic())), .init(label: "A", credential: .publicKey(pq()))],
                               thresholds: [.init(label: "G", k: 1, custodians: [.init(label: "x", credential: .publicKey(classic()))])])
        #expect(policy.classicalPaths == ["B", "G"])
        #expect(XizAccess(recipients: [.init(label: "A", credential: .publicKey(pq()))]).classicalPaths.isEmpty)
    }

    @Test func signatures() throws {
        let t = TempDir()
        let hybrid = XizSigningKey(postQuantum: true)
        let a = try archive(t, password: "p", signer: XizSigner(key: hybrid, label: "Autore"))
        t.write("extra/n.txt", "nuovo\n")
        var b = CreateOptions()
        b.xizSigner = XizSigner(key: XizSigningKey(), label: "Altro")
        try Xipper.edit(a, changes: [.add(t.url("extra/n.txt"), as: "src/n.txt")], password: "p", options: b)
        // The Ed25519 half of the hybrid key, signing on its own (what a forger with a CRQC could do).
        let half = try XizSigningKey(secretText: XizSigningKey.secretPrefix + Base64URL.encode(Array(hybrid.privateKey.rawRepresentation)))
        #expect(!half.isPostQuantum && half.publicKey == hybrid.publicKey)
        b.xizSigner = XizSigner(key: half, label: "Autore")
        try Xipper.edit(a, changes: [.delete("src/n.txt")], password: "p", options: b)

        let r = try Xipper.xizInfo(a).postQuantum
        #expect(r.postQuantumSignatures == [0] && r.classicalSignatures == [1, 2] && r.downgradedSignatures == [2])
        #expect(!r.signaturesPostQuantum)
        // A known hybrid key (Keychain, trust list) is enough even without its own segment.
        let t2 = TempDir()
        let other = try archive(t2, password: "p", signer: XizSigner(key: half, label: "Autore"))
        #expect(try Xipper.xizInfo(other).postQuantum.downgradedSignatures.isEmpty)
        #expect(try Xipper.xizInfo(other, knownSigningKeys: [hybrid.publicText]).postQuantum.downgradedSignatures == [0])
    }
}
