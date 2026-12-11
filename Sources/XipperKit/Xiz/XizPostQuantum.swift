import Foundation

/// How well an XIZ archive's encryption holds against a quantum computer (docs/STUDIO_XIZ_POSTQUANTUM.md,
/// phase 0). Weakest link: a group is only as safe as every path that opens it, so one X25519
/// recipient, or k custodians on X25519 in a k-of-n group, exposes the archive.
public enum XizPQStatus: String, Sendable, Equatable {
    /// Not encrypted: nothing to protect.
    case none
    /// Every path is post-quantum (X-Wing) or symmetric (passwords, key files).
    case complete
    /// Some paths are post-quantum or symmetric, at least one is classical.
    case partial
    /// Every path is classical (X25519 only).
    case classical
}

/// The post-quantum state of an archive, from its public parts only (no password).
public struct XizPQReport: Sendable, Equatable {
    public var encryption: XizPQStatus
    /// Classical paths: X25519 recipients, and k-of-n groups whose classical custodians alone reach k
    /// (`.threshold`). A CRQC opens these, and what they unlock.
    public var exposed: [XizRecipientInfo]
    /// Segments signed with a post-quantum algorithm (4, 5).
    public var postQuantumSignatures: [Int]
    /// Segments signed with a classical algorithm only (1 Ed25519, 2 and 3 with a certificate).
    public var classicalSignatures: [Int]
    /// Segments signed with Ed25519 alone by a key that is the Ed25519 half of a hybrid key (of
    /// another segment, or a known one): not to be shown as that key's signature.
    public var downgradedSignatures: [Int]

    /// Every signed segment carries a post-quantum signature.
    public var signaturesPostQuantum: Bool { !postQuantumSignatures.isEmpty && classicalSignatures.isEmpty }

    static func encryption(_ recipients: [XizRecipientInfo], encrypted: Bool) -> (XizPQStatus, [XizRecipientInfo]) {
        guard encrypted else { return (.none, []) }
        var exposed: [XizRecipientInfo] = []
        var safe = 0
        var i = 0
        while i < recipients.count {
            let r = recipients[i]
            i += 1
            switch r.kind {
            case let .threshold(k, _):
                var classical = 0
                while i < recipients.count, case .custodian = recipients[i].kind {
                    if !recipients[i].quantumSafe { classical += 1 }
                    i += 1
                }
                if classical >= k { exposed.append(r) } else { safe += 1 }
            case .custodian:
                continue  // a custodian without its group: counted with the group
            default:
                if r.quantumSafe { safe += 1 } else { exposed.append(r) }
            }
        }
        if exposed.isEmpty { return (.complete, []) }
        return (safe > 0 ? .partial : .classical, exposed)
    }

    static func signatures(_ history: [XizSegmentSignature], knownHybridKeys: [[UInt8]]) -> (pq: [Int], classical: [Int], downgraded: [Int]) {
        // The Ed25519 half of a hybrid key (algorithm 4) or the Ed25519 component of a composite one (6).
        let halves = Set((history.filter { $0.algorithm == 4 || $0.algorithm == 6 }.map(\.publicKey) + knownHybridKeys).compactMap { k -> [UInt8]? in
            k.count == XizSigningKey.hybridKeySize ? Array(k.prefix(32)) : XizComposite.ed25519Half(k)
        })
        var pq: [Int] = [], classical: [Int] = [], downgraded: [Int] = []
        for s in history where s.signed && !s.isUnknownAlgorithm {
            if s.isPostQuantum { pq.append(s.segment) } else { classical.append(s.segment) }
            if s.algorithm == 1, halves.contains(s.publicKey) { downgraded.append(s.segment) }
        }
        return (pq, classical, downgraded)
    }

    /// Hybrid record keys (Ed25519 ‖ ML-DSA-65, `xizsigpq1…`) and composite keys with an Ed25519
    /// component (`xizsigc1…`) from public key texts; others are skipped.
    public static func hybridKeys(fromTexts texts: [String]) -> [[UInt8]] {
        texts.compactMap { t in
            let t = t.trimmingCharacters(in: .whitespacesAndNewlines)
            if t.hasPrefix(XizSigningKey.compositePublicPrefix),
               let raw = Base64URL.decode(String(t.dropFirst(XizSigningKey.compositePublicPrefix.count))), XizComposite.ed25519Half(raw) != nil {
                return raw
            }
            guard t.hasPrefix(XizSigningKey.pqPublicPrefix), let raw = Base64URL.decode(String(t.dropFirst(XizSigningKey.pqPublicPrefix.count))),
                  raw.count == XizSigningKey.hybridKeySize else { return nil }
            return raw
        }
    }
}

extension XizAccess {
    /// The paths of this policy a quantum computer opens: X25519 recipients, and k-of-n groups with
    /// at least k custodians on X25519 (their labels). Empty when every path is post-quantum or a password.
    public var classicalPaths: [String] {
        func classical(_ c: Credential) -> Bool { if case let .publicKey(p) = c { p.count != XizIdentity.xwingPublicKeySize && !XizKEM.isKEMPublicKey(p) } else { false } }
        return recipients.filter { classical($0.credential) }.map(\.label)
            + thresholds.filter { t in t.custodians.filter { classical($0.credential) }.count >= t.k }.map(\.label)
    }
}
