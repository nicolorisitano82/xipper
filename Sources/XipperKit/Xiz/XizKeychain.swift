import Foundation
import Security

/// XIZ identities (X25519 or X-Wing) and signing keys (Ed25519) in the login Keychain, by name, so the app
/// and the CLI (`--identity keychain:NAME`, `--sign keychain:NAME`) share them and no secret sits
/// in a file. The public key is kept in the item's comment, so listing needs no unlock; reading a
/// secret may make macOS ask whether this program may use it (the app also asks for Touch ID).
public enum XizKeychain {
    public enum Kind: Sendable {
        case identity, signing
        var service: String { self == .identity ? "app.xipper.xiz-identity" : "app.xipper.xiz-signing" }
    }

    public struct Item: Sendable, Identifiable, Hashable {
        public var name: String
        public var publicKey: String
        public var created: Date?
        /// A key in this Mac's Secure Enclave: it cannot be exported (the Keychain holds only blobs).
        public var isSecureEnclave = false
        public var id: String { name }
    }

    private static func query(_ kind: Kind, name: String?) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: kind.service]
        if let name { q[kSecAttrAccount as String] = name }
        return q
    }

    /// The keys of a kind, sorted by name (no unlock needed).
    public static func list(_ kind: Kind) -> [Item] {
        var q = query(kind, name: nil)
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let items = out as? [[String: Any]] else { return [] }
        return items.compactMap { a in
            guard let name = a[kSecAttrAccount as String] as? String else { return nil }
            let pub = a[kSecAttrComment as String] as? String ?? ""
            let enclave = pub.hasPrefix(XizEnclaveSigningKey.publicPrefix)
                || (a[kSecAttrDescription as String] as? String ?? "").contains("Secure Enclave")
            return Item(name: name, publicKey: pub, created: a[kSecAttrCreationDate as String] as? Date, isSecureEnclave: enclave)
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// Stores a secret key under `name` (replacing one with the same name).
    public static func save(_ kind: Kind, name: String, secretText: String, publicText: String) throws {
        let enclave = kind == .signing ? XizEnclaveSigningKey.isSecretText(secretText)
            : XizIdentity.keyLine(secretText, prefix: XizIdentity.kemEnclaveSecretPrefix) != nil
        guard !name.isEmpty else { throw XipperError.invalidArgument("a key needs a name") }
        SecItemDelete(query(kind, name: name) as CFDictionary)
        var add = query(kind, name: name)
        add[kSecValueData as String] = Data(secretText.utf8)
        add[kSecAttrComment as String] = publicText
        add[kSecAttrLabel as String] = "Xipper: \(name)"
        add[kSecAttrDescription as String] = kind == .signing
            ? (enclave ? (publicText.hasPrefix(XizSigningKey.compositePublicPrefix) ? "XIZ signing key (Secure Enclave, P-256 + ML-DSA-87)"
                                                                                      : "XIZ signing key (Secure Enclave)")
               : publicText.hasPrefix(XizSigningKey.compositePublicPrefix) ? "XIZ signing key (Ed25519 + ML-DSA-87)"
               : publicText.hasPrefix(XizSigningKey.pqPublicPrefix) ? "XIZ signing key (Ed25519 + ML-DSA-65)" : "XIZ signing key (Ed25519)")
            : enclave ? "XIZ identity (Secure Enclave, ML-KEM-1024 + P-256, post-quantum)"
            : publicText.hasPrefix("xizkem1") ? "XIZ identity (ML-KEM-1024 + X25519, post-quantum)"
            : publicText.hasPrefix(XizIdentity.pqPublicPrefix) ? "XIZ identity (X-Wing, post-quantum)" : "XIZ identity (X25519)"
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw XipperError.io("Keychain: save \(name)", path: nil, errno: Int32(truncatingIfNeeded: status)) }
    }

    /// The secret key text, nil if missing or not allowed.
    public static func secret(_ kind: Kind, name: String) -> String? {
        var q = query(kind, name: name)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public static func delete(_ kind: Kind, name: String) {
        SecItemDelete(query(kind, name: name) as CFDictionary)
    }

    /// A new identity (X-Wing when `postQuantum`) or signing key (hybrid Ed25519 + ML-DSA-65 when
    /// `postQuantum`), stored under `name`; returns its public key.
    @discardableResult
    /// `highLevel` (XIZ 1.15, category 5): ML-KEM-1024 + X25519 identities, Ed25519 + ML-DSA-87
    /// composite signing keys; implies post-quantum.
    public static func generate(_ kind: Kind, name: String, postQuantum: Bool = false, highLevel: Bool = false) throws -> String {
        switch kind {
        case .identity:
            let k = highLevel ? XizIdentity.highLevel() : XizIdentity(postQuantum: postQuantum)
            try save(kind, name: name, secretText: k.secretText, publicText: k.publicText)
            return k.publicText
        case .signing:
            let k = highLevel ? XizSigningKey.highLevel() : XizSigningKey(postQuantum: postQuantum)
            try save(kind, name: name, secretText: k.secretText, publicText: k.publicText)
            return k.publicText
        }
    }

    /// A new signing key inside this Mac's Secure Enclave (P-256 + ML-DSA-65, §23; P-256 + ML-DSA-87
    /// when `highLevel`, §26.2), stored under `name` (the Keychain holds only the blobs this Secure
    /// Enclave can use); returns its public key.
    @discardableResult
    public static func generateEnclaveSigningKey(name: String, highLevel: Bool = false) throws -> String {
        let k = try XizEnclaveSigningKey(highLevel: highLevel)
        try save(.signing, name: name, secretText: k.secretText, publicText: k.publicText)
        return k.publicText
    }

    /// A new identity inside this Mac's Secure Enclave (kem 3, ML-KEM-1024 + P-256, §26.1), stored
    /// under `name` (the Keychain holds only the blobs this Secure Enclave can use); returns its public key.
    @discardableResult
    public static func generateEnclaveIdentity(name: String) throws -> String {
        let k = try XizIdentity.secureEnclave()
        try save(.identity, name: name, secretText: k.secretText, publicText: k.publicText)
        return k.publicText
    }

    /// Imports a key file written by `xipper keygen` (or exported from the app).
    @discardableResult
    public static func importKey(fileText: String, name: String) throws -> (Kind, String) {
        if let i = try? XizIdentity(secretText: fileText) {
            try save(.identity, name: name, secretText: i.secretText, publicText: i.publicText)
            return (.identity, i.publicText)
        }
        if XizEnclaveSigningKey.isSecretText(fileText) {
            let e = try XizEnclaveSigningKey(secretText: fileText)
            try save(.signing, name: name, secretText: e.secretText, publicText: e.publicText)
            return (.signing, e.publicText)
        }
        let s = try XizSigningKey(secretText: fileText)
        try save(.signing, name: name, secretText: s.secretText, publicText: s.publicText)
        return (.signing, s.publicText)
    }
}

/// Who can open an XIZ 1.3 archive, read from its keys block without any credential.
public struct XizRecipientInfo: Sendable, Hashable {
    public enum Kind: Sendable, Hashable {
        case password
        /// A password bound to a key file (XIZ 1.14): the factor's id (8 bytes).
        case passwordWithFactor(factorID: [UInt8])
        /// The first 8 bytes of SHA-256 of the recipient's public key.
        case publicKey(keyID: [UInt8])
        /// A k-of-n group: its custodians follow as `.custodian`.
        case threshold(k: Int, n: Int)
        case custodian(threshold: String, keyID: [UInt8]?)
    }

    public var label: String
    public var kind: Kind
    /// A quantum computer cannot open it: a password, a key file or an X-Wing key (false for X25519).
    public var quantumSafe: Bool = true
    /// A KEM stanza (XIZ 1.15, types 10 and 11): its `kem` (2 = ML-KEM-1024 + X25519, 3 = ML-KEM-1024
    /// + P-256 in a Mac's Secure Enclave).
    public var kem: UInt8? = nil
}

/// What an XIZ archive is, from its public parts.
public struct XizArchiveInfo: Sendable {
    /// XIZ 1.3 (directory: groups, signatures, proofs).
    public var hasDirectory: Bool
    public var encrypted: Bool
    public var recipients: [XizRecipientInfo]
    /// Created with erasable files (§13.7).
    public var erasable: Bool
    /// Its segments carry a Merkle tree (proofs can be made).
    public var provable: Bool
    /// At least one segment is signed.
    public var signed: Bool
    /// Argon2id parameters of every password stanza (3.5).
    public var passwordKDFs: [XizKDFParameters] = []
    /// Post-quantum state of the encryption and the signatures.
    public var postQuantum = XizPQReport(encryption: .none, exposed: [], postQuantumSignatures: [], classicalSignatures: [], downgradedSignatures: [])

    /// The cheapest weak password stanza, if any: an attacker guesses against that one.
    public var weakKDF: XizKDFParameters? { passwordKDFs.filter(\.isWeak).min { $0.cost < $1.cost } }

    /// Whether one of these identities (public key texts) can open it.
    public func matches(publicKeys: [String]) -> Bool {
        let ids = Set(publicKeys.compactMap { try? XizIdentity.publicKey(fromText: $0) }.map(XizAccessKeys.keyID))
        return recipients.contains { r in
            switch r.kind {
            case let .publicKey(id): ids.contains(id)
            case let .custodian(_, id?): ids.contains(id)
            default: false
            }
        }
    }

    public var needsCustodians: Bool { recipients.contains { if case .threshold = $0.kind { true } else { false } } }
}

extension XizAccessKeys {
    /// The public part of every stanza: labels and kinds (no key is opened).
    static func describe(_ b: [UInt8]) throws -> [XizRecipientInfo] {
        guard b.count >= 10, b.starts(with: Xiz.keysMagic) else { throw XipperError.corrupt("XIZ keys block") }
        var out: [XizRecipientInfo] = []
        var thresholds: [UInt8: String] = [:]
        var thresholdAt: [UInt8: Int] = [:]  // index in `out`
        var shares: [(UInt8, XizRecipientInfo)] = []
        try b.withUnsafeBytes { raw in
            var r = ByteReader(UnsafeRawBufferPointer(rebasing: raw[..<(raw.count - 4)]), at: 4)
            for _ in 0..<Int(try r.u16()) {
                let type = try r.u8(), len = Int(try r.u16())
                let body = Array(try r.bytes(len))
                func label(at p: Int) -> String {
                    guard p < body.count, p + 1 + Int(body[p]) <= body.count else { return "" }
                    return String(decoding: body[(p + 1)..<(p + 1 + Int(body[p]))], as: UTF8.self)
                }
                switch StanzaType(rawValue: type) {
                case .passwordRecipient?: out.append(XizRecipientInfo(label: label(at: 44), kind: .password))
                case .passwordFactor?:
                    guard body.count >= 52 else { continue }
                    out.append(XizRecipientInfo(label: label(at: 52), kind: .passwordWithFactor(factorID: Array(body[44..<52]))))
                case .keyRecipient?:
                    guard body.count >= 40 else { continue }
                    out.append(XizRecipientInfo(label: label(at: 40), kind: .publicKey(keyID: Array(body[32..<40])), quantumSafe: false))
                case .pqKeyRecipient?:
                    let n = XizIdentity.xwingCiphertextSize
                    guard body.count >= n + 8 else { continue }
                    out.append(XizRecipientInfo(label: label(at: n + 8), kind: .publicKey(keyID: Array(body[n..<(n + 8)]))))
                case .kemRecipient?:
                    guard body.count >= 3 else { continue }
                    let n = Int(body[1]) | Int(body[2]) << 8
                    guard body.count >= 3 + n + 8 else { continue }
                    out.append(XizRecipientInfo(label: label(at: 3 + n + 8), kind: .publicKey(keyID: Array(body[(3 + n)..<(3 + n + 8)])), kem: body[0]))
                case .kemShare?:
                    guard body.count >= 5 else { continue }
                    let n = Int(body[3]) | Int(body[4]) << 8
                    guard body.count >= 5 + n + 8 else { continue }
                    shares.append((body[0], XizRecipientInfo(label: label(at: 5 + n + 8), kind: .custodian(threshold: "", keyID: Array(body[(5 + n)..<(5 + n + 8)])), kem: body[2])))
                case .threshold?:
                    guard body.count >= 4 else { continue }
                    let l = label(at: 3)
                    thresholds[body[0]] = l
                    thresholdAt[body[0]] = out.count
                    out.append(XizRecipientInfo(label: l, kind: .threshold(k: Int(body[1]), n: Int(body[2]))))
                case .share?:
                    guard body.count >= 4 else { continue }
                    let kind = body[2]
                    let id: [UInt8]? = kind == 2 && body.count >= 43 ? Array(body[35..<43]) : nil
                    shares.append((body[0], XizRecipientInfo(label: label(at: 3 + (kind == 1 ? 44 : 40)), kind: .custodian(threshold: "", keyID: id),
                                                             quantumSafe: kind != 2)))
                case .pqShare?:
                    let n = XizIdentity.xwingCiphertextSize
                    guard body.count >= 2 + n + 8 else { continue }
                    shares.append((body[0], XizRecipientInfo(label: label(at: 2 + n + 8), kind: .custodian(threshold: "", keyID: Array(body[(2 + n)..<(2 + n + 8)])))))
                default: continue
                }
            }
        }
        // Custodians right after their group.
        var result: [XizRecipientInfo] = []
        for (i, r) in out.enumerated() {
            result.append(r)
            guard let tid = thresholdAt.first(where: { $0.value == i })?.key else { continue }
            for (t, var s) in shares where t == tid {
                if case let .custodian(_, id) = s.kind { s.kind = .custodian(threshold: thresholds[tid] ?? "", keyID: id) }  // keeps quantumSafe
                result.append(s)
            }
        }
        return result
    }
}
