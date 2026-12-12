import CryptoKit
import Foundation
import Security

// XIZ 1.3 (docs/XIZ_SPEC.md §13): access groups, recipients, k-of-n threshold keys and signed
// segments. This file holds the public description of an access policy, the identities and
// credentials, Shamir secret sharing, the keys-block stanzas (types 2–5, and 6–7 for the
// post-quantum X-Wing recipients of XIZ 1.7, §17), the catalog directory and the segment
// signatures (Ed25519, optional RFC 3161 time-stamp).

// MARK: - Public API

/// Who can open which part of an XIZ archive.
public struct XizAccess: Sendable {
    /// Groups besides group 0 ("everything else"): a name and the folders it holds.
    public var groups: [Group]
    public var recipients: [Recipient]
    public var thresholds: [Threshold]
    /// Every file gets its own key in an erasable key slot (§13.7): `Xipper.xizErase` can later
    /// make it unreadable. Files are then stored one per frame and deduplicated only within themselves.
    public var erasable: Bool

    public init(groups: [Group] = [], recipients: [Recipient] = [], thresholds: [Threshold] = [], erasable: Bool = false) {
        self.groups = groups
        self.recipients = recipients
        self.thresholds = thresholds
        self.erasable = erasable
    }

    public struct Group: Sendable, Equatable {
        public var name: String
        /// Folder paths inside the archive ("referti", "dati/grezzi").
        public var prefixes: [String]
        public init(name: String, prefixes: [String]) { self.name = name; self.prefixes = prefixes }
    }

    /// A password or a public key: X25519 (32 bytes) or X-Wing (1216 bytes, post-quantum).
    public enum Credential: Sendable, Equatable {
        case password(String)
        case publicKey([UInt8])
        /// A password bound to a 32-byte factor kept elsewhere (key file, Keychain): XIZ 1.14, §24.3.
        case passwordWithFactor(String, factor: [UInt8])
    }

    public struct Recipient: Sendable {
        public var label: String
        public var credential: Credential
        /// Names of the groups it opens ("" is group 0); nil: all of them.
        public var groups: [String]?
        public init(label: String, credential: Credential, groups: [String]? = nil) {
            self.label = label
            self.credential = credential
            self.groups = groups
        }
    }

    /// The groups open only when `k` of the custodians unlock together.
    public struct Threshold: Sendable {
        public var label: String
        public var k: Int
        public var custodians: [Recipient]
        public var groups: [String]?
        public init(label: String, k: Int, custodians: [Recipient], groups: [String]? = nil) {
            self.label = label
            self.k = k
            self.custodians = custodians
            self.groups = groups
        }
    }

    /// The name of group 0 in policies.
    public static let defaultGroup = ""
}

/// A key pair to receive XIZ archives: X25519 (`xizpk1…` public, `XIZ-SECRET-KEY-1-…` secret) or,
/// from XIZ 1.7, the post-quantum hybrid X-Wing, ML-KEM-768 + X25519 (`xizpq1…` public,
/// `XIZ-SECRET-KEY-PQ-1-…` secret, the 32-byte seed). age's keys are accepted too, since they are the
/// same keys: `age1…` / `AGE-SECRET-KEY-1…` (X25519) and, from age 1.3, `age1pq1…` /
/// `AGE-SECRET-KEY-PQ-1…` (the same X-Wing seed). Archives stay XIZ: only the keys are shared.
public struct XizIdentity: Sendable {
    enum Key: Sendable {
        case x25519(Curve25519.KeyAgreement.PrivateKey)
        case xwing(XWingMLKEM768X25519.PrivateKey)
        /// XIZ 1.15 kem 2, ML-KEM-1024 + X25519 (§26.1): `xizkem1…`, `XIZ-SECRET-KEY-KEM-1-…`.
        case kem2(XizKEM.Kem2Key)
        /// kem 3, ML-KEM-1024 + P-256 in this Mac's Secure Enclave (§26.1): `xizkem1…`,
        /// `XIZ-SECRET-KEY-KEM-SE-1-…` (blobs only this Secure Enclave can use).
        case kem3(XizKEM.Kem3Key)
    }
    let key: Key

    public var isPostQuantum: Bool { if case .x25519 = key { false } else { true } }
    /// ML-KEM-1024 + X25519 (category 5), the "high" level.
    public var isHighLevel: Bool { switch key { case .kem2, .kem3: true; default: false } }
    /// Made and kept in this Mac's Secure Enclave: it cannot be copied, and is lost with the Mac.
    public var isSecureEnclave: Bool { if case .kem3 = key { true } else { false } }
    public var publicKey: [UInt8] {
        switch key {
        case let .x25519(k): Array(k.publicKey.rawRepresentation)
        case let .xwing(k): Array(k.publicKey.rawRepresentation)
        case let .kem2(k): k.publicKey
        case let .kem3(k): k.publicKey
        }
    }
    public var publicText: String { Self.publicText(publicKey) }
    public var secretText: String {
        switch key {
        case let .x25519(k): Self.secretPrefix + Base64URL.encode(Array(k.rawRepresentation))
        case let .xwing(k): Self.pqSecretPrefix + Base64URL.encode(Array(k.seedRepresentation))
        case let .kem2(k): Self.kemSecretPrefix + Base64URL.encode([XizKEM.mlkem1024X25519] + k.seed)
        case let .kem3(k): Self.kemEnclaveSecretPrefix + Base64URL.encode([XizKEM.mlkem1024P256] + k.blobs)
        }
    }

    static let publicPrefix = "xizpk1", secretPrefix = "XIZ-SECRET-KEY-1-"
    static let pqPublicPrefix = "xizpq1", pqSecretPrefix = "XIZ-SECRET-KEY-PQ-1-"
    static let kemPublicPrefix = "xizkem1", kemSecretPrefix = "XIZ-SECRET-KEY-KEM-1-"
    public static let kemEnclaveSecretPrefix = "XIZ-SECRET-KEY-KEM-SE-1-"
    /// X-Wing sizes: public (encapsulation) key and ciphertext.
    static let xwingPublicKeySize = 1216, xwingCiphertextSize = 1120

    /// A new X25519 identity, or an X-Wing one when `postQuantum`.
    public init(postQuantum: Bool = false) {
        key = postQuantum ? .xwing(try! XWingMLKEM768X25519.PrivateKey.generate()) : .x25519(Curve25519.KeyAgreement.PrivateKey())
    }
    /// A new ML-KEM-1024 + X25519 identity (XIZ 1.15, kem 2): the "high" post-quantum level.
    public static func highLevel() -> XizIdentity { XizIdentity(key: .kem2(XizKEM.Kem2Key.generate())) }
    /// A new identity in this Mac's Secure Enclave (XIZ 1.15, kem 3: ML-KEM-1024 + P-256): it never
    /// leaves the Mac, so it cannot be copied and is lost with it.
    public static func secureEnclave() throws -> XizIdentity { XizIdentity(key: .kem3(try XizKEM.Kem3Key.generate())) }
    public static var secureEnclaveAvailable: Bool { SecureEnclave.isAvailable }
    init(key: Key) { self.key = key }
    public init(secretText: String) throws {
        if let line = Self.keyLine(secretText, prefix: Self.kemEnclaveSecretPrefix) {
            guard let raw = Base64URL.decode(String(line.dropFirst(Self.kemEnclaveSecretPrefix.count))), raw.count > 3 else {
                throw XipperError.invalidArgument("not an XIZ secret key")
            }
            guard raw[0] == XizKEM.mlkem1024P256 else {
                throw XipperError.invalidArgument("a Secure Enclave KEM key of kind \(raw[0]): it needs a newer Xipper")
            }
            key = .kem3(try XizKEM.Kem3Key(blobs: Array(raw[1...])))
            return
        }
        if let line = Self.keyLine(secretText, prefix: Self.kemSecretPrefix) {
            guard let raw = Base64URL.decode(String(line.dropFirst(Self.kemSecretPrefix.count))), raw.count == 33 else {
                throw XipperError.invalidArgument("not an XIZ secret key")
            }
            guard raw[0] == XizKEM.mlkem1024X25519 else {
                throw XipperError.invalidArgument("a KEM key of kind \(raw[0]): it needs a newer Xipper")
            }
            key = .kem2(try XizKEM.Kem2Key(seed: Array(raw[1...])))
            return
        }
        for (prefix, pq) in [("AGE-SECRET-KEY-PQ-1", true), ("AGE-SECRET-KEY-1", false)] {
            // age writes identities in upper case; Bech32 also allows all lower case.
            guard let line = Self.keyLine(secretText, prefix: prefix) ?? Self.keyLine(secretText, prefix: prefix.lowercased())
            else { continue }
            guard let d = Bech32.decode(String(line)), d.hrp == prefix.dropLast().lowercased(), d.data.count == 32 else {
                throw XipperError.invalidArgument("not a valid age secret key")
            }
            key = pq ? .xwing(try XWingMLKEM768X25519.PrivateKey(seedRepresentation: d.data, publicKey: nil))
                     : .x25519(try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d.data))
            return
        }
        if let line = Self.keyLine(secretText, prefix: Self.pqSecretPrefix) {
            guard let seed = Base64URL.decode(String(line.dropFirst(Self.pqSecretPrefix.count))), seed.count == 32 else {
                throw XipperError.invalidArgument("not an XIZ secret key")
            }
            key = .xwing(try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil))
            return
        }
        guard let line = Self.keyLine(secretText, prefix: Self.secretPrefix),
              let raw = Base64URL.decode(String(line.dropFirst(Self.secretPrefix.count))), raw.count == 32 else {
            throw XipperError.invalidArgument("not an XIZ secret key")
        }
        key = .x25519(try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw))
    }

    /// The raw public key of an `xizpk1…` (32 bytes) or `xizpq1…` (1216 bytes) text, or of an age
    /// recipient `age1…` (X25519) or `age1pq1…` (X-Wing).
    public static func publicKey(fromText text: String) throws -> [UInt8] {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.lowercased().hasPrefix("age1") {
            if let d = Bech32.decode(t),
               (d.hrp == "age" && d.data.count == 32)
                || (d.hrp == "age1pq" && d.data.count == xwingPublicKeySize
                    && (try? XWingMLKEM768X25519.PublicKey(rawRepresentation: d.data)) != nil) {
                return d.data
            }
            throw XipperError.invalidArgument("not a valid age recipient: \(t.prefix(60))")
        }
        if t.hasPrefix(kemPublicPrefix) {
            guard let raw = Base64URL.decode(String(t.dropFirst(kemPublicPrefix.count))), !raw.isEmpty else {
                throw XipperError.invalidArgument("not an XIZ public key: \(t.prefix(60))")
            }
            guard raw[0] == XizKEM.mlkem1024X25519 || raw[0] == XizKEM.mlkem1024P256 else {
                throw XipperError.invalidArgument("a KEM key of kind \(raw[0]): it needs a newer Xipper")
            }
            guard XizKEM.isValidKEMPublicKey(raw) else {
                throw XipperError.invalidArgument("not an XIZ public key: \(t.prefix(60))")
            }
            return raw
        }
        for (prefix, size) in [(publicPrefix, 32), (pqPublicPrefix, xwingPublicKeySize)] where t.hasPrefix(prefix) {
            if let raw = Base64URL.decode(String(t.dropFirst(prefix.count))), raw.count == size,
               size == 32 || (try? XWingMLKEM768X25519.PublicKey(rawRepresentation: raw)) != nil {
                return raw
            }
        }
        throw XipperError.invalidArgument("not an XIZ public key: \(t.prefix(60))")
    }

    public static func publicText(_ raw: [UInt8]) -> String {
        (raw.count == 32 ? publicPrefix : XizKEM.isKEMPublicKey(raw) ? kemPublicPrefix : pqPublicPrefix) + Base64URL.encode(raw)
    }

    /// The first line starting with `prefix` (key files carry comments).
    static func keyLine(_ text: String, prefix: String) -> Substring? {
        text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .first { $0.hasPrefix(prefix) }.map { Substring($0) }
    }

    /// Key file contents: comments with the public key, then the secret.
    public var fileText: String {
        let kind = isSecureEnclave ? "ML-KEM-1024 + P-256 in this Mac's Secure Enclave, post-quantum, high level (XIZ 1.15): works only on the Mac that made it"
            : isHighLevel ? "ML-KEM-1024 + X25519, post-quantum, high level (XIZ 1.15)"
            : isPostQuantum ? "X-Wing, ML-KEM-768 + X25519, post-quantum" : "X25519"
        return "# XIZ identity (\(kind)), created \(ISO8601DateFormatter().string(from: Date()))\n# public key: \(publicText)\n\(secretText)\n"
    }
}

/// A key to sign XIZ segments: Ed25519 (`xizsig1…` public, `XIZ-SIGNING-KEY-1-…` secret), or
/// hybrid Ed25519 + ML-DSA-65 (XIZ 1.12, §22: `xizsigpq1…`, `XIZ-SIGNING-KEY-PQ-1-…`), whose
/// signatures hold as long as either algorithm does.
public struct XizSigningKey: Sendable {
    public let privateKey: Curve25519.Signing.PrivateKey
    /// The ML-DSA-65 half of a hybrid key.
    public let postQuantumKey: MLDSA65.PrivateKey?
    /// The ML-DSA-87 component of a composite key (XIZ 1.15, algorithm 6, §26.2): the high level.
    public let highLevelKey: MLDSA87.PrivateKey?
    public var isPostQuantum: Bool { postQuantumKey != nil || highLevelKey != nil }
    public var isHighLevel: Bool { highLevelKey != nil }
    /// The record's algorithm: 1 Ed25519, 4 hybrid, 6 composite Ed25519 + ML-DSA-87.
    var recordAlgorithm: UInt8 { highLevelKey != nil ? 6 : postQuantumKey != nil ? 4 : 1 }
    /// The Ed25519 public key (also of a hybrid key: AEA signatures and proofs of older readers use it).
    public var publicKey: [UInt8] { Array(privateKey.publicKey.rawRepresentation) }
    /// The key a segment's signature record carries: Ed25519, or Ed25519 ‖ ML-DSA-65 (1984 bytes).
    public var recordKey: [UInt8] {
        if let h = highLevelKey {
            return XizComposite.encodeKey([.init(id: XizComposite.ed25519, key: publicKey),
                                           .init(id: XizComposite.mldsa87, key: Array(h.publicKey.rawRepresentation))])
        }
        return publicKey + (postQuantumKey.map { Array($0.publicKey.rawRepresentation) } ?? [])
    }
    public var publicText: String { Self.publicText(recordKey) }
    public var secretText: String {
        if let h = highLevelKey {  // count, then (component, seed of 32 bytes)…
            return Self.compositeSecretPrefix + Base64URL.encode([2, XizComposite.ed25519] + Array(privateKey.rawRepresentation)
                                                                 + [XizComposite.mldsa87] + Array(h.seedRepresentation))
        }
        if let pq = postQuantumKey {
            return Self.pqSecretPrefix + Base64URL.encode(Array(privateKey.rawRepresentation) + Array(pq.seedRepresentation))
        }
        return Self.secretPrefix + Base64URL.encode(Array(privateKey.rawRepresentation))
    }

    static let publicPrefix = "xizsig1", secretPrefix = "XIZ-SIGNING-KEY-1-"
    static let pqPublicPrefix = "xizsigpq1", pqSecretPrefix = "XIZ-SIGNING-KEY-PQ-1-"
    static let compositePublicPrefix = "xizsigc1", compositeSecretPrefix = "XIZ-SIGNING-KEY-C-1-"
    static let mldsaPublicKeySize = 1952, mldsaSignatureSize = 3309
    static let hybridKeySize = 32 + mldsaPublicKeySize, hybridSignatureSize = 64 + mldsaSignatureSize
    /// FIPS 204 context of the ML-DSA half: binds it to this use.
    static let mldsaContext = Array("XIZ112hybrid".utf8)

    /// A new key; hybrid (Ed25519 + ML-DSA-65) when `postQuantum`.
    public init(postQuantum: Bool = false) {
        privateKey = Curve25519.Signing.PrivateKey()
        postQuantumKey = postQuantum ? try! MLDSA65.PrivateKey() : nil
        highLevelKey = nil
    }

    /// A new composite key, Ed25519 + ML-DSA-87 (XIZ 1.15, algorithm 6): the high level.
    public static func highLevel() -> XizSigningKey { XizSigningKey(ed: Curve25519.Signing.PrivateKey(), high: try! MLDSA87.PrivateKey()) }
    init(ed: Curve25519.Signing.PrivateKey, high: MLDSA87.PrivateKey) {
        privateKey = ed
        postQuantumKey = nil
        highLevelKey = high
    }

    public init(secretText: String) throws {
        if let line = XizIdentity.keyLine(secretText, prefix: Self.compositeSecretPrefix) {
            guard let raw = Base64URL.decode(String(line.dropFirst(Self.compositeSecretPrefix.count))) else {
                throw XipperError.invalidArgument("not an XIZ signing key")
            }
            guard raw.count == 67, raw[0] == 2, raw[1] == XizComposite.ed25519, raw[34] == XizComposite.mldsa87 else {
                throw XipperError.invalidArgument("a composite signing key this version cannot use: it needs a newer Xipper")
            }
            privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: raw[2..<34])
            postQuantumKey = nil
            highLevelKey = try MLDSA87.PrivateKey(seedRepresentation: raw[35..<67], publicKey: nil)
            return
        }
        if let line = XizIdentity.keyLine(secretText, prefix: Self.pqSecretPrefix) {
            guard let raw = Base64URL.decode(String(line.dropFirst(Self.pqSecretPrefix.count))), raw.count == 64 else {
                throw XipperError.invalidArgument("not an XIZ signing key")
            }
            privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: raw[0..<32])
            postQuantumKey = try MLDSA65.PrivateKey(seedRepresentation: raw[32..<64], publicKey: nil)
            highLevelKey = nil
            return
        }
        guard let line = XizIdentity.keyLine(secretText, prefix: Self.secretPrefix),
              let raw = Base64URL.decode(String(line.dropFirst(Self.secretPrefix.count))), raw.count == 32 else {
            throw XipperError.invalidArgument("not an XIZ signing key")
        }
        privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
        postQuantumKey = nil
        highLevelKey = nil
    }

    /// For people: the key itself (`xizsig1…`, 52 characters), or for a hybrid key, whose text is
    /// 2.6 KB, `xizsigpq1:` and the first 128 bits of its SHA-256.
    public static func displayText(_ key: [UInt8]) -> String {
        if key.count == XizEnclaveSigningKey.recordKeySize { return XizEnclaveSigningKey.displayText(key) }
        if XizComposite.isKey(key) { return compositePublicPrefix + ":" + Xiz.sha256(key).prefix(16).map { String(format: "%02x", $0) }.joined() }
        guard key.count == hybridKeySize else { return publicText(key) }
        return pqPublicPrefix + ":" + Xiz.sha256(key).prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    /// `xizsig1…` for an Ed25519 key, `xizsigpq1…` for a hybrid one.
    public static func publicText(_ key: [UInt8]) -> String {
        if key.count == XizEnclaveSigningKey.recordKeySize { return XizEnclaveSigningKey.publicPrefix + Base64URL.encode(key) }
        if XizComposite.isKey(key) { return compositePublicPrefix + Base64URL.encode(key) }
        return (key.count == hybridKeySize ? pqPublicPrefix : publicPrefix) + Base64URL.encode(key)
    }

    /// The ML-DSA part as a composite component (§26.2): 17 for a high-level key, 16 for a hybrid one,
    /// nil for Ed25519 alone. Used next to a certificate, which then is the classical component.
    var postQuantumComponent: XizComposite.Component? {
        if let h = highLevelKey { return .init(id: XizComposite.mldsa87, key: Array(h.publicKey.rawRepresentation)) }
        if let pq = postQuantumKey { return .init(id: XizComposite.mldsa65, key: Array(pq.publicKey.rawRepresentation)) }
        return nil
    }

    /// The signature of `postQuantumComponent`, with the composite context "XIZ115c" ‖ id.
    func postQuantumComponentSignature(_ message: [UInt8]) throws -> [UInt8] {
        if let h = highLevelKey { return Array(try h.signature(for: message, context: XizComposite.context(XizComposite.mldsa87))) }
        if let pq = postQuantumKey { return Array(try pq.signature(for: message, context: XizComposite.context(XizComposite.mldsa65))) }
        throw XipperError.invalidArgument("not a post-quantum signing key")
    }

    /// The Ed25519 signature, or the hybrid one (Ed25519 ‖ ML-DSA-65 with its context).
    func recordSignature(_ message: [UInt8]) throws -> [UInt8] {
        let ed = Array(try privateKey.signature(for: message))
        if let h = highLevelKey {
            return XizComposite.encodeSignature([ed, Array(try h.signature(for: message, context: XizComposite.context(XizComposite.mldsa87)))])
        }
        guard let pq = postQuantumKey else { return ed }
        return ed + Array(try pq.signature(for: message, context: Self.mldsaContext))
    }

    /// Checks a record signature against a record key (either kind).
    static func verify(recordKey key: [UInt8], signature: [UInt8], message: [UInt8]) -> Bool {
        switch (key.count, signature.count) {
        case (32, 64):
            return (try? Curve25519.Signing.PublicKey(rawRepresentation: key))?.isValidSignature(signature, for: message) ?? false
        case (hybridKeySize, hybridSignatureSize):
            guard let ed = try? Curve25519.Signing.PublicKey(rawRepresentation: key[0..<32]),
                  let pq = try? MLDSA65.PublicKey(rawRepresentation: key[32...]) else { return false }
            // Both halves: the signature holds as long as either algorithm is unbroken.
            return ed.isValidSignature(signature[0..<64], for: message)
                && pq.isValidSignature(signature[64...], for: message, context: mldsaContext)
        default:
            return false
        }
    }

    public var fileText: String {
        let kind = isHighLevel ? "composite Ed25519 + ML-DSA-87, XIZ 1.15" : isPostQuantum ? "hybrid Ed25519 + ML-DSA-65" : "Ed25519"
        return "# XIZ signing key (\(kind)), created \(ISO8601DateFormatter().string(from: Date()))\n# public key: \(publicText)\n\(secretText)\n"
    }
}

/// Who signs the segments an archive gains, and the RFC 3161 authority to time-stamp them (none:
/// Xipper makes no network connection).
public struct XizSigner: Sendable {
    public var key: XizSigningKey
    public var label: String
    public var timestampURL: URL?
    /// Set: segments are signed with this certificate's key (algorithm 2 or 3) instead of `key`.
    public var certificate: XizCertificateSigner?
    /// Set: segments are signed in the Secure Enclave (algorithm 5, §23) instead of with `key`.
    public var enclave: XizEnclaveSigningKey?
    /// HTTP Basic credentials for an authority that wants them (user, password).
    public var timestampCredentials: (user: String, password: String)?
    public init(key: XizSigningKey, label: String, timestampURL: URL? = nil, certificate: XizCertificateSigner? = nil) {
        self.key = key
        self.label = label
        self.timestampURL = timestampURL
        self.certificate = certificate
    }

    /// A signer whose key stays in the Secure Enclave.
    public init(enclave: XizEnclaveSigningKey, label: String, timestampURL: URL? = nil) {
        self.init(key: XizSigningKey(), label: label, timestampURL: timestampURL)
        self.enclave = enclave
    }

    /// The key text to show and to trust: the Ed25519 or hybrid key, the Secure Enclave key; nil for a certificate.
    public var publicText: String? {
        if certificate != nil { return nil }
        if let e = enclave { return e.publicText }
        return key.publicText
    }

    /// The record's algorithm: a certificate next to a post-quantum key (hybrid or high level) signs
    /// as a composite (6, §26.2: the certificate's component and the key's ML-DSA one; its Ed25519 part
    /// is not used), a certificate alone as 2 or 3, a Secure Enclave key as 5 or 6, a key as 1, 4 or 6.
    public var recordAlgorithm: UInt8 {
        if let c = certificate { return key.postQuantumComponent != nil ? 6 : c.algorithm }
        if let e = enclave { return e.recordAlgorithm }
        return key.recordAlgorithm
    }

    /// Post-quantum: every algorithm but 1, 2 and 3.
    public var isPostQuantum: Bool { recordAlgorithm >= 4 }

    /// For a certificate next to a post-quantum key: the composite key field (§26.2), the
    /// certificate's component (2 or 3, its chain as §13.5) then the ML-DSA one; nil otherwise.
    func compositeKeyField() throws -> [UInt8]? {
        guard let c = certificate, let pq = key.postQuantumComponent else { return nil }
        var w = ByteWriter(capacity: 2 + c.chain.reduce(0) { $0 + 4 + $1.count })
        w.u16(UInt16(c.chain.count))
        for d in c.chain { w.u32(UInt32(d.count)); w.append(d) }
        guard w.bytes.count <= XizComposite.maxComponentKey else {
            throw XipperError.invalidArgument("the certificate chain is too long for a composite signature (\(w.bytes.count) bytes)")
        }
        return XizComposite.encodeKey([.init(id: c.algorithm, key: w.bytes), pq])
    }

    /// A signature over any message with the whole key, as a segment record signs (§26.2), for
    /// files beside an archive (xipper-forensic's case log and reports): the key text
    /// (`xizsig1…`, `xizsigpq1…`, `xizsigc1…` or `xizsigse1…`, as `verifyDetached` reads it) and the
    /// signature. Nil for a certificate alone (algorithms 2 and 3: the caller names the certificate).
    public func detachedSignature(_ message: [UInt8]) throws -> (keyText: String, signature: [UInt8])? {
        if let field = try compositeKeyField() {
            return (XizSigningKey.publicText(field), XizComposite.encodeSignature([try sign(message), try key.postQuantumComponentSignature(message)]))
        }
        if certificate != nil { return nil }
        if let e = enclave { return (XizSigningKey.publicText(e.recordKey), try e.recordSignature(message)) }
        return (XizSigningKey.publicText(key.recordKey), try key.recordSignature(message))
    }

    /// Checks a `detachedSignature`: the key text says the algorithm (1, 4, 5 or 6). A composite is
    /// valid only with every component known and valid and one post-quantum (§26.2).
    public static func verifyDetached(keyText: String, message: [UInt8], signature: [UInt8]) -> Bool {
        guard let key = detachedKey(keyText) else { return false }
        if key.count == XizEnclaveSigningKey.recordKeySize { return XizEnclaveSigningKey.verify(recordKey: key, signature: signature, message: message) }
        if XizComposite.isKey(key) { return XizComposite.verify(key: key, signature: signature, message: message).valid }
        return XizSigningKey.verify(recordKey: key, signature: signature, message: message)
    }

    /// The record key behind a key text of `detachedSignature`; nil for any other text.
    public static func detachedKey(_ text: String) -> [UInt8]? {
        let prefixes = [(XizSigningKey.compositePublicPrefix, 6), (XizSigningKey.pqPublicPrefix, 4), (XizEnclaveSigningKey.publicPrefix, 5), (XizSigningKey.publicPrefix, 1)]
        guard let (prefix, alg) = prefixes.first(where: { text.hasPrefix($0.0) }), let key = Base64URL.decode(String(text.dropFirst(prefix.count))) else { return nil }
        switch alg {
        case 1: return key.count == 32 ? key : nil
        case 4: return key.count == XizSigningKey.hybridKeySize ? key : nil
        case 5: return key.count == XizEnclaveSigningKey.recordKeySize ? key : nil
        default: return XizComposite.isKey(key) ? key : nil
        }
    }

    /// The certificate chain inside a composite key text (component 2 or 3), leaf first; nil otherwise.
    public static func detachedChain(_ text: String) -> [[UInt8]]? {
        guard let key = detachedKey(text), XizComposite.isKey(key), let comps = try? XizComposite.parseKey(key),
              let c = comps.first(where: { $0.id == XizComposite.ecdsaX509 || $0.id == XizComposite.rsaX509 }) else { return nil }
        return XizComposite.chain(c.key)
    }

    /// Signs `message` with the certificate's key when there is one, else with the Ed25519 key.
    public func sign(_ message: [UInt8]) throws -> [UInt8] {
        if let c = certificate { return try c.sign(message) }
        if enclave != nil { throw XipperError.unsupported("a Secure Enclave key signs XIZ segments only") }
        return Array(try key.privateKey.signature(for: message))
    }
}

/// Credentials tried when opening XIZ 1.3 archives, besides the password passed to each call:
/// identities (X25519 secret keys) and more passwords (custodians of a threshold group).
public final class XizCredentials: @unchecked Sendable {
    public static let shared = XizCredentials()
    private let lock = NSLock()
    private var _identities: [XizIdentity] = []
    private var _passwords: [String] = []
    private var _factors: [[UInt8]] = []

    public func add(identity: XizIdentity) { lock.withLock { _identities.append(identity) } }
    public func add(password: String) { lock.withLock { _passwords.append(password) } }
    /// A second factor (§24.3) for passwords bound to it.
    public func add(factor: [UInt8]) { lock.withLock { if !_factors.contains(factor) { _factors.append(factor) } } }
    public func removeAll() { lock.withLock { _identities = []; _passwords = []; _factors = [] } }
    /// Whether the factor with this id (hex, `XizFactor.id`) was given.
    public func hasFactor(id: String) -> Bool { lock.withLock { _factors.contains { (try? XizFactor(bytes: $0))?.id == id } } }
    var identities: [XizIdentity] { lock.withLock { _identities } }
    var passwords: [String] { lock.withLock { _passwords } }
    var factors: [[UInt8]] { lock.withLock { _factors } }
}

/// One segment's signature, as `Xipper.xizHistory` reports it.
public struct XizSegmentSignature: Sendable {
    public var segment: Int
    public var signed: Bool
    public var label: String
    public var publicKey: [UInt8]
    public var time: Date?
    /// The signature checks against the segment's content.
    public var valid: Bool
    /// The chain to the previous segment's signature holds (true for the first segment).
    public var chained: Bool
    public var timestamp: XizTimestamp?
    /// Signed Apple Archive: the P-256 key that signed it, PEM, for `aea decrypt -sign-pub`.
    public var aeaPublicKeyPEM: String?
    /// 1 Ed25519, 2 ECDSA P-256 with a certificate, 3 RSA with a certificate, 4 hybrid Ed25519 +
    /// ML-DSA-65 (XIZ 1.12); any other value: an algorithm this reader does not know (not verified).
    public var algorithm: UInt8 = 1
    /// Post-quantum: hybrid Ed25519 + ML-DSA-65 (§22).
    public var isPostQuantum: Bool { algorithm == 4 || algorithm == 5 || (algorithm == 6 && components.contains { $0 >= 16 }) }
    /// A composite signature (algorithm 6, XIZ 1.15): its components, and those this reader does not know.
    public var components: [UInt8] = []
    public var unknownComponents: [UInt8] = []
    /// Signed by a key in a Mac's Secure Enclave (algorithm 5, XIZ 1.13).
    public var isSecureEnclave: Bool { algorithm == 5 }
    /// Signed with an algorithm this reader cannot check (a newer writer).
    public var isUnknownAlgorithm: Bool { signed && (!(1...6).contains(algorithm) || !unknownComponents.isEmpty) }
    /// The signer certificate (algorithms 2 and 3) and its chain, DER.
    public var chain: [[UInt8]] = []
    public var certificate: XizCertificateInfo?
    public var publicKeyText: String {
        if let c = certificate { return "x509:" + c.fingerprint }
        return publicKey.isEmpty ? "" : XizSigningKey.publicText(publicKey)
    }
    /// Short enough to read: a hybrid key as `xizsigpq1:` and its fingerprint.
    public var publicKeyDisplay: String {
        if let c = certificate { return "x509:" + c.fingerprint }
        return publicKey.isEmpty ? "" : XizSigningKey.displayText(publicKey)
    }
}

public struct XizTimestamp: Sendable {
    public var time: Date
    /// The authority's certificate subject.
    public var authority: String
    /// The token's CMS signature verifies and its imprint is this signature's hash.
    public var valid: Bool
    /// The authority's certificate chains to a trusted root of this Mac.
    public var trusted: Bool
    /// The certificate that signed the token (DER): to look the authority up in a trusted list.
    public var certificate: [UInt8] = []
    /// The other certificates carried in the token (issuers), DER.
    public var issuers: [[UInt8]] = []
    /// The imprint's hash algorithm (OID content bytes), and the imprint itself.
    var imprintAlgorithm: [UInt8] = []
    var imprint: [UInt8] = []
}

enum Base64URL {
    static func encode(_ b: [UInt8]) -> String {
        Data(b).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ s: String) -> [UInt8]? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        // Canonical only: one text per key (no '+' or '/', unused trailing bits zero).
        guard let b = Data(base64Encoded: t).map({ Array($0) }), encode(b) == s else { return nil }
        return b
    }
}

// MARK: - Shamir secret sharing over GF(2^8)

enum Shamir {
    private static let tables: (exp: [UInt8], log: [UInt8]) = {
        var exp = [UInt8](repeating: 0, count: 512), log = [UInt8](repeating: 0, count: 256)
        var x: UInt8 = 1
        for i in 0..<255 {
            exp[i] = x
            log[Int(x)] = UInt8(i)
            // x *= 3 in GF(2^8) with x^8 + x^4 + x^3 + x + 1
            let hi = x & 0x80
            var d = x << 1
            if hi != 0 { d ^= 0x1B }
            x = d ^ x
        }
        for i in 255..<512 { exp[i] = exp[i - 255] }
        return (exp, log)
    }()

    static func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        if a == 0 || b == 0 { return 0 }
        return tables.exp[Int(tables.log[Int(a)]) + Int(tables.log[Int(b)])]
    }

    static func div(_ a: UInt8, _ b: UInt8) -> UInt8 {
        precondition(b != 0)
        if a == 0 { return 0 }
        return tables.exp[(Int(tables.log[Int(a)]) + 255 - Int(tables.log[Int(b)])) % 255]
    }

    /// Shares x = 1…n of `secret`, any `k` of which rebuild it.
    static func split(_ secret: [UInt8], k: Int, n: Int) -> [[UInt8]] {
        precondition(k >= 2 && k <= n && n <= 255)
        var shares = [[UInt8]](repeating: [UInt8](repeating: 0, count: secret.count), count: n)
        var coeffs = [UInt8](repeating: 0, count: k - 1)
        for (j, s) in secret.enumerated() {
            arc4random_buf(&coeffs, coeffs.count)
            for x in 1...n {
                // Horner: s + c1·x + c2·x² + …
                var y: UInt8 = 0
                for c in coeffs.reversed() { y = mul(y, UInt8(x)) ^ c }
                y = mul(y, UInt8(x)) ^ s
                shares[x - 1][j] = y
            }
        }
        coeffs.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
        return shares
    }

    /// The secret from shares (x, y): Lagrange interpolation at 0.
    static func combine(_ shares: [(x: UInt8, y: [UInt8])]) -> [UInt8] {
        let len = shares[0].y.count
        var out = [UInt8](repeating: 0, count: len)
        for (i, si) in shares.enumerated() {
            var basis: UInt8 = 1
            for (j, sj) in shares.enumerated() where j != i {
                basis = mul(basis, div(sj.x, sj.x ^ si.x))
            }
            for b in 0..<len { out[b] ^= mul(si.y[b], basis) }
        }
        return out
    }
}

// MARK: - Keys block (1.3)

enum XizAccessKeys {
    enum StanzaType: UInt8 {
        case passwordRecipient = 2, keyRecipient = 3, threshold = 4, share = 5, pqKeyRecipient = 6, pqShare = 7
        case passwordFactor = 8, commitment = 9
        /// XIZ 1.15 (§26.1): a KEM recipient and a KEM custodian's share.
        case kemRecipient = 10, kemShare = 11
    }

    static func factorID(_ factor: [UInt8]) -> [UInt8] { Array(Array(SHA256.hash(data: factor)).prefix(8)) }

    /// KEK of a type 8 stanza: HKDF-SHA-256(Argon2id(password) ‖ factor, salt = archive_id).
    static func factorKEK(_ argon: SymmetricKey, factor: [UInt8], archiveID: [UInt8]) -> SymmetricKey {
        let ikm = argon.withUnsafeBytes { Array($0) } + factor
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: Data(archiveID),
                                      info: Data("xiz/1.14/password+factor".utf8), outputByteCount: 32)
    }

    static func bundle(_ keys: [(UInt16, SymmetricKey)]) -> [UInt8] {
        var w = ByteWriter(capacity: 2 + keys.count * 34)
        w.u16(UInt16(keys.count))
        for (g, k) in keys { w.u16(g); k.withUnsafeBytes { w.append(Array($0)) } }
        return w.bytes
    }

    static func unbundle(_ b: [UInt8]) throws -> [UInt16: SymmetricKey] {
        try b.withUnsafeBytes { raw in
            var r = ByteReader(raw)
            var out: [UInt16: SymmetricKey] = [:]
            for _ in 0..<Int(try r.u16()) {
                let g = try r.u16()
                out[g] = SymmetricKey(data: Array(try r.bytes(32)))
            }
            guard r.remaining == 0 else { throw XipperError.corrupt("XIZ key bundle") }
            return out
        }
    }

    static func label(_ s: String) -> [UInt8] {
        var b = Array(s.utf8.prefix(255))
        while String(bytes: b, encoding: .utf8) == nil { b.removeLast() }  // never cut a character
        return [UInt8(b.count)] + b
    }

    /// A stanza waiting for the superblock its AAD covers: header and KEK are ready.
    struct Pending {
        var type: StanzaType
        var header: [UInt8]
        var kek: SymmetricKey
        var plaintext: [UInt8]
        /// Written as is, not sealed (type 9, the key commitment).
        var raw: [UInt8]? = nil
        var size: Int { raw.map { 1 + 2 + $0.count } ?? 1 + 2 + header.count + 12 + plaintext.count + 16 }
    }

    static func keyID(_ publicKey: [UInt8]) -> [UInt8] { Array(Array(SHA256.hash(data: publicKey)).prefix(8)) }

    /// KEK and header fields for a password (Argon2id), an X25519 public key (to an ephemeral key)
    /// or an X-Wing public key (encapsulation: ciphertext ‖ key id, §17).
    static func credentialKEK(_ c: XizAccess.Credential, kdf: XizKeys.KDF, archiveID: [UInt8] = []) throws -> (header: [UInt8], kek: SymmetricKey) {
        switch c {
        case let .passwordWithFactor(p, factor):
            guard factor.count == 32, archiveID.count == 16 else { throw XipperError.invalidArgument("a password factor is 32 bytes") }
            var salt = [UInt8](repeating: 0, count: 32)
            arc4random_buf(&salt, 32)
            var w = ByteWriter(capacity: 52)
            w.u32(kdf.memoryKiB); w.u32(kdf.iterations); w.u32(kdf.parallelism); w.append(salt); w.append(factorID(factor))
            let argon = try XizKeys.argon2id(p.precomposedStringWithCanonicalMapping, salt: salt, kdf)
            return (w.bytes, factorKEK(argon, factor: factor, archiveID: archiveID))
        case let .publicKey(pub) where XizKEM.isKEMPublicKey(pub):
            // kem u8, ct_length u16, ciphertext, key id (§26.1)
            let r = try XizKEM.encapsulate(pub)
            let id = keyID(pub)
            var w = ByteWriter(capacity: 3 + r.ciphertext.count + 8)
            w.u8(pub[0]); w.u16(UInt16(r.ciphertext.count)); w.append(r.ciphertext); w.append(id)
            return (w.bytes, XizKEM.kek(r.shared, keyID: id, kem: pub[0]))
        case let .publicKey(pub) where pub.count == XizIdentity.xwingPublicKeySize:
            let r = try XWingMLKEM768X25519.PublicKey(rawRepresentation: pub).encapsulate()
            let id = keyID(pub)
            return (Array(r.encapsulated) + id, xwingKEK(r.sharedSecret, keyID: id))
        case let .password(p):
            var salt = [UInt8](repeating: 0, count: 32)
            arc4random_buf(&salt, 32)
            var w = ByteWriter(capacity: 44)
            w.u32(kdf.memoryKiB); w.u32(kdf.iterations); w.u32(kdf.parallelism); w.append(salt)
            return (w.bytes, try XizKeys.argon2id(p.precomposedStringWithCanonicalMapping, salt: salt, kdf))
        case let .publicKey(pub):
            let recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub)
            let eph = Curve25519.KeyAgreement.PrivateKey()
            let ephPub = Array(eph.publicKey.rawRepresentation)
            let kek = try x25519KEK(shared: try eph.sharedSecretFromKeyAgreement(with: recipient), ephemeral: ephPub, recipient: pub)
            return (ephPub + keyID(pub), kek)
        }
    }

    static func x25519KEK(shared: SharedSecret, ephemeral: [UInt8], recipient: [UInt8]) throws -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(ephemeral + recipient),
                                       sharedInfo: Data("xiz/1.3/x25519".utf8), outputByteCount: 32)
    }

    static func xwingKEK(_ shared: SymmetricKey, keyID: [UInt8]) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: shared, salt: Data(keyID), info: Data("xiz/1.7/xwing".utf8), outputByteCount: 32)
    }

    static func isPostQuantum(_ c: XizAccess.Credential) -> Bool {
        if case let .publicKey(pub) = c { pub.count == XizIdentity.xwingPublicKeySize || XizKEM.isKEMPublicKey(pub) } else { false }
    }

    static func isKEM(_ c: XizAccess.Credential) -> Bool {
        if case let .publicKey(pub) = c { XizKEM.isKEMPublicKey(pub) } else { false }
    }

    /// Whether a policy has KEM recipients or custodians (the archive is then XIZ 1.15).
    static func hasKEM(_ a: XizAccess) -> Bool {
        a.recipients.contains { isKEM($0.credential) } || a.thresholds.contains { $0.custodians.contains { isKEM($0.credential) } }
    }

    /// Whether a policy has X-Wing recipients or custodians (the archive is then XIZ 1.7).
    static func hasPostQuantum(_ a: XizAccess) -> Bool {
        a.recipients.contains { isPostQuantum($0.credential) } || a.thresholds.contains { $0.custodians.contains { isPostQuantum($0.credential) } }
    }

    static func thresholdKEK(_ secret: [UInt8], archiveID: [UInt8]) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: Data(archiveID),
                               info: Data("xiz/1.3/threshold".utf8), outputByteCount: 32)
    }

    /// The stanzas of a policy: recipients and thresholds, each with the keys of its groups.
    static func prepare(_ access: XizAccess, groupIDs: [String: UInt16], groupKeys: [UInt16: SymmetricKey],
                        archiveID: [UInt8], kdf: XizKeys.KDF) throws -> [Pending] {
        func keys(_ names: [String]?) throws -> [(UInt16, SymmetricKey)] {
            let ids = try (names ?? Array(groupIDs.keys)).map { n -> UInt16 in
                guard let id = groupIDs[n] else { throw XipperError.invalidArgument("unknown access group \"\(n)\"") }
                return id
            }
            return Set(ids).sorted().map { ($0, groupKeys[$0]!) }
        }
        var out: [Pending] = []
        for r in access.recipients {
            let (header, kek) = try credentialKEK(r.credential, kdf: kdf, archiveID: archiveID)
            let type: StanzaType = switch r.credential {
            case .password: .passwordRecipient
            case .passwordWithFactor: .passwordFactor
            case .publicKey: isKEM(r.credential) ? .kemRecipient : isPostQuantum(r.credential) ? .pqKeyRecipient : .keyRecipient
            }
            out.append(Pending(type: type, header: header + label(r.label), kek: kek, plaintext: bundle(try keys(r.groups))))
        }
        for (tid, t) in access.thresholds.enumerated() {
            let n = t.custodians.count
            guard t.k >= 2, t.k <= n, n <= 255, tid < 256 else {
                throw XipperError.invalidArgument("threshold \"\(t.label)\": need 2 ≤ k ≤ custodians ≤ 255")
            }
            var secret = [UInt8](repeating: 0, count: 32)
            arc4random_buf(&secret, 32)
            out.append(Pending(type: .threshold, header: [UInt8(tid), UInt8(t.k), UInt8(n)] + label(t.label),
                               kek: thresholdKEK(secret, archiveID: archiveID), plaintext: bundle(try keys(t.groups))))
            for (i, (c, share)) in zip(t.custodians, Shamir.split(secret, k: t.k, n: n)).enumerated() {
                if case .passwordWithFactor = c.credential {
                    throw XipperError.invalidArgument("custodian \"\(c.label)\": a password with a factor opens a recipient, not a share")
                }
                let (header, kek) = try credentialKEK(c.credential, kdf: kdf)
                if isKEM(c.credential) {  // type 11 (§26.1)
                    out.append(Pending(type: .kemShare, header: [UInt8(tid), UInt8(i + 1)] + header + label(c.label), kek: kek, plaintext: share))
                    continue
                }
                if isPostQuantum(c.credential) {  // a type of its own: older readers skip it (§17)
                    out.append(Pending(type: .pqShare, header: [UInt8(tid), UInt8(i + 1)] + header + label(c.label), kek: kek, plaintext: share))
                    continue
                }
                let kind: UInt8 = if case .password = c.credential { 1 } else { 2 }
                out.append(Pending(type: .share, header: [UInt8(tid), UInt8(i + 1), kind] + header + label(c.label), kek: kek, plaintext: share))
            }
            secret.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
        }
        guard !out.isEmpty else { throw XipperError.invalidArgument("an access policy needs at least one recipient") }
        // Key commitment of every group key (§24.1).
        out.append(Pending(type: .commitment, header: [], kek: SymmetricKey(size: .bits256), plaintext: [],
                           raw: XizKeys.commitmentStanza(groupKeys.map { ($0.key, $0.value) }, archiveID: archiveID)))
        return out
    }

    static func size(_ stanzas: [Pending]) -> Int { 4 + 2 + stanzas.reduce(0) { $0 + $1.size } + 4 }

    static func seal(_ stanzas: [Pending], superblock: [UInt8]) throws -> [UInt8] {
        var w = ByteWriter(capacity: size(stanzas))
        w.append(Xiz.keysMagic); w.u16(UInt16(stanzas.count))
        for s in stanzas {
            if let raw = s.raw { w.u8(s.type.rawValue); w.u16(UInt16(raw.count)); w.append(raw); continue }
            let aad = Array(superblock[0..<60]) + [s.type.rawValue] + s.header
            let box = try AES.GCM.seal(s.plaintext, using: s.kek, authenticating: Data(aad))
            let body = s.header + Array(box.nonce) + Array(box.ciphertext) + Array(box.tag)
            w.u8(s.type.rawValue); w.u16(UInt16(body.count)); w.append(body)
        }
        w.u32(Xiz.crc32c(w.bytes))
        return w.bytes
    }

    struct Opened {
        var groupKeys: [UInt16: SymmetricKey] = [:]
        /// Stanzas seen (to tell "no credential fits" from "nothing to open").
        var stanzas = 0
        /// Thresholds: label, k, how many shares were opened.
        var thresholds: [(label: String, k: Int, opened: Int)] = []
        /// Labels of password-with-factor stanzas whose factor was not given (§24.3).
        var missingFactors: [String] = []
        /// KEM stanzas of a `kem` this version does not know (§26.1): "needs a newer Xipper".
        var unknownKEMs: Set<UInt8> = []
    }

    /// Opens every stanza the credentials fit and unions the group keys.
    static func open(_ b: [UInt8], superblock: [UInt8], passwords: [String], identities: [XizIdentity], factors: [[UInt8]] = []) throws -> Opened {
        guard b.count >= 10, b.starts(with: Xiz.keysMagic) else { throw XipperError.corrupt("XIZ keys block") }
        let crc = b.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: b.count - 4, as: UInt32.self).littleEndian }
        guard crc == Xiz.crc32c(Array(b[..<(b.count - 4)])) else { throw XipperError.corrupt("XIZ keys block checksum mismatch") }
        var stanzas: [(UInt8, [UInt8])] = []
        try b.withUnsafeBytes { raw in
            var r = ByteReader(UnsafeRawBufferPointer(rebasing: raw[..<(raw.count - 4)]), at: 4)
            for _ in 0..<Int(try r.u16()) {
                let type = try r.u8(), len = Int(try r.u16())
                stanzas.append((type, Array(try r.bytes(len))))
            }
            guard r.remaining == 0 else { throw XipperError.corrupt("XIZ keys block") }
        }
        let prefix = Array(superblock[0..<60])
        var result = Opened()
        var argonCache: [[UInt8]: [[UInt8]: SymmetricKey]] = [:]  // KDF header → password bytes → KEK (bytes: NFC and NFD differ)

        /// Header length of a credential: 44 (password) or 40 (public key); kind 1 or 2.
        func credentialKEKs(_ kind: UInt8, _ body: [UInt8], at p: Int) throws -> (Int, [SymmetricKey]) {
            if kind == 1 {
                guard body.count >= p + 44 else { throw XipperError.corrupt("XIZ stanza") }
                let h = Array(body[p..<(p + 44)])
                let kdf = h.withUnsafeBytes { q in
                    XizKeys.KDF(memoryKiB: q.loadUnaligned(fromByteOffset: 0, as: UInt32.self).littleEndian,
                                iterations: q.loadUnaligned(fromByteOffset: 4, as: UInt32.self).littleEndian,
                                parallelism: q.loadUnaligned(fromByteOffset: 8, as: UInt32.self).littleEndian)
                }
                guard kdf.isAcceptable else { throw XipperError.limitExceeded("XIZ key derivation parameters") }
                var keks: [SymmetricKey] = []
                for pw in passwords.flatMap(XizKeys.passwordForms) {
                    if let k = argonCache[h]?[Array(pw.utf8)] { keks.append(k); continue }
                    let k = try XizKeys.argon2id(pw, salt: Array(h[12..<44]), kdf)
                    argonCache[h, default: [:]][Array(pw.utf8)] = k
                    keks.append(k)
                }
                return (44, keks)
            }
            if kind == 4 {  // KEM (types 10 and 11): kem, ct_length, ciphertext, key id (§26.1)
                guard body.count >= p + 3 else { throw XipperError.corrupt("XIZ stanza") }
                let kem = body[p], n = Int(body[p + 1]) | Int(body[p + 2]) << 8
                guard body.count >= p + 3 + n + 8 else { throw XipperError.corrupt("XIZ stanza") }
                let ct = Array(body[(p + 3)..<(p + 3 + n)]), id = Array(body[(p + 3 + n)..<(p + 3 + n + 8)])
                var keks: [SymmetricKey] = []
                // A known kem with the wrong length: the stanza is refused, not the archive.
                if XizKEM.ciphertextSize(kem) == n {
                    for idn in identities where keyID(idn.publicKey) == id {
                        let shared: SymmetricKey?
                        switch idn.key {
                        case let .kem2(k) where kem == XizKEM.mlkem1024X25519: shared = try? k.decapsulate(ct)
                        case let .kem3(k) where kem == XizKEM.mlkem1024P256: shared = try? k.decapsulate(ct)
                        default: shared = nil
                        }
                        guard let shared else { continue }
                        keks.append(XizKEM.kek(shared, keyID: id, kem: kem))
                    }
                } else if XizKEM.ciphertextSize(kem) == nil {
                    result.unknownKEMs.insert(kem)
                }
                return (3 + n + 8, keks)
            }
            if kind == 3 {  // X-Wing (types 6 and 7): ciphertext ‖ key id
                let n = XizIdentity.xwingCiphertextSize
                guard body.count >= p + n + 8 else { throw XipperError.corrupt("XIZ stanza") }
                let ct = Data(body[p..<(p + n)]), id = Array(body[(p + n)..<(p + n + 8)])
                var keks: [SymmetricKey] = []
                for idn in identities where keyID(idn.publicKey) == id {
                    guard case let .xwing(k) = idn.key, let shared = try? k.decapsulate(ct) else { continue }
                    keks.append(xwingKEK(shared, keyID: id))
                }
                return (n + 8, keks)
            }
            guard kind == 2, body.count >= p + 40 else { throw XipperError.corrupt("XIZ stanza") }
            let eph = Array(body[p..<(p + 32)]), id = Array(body[(p + 32)..<(p + 40)])
            var keks: [SymmetricKey] = []
            for idn in identities where keyID(idn.publicKey) == id {
                guard case let .x25519(k) = idn.key else { continue }
                let shared = try k.sharedSecretFromKeyAgreement(with: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: eph))
                keks.append(try x25519KEK(shared: shared, ephemeral: eph, recipient: idn.publicKey))
            }
            return (40, keks)
        }

        func openBox(_ type: UInt8, _ body: [UInt8], headerEnd: Int, keks: [SymmetricKey]) -> [UInt8]? {
            guard body.count >= headerEnd + 28 else { return nil }
            let aad = prefix + [type] + Array(body[..<headerEnd])
            for kek in keks {
                if let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: body[headerEnd..<(headerEnd + 12)]),
                                                    ciphertext: body[(headerEnd + 12)..<(body.count - 16)], tag: body[(body.count - 16)...]),
                   let plain = try? AES.GCM.open(box, using: kek, authenticating: Data(aad)) {
                    return Array(plain)
                }
            }
            return nil
        }

        func labelEnd(_ body: [UInt8], at p: Int) throws -> Int {
            guard p < body.count, p + 1 + Int(body[p]) <= body.count else { throw XipperError.corrupt("XIZ stanza label") }
            return p + 1 + Int(body[p])
        }

        var commitments: [UInt16: [UInt8]]?
        var shares: [UInt8: [(x: UInt8, y: [UInt8])]] = [:]
        var thresholdStanzas: [(id: UInt8, k: Int, label: String, body: [UInt8], headerEnd: Int)] = []
        for (type, body) in stanzas {
            guard let t = StanzaType(rawValue: type) else { continue }  // unknown types are skipped (§6.2)
            result.stanzas += 1
            switch t {
            case .commitment:
                result.stanzas -= 1
                commitments = try XizKeys.parseCommitments(body)
            case .passwordFactor:
                // Argon2id parameters, salt, factor id, label (§24.3).
                guard body.count >= 52 else { throw XipperError.corrupt("XIZ stanza") }
                let id = Array(body[44..<52])
                let end = try labelEnd(body, at: 52)
                let matching = factors.filter { factorID($0) == id }
                if matching.isEmpty { result.missingFactors.append(String(decoding: body[53..<end], as: UTF8.self)); continue }
                let (_, argons) = try credentialKEKs(1, body, at: 0)
                let keks = argons.flatMap { a in matching.map { factorKEK(a, factor: $0, archiveID: Array(superblock[16..<32])) } }
                if let plain = openBox(type, body, headerEnd: end, keks: keks) {
                    result.groupKeys.merge(try unbundle(plain)) { a, _ in a }
                }
            case .passwordRecipient, .keyRecipient, .pqKeyRecipient, .kemRecipient:
                let (n, keks) = try credentialKEKs(t == .passwordRecipient ? 1 : t == .keyRecipient ? 2 : t == .kemRecipient ? 4 : 3, body, at: 0)
                let end = try labelEnd(body, at: n)
                if let plain = openBox(type, body, headerEnd: end, keks: keks) {
                    result.groupKeys.merge(try unbundle(plain)) { a, _ in a }
                }
            case .threshold:
                guard body.count >= 3 else { throw XipperError.corrupt("XIZ threshold stanza") }
                let end = try labelEnd(body, at: 3)
                thresholdStanzas.append((body[0], Int(body[1]), String(decoding: body[4..<end], as: UTF8.self), body, end))
            case .share, .pqShare, .kemShare:
                guard body.count >= 3 else { throw XipperError.corrupt("XIZ share stanza") }
                // Type 5: threshold id, x, kind (1 or 2), credential; type 7: threshold id, x, X-Wing;
                // type 11: threshold id, x, KEM.
                let at = t == .share ? 3 : 2
                guard t != .share || body[2] == 1 || body[2] == 2 else { throw XipperError.corrupt("XIZ stanza") }
                let (n, keks) = try credentialKEKs(t == .share ? body[2] : t == .kemShare ? 4 : 3, body, at: at)
                let end = try labelEnd(body, at: at + n)
                if let y = openBox(type, body, headerEnd: end, keks: keks), y.count == 32, body[1] != 0,
                   !(shares[body[0]] ?? []).contains(where: { $0.x == body[1] }) {
                    shares[body[0], default: []].append((body[1], y))
                }
            }
        }
        for t in thresholdStanzas {
            let got = shares[t.id] ?? []
            result.thresholds.append((t.label, t.k, got.count))
            guard got.count >= t.k, t.k >= 2 else { continue }
            let secret = Shamir.combine(Array(got.prefix(t.k)))
            let kek = thresholdKEK(secret, archiveID: Array(superblock[16..<32]))
            if let plain = openBox(StanzaType.threshold.rawValue, t.body, headerEnd: t.headerEnd, keks: [kek]) {
                result.groupKeys.merge(try unbundle(plain)) { a, _ in a }
            }
        }
        try XizKeys.checkCommitments(result.groupKeys, stanza: commitments, superblock: superblock)
        return result
    }
}

// MARK: - Directory (1.3)

struct XizDirectory {
    struct GroupCatalog: Equatable {
        var group: UInt16
        var segment: UInt32
        var offset: Int64
        var csize: Int64
        var usize: Int64
        var sha256: [UInt8]
    }

    struct SlotTable: Equatable {
        var segment: UInt32
        var offset: Int64
        var count: UInt32
    }

    static let magic: [UInt8] = Array("XDIR".utf8)
    static let erasableFlag: UInt16 = 1
    /// Version 3 (§20.1): a custody segment, which reuses the previous segment's catalogs and leaves.
    static let custodyFlag: UInt16 = 2
    var version: UInt16 = 2
    /// Version 2: bit 0, erasable (files added later get key slots too).
    var flags: UInt16 = 0
    var groups: [GroupCatalog]
    /// Version 2: every key slot table of the archive (§13.7).
    var slotTables: [SlotTable] = []
    /// Version 2: the leaf table and the Merkle root (§13.6).
    var leafOffset: Int64 = 0
    var leafCount: UInt32 = 0
    var merkleRoot = [UInt8](repeating: 0, count: 32)
    /// Version 3 (§20.1): this segment's forensic block.
    var forensicOffset: Int64 = 0
    var forensicLength: UInt32 = 0
    var forensicSHA256 = [UInt8](repeating: 0, count: 32)
    var signature: [UInt8] = []

    var isCustody: Bool { flags & Self.custodyFlag != 0 }

    /// Everything before `signature_length`: what a segment signature covers.
    var signedPart: [UInt8] {
        var w = ByteWriter(capacity: 64 + groups.count * 62 + slotTables.count * 16)
        w.append(Self.magic); w.u16(version)
        if version >= 2 { w.u16(flags) }
        w.u16(UInt16(groups.count))
        for g in groups {
            w.u16(g.group); w.u32(g.segment); w.u64(UInt64(g.offset)); w.u64(UInt64(g.csize)); w.u64(UInt64(g.usize)); w.append(g.sha256)
        }
        if version >= 2 {
            w.u16(UInt16(slotTables.count))
            for t in slotTables { w.u32(t.segment); w.u64(UInt64(t.offset)); w.u32(t.count) }
            w.u64(UInt64(leafOffset)); w.u32(leafCount); w.append(merkleRoot)
        }
        if version >= 3 { w.u64(UInt64(forensicOffset)); w.u32(forensicLength); w.append(forensicSHA256) }
        return w.bytes
    }

    func encode() -> [UInt8] {
        var w = ByteWriter(capacity: 16 + groups.count * 62 + signature.count)
        w.append(signedPart); w.u32(UInt32(signature.count)); w.append(signature)
        w.u32(Xiz.crc32c(w.bytes))
        return w.bytes
    }

    static func decode(_ b: [UInt8]) throws -> XizDirectory {
        guard b.count >= 16, b.starts(with: magic) else { throw XipperError.corrupt("XIZ directory") }
        let crc = b.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: b.count - 4, as: UInt32.self).littleEndian }
        guard crc == Xiz.crc32c(Array(b[..<(b.count - 4)])) else { throw XipperError.corrupt("XIZ directory checksum mismatch") }
        return try b.withUnsafeBytes { raw in
            var r = ByteReader(UnsafeRawBufferPointer(rebasing: raw[..<(raw.count - 4)]), at: 4)
            let version = try r.u16()
            guard (1...3).contains(version) else { throw XipperError.unsupported("XIZ directory version") }
            let flags = version >= 2 ? try r.u16() : 0
            guard flags & ~(version >= 3 ? Self.erasableFlag | Self.custodyFlag : Self.erasableFlag) == 0 else { throw XipperError.unsupported("XIZ directory flags \(flags)") }
            let n = Int(try r.u16())
            guard n >= 1 else { throw XipperError.corrupt("XIZ directory without groups") }
            var d = XizDirectory(version: version, flags: flags, groups: [])
            for _ in 0..<n {
                let g = GroupCatalog(group: try r.u16(), segment: try r.u32(), offset: Int64(bitPattern: try r.u64()),
                                     csize: Int64(bitPattern: try r.u64()), usize: Int64(bitPattern: try r.u64()), sha256: Array(try r.bytes(32)))
                if let last = d.groups.last, last.group >= g.group { throw XipperError.corrupt("XIZ directory groups out of order") }
                d.groups.append(g)
            }
            guard d.groups[0].group == 0 else { throw XipperError.corrupt("XIZ directory without group 0") }
            if version >= 2 {
                for _ in 0..<Int(try r.u16()) {
                    let t = SlotTable(segment: try r.u32(), offset: Int64(bitPattern: try r.u64()), count: try r.u32())
                    if let last = d.slotTables.last, last.segment >= t.segment { throw XipperError.corrupt("XIZ slot tables out of order") }
                    d.slotTables.append(t)
                }
                d.leafOffset = Int64(bitPattern: try r.u64()); d.leafCount = try r.u32(); d.merkleRoot = Array(try r.bytes(32))
            }
            if version >= 3 {
                d.forensicOffset = Int64(bitPattern: try r.u64()); d.forensicLength = try r.u32(); d.forensicSHA256 = Array(try r.bytes(32))
            }
            let sl = Int(try r.u32())
            d.signature = Array(try r.bytes(sl))
            guard r.remaining == 0 else { throw XipperError.corrupt("XIZ directory trailing data") }
            return d
        }
    }
}

/// Group catalogs (§13.2): associated data of the sealed catalog.
extension XizKeys {
    static func groupCatalogAAD(archiveID: [UInt8], group: UInt16, segment: UInt32, usize: Int64, frameCount: UInt32) -> Data {
        var w = ByteWriter(capacity: 48)
        w.append(Array("XIZ13catalog".utf8)); w.append(archiveID); w.u16(group); w.u32(segment); w.u64(UInt64(usize)); w.u32(frameCount)
        return Data(w.bytes)
    }
}

/// Which group an entry belongs to: the longest prefix equal to its path or to a leading run of its components.
struct XizGroupMap {
    /// (id, name, prefixes); group 0 first, with no prefixes.
    var groups: [(id: UInt16, name: String, prefixes: [String])]

    init(_ access: XizAccess?) throws {
        groups = [(0, XizAccess.defaultGroup, [])]
        var names: Set<String> = [XizAccess.defaultGroup]
        for (i, g) in (access?.groups ?? []).enumerated() {
            guard !g.name.isEmpty, names.insert(g.name).inserted else { throw XipperError.invalidArgument("duplicate or empty group name \"\(g.name)\"") }
            let prefixes = g.prefixes.compactMap { MountedArchive.normalize($0) }
            guard !prefixes.isEmpty else { throw XipperError.invalidArgument("group \"\(g.name)\" has no folders") }
            groups.append((UInt16(i + 1), g.name, prefixes))
        }
    }

    /// The groups an archive already has (id, name, folders).
    init(groups: [(id: UInt16, name: String, prefixes: [String])]) { self.groups = groups }

    var ids: [String: UInt16] { Dictionary(uniqueKeysWithValues: groups.map { ($0.name, $0.id) }) }

    func group(of path: String) -> UInt16 {
        var best: (UInt16, Int) = (0, -1)
        for g in groups {
            for p in g.prefixes where (path == p || path.hasPrefix(p + "/")) && p.count > best.1 { best = (g.id, p.count) }
        }
        return best.0
    }
}

// MARK: - Segment signatures (§13.5)

enum XizSignature {
    struct Record {
        var algorithm: UInt8 = 1
        /// Ed25519 public key (algorithm 1), Ed25519 ‖ ML-DSA-65 (algorithm 4); empty for certificates.
        var publicKey: [UInt8]
        /// DER certificates, signer first (algorithms 2, 3).
        var chain: [[UInt8]] = []
        var label: String
        var time: Int64
        var previous: [UInt8]
        var signature: [UInt8]
        var token: [UInt8]

        /// What the message and the record carry as the key: the public key, or the chain as
        /// u16(count) ‖ (u32(length) ‖ DER)….
        var keyMaterial: [UInt8] {
            guard algorithm == 2 || algorithm == 3 else { return publicKey }
            var w = ByteWriter(capacity: 2 + chain.reduce(0) { $0 + 4 + $1.count })
            w.u16(UInt16(chain.count))
            for c in chain { w.u32(UInt32(c.count)); w.append(c) }
            return w.bytes
        }

        func encode() -> [UInt8] {
            var w = ByteWriter(capacity: 180 + token.count + keyMaterial.count + signature.count)
            w.u8(algorithm); w.append(keyMaterial); w.append(XizAccessKeys.label(label)); w.u64(UInt64(bitPattern: time))
            w.append(previous)
            if algorithm == 2 || algorithm == 3 { w.u16(UInt16(signature.count)) }
            w.append(signature); w.u32(UInt32(token.count)); w.append(token)
            return w.bytes
        }

        static func decode(_ b: [UInt8]) throws -> Record {
            try b.withUnsafeBytes { raw in
                var r = ByteReader(raw)
                let alg = try r.u8()
                var pk: [UInt8] = [], chain: [[UInt8]] = []
                switch alg {
                case 1: pk = Array(try r.bytes(32))
                case 4: pk = Array(try r.bytes(XizSigningKey.hybridKeySize))
                case 5: pk = Array(try r.bytes(XizEnclaveSigningKey.recordKeySize))
                case 6: pk = XizComposite.encodeKey(try XizComposite.readKey(&r))
                case 2, 3:
                    let n = Int(try r.u16())
                    guard n >= 1, n <= 16 else { throw XipperError.corrupt("XIZ signature chain") }
                    for _ in 0..<n {
                        let len = Int(try r.u32())
                        guard len <= 65536 else { throw XipperError.corrupt("XIZ signature certificate") }
                        chain.append(Array(try r.bytes(len)))
                    }
                default: throw XipperError.unsupported("XIZ signature algorithm \(alg)")
                }
                let label = String(decoding: try r.bytes(Int(try r.u8())), as: UTF8.self)
                let time = Int64(bitPattern: try r.u64())
                let prev = Array(try r.bytes(32))
                let sig = alg == 6 ? try XizComposite.readSignature(&r, count: Int(pk[0]))
                    : Array(try r.bytes(alg == 1 ? 64 : alg == 4 ? XizSigningKey.hybridSignatureSize
                                        : alg == 5 ? XizEnclaveSigningKey.signatureSize : Int(try r.u16())))
                let token = Array(try r.bytes(Int(try r.u32())))
                guard r.remaining == 0 else { throw XipperError.corrupt("XIZ signature trailing data") }
                return Record(algorithm: alg, publicKey: pk, chain: chain, label: label, time: time, previous: prev, signature: sig, token: token)
            }
        }

        func verify(_ message: [UInt8]) -> Bool {
            if algorithm == 1 || algorithm == 4 { return XizSigningKey.verify(recordKey: publicKey, signature: signature, message: message) }
            if algorithm == 5 { return XizEnclaveSigningKey.verify(recordKey: publicKey, signature: signature, message: message) }
            if algorithm == 6 { return XizComposite.verify(key: publicKey, signature: signature, message: message).valid }
            return XizCertificateSigner.verify(algorithm: algorithm, chain: chain, message: message, signature: signature)
        }
    }

    static func message(archiveID: [UInt8], segment: UInt32, directory: XizDirectory, previousFooter: UInt64, _ r: Record) -> [UInt8] {
        var w = ByteWriter(capacity: 256)
        w.append(Array("XIZ13sign".utf8)); w.append(archiveID); w.u32(segment)
        w.append(Xiz.sha256(directory.signedPart)); w.u64(previousFooter); w.u64(UInt64(bitPattern: r.time))
        w.append(r.previous); w.u8(r.algorithm); w.append(r.keyMaterial); w.append(XizAccessKeys.label(r.label))
        return w.bytes
    }

    static func chainDigest(_ message: [UInt8], _ signature: [UInt8]) -> [UInt8] { Xiz.sha256(message + signature) }

    /// What the next segment's signature chains to: the chained digest of this segment's
    /// signature, zeros when it is unsigned.
    static func chainDigest(archiveID: [UInt8], segment: UInt32, directory: XizDirectory, previousFooter: UInt64) -> [UInt8] {
        guard !directory.signature.isEmpty, let r = try? Record.decode(directory.signature) else { return [UInt8](repeating: 0, count: 32) }
        return chainDigest(message(archiveID: archiveID, segment: segment, directory: directory, previousFooter: previousFooter, r), r.signature)
    }

    /// Every segment's signature, oldest first, checked: content, chain, time-stamp. Needs no key
    /// to the content (signatures cover the sealed catalogs).
    static func history(_ path: String) throws -> [XizSegmentSignature] {
        let reader = try FileReader(path: path)
        let sbBytes = try reader.read(at: 0, count: Xiz.superblockSize)
        let sb = try Xiz.Superblock.decode(sbBytes)
        guard sb.required.contains(.directory) else { return [] }
        let dataStart = Int64(Xiz.superblockSize) + Int64(sb.keysLength)
        var chain: [(Xiz.Footer, XizDirectory)] = []
        // The last complete footer (an interrupted append leaves bytes after it).
        var at = try XizArchive.lastFooter(reader, dataStart: dataStart).0
        while true {
            let f = try Xiz.Footer.decode(try reader.read(at: at, count: Xiz.footerSize))
            guard f.catalogOffset >= dataStart, f.catalogOffset + f.catalogCSize == at, f.catalogCSize <= Int64(Xiz.maxCatalog) else {
                throw XipperError.corrupt("XIZ segment chain")
            }
            let bytes = try reader.read(at: f.catalogOffset, count: Int(f.catalogCSize))
            guard Xiz.sha256(bytes) == f.catalogSHA256 else { throw XipperError.corrupt("XIZ directory hash mismatch") }
            chain.append((f, try XizDirectory.decode(bytes)))
            guard f.previousFooter != 0, chain.count < 65536 else { break }
            guard Int64(f.previousFooter) < f.catalogOffset else { throw XipperError.corrupt("XIZ segment chain") }
            at = Int64(f.previousFooter)
        }
        chain.reverse()
        var out: [XizSegmentSignature] = []
        var previous = [UInt8](repeating: 0, count: 32)
        for (i, (f, d)) in chain.enumerated() {
            guard !d.signature.isEmpty, let r = try? Record.decode(d.signature) else {
                // A record this reader cannot read (an algorithm it does not know, §13.5): signed,
                // not verified; its successor's chain cannot be checked either.
                var s = XizSegmentSignature(segment: i, signed: !d.signature.isEmpty, label: "", publicKey: [], time: nil, valid: false,
                                            chained: false, timestamp: nil)
                s.algorithm = d.signature.first ?? 0
                out.append(s)
                previous = [UInt8](repeating: 0, count: 32)
                continue
            }
            let m = message(archiveID: sb.archiveID, segment: UInt32(i), directory: d, previousFooter: f.previousFooter, r)
            let valid = r.verify(m)
            let ts = r.token.isEmpty ? nil : try? RFC3161.verify(r.token, imprint: Xiz.sha256(r.signature))
            var s = XizSegmentSignature(segment: i, signed: true, label: r.label, publicKey: r.publicKey,
                                        time: Date(timeIntervalSince1970: Double(r.time)), valid: valid, chained: r.previous == previous,
                                        timestamp: ts)
            s.algorithm = r.algorithm
            if r.algorithm == 6 {
                let v = XizComposite.verify(key: r.publicKey, signature: r.signature, message: m)
                let comps = (try? XizComposite.parseKey(r.publicKey)) ?? []
                s.components = comps.map(\.id)
                s.unknownComponents = v.unknown
                // A certificate component: its chain and certificate, as for algorithms 2 and 3.
                if let c = comps.first(where: { $0.id == XizComposite.ecdsaX509 || $0.id == XizComposite.rsaX509 }),
                   let chain = XizComposite.chain(c.key), let leaf = chain.first {
                    s.chain = chain
                    s.certificate = XizCertificateInfo(leaf, chain: chain, at: ts?.time ?? s.time)
                }
            }
            if r.algorithm == 2 || r.algorithm == 3 {
                s.chain = r.chain
                // Trust and validity at the time-stamp's time when there is one, else at the signer's clock.
                s.certificate = XizCertificateInfo(r.chain[0], chain: r.chain, at: ts?.time ?? s.time)
            }
            out.append(s)
            previous = chainDigest(m, r.signature)
        }
        return out
    }

    /// Signs a segment's directory; time-stamps when the signer names an authority.
    static func sign(_ signer: XizSigner, archiveID: [UInt8], segment: UInt32, directory: XizDirectory, previousFooter: UInt64,
                     previous: [UInt8]) throws -> Record {
        var r = Record(algorithm: signer.key.recordAlgorithm, publicKey: signer.key.recordKey, label: signer.label, time: Int64(Date().timeIntervalSince1970),
                       previous: previous, signature: [], token: [])
        let composite = try signer.compositeKeyField()
        if let field = composite {
            // A certificate and a post-quantum key (§26.2): both sign.
            r.algorithm = 6; r.publicKey = field
        }
        else if let c = signer.certificate { r.algorithm = c.algorithm; r.chain = c.chain; r.publicKey = [] }
        else if let e = signer.enclave { r.algorithm = e.recordAlgorithm; r.publicKey = e.recordKey }
        let m = message(archiveID: archiveID, segment: segment, directory: directory, previousFooter: previousFooter, r)
        if composite != nil {
            r.signature = XizComposite.encodeSignature([try signer.sign(m), try signer.key.postQuantumComponentSignature(m)])
        }
        else if signer.certificate != nil { r.signature = try signer.sign(m) }
        else if let e = signer.enclave { r.signature = try e.recordSignature(m) }
        else { r.signature = try signer.key.recordSignature(m) }
        if let url = signer.timestampURL { r.token = try RFC3161.request(url, imprint: Xiz.sha256(r.signature), credentials: signer.timestampCredentials) }
        return r
    }
}

// MARK: - RFC 3161 time-stamps

enum RFC3161 {
    /// TimeStampReq (with a nonce and certReq), DER. The imprint's length says its hash: 32 bytes
    /// SHA-256, 48 SHA-384, 64 SHA-512 (evidence records renew with a longer hash).
    static func requestDER(imprint: [UInt8], nonce: [UInt8]) -> [UInt8] {
        let arc: UInt = imprint.count == 64 ? 3 : imprint.count == 48 ? 2 : 1
        let algorithm = DER.seq(DER.oid([2, 16, 840, 1, 101, 3, 4, 2, arc]) + [0x05, 0x00])
        let messageImprint = DER.seq(algorithm + DER.tlv(0x04, imprint))
        return DER.seq(DER.integer([1]) + messageImprint + DER.integer(nonce) + [0x01, 0x01, 0xFF])
    }

    /// Asks `url` to time-stamp `imprint`; returns the TimeStampToken (DER).
    static func request(_ url: URL, imprint: [UInt8], credentials: (user: String, password: String)? = nil) throws -> [UInt8] {
        var nonce = [UInt8](repeating: 0, count: 8)
        arc4random_buf(&nonce, 8)
        nonce[0] &= 0x7F
        var req = URLRequest(url: url, timeoutInterval: 20)
        req.httpMethod = "POST"
        req.setValue("application/timestamp-query", forHTTPHeaderField: "Content-Type")
        req.httpBody = Data(requestDER(imprint: imprint, nonce: nonce))
        if let c = credentials {
            // Qualified authorities usually want an account: HTTP Basic, over https only.
            guard url.scheme == "https" else { throw XipperError.invalidArgument("time-stamp credentials need an https address") }
            req.setValue("Basic " + Data("\(c.user):\(c.password)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        }
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var result: Result<Data, Error> = .failure(XipperError.io("time-stamp request", path: url.absoluteString, errno: ETIMEDOUT))
        URLSession.shared.dataTask(with: req) { data, response, error in
            if let error { result = .failure(error) }
            else if let http = response as? HTTPURLResponse, http.statusCode == 401 || http.statusCode == 403 {
                result = .failure(XipperError.io("time-stamp authority refused the credentials (HTTP \(http.statusCode))", path: url.absoluteString, errno: EACCES))
            } else if let http = response as? HTTPURLResponse, http.statusCode != 200 {
                result = .failure(XipperError.io("time-stamp authority answered HTTP \(http.statusCode)", path: url.absoluteString, errno: EPROTO))
            } else { result = .success(data ?? Data()) }
            done.signal()
        }.resume()
        done.wait()
        let token = try tokenFromResponse(Array(try result.get()))
        guard let info = try? verify(token, imprint: imprint), info.valid else {
            throw XipperError.integrity(entry: "time-stamp", detail: "the authority's answer does not verify")
        }
        return token
    }

    /// The TimeStampToken out of a TimeStampResp, after checking its status (granted).
    static func tokenFromResponse(_ der: [UInt8]) throws -> [UInt8] {
        let resp = try DER.children(of: try DER.element(der, at: 0))
        guard resp.count >= 2 else { throw XipperError.integrity(entry: "time-stamp", detail: "no token in the answer") }
        let status = try DER.children(of: resp[0])
        guard let s = status.first, s.tag == 0x02, let v = s.content.last, s.content.count == 1, v <= 1 else {
            throw XipperError.integrity(entry: "time-stamp", detail: "request refused by the authority")
        }
        return resp[1].raw
    }

    /// Verifies a token: CMS signature, imprint, time; whether the authority chains to a trusted root.
    /// The CMS SignedData is checked here (Apple's CMSDecoder does not take a TSTInfo as attached
    /// content): the content's digest must equal the signed `messageDigest` attribute, and the
    /// signature over the signed attributes must verify with the signer certificate's key.
    static func verify(_ token: [UInt8], imprint: [UInt8]) throws -> XizTimestamp {
        func fail(_ m: String) -> XipperError { .integrity(entry: "time-stamp", detail: m) }
        let contentInfo = try DER.children(of: try DER.element(token, at: 0))
        guard contentInfo.count == 2, contentInfo[1].tag == 0xA0 else { throw fail("not a CMS message") }
        let signedData = try DER.children(of: try DER.element(contentInfo[1].content, at: 0))
        guard signedData.count >= 4 else { throw fail("SignedData") }
        let encap = try DER.children(of: signedData[2])
        guard encap.count == 2, encap[1].tag == 0xA0 else { throw fail("no TSTInfo") }
        let eContent = try DER.element(encap[1].content, at: 0).content
        let certs = signedData.first { $0.tag == 0xA0 }.map { try? DER.children(of: $0) } ?? nil
        guard let signerInfos = signedData.last, signerInfos.tag == 0x31,
              let signer = try DER.children(of: signerInfos).first else { throw fail("unsigned") }
        let si = try DER.children(of: signer)
        guard si.count >= 6, let attrsIndex = si.firstIndex(where: { $0.tag == 0xA0 }), attrsIndex + 2 < si.count else {
            throw fail("signer without signed attributes")
        }
        let digestAlg = try DER.children(of: si[attrsIndex - 1]).first?.content ?? []
        let sigAlg = try DER.children(of: si[attrsIndex + 1]).first?.content ?? []
        let signature = si[attrsIndex + 2].content
        // messageDigest (1.2.840.113549.1.9.4) among the signed attributes.
        let messageDigestOID: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04]
        var signedDigest: [UInt8]?
        for attr in try DER.children(of: si[attrsIndex]) {
            let parts = try DER.children(of: attr)
            if parts.count == 2, parts[0].content == messageDigestOID, let v = try DER.children(of: parts[1]).first { signedDigest = v.content }
        }
        let sha256OID: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        let sha384OID: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
        let sha512OID: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]
        let contentDigest: [UInt8]
        let algorithm: SecKeyAlgorithm
        let ecdsa = sigAlg.starts(with: [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03])  // ecdsa-with-SHA*
        switch digestAlg {
        case sha256OID: contentDigest = Array(SHA256.hash(data: eContent))
            algorithm = ecdsa ? .ecdsaSignatureMessageX962SHA256 : .rsaSignatureMessagePKCS1v15SHA256
        case sha384OID: contentDigest = Array(SHA384.hash(data: eContent))
            algorithm = ecdsa ? .ecdsaSignatureMessageX962SHA384 : .rsaSignatureMessagePKCS1v15SHA384
        case sha512OID: contentDigest = Array(SHA512.hash(data: eContent))
            algorithm = ecdsa ? .ecdsaSignatureMessageX962SHA512 : .rsaSignatureMessagePKCS1v15SHA512
        default: throw XipperError.unsupported("time-stamp digest algorithm")
        }
        // The signature covers the signed attributes as a DER SET (tag 0x31 instead of [0]).
        let signedBytes = [UInt8(0x31)] + Array(si[attrsIndex].raw.dropFirst())
        var certificate: SecCertificate?
        var signatureOK = false
        for c in certs ?? [] where c.tag == 0x30 {
            guard let cert = SecCertificateCreateWithData(nil, Data(c.raw) as CFData), let key = SecCertificateCopyKey(cert) else { continue }
            if SecKeyVerifySignature(key, algorithm, Data(signedBytes) as CFData, Data(signature) as CFData, nil) {
                certificate = cert
                signatureOK = true
                break
            }
        }
        let info = try DER.children(of: try DER.element(eContent, at: 0))
        guard info.count >= 5 else { throw fail("TSTInfo") }
        let mi = try DER.children(of: info[2])
        let hashed = mi.count == 2 ? mi[1].content : []
        let imprintAlgorithm = mi.count == 2 ? ((try? DER.children(of: mi[0]))?.first?.content ?? []) : []
        let time = DER.generalizedTime(info[4].content) ?? Date(timeIntervalSince1970: 0)
        var authority = ""
        var trusted = false
        if let certificate {
            authority = (SecCertificateCopySubjectSummary(certificate) as String?) ?? ""
            var trust: SecTrust?
            if SecTrustCreateWithCertificates([certificate] as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess, let trust {
                trusted = SecTrustEvaluateWithError(trust, nil)
            }
        }
        var t = XizTimestamp(time: time, authority: authority,
                             valid: signatureOK && signedDigest == contentDigest && hashed == imprint, trusted: trusted)
        t.imprintAlgorithm = imprintAlgorithm
        t.imprint = hashed
        if let certificate {
            t.certificate = Array(SecCertificateCopyData(certificate) as Data)
            t.issuers = (certs ?? []).filter { $0.tag == 0x30 && $0.raw != t.certificate }.map(\.raw)
        }
        return t
    }
}

/// The few DER pieces RFC 3161 needs.
enum DER {
    struct Element {
        var tag: UInt8
        var content: [UInt8]
        var raw: [UInt8]
    }

    static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var b: [UInt8] = []
        var v = n
        while v > 0 { b.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return [0x80 | UInt8(b.count)] + b
    }

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] { [tag] + length(content.count) + content }
    static func seq(_ content: [UInt8]) -> [UInt8] { tlv(0x30, content) }

    static func integer(_ bytes: [UInt8]) -> [UInt8] {
        var b = Array(bytes.drop { $0 == 0 })
        if b.isEmpty { b = [0] }
        if b[0] & 0x80 != 0 { b.insert(0, at: 0) }
        return tlv(0x02, b)
    }

    static func oid(_ arcs: [UInt]) -> [UInt8] {
        var out: [UInt8] = [UInt8(arcs[0] * 40 + arcs[1])]
        for a in arcs.dropFirst(2) {
            var chunk: [UInt8] = [UInt8(a & 0x7F)]
            var v = a >> 7
            while v > 0 { chunk.insert(UInt8(v & 0x7F) | 0x80, at: 0); v >>= 7 }
            out += chunk
        }
        return tlv(0x06, out)
    }

    static func element(_ b: [UInt8], at p: Int) throws -> Element {
        guard p + 2 <= b.count else { throw XipperError.corrupt("DER") }
        let tag = b[p]
        var i = p + 1
        var len = Int(b[i]); i += 1
        if len & 0x80 != 0 {
            let n = len & 0x7F
            guard n >= 1, n <= 4, i + n <= b.count else { throw XipperError.corrupt("DER length") }
            len = 0
            for _ in 0..<n { len = len << 8 | Int(b[i]); i += 1 }
        }
        guard i + len <= b.count else { throw XipperError.corrupt("DER truncated") }
        return Element(tag: tag, content: Array(b[i..<(i + len)]), raw: Array(b[p..<(i + len)]))
    }

    static func children(of e: Element) throws -> [Element] {
        var out: [Element] = []
        var p = 0
        while p < e.content.count {
            let c = try element(e.content, at: p)
            out.append(c)
            p += c.raw.count
        }
        return out
    }

    static func generalizedTime(_ b: [UInt8]) -> Date? {
        let s = String(decoding: b, as: UTF8.self)
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        for format in ["yyyyMMddHHmmss'Z'", "yyyyMMddHHmmss.SSS'Z'", "yyyyMMddHHmmss.SS'Z'", "yyyyMMddHHmmss.S'Z'"] {
            f.dateFormat = format
            if let d = f.date(from: s) { return d }
        }
        return nil
    }
}
