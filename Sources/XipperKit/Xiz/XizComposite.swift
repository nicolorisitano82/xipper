import CryptoKit
import Foundation

/// Composite segment signatures (XIZ 1.15, algorithm 6, §26.2): one record carries 2–4 components,
/// every one signs the same §13.5 message, and the signature is valid only when all of them are and
/// at least one is post-quantum. The message contains the whole key field, so no component can be
/// removed, added or reordered.
///
///     key        u8 count, count × (component u8, u16 length, key bytes), components strictly ascending
///     signature  count × (u32 length, signature bytes), in the key's order
public enum XizComposite {
    /// Registered components. Classical: 1 Ed25519, 2 ECDSA P-256 + X.509 chain, 3 RSA PKCS#1 v1.5 +
    /// X.509 chain, 4 raw ECDSA P-256 (Secure Enclave). Post-quantum: 16 ML-DSA-65, 17 ML-DSA-87;
    /// 32 and 33 (SLH-DSA) are reserved: this version reports them as unknown.
    public static let ed25519: UInt8 = 1, ecdsaX509: UInt8 = 2, rsaX509: UInt8 = 3, p256Raw: UInt8 = 4
    public static let mldsa65: UInt8 = 16, mldsa87: UInt8 = 17
    static let known: Set<UInt8> = [ed25519, ecdsaX509, rsaX509, p256Raw, mldsa65, mldsa87]
    static let maxComponentKey = 65535, maxComponentSignature = 65536

    public struct Component: Sendable, Equatable {
        public var id: UInt8
        public var key: [UInt8]
        public var isPostQuantum: Bool { id >= 16 }
    }

    /// FIPS 204 context of a post-quantum component: "XIZ115c" ‖ component.
    static func context(_ id: UInt8) -> [UInt8] { Array("XIZ115c".utf8) + [id] }

    static func encodeKey(_ components: [Component]) -> [UInt8] {
        var w = ByteWriter(capacity: 1 + components.reduce(0) { $0 + 3 + $1.key.count })
        w.u8(UInt8(components.count))
        for c in components { w.u8(c.id); w.u16(UInt16(c.key.count)); w.append(c.key) }
        return w.bytes
    }

    /// Reads a key field: 2–4 components in strictly ascending order.
    static func readKey(_ r: inout ByteReader) throws -> [Component] {
        let n = Int(try r.u8())
        guard (2...4).contains(n) else { throw XipperError.corrupt("XIZ composite key: \(n) components") }
        var out: [Component] = []
        for _ in 0..<n {
            let id = try r.u8(), len = Int(try r.u16())
            guard out.last.map({ $0.id < id }) ?? true else { throw XipperError.corrupt("XIZ composite key: components out of order") }
            out.append(Component(id: id, key: Array(try r.bytes(len))))
        }
        return out
    }

    public static func parseKey(_ b: [UInt8]) throws -> [Component] {
        try b.withUnsafeBytes { raw in
            var r = ByteReader(raw)
            let c = try readKey(&r)
            guard r.remaining == 0 else { throw XipperError.corrupt("XIZ composite key: trailing data") }
            return c
        }
    }

    /// Whether `b` is a composite key field (and not one of the fixed-size keys of algorithms 1, 4, 5).
    public static func isKey(_ b: [UInt8]) -> Bool {
        guard b.count != 32, b.count != XizSigningKey.hybridKeySize, b.count != XizEnclaveSigningKey.recordKeySize else { return false }
        return (try? parseKey(b)) != nil
    }

    static func encodeSignature(_ parts: [[UInt8]]) -> [UInt8] {
        var w = ByteWriter(capacity: parts.reduce(0) { $0 + 4 + $1.count })
        for p in parts { w.u32(UInt32(p.count)); w.append(p) }
        return w.bytes
    }

    /// Reads `count` signatures; returns the whole field as written.
    static func readSignature(_ r: inout ByteReader, count: Int) throws -> [UInt8] {
        var parts: [[UInt8]] = []
        for _ in 0..<count {
            let len = Int(try r.u32())
            guard len <= maxComponentSignature else { throw XipperError.corrupt("XIZ composite signature") }
            parts.append(Array(try r.bytes(len)))
        }
        return encodeSignature(parts)
    }

    static func splitSignature(_ b: [UInt8], count: Int) -> [[UInt8]]? {
        b.withUnsafeBytes { raw -> [[UInt8]]? in
            var r = ByteReader(raw)
            var parts: [[UInt8]] = []
            for _ in 0..<count {
                guard let len = try? r.u32(), let p = try? r.bytes(Int(len)) else { return nil }
                parts.append(Array(p))
            }
            return r.remaining == 0 ? parts : nil
        }
    }

    /// The X.509 chain of a component 2 or 3: u16 count, count × (u32 length, DER), as §13.5.
    static func chain(_ key: [UInt8]) -> [[UInt8]]? {
        key.withUnsafeBytes { raw -> [[UInt8]]? in
            var r = ByteReader(raw)
            guard let n = try? r.u16(), (1...16).contains(n) else { return nil }
            var out: [[UInt8]] = []
            for _ in 0..<n {
                guard let len = try? r.u32(), len <= 65536, let c = try? r.bytes(Int(len)) else { return nil }
                out.append(Array(c))
            }
            return r.remaining == 0 ? out : nil
        }
    }

    public struct Verification: Sendable, Equatable {
        public var valid: Bool
        /// Components this version cannot check (the signature is then not verified).
        public var unknown: [UInt8]
        /// Components checked and valid.
        public var verified: [UInt8]
    }

    /// Checks every component against the message.
    static func verify(key: [UInt8], signature: [UInt8], message: [UInt8]) -> Verification {
        guard let comps = try? parseKey(key), let sigs = splitSignature(signature, count: comps.count) else {
            return Verification(valid: false, unknown: [], verified: [])
        }
        var unknown: [UInt8] = [], verified: [UInt8] = [], allValid = true
        for (c, s) in zip(comps, sigs) {
            guard known.contains(c.id) else { unknown.append(c.id); allValid = false; continue }
            if check(c, s, message) { verified.append(c.id) } else { allValid = false }
        }
        // At least one post-quantum component: otherwise algorithm 6 adds nothing to 1–3.
        let valid = allValid && unknown.isEmpty && comps.contains(where: \.isPostQuantum)
        return Verification(valid: valid, unknown: unknown, verified: verified)
    }

    static func check(_ c: Component, _ s: [UInt8], _ m: [UInt8]) -> Bool {
        switch c.id {
        case ed25519:
            guard c.key.count == 32, s.count == 64, let k = try? Curve25519.Signing.PublicKey(rawRepresentation: c.key) else { return false }
            return k.isValidSignature(s, for: m)
        case ecdsaX509, rsaX509:
            guard let chain = chain(c.key) else { return false }
            return XizCertificateSigner.verify(algorithm: c.id, chain: chain, message: m, signature: s)
        case p256Raw:
            guard let k = try? P256.Signing.PublicKey(x963Representation: c.key),
                  let sig = try? P256.Signing.ECDSASignature(rawRepresentation: s) else { return false }
            return k.isValidSignature(sig, for: m)
        case mldsa65:
            guard let k = try? MLDSA65.PublicKey(rawRepresentation: c.key) else { return false }
            return k.isValidSignature(s, for: m, context: context(c.id))
        case mldsa87:
            guard let k = try? MLDSA87.PublicKey(rawRepresentation: c.key) else { return false }
            return k.isValidSignature(s, for: m, context: context(c.id))
        default:
            return false
        }
    }

    /// The Ed25519 component's key, if any: a classical signature under it alone is not a
    /// post-quantum signature of the composite key (§25.2).
    public static func ed25519Half(_ key: [UInt8]) -> [UInt8]? {
        (try? parseKey(key))?.first { $0.id == ed25519 && $0.key.count == 32 }?.key
    }

    public static func componentName(_ id: UInt8) -> String {
        switch id {
        case ed25519: "Ed25519"
        case ecdsaX509: "ECDSA P-256 (X.509)"
        case rsaX509: "RSA (X.509)"
        case p256Raw: "ECDSA P-256"
        case mldsa65: "ML-DSA-65"
        case mldsa87: "ML-DSA-87"
        case 32: "SLH-DSA-SHA2-128s"
        case 33: "SLH-DSA-SHA2-256s"
        default: "component \(id)"
        }
    }
}
