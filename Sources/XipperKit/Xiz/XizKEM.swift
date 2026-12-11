import CryptoKit
import Foundation

/// SHAKE-256 (FIPS 202): CryptoKit has SHA3 but no XOF. Used only to expand a 32-byte KEM seed
/// (XIZ 1.15, §26.1), as X-Wing does; checked against the NIST vectors and X-Wing itself in the tests.
enum Keccak {
    private static let rc: [UInt64] = [
        0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808A, 0x8000_0000_8000_8000,
        0x0000_0000_0000_808B, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
        0x0000_0000_0000_008A, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000A,
        0x0000_0000_8000_808B, 0x8000_0000_0000_008B, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
        0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800A, 0x8000_0000_8000_000A,
        0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
    ]
    private static let rotc = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
    private static let piln = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]

    private static func permute(_ st: inout [UInt64]) {
        var bc = [UInt64](repeating: 0, count: 5)
        for round in 0..<24 {
            for i in 0..<5 { bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20] }
            for i in 0..<5 {
                let t = bc[(i + 4) % 5] ^ (bc[(i + 1) % 5] << 1 | bc[(i + 1) % 5] >> 63)
                for j in stride(from: 0, to: 25, by: 5) { st[j + i] ^= t }
            }
            var t = st[1]
            for i in 0..<24 {
                let j = piln[i], r = UInt64(rotc[i])
                let b = st[j]
                st[j] = t << r | t >> (64 - r)
                t = b
            }
            for j in stride(from: 0, to: 25, by: 5) {
                for i in 0..<5 { bc[i] = st[j + i] }
                for i in 0..<5 { st[j + i] ^= ~bc[(i + 1) % 5] & bc[(i + 2) % 5] }
            }
            st[0] ^= rc[round]
        }
    }

    /// SHAKE-256 of `input`, `count` bytes.
    static func shake256(_ input: [UInt8], count: Int) -> [UInt8] {
        let rate = 136
        var st = [UInt64](repeating: 0, count: 25)
        var msg = input
        // The input is a seed and the state holds it: both are zeroed before returning.
        defer {
            msg.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
            st.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
        }
        msg.append(0x1F)
        while msg.count % rate != 0 { msg.append(0) }
        msg[msg.count - 1] |= 0x80
        for block in stride(from: 0, to: msg.count, by: rate) {
            for i in 0..<(rate / 8) {
                var w: UInt64 = 0
                for b in 0..<8 { w |= UInt64(msg[block + i * 8 + b]) << (8 * UInt64(b)) }
                st[i] ^= w
            }
            permute(&st)
        }
        var out: [UInt8] = []
        out.reserveCapacity(count)
        while true {
            for i in 0..<(rate / 8) {
                for b in 0..<8 {
                    out.append(UInt8(truncatingIfNeeded: st[i] >> (8 * UInt64(b))))
                    if out.count == count { return out }
                }
            }
            permute(&st)
        }
    }
}

/// A generic KEM recipient (XIZ 1.15, stanza types 10 and 11, §26.1). Registered `kem` values:
/// 2 = ML-KEM-1024 + X25519, combined like X-Wing. The public key as stored and compared everywhere
/// is `kem ‖ key`, so its key id (SHA-256, first 8 bytes) never collides across algorithms.
enum XizKEM {
    static let mlkem1024X25519: UInt8 = 2
    /// ML-KEM-1024 (1568) + X25519 (32), with the `kem` byte in front.
    static let kem2PublicKeySize = 1 + 1568 + 32, kem2CiphertextSize = 1568 + 32
    static let kem2Label = Array("XIZ115-1024".utf8)

    /// The ciphertext length fixed for a `kem`, or nil when this reader does not know it.
    static func ciphertextSize(_ kem: UInt8) -> Int? { kem == mlkem1024X25519 ? kem2CiphertextSize : nil }

    static func isKEMPublicKey(_ raw: [UInt8]) -> Bool { raw.count == kem2PublicKeySize && raw[0] == mlkem1024X25519 }

    /// The secret key of kem 2, from its 32-byte seed: SHAKE-256(seed, 96) = d ‖ z ‖ sk_X, as X-Wing.
    struct Kem2Key: @unchecked Sendable {
        let seed: [UInt8]
        let mlkem: MLKEM1024.PrivateKey
        let x25519: Curve25519.KeyAgreement.PrivateKey

        init(seed: [UInt8]) throws {
            guard seed.count == 32 else { throw XipperError.invalidArgument("a KEM seed is 32 bytes") }
            self.seed = seed
            var e = Keccak.shake256(seed, count: 96)
            defer { e.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
            mlkem = try MLKEM1024.PrivateKey(seedRepresentation: e[0..<64], publicKey: nil)
            x25519 = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: e[64..<96])
        }

        static func generate() -> Kem2Key {
            var s = [UInt8](repeating: 0, count: 32)
            arc4random_buf(&s, 32)
            defer { s.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
            return try! Kem2Key(seed: s)
        }

        /// `kem ‖ pk_M ‖ pk_X`.
        var publicKey: [UInt8] {
            [mlkem1024X25519] + Array(mlkem.publicKey.rawRepresentation) + Array(x25519.publicKey.rawRepresentation)
        }

        func decapsulate(_ ct: [UInt8]) throws -> SymmetricKey {
            guard ct.count == kem2CiphertextSize else { throw XipperError.corrupt("XIZ KEM ciphertext") }
            let ssM = try mlkem.decapsulate(ct[0..<1568])
            let ctX = Array(ct[1568...])
            let ssX = try x25519.sharedSecretFromKeyAgreement(with: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ctX))
            return combine(ssM, ssX, ctX: ctX, pkX: Array(x25519.publicKey.rawRepresentation))
        }
    }

    /// SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "XIZ115-1024"): ML-KEM is IND-CCA, so only the
    /// classical half needs its ciphertext and key bound (the X-Wing argument).
    static func combine(_ ssM: SymmetricKey, _ ssX: SharedSecret, ctX: [UInt8], pkX: [UInt8]) -> SymmetricKey {
        var h = SHA3_256()
        ssM.withUnsafeBytes { h.update(bufferPointer: $0) }
        ssX.withUnsafeBytes { h.update(bufferPointer: $0) }
        h.update(data: ctX)
        h.update(data: pkX)
        h.update(data: kem2Label)
        var d = Array(h.finalize())
        defer { d.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        return SymmetricKey(data: d)
    }

    /// Encapsulates to `kem ‖ key`: the ciphertext (`ct_M ‖ ct_X`) and the shared secret.
    static func encapsulate(_ publicKey: [UInt8]) throws -> (ciphertext: [UInt8], shared: SymmetricKey) {
        guard isKEMPublicKey(publicKey) else { throw XipperError.invalidArgument("not a KEM public key") }
        let pkM = try MLKEM1024.PublicKey(rawRepresentation: publicKey[1..<1569])
        let pkX = Array(publicKey[1569...])
        let r = try pkM.encapsulate()
        let eph = Curve25519.KeyAgreement.PrivateKey()
        let ctX = Array(eph.publicKey.rawRepresentation)
        let ssX = try eph.sharedSecretFromKeyAgreement(with: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pkX))
        return (Array(r.encapsulated) + ctX, combine(r.sharedSecret, ssX, ctX: ctX, pkX: pkX))
    }

    /// KEK of a type 10 or 11 stanza: HKDF-SHA-256(ss, salt = key id, info "xiz/1.15/kem" ‖ kem).
    static func kek(_ shared: SymmetricKey, keyID: [UInt8], kem: UInt8) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: shared, salt: Data(keyID), info: Data(Array("xiz/1.15/kem".utf8) + [kem]), outputByteCount: 32)
    }
}
