import CryptoKit
import Security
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
    /// kem 3: ML-KEM-1024 + ECDH P-256, both secret keys in a Mac's Secure Enclave.
    static let mlkem1024P256: UInt8 = 3
    /// ML-KEM-1024 (1568) + X25519 (32), with the `kem` byte in front.
    static let kem2PublicKeySize = 1 + 1568 + 32, kem2CiphertextSize = 1568 + 32
    /// ML-KEM-1024 (1568) + P-256 (X9.63 uncompressed, 65), with the `kem` byte in front.
    static let kem3PublicKeySize = 1 + 1568 + 65, kem3CiphertextSize = 1568 + 65
    static let kem2Label = Array("XIZ115-1024".utf8)
    static let kem3Label = Array("XIZ115-1024-P256".utf8)

    /// The ciphertext length fixed for a `kem`, or nil when this reader does not know it.
    static func ciphertextSize(_ kem: UInt8) -> Int? {
        kem == mlkem1024X25519 ? kem2CiphertextSize : kem == mlkem1024P256 ? kem3CiphertextSize : nil
    }

    static func isKEMPublicKey(_ raw: [UInt8]) -> Bool {
        (raw.count == kem2PublicKeySize && raw[0] == mlkem1024X25519) || (raw.count == kem3PublicKeySize && raw[0] == mlkem1024P256)
    }

    /// Both halves of a KEM public key are well formed (ML-KEM-1024 key, X25519 or P-256 point).
    static func isValidKEMPublicKey(_ raw: [UInt8]) -> Bool {
        guard isKEMPublicKey(raw), (try? MLKEM1024.PublicKey(rawRepresentation: raw[1..<1569])) != nil else { return false }
        return raw[0] == mlkem1024X25519 || (try? P256.KeyAgreement.PublicKey(x963Representation: raw[1569...])) != nil
    }

    /// For people: the kind of a KEM key.
    static func name(_ kem: UInt8) -> String {
        kem == mlkem1024X25519 ? "ML-KEM-1024 + X25519" : kem == mlkem1024P256 ? "ML-KEM-1024 + P-256, Secure Enclave" : "kem \(kem)"
    }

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

    /// kem 3 (§26.1): a key whose two halves were made and stay in this Mac's Secure Enclave,
    /// ML-KEM-1024 and P-256 key agreement. What it keeps are the Secure Enclave's blobs.
    struct Kem3Key: @unchecked Sendable {
        let mlkem: SecureEnclave.MLKEM1024.PrivateKey
        let p256: SecureEnclave.P256.KeyAgreement.PrivateKey

        /// A new key, made inside the Secure Enclave; usable only while the Mac is unlocked.
        static func generate() throws -> Kem3Key {
            guard SecureEnclave.isAvailable else { throw XipperError.unsupported("this Mac has no Secure Enclave") }
            guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil) else {
                throw XipperError.unsupported("Secure Enclave access control")
            }
            return Kem3Key(mlkem: try SecureEnclave.MLKEM1024.PrivateKey(accessControl: ac),
                           p256: try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac))
        }

        /// From the blobs: u16 length (big-endian) ‖ P-256 blob ‖ ML-KEM-1024 blob.
        init(blobs raw: [UInt8]) throws {
            guard raw.count > 2 else { throw XipperError.invalidArgument("not an XIZ Secure Enclave key") }
            let n = Int(raw[0]) << 8 | Int(raw[1])
            guard raw.count > 2 + n else { throw XipperError.invalidArgument("not an XIZ Secure Enclave key") }
            do {
                p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: Data(raw[2..<(2 + n)]))
                mlkem = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: Data(raw[(2 + n)...]))
            } catch {
                throw XipperError.invalidArgument("this Secure Enclave key belongs to another Mac (or was reset)")
            }
        }
        init(mlkem: SecureEnclave.MLKEM1024.PrivateKey, p256: SecureEnclave.P256.KeyAgreement.PrivateKey) {
            self.mlkem = mlkem
            self.p256 = p256
        }

        var blobs: [UInt8] {
            let a = Array(p256.dataRepresentation)
            return [UInt8(a.count >> 8), UInt8(a.count & 0xFF)] + a + Array(mlkem.dataRepresentation)
        }

        /// `kem ‖ pk_M ‖ pk_P` (X9.63 uncompressed).
        var publicKey: [UInt8] {
            [mlkem1024P256] + Array(mlkem.publicKey.rawRepresentation) + Array(p256.publicKey.x963Representation)
        }

        func decapsulate(_ ct: [UInt8]) throws -> SymmetricKey {
            guard ct.count == kem3CiphertextSize, ct[1568] == 0x04 else { throw XipperError.corrupt("XIZ KEM ciphertext") }
            let ssM = try mlkem.decapsulate(Data(ct[0..<1568]))
            let ctP = Array(ct[1568...])
            // An invalid point is refused by CryptoKit; P-256 has no small subgroup.
            let ssP = try p256.sharedSecretFromKeyAgreement(with: try P256.KeyAgreement.PublicKey(x963Representation: ctP))
            return combine(ssM, ssP, ctX: ctP, pkX: Array(p256.publicKey.x963Representation), label: kem3Label)
        }
    }

    /// SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label), "XIZ115-1024" for kem 2, "XIZ115-1024-P256" for
    /// kem 3: ML-KEM is IND-CCA, so only the classical half needs its ciphertext and key bound (the
    /// X-Wing argument).
    static func combine(_ ssM: SymmetricKey, _ ssX: SharedSecret, ctX: [UInt8], pkX: [UInt8], label: [UInt8] = kem2Label) -> SymmetricKey {
        var h = SHA3_256()
        ssM.withUnsafeBytes { h.update(bufferPointer: $0) }
        ssX.withUnsafeBytes { h.update(bufferPointer: $0) }
        h.update(data: ctX)
        h.update(data: pkX)
        h.update(data: label)
        var d = Array(h.finalize())
        defer { d.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        return SymmetricKey(data: d)
    }

    /// Encapsulates to `kem ‖ key`: the ciphertext (`ct_M ‖ ct_X`) and the shared secret.
    static func encapsulate(_ publicKey: [UInt8]) throws -> (ciphertext: [UInt8], shared: SymmetricKey) {
        guard isKEMPublicKey(publicKey) else { throw XipperError.invalidArgument("not a KEM public key") }
        let pkM = try MLKEM1024.PublicKey(rawRepresentation: publicKey[1..<1569])
        if publicKey[0] == mlkem1024P256 {
            // kem 3: ML-KEM-1024 + an ephemeral P-256 key agreement; ct_P is its X9.63 public key.
            let pkP = Array(publicKey[1569...])
            let r = try pkM.encapsulate()
            let eph = P256.KeyAgreement.PrivateKey()
            let ctP = Array(eph.publicKey.x963Representation)
            let ssP = try eph.sharedSecretFromKeyAgreement(with: try P256.KeyAgreement.PublicKey(x963Representation: pkP))
            return (Array(r.encapsulated) + ctP, combine(r.sharedSecret, ssP, ctX: ctP, pkX: pkP, label: kem3Label))
        }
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
