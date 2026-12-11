import CryptoKit
import Foundation
import Security

/// A key to sign XIZ segments that never leaves this Mac's Secure Enclave (XIZ 1.13, §23,
/// algorithm 5): ECDSA P-256 and ML-DSA-65, both made and kept by the Secure Enclave, both signing
/// every segment, like the hybrid key of §22. What the Keychain stores is two blobs only this
/// Mac's Secure Enclave can use: the key cannot be copied, and is lost with the Mac (keep another
/// key, or a certificate, for archives that must outlive it).
public struct XizEnclaveSigningKey: @unchecked Sendable {
    let p256: SecureEnclave.P256.Signing.PrivateKey
    /// Algorithm 5 (§23): ML-DSA-65 next to P-256.
    let mldsa: SecureEnclave.MLDSA65.PrivateKey?
    /// High level, algorithm 6 (§26.2): ML-DSA-87, components 4 (raw P-256) and 17.
    let mldsa87: SecureEnclave.MLDSA87.PrivateKey?

    public static let secretPrefix = "XIZ-SIGNING-KEY-SE-1-", publicPrefix = "xizsigse1"
    /// The high-level key's secret text: the same two blobs, the second one ML-DSA-87's.
    public static let compositeSecretPrefix = "XIZ-SIGNING-KEY-SE-C-1-"
    static let p256KeySize = 65
    static let recordKeySize = p256KeySize + XizSigningKey.mldsaPublicKeySize        // 2017
    static let signatureSize = 64 + XizSigningKey.mldsaSignatureSize                  // 3373
    static let mldsa87SignatureSize = 4627
    /// FIPS 204 context of the ML-DSA half.
    static let mldsaContext = Array("XIZ113enclave".utf8)

    /// This Mac has a Secure Enclave (every Apple silicon Mac).
    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// A new key, made inside the Secure Enclave; usable only while the Mac is unlocked. `highLevel`:
    /// P-256 + ML-DSA-87 as a composite signature (XIZ 1.15), else P-256 + ML-DSA-65 (XIZ 1.13).
    public init(highLevel: Bool = false) throws {
        guard SecureEnclave.isAvailable else { throw XipperError.unsupported("this Mac has no Secure Enclave") }
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil) else {
            throw XipperError.unsupported("Secure Enclave access control")
        }
        p256 = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
        if highLevel {
            mldsa = nil
            mldsa87 = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac)
        } else {
            mldsa = try SecureEnclave.MLDSA65.PrivateKey(accessControl: ac)
            mldsa87 = nil
        }
    }

    public init(secretText: String) throws {
        let high = XizIdentity.keyLine(secretText, prefix: Self.compositeSecretPrefix) != nil
        let prefix = high ? Self.compositeSecretPrefix : Self.secretPrefix
        guard let line = XizIdentity.keyLine(secretText, prefix: prefix),
              let raw = Base64URL.decode(String(line.dropFirst(prefix.count))), raw.count > 2 else {
            throw XipperError.invalidArgument("not an XIZ Secure Enclave signing key")
        }
        let n = Int(raw[0]) << 8 | Int(raw[1])
        guard raw.count > 2 + n else { throw XipperError.invalidArgument("not an XIZ Secure Enclave signing key") }
        do {
            p256 = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: Data(raw[2..<(2 + n)]))
            if high {
                mldsa = nil
                mldsa87 = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: Data(raw[(2 + n)...]))
            } else {
                mldsa = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: Data(raw[(2 + n)...]))
                mldsa87 = nil
            }
        } catch {
            throw XipperError.invalidArgument("this Secure Enclave key belongs to another Mac (or was reset)")
        }
    }

    public static func isSecretText(_ text: String) -> Bool {
        XizIdentity.keyLine(text, prefix: secretPrefix) != nil || XizIdentity.keyLine(text, prefix: compositeSecretPrefix) != nil
    }

    /// P-256 + ML-DSA-87, signing with algorithm 6.
    public var isHighLevel: Bool { mldsa87 != nil }
    var recordAlgorithm: UInt8 { isHighLevel ? 6 : 5 }

    /// Algorithm 5: P-256 public key (X9.63, 65 bytes) ‖ ML-DSA-65 public key (1952 bytes).
    /// Algorithm 6: the composite key field, components 4 and 17.
    public var recordKey: [UInt8] {
        let ec = Array(p256.publicKey.x963Representation)
        if let h = mldsa87 {
            return XizComposite.encodeKey([.init(id: XizComposite.p256Raw, key: ec), .init(id: XizComposite.mldsa87, key: Array(h.publicKey.rawRepresentation))])
        }
        return ec + Array(mldsa!.publicKey.rawRepresentation)
    }
    public var publicText: String { isHighLevel ? XizSigningKey.publicText(recordKey) : Self.publicPrefix + Base64URL.encode(recordKey) }
    /// The blobs the Secure Enclave gave: not the keys, which stay inside it.
    public var secretText: String {
        let a = Array(p256.dataRepresentation)
        let b = mldsa87.map { Array($0.dataRepresentation) } ?? Array(mldsa!.dataRepresentation)
        return (isHighLevel ? Self.compositeSecretPrefix : Self.secretPrefix) + Base64URL.encode([UInt8(a.count >> 8), UInt8(a.count & 0xFF)] + a + b)
    }
    public var fileText: String {
        let kind = isHighLevel ? "P-256 + ML-DSA-87, composite, XIZ 1.15" : "P-256 + ML-DSA-65"
        return "# XIZ signing key in the Secure Enclave (\(kind)): works only on the Mac that made it\n# public key: \(XizSigningKey.displayText(recordKey))\n\(secretText)\n"
    }

    /// Algorithm 5: ECDSA (raw r ‖ s, 64 bytes) ‖ ML-DSA-65 with its context. Algorithm 6: the
    /// composite signature field, ECDSA raw and ML-DSA-87 with the context "XIZ115c" ‖ 17.
    func recordSignature(_ message: [UInt8]) throws -> [UInt8] {
        // Data, not [UInt8]: with byte arrays the Secure Enclave's ML-DSA returns an empty signature
        // (macOS 27 beta); the sizes are checked anyway.
        let ec = Array(try p256.signature(for: Data(message)).rawRepresentation)
        if let h = mldsa87 {
            let pq = Array(try h.signature(for: Data(message), context: Data(XizComposite.context(XizComposite.mldsa87))))
            guard ec.count == 64, pq.count == Self.mldsa87SignatureSize else {
                throw XipperError.codec("Secure Enclave signature of \(ec.count) + \(pq.count) bytes")
            }
            return XizComposite.encodeSignature([ec, pq])
        }
        let pq = Array(try mldsa!.signature(for: Data(message), context: Data(Self.mldsaContext)))
        guard ec.count == 64, pq.count == XizSigningKey.mldsaSignatureSize else {
            throw XipperError.codec("Secure Enclave signature of \(ec.count) + \(pq.count) bytes")
        }
        return ec + pq
    }

    static func verify(recordKey key: [UInt8], signature: [UInt8], message: [UInt8]) -> Bool {
        guard key.count == recordKeySize, signature.count == signatureSize,
              let ec = try? P256.Signing.PublicKey(x963Representation: key[0..<p256KeySize]),
              let ecSig = try? P256.Signing.ECDSASignature(rawRepresentation: signature[0..<64]),
              let pq = try? MLDSA65.PublicKey(rawRepresentation: key[p256KeySize...]) else { return false }
        return ec.isValidSignature(ecSig, for: message) && pq.isValidSignature(signature[64...], for: message, context: mldsaContext)
    }

    /// `xizsigse1:` and the first 128 bits of SHA-256 of the record key, in hex.
    public static func displayText(_ key: [UInt8]) -> String {
        publicPrefix + ":" + Xiz.sha256(key).prefix(16).map { String(format: "%02x", $0) }.joined()
    }
}

extension XizSigner {
    /// A signer from a stored secret: an Ed25519 or hybrid key, or a Secure Enclave key.
    public init(secretText: String, label: String, timestampURL: URL? = nil) throws {
        if XizEnclaveSigningKey.isSecretText(secretText) {
            self.init(enclave: try XizEnclaveSigningKey(secretText: secretText), label: label, timestampURL: timestampURL)
        } else {
            self.init(key: try XizSigningKey(secretText: secretText), label: label, timestampURL: timestampURL)
        }
    }
}
