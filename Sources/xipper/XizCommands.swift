// XIZ 1.3 on the command line: identities and signing keys, access policies, signed history.
import Darwin
import Foundation
import XipperKit

let xizUsage = """
  keygen  [--signing] [--pq [--level 5] | --secure-enclave [--level 5]] -o FILE | --keychain NAME
                                  new XIZ identity (X25519, to receive archives; --pq: X-Wing,
                                  ML-KEM-768 + X25519, post-quantum, XIZ 1.7) or signing key
                                  (--signing: Ed25519; with --pq hybrid Ed25519 + ML-DSA-65,
                                  post-quantum, XIZ 1.12, read by Xipper 3.2+). --pq --level 5: the
                                  high level, XIZ 1.15, read by Xipper 3.7+ (ML-KEM-1024 + X25519,
                                  xizkem1…; signing: Ed25519 + ML-DSA-87, xizsigc1…): the secret goes to
                                  FILE (mode 600) or to the login Keychain under NAME (shared with
                                  the app); prints the public key. --signing --secure-enclave: a key
                                  made and kept in this Mac's Secure Enclave (P-256 + ML-DSA-65,
                                  XIZ 1.13, read by Xipper 3.3+; with --level 5 P-256 + ML-DSA-87,
                                  XIZ 1.15, read by Xipper 3.7+): it cannot be copied and is lost
                                  with the Mac. --secure-enclave without --signing: an identity in
                                  the Secure Enclave (ML-KEM-1024 + P-256, kem 3, XIZ 1.15, xizkem1…):
                                  anyone can send to it, only this Mac opens
  info    [--json] <archive.xiz>  who can open it (recipients, custodians, key files), password
                                  parameters, signatures and the post-quantum status: "complete"
                                  (every path a password or a post-quantum key), "partial" or "classical" (X25519
                                  paths a quantum computer opens, listed); no password needed
  history <archive.xiz|.aar>      signed changes of an XIZ archive: signer, time, checks, time-stamp;
                                  for a signed Apple Archive, --aea-pem FILE writes the key for `aea -sign-pub`
  erase   [options] <archive.xiz> <path>...
                                  erase files of an archive created with "erasable": their keys are
                                  destroyed in place, so their content is unreadable in every segment
                                  (copies made earlier keep it)
  prove   [options] <archive.xiz> <path> -o PROOF.json
                                  a proof that this file is in the (signed) archive, for anyone
  verify-proof <PROOF.json> <file>
                                  checks a proof against the file: no archive, no password needed

XIZ access and signatures (create, edit, and everything that opens an archive):
      --access POLICY.json   create: access groups, recipients, custodians (docs/XIZ_SPEC.md §13);
                             warns about X25519 keys (not post-quantum)
      --require-pq           create: refuse X25519 recipients and custodians (post-quantum only)
      --identity FILE        an XIZ identity to open archives with (repeatable); keychain:NAME takes
                             it from the Keychain, keychain:* takes all of them
      --certificate NAME     sign with this certificate (Keychain or smart card, see `sig certificates`);
                             with --sign and a post-quantum key both sign, as a composite signature
                             (XIZ 1.15, read by Xipper 3.7+)
      --sign FILE            sign the archive (create) or the change (edit) with this signing key
                             (keychain:NAME: from the Keychain); also for aar: a signed, not encrypted
                             Apple Archive (AEA, ECDSA P-256 key derived from this one)
      --signer NAME          the signer's name shown in the history (default: the user's name)
      --timestamp URL        RFC 3161 time-stamp authority for the signature (network: opt-in)
      --password-stdin       the first line is the password; further lines are more passwords
                             (custodians of a k-of-n group each give theirs)
"""

/// Every value of a repeatable option, in order.
@MainActor func allValues(_ name: String) -> [String] {
    var out: [String] = []
    var k = 0
    while k < args.count {
        if args[k] == name, k + 1 < args.count { out.append(args[k + 1]); k += 2 } else { k += 1 }
    }
    return out
}

/// Loads the `--identity` files into the credentials XIZ tries.
@MainActor func loadXizIdentities() {
    for path in allValues("--factor") {
        do { XizCredentials.shared.add(factor: try XizFactor(contentsOf: URL(fileURLWithPath: path)).bytes) } catch { fail("\(path): \(error)") }
    }
    for path in allValues("--identity") {
        if path.hasPrefix("keychain:") {
            let name = String(path.dropFirst("keychain:".count))
            let names = name == "*" ? XizKeychain.list(.identity).map(\.name) : [name]
            for n in names {
                guard let text = XizKeychain.secret(.identity, name: n) else { fail("no identity \"\(n)\" in the Keychain") }
                do { XizCredentials.shared.add(identity: try XizIdentity(secretText: text)) } catch { fail("\(n): \(error)") }
            }
            continue
        }
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { fail("cannot read identity \(path)") }
        do { XizCredentials.shared.add(identity: try XizIdentity(secretText: text)) } catch { fail("\(path): \(error)") }
    }
}

@MainActor func xizSigner() -> XizSigner? {
    // A certificate (Keychain, smart card) signs alone (algorithm 2 or 3) or, with --sign and a
    // post-quantum key, together with it as a composite signature (XIZ 1.15, §26.2).
    var certificate: XizCertificateSigner?
    if let name = value("--certificate") {
        guard let id = XizCertificateSigner.identity(named: name) else { fail("no signing certificate \"\(name)\" (see: xipper sig certificates)") }
        do { certificate = try XizCertificateSigner(identity: id) } catch { fail("\(name): \(error)") }
    }
    guard let path = value("--sign") else {
        if let certificate {
            var url: URL?
            if let t = value("--timestamp") {
                guard let u = URL(string: t), u.scheme == "https" || u.scheme == "http" else { fail("invalid time-stamp URL \(t)", code: 2) }
                url = u
            }
            return XizSigner(key: XizSigningKey(), label: value("--signer") ?? certificate.subject, timestampURL: url, certificate: certificate)
        }
        if value("--timestamp") != nil { fail("--timestamp needs --sign or --certificate", code: 2) }
        return nil
    }
    let text: String
    if path.hasPrefix("keychain:") {
        guard let t = XizKeychain.secret(.signing, name: String(path.dropFirst("keychain:".count))) else { fail("no signing key \"\(path.dropFirst(9))\" in the Keychain") }
        text = t
    } else {
        guard let t = try? String(contentsOfFile: path, encoding: .utf8) else { fail("cannot read signing key \(path)") }
        text = t
    }
    var url: URL?
    if let t = value("--timestamp") {
        guard let u = URL(string: t), u.scheme == "https" || u.scheme == "http" else { fail("invalid time-stamp URL \(t)", code: 2) }
        url = u
    }
    guard let certificate else {
        do { return try XizSigner(secretText: text, label: value("--signer") ?? NSFullUserName(), timestampURL: url) } catch { fail("\(path): \(error)") }
    }
    let key: XizSigningKey
    do { key = try XizSigningKey(secretText: text) } catch { fail("\(path): with --certificate, --sign takes a post-quantum key (not a Secure Enclave one): \(error)") }
    guard key.isPostQuantum || key.isHighLevel else { fail("with --certificate, --sign takes a post-quantum key (xizsigpq1 or xizsigc1): an Ed25519 key adds nothing", code: 2) }
    return XizSigner(key: key, label: value("--signer") ?? certificate.subject, timestampURL: url, certificate: certificate)
}

/// An access policy from JSON. Passwords never sit in the file: `password_env` names an
/// environment variable, `password_prompt` asks on the terminal.
///
///     { "groups": [ { "name": "referti", "folders": ["caso/referti"] } ],
///       "recipients": [ { "label": "Laboratorio", "password_prompt": true },
///                       { "label": "Clinico", "password_env": "CLIN_PW", "groups": ["referti"] },
///                       { "label": "Ricerca", "public_key": "xizpk1…", "groups": [""] } ],
///       "thresholds": [ { "label": "Dati grezzi", "k": 2, "groups": ["grezzi"],
///                         "custodians": [ { "label": "DPO", "password_prompt": true }, … ] } ] }
@MainActor func loadAccessPolicy(_ path: String) -> XizAccess {
    guard let data = FileManager.default.contents(atPath: path),
          let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { fail("cannot read access policy \(path)") }
    func credential(_ o: [String: Any], _ label: String) -> XizAccess.Credential {
        if let k = o["public_key"] as? String {
            do { return .publicKey(try XizIdentity.publicKey(fromText: k)) } catch { fail("\(label): \(error)") }
        }
        if let env = o["password_env"] as? String {
            guard let pw = ProcessInfo.processInfo.environment[env], !pw.isEmpty else { fail("\(label): $\(env) is not set") }
            return .password(pw)
        }
        if o["password_prompt"] as? Bool == true {
            var buf = [CChar](repeating: 0, count: 1024)
            guard readpassphrase("Password for \(label): ", &buf, buf.count, RPP_ECHO_OFF | RPP_REQUIRE_TTY) != nil else { fail("cannot read password") }
            defer { memset_s(&buf, buf.count, 0, buf.count) }
            let pw = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if pw.isEmpty { fail("\(label): empty password") }
            return .password(pw)
        }
        if o["password"] != nil { fail("\(label): passwords cannot be written in the policy (use password_env or password_prompt)") }
        fail("\(label): needs public_key, password_env or password_prompt")
    }
    func recipient(_ o: [String: Any]) -> XizAccess.Recipient {
        let label = o["label"] as? String ?? ""
        return XizAccess.Recipient(label: label, credential: credential(o, label.isEmpty ? "recipient" : label), groups: o["groups"] as? [String])
    }
    var access = XizAccess()
    for g in root["groups"] as? [[String: Any]] ?? [] {
        access.groups.append(XizAccess.Group(name: g["name"] as? String ?? "", prefixes: g["folders"] as? [String] ?? []))
    }
    access.recipients = (root["recipients"] as? [[String: Any]] ?? []).map(recipient)
    access.erasable = root["erasable"] as? Bool ?? false
    for t in root["thresholds"] as? [[String: Any]] ?? [] {
        access.thresholds.append(XizAccess.Threshold(label: t["label"] as? String ?? "", k: t["k"] as? Int ?? 0,
                                                     custodians: (t["custodians"] as? [[String: Any]] ?? []).map(recipient),
                                                     groups: t["groups"] as? [String]))
    }
    return access
}

@MainActor func runKeygen() -> Never {
    let level = value("--level") ?? "3"
    guard level == "3" || level == "5" else { fail("keygen --level is 3 (default) or 5", code: 2) }
    let high = level == "5"
    if high && !flag("--pq") && !flag("--secure-enclave") { fail("--level 5 is for post-quantum keys: add --pq", code: 2) }
    if flag("--secure-enclave") {
        guard !flag("--pq") else { fail("--secure-enclave keys are always post-quantum: drop --pq", code: 2) }
        if let name = value("--keychain") {
            do {
                print(flag("--signing") ? try XizKeychain.generateEnclaveSigningKey(name: name, highLevel: high)
                                        : try XizKeychain.generateEnclaveIdentity(name: name))
                exit(0)
            } catch { fail("\(error)") }
        }
    }
    if let name = value("--keychain") {
        do {
            print(try XizKeychain.generate(flag("--signing") ? .signing : .identity, name: name, postQuantum: flag("--pq"), highLevel: high))
            exit(0)
        } catch {
            fail("\(error)")
        }
    }
    guard let out = value("-o", "--output") else { fail("keygen needs -o FILE or --keychain NAME", code: 2) }
    if FileManager.default.fileExists(atPath: out) { fail("\(out) already exists") }
    let signing = flag("--signing")
    if flag("--secure-enclave") {
        do {
            let (t, publicText): (String, String)
            if signing {
                let k = try XizEnclaveSigningKey(highLevel: high)
                (t, publicText) = (k.fileText, k.publicText)
            } else {
                let k = try XizIdentity.secureEnclave()
                (t, publicText) = (k.fileText, k.publicText)
            }
            let fd = open(out, O_WRONLY | O_CREAT | O_EXCL, 0o600)
            guard fd >= 0 else { fail("cannot create \(out)") }
            let ok = t.utf8CString.withUnsafeBufferPointer { write(fd, $0.baseAddress, $0.count - 1) == $0.count - 1 }
            close(fd)
            guard ok else { fail("cannot write \(out)") }
            print(publicText)
            exit(0)
        } catch { fail("\(error)") }
    }
    let (text, publicText) = signing ? { let k = high ? XizSigningKey.highLevel() : XizSigningKey(postQuantum: flag("--pq")); return (k.fileText, k.publicText) }()
                                     : { let k = high ? XizIdentity.highLevel() : XizIdentity(postQuantum: flag("--pq")); return (k.fileText, k.publicText) }()
    let fd = open(out, O_WRONLY | O_CREAT | O_EXCL, 0o600)
    guard fd >= 0 else { fail("cannot create \(out)") }
    let ok = text.utf8CString.withUnsafeBufferPointer { write(fd, $0.baseAddress, $0.count - 1) == $0.count - 1 }
    close(fd)
    guard ok else { fail("cannot write \(out)") }
    print(publicText)
    exit(0)
}

@MainActor func runErase() -> Never {
    guard positional.count >= 2 else { fail("erase needs an archive and at least one path", code: 2) }
    let pw = readPassword(confirm: false)
    var o = CreateOptions()
    o.xizSigner = xizSigner()
    do {
        let n = try Xipper.xizErase(URL(fileURLWithPath: positional[0]), paths: Array(positional.dropFirst()), password: pw, options: o)
        print("\(n) file(s) erased")
        exit(0)
    } catch {
        fail("\(error)")
    }
}

@MainActor func runProve() -> Never {
    guard positional.count == 2, let out = value("-o", "--output") else { fail("prove needs an archive, a path and -o FILE", code: 2) }
    let pw = readPassword(confirm: false)
    do {
        let proof = try Xipper.xizProof(URL(fileURLWithPath: positional[0]), path: positional[1], password: pw)
        try proof.write(to: URL(fileURLWithPath: out), options: .withoutOverwriting)
        print("wrote \(out)")
        exit(0)
    } catch {
        fail("\(error)")
    }
}

@MainActor func runVerifyProof() -> Never {
    guard positional.count == 2 else { fail("verify-proof needs a proof and the file", code: 2) }
    do {
        let proof = try Data(contentsOf: URL(fileURLWithPath: positional[0]))
        let r = try Xipper.xizVerifyProof(proof, file: URL(fileURLWithPath: positional[1]))
        let df = ISO8601DateFormatter()
        print("\(r.path) (\(r.size) bytes), archive \(r.archiveID), change #\(r.segment)")
        print("  content: \(r.contentMatches ? "matches" : "DIFFERENT")")
        print("  in the archive: \(r.inTree ? "yes" : "NO")")
        if r.signed {
            print("  signed by \(r.signerLabel.isEmpty ? "?" : r.signerLabel) on \(r.signedAt.map(df.string) ?? "?") (\(r.signerKey))")
        } else {
            print("  NOT signed: the proof shows consistency, nobody vouches for it")
        }
        if let ts = r.timestamp {
            print("  time-stamp \(df.string(from: ts.time)) by \(ts.authority)\(ts.valid ? (ts.trusted ? "" : " (authority not trusted by this Mac)") : " INVALID")")
        }
        print(r.valid ? "VALID" : "NOT VALID")
        exit(r.valid ? 0 : 3)
    } catch {
        fail("\(error)")
    }
}

@MainActor func runHistory() -> Never {
    guard positional.count == 1 else { fail("history needs one XIZ archive or Apple Archive", code: 2) }
    do {
        let h = try Xipper.xizHistory(URL(fileURLWithPath: positional[0]))
        if h.isEmpty { print("not a signed archive (XIZ 1.3 or Apple Archive)"); exit(0) }
        if let pem = h.first?.aeaPublicKeyPEM, let out = value("--aea-pem") {
            do { try pem.write(toFile: out, atomically: true, encoding: .utf8) } catch { fail("cannot write \(out)") }
        }
        let df = ISO8601DateFormatter()
        let downgraded = Set((try? Xipper.xizInfo(URL(fileURLWithPath: positional[0]),
                                                  knownSigningKeys: XizKeychain.list(.signing).map(\.publicKey)))?.postQuantum.downgradedSignatures ?? [])
        var bad = false
        for s in h {
            guard s.signed else { print("#\(s.segment)  unsigned"); continue }
            let check = s.isUnknownAlgorithm ? "NOT VERIFIED" : s.valid ? (s.chained ? "OK" : "OK, chain broken") : "INVALID"
            if !s.valid || !s.chained { bad = true }
            var line = "#\(s.segment)  \(check)  \(s.label.isEmpty ? "?" : s.label)  \(s.time.map(df.string) ?? "")  \(s.publicKeyDisplay)"
            if s.isSecureEnclave { line += "  (Secure Enclave: P-256 + ML-DSA-65)" }
            else if s.algorithm == 6 { line += "  (" + s.components.map(XizComposite.componentName).joined(separator: " + ") + ")" }
            else if s.isPostQuantum { line += "  (Ed25519 + ML-DSA-65)" }
            if s.isUnknownAlgorithm {
                line += s.unknownComponents.isEmpty ? "  (algorithm \(s.algorithm), unknown to this version: not verified)"
                    : "  (components \(s.unknownComponents.map(String.init).joined(separator: ", ")) unknown to this version: not verified)"
            }
            if downgraded.contains(s.segment) {
                line += "\n      WARNING: Ed25519 only, with the classical half of a hybrid key: not a post-quantum signature of that key"
            }
            if let ts = s.timestamp {
                line += "\n      time-stamp \(df.string(from: ts.time)) by \(ts.authority.isEmpty ? "?" : ts.authority)"
                    + (ts.valid ? (ts.trusted ? "" : " (authority not trusted by this Mac)") : " INVALID")
                if !ts.valid { bad = true }
            }
            print(line)
        }
        exit(bad ? 3 : 0)
    } catch {
        fail("\(error)")
    }
}

@MainActor func runInfo() -> Never {
    guard positional.count == 1 else { fail("info needs one XIZ archive", code: 2) }
    let url = URL(fileURLWithPath: positional[0])
    let known = XizKeychain.list(.signing).map(\.publicKey)
    let info: XizArchiveInfo
    do { info = try Xipper.xizInfo(url, knownSigningKeys: known) } catch { fail("\(error)") }
    let pq = info.postQuantum
    func kind(_ r: XizRecipientInfo) -> String {
        switch r.kind {
        case .password: "password"
        case .passwordWithFactor: "password + key file"
        case .publicKey: r.kem == 2 ? "ML-KEM-1024 + X25519 key (post-quantum, high)"
            : r.kem == 3 ? "ML-KEM-1024 + P-256 key in a Mac's Secure Enclave (post-quantum, high)"
            : r.kem != nil ? "KEM \(r.kem!) key (unknown to this version)"
            : r.quantumSafe ? "X-Wing key (post-quantum)" : "X25519 key"
        case let .threshold(k, n): "\(k) of \(n) custodians"
        case .custodian: r.quantumSafe ? "custodian" : "custodian, X25519 key"
        }
    }
    if flag("--json") {
        func rec(_ r: XizRecipientInfo) -> [String: Any] {
            var d: [String: Any] = ["label": r.label, "kind": kind(r), "post_quantum": r.quantumSafe]
            if case let .custodian(t, _) = r.kind { d["group"] = t }
            return d
        }
        let json: [String: Any] = [
            "encrypted": info.encrypted, "xiz_1_3": info.hasDirectory, "erasable": info.erasable, "provable": info.provable, "signed": info.signed,
            "recipients": info.recipients.map(rec),
            "post_quantum": ["encryption": pq.encryption.rawValue, "exposed": pq.exposed.map(rec),
                             "signatures": ["post_quantum": pq.postQuantumSignatures, "classical": pq.classicalSignatures,
                                            "ed25519_half_of_hybrid": pq.downgradedSignatures]],
        ]
        let data = try! JSONSerialization.data(withJSONObject: json, options: [.prettyPrinted, .sortedKeys])
        print(String(decoding: data, as: UTF8.self))
        exit(0)
    }
    print("encrypted: \(info.encrypted ? "yes" : "no")\(info.erasable ? ", erasable" : "")\(info.provable ? ", provable" : "")")
    for r in info.recipients {
        let indent = { if case .custodian = r.kind { "    " } else { "  " } }()
        print("\(indent)\(r.label.isEmpty ? "(no label)" : r.label): \(kind(r))")
    }
    if let w = info.weakKDF { print("password parameters: weak (Argon2id \(w.memoryKiB / 1024) MiB, \(w.iterations) passes)") }
    switch pq.encryption {
    case .none: print("post-quantum: not encrypted")
    case .complete: print("post-quantum: complete (every path is a password or a post-quantum key)")
    case .partial, .classical:
        print("post-quantum: \(pq.encryption.rawValue) — a quantum computer opens what these reach:")
        for r in pq.exposed { print("  \(r.label.isEmpty ? "(no label)" : r.label): \(kind(r))") }
    }
    if info.signed {
        let c = pq.classicalSignatures.map { "#\($0)" }.joined(separator: " ")
        print("signatures: \(pq.postQuantumSignatures.count) post-quantum, \(pq.classicalSignatures.count) classical\(c.isEmpty ? "" : " (\(c))")")
        for s in pq.downgradedSignatures {
            print("  #\(s): Ed25519 only, with the classical half of a hybrid key: not a post-quantum signature of that key")
        }
    }
    exit(0)
}
