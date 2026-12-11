import Foundation
import Testing
@testable import XipperKit

/// `xipper` and post-quantum (STUDIO_XIZ_POSTQUANTUM phase 0): the X25519 warning, `--require-pq`,
/// `xipper info` and its JSON (skipped when the binary is not built).
@Suite("CLI post-quantum")
struct XizPQCLITests {
    static let exe = CLITests.exe
    /// libxiz's `xiz` tool, when built (cmake --build libxiz/build).
    static let libxiz: String? = {
        let p = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("libxiz/build/xiz").path
        return FileManager.default.isExecutableFile(atPath: p) ? p : nil
    }()

    struct Run { var status: Int32; var out: String; var err: String }

    func run(_ args: [String], in dir: String, exe: String? = nil) throws -> Run {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe ?? Self.exe!)
        p.arguments = args
        p.currentDirectoryURL = URL(fileURLWithPath: dir)
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        try p.run()
        let o = out.fileHandleForReading.readDataToEndOfFile(), e = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return Run(status: p.terminationStatus, out: String(decoding: o, as: UTF8.self), err: String(decoding: e, as: UTF8.self))
    }

    func key(_ pq: Bool, _ name: String, in dir: String) throws -> String {
        let r = try run(["keygen"] + (pq ? ["--pq"] : []) + ["-o", name], in: dir)
        #expect(r.status == 0, "\(r.err)")
        return r.out.split(separator: "\n").last.map(String.init) ?? ""
    }

    func policy(_ keys: [(String, String)], in t: TempDir) -> String {
        let r = keys.map { "{\"label\":\"\($0.0)\",\"public_key\":\"\($0.1)\"}" }.joined(separator: ",")
        t.write("pol.json", "{\"recipients\":[\(r)]}")
        return "pol.json"
    }

    @Test(.enabled(if: exe != nil), .timeLimit(.minutes(1)))
    func warnAndRequire() throws {
        let t = TempDir()
        t.write("src/a.txt", "ciao\n")
        let pq = try key(true, "pq.key", in: t.path), classic = try key(false, "c.key", in: t.path)
        let mixed = policy([("Nuovo", pq), ("Vecchio", classic)], in: t)

        let warned = try run(["create", "-q", "-f", "xiz", "--access", mixed, "mix.xiz", "src"], in: t.path)
        #expect(warned.status == 0 && warned.err.contains("not post-quantum: Vecchio"), "\(warned.err)")
        let refused = try run(["create", "-q", "-f", "xiz", "--access", mixed, "--require-pq", "no.xiz", "src"], in: t.path)
        #expect(refused.status == 2 && refused.err.contains("Vecchio") && !FileManager.default.fileExists(atPath: t.path + "/no.xiz"))

        let onlyPQ = policy([("Nuovo", pq)], in: t)
        let ok = try run(["create", "-q", "-f", "xiz", "--access", onlyPQ, "--require-pq", "ok.xiz", "src"], in: t.path)
        #expect(ok.status == 0 && !ok.err.contains("warning"), "\(ok.err)")
        let notXiz = try run(["create", "-q", "-f", "zip", "--require-pq", "x.zip", "src"], in: t.path)
        #expect(notXiz.status == 2)
    }

    @Test(.enabled(if: exe != nil), .timeLimit(.minutes(1)))
    func info() throws {
        let t = TempDir()
        t.write("src/a.txt", "ciao\n")
        let pq = try key(true, "pq.key", in: t.path), classic = try key(false, "c.key", in: t.path)
        _ = try run(["create", "-q", "-f", "xiz", "--access", policy([("Nuovo", pq), ("Vecchio", classic)], in: t), "mix.xiz", "src"], in: t.path)
        _ = try run(["create", "-q", "-f", "xiz", "--access", policy([("Nuovo", pq)], in: t), "pq.xiz", "src"], in: t.path)

        let text = try run(["info", "mix.xiz"], in: t.path)
        #expect(text.status == 0 && text.out.contains("post-quantum: partial") && text.out.contains("Vecchio: X25519 key"), "\(text.out)")
        #expect(try run(["info", "pq.xiz"], in: t.path).out.contains("post-quantum: complete"))

        let json = try run(["info", "--json", "mix.xiz"], in: t.path)
        let root = try #require(try JSONSerialization.jsonObject(with: Data(json.out.utf8)) as? [String: Any])
        let pqState = try #require(root["post_quantum"] as? [String: Any])
        #expect(pqState["encryption"] as? String == "partial")
        #expect((pqState["exposed"] as? [[String: Any]])?.compactMap { $0["label"] as? String } == ["Vecchio"])
        #expect(try run(["info"], in: t.path).status == 2)
        if let xiz = Self.libxiz {
            let r = try run(["info", "--identity", "pq.key", "mix.xiz"], in: t.path, exe: xiz)
            #expect(r.out.contains("post-quantum    partial (1 path a quantum computer opens)") && r.out.contains("[X25519: not post-quantum]"), "\(r.out)\(r.err)")
        }
    }

    /// `history` flags a segment signed by the Ed25519 half of the archive's hybrid key.
    @Test(.enabled(if: exe != nil), .timeLimit(.minutes(1)))
    func historyDowngrade() throws {
        let t = TempDir()
        t.write("src/a.txt", "ciao\n")
        t.write("b.txt", "due\n")
        let hybrid = try run(["keygen", "--signing", "--pq", "-o", "h.sig"], in: t.path)
        #expect(hybrid.status == 0)
        let secret = try String(contentsOfFile: t.path + "/h.sig", encoding: .utf8)
        let line = try #require(secret.split(separator: "\n").first { $0.hasPrefix("XIZ-SIGNING-KEY-PQ-1-") })
        // The Ed25519 seed is the first half of the hybrid secret (Ed25519 seed ‖ ML-DSA seed).
        let raw = try #require(Data(base64Encoded: base64(String(line.dropFirst("XIZ-SIGNING-KEY-PQ-1-".count)))))
        t.write("half.sig", "XIZ-SIGNING-KEY-1-" + raw.prefix(32).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") + "\n")
        #expect(try run(["create", "-q", "-f", "xiz", "--sign", "h.sig", "s.xiz", "src"], in: t.path).status == 0)
        let edit = try run(["edit", "s.xiz", "--add", "b.txt", "--sign", "half.sig"], in: t.path)
        #expect(edit.status == 0, "\(edit.err)")
        let h = try run(["history", "s.xiz"], in: t.path)
        #expect(h.out.contains("classical half of a hybrid key"), "\(h.out)")
        let info = try run(["info", "s.xiz"], in: t.path)
        #expect(info.out.contains("#1: Ed25519 only"), "\(info.out)")
        // libxiz finds the same, on its own.
        if let xiz = Self.libxiz {
            let r = try run(["info", "s.xiz"], in: t.path, exe: xiz)
            #expect(r.out.contains("segment 1: Ed25519 only") && r.out.contains("1 post-quantum, 1 classical"), "\(r.out)")
        }
    }

    func base64(_ url: String) -> String {
        var s = url.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        return s
    }

    /// xipper-forensic warns, without refusing, when a segment would be signed with a classical key.
    @Test(.enabled(if: exe != nil), .timeLimit(.minutes(1)))
    func forensicClassicalWarning() throws {
        let t = TempDir()
        let forensic = URL(fileURLWithPath: Self.exe!).deletingLastPathComponent().appendingPathComponent("xipper-forensic").path
        guard FileManager.default.isExecutableFile(atPath: forensic) else { return }
        try Data((0..<50_000).map { UInt8($0 % 251) }).write(to: URL(fileURLWithPath: t.path + "/img.bin"))
        #expect(try run(["keygen", "--signing", "-o", "ed.key"], in: t.path).status == 0)
        #expect(try run(["keygen", "--signing", "--pq", "-o", "pq.key"], in: t.path).status == 0)
        let ed = try run(["acquire", "--image", "img.bin", "-o", "a.xiz", "--sign", "ed.key", "--case", "C1"], in: t.path, exe: forensic)
        #expect(ed.status == 0 && ed.err.contains("warning: classical signature, ed.key is an Ed25519 key"), "\(ed.err)")
        let pq = try run(["acquire", "--image", "img.bin", "-o", "b.xiz", "--sign", "pq.key", "--case", "C1"], in: t.path, exe: forensic)
        #expect(pq.status == 0 && !pq.err.contains("warning"), "\(pq.err)")
    }

    /// xipper-forensic signs with high-level and Secure Enclave keys: the archive, the case log and the
    /// report with the whole key.
    @Test(.enabled(if: exe != nil), .timeLimit(.minutes(1)))
    func forensicHighLevelAndEnclave() throws {
        let t = TempDir()
        let forensic = URL(fileURLWithPath: Self.exe!).deletingLastPathComponent().appendingPathComponent("xipper-forensic").path
        guard FileManager.default.isExecutableFile(atPath: forensic) else { return }
        try Data((0..<50_000).map { UInt8($0 % 251) }).write(to: URL(fileURLWithPath: t.path + "/img.bin"))
        var keys = [("hs.key", ["keygen", "--signing", "--pq", "--level", "5", "-o", "hs.key"], "xizsigc1")]
        if XizEnclaveSigningKey.isAvailable {
            keys.append(("se.key", ["keygen", "--signing", "--secure-enclave", "--level", "5", "-o", "se.key"], "xizsigc1"))
            keys.append(("se65.key", ["keygen", "--signing", "--secure-enclave", "-o", "se65.key"], "xizsigse1"))
        }
        for (key, gen, prefix) in keys {
            #expect(try run(gen, in: t.path).status == 0, "\(key)")
            let c = "c-\(key).xfcase"
            let n = try run(["case", "new", c, "--case", "C9", "--sign", key], in: t.path, exe: forensic)
            #expect(n.status == 0 && !n.err.contains("warning"), "\(key): \(n.err)")
            let a = try run(["acquire", "--image", "img.bin", "--in", c, "--sign", key], in: t.path, exe: forensic)
            #expect(a.status == 0 && !a.err.contains("warning"), "\(key): \(a.err)")
            let v = try run(["case", "verify", c], in: t.path, exe: forensic)
            #expect(v.status == 0, "\(key): \(v.out)\(v.err)")
            let log = (try? String(contentsOfFile: t.path + "/\(c)/case.log", encoding: .utf8)) ?? ""
            #expect(log.contains("\"key\":\"\(prefix)") && !log.contains("\"key\":\"xizsig1"), "\(key)")
            let r = try run(["report", "--check", "\(c)/evidence/R01/R01.report.pdf"], in: t.path, exe: forensic)
            #expect(r.status == 0, "\(key): \(r.out)\(r.err)")
        }
    }

    /// XIZ 1.15 from the command line: `keygen --pq --level 5`, a KEM recipient, a composite signature.
    @Test(.enabled(if: exe != nil), .timeLimit(.minutes(1)))
    func highLevel() throws {
        let t = TempDir()
        t.write("src/a.txt", "ciao\n")
        let id = try run(["keygen", "--pq", "--level", "5", "-o", "hi.key"], in: t.path)
        #expect(id.status == 0 && id.out.hasPrefix("xizkem1"), "\(id.out)\(id.err)")
        let sig = try run(["keygen", "--signing", "--pq", "--level", "5", "-o", "hs.key"], in: t.path)
        #expect(sig.status == 0 && sig.out.hasPrefix("xizsigc1"), "\(sig.out)\(sig.err)")
        #expect(try run(["keygen", "--level", "5", "-o", "x.key"], in: t.path).status == 2)
        #expect(try run(["keygen", "--pq", "--level", "4", "-o", "y.key"], in: t.path).status == 2)
        let pub = id.out.trimmingCharacters(in: .whitespacesAndNewlines)
        let c = try run(["create", "-q", "-f", "xiz", "--access", policy([("Alto", pub)], in: t), "--require-pq", "--sign", "hs.key", "h.xiz", "src"], in: t.path)
        #expect(c.status == 0 && !c.err.contains("warning"), "\(c.err)")
        try FileManager.default.createDirectory(atPath: t.path + "/out", withIntermediateDirectories: true)
        let x = try run(["extract", "-q", "--identity", "hi.key", "-d", "out", "h.xiz"], in: t.path)
        #expect(x.status == 0 && (try? String(contentsOfFile: t.path + "/out/src/a.txt", encoding: .utf8)) == "ciao\n", "\(x.err)")
        let info = try run(["info", "h.xiz"], in: t.path)
        #expect(info.out.contains("ML-KEM-1024 + X25519 key") && info.out.contains("post-quantum: complete"), "\(info.out)")
        let h = try run(["history", "h.xiz"], in: t.path)
        #expect(h.status == 0 && h.out.contains("OK") && h.out.contains("(Ed25519 + ML-DSA-87)"), "\(h.out)")

        // libxiz reads the same archive: the kem 2 identity opens it, the composite signature verifies.
        guard let z = Self.libxiz else { return }
        let zi = try run(["info", "--identity", "hi.key", "h.xiz"], in: t.path, exe: z)
        #expect(zi.status == 0 && zi.out.contains("format          XIZ 1.15") && zi.out.contains("KEM recipient \"Alto\" (ML-KEM-1024 + X25519) [opened]")
                && zi.out.contains("post-quantum    complete") && zi.out.contains("signatures      1 post-quantum, 0 classical"), "\(zi.out)\(zi.err)")
        try FileManager.default.createDirectory(atPath: t.path + "/zout", withIntermediateDirectories: true)
        let zx = try run(["extract", "--identity", "hi.key", "-d", "zout", "h.xiz"], in: t.path, exe: z)
        #expect(zx.status == 0 && (try? String(contentsOfFile: t.path + "/zout/src/a.txt", encoding: .utf8)) == "ciao\n", "\(zx.err)")
        let zh = try run(["history", "h.xiz"], in: t.path, exe: z)
        #expect(zh.status == 0 && zh.out.contains("xizsigc1:") && zh.out.contains("(Ed25519 + ML-DSA-87)  signature valid, chain ok"), "\(zh.out)")
        #expect(try run(["list", "--identity", "hs.key", "h.xiz"], in: t.path, exe: z).status != 0)

        // libxiz writes to public keys (`xiz create --to`, a key text or a key file): Xipper opens.
        let xw = try run(["keygen", "--pq", "-o", "xw.key"], in: t.path)
        let zc = try run(["create", "--to", "hi.key", "--to", xw.out.trimmingCharacters(in: .whitespacesAndNewlines), "z.xiz", "src"], in: t.path, exe: z)
        #expect(zc.status == 0, "\(zc.err)")
        for key in ["hi.key", "xw.key"] {
            try? FileManager.default.removeItem(atPath: t.path + "/zo")
            try FileManager.default.createDirectory(atPath: t.path + "/zo", withIntermediateDirectories: true)
            let ox = try run(["extract", "-q", "--identity", key, "-d", "zo", "z.xiz"], in: t.path)
            #expect(ox.status == 0 && (try? String(contentsOfFile: t.path + "/zo/src/a.txt", encoding: .utf8)) == "ciao\n", "\(key): \(ox.err)")
        }
        #expect(try run(["create", "--to", "xizkem1AAAA", "bad.xiz", "src"], in: t.path, exe: z).status == 2)
    }

    /// `keygen --signing --secure-enclave --level 5`: P-256 + ML-DSA-87 in the Secure Enclave, a
    /// composite signature that xipper and libxiz verify; `--certificate` needs a known certificate.
    @Test(.enabled(if: exe != nil && XizEnclaveAvailable.value), .timeLimit(.minutes(1)))
    func enclaveHighLevel() throws {
        let t = TempDir()
        t.write("src/a.txt", "ciao\n")
        let k = try run(["keygen", "--signing", "--secure-enclave", "--level", "5", "-o", "se.key"], in: t.path)
        #expect(k.status == 0 && k.out.hasPrefix("xizsigc1"), "\(k.out)\(k.err)")
        #expect(try run(["keygen", "--signing", "--secure-enclave", "--pq", "-o", "x.key"], in: t.path).status == 2)
        let c = try run(["create", "-q", "-f", "xiz", "--sign", "se.key", "--signer", "Mac", "s.xiz", "src"], in: t.path)
        #expect(c.status == 0, "\(c.err)")
        let h = try run(["history", "s.xiz"], in: t.path)
        #expect(h.status == 0 && h.out.contains("OK") && h.out.contains("(ECDSA P-256 + ML-DSA-87)"), "\(h.out)")
        let n = try run(["create", "-q", "-f", "xiz", "--certificate", "no such certificate \(UUID().uuidString)", "n.xiz", "src"], in: t.path)
        #expect(n.status != 0 && n.err.contains("no signing certificate"), "\(n.err)")
        guard let z = Self.libxiz else { return }
        let zh = try run(["history", "s.xiz"], in: t.path, exe: z)
        #expect(zh.status == 0 && zh.out.contains("(P-256 + ML-DSA-87)  signature valid, chain ok"), "\(zh.out)")
    }
}

/// Whether this Mac has a Secure Enclave (the CLI tests do not import XipperKit).
enum XizEnclaveAvailable {
    static let value: Bool = {
        var size = 0
        sysctlbyname("hw.optional.arm64", nil, &size, nil, 0)
        var v: Int32 = 0
        size = MemoryLayout<Int32>.size
        return sysctlbyname("hw.optional.arm64", &v, &size, nil, 0) == 0 && v == 1
    }()
}
