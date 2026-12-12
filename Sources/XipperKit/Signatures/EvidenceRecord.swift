import CryptoKit
import Foundation

// Renewable proof of existence: RFC 4998 evidence records in a file next to the archive,
// `name.xiz.ers` (any file works; XIZ archives get one more thing, below). A record holds chains
// of archive time-stamps: the first proves that the file existed at a time; each renewal stamps the
// previous stamp before its authority's certificate expires or its hash weakens, so the proof
// outlives every algorithm in it. Where RFC 4998 leaves the bytes open, they follow Bouncy Castle
// (org.bouncycastle.tsp.ers), so either can check the other's records:
// - time-stamp renewal stamps the DER of the previous archive time-stamp's `timeStamp`
//   (all of the last chain's, as a group);
// - hash-tree renewal stamps H(H(data) ‖ H(DER of the whole ArchiveTimeStampSequence)), in a new
//   chain;
// - hash-tree nodes are the sorted concatenation of their children (unsigned bytes).
// The data object is the file. For an XIZ archive it may be the archive as it was before later
// appends (a prefix ending at a segment footer): appends do not void an older record, and the
// verifier says how many segments a record covers. The `.ers` file is one or more DER
// EvidenceRecords back to back, one per stamped state.

/// A hash an evidence record can use.
public enum EvidenceDigest: String, Sendable, CaseIterable {
    case sha256, sha384, sha512

    var arc: UInt { switch self { case .sha256: 1; case .sha384: 2; case .sha512: 3 } }
    /// The OID's content bytes (what a parsed AlgorithmIdentifier gives).
    var oid: [UInt8] { Array(DER.oid([2, 16, 840, 1, 101, 3, 4, 2, arc]).dropFirst(2)) }
    /// AlgorithmIdentifier without parameters, as Bouncy Castle writes it.
    var algorithmIdentifier: [UInt8] { DER.seq(DER.oid([2, 16, 840, 1, 101, 3, 4, 2, arc])) }

    init?(oid: [UInt8]) {
        guard let d = Self.allCases.first(where: { $0.oid == oid }) else { return nil }
        self = d
    }

    func hash(_ parts: [UInt8]...) -> [UInt8] {
        var h = Running(self)
        for p in parts { p.withUnsafeBytes { h.update($0) } }
        return h.finalize()
    }

    /// An incremental hash that can be read at several points (value semantics).
    struct Running {
        private var a: SHA256?, b: SHA384?, c: SHA512?
        init(_ d: EvidenceDigest) {
            switch d {
            case .sha256: a = SHA256()
            case .sha384: b = SHA384()
            case .sha512: c = SHA512()
            }
        }
        mutating func update(_ p: UnsafeRawBufferPointer) {
            a?.update(bufferPointer: p); b?.update(bufferPointer: p); c?.update(bufferPointer: p)
        }
        func finalize() -> [UInt8] {
            if let a { return Array(a.finalize()) }
            if let b { return Array(b.finalize()) }
            return Array(c!.finalize())
        }
    }
}

/// RFC 4998 ASN.1 (implicit tags): EvidenceRecord, ArchiveTimeStamp.
struct EvidenceRecord: Equatable {
    struct ArchiveTimeStamp: Equatable {
        /// AlgorithmIdentifier (DER, as a SEQUENCE), when present.
        var digestAlgorithm: [UInt8]?
        var attributes: [UInt8]?
        /// Partial hash trees, leaf level first; each a list of hashes.
        var reducedHashtree: [[[UInt8]]]?
        /// The time-stamp token, a CMS ContentInfo (DER).
        var timeStamp: [UInt8]

        var encoded: [UInt8] {
            var b: [UInt8] = []
            if let a = digestAlgorithm, let e = try? DER.element(a, at: 0) { b += DER.tlv(0xA0, e.content) }
            if let attributes, let e = try? DER.element(attributes, at: 0) { b += DER.tlv(0xA1, e.content) }
            if let t = reducedHashtree { b += DER.tlv(0xA2, t.flatMap { DER.seq($0.flatMap { DER.tlv(0x04, $0) }) }) }
            return DER.seq(b + timeStamp)
        }

        static func decode(_ e: DER.Element) throws -> ArchiveTimeStamp {
            var ats = ArchiveTimeStamp(timeStamp: [])
            for c in try DER.children(of: e) {
                switch c.tag {
                case 0xA0: ats.digestAlgorithm = DER.seq(c.content)
                case 0xA1: ats.attributes = DER.tlv(0x31, c.content)
                case 0xA2: ats.reducedHashtree = try DER.children(of: c).map { try DER.children(of: $0).map(\.content) }
                case 0x30: ats.timeStamp = c.raw
                default: throw XipperError.corrupt("evidence record: unexpected field in an archive time-stamp")
                }
            }
            if ats.timeStamp.isEmpty { throw XipperError.corrupt("evidence record: archive time-stamp without a time-stamp") }
            return ats
        }
    }

    var digestAlgorithms: [[UInt8]]
    /// Chains, oldest first; each a list of archive time-stamps, oldest first.
    var chains: [[ArchiveTimeStamp]]

    static func sequenceDER(_ chains: ArraySlice<[ArchiveTimeStamp]>) -> [UInt8] {
        DER.seq(chains.flatMap { DER.seq($0.flatMap(\.encoded)) })
    }

    var encoded: [UInt8] {
        DER.seq(DER.integer([1]) + DER.seq(digestAlgorithms.flatMap { $0 }) + Self.sequenceDER(chains[...]))
    }

    static func decode(_ e: DER.Element) throws -> EvidenceRecord {
        let parts = try DER.children(of: e)
        guard parts.count >= 3, parts[0].tag == 0x02, parts[0].content == [1], parts[1].tag == 0x30, let seq = parts.last, seq.tag == 0x30 else {
            throw XipperError.corrupt("not an RFC 4998 evidence record (version 1)")
        }
        let chains = try DER.children(of: seq).map { try DER.children(of: $0).map(ArchiveTimeStamp.decode) }
        guard !chains.isEmpty, chains.allSatisfy({ !$0.isEmpty }) else { throw XipperError.corrupt("evidence record without time-stamps") }
        return EvidenceRecord(digestAlgorithms: try DER.children(of: parts[1]).map(\.raw), chains: chains)
    }

    /// The records of an `.ers` file, back to back.
    static func decodeAll(_ b: [UInt8]) throws -> [EvidenceRecord] {
        var out: [EvidenceRecord] = [], p = 0
        while p < b.count {
            let e = try DER.element(b, at: p)
            guard e.tag == 0x30 else { throw XipperError.corrupt("evidence record file") }
            out.append(try decode(e))
            p += e.raw.count
        }
        if out.isEmpty { throw XipperError.corrupt("empty evidence record file") }
        return out
    }

    // MARK: hash trees (as Bouncy Castle)

    /// Unsigned byte order, the shorter first on a common prefix.
    static func precedes(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        for (x, y) in zip(a, b) where x != y { return x < y }
        return a.count < b.count
    }

    /// A node of one list: the value itself, or the hash of the sorted values concatenated.
    static func nodeHash(_ values: [[UInt8]], _ d: EvidenceDigest) -> [UInt8] {
        values.count == 1 ? values[0] : d.hash(values.sorted(by: precedes).flatMap { $0 })
    }

    /// The root from a reduced hash tree: lists folded upwards, each pair sorted.
    static func root(_ tree: [[[UInt8]]], _ d: EvidenceDigest) -> [UInt8] {
        var h = nodeHash(tree[0], d)
        for list in tree.dropFirst() {
            let n = nodeHash(list, d)
            h = precedes(h, n) || h == n ? d.hash(h, n) : d.hash(n, h)
        }
        return h
    }
}

/// One archive time-stamp of a record, as checked.
public struct EvidenceStamp: Sendable {
    public var time: Date
    /// The authority (its certificate's subject).
    public var authority: String
    /// The token verifies and stamps what it must.
    public var valid: Bool
    /// The authority chains to a trusted root of this Mac.
    public var trusted: Bool
    /// The end of the authority certificate's validity: the stamp must be renewed before it.
    public var expires: Date?
    public var digest: EvidenceDigest?
}

/// What one evidence record proves about a file.
public struct EvidenceReport: Sendable {
    /// The bytes it covers from the start of the file (the whole file, or an XIZ archive before later
    /// appends); nil when it matches no state of the file.
    public var coveredBytes: Int64?
    public var fileSize: Int64
    /// XIZ: the segments it covers (1 = the archive as first written); nil for other files.
    public var coveredSegments: Int?
    public var segmentCount: Int?
    /// Chains of stamps, oldest first (a new chain when the hash changed).
    public var chains: [[EvidenceStamp]]
    public var problems: [String]

    public var wholeFile: Bool { coveredBytes == fileSize }
    public var valid: Bool { coveredBytes != nil && problems.isEmpty }
    /// Since when the file is proven to exist.
    public var since: Date? { chains.first?.first?.time }
    /// When the last stamp's authority certificate expires: renew before.
    public var expires: Date? { chains.last?.last?.expires }
    /// The hash the record now uses.
    public var digest: EvidenceDigest? { chains.last?.first?.digest }

    public func needsRenewal(within interval: TimeInterval = 90 * 86400, now: Date = Date()) -> Bool {
        guard let expires else { return true }
        return expires.timeIntervalSince(now) < interval
    }
}

enum EvidenceRecords {
    static func path(for file: URL) -> URL { URL(fileURLWithPath: file.standardizedFileURL.path + ".ers") }

    /// The lengths a record may cover: the file, and for XIZ the end of every segment's footer.
    /// `segments`: for XIZ, where each segment's footer ends (nil for other files).
    static func states(_ path: String) throws -> (ends: [Int64], segments: [Int64]?) {
        let reader = try FileReader(path: path)
        let size = reader.size
        guard size >= Int64(Xiz.superblockSize), let sb = try? Xiz.Superblock.decode(try reader.read(at: 0, count: Xiz.superblockSize)),
              var at = try? XizArchive.lastFooter(reader, dataStart: Int64(Xiz.superblockSize) + Int64(sb.keysLength)).0
        else { return ([size], nil) }
        var segments: [Int64] = []
        while segments.count < 65536 {
            segments.append(at + Int64(Xiz.footerSize))
            guard let f = try? Xiz.Footer.decode(try reader.read(at: at, count: Xiz.footerSize)), f.previousFooter != 0,
                  Int64(f.previousFooter) < at else { break }
            at = Int64(f.previousFooter)
        }
        segments.sort()
        return (Array(Set(segments + [size])).sorted(), segments)
    }

    /// Hashes of the file's first `ends[i]` bytes, read once.
    static func prefixHashes(_ path: String, ends: [Int64], _ d: EvidenceDigest) throws -> [Int64: [UInt8]] {
        let reader = try FileReader(path: path)
        var h = EvidenceDigest.Running(d), out: [Int64: [UInt8]] = [:], pos: Int64 = 0
        let piece = 4 << 20
        let buf = UnsafeMutableRawPointer.allocate(byteCount: piece, alignment: 16)
        defer { buf.deallocate() }
        for end in ends.sorted() {
            while pos < end {
                let n = Int(min(Int64(piece), end - pos))
                try reader.read(at: pos, into: buf, count: n)
                h.update(UnsafeRawBufferPointer(start: buf, count: n))
                pos += Int64(n)
            }
            out[end] = h.finalize()
        }
        return out
    }

    static func read(_ file: URL) throws -> [EvidenceRecord] {
        let p = path(for: file)
        guard FileManager.default.fileExists(atPath: p.path) else { throw XipperError.io("no evidence record next to the file", path: p.path, errno: ENOENT) }
        return try EvidenceRecord.decodeAll([UInt8](try Data(contentsOf: p)))
    }

    static func write(_ records: [EvidenceRecord], for file: URL) throws {
        try Data(records.flatMap(\.encoded)).write(to: path(for: file), options: .atomic)
    }

    /// The hash of a chain: its first stamp's field, or the hash its time-stamp used.
    static func digest(of chain: [EvidenceRecord.ArchiveTimeStamp]) -> EvidenceDigest? {
        guard let first = chain.first else { return nil }
        if let a = first.digestAlgorithm, let e = try? DER.element(a, at: 0), let oid = try? DER.children(of: e).first?.content {
            return EvidenceDigest(oid: oid)
        }
        return (try? RFC3161.verify(first.timeStamp, imprint: [])).flatMap { EvidenceDigest(oid: $0.imprintAlgorithm) }
    }

    /// Whether `ats` covers `hash`, and its token stamps the tree's root.
    static func covers(_ ats: EvidenceRecord.ArchiveTimeStamp, _ hash: [UInt8], _ d: EvidenceDigest) -> (Bool, XizTimestamp?) {
        let root: [UInt8]
        if let tree = ats.reducedHashtree, !tree.isEmpty {
            guard tree[0].contains(hash) else { return (false, nil) }
            root = EvidenceRecord.root(tree, d)
        } else {
            root = hash
        }
        guard let t = try? RFC3161.verify(ats.timeStamp, imprint: root) else { return (false, nil) }
        return (t.valid, t)
    }

    // MARK: checking

    static func verify(_ file: URL, now: Date = Date()) throws -> [EvidenceReport] {
        let path = file.standardizedFileURL.path
        let records = try read(file)
        let (ends, segments) = try states(path)
        let size = ends.last ?? 0
        var cache: [EvidenceDigest: [Int64: [UInt8]]] = [:]
        func hashes(_ d: EvidenceDigest) throws -> [Int64: [UInt8]] {
            if let h = cache[d] { return h }
            let h = try prefixHashes(path, ends: ends, d)
            cache[d] = h
            return h
        }
        var out: [EvidenceReport] = []
        for record in records {
            var report = EvidenceReport(coveredBytes: nil, fileSize: size, coveredSegments: nil, segmentCount: segments?.count, chains: [], problems: [])
            var covered: Int64?
            var all: [EvidenceStamp] = []
            for (c, chain) in record.chains.enumerated() {
                guard let d = digest(of: chain) else {
                    report.problems.append("chain \(c + 1): unknown hash algorithm")
                    report.chains.append([])
                    continue
                }
                var stamps: [EvidenceStamp] = []
                for (j, ats) in chain.enumerated() {
                    if ats.digestAlgorithm != nil, digest(of: [ats]) != d {
                        report.problems.append("chain \(c + 1): stamps with different hashes")
                    }
                    var ok = false
                    var ts: XizTimestamp?
                    if j == 0 {
                        // The data: the file (or an XIZ state) directly in the first chain; in later
                        // chains bound to all the chains before.
                        let previous = c == 0 ? nil : d.hash(EvidenceRecord.sequenceDER(record.chains[..<c]))
                        for end in try (covered.map { [$0] } ?? ends.reversed()) {
                            guard let h = try hashes(d)[end] else { continue }
                            let leaf = previous.map { d.hash(h, $0) } ?? h
                            let (good, t) = covers(ats, leaf, d)
                            if good { ok = true; ts = t; covered = end; break }
                            ts = ts ?? t
                        }
                        if !ok { report.problems.append(c == 0 ? "the record matches no state of the file" : "chain \(c + 1) does not bind the data to the chains before") }
                    } else {
                        (ok, ts) = covers(ats, d.hash(chain[j - 1].timeStamp), d)
                        if !ok { report.problems.append("chain \(c + 1), stamp \(j + 1): does not stamp the previous one") }
                    }
                    let parsed = ts ?? (try? RFC3161.verify(ats.timeStamp, imprint: []))
                    let cert = parsed.flatMap { try? SignerCertificate(der: $0.certificate) }
                    stamps.append(EvidenceStamp(time: parsed?.time ?? .distantPast, authority: parsed?.authority ?? "", valid: ok,
                                                trusted: parsed?.trusted ?? false, expires: cert?.notAfter, digest: d))
                }
                report.chains.append(stamps)
                all += stamps
            }
            // Each stamp must have been renewed while it was still valid, and the last one must be
            // valid now (RFC 4998 §5.3).
            for (i, s) in all.enumerated() {
                let next = i + 1 < all.count ? all[i + 1].time : now
                if i + 1 < all.count && next < s.time { report.problems.append("stamps out of order") }
                if let e = s.expires, e < next {
                    report.problems.append(i + 1 < all.count
                        ? "stamp \(i + 1) was renewed after its authority's certificate expired"
                        : "the last stamp's authority certificate has expired: the record can no longer be renewed")
                }
            }
            report.coveredBytes = covered
            if let covered, let segments { report.coveredSegments = segments.filter { $0 <= covered }.count }
            out.append(report)
        }
        return out
    }

    // MARK: stamping and renewing

    static func stamp(_ file: URL, timestamp: TimestampSource, digest d: EvidenceDigest = .sha256) throws -> EvidenceReport {
        let path = file.standardizedFileURL.path
        var records = FileManager.default.fileExists(atPath: Self.path(for: file).path) ? try read(file) : []
        let size = try FileReader(path: path).size
        let reports = records.isEmpty ? [] : try verify(file)
        if reports.contains(where: { $0.coveredBytes == size }) {
            throw XipperError.invalidArgument("this state of the file is already stamped: renew the record instead")
        }
        let h = try prefixHashes(path, ends: [size], d)[size]!
        let token = try CAdES.stamp(h, timestamp)
        records.append(EvidenceRecord(digestAlgorithms: [d.algorithmIdentifier],
                                      chains: [[.init(digestAlgorithm: nil, reducedHashtree: nil, timeStamp: token)]]))
        try write(records, for: file)
        return try verify(file).last!
    }

    /// Renews every record that still verifies: with the same hash, a new stamp over the last
    /// chain's stamps; with another hash, a new chain over the data and all the chains.
    static func renew(_ file: URL, timestamp: TimestampSource, digest newDigest: EvidenceDigest? = nil) throws -> [EvidenceReport] {
        let path = file.standardizedFileURL.path
        var records = try read(file)
        let reports = try verify(file)
        for i in records.indices {
            guard let covered = reports[i].coveredBytes else {
                throw XipperError.integrity(entry: Self.path(for: file).lastPathComponent, detail: "record \(i + 1) does not verify: \(reports[i].problems.joined(separator: "; "))")
            }
            var r = records[i]
            guard let current = digest(of: r.chains.last!) else { throw XipperError.unsupported("evidence record hash") }
            let d = newDigest ?? current
            if d == current {
                let hashes = r.chains[r.chains.count - 1].map { d.hash($0.timeStamp) }
                let tree: [[[UInt8]]]? = hashes.count == 1 ? nil : [hashes.sorted(by: EvidenceRecord.precedes)]
                let token = try CAdES.stamp(EvidenceRecord.nodeHash(hashes, d), timestamp)
                r.chains[r.chains.count - 1].append(.init(digestAlgorithm: tree == nil ? nil : d.algorithmIdentifier,
                                                          reducedHashtree: tree, timeStamp: token))
            } else {
                let data = try prefixHashes(path, ends: [covered], d)[covered]!
                let leaf = d.hash(data, d.hash(EvidenceRecord.sequenceDER(r.chains[...])))
                let token = try CAdES.stamp(leaf, timestamp)
                r.chains.append([.init(digestAlgorithm: nil, reducedHashtree: nil, timeStamp: token)])
                if !r.digestAlgorithms.contains(d.algorithmIdentifier) { r.digestAlgorithms.append(d.algorithmIdentifier) }
            }
            records[i] = r
        }
        try write(records, for: file)
        return try verify(file)
    }
}

extension Xipper {
    /// The evidence record file of `file`: `name.ers` next to it (`archive.xiz.ers`).
    public static func evidencePath(for file: URL) -> URL { EvidenceRecords.path(for: file) }

    /// Checks the evidence records next to `file` (RFC 4998): what each covers, since when, every
    /// stamp and its authority, until when it can be renewed.
    public static func verifyEvidence(_ file: URL) throws -> [EvidenceReport] { try EvidenceRecords.verify(file) }

    /// Starts a record for the file as it is now (a new one when an XIZ archive has grown).
    @discardableResult
    public static func stampEvidence(_ file: URL, timestamp: TimestampSource, digest: EvidenceDigest = .sha256) throws -> EvidenceReport {
        try EvidenceRecords.stamp(file, timestamp: timestamp, digest: digest)
    }

    /// Renews the records: a new stamp before the authority's certificate expires, or a new chain
    /// with a stronger hash (`digest`) before the old one weakens.
    @discardableResult
    public static func renewEvidence(_ file: URL, timestamp: TimestampSource, digest: EvidenceDigest? = nil) throws -> [EvidenceReport] {
        try EvidenceRecords.renew(file, timestamp: timestamp, digest: digest)
    }
}
