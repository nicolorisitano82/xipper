import Foundation
import Testing
@testable import XipperKit

/// ZIP files that different readers interpret differently ("My ZIP isn't your ZIP", USENIX Security
/// 2025): Xipper refuses each one instead of picking an interpretation, and still reads the
/// legitimate variants next to them.
@Suite("ZIP ambiguities")
struct ZipAmbiguityTests {
    struct Entry {
        var name: String
        var data: [UInt8]
        var cdName: String? = nil      // a different name in the central directory
        var lhSize: UInt32? = nil      // a different size in the local header
        var lhMethod: UInt16? = nil    // a different method in the local header
        var flags: UInt16 = 0
        var cdExtra: [UInt8] = []
        var inDirectory = true         // false: a local header no central entry points to
        var lhExtra: [UInt8] = []
        var descriptor: [UInt8]? = nil // written after the data (set the data descriptor flag)
    }

    static func le(_ v: UInt64, _ n: Int) -> [UInt8] { (0..<n).map { UInt8((v >> (8 * UInt64($0))) & 0xFF) } }
    /// An extra field.
    static func field(_ id: UInt16, _ body: [UInt8]) -> [UInt8] { le(UInt64(id), 2) + le(UInt64(body.count), 2) + body }
    /// An Info-ZIP Unicode Path field naming `name`, with the CRC of `crcOf`.
    static func unicodeField(_ name: String, crcOf: String, version: UInt8 = 1) -> [UInt8] {
        field(Zip.Extra.unicodePath, [version] + le(UInt64(CRC32.checksum(Array(crcOf.utf8))), 4) + Array(name.utf8))
    }

    /// A stored-only ZIP with knobs on every redundant field.
    static func build(_ entries: [Entry], countDelta: Int = 0, cdTrailing: [UInt8] = [], comment: [UInt8] = [],
                      zip64Count: UInt64? = nil, appended: [UInt8] = [], lead: [UInt8] = [], onDiskDelta: Int = 0,
                      cdOffsetDelta: Int64 = 0, zip64Decoy: Bool = false) -> [UInt8] {
        var out: [UInt8] = lead, cd: [UInt8] = []
        func u16(_ v: UInt16, _ b: inout [UInt8]) { b += [UInt8(v & 0xFF), UInt8(v >> 8)] }
        func u32(_ v: UInt32, _ b: inout [UInt8]) { for i in 0..<4 { b.append(UInt8((v >> (8 * UInt32(i))) & 0xFF)) } }
        func u64(_ v: UInt64, _ b: inout [UInt8]) { for i in 0..<8 { b.append(UInt8((v >> (8 * UInt64(i))) & 0xFF)) } }
        var listed = 0
        for e in entries {
            let offset = UInt32(out.count)
            let crc = CRC32.checksum(e.data)
            let name = Array(e.name.utf8)
            u32(0x0403_4B50, &out); u16(20, &out); u16(e.flags, &out); u16(e.lhMethod ?? 0, &out)
            u16(0, &out); u16(0x21, &out); u32(crc, &out)
            u32(e.lhSize ?? UInt32(e.data.count), &out); u32(e.lhSize ?? UInt32(e.data.count), &out)
            u16(UInt16(name.count), &out); u16(UInt16(e.lhExtra.count), &out); out += name; out += e.lhExtra; out += e.data
            out += e.descriptor ?? []
            guard e.inDirectory else { continue }
            listed += 1
            let cdName = Array((e.cdName ?? e.name).utf8)
            u32(0x0201_4B50, &cd); u16(0x031E, &cd); u16(20, &cd); u16(e.flags, &cd); u16(0, &cd)
            u16(0, &cd); u16(0x21, &cd); u32(crc, &cd); u32(UInt32(e.data.count), &cd); u32(UInt32(e.data.count), &cd)
            u16(UInt16(cdName.count), &cd); u16(UInt16(e.cdExtra.count), &cd); u16(0, &cd); u16(0, &cd); u16(0, &cd)
            u32(0o100644 << 16, &cd); u32(offset, &cd); cd += cdName; cd += e.cdExtra
        }
        cd += cdTrailing
        let cdOffset = UInt32(out.count)
        out += cd
        let count = UInt16(listed + countDelta)
        if let zip64Count {
            func record(_ n: UInt64) {
                u32(0x0606_4B50, &out); u64(44, &out); u16(45, &out); u16(45, &out); u32(0, &out); u32(0, &out)
                u64(n, &out); u64(n, &out); u64(UInt64(cd.count), &out); u64(UInt64(cdOffset), &out)
            }
            // A decoy: the locator points to a first record, a second one sits right before it.
            let recAt = UInt64(out.count)
            if zip64Decoy { record(zip64Count + 1) }
            record(zip64Count)
            u32(0x0706_4B50, &out); u32(0, &out); u64(recAt, &out); u32(1, &out)
        }
        u32(0x0605_4B50, &out); u16(0, &out); u16(0, &out); u16(UInt16(Int(count) + onDiskDelta), &out); u16(count, &out)
        u32(UInt32(cd.count), &out); u32(UInt32(Int64(cdOffset) + cdOffsetDelta), &out); u16(UInt16(comment.count), &out)
        return out + comment + appended
    }

    static let a = Entry(name: "a.txt", data: Array("first\n".utf8))
    static let b = Entry(name: "b.txt", data: Array("second\n".utf8))

    func open(_ bytes: [UInt8]) throws -> (ZipArchive, TempDir) {
        let t = TempDir()
        let path = t.write("x.zip", bytes)
        return (try ZipArchive(path: path), t)
    }

    func expectAmbiguous(_ bytes: [UInt8], _ what: String, sourceLocation: SourceLocation = #_sourceLocation) {
        let t = TempDir()
        let url = URL(fileURLWithPath: t.write("x.zip", bytes))
        var refused = false, outcome = "accepted"
        do {
            let report = try Xipper.test(url)
            refused = !report.isOK && report.failures.contains { $0.reason.contains("ambiguous ZIP") }
            if !report.isOK { outcome = "\(report.failures.map(\.reason))" }
        } catch {
            refused = "\(error)".contains("ambiguous ZIP")
            outcome = "\(error)"
        }
        #expect(refused, "\(what): \(outcome)", sourceLocation: sourceLocation)
    }

    @Test func legitimateVariantsStillRead() throws {
        for (what, bytes) in [("plain", Self.build([Self.a, Self.b])),
                              ("bytes appended after the archive", Self.build([Self.a, Self.b], appended: Array(repeating: 0, count: 100))),
                              ("comment", Self.build([Self.a], comment: Array("hello PK".utf8))),
                              ("consistent ZIP64 record", Self.build([Self.a, Self.b], zip64Count: 2))] {
            let t = TempDir()
            let url = URL(fileURLWithPath: t.write("x.zip", bytes))
            let report = try Xipper.test(url)
            #expect(report.isOK, "\(what): \(report.failures)")
        }
    }

    @Test func localHeaderMustMatchCentralDirectory() {
        var renamed = Self.a; renamed.cdName = "evil.txt"
        expectAmbiguous(Self.build([renamed, Self.b]), "different name in the local header")
        var resized = Self.a; resized.lhSize = 3
        expectAmbiguous(Self.build([resized, Self.b]), "different size in the local header")
        var method = Self.a; method.lhMethod = 8
        expectAmbiguous(Self.build([method, Self.b]), "different method in the local header")
    }

    @Test func endRecordMustBeUnique() {
        // A second, complete end record at the very end of the first one's comment.
        let inner = Array(Self.build([Self.b]).suffix(22))
        expectAmbiguous(Self.build([Self.a, Self.b], comment: inner), "end record hidden in the comment")
    }

    @Test func entryCountMustMatch() {
        expectAmbiguous(Self.build([Self.a, Self.b], countDelta: -1), "count lower than the entries")
        expectAmbiguous(Self.build([Self.a, Self.b], countDelta: 1), "count higher than the entries")
        expectAmbiguous(Self.build([Self.a, Self.b], cdTrailing: Array(repeating: 0x41, count: 60)), "bytes after the last central entry")
        expectAmbiguous(Self.build([Self.a, Self.b], zip64Count: 3), "ZIP64 count disagreeing with the classic one")
    }

    @Test func namesMustBeUnambiguous() {
        var dup = Self.b; dup.name = "a.txt"
        expectAmbiguous(Self.build([Self.a, dup]), "two entries with the same name")
        var nfd = Self.b; nfd.name = "cafe\u{301}.txt"
        var nfc = Self.a; nfc.name = "caf\u{E9}.txt"
        expectAmbiguous(Self.build([nfc, nfd]), "the same name in NFC and NFD")
        var nul = Self.a; nul.name = "a.txt\u{0}.exe"
        expectAmbiguous(Self.build([nul]), "NUL in a name")
        // UTF-8 flag plus an Info-ZIP Unicode name (0x7075) that says something else.
        var two = Self.a; two.flags = Zip.Flag.utf8
        let other = Array("other.txt".utf8)
        var extra: [UInt8] = [0x75, 0x70, UInt8(5 + other.count), 0, 1]
        let crc = CRC32.checksum(Array("a.txt".utf8))
        for i in 0..<4 { extra.append(UInt8((crc >> (8 * UInt32(i))) & 0xFF)) }
        two.cdExtra = extra + other
        expectAmbiguous(Self.build([two]), "UTF-8 name with a different Unicode extra name")
    }

    @Test func hiddenLocalHeaderIsReported() {
        var hidden = Self.a; hidden.name = "hidden.txt"; hidden.inDirectory = false
        expectAmbiguous(Self.build([Self.a, hidden, Self.b]), "local header no entry points to")
    }

    @Test func caseOnlyDifferenceIsNotAmbiguous() throws {
        // Legitimate on Linux; on a case-insensitive volume the extraction keeps both.
        var upper = Self.b; upper.name = "A.txt"
        let t = TempDir()
        let url = URL(fileURLWithPath: t.write("x.zip", Self.build([Self.a, upper])))
        #expect(try Xipper.test(url).isOK)
        t.mkdir("out")
        let r = try Xipper.extract(url, to: t.url("out"))
        #expect(r.files == 2)
    }

    // MARK: the other ZipDiff types (paper §5.2: A redundant metadata, B paths, C structure)

    /// A descriptor after `e`'s data: signature, CRC, then the sizes on 4 bytes.
    static func descriptor(_ e: Entry, size: UInt64? = nil) -> [UInt8] {
        le(0x0807_4B50, 4) + le(UInt64(CRC32.checksum(e.data)), 4) + le(size ?? UInt64(e.data.count), 4) + le(size ?? UInt64(e.data.count), 4)
    }

    @Test func legitimateZipDiffNeighboursStillRead() throws {
        var dd = Self.a; dd.flags = Zip.Flag.dataDescriptor; dd.descriptor = Self.descriptor(dd)
        var folder = Self.b; folder.name = "dir/"; folder.data = []
        var unicode = Self.a; unicode.cdExtra = Self.unicodeField("a.txt", crcOf: "a.txt")
        let plain = Self.build([Self.a, Self.b])
        for (what, bytes) in [("data descriptor that agrees", Self.build([dd, Self.b])),
                              ("empty folder entry", Self.build([Self.a, folder])),
                              ("valid Unicode name", Self.build([unicode])),
                              ("self-extractor: a program before the archive", Array(repeating: 0x90, count: 4096) + plain)] {
            let t = TempDir()
            let report = try Xipper.test(URL(fileURLWithPath: t.write("x.zip", bytes)))
            #expect(report.isOK, "\(what): \(report.failures)")
        }
    }

    @Test func redundantSizesMustAgree() {  // A2
        var dd = Self.a; dd.flags = Zip.Flag.dataDescriptor; dd.descriptor = Self.descriptor(dd, size: 3)
        expectAmbiguous(Self.build([dd, Self.b]), "data descriptor with another size")
        var twice = Self.a; twice.cdExtra = Self.field(Zip.Extra.zip64, []) + Self.field(Zip.Extra.zip64, [])
        expectAmbiguous(Self.build([twice]), "two ZIP64 fields")
        var z64 = Self.a; z64.lhSize = 0xFFFF_FFFF; z64.lhExtra = Self.field(Zip.Extra.zip64, Self.le(3, 8) + Self.le(3, 8))
        expectAmbiguous(Self.build([z64, Self.b]), "local ZIP64 sizes disagreeing with the central directory")
    }

    @Test func unicodeNamesMustAgree() {  // A3
        var twice = Self.a
        twice.cdExtra = Self.unicodeField("a.txt", crcOf: "a.txt") + Self.unicodeField("evil.txt", crcOf: "a.txt")
        expectAmbiguous(Self.build([twice]), "two Unicode name fields")
        var badCRC = Self.a; badCRC.cdExtra = Self.unicodeField("evil.txt", crcOf: "other")
        expectAmbiguous(Self.build([badCRC]), "Unicode name with a wrong CRC")
        var badVersion = Self.a; badVersion.cdExtra = Self.unicodeField("evil.txt", crcOf: "a.txt", version: 2)
        expectAmbiguous(Self.build([badVersion]), "Unicode name with an unknown version")
        var local = Self.a; local.lhExtra = Self.unicodeField("evil.txt", crcOf: "a.txt")
        expectAmbiguous(Self.build([local, Self.b]), "Unicode name only in the local header")
    }

    @Test func folderWithContentIsAmbiguous() {  // A4
        var folder = Self.a; folder.name = "dir/"
        expectAmbiguous(Self.build([folder]), "folder with content")
    }

    @Test func aesFieldNeedsAESMethod() {  // A5
        var fake = Self.a
        fake.cdExtra = Self.field(Zip.Extra.aes, Self.le(2, 2) + Array("AE".utf8) + [3] + Self.le(0, 2))
        expectAmbiguous(Self.build([fake]), "WinZip AES field on a stored entry")
    }

    @Test func pathSpellingsOfTheSameFile() {  // B3
        for (x, y) in [("a.txt", "./a.txt"), ("d/a.txt", "d//a.txt"), ("d/a.txt", "d\\a.txt"), ("a.txt", "/a.txt"), ("a.txt", "C:a.txt")] {
            var first = Self.a; first.name = x
            var second = Self.b; second.name = y
            expectAmbiguous(Self.build([first, second]), "\(x) and \(y)")
        }
    }

    @Test func streamingReadersSeeTheSameEntries() {  // C1
        // A file before the first entry, at offset 0, where a streaming reader starts.
        let hidden = Array(Self.build([Entry(name: "evil.txt", data: Array("x".utf8))]).prefix(30 + 8 + 1))
        expectAmbiguous(Self.build([Self.a, Self.b], lead: hidden), "local header before the first entry")
        // Stored with a descriptor: a streaming reader ends the data at the first signature.
        var dd = Self.a; dd.flags = Zip.Flag.dataDescriptor
        dd.data = Array("abc".utf8) + Self.le(0x0807_4B50, 4) + Array("defgh".utf8)
        dd.descriptor = Self.descriptor(dd)
        expectAmbiguous(Self.build([dd, Self.b]), "descriptor signature inside stored data")
    }

    @Test func endRecordChoiceIsUnique() {  // C2
        // After the real record, a second one whose comment runs past the end of the file.
        let fake = Self.le(0x0605_4B50, 4) + Array(repeating: 0, count: 16) + Self.le(200, 2)
        expectAmbiguous(Self.build([Self.a, Self.b], appended: fake), "end record with a truncated comment")
    }

    @Test func entryCountsAgree() {  // C3
        expectAmbiguous(Self.build([Self.a, Self.b], onDiskDelta: -1), "entries on this disk differ from the total")
    }

    @Test func centralDirectoryOffsetAgreesWithSize() {  // C4
        expectAmbiguous(Self.build([Self.a, Self.b], cdOffsetDelta: 5), "offset past where the size puts the central directory")
        // Data prepended, and another central directory where the unshifted offset points.
        let plain = Self.build([Self.a, Self.b])
        let cdOffset = Int(plain.count - 22 - 2 * (46 + 5))
        var lead = [UInt8](repeating: 0, count: cdOffset + 64)
        lead.replaceSubrange(cdOffset..<(cdOffset + 4), with: Self.le(0x0201_4B50, 4))
        // Opened as a ZIP directly: nothing at the start says it is one. Without the second
        // central directory the same prepended archive opens.
        #expect((try? open(Array(repeating: 0, count: lead.count) + plain)) != nil)
        #expect(throws: (any Error).self) { _ = try open(lead + plain) }
        do { _ = try open(lead + plain) } catch { #expect("\(error)".contains("ambiguous ZIP"), "\(error)") }
    }

    @Test func zip64EndRecordIsUnique() {  // C5
        expectAmbiguous(Self.build([Self.a, Self.b], zip64Count: 2, zip64Decoy: true), "two different ZIP64 end records")
    }
}
