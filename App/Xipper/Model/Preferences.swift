import Foundation
import XipperKit

/// User preferences (Settings window), stored in UserDefaults.
enum PrefKey {
    static let defaultFormat = "defaultFormat"
    static let zipMethod = "zipMethod"
    static let levelPreset = "levelPreset"
    static let storeCompressed = "storeAlreadyCompressed"
    static let keepMacFiles = "keepMacFiles"
    static let revealAfter = "revealInFinderAfter"
    static let recoveryAfterCreate = "par2AfterCreate"
    static let recoveryPercent = "par2Percent"
    static let propagateQuarantine = "propagateQuarantine"
    static let symlinkPolicy = "symlinkPolicy"
    static let maxRatio = "maxCompressionRatio"
    static let genomicsBGZF = "genomicsUsesBGZF"
    static let bgzfIndex = "writeBGZFIndex"
    static let useEfficiencyCores = "useEfficiencyCores"
    static let mcpFolders = "mcpAllowedFolders"
    static let mcpReadOnly = "mcpReadOnly"
    static let vaultRequiresAuth = "vaultRequiresTouchID"
    static let onboardingDone = "onboardingDone"
    static let updatesAutomatic = "updatesAutomatic"
    static let menuBarExtra = "showMenuBarExtra"
    static let sevenZipEncryptNames = "sevenZipEncryptNames"
    static let sevenZipSolid = "sevenZipSolid"
    static let xizLZMA2 = "xizLZMA2"
    static let xizAppleCodecs = "xizAppleCodecs"
    static let xizJPEG = "xizJPEG"
    static let xizDocuments = "xizDocuments"
    static let xizTables = "xizTables"
    static let xizModels = "xizModels"
    /// Signed documents (3.3): "" not asked yet, "yes" online checks allowed, "no" refused.
    static let signaturesOnline = "signaturesOnline"
    static let signaturesCountry = "signaturesCountry"
    /// Last signing choices: certificate name, time-stamp authority URL and user (never the password).
    static let signingCertificate = "signingCertificate"
    static let signingTSA = "signingTSA"
    static let signingTSAUser = "signingTSAUser"
    static let extractNested = "extractNested"
    static let zipAppleDouble = "zipAppleDouble"
    static let windowsNames = "windowsCompatibleNames"
    static let favoriteArchives = "favoriteArchives"
    static let updatesLastCheck = "updatesLastCheck"
    static let updatesAnnounced = "updatesAnnounced"
    static let xizSigningKey = "xizSigningKey"
    /// XIZ access: refuse X25519 recipients and custodians (only post-quantum keys and passwords).
    static let xizRequirePostQuantum = "xizRequirePostQuantum"
    static let xizSignerName = "xizSignerName"
    static let xizTimestampURL = "xizTimestampURL"
    static let xizCertificateCompanion = "xizCertificateCompanion"
    static let xizSignEdits = "xizSignEdits"
    /// 2.7: monthly check of the XIZ archives with a recovery record, and the list of them.
    static let xizPeriodicScrub = "xizPeriodicScrub"
    static let xizWatchList = "xizWatchList"
}

/// Speed/size trade-off shown in the UI instead of raw per-codec levels.
enum LevelPreset: String, CaseIterable, Identifiable {
    case fast, balanced, best
    var id: String { rawValue }
    var title: String {
        switch self {
        case .fast: String(localized: "Veloce")
        case .balanced: String(localized: "Normale")
        case .best: String(localized: "Massimo")
        }
    }

    /// Concrete level for a format (nil = format default).
    func level(for format: ArchiveFormat, zipMethod: ZipMethod) -> Int? {
        switch (self, format) {
        case (.balanced, _): return nil
        case (.fast, .zip): return 1
        case (.best, .zip): return zipMethod == .zstd ? 19 : 9
        case (.fast, .tarZstd), (.fast, .zstd): return 1
        case (.best, .tarZstd), (.best, .zstd): return 19
        case (.fast, .tarXz), (.fast, .xz): return 1
        case (.best, .tarXz), (.best, .xz): return 9
        // XIZ: zstd 12 in 4 MiB frames is 6× faster than 19 for a 5–6% larger archive
        // (468 MB corpus: 1.5 s against 9.5 s); 19 stays available from the CLI.
        case (.best, .xiz): return 12
        case (.best, .tarLz4), (.best, .lz4): return 12
        case (.best, .tarBrotli), (.best, .brotli): return 11
        case (.fast, _): return 1
        case (.best, _): return 9
        }
    }
}

enum Preferences {
    static var defaults: UserDefaults { .standard }

    static func register() {
        defaults.register(defaults: [
            PrefKey.defaultFormat: ArchiveFormat.zip.rawValue,
            PrefKey.zipMethod: "deflate",
            PrefKey.levelPreset: LevelPreset.balanced.rawValue,
            PrefKey.storeCompressed: true,
            PrefKey.keepMacFiles: false,
            PrefKey.windowsNames: true,
            PrefKey.revealAfter: true,
            PrefKey.propagateQuarantine: true,
            PrefKey.symlinkPolicy: "inside",
            PrefKey.maxRatio: 1000.0,
            PrefKey.genomicsBGZF: true,
            PrefKey.bgzfIndex: false,
            PrefKey.useEfficiencyCores: false,
            PrefKey.mcpReadOnly: false,
            PrefKey.vaultRequiresAuth: true,
            PrefKey.updatesAutomatic: true,
            PrefKey.sevenZipEncryptNames: true,
            PrefKey.sevenZipSolid: true,
            PrefKey.xizLZMA2: false,
            PrefKey.xizAppleCodecs: false,
            PrefKey.xizJPEG: false,
            PrefKey.xizDocuments: false,
            PrefKey.xizTables: false,
            PrefKey.xizModels: false,
            PrefKey.signaturesOnline: "",
            PrefKey.signaturesCountry: "IT",
            PrefKey.extractNested: false,
            PrefKey.recoveryAfterCreate: false,
            PrefKey.recoveryPercent: 10.0,
        ])
    }

    static var workload: Workload { defaults.bool(forKey: PrefKey.useEfficiencyCores) ? .background : .interactive }

    /// PAR2 redundancy, percent of the archive (5, 10 or 20 in Settings).
    static var recoveryPercent: Double { min(100, max(1, defaults.double(forKey: PrefKey.recoveryPercent))) }

    static var zipMethod: ZipMethod {
        defaults.string(forKey: PrefKey.zipMethod).flatMap(ZipMethod.init(name:)) ?? .deflate
    }

    static func createOptions(format: ArchiveFormat, preset: LevelPreset, password: String?) -> CreateOptions {
        var o = CreateOptions()
        o.format = format
        o.zipMethod = zipMethod
        o.level = preset.level(for: format, zipMethod: o.zipMethod)
        o.password = format.supportsPassword ? password : nil
        o.storeAlreadyCompressed = defaults.bool(forKey: PrefKey.storeCompressed)
        o.scan.excludeMacMetadata = !defaults.bool(forKey: PrefKey.keepMacFiles)
        o.genomicsUsesBGZF = defaults.bool(forKey: PrefKey.genomicsBGZF)
        o.writeBGZFIndex = defaults.bool(forKey: PrefKey.bgzfIndex)
        o.zipAppleDouble = defaults.bool(forKey: PrefKey.zipAppleDouble)
        o.windowsCompatibleNames = defaults.bool(forKey: PrefKey.windowsNames)
        o.encryptFileNames = defaults.bool(forKey: PrefKey.sevenZipEncryptNames)
        // nil = automatic solid blocks; 0 = one block per file.
        o.solidBlockSize = defaults.bool(forKey: PrefKey.sevenZipSolid) ? nil : 0
        // XIZ 1.4: «Massimo» with LZMA2 instead of zstd 12, when chosen in Settings.
        if format == .xiz, preset == .best, defaults.bool(forKey: PrefKey.xizLZMA2) { o.xizCodec = .lzma2 }
        // XIZ 1.8 (macOS 27): «Massimo» with LZRAVEN, the other levels with LZMESH; before LZMA2.
        if format == .xiz, XizCodec.appleCodecsAvailable, defaults.bool(forKey: PrefKey.xizAppleCodecs) {
            o.xizCodec = preset == .best ? .lzraven : .lzmesh
        }
        // XIZ 1.6: JPEG photos recompressed with brunsli, at every level that compresses.
        if format == .xiz, defaults.bool(forKey: PrefKey.xizJPEG) { o.xizJPEG = true }
        // XIZ 1.9: PNG, PDF and Office documents with their Deflate streams recompressed.
        if format == .xiz, defaults.bool(forKey: PrefKey.xizDocuments) { o.xizDocuments = true }
        // XIZ 1.11: CSV, TSV and BED tables compressed column by column with OpenZL.
        if format == .xiz, defaults.bool(forKey: PrefKey.xizTables) { o.xizTables = true }
        // XIZ 1.11: AI model weights (safetensors, PyTorch) tensor by tensor with OpenZL.
        if format == .xiz, defaults.bool(forKey: PrefKey.xizModels) { o.xizModels = true }
        o.workload = workload
        return o
    }

    static func extractOptions(password: String?) -> ExtractOptions {
        var o = ExtractOptions()
        o.password = password
        o.propagateQuarantine = defaults.bool(forKey: PrefKey.propagateQuarantine)
        o.symlinks = switch defaults.string(forKey: PrefKey.symlinkPolicy) {
        case "all": .allowAll
        case "none": .skipAll
        default: .insideDestinationOnly
        }
        o.limits.maxCompressionRatio = defaults.double(forKey: PrefKey.maxRatio)
        if defaults.bool(forKey: PrefKey.extractNested) { o.nestedDepth = 3 }
        o.workload = workload
        return o
    }
}

extension ArchiveFormat {
    /// Name shown in menus.
    var displayName: String {
        switch self {
        case .zip: "ZIP"
        case .tar: "tar"
        case .tarGzip: "tar.gz"
        case .tarBzip2: "tar.bz2"
        case .tarXz: "tar.xz"
        case .tarZstd: "tar.zst"
        case .gzip: "gzip (.gz)"
        case .bgzf: "BGZF (bgzip)"
        case .bzip2: "bzip2 (.bz2)"
        case .xz: "xz (.xz)"
        case .zstd: "zstd (.zst)"
        case .sevenZip: "7z"
        case .tarLz4: "tar.lz4"
        case .lz4: "lz4 (.lz4)"
        case .tarBrotli: "tar.br"
        case .brotli: "brotli (.br)"
        case .cpio: "cpio"
        case .appleArchive: "Apple Archive (.aar)"
        case .xiz: "XIZ"
        case .rar: "RAR"
        case .iso: "ISO"
        case .dmg: "DMG"
        }
    }

    /// Formats offered when compressing several items or a folder.
    static let multiItem: [ArchiveFormat] = [.zip, .sevenZip, .xiz, .tarZstd, .tarGzip, .tarXz, .tarBzip2, .tarLz4, .tarBrotli, .tar, .appleArchive, .cpio]
    static let singleFile: [ArchiveFormat] = [.gzip, .bgzf, .zstd, .xz, .bzip2, .lz4, .brotli]
}

extension Int64 {
    var byteText: String { ByteCountFormatter.string(fromByteCount: self, countStyle: .file) }
}

extension Double {
    /// Compressed / original as a percentage; "<1%" rather than a misleading "0%".
    var ratioText: String {
        let p = (self * 100).rounded()
        return self > 0 && p < 1 ? "<1%" : "\(Int(p))%"
    }
}
