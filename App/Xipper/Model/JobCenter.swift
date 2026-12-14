import AppKit
import Foundation
import Observation
import XipperKit

/// Everything the extraction sheet (3.2) can choose.
struct ExtractRequest: @unchecked Sendable {
    var archive: URL
    /// nil = next to the archive.
    var destination: URL?
    var mode: ExtractionMode = .smart
    var selection: Set<String>?
    var flatten = false
    var overwrite: OverwritePolicy = .keepBoth
    /// nil = the "reveal in Finder" preference.
    var reveal: Bool?
    var password: String?
    var ratioOverride: Double?
    /// "Estrai comunque" (6.2): write at most this many bytes, then stop and discard everything.
    var capBytes: Int64?
}

/// XIZ 1.3 choices of a creation: access policy and signer.
struct XizExtras: @unchecked Sendable {
    var access: XizAccess?
    var signer: XizSigner?
    /// XIZ 1.14: the password is bound to this factor (saved by the user as a .xizfactor file).
    var factor: [UInt8]?
    /// 3.5: the strong Argon2id profile for the password.
    var kdf: XizKDFProfile?
}

/// One background operation shown in the jobs HUD.
@MainActor
@Observable
final class Job: Identifiable {
    enum Kind {
        case create(sources: [URL], destination: URL, format: ArchiveFormat, preset: LevelPreset, password: String?, xiz: XizExtras? = nil)
        case extract(ExtractRequest)
        case test(archive: URL, password: String?)
        /// «Cambia formato»: `source` into a new archive at `target` in `format`.
        case convert(source: URL, target: URL, format: ArchiveFormat, password: String?, trashOriginal: Bool, littleSpace: Bool = false)
        /// An interrupted little-space conversion, finished from its journal.
        case resumeConversion(journal: URL, source: URL, target: URL, password: String?)
    }

    enum State {
        case running
        case finished(String)
        case failed(String)
        case cancelled
        /// Encrypted archive and no (or a wrong) password: the UI asks and calls `retry`.
        case needsPassword(wrong: Bool)
        /// A safety limit stopped the extraction before writing anything (possible zip bomb).
        case needsOverride(String)
    }

    let id = UUID()
    let kind: Kind
    let title: String
    let symbol: String
    var state: State = .running
    var progress: ProgressSnapshot?
    /// Archive or folder produced, for "Mostra nel Finder".
    var output: URL?
    /// Verification details / skipped entries for the result sheet.
    var report: [SkippedEntry] = []
    var verifyOK: Bool?
    /// Waiting for the user to resolve a "file already exists" conflict.
    var paused = false
    /// Final numbers of a creation, for the completion panel (2.5).
    var writeReport: WriteReport?
    /// Why a job failed, when the UI can say something specific (2.8).
    var failure: Failure?
    /// Full results, for the verification and blocked-items views (5.2, 6.3).
    var testReport: TestReport?
    var extractReport: ExtractReport?
    var capBytes: Int64? { if case let .extract(r) = kind { r.capBytes } else { nil } }
    /// Entries blocked by the extraction guards (6.3).
    var blocked: [SkippedEntry] { report.filter(\.problem.isSecurityBlock) }
    /// ZIP created with ZipCrypto instead of AES-256 (chosen after the 2.7 warning).
    var legacyZipCrypto = false
    /// Save the password in the Keychain once the job succeeds (4.2).
    var rememberPassword = false
    /// The password came from the Keychain: a wrong one is forgotten, not retried.
    var passwordFromVault = false

    /// The archive the job reads, or the one it creates.
    var archive: URL? {
        switch kind {
        case let .create(_, dest, _, _, _, _): output ?? dest
        case let .extract(r): r.archive
        case let .test(a, _): a
        case let .convert(source, target, _, _, _, _), let .resumeConversion(_, source, target, _): output ?? (isRunning ? source : target)
        }
    }

    var password: String? {
        switch kind {
        case let .create(_, _, _, _, p, _): p
        case let .extract(r): r.password
        case let .test(_, p): p
        case let .convert(_, _, _, p, _, _), let .resumeConversion(_, _, _, p): p
        }
    }

    /// What the user can do about a failed extraction or verification, offered as buttons next
    /// to the error instead of a message alone.
    enum Remedy: Hashable {
        /// A part of a split archive is missing: pick it, wherever it is.
        case locate(missing: String)
        /// The archive is damaged and PAR2 recovery data sits next to it.
        case repair
        /// A damaged ZIP without recovery data: rebuild its directory from the local headers.
        case rebuildZip
        /// The destination cannot take the files: choose another folder.
        case extractElsewhere
        /// The volume went away: try again once it is back.
        case retry
    }

    var remedies: [Remedy] = []
    /// Links standing in for a part the user located elsewhere, removed when the job ends.
    var temporaryLinks: [String] = []

    enum Failure: Equatable {
        case diskFull(available: Int64?)
        case permission
        case readOnly
        case volumeGone
        case other
    }

    /// Where the job writes (for free-space checks and "Salva altrove").
    var destinationFolder: URL? {
        switch kind {
        case let .create(_, dest, _, _, _, _): dest.deletingLastPathComponent()
        case let .extract(r): r.destination ?? r.archive.deletingLastPathComponent()
        case .test: nil
        case let .convert(_, target, _, _, _, _), let .resumeConversion(_, _, target, _): target.deletingLastPathComponent()
        }
    }
    let started = Date()
    fileprivate let cancel = CancellationToken()

    /// Speed averaged over the last 3 seconds, refreshed at most 4 times a second (2.4); the
    /// whole-job average while a multi-threaded encoder is between blocks.
    private(set) var smoothedSpeed: Double = 0
    @ObservationIgnored private var samples: [(Date, Int64)] = []
    @ObservationIgnored private var lastSpeedUpdate = Date.distantPast
    /// For VoiceOver (2.7): the last quarter of progress announced.
    @ObservationIgnored var announcedQuarter = 0

    func record(_ p: ProgressSnapshot) {
        progress = p
        let now = Date()
        samples.append((now, p.completedBytes))
        // Keep one sample at least a second old as the reference, even across encoder stalls.
        while samples.count > 2 && now.timeIntervalSince(samples[1].0) >= 3 { samples.removeFirst() }
        JobFeedback.update(JobCenter.shared.jobs)
        guard now.timeIntervalSince(lastSpeedUpdate) >= 0.25, let first = samples.first else { return }
        lastSpeedUpdate = now
        let dt = now.timeIntervalSince(first.0)
        let recent = dt > 0.05 ? Double(p.completedBytes - first.1) / dt : 0
        smoothedSpeed = recent > 0 ? recent : p.bytesPerSecond
    }

    /// Seconds left at the current speed, if meaningful.
    var eta: Double? {
        guard let p = progress, p.totalBytes > 0, smoothedSpeed > 0 else { return nil }
        return Double(p.totalBytes - p.completedBytes) / smoothedSpeed
    }

    init(kind: Kind) {
        self.kind = kind
        switch kind {
        case let .create(_, dest, _, _, _, _): title = dest.lastPathComponent; symbol = "arrow.down.right.and.arrow.up.left"
        case let .extract(r): title = r.archive.lastPathComponent; symbol = "arrow.down.to.line"
        case let .test(archive, _): title = archive.lastPathComponent; symbol = "checkmark.shield"
        case let .convert(_, target, _, _, _, _), let .resumeConversion(_, _, target, _): title = target.lastPathComponent; symbol = "arrow.triangle.2.circlepath"
        }
    }

    var isRunning: Bool { if case .running = state { true } else { false } }

    var verb: String {
        switch kind {
        case .create: String(localized: "Compressione")
        case .extract: String(localized: "Estrazione")
        case .test: String(localized: "Verifica")
        case .convert, .resumeConversion: String(localized: "Cambio di formato")
        }
    }

    func cancelJob() { cancel.cancel() }

    /// Paused by the user (7.1): workers wait at their next check; the activity is released meanwhile.
    var userPaused = false
    func togglePause() {
        userPaused.toggle()
        if userPaused { cancel.pause() } else { cancel.resume() }
    }
}

/// Runs XipperKit operations off the main thread and publishes their progress.
@MainActor
@Observable
final class JobCenter {
    static let shared = JobCenter()
    private(set) var jobs: [Job] = []
    /// Jobs shown in a window's own panel (2.4): the HUD does not repeat them.
    var focused = Set<UUID>()
    /// Keeps App Nap from throttling progress updates (and the Mac from idle-sleeping)
    /// while any job runs, as the Finder does during copies.
    @ObservationIgnored private var activity: NSObjectProtocol?

    fileprivate func jobsChanged() {
        let running = jobs.contains(where: \.isRunning)
        if running && activity == nil {
            activity = ProcessInfo.processInfo.beginActivity(options: .userInitiated, reason: String(localized: "Xipper: archivio in elaborazione"))
        } else if !running, let a = activity {
            ProcessInfo.processInfo.endActivity(a)
            activity = nil
        }
        JobFeedback.update(jobs, force: true)
    }

    @discardableResult
    func start(_ kind: Job.Kind, legacyZipCrypto: Bool = false) -> Job {
        let job = Job(kind: kind)
        job.legacyZipCrypto = legacyZipCrypto
        jobs.append(job)
        jobsChanged()
        JobFeedback.announce(String(localized: "Lavoro avviato: \(job.verb) di \(job.title)"))
        run(job, kind)
        return job
    }

    /// "Salva altrove…": runs the same creation into another folder.
    func relocate(_ job: Job, to folder: URL) {
        guard case let .create(sources, dest, format, preset, password, xiz) = job.kind else { return }
        remove(job)
        // The panel closes: the new job is followed in the HUD.
        focused.remove(job.id)
        let new = start(.create(sources: sources, destination: uniqueURL(folder.appendingPathComponent(dest.lastPathComponent)),
                                format: format, preset: preset, password: password, xiz: xiz), legacyZipCrypto: job.legacyZipCrypto)
        new.rememberPassword = job.rememberPassword
    }

    func remove(_ job: Job) {
        PasswordPrompt.close(job.id)
        jobs.removeAll { $0.id == job.id }
        jobsChanged()
    }
    func clearFinished() {
        for job in jobs where !job.isRunning { PasswordPrompt.close(job.id) }
        jobs.removeAll { !$0.isRunning }
    }

    /// A job that ended well leaves the floating HUD (no Xipper window open, e.g. a Finder action)
    /// after a few seconds, as a notification does; failures and jobs that need the user stay.
    fileprivate func dismissLater(_ job: Job) {
        switch job.state {
        case .finished, .cancelled: break
        default: return
        }
        guard job.blocked.isEmpty, !focused.contains(job.id) else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            guard let self, HUDPanel.isShowing, self.jobs.contains(where: { $0.id == job.id }), !job.isRunning else { return }
            self.remove(job)
        }
    }

    /// Re-runs a job that stopped for a password or a safety override.
    @discardableResult
    func retry(_ job: Job, password: String? = nil, ratioOverride: Double? = nil, remember: Bool = false, fromVault: Bool = false,
               destination: URL? = nil) -> Job {
        let kind: Job.Kind
        switch job.kind {
        case var .extract(r):
            if let password { r.password = password }
            if let destination { r.destination = destination }
            if let ratioOverride { r.ratioOverride = ratioOverride }
            kind = .extract(r)
        case let .test(a, p): kind = .test(archive: a, password: password ?? p)
        case let .convert(s, t, f, p, trash, little):
            kind = .convert(source: s, target: t, format: f, password: password ?? p, trashOriginal: trash, littleSpace: little)
        case let .resumeConversion(j, s, t, p): kind = .resumeConversion(journal: j, source: s, target: t, password: password ?? p)
        case .create: kind = job.kind
        }
        remove(job)
        let new = start(kind, legacyZipCrypto: job.legacyZipCrypto)
        new.rememberPassword = remember || job.rememberPassword
        new.passwordFromVault = fromVault
        return new
    }

    /// "Individua…": the user picks the missing part; a link with the expected name stands in for
    /// it while the job runs again.
    func locate(_ job: Job, missing: String) {
        let name = (missing as NSString).lastPathComponent
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.message = String(localized: "Dov'è “\(name)”? Scegli la parte mancante dell'archivio.")
        panel.prompt = String(localized: "Usa questa parte")
        panel.directoryURL = URL(fileURLWithPath: (missing as NSString).deletingLastPathComponent)
        guard panel.runModal() == .OK, let picked = panel.url?.standardizedFileURL else { return }
        var link: String?
        if picked.path != missing {
            do {
                try FileManager.default.createSymbolicLink(atPath: missing, withDestinationPath: picked.path)
                link = missing
            } catch {
                let alert = NSAlert()
                alert.messageText = String(localized: "Impossibile usare “\(picked.lastPathComponent)”")
                alert.informativeText = String(localized: "Copia la parte nella cartella dell'archivio con il nome “\(name)” e riprova.")
                alert.runModal()
                return
            }
        }
        let new = retry(job)
        if let link { new.temporaryLinks = [link] }
    }

    /// "Ripara": PAR2 repair next to the archive, then the same job again.
    func repairAndRetry(_ job: Job) {
        guard let archive = job.archive else { return }
        ArchiveActions.repair(archive) { [weak self] in self?.retry(job) }
    }

    /// "Estrai altrove…": the same extraction into another folder.
    func extractElsewhere(_ job: Job) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.prompt = String(localized: "Estrai qui")
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        retry(job, destination: folder)
    }

    private func run(_ job: Job, _ kind: Job.Kind) {
        let token = job.cancel
        let legacy = job.legacyZipCrypto
        let progress: ProgressHandler = { [weak job] snapshot in
            Task { @MainActor in job?.record(snapshot) }
        }
        let pause: @Sendable (Bool) -> Void = { [weak job] on in
            Task { @MainActor in job?.paused = on }
        }
        Task.detached(priority: .userInitiated) {
            let outcome: Outcome
            do {
                outcome = try Self.perform(kind, legacyZipCrypto: legacy, progress: progress, pause: pause, cancel: token)
            } catch {
                outcome = .error(error)
            }
            await MainActor.run {
                job.apply(outcome)
                JobCenter.shared.jobsChanged()
                JobFeedback.announceEnd(of: job)
                JobFeedback.notifyEnd(of: job)
                if !job.blocked.isEmpty { BlockedEntriesWindow.show(job) }
                BackgroundSession.jobEnded(JobCenter.shared.jobs)
                JobCenter.shared.dismissLater(job)
            }
        }
    }

    enum Outcome: Sendable {
        case created(WriteReport, URL)
        case extracted(ExtractReport)
        case tested(TestReport)
        case converted(FormatChangeReport)
        case error(any Error)
    }

    nonisolated private static func perform(_ kind: Job.Kind, legacyZipCrypto: Bool, progress: @escaping ProgressHandler,
                                            pause: @escaping @Sendable (Bool) -> Void,
                                            cancel: CancellationToken) throws -> Outcome {
        switch kind {
        case let .create(sources, dest, format, preset, password, xiz):
            var options = Preferences.createOptions(format: format, preset: preset, password: password)
            options.xizAccess = xiz?.access
            options.xizSigner = xiz?.signer
            options.xizPasswordFactor = xiz?.factor
            if let kdf = xiz?.kdf { options.xizKDFProfile = kdf }
            options.legacyZipCrypto = legacyZipCrypto
            let recovery = Preferences.defaults.bool(forKey: PrefKey.recoveryAfterCreate)
            // XIZ keeps its recovery data inside (2.7); the other formats get PAR2 files.
            if recovery && format == .xiz { options.xizRecovery = Preferences.recoveryPercent }
            let r = try Xipper.create(from: sources, to: dest, options: options, progress: progress, cancel: cancel)
            if recovery && format == .xiz {
                XizWatch.remember(dest)
            } else if recovery {
                try PAR2.create(for: [dest], redundancy: Preferences.recoveryPercent, cancel: cancel)
            }
            return .created(r, dest)
        case let .extract(r):
            var options = Preferences.extractOptions(password: r.password)
            options.selection = r.selection
            options.flatten = r.flatten
            options.overwrite = r.overwrite
            options.trashReplacedFiles = true
            if let ratio = r.ratioOverride { options.limits.maxCompressionRatio = ratio }
            if let cap = r.capBytes {
                options.limits.maxCompressionRatio = .infinity
                options.limits.maxTotalBytes = cap
                options.limits.stopAtLimit = true
                // Always on for an override, cannot be disabled (6.2).
                options.limits.minFreeFraction = 0.10
            }
            if let dest = r.destination, r.mode == .into {
                try FileManager.default.createDirectory(at: dest, withIntermediateDirectories: true)
                if r.overwrite == .ask {
                    let planned = (try? Xipper.plannedConflicts(r.archive, into: dest, selection: r.selection, flatten: r.flatten).count) ?? 0
                    let remaining = ConflictCounter(planned)
                    options.conflictHandler = { conflict in
                        pause(true)
                        defer { pause(false) }
                        return ConflictPrompt.ask(conflict, folder: dest.lastPathComponent, others: remaining.next())
                    }
                }
            }
            return .extracted(try Xipper.extract(r.archive, to: r.destination, mode: r.mode, options: options, progress: progress, cancel: cancel))
        case let .test(archive, password):
            return .tested(try Xipper.test(archive, password: password, workload: Preferences.workload, progress: progress, cancel: cancel))
        case let .convert(source, target, format, password, trash, little):
            var options = Preferences.createOptions(format: format, preset: .balanced, password: nil)
            options.overwrite = false
            if little {
                return .converted(try Xipper.convertWithLittleSpace(source, to: target, password: password, options: options,
                                                                    progress: progress, cancel: cancel))
            }
            return .converted(try Xipper.convert(source, to: target, password: password, options: options, trashOriginal: trash,
                                                 progress: progress, cancel: cancel))
        case let .resumeConversion(journal, _, _, password):
            return .converted(try Xipper.resumeConversion(journal, password: password, progress: progress, cancel: cancel))
        }
    }
}

extension Job.Kind: @unchecked Sendable {}

extension Job {
    /// «Copia come comando»: the `xipper` command doing what this job does, with the same
    /// settings `JobCenter.perform` uses (passwords are asked by the command, never written).
    var shellCommand: ShellCommand {
        switch kind {
        case let .create(sources, dest, format, preset, password, xiz):
            var o = Preferences.createOptions(format: format, preset: preset, password: password)
            o.xizAccess = xiz?.access
            o.xizSigner = xiz?.signer
            o.legacyZipCrypto = legacyZipCrypto
            let recovery = Preferences.defaults.bool(forKey: PrefKey.recoveryAfterCreate) ? Preferences.recoveryPercent : nil
            return .create(sources, to: dest, options: o, recoveryPercent: recovery)
        case let .extract(r):
            var o = Preferences.extractOptions(password: r.password)
            o.selection = r.selection
            o.flatten = r.flatten
            o.overwrite = r.overwrite
            return .extract(r.archive, to: r.destination, mode: r.mode, options: o)
        case let .test(archive, password):
            return .test(archive, password: password != nil)
        case let .convert(source, target, format, password, trash, little):
            return .convert(source, to: target, options: Preferences.createOptions(format: format, preset: .balanced, password: nil),
                            password: password != nil, trashOriginal: trash, littleSpace: little)
        case let .resumeConversion(_, source, target, password):
            return .convert(source, to: target, options: Preferences.createOptions(format: .xiz, preset: .balanced, password: nil),
                            password: password != nil, trashOriginal: false, littleSpace: true)
        }
    }

    /// Copies the command; what it cannot express is shown first.
    func copyShellCommand() {
        let c = shellCommand
        let tool = CommandLineTool.status.installed ? "xipper" : CommandLineTool.helper
        var text = c.line(executable: tool)
        if !c.notes.isEmpty { text = c.notes.map { "# " + $0 }.joined(separator: "\n") + "\n" + text }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

/// Conflicts still expected after the current one ("Applica agli altri N conflitti").
final class ConflictCounter: @unchecked Sendable {
    private var left: Int
    private let lock = NSLock()
    init(_ total: Int) { left = total }
    func next() -> Int {
        lock.lock(); defer { lock.unlock() }
        left = max(0, left - 1)
        return left
    }
}

extension Job {
    fileprivate func apply(_ outcome: JobCenter.Outcome) {
        defer {
            if rememberPassword, case .finished = state, let pw = password, let archive { PasswordVault.save(pw, for: archive) }
            for link in temporaryLinks where (try? FileManager.default.destinationOfSymbolicLink(atPath: link)) != nil { unlink(link) }
            temporaryLinks = []
        }
        switch outcome {
        case let .created(r, url):
            output = url
            writeReport = r
            let ratio = r.inputBytes > 0 ? Double(r.outputBytes) / Double(r.inputBytes) * 100 : 0
            state = .finished(String(localized: "\(r.entries) elementi · \(r.inputBytes.byteText) → \(r.outputBytes.byteText) (\(Int(ratio.rounded()))%)"))
            revealIfWanted()
        case let .extracted(r):
            output = r.destination
            report = r.skipped
            extractReport = r
            var s = String(localized: "\(r.files) file") + " · \(r.bytes.byteText)"
            if !r.skipped.isEmpty { s += " · " + String(localized: "\(r.skipped.count) saltati") }
            if !r.deceptive.isEmpty { s += " · " + String(localized: "⚠️ \(r.deceptive.count) nomi ingannevoli") }
            state = .finished(s)
            revealIfWanted()
        case let .converted(r):
            output = r.output
            var s = r.originalReleased ? r.outputBytes.byteText
                : "\(r.plan.copied) " + String(localized: "copiati") + " · \(r.plan.recompressed) " + String(localized: "ricompressi") + " · \(r.outputBytes.byteText)"
            if r.originalTrashed { s += " · " + String(localized: "originale nel Cestino") }
            if r.originalReleased { s += " · " + String(localized: "verificato, originale sostituito") }
            state = .finished(s)
            revealIfWanted()
        case let .tested(r):
            report = r.failures
            testReport = r
            verifyOK = r.isOK
            state = r.isOK ? .finished(String(localized: "Integro · \(r.entries) elementi verificati")) : .failed(String(localized: "\(r.failures.count) problemi trovati"))
        case let .error(e):
            switch e as? XipperError {
            case .cancelled?: state = .cancelled
            case .passwordRequired?:
                state = .needsPassword(wrong: false)
                if let archive, PasswordVault.has(archive) {
                    Task {
                        if let pw = await PasswordVault.password(for: archive) {
                            JobCenter.shared.retry(self, password: pw, fromVault: true)
                        } else {
                            PasswordPrompt.ask(for: self)  // Touch ID cancelled: type it
                        }
                    }
                } else {
                    Task { PasswordPrompt.ask(for: self) }
                }
            case .wrongPassword?:
                if passwordFromVault, let archive { PasswordVault.remove(for: archive) }
                state = .needsPassword(wrong: true)
                Task { PasswordPrompt.ask(for: self) }
            case .limitExceeded? where capBytes != nil:
                state = .failed(String(localized: "Estrazione fermata al limite di \(capBytes!.byteText): i dati scritti sono stati eliminati"))
            case let .limitExceeded(m)?:
                state = .needsOverride(m)
                if case let .extract(r) = kind {
                    Task { ZipBombPrompt.ask(for: self, request: r) }
                }
            case .insufficientSpace? where capBytes != nil:
                state = .failed(String(localized: "Estrazione fermata: sul disco resterebbe meno del 10% di spazio libero. I dati scritti sono stati eliminati"))
            case let .insufficientSpace(needed, available)?:
                failure = .diskFull(available: available)
                state = .failed(String(localized: "Spazio su disco insufficiente: servono \(needed.byteText), liberi \(max(0, available).byteText)"))
            case let .io(_, _, err)? where [ENOSPC, EDQUOT].contains(err):
                failure = .diskFull(available: freeSpace)
                state = .failed(String(localized: "Spazio su disco esaurito"))
            case let .io(_, path, err)? where [EACCES, EPERM].contains(err):
                failure = .permission
                state = .failed(path.map { String(localized: "Permessi insufficienti per \(($0 as NSString).lastPathComponent)") } ?? String(localized: "Permessi insufficienti"))
            case .io(_, _, EROFS)?:
                failure = .readOnly
                state = .failed(String(localized: "Il volume di destinazione è in sola lettura"))
            case let .io(_, _, err)? where [ENXIO, ENODEV, EIO].contains(err):
                failure = .volumeGone
                state = .failed(String(localized: "Il volume non è più disponibile"))
            case let x?:
                failure = .other
                state = .failed(Self.localized(x))
            case nil: state = .failed(e.localizedDescription)
            }
            if let x = e as? XipperError { suggestRemedies(for: x) }
        }
    }

    /// Remedies for an extraction or verification that failed (creation has its own panel).
    private func suggestRemedies(for e: XipperError) {
        guard let archive else { return }
        var isExtract = false
        switch kind {
        case .create, .convert, .resumeConversion: return
        case .extract: isExtract = true
        case .test: break
        }
        switch e {
        case .corrupt, .truncated, .integrity, .checksumMismatch:
            if let missing = Xipper.missingVolume(of: archive), !FileManager.default.fileExists(atPath: missing) {
                remedies = [.locate(missing: missing)]
                state = .failed(String(localized: "Manca la parte “\((missing as NSString).lastPathComponent)” dell'archivio"))
            } else if ArchiveActions.hasRecovery(archive) {
                remedies = [.repair]
            } else if ArchiveFormat.inferred(fromFileName: archive.lastPathComponent) == .zip {
                remedies = [.rebuildZip]
            }
        case .insufficientSpace where isExtract:
            remedies = [.extractElsewhere]
        case let .io(_, _, err) where isExtract && [EACCES, EPERM, EROFS, ENOSPC, EDQUOT].contains(err):
            remedies = [.extractElsewhere]
        case let .io(_, _, err) where [ENXIO, ENODEV, EIO].contains(err):
            remedies = [.retry]
        default:
            break
        }
    }

    /// Free space where the job writes ("important usage" capacity, as the Finder shows).
    var freeSpace: Int64? {
        guard let folder = destinationFolder,
              let v = try? folder.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey]) else { return nil }
        return v.volumeAvailableCapacityForImportantUsage
    }

    private func revealIfWanted() {
        var wanted = Preferences.defaults.bool(forKey: PrefKey.revealAfter)
        if case let .extract(r) = kind, let explicit = r.reveal { wanted = explicit }
        // A job shown in its own panel offers "Mostra nel Finder" instead.
        if JobCenter.shared.focused.contains(id) { wanted = false }
        guard let output, wanted else { return }
        NSWorkspace.shared.activateFileViewerSelecting([output])
    }

    /// Italian messages for the errors users can act on; the technical text otherwise.
    nonisolated static func localized(_ e: XipperError) -> String {
        switch e {
        case let .alreadyExists(p): String(localized: "Esiste già: \((p as NSString).lastPathComponent)")
        case let .unsupported(m): String(localized: "Formato non supportato: \(m)")
        case let .corrupt(m): String(localized: "Archivio danneggiato: \(m)")
        case let .integrity(entry, _): String(localized: "Dati non integri in \(entry)")
        case let .io(op, path, errno): String(localized: "Errore di disco (\(op)) \(path.map { ($0 as NSString).lastPathComponent } ?? ""): \(String(cString: strerror(errno)))")
        default: e.description
        }
    }
}
