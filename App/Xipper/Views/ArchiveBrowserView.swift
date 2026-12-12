import SwiftUI
import UniformTypeIdentifiers
import XipperKit

/// Archive browser: system sidebar and toolbar (glass by default), opaque Table content,
/// inspector with details and a quick preview.
struct ArchiveBrowserView: View {
    let url: URL
    @Environment(JobCenter.self) private var jobs
    @State private var model: ArchiveModel
    @State private var selection = Set<BrowserItem.ID>()
    /// Checkboxes on the rows: several entries selected without ⌘ or ⇧ (touch screens).
    @State private var selecting = false
    @State private var showInspector = true
    @State private var sortOrder = [KeyPathComparator(\BrowserItem.name)]
    @State private var extractSheet: ExtractSheetRequest?
    @State private var convertSheet = false
    /// A little-space conversion of this archive that was interrupted.
    @State private var interrupted: LowSpaceConversionStatus?
    @State private var quickLook = EntryPreviewController()
    /// The verification started here (or opened from the HUD): its result replaces the content (5.2).
    @State private var verifyJob: Job?
    @State private var showDamaged = false
    @State private var intactReport: Job?
    @AppStorage(PrefKey.favoriteArchives) private var favoritesRaw = ""
    @Environment(AppState.self) private var appState
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// Asking the password of encrypted entries (wrong = the last one did not work).
    @State private var passwordPrompt: PasswordPrompt?
    /// An edit, recovery or repair in progress (shown in the status bar).
    @State private var working: String?
    @State private var rekeying = false
    /// Bumped when recovery files appear, so the inspector looks again.
    @State private var recoveryRevision = 0
    /// XIZ 1.3: unlocking with several credentials (custodians, identities).
    @State private var showXizUnlock = false

    struct PasswordPrompt: Identifiable {
        let id = UUID()
        let wrong: Bool
        let then: () -> Void
    }

    struct ExtractSheetRequest: Identifiable {
        let id = UUID()
        let selection: Set<String>?
    }

    init(url: URL) {
        self.url = url
        _model = State(initialValue: ArchiveModel(url: url))
    }

    var body: some View {
        NavigationSplitView {
            FolderSidebar(model: model)
                .navigationSplitViewColumnWidth(min: 180, ideal: 220)
        } detail: {
            content
                .inspector(isPresented: Binding(get: { showInspector && !showDamaged }, set: { showInspector = $0 })) {
                    inspectorView
                        .inspectorColumnWidth(min: 240, ideal: 262)
                }
        }
        .navigationTitle(showDamaged ? String(localized: "Verifica di \(url.lastPathComponent)") : url.lastPathComponent)
        .navigationSubtitle(showDamaged ? "" : pausedExtraction ?? (model.currentFolder.isEmpty ? subtitle : "/" + model.currentFolder))
        .sheet(item: $intactReport) { ReportSheet(job: $0) }
        .onReceive(NotificationCenter.default.publisher(for: .xipperArchiveDidChange)) { note in
            if (note.object as? URL)?.standardizedFileURL == url.standardizedFileURL { Task { await model.load() } }
        }
        .onChange(of: verifyJob?.verifyOK) { _, ok in
            guard let job = verifyJob, let ok else { return }
            if ok { intactReport = job } else { withAnimation(reduceMotion ? nil : .default) { showDamaged = true } }
        }
        .onChange(of: appState.reportRequests[url], initial: true) { _, id in
            guard let id, let job = jobs.jobs.first(where: { $0.id == id }) else { return }
            appState.reportRequests[url] = nil
            verifyJob = job
            if job.verifyOK == false { showDamaged = true }
        }
        .sheet(isPresented: $convertSheet) {
            ConvertSheet(archive: url, current: model.format, password: model.password).environment(jobs)
        }
        .sheet(item: $extractSheet) { req in
            ExtractSheet(archive: url, selection: req.selection, itemNames: names(for: req.selection),
                         totalSize: size(for: req.selection))
                .environment(jobs)
        }
        .sheet(item: $passwordPrompt) { prompt in
            PasswordSheet(mode: .open(wrong: prompt.wrong), archiveName: url.lastPathComponent, onDone: { pw, remember in
                guard let pw else { return }
                Task {
                    if await model.check(password: pw) {
                        model.password = pw
                        if remember { PasswordVault.save(pw, for: url) }
                        prompt.then()
                    } else {
                        passwordPrompt = PasswordPrompt(wrong: true, then: prompt.then)
                    }
                }
            }, archiveURL: url)
        }
        .sheet(isPresented: $showXizUnlock) {
            XizUnlockSheet(model: model) { passwords in
                model.password = passwords.first
                for extra in passwords.dropFirst() { XizCredentials.shared.add(password: extra) }
                Task {
                    await model.load()
                    if model.namesLocked { showXizUnlock = true }
                }
            }
        }
        .searchable(text: $model.search, placement: .toolbar, prompt: "Cerca nell'archivio")
        .toolbar { toolbar }
        .overlay(alignment: .bottomTrailing) { JobsHUD().padding(16) }
        .background { ResponderInstaller(responder: quickLook) }
        .onChange(of: selection) {
            syncQuickLook()
            quickLook.selectionChanged()
        }
        .task {
            let source = url
            interrupted = await Task.detached { Xipper.interruptedConversion(of: source) }.value
            await model.load()
            if model.namesLocked { unlockNames() }
            #if DEBUG
            if ProcessInfo.processInfo.environment["XIPPER_DEMO_EXTRACT_SHEET"] != nil {
                let firstFolder = model.folders.first.map { Set([$0]) }
                extractSheet = ExtractSheetRequest(selection: firstFolder)
            }
            if ProcessInfo.processInfo.environment["XIPPER_DEMO_VERIFY"] != nil {
                verifyJob = jobs.start(.test(archive: url, password: nil))
            }
            if let entry = ProcessInfo.processInfo.environment["XIPPER_DEMO_QUICKLOOK"] {
                model.currentFolder = (entry as NSString).deletingLastPathComponent
                selection = [entry]
                try? await Task.sleep(for: .milliseconds(500))
                syncQuickLook()
                quickLook.toggle()
            }
            #endif
        }
    }

    /// The inspector, with its actions (a property of its own: the body is too big to type-check with it).
    private var inspectorView: some View {
        let update: (() -> Void)? = editable ? { updateFromFolders() } : nil
        return ArchiveInspector(model: model, selection: selectedItems, verify: {
            verifyJob = jobs.start(.test(archive: url, password: model.password))
        }, createRecovery: {
            working = String(localized: "Creazione dei dati di recupero…")
            ArchiveActions.createRecovery(for: url) { working = nil; recoveryRevision += 1 }
        }, recoveryRevision: recoveryRevision, convert: { toCRAM in
            working = toCRAM ? String(localized: "Conversione in CRAM…") : String(localized: "Conversione in BAM…")
            ArchiveActions.convertAlignment(url, toCRAM: toCRAM) { working = nil }
        }, buildIndex: {
            working = String(localized: "Creazione dell'indice…")
            ArchiveActions.buildIndex(url) { working = nil }
        }, updateFromFolders: update)
    }

    private var subtitle: String {
        guard let f = model.format else { return "" }
        return "\(f.displayName) · " + String(localized: "\(model.fileCount) file") + " · \(model.totalSize.byteText)"
    }

    /// "archivebox Progetto.zip › Documenti", each part clickable (3.1).
    private var pathBar: some View {
        HStack(spacing: 4) {
            Button {
                model.currentFolder = ""
            } label: {
                Label(url.lastPathComponent, systemImage: "archivebox")
            }
            ForEach(Array(model.breadcrumb.enumerated()), id: \.offset) { i, name in
                Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.tertiary).accessibilityHidden(true)
                Button(name) {
                    model.currentFolder = model.breadcrumb.prefix(i + 1).joined(separator: "/")
                }
                .fontWeight(i == model.breadcrumb.count - 1 ? .semibold : .regular)
            }
            Spacer()
        }
        .buttonStyle(.borderless)
        .font(.callout)
        .lineLimit(1)
        .padding(.horizontal, 16)
        .frame(height: 28)
        .background(.bar)
    }

    /// The archive is being converted with little free space and the conversion stopped: part of
    /// it may already be in the new archive only. Resuming finishes it; giving up is possible only
    /// while nothing was released.
    private func interruptedBanner(_ s: LowSpaceConversionStatus) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "arrow.triangle.2.circlepath").foregroundStyle(.orange).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Cambio di formato in \(s.target.lastPathComponent) interrotto").fontWeight(.semibold)
                Text(s.released ? "Parte dei file è già solo nel nuovo archivio: riprendi per completarlo. L'originale non si apre più da solo."
                                : "L'originale è ancora intatto: puoi riprendere o annullare la conversione.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if s.targetEncrypted {
                    Text("Il nuovo archivio ha una password: riprendi dal Terminale con «xipper convert --to xiz --little-space --encrypt».")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if !s.released {
                Button("Annulla conversione") {
                    do {
                        try Xipper.abandonConversion(s.journal)
                        interrupted = nil
                    } catch {
                        working = (error as? XipperError)?.description ?? error.localizedDescription
                    }
                }
            }
            if !s.targetEncrypted {
                Button("Riprendi") {
                    jobs.start(.resumeConversion(journal: s.journal, source: s.source, target: s.target, password: model.password))
                    interrupted = nil
                }
                .buttonStyle(.glassProminent)
            }
        }
        .font(.callout)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(.orange.opacity(0.12))
    }

    /// 3.5: a password stanza with cheap Argon2id parameters (another writer, an old test setting):
    /// rewrapped in place with the standard ones, with the password the archive was opened with.
    private func weakKDFBanner(_ k: XizKDFParameters) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "lock.trianglebadge.exclamationmark").foregroundStyle(.orange).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("La password di questo archivio è protetta da parametri deboli").fontWeight(.semibold)
                Text(model.password == nil
                     ? "Chi ha una copia dell'archivio può provare password molto in fretta (\(k.description)). Apri i file con la password per poterla cifrare di nuovo."
                     : "Chi ha una copia dell'archivio può provare password molto in fretta (\(k.description)). Cifrarla di nuovo cambia solo la chiave, non il contenuto.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if let pw = model.password {
                Button(rekeying ? String(localized: "Cifratura…") : String(localized: "Cifra di nuovo")) {
                    rekeying = true
                    let url = url
                    Task {
                        do {
                            try await Task.detached { try Xipper.xizRekey(url, password: pw) }.value
                            await model.load()
                        } catch {
                            let alert = NSAlert()
                            alert.messageText = String(localized: "Non è stato possibile cifrare di nuovo l'archivio.")
                            alert.informativeText = (error as? XipperError)?.description ?? error.localizedDescription
                            alert.runModal()
                        }
                        rekeying = false
                    }
                }
                .disabled(rekeying)
            }
        }
        .font(.callout)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(.orange.opacity(0.12))
        .accessibilityElement(children: .combine)
    }

    /// Names disguised as documents ("fattura.pdf.app", right-to-left override): shown before
    /// anything is opened or extracted, with the name as it really is.
    private var deceptiveBanner: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("\(model.deceptive.count) nomi ingannevoli: sembrano documenti ma potrebbero essere programmi")
                    .fontWeight(.semibold)
                Text(model.deceptive.prefix(3).map { DeceptiveName.visible($0) }.joined(separator: " · "))
                    .font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2).textSelection(.enabled)
            }
            Spacer()
        }
        .font(.callout)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(.orange.opacity(0.12))
        .accessibilityElement(children: .combine)
    }

    /// "1 di 1.206 selezionati · 1,21 GB in Documenti".
    private var statusBar: some View {
        let items = model.items
        let size = items.reduce(Int64(0)) { $0 + max(0, $1.size) }
        let place = model.currentFolder.isEmpty ? url.lastPathComponent : (model.currentFolder as NSString).lastPathComponent
        return HStack {
            Text(selection.isEmpty ? String(localized: "\(items.count) elementi · \(size.byteText) in \(place)")
                                   : String(localized: "\(selection.count) di \(items.count) selezionati · \(size.byteText) in \(place)"))
                .font(.caption).foregroundStyle(.secondary).monospacedDigit()
            Spacer()
            if let working {
                ProgressView().controlSize(.mini)
                Text(working).font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 16)
        .frame(height: 24)
        .background(.bar)
    }

    /// Editing needs a format Xipper writes, a writable file (not an earlier version), the archive
    /// not mounted, and nothing else running.
    private var editable: Bool {
        ArchiveActions.canEdit(model.format) && !model.namesLocked && working == nil && MountCenter.shared.mounted(url) == nil
            && FileManager.default.isWritableFile(atPath: url.path)
    }

    /// Brings the archive in line with folders on disk: adds new and changed files, removes the
    /// missing ones (an XIZ archive keeps the previous state as a version).
    private func updateFromFolders() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = true
        panel.directoryURL = url.deletingLastPathComponent()
        panel.prompt = String(localized: "Aggiorna")
        panel.message = String(localized: "Scegli le cartelle da cui è stato creato l'archivio: Xipper aggiunge i file nuovi o cambiati e toglie quelli che non ci sono più.")
        guard panel.runModal() == .OK else { return }
        let sources = panel.urls
        withPassword(for: Set(model.entries.map(\.path))) {
            Task {
                let archive = url, pw = model.password
                guard let plan = await Task.detached(operation: { try? Xipper.updatePlan(archive, from: sources, password: pw) }).value else { return }
                let alert = NSAlert()
                if plan.isEmpty {
                    alert.messageText = String(localized: "L'archivio è già aggiornato.")
                    alert.runModal()
                    return
                }
                alert.messageText = String(localized: "Aggiornare l'archivio?")
                alert.informativeText = String(localized: "\(plan.added.count) file nuovi, \(plan.changed.count) cambiati, \(plan.removed.count) da togliere.")
                    + (model.format == .xiz ? " " + String(localized: "La versione attuale resta disponibile in «Versioni».") : "")
                alert.addButton(withTitle: String(localized: "Aggiorna"))
                alert.addButton(withTitle: String(localized: "Annulla"))
                guard alert.runModal() == .alertFirstButtonReturn else { return }
                applyEdit(plan.changes)
            }
        }
    }

    private func applyEdit(_ changes: [ArchiveChange]) {
        withPassword(for: Set(model.entries.map(\.path))) {
            Task {
                let signer = await ArchiveActions.signerForChange(model.xizInfo)
                working = String(localized: "Modifica dell'archivio…")
                ArchiveActions.edit(url, changes, password: model.password, signer: signer) {
                    working = nil
                    selection.removeAll()
                    Task { await model.load() }
                }
            }
        }
    }

    private func addFiles() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = String(localized: "Aggiungi")
        panel.message = String(localized: "Gli elementi scelti vanno nella cartella «\(model.currentFolder.isEmpty ? url.lastPathComponent : (model.currentFolder as NSString).lastPathComponent)» dell'archivio.")
        guard panel.runModal() == .OK else { return }
        add(panel.urls)
    }

    private func add(_ files: [URL]) {
        let folder = model.currentFolder
        applyEdit(files.map { .add($0, as: folder.isEmpty ? $0.lastPathComponent : folder + "/" + $0.lastPathComponent) })
    }

    private var isFavorite: Bool { favoritesRaw.split(separator: "\n").contains { String($0) == url.path } }

    private func toggleFavorite() {
        var list = favoritesRaw.split(separator: "\n").map(String.init)
        if let i = list.firstIndex(of: url.path) { list.remove(at: i) } else { list.insert(url.path, at: 0) }
        favoritesRaw = list.joined(separator: "\n")
    }

    /// Space bar: Quick Look of the selected files, unlocking encrypted ones first.
    private func previewSelection() {
        withPassword(for: selection) {
            syncQuickLook()
            quickLook.toggle()
        }
    }

    /// Runs `action` once the password of the encrypted entries in `ids` is known:
    /// from the Keychain (Touch ID) or asked to the user.
    private func withPassword(for ids: Set<String>, _ action: @escaping () -> Void) {
        let encrypted = model.entries.contains { e in e.isEncrypted && (ids.contains(e.path) || ids.contains { e.path.hasPrefix($0 + "/") }) }
        guard encrypted, model.password == nil, !model.openedWithCredentials else { return action() }
        Task {
            if let pw = await PasswordVault.password(for: url), await model.check(password: pw) {
                model.password = pw
                action()
            } else {
                passwordPrompt = PasswordPrompt(wrong: false, then: action)
            }
        }
    }

    /// 7z with encrypted names: the password (Keychain first) is needed to list the content.
    private func unlockNames() {
        Task {
            if let pw = await PasswordVault.password(for: url), await model.check(password: pw) {
                model.password = pw
                await model.load()
            } else if model.xizInfo?.hasDirectory == true {
                showXizUnlock = true
            } else {
                passwordPrompt = PasswordPrompt(wrong: false) { Task { await model.load() } }
            }
        }
    }

    /// Selected files (not folders) for the Quick Look panel.
    private func syncQuickLook() {
        quickLook.archive = url
        quickLook.paths = model.entries.filter { selection.contains($0.path) && $0.kind == .file }.map(\.path).sorted()
        quickLook.password = model.password
    }

    private var selectedItems: [BrowserItem] { model.items.filter { selection.contains($0.id) } }

    /// "Estrazione di 3 elementi · in pausa" while a conflict waits for an answer (3.3).
    private var pausedExtraction: String? {
        for job in jobs.jobs where job.paused {
            if case let .extract(r) = job.kind, r.archive == url {
                let n = r.selection?.count
                return n.map { String(localized: "Estrazione di \($0) elementi · in pausa") } ?? String(localized: "Estrazione · in pausa")
            }
        }
        return nil
    }

    private func names(for sel: Set<String>?) -> [String] {
        guard let sel else { return model.items.map(\.name) }
        return sel.sorted().map { ($0 as NSString).lastPathComponent }
    }

    private func size(for sel: Set<String>?) -> Int64 {
        guard let sel else { return model.totalSize }
        return model.entries.filter { e in sel.contains(e.path) || sel.contains { e.path.hasPrefix($0 + "/") } }
            .reduce(0) { $0 + max(0, $1.uncompressedSize) }
    }

    @ViewBuilder private var content: some View {
        if showDamaged, let job = verifyJob, !model.loading {
            DamagedEntriesView(job: job, model: model, extractIntact: { intact in
                extractSheet = ExtractSheetRequest(selection: intact)
            }, repair: !ArchiveActions.hasRecovery(url) || working != nil ? nil : {
                working = String(localized: "Riparazione in corso…")
                ArchiveActions.repair(url) {
                    working = nil
                    verifyJob = jobs.start(.test(archive: url, password: model.password))
                    Task { await model.load() }
                }
            }, rebuildZip: ArchiveFormat.inferred(fromFileName: url.lastPathComponent) == .zip ? {
                ArchiveActions.rebuildZip(url, password: model.password)
            } : nil)
            .transition(.opacity)
        } else if model.loading {
            ProgressView("Lettura dell'archivio…").frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if model.namesLocked {
            ContentUnavailableView {
                Label("Nomi dei file cifrati", systemImage: "lock.fill")
            } description: {
                if model.xizInfo?.hasDirectory == true {
                    Text(model.unlockMessage ?? String(localized: "Questo archivio si apre con una password, una chiave o più custodi insieme."))
                } else {
                    Text("Questo archivio nasconde anche i nomi dei file. Inserisci la password per vederne il contenuto.")
                }
            } actions: {
                Button(model.xizInfo?.hasDirectory == true ? String(localized: "Sblocca…") : String(localized: "Password…")) { unlockNames() }
                    .buttonStyle(.glassProminent)
            }
        } else if let error = model.error {
            ContentUnavailableView("Impossibile aprire l'archivio", systemImage: "exclamationmark.triangle", description: Text(error))
        } else if let a = model.alignment, a.isCRAM {
            // A CRAM holds alignments, not files: its summary and what can be done with it.
            ContentUnavailableView {
                Label(a.formatName, systemImage: "allergens")
            } description: {
                Text("\((a.records ?? 0).formatted()) letture su \(a.references.count) sequenze di riferimento. Per leggerle, convertilo in BAM con il riferimento FASTA usato per scriverlo.")
            } actions: {
                Button("Converti in BAM…") {
                    working = String(localized: "Conversione in BAM…")
                    ArchiveActions.convertAlignment(url, toCRAM: false) { working = nil }
                }
                .buttonStyle(.glassProminent)
                Button("Crea indice (.crai)") {
                    working = String(localized: "Creazione dell'indice…")
                    ArchiveActions.buildIndex(url) { working = nil }
                }
                .buttonStyle(.glass)
            }
        } else {
            Table(of: BrowserItem.self, selection: $selection, sortOrder: $sortOrder) {
                TableColumn("Nome", value: \.name) { item in
                    HStack(spacing: 6) {
                        if selecting {
                            Toggle(isOn: Binding(get: { selection.contains(item.id) },
                                                 set: { on in if on { selection.insert(item.id) } else { selection.remove(item.id) } })) {
                                Text("Seleziona \(item.name)")
                            }
                            .toggleStyle(.checkbox).labelsHidden()
                        }
                        Label {
                            Text(item.name).lineLimit(1).truncationMode(.middle)
                        } icon: {
                            Image(nsImage: icon(for: item)).resizable().frame(width: 16, height: 16)
                        }
                        if item.isFolder {
                            Spacer(minLength: 4)
                            // One tap opens the folder; a double click still works.
                            Button("Apri \(item.name)", systemImage: "chevron.right") {
                                model.search = ""
                                model.currentFolder = item.id
                                selection.removeAll()
                            }
                            .labelStyle(.iconOnly).buttonStyle(.borderless).foregroundStyle(.secondary)
                            .help("Apri la cartella")
                        }
                    }
                }
                .width(min: 220, ideal: 360)
                TableColumn("Dimensione", value: \.size) { Text($0.size >= 0 ? $0.size.byteText : "—").monospacedDigit().foregroundStyle(.secondary) }
                    .width(min: 70, ideal: 90)
                TableColumn("Compresso", value: \.compressed) { Text($0.compressed > 0 ? $0.compressed.byteText : "—").monospacedDigit().foregroundStyle(.secondary) }
                    .width(min: 70, ideal: 90)
                TableColumn("Rapporto") { item in
                    Text(item.ratio.map(\.ratioText) ?? "—").monospacedDigit().foregroundStyle(.secondary)
                }
                .width(min: 64, ideal: 72)
                TableColumn("Modificato") { item in
                    Text(item.entry?.modified.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "").foregroundStyle(.secondary)
                }
                .width(min: 110, ideal: 140)
                TableColumn("") { item in
                    if item.entry?.isEncrypted == true { Image(systemName: "lock.fill").foregroundStyle(.secondary).accessibilityLabel(Text("Cifrato")) }
                }
                .width(20)
            } rows: {
                ForEach(model.items.sorted(using: sortOrder)) { item in
                    TableRow(item)
                        .itemProvider { EntryStaging.dragProvider(for: item, archive: url, password: model.password) }
                }
            }
            .onKeyPress(.space) {
                previewSelection()
                return .handled
            }
            .contextMenu(forSelectionType: BrowserItem.ID.self) { ids in
                selectionActions(ids)
            } primaryAction: { ids in
                if ids.count == 1, let id = ids.first, model.folders.contains(id) {
                    model.search = ""
                    model.currentFolder = id
                    selection.removeAll()
                } else if !ids.isEmpty {
                    selection = ids
                    previewSelection()  // double click on a file: Quick Look (3.4)
                }
            }
            .dropDestination(for: URL.self) { urls, _ in
                // Files dropped on the table go into the folder shown (not our own drag-out copies).
                let files = urls.filter { $0.isFileURL && !$0.path.hasPrefix(EntryStaging.root.path) }
                guard editable, !files.isEmpty else { return false }
                add(files)
                return true
            }
            .safeAreaInset(edge: .top, spacing: 0) {
                VStack(spacing: 0) {
                    if let pending = interrupted { interruptedBanner(pending) }
                    if !model.deceptive.isEmpty { deceptiveBanner }
                    if let weak = model.xizInfo?.weakKDF { weakKDFBanner(weak) }
                    pathBar
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) { statusBar }
            .scrollEdgeEffectStyle(.hard, for: .top)
        }
    }

    private func icon(for item: BrowserItem) -> NSImage {
        if item.isFolder { return NSWorkspace.shared.icon(for: .folder) }
        let ext = (item.name as NSString).pathExtension
        return NSWorkspace.shared.icon(for: UTType(filenameExtension: ext) ?? .data)
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .navigation) {
            if showDamaged {
                Button("Torna al contenuto", systemImage: "chevron.left") {
                    withAnimation(reduceMotion ? nil : .default) { showDamaged = false }
                }
                .help("Torna al contenuto")
            } else {
                Button("Indietro", systemImage: "chevron.left") {
                    model.currentFolder = (model.currentFolder as NSString).deletingLastPathComponent
                }
                .help("Cartella superiore")
                .disabled(model.currentFolder.isEmpty)
            }
        }
        ToolbarItem(placement: .primaryAction) {
            // A menu as well as ⌥: choosing the folder must not need a modifier key (touch screens).
            Menu {
                Button(selection.isEmpty ? String(localized: "Estrai accanto all'archivio") : String(localized: "Estrai selezione…")) {
                    extract(selection: selection.isEmpty ? nil : selection)
                }
                Button("Estrai in…") { extractSheet = ExtractSheetRequest(selection: selection.isEmpty ? nil : selection) }
            } label: {
                Label(selection.isEmpty ? String(localized: "Estrai") : String(localized: "Estrai selezione"), systemImage: "arrow.down.to.line")
                    .labelStyle(.titleAndIcon)
            } primaryAction: {
                extract(selection: selection.isEmpty ? nil : selection)
            }
            .menuStyle(.button)
            .buttonStyle(.glassProminent)
            .help("Estrai accanto all'archivio (⌥ per scegliere la cartella)")
            .disabled(model.loading || model.error != nil || model.namesLocked)
        }
        ToolbarSpacer(.fixed)
        ToolbarItemGroup {
            Button(showDamaged ? String(localized: "Verifica di nuovo") : String(localized: "Verifica"), systemImage: "checkmark.shield") {
                verifyJob = jobs.start(.test(archive: url, password: model.password))
            }
            .help("Verifica l'integrità senza estrarre")
            .disabled(model.loading || model.error != nil || model.namesLocked)
            if let m = MountCenter.shared.mounted(url) {
                Button("Espelli", systemImage: "eject") { MountCenter.shared.eject(url) }
                    .help("Espelli il volume «\(m.point.lastPathComponent)»\(m.writable ? String(localized: " e salva le modifiche") : "")")
            } else {
                Button("Monta", systemImage: "externaldrive") {
                    withPassword(for: Set(model.entries.map(\.path))) { MountCenter.shared.mount(url, password: model.password) }
                }
                .help("Monta l'archivio come volume: lo apri e lo modifichi nel Finder senza estrarlo")
                .disabled(model.loading || model.error != nil || model.namesLocked || MountCenter.shared.busy.contains(url.standardizedFileURL))
            }
            Button(isFavorite ? "Togli dai Preferiti" : "Aggiungi ai Preferiti", systemImage: isFavorite ? "star.fill" : "star") {
                toggleFavorite()
            }
            .help(isFavorite ? "Togli dai Preferiti" : "Aggiungi ai Preferiti")
            Menu("Azioni", systemImage: "ellipsis.circle") {
                Toggle("Selezione multipla", isOn: $selecting)
                Button("Seleziona tutto") { selection = Set(model.items.map(\.id)) }
                    .disabled(model.items.isEmpty)
                Button("Deseleziona") { selection.removeAll() }
                    .disabled(selection.isEmpty)
                Divider()
                selectionActions(selection)
                if let current = model.nameEncoding {
                    Menu("Codifica dei nomi", systemImage: "character.book.closed") {
                        Button {
                            Xipper.setZipNameEncoding(nil, for: url)
                            Task { await model.load() }
                        } label: {
                            if current.guessed { Label("Automatica (\(current.encoding.title))", systemImage: "checkmark") }
                            else { Text("Automatica") }
                        }
                        Divider()
                        ForEach(ZipNameEncoding.allCases) { e in
                            Button {
                                Xipper.setZipNameEncoding(e, for: url)
                                Task { await model.load() }
                            } label: {
                                if !current.guessed && current.encoding == e { Label(e.title, systemImage: "checkmark") } else { Text(e.title) }
                            }
                        }
                    }
                }
                Divider()
                Button("Cambia formato…", systemImage: "arrow.triangle.2.circlepath") {
                    withPassword(for: Set(model.entries.map(\.path))) { convertSheet = true }
                }
                .disabled(model.format == nil || model.format?.isSingleFile == true || model.format == .bgzf)
            }
            .help("Azioni sugli elementi selezionati")
            .disabled(model.loading || model.error != nil || model.namesLocked)
            Button("Info", systemImage: "info.circle") { showInspector.toggle() }
                .help("Mostra o nasconde l'inspector")
        }
    }

    /// Actions on the selected entries: the context menu and the toolbar's Azioni menu (on a touch
    /// screen a long press may not open the context menu, and the toolbar is always in reach).
    @ViewBuilder private func selectionActions(_ ids: Set<BrowserItem.ID>) -> some View {
        if ids.contains(where: { !model.folders.contains($0) }) {
            Button("Anteprima") { selection = ids; previewSelection() }
            Divider()
        }
        Button("Estrai…") { extractSheet = ExtractSheetRequest(selection: ids.isEmpty ? nil : ids) }
        if ids.count == 1, let id = ids.first, model.folders.contains(id) {
            Button("Apri cartella") { model.currentFolder = id }
        }
        if editable {
            Divider()
            if ids.count == 1, let id = ids.first {
                Button("Rinomina…") { if let new = ArchiveActions.askNewName(for: id) { applyEdit([.rename(id, to: new)]) } }
            }
            Button("Aggiungi file…") { addFiles() }
            if !ids.isEmpty {
                Button("Elimina", role: .destructive) {
                    if ArchiveActions.confirmDelete(ids.count, archive: url) { applyEdit(ids.sorted().map { .delete($0) }) }
                }
            }
            if model.xizInfo?.erasable == true, !ids.isEmpty {
                Button("Cancella definitivamente…", role: .destructive) {
                    working = String(localized: "Cancellazione…")
                    ArchiveActions.erase(url, paths: ids.sorted(), password: model.password, info: model.xizInfo) {
                        working = nil
                        selection.removeAll()
                        Task { await model.load() }
                    }
                }
            }
        }
        if model.xizInfo?.provable == true, ids.count == 1, let id = ids.first, !model.folders.contains(id) {
            Divider()
            Button("Crea prova di appartenenza…") { ArchiveActions.saveProof(url, path: id, password: model.password) }
        }
    }

    /// Whole archive without ⌥: smart extraction next to it, no questions (like Archive Utility).
    /// A selection, or ⌥, opens the extraction sheet (3.2).
    private func extract(selection ids: Set<String>?) {
        if ids == nil && !NSEvent.modifierFlags.contains(.option) {
            jobs.start(.extract(ExtractRequest(archive: url)))
        } else {
            extractSheet = ExtractSheetRequest(selection: ids)
        }
    }
}

/// Folder outline of the archive.
private struct FolderSidebar: View {
    @Bindable var model: ArchiveModel
    @Environment(\.openWindow) private var openWindow
    @AppStorage(PrefKey.favoriteArchives) private var favoritesRaw = ""

    private static let otherArchive = "\u{1}archive:"
    private static let presetTag = "\u{1}preset:"
    @AppStorage(PrefKey.defaultFormat) private var formatRaw = ArchiveFormat.zip.rawValue
    @AppStorage(PrefKey.levelPreset) private var presetRaw = LevelPreset.balanced.rawValue

    /// Presets of the format menu (2.2): applied to the next archive, in the "Nuovo archivio" window.
    private struct Preset: Identifiable {
        let id: String
        let title: String
        let format: ArchiveFormat
        let level: LevelPreset
        var subtitle: String { "\(format.displayName) · \(level.title)" }
    }
    private var presets: [Preset] {
        [Preset(id: "share", title: String(localized: "Condivisione"), format: .zip, level: .balanced),
         Preset(id: "backup", title: String(localized: "Backup veloce"), format: .tarZstd, level: .fast),
         Preset(id: "archive", title: String(localized: "Archivio lungo termine"), format: .tarXz, level: .best),
         Preset(id: "private", title: String(localized: "Riservato"), format: .sevenZip, level: .best)]
    }
    private var favorites: [URL] {
        favoritesRaw.split(separator: "\n").map { URL(fileURLWithPath: String($0)) }
            .filter { FileManager.default.fileExists(atPath: $0.path) }
    }
    private var recents: [URL] {
        NSDocumentController.shared.recentDocumentURLs
            .filter { $0.standardizedFileURL != model.url.standardizedFileURL && !favorites.contains($0) }
            .prefix(6).map { $0 }
    }

    var body: some View {
        List(selection: Binding(get: { model.currentFolder }, set: { value in
            // Other archives open in their own window; this one keeps its folder.
            if let value, value.hasPrefix(Self.otherArchive) {
                openWindow(id: "archive", value: URL(fileURLWithPath: String(value.dropFirst(Self.otherArchive.count))))
                return
            }
            if let value, value.hasPrefix(Self.presetTag), let p = presets.first(where: { $0.id == value.dropFirst(Self.presetTag.count) }) {
                formatRaw = p.format.rawValue
                presetRaw = p.level.rawValue
                openWindow(id: "home")
                return
            }
            model.currentFolder = value ?? ""
            model.search = ""
        })) {
            Section("Archivio") {
                Label(model.url.lastPathComponent, systemImage: "archivebox").tag("")
            }
            if !model.folders.isEmpty {
                Section("Cartelle") {
                    ForEach(model.folders, id: \.self) { f in
                        Label((f as NSString).lastPathComponent, systemImage: "folder")
                            .padding(.leading, CGFloat(f.split(separator: "/").count - 1) * 12)
                            .tag(f)
                    }
                }
            }
            if !favorites.isEmpty {
                Section("Preferiti") {
                    ForEach(favorites, id: \.self) { u in
                        Label(u.lastPathComponent, systemImage: "star").tag(Self.otherArchive + u.path)
                    }
                }
            }
            Section("Preset") {
                ForEach(presets) { p in
                    Label(p.title, systemImage: "square.stack.3d.up")
                        .tag(Self.presetTag + p.id)
                        .help(String(localized: "\(p.subtitle): usa questo preset per un nuovo archivio"))
                }
            }
            if !recents.isEmpty {
                Section("Recenti") {
                    ForEach(recents, id: \.self) { u in
                        Label(u.lastPathComponent, systemImage: "clock").tag(Self.otherArchive + u.path)
                    }
                }
            }
        }
        .listStyle(.sidebar)
    }
}

/// Details of the archive or of the selected entries, plus a preview of text and images.
private struct ArchiveInspector: View {
    let model: ArchiveModel
    let selection: [BrowserItem]
    /// "Verifica archivio" (3.1).
    var verify: () -> Void = {}
    /// "Crea dati di recupero" (PAR2).
    var createRecovery: () -> Void = {}
    var recoveryRevision = 0
    /// BAM ↔ CRAM (true: to CRAM) and the usual index, for alignment files.
    var convert: (Bool) -> Void = { _ in }
    var buildIndex: () -> Void = {}
    /// "Aggiorna da una cartella…"; nil when the archive cannot be changed.
    var updateFromFolders: (() -> Void)?
    @State private var preview: Preview?
    @State private var sha256: String?

    enum Preview: Equatable { case text(String), image(NSImage), none(String) }

    var body: some View {
        Form {
            if let item = selection.first, selection.count == 1 {
                Section(item.isFolder ? String(localized: "Cartella") : String(localized: "File")) {
                    LabeledContent("Nome", value: item.name)
                    if let d = DeceptiveName.check(item.name) {
                        LabeledContent("Nome reale", value: DeceptiveName.visible(item.name))
                        Label(d.explanation, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange).font(.callout)
                    }
                    LabeledContent("Dimensione", value: item.size >= 0 ? item.size.byteText : "—")
                    if item.compressed > 0 { LabeledContent("Compresso", value: item.compressed.byteText) }
                    if let e = item.entry {
                        LabeledContent("Metodo", value: e.method)
                        if let m = e.modified { LabeledContent("Modificato", value: m.formatted(date: .abbreviated, time: .shortened)) }
                        if let c = e.crc32 {
                            LabeledContent("CRC-32") { Text(String(format: "%08X", c)).font(.system(.body, design: .monospaced)).textSelection(.enabled) }
                        }
                        if let p = e.permissions {
                            LabeledContent("Permessi") { Text(String(p, radix: 8)).font(.system(.body, design: .monospaced)) }
                        }
                        if e.isEncrypted { LabeledContent("Cifratura", value: encryptionName(e.encryption)) }
                        if let t = e.linkTarget { LabeledContent("Collegamento a", value: t) }
                    }
                }
                if !item.isFolder && item.entry?.kind == .file && (item.entry?.isEncrypted == false || model.password != nil) {
                    Section("Anteprima") { previewView }
                }
            } else if selection.count > 1 {
                Section("Selezione") {
                    LabeledContent("Elementi", value: "\(selection.count)")
                    LabeledContent("Dimensione", value: selection.reduce(Int64(0)) { $0 + max(0, $1.size) }.byteText)
                }
            } else {
                Section("Archivio") {
                    LabeledContent("Formato", value: model.alignment?.formatName ?? model.format?.displayName ?? "—")
                    LabeledContent("Dimensione", value: model.archiveSize.byteText)
                    if model.alignment?.isCRAM != true {
                        LabeledContent("Contenuto", value: model.totalSize.byteText)
                        LabeledContent(String(localized: "inspector.fileCount", defaultValue: "File"), value: "\(model.fileCount)")  // "File" alone is also the singular section title
                    }
                    if model.totalSize > 0 {
                        LabeledContent("Rapporto", value: (Double(model.archiveSize) / Double(model.totalSize)).ratioText)
                    }
                    LabeledContent("Cifrato", value: model.isEncrypted ? String(localized: "Sì") : String(localized: "No"))
                    LabeledContent("SHA-256") {
                        if let sha256 {
                            Text(String(sha256.prefix(16)) + "…").font(.system(.body, design: .monospaced))
                                .textSelection(.enabled).help(sha256)
                        } else {
                            ProgressView().controlSize(.small)
                        }
                    }
                    LabeledContent("Quarantena", value: quarantine)
                }
                if model.alignment?.isCRAM != true {
                    Section {
                        Button("Verifica archivio", systemImage: "checkmark.shield", action: verify)
                            .buttonStyle(.glass).controlSize(.large).frame(maxWidth: .infinity)
                    }
                }
                if model.format == .appleArchive, let s = model.history.first {
                    Section("Firma") {
                        Label(s.label.isEmpty ? String(localized: "senza nome") : s.label,
                              systemImage: s.valid ? "checkmark.seal.fill" : "xmark.seal.fill")
                            .foregroundStyle(s.valid ? Color.green : Color.red)
                        SignerKey(text: s.publicKeyText)
                        Text(s.valid ? String(localized: "Apple Archive firmato (AEA, ECDSA P-256), non cifrato") : String(localized: "Firma non valida o di una chiave sconosciuta"))
                            .font(.caption).foregroundStyle(s.valid ? Color.secondary : Color.red)
                    }
                }
                if let info = model.xizInfo, info.hasDirectory {
                    Section("Firme") {
                        if model.history.allSatisfy({ !$0.signed }) {
                            Text("Archivio non firmato").foregroundStyle(.secondary)
                        }
                        ForEach(model.history.filter(\.signed), id: \.segment) { s in
                            VStack(alignment: .leading, spacing: 2) {
                                Label(s.label.isEmpty ? String(localized: "senza nome") : s.label,
                                      systemImage: s.isUnknownAlgorithm ? "questionmark.diamond" : s.valid && s.chained ? "checkmark.seal.fill" : "xmark.seal.fill")
                                    .foregroundStyle(s.isUnknownAlgorithm ? Color.orange : s.valid && s.chained ? Color.green : Color.red)
                                Text(s.segment == 0 ? String(localized: "creazione · \(s.time?.formatted(date: .abbreviated, time: .shortened) ?? "")")
                                                    : String(localized: "modifica \(s.segment) · \(s.time?.formatted(date: .abbreviated, time: .shortened) ?? "")"))
                                    .font(.caption).foregroundStyle(.secondary)
                                if s.isUnknownAlgorithm {
                                    Text("Firmata con un algoritmo che questa versione non conosce: non verificata. Aggiorna Xipper.").font(.caption).foregroundStyle(.orange)
                                } else if !s.valid { Text("Firma non valida").font(.caption).foregroundStyle(.red) }
                                else if !s.chained { Text("Catena interrotta: una versione precedente è stata alterata").font(.caption).foregroundStyle(.red) }
                                if let ts = s.timestamp {
                                    Text(ts.valid ? String(localized: "Marca temporale \(ts.time.formatted(date: .abbreviated, time: .shortened))") : String(localized: "Marca temporale non valida"))
                                        .font(.caption).foregroundStyle(ts.valid ? Color.secondary : Color.red)
                                }
                                if let c = s.certificate {
                                    Text(c.subject).font(.caption).textSelection(.enabled)
                                    Text(c.trusted ? String(localized: "Certificato attendibile") : String(localized: "Certificato non attendibile per questo Mac"))
                                        .font(.caption).foregroundStyle(c.trusted ? Color.secondary : Color.orange)
                                }
                                if s.isSecureEnclave {
                                    Text("Secure Enclave di un Mac, post-quantum: P-256 + ML-DSA-65").font(.caption).foregroundStyle(.secondary)
                                } else if s.algorithm == 6 && !s.isUnknownAlgorithm {
                                    Text("Post-quantum, livello alto: \(s.components.map(XizComposite.componentName).joined(separator: " + "))").font(.caption).foregroundStyle(.secondary)
                                } else if s.isPostQuantum {
                                    Text("Post-quantum: Ed25519 + ML-DSA-65").font(.caption).foregroundStyle(.secondary)
                                } else if !s.isUnknownAlgorithm {
                                    Text("Firma classica: un computer quantistico potrebbe falsificarla").font(.caption).foregroundStyle(.secondary)
                                }
                                if info.postQuantum.downgradedSignatures.contains(s.segment) {
                                    Text("Firmata solo con la metà Ed25519 di una chiave ibrida, senza la parte post-quantum: non è una firma post-quantum di quella chiave.")
                                        .font(.caption).foregroundStyle(.orange)
                                }
                                SignerKey(text: s.publicKeyText, display: s.publicKeyDisplay)
                            }
                        }
                        let unsigned = model.history.filter { !$0.signed }.count
                        if unsigned > 0 && model.history.contains(where: \.signed) {
                            Text("\(unsigned) modifiche non firmate").font(.caption).foregroundStyle(.orange)
                        }
                    }
                    if let f = model.forensic {
                        Section("Reperto forense") {
                            if !f.caseNumber.isEmpty { LabeledContent("Caso", value: f.caseNumber) }
                            if !f.evidenceNumber.isEmpty { LabeledContent("Reperto", value: f.evidenceNumber) }
                            if !f.description.isEmpty { LabeledContent("Descrizione", value: f.description) }
                            ForEach(f.sources, id: \.path) { src in
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(src.path).font(.callout)
                                    Text(src.size.formatted(.byteCount(style: .file))).font(.caption).foregroundStyle(.secondary)
                                    Text("SHA-256 \(src.sha256)").font(.caption.monospaced()).foregroundStyle(.secondary)
                                        .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(src.sha256)
                                }
                            }
                            if f.unreadableBytes > 0 {
                                Text("Settori illeggibili: \(f.unreadableBytes.formatted(.byteCount(style: .file)))")
                                    .font(.caption).foregroundStyle(.orange)
                            }
                            if f.handOvers.isEmpty {
                                Text("Nessun passaggio di mano").font(.caption).foregroundStyle(.secondary)
                            }
                            ForEach(f.handOvers, id: \.segment) { h in
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(h.from) → \(h.to)").font(.callout)
                                    Text(h.time).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Text("Per verificare il reperto, il registro del caso e i report usa Xipper Forensic o xiz.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if info.encrypted {
                        Section("Accesso") {
                            if let access = model.xizAccess {
                                LabeledContent("Cartelle aperte", value: access.groups.map { $0.isEmpty ? String(localized: "Principale") : $0 }.joined(separator: ", "))
                                if access.hidden > 0 { LabeledContent("Cartelle chiuse", value: "\(access.hidden)") }
                            }
                            LabeledContent("File cancellabili", value: info.erasable ? String(localized: "Sì") : "No")
                            postQuantumRow(info.postQuantum)
                            if !info.recipients.isEmpty {
                                DisclosureGroup("Chi può aprirlo") {
                                    ForEach(Array(info.recipients.enumerated()), id: \.offset) { _, r in
                                        HStack {
                                            Text(r.label.isEmpty ? String(localized: "senza nome") : r.label).font(.callout)
                                            if r.kem == 2 || r.kem == 3 {
                                                Spacer()
                                                Text(r.kem == 3 ? "ML-KEM-1024, Secure Enclave" : "ML-KEM-1024").font(.caption).foregroundStyle(.secondary)
                                                    .help("Post-quantum, livello alto (XIZ 1.15)")
                                            } else if !r.quantumSafe {
                                                Spacer()
                                                Text("X25519").font(.caption).foregroundStyle(.orange)
                                                    .help("Chiave classica: un computer quantistico potrebbe aprire quello che apre")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if model.format == .xiz {
                    Section("Versioni") {
                        if model.versions.count <= 1 {
                            Text("Una sola versione: ogni modifica ne aggiunge una, e quelle precedenti restano consultabili.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(model.versions.reversed(), id: \.number) { v in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(v.number == model.versions.count ? String(localized: "Versione \(v.number) (attuale)") : String(localized: "Versione \(v.number)"))
                                    Text(versionDetail(v)).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if v.number < model.versions.count {
                                    Button("Apri") { openVersion(v.number) }
                                        .controlSize(.small)
                                        .help("Apri questa versione in sola lettura: puoi sfogliarla, estrarla o montarla")
                                }
                            }
                        }
                        if let updateFromFolders {
                            Button("Aggiorna da una cartella…", systemImage: "arrow.triangle.2.circlepath", action: updateFromFolders)
                                .buttonStyle(.glass).controlSize(.large).frame(maxWidth: .infinity)
                                .help("Aggiunge i file nuovi o cambiati e toglie quelli che non ci sono più, in una nuova versione")
                        }
                    }
                }
                Section("Dati di recupero") {
                    let index = recoveryRevision >= 0 ? PAR2.indexFile(for: model.url) : nil
                    let inside = recoveryRevision >= 0 && model.format == .xiz ? Xipper.xizRecoveryInfo(model.url) : nil
                    if let inside {
                        LabeledContent("Dentro l'archivio", value: "\(Int(inside.redundancy.rounded()))% · \(inside.recordBytes.byteText)")
                            .help("Ripara fino a \(inside.recoverySlices) punti danneggiati, anche senza password")
                    } else {
                        LabeledContent("PAR2", value: index == nil ? String(localized: "Assenti") : String(localized: "Presenti"))
                    }
                    if index == nil && inside == nil {
                        Button("Crea dati di recupero", systemImage: "cross.case", action: createRecovery)
                            .buttonStyle(.glass).controlSize(.large).frame(maxWidth: .infinity)
                            .help(model.format == .xiz ? "Dati di recupero dentro l'archivio: servono a ripararlo se si danneggia, anche senza password"
                                                       : "File .par2 accanto all'archivio: servono a ripararlo se si danneggia")
                    }
                }
                EvidenceSection(url: model.url)
                if let a = model.alignment {
                    Section("Allineamenti") {
                        LabeledContent("Sequenze di riferimento", value: "\(a.references.count)")
                        if let so = a.sortOrder { LabeledContent("Ordinamento", value: so) }
                        if !a.readGroups.isEmpty { LabeledContent("Read group", value: "\(a.readGroups.count)") }
                        if let r = a.records { LabeledContent("Letture", value: r.formatted()) }
                        if let c = a.containers { LabeledContent("Container", value: "\(c)") }
                        Button(a.isCRAM ? "Converti in BAM…" : "Converti in CRAM…", systemImage: "arrow.left.arrow.right") { convert(!a.isCRAM) }
                            .buttonStyle(.glass).controlSize(.large).frame(maxWidth: .infinity)
                            .help(a.isCRAM ? "BAM con il riferimento FASTA usato per scrivere il CRAM"
                                           : "CRAM 3.1 con il riferimento FASTA su cui sono allineate le letture: di solito il 30–50% più piccolo")
                        Button(a.isCRAM ? "Crea indice (.crai)" : "Crea indice (.bai)", systemImage: "list.number", action: buildIndex)
                            .buttonStyle(.glass).controlSize(.large).frame(maxWidth: .infinity)
                    }
                }
                if let b = model.bgzf {
                    Section("BGZF (genomica)") {
                        LabeledContent("Blocchi", value: "\(b.blocks)")
                        LabeledContent("Marcatore di fine", value: b.endsWithEOFMarker ? String(localized: "Presente") : String(localized: "Mancante: file troncato?"))
                    }
                }
            }
        }
        .formStyle(.grouped)
        .task(id: "\(selection.first?.path ?? "")|\(model.password != nil)") { await loadPreview() }
        .task(id: model.url) {
            let url = model.url
            sha256 = await Task.detached { try? Updates.sha256(of: url) }.value
        }
    }

    /// "18 nov 2026 · Laboratorio · +2 ~1 −0", or the size when the version is not signed.
    /// Post-quantum state of the encryption (weakest link over every path that opens the archive).
    @ViewBuilder private func postQuantumRow(_ pq: XizPQReport) -> some View {
        switch pq.encryption {
        case .none: EmptyView()
        case .complete:
            LabeledContent("Post-quantum", value: String(localized: "Sì"))
                .help("Ogni accesso è una password, un file chiave o una chiave X-Wing: resiste a un computer quantistico")
        case .partial, .classical:
            VStack(alignment: .leading, spacing: 2) {
                LabeledContent("Post-quantum", value: pq.encryption == .partial ? String(localized: "Parziale") : "No")
                let names = pq.exposed.map { $0.label.isEmpty ? String(localized: "senza nome") : $0.label }.formatted(.list(type: .and))
                Text("Chi conserva una copia oggi potrà aprire con un computer quantistico quello che apre \(names), che usa chiavi X25519. Per proteggerlo, cifra di nuovo l'archivio con chiavi X-Wing.")
                    .font(.caption).foregroundStyle(.orange)
            }
        }
    }

    private func versionDetail(_ v: XizVersion) -> String {
        var parts: [String] = []
        if let d = v.date { parts.append(d.formatted(date: .abbreviated, time: .shortened)) }
        if let s = v.signer, !s.isEmpty { parts.append(s) }
        if parts.isEmpty { parts.append(v.size.byteText) }
        if let a = v.added, let c = v.changed, let r = v.removed, v.number > 1 { parts.append("+\(a) ~\(c) −\(r)") }
        return parts.joined(separator: " · ")
    }

    private func openVersion(_ number: Int) {
        let archive = model.url
        Task {
            do {
                try await ArchiveVersions.open(archive, number: number)
            } catch {
                let alert = NSAlert(error: error)
                alert.runModal()
            }
        }
    }

    /// "Sì, scaricato con Safari" from the quarantine attribute ("flags;time;agent;uuid"), or "No".
    private var quarantine: String {
        let size = getxattr(model.url.path, "com.apple.quarantine", nil, 0, 0, 0)
        guard size > 0 else { return String(localized: "No") }
        var buf = [UInt8](repeating: 0, count: size)
        _ = getxattr(model.url.path, "com.apple.quarantine", &buf, size, 0, 0)
        let fields = String(decoding: buf, as: UTF8.self).split(separator: ";", omittingEmptySubsequences: false)
        if fields.count > 2, !fields[2].isEmpty { return String(localized: "Sì, scaricato con \(String(fields[2]))") }
        return String(localized: "Sì")
    }

    @ViewBuilder private var previewView: some View {
        switch preview {
        case let .text(t)?:
            ScrollView { Text(t).font(.system(.caption, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                .frame(height: 220)
        case let .image(img)?:
            Image(nsImage: img).resizable().scaledToFit().frame(maxHeight: 220)
        case let .none(reason)?:
            Text(reason).foregroundStyle(.secondary)
        case nil:
            ProgressView()
        }
    }

    private func encryptionName(_ e: EntryEncryption) -> String {
        switch e {
        case .none: String(localized: "Nessuna")
        case .zipCrypto: String(localized: "ZipCrypto (debole)")
        case let .aes(strength, _, _): "AES-\([128, 192, 256][max(0, min(2, Int(strength) - 1))])"
        }
    }

    private func loadPreview() async {
        preview = nil
        guard let item = selection.first, selection.count == 1, !item.isFolder else { return }
        let url = model.url
        let path = item.path
        let password = model.password
        let isImage = ["png", "jpg", "jpeg", "gif", "heic", "webp", "tiff"].contains((path as NSString).pathExtension.lowercased())
        let result = await Task.detached { () -> Result<EntryContent, Error> in
            Result { try Xipper.readEntry(url, path: path, password: password, maxBytes: isImage ? 8 << 20 : 32 << 10) }
        }.value
        guard case let .success(c) = result else { preview = .none(String(localized: "Anteprima non disponibile")); return }
        if isImage, !c.truncated, let img = NSImage(data: Data(c.data)) {
            preview = .image(img)
        } else if let s = String(bytes: c.data, encoding: .utf8), !c.data.contains(0) {
            preview = .text(s + (c.truncated ? "\n…" : ""))
        } else {
            preview = .none(String(localized: "File binario"))
        }
    }
}

/// The signer's public key, readable and copyable without hovering (touch screens have no hover).
private struct SignerKey: View {
    let text: String
    /// What is shown (a hybrid key's fingerprint); `text` is what is copied.
    var display: String?

    var body: some View {
        if !text.isEmpty {
            HStack(spacing: 4) {
                Text(display ?? text).font(.caption.monospaced()).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Button("Copia chiave pubblica", systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(text, forType: .string)
                }
                .buttonStyle(.touchIcon).foregroundStyle(.secondary)
                .help("Copia chiave pubblica")
            }
        }
    }
}
