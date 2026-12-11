import AppKit
import SwiftUI
import UniformTypeIdentifiers
import XipperKit

/// Settings › Chiavi: XIZ identities (to receive archives) and signing keys, kept in the Keychain.
struct KeysSettings: View {
    @State private var identities = XizKeychain.list(.identity)
    @State private var signingKeys = XizKeychain.list(.signing)
    @State private var defaultKey = KeyVault.defaultSigningKey
    @State private var companion = KeyVault.certificateCompanionKey
    @State private var signerName = KeyVault.signerName
    @State private var timestamp = KeyVault.timestampURL?.absoluteString ?? ""
    @AppStorage(PrefKey.xizSignEdits) private var signEdits = true
    @State private var message: String?
    @State private var certificates = KeyVault.signingCertificates()

    var body: some View {
        Form {
            Section {
                keyList(identities, kind: .identity)
                HStack {
                    Menu("Nuova identità…") {
                        Button("Post-quantum (consigliata)") { create(.identity) }
                        Button("Post-quantum, livello alto (ML-KEM-1024, Xipper 3.7)") { create(.identity, highLevel: true) }
                        Button("Classica (X25519)") { create(.identity, postQuantum: false) }
                        if XizIdentity.secureEnclaveAvailable {
                            Divider()
                            Button("Nel Secure Enclave, livello alto (non copiabile, Xipper 3.7)…") { createEnclaveIdentity() }
                        }
                    } primaryAction: {
                        create(.identity)
                    }
                    .fixedSize()
                    Button("Importa…") { importKey() }
                }
            } header: {
                Text("Le mie identità")
            } footer: {
                Text("Chi vuole mandarti un archivio XIZ usa la tua chiave pubblica: solo tu potrai aprire le cartelle destinate a te. Le identità post-quantum (xizpq1…) resistono anche ai computer quantistici futuri; chi ti manda l'archivio deve avere Xipper 3.0 o successivo. Le classiche (xizpk1…) funzionano con tutte le versioni.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section {
                keyList(signingKeys, kind: .signing)
                HStack {
                    Menu("Nuova chiave di firma…") {
                        Button("Post-quantum (consigliata)") { create(.signing) }
                        Button("Post-quantum, livello alto (ML-DSA-87, Xipper 3.7)") { create(.signing, highLevel: true) }
                        Button("Classica (Ed25519)") { create(.signing, postQuantum: false) }
                        if XizEnclaveSigningKey.isAvailable {
                            Divider()
                            Button("Nel Secure Enclave (non copiabile)…") { createEnclave() }
                            Button("Nel Secure Enclave, livello alto (ML-DSA-87, Xipper 3.7)…") { createEnclave(highLevel: true) }
                        }
                    } primaryAction: {
                        create(.signing)
                    }
                    .fixedSize()
                    Button("Importa…") { importKey() }
                }
                Picker("Firma i nuovi archivi XIZ con", selection: $defaultKey) {
                    Text("Nessuna chiave").tag("")
                    ForEach(signingKeys) { Text($0.name).tag($0.name) }
                    if !certificates.isEmpty {
                        Divider()
                        ForEach(certificates, id: \.self) { Text(KeyVault.displayName(KeyVault.certificatePrefix + $0)).tag(KeyVault.certificatePrefix + $0) }
                    }
                }
                .onChange(of: defaultKey) { _, v in KeyVault.defaultSigningKey = v }
                if defaultKey.hasPrefix(KeyVault.certificatePrefix) {
                    Picker("Insieme al certificato firma anche", selection: $companion) {
                        Text("Nessuna chiave (solo il certificato)").tag("")
                        ForEach(signingKeys.filter { !$0.isSecureEnclave && ($0.publicKey.hasPrefix("xizsigpq1") || $0.publicKey.hasPrefix("xizsigc1")) }) {
                            Text($0.name).tag($0.name)
                        }
                    }
                    .onChange(of: companion) { _, v in KeyVault.certificateCompanionKey = v }
                }
                Toggle("Firma anche le modifiche agli archivi firmati", isOn: $signEdits)
                    .disabled(defaultKey.isEmpty)
                TextField("Nome nelle firme", text: $signerName)
                    .onChange(of: signerName) { _, v in KeyVault.signerName = v }
                TextField("Autorità di marca temporale (URL)", text: $timestamp, prompt: Text("nessuna"))
                    .onChange(of: timestamp) { _, v in KeyVault.timestampURL = URL(string: v.trimmingCharacters(in: .whitespaces)) }
            } header: {
                Text("Chiavi di firma")
            } footer: {
                Text("Con una chiave di firma, ogni archivio XIZ e ogni modifica portano la tua firma: chiunque può verificare chi ha cambiato cosa e quando. Le chiavi post-quantum (xizsigpq1…) firmano insieme con Ed25519 e ML-DSA-65: la firma regge finché regge uno dei due, anche contro i computer quantistici futuri; per verificarla serve Xipper 3.2 o successivo. Una chiave nel Secure Enclave (xizsigse1…) non esce mai da questo Mac: nessuno può copiarla, ma si perde con il Mac; per verificarla serve Xipper 3.3. Con un certificato (anche su smart card) la firma porta il tuo nome certificato; affiancandogli una chiave post-quantum, ogni firma porta entrambe e regge anche contro i computer quantistici futuri (serve Xipper 3.7 per verificarla). La marca temporale (RFC 3161) è facoltativa ed è l'unico caso in cui Xipper contatta un server per firmare.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let message {
                Text(message).font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder private func keyList(_ items: [XizKeychain.Item], kind: XizKeychain.Kind) -> some View {
        if items.isEmpty {
            Text(kind == .identity ? "Nessuna identità." : "Nessuna chiave di firma.").foregroundStyle(.secondary)
        }
        ForEach(items) { item in
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(item.name)
                        if item.isSecureEnclave {
                            Text(item.publicKey.hasPrefix("xizsigc1") || item.publicKey.hasPrefix("xizkem1") ? "Secure Enclave, livello alto" : "Secure Enclave").font(.caption2).foregroundStyle(.secondary)
                                .padding(.horizontal, 5).padding(.vertical, 1)
                                .background(.quaternary, in: Capsule())
                        } else if item.publicKey.hasPrefix("xizkem1") || item.publicKey.hasPrefix("xizsigc1") {
                            Text("post-quantum, livello alto").font(.caption2).foregroundStyle(.secondary)
                                .padding(.horizontal, 5).padding(.vertical, 1)
                                .background(.quaternary, in: Capsule())
                        } else if item.publicKey.hasPrefix("xizpq1") || item.publicKey.hasPrefix("xizsigpq1") {
                            Text("post-quantum").font(.caption2).foregroundStyle(.secondary)
                                .padding(.horizontal, 5).padding(.vertical, 1)
                                .background(.quaternary, in: Capsule())
                        }
                    }
                    Text(item.publicKey).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                }
                Spacer()
                Button("Copia chiave pubblica", systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(item.publicKey, forType: .string)
                    message = String(localized: "Chiave pubblica di «\(item.name)» copiata.")
                }
                .buttonStyle(.touchIcon).help("Copia chiave pubblica")
                Menu {
                    if !item.isSecureEnclave {
                        Button("Esporta…") { export(kind, item.name) }
                        Divider()
                    }
                    Button("Elimina…", role: .destructive) { delete(kind, item.name) }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("Azioni per \(item.name)")
                .menuStyle(.borderlessButton).fixedSize()
            }
        }
    }

    private func reload() {
        identities = XizKeychain.list(.identity)
        signingKeys = XizKeychain.list(.signing)
        certificates = KeyVault.signingCertificates()
        if !signingKeys.contains(where: { $0.name == defaultKey }) && !defaultKey.hasPrefix(KeyVault.certificatePrefix) { defaultKey = "" }
        if !companion.isEmpty && !signingKeys.contains(where: { $0.name == companion }) { companion = ""; KeyVault.certificateCompanionKey = "" }
    }

    private func create(_ kind: XizKeychain.Kind, postQuantum: Bool = true, highLevel: Bool = false) {
        guard let name = KeysSettings.askName(kind == .identity ? String(localized: "Nuova identità") : String(localized: "Nuova chiave di firma"),
                                              default: kind == .identity ? NSFullUserName() : String(localized: "Firma di \(NSFullUserName())")) else { return }
        do {
            try XizKeychain.generate(kind, name: name, postQuantum: postQuantum, highLevel: highLevel)
            if kind == .signing && defaultKey.isEmpty { defaultKey = name }
            message = String(localized: "«\(name)» creata nel Portachiavi.")
        } catch {
            message = error.localizedDescription
        }
        reload()
    }

    /// A signing key made inside the Secure Enclave, after saying what that means.
    private func createEnclave(highLevel: Bool = false) {
        let alert = NSAlert()
        alert.messageText = String(localized: "Chiave di firma nel Secure Enclave")
        alert.informativeText = String(localized: "La chiave nasce nel Secure Enclave di questo Mac e non ne esce mai: nessuno può copiarla, nemmeno tu. Se il Mac si rompe, viene inizializzato o sostituito, la chiave è persa: le firme già fatte restano verificabili, ma non potrai firmare altro con lei. Firma insieme con P-256 e ML-DSA-65 (post-quantum); per verificare serve Xipper 3.3 o successivo.")
        if highLevel {
            alert.informativeText = String(localized: "La chiave nasce nel Secure Enclave di questo Mac e non ne esce mai: nessuno può copiarla, nemmeno tu. Se il Mac si rompe, viene inizializzato o sostituito, la chiave è persa: le firme già fatte restano verificabili, ma non potrai firmare altro con lei. Firma insieme con P-256 e ML-DSA-87 (post-quantum, livello alto); per verificare serve Xipper 3.7 o successivo.")
        }
        alert.addButton(withTitle: String(localized: "Crea"))
        alert.addButton(withTitle: String(localized: "Annulla"))
        guard alert.runModal() == .alertFirstButtonReturn,
              let name = KeysSettings.askName(String(localized: "Nuova chiave di firma"), default: String(localized: "Firma di \(NSFullUserName()) (questo Mac)")) else { return }
        do {
            try XizKeychain.generateEnclaveSigningKey(name: name, highLevel: highLevel)
            if defaultKey.isEmpty { defaultKey = name }
            message = String(localized: "«\(name)» creata nel Secure Enclave.")
        } catch {
            message = error.localizedDescription
        }
        reload()
    }

    /// An identity made inside the Secure Enclave (kem 3), after saying what that means.
    private func createEnclaveIdentity() {
        let alert = NSAlert()
        alert.messageText = String(localized: "Identità nel Secure Enclave")
        alert.informativeText = String(localized: "L'identità nasce nel Secure Enclave di questo Mac e non ne esce mai: nessuno può copiarla, nemmeno tu. Chiunque può mandarti archivi con la sua chiave pubblica, ma solo questo Mac li apre: se il Mac si rompe, viene inizializzato o sostituito, quegli archivi non si aprono più con lei. Dai sempre anche un'altra chiave o una password per gli archivi importanti. ML-KEM-1024 + P-256 (post-quantum, livello alto); chi ti manda l'archivio deve avere Xipper 3.7 o successivo.")
        alert.addButton(withTitle: String(localized: "Crea"))
        alert.addButton(withTitle: String(localized: "Annulla"))
        guard alert.runModal() == .alertFirstButtonReturn,
              let name = KeysSettings.askName(String(localized: "Nuova identità"), default: String(localized: "\(NSFullUserName()) (questo Mac)")) else { return }
        do {
            try XizKeychain.generateEnclaveIdentity(name: name)
            message = String(localized: "«\(name)» creata nel Secure Enclave.")
        } catch {
            message = error.localizedDescription
        }
        reload()
    }

    private func importKey() {
        let panel = NSOpenPanel()
        panel.prompt = String(localized: "Importa")
        panel.message = String(localized: "Scegli un file di chiave XIZ o age (creato da «xipper keygen», esportato da Xipper o creato da «age-keygen»).")
        guard panel.runModal() == .OK, let url = panel.url, let text = try? String(contentsOf: url, encoding: .utf8) else { return }
        guard let name = KeysSettings.askName(String(localized: "Nome della chiave"), default: url.deletingPathExtension().lastPathComponent) else { return }
        do {
            let (kind, _) = try XizKeychain.importKey(fileText: text, name: name)
            message = kind == .identity ? String(localized: "Identità «\(name)» importata.") : String(localized: "Chiave di firma «\(name)» importata.")
        } catch {
            message = String(localized: "Il file non contiene una chiave XIZ o age.")
        }
        reload()
    }

    private func export(_ kind: XizKeychain.Kind, _ name: String) {
        Task {
            guard let text = await KeyVault.exportSecret(kind, name: name) else { return }
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = String(localized: "Esportare la chiave segreta «\(name)»?")
            alert.informativeText = String(localized: "Chi ha questo file può aprire gli archivi destinati a te o firmare al posto tuo. Tienilo in un posto sicuro e non mandarlo per email.")
            alert.addButton(withTitle: String(localized: "Esporta"))
            alert.addButton(withTitle: String(localized: "Annulla"))
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            let panel = NSSavePanel()
            panel.nameFieldStringValue = name + ".key"
            guard panel.runModal() == .OK, let url = panel.url else { return }
            let fd = open(url.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
            guard fd >= 0 else { message = String(localized: "Impossibile scrivere il file."); return }
            _ = text.utf8CString.withUnsafeBufferPointer { write(fd, $0.baseAddress, $0.count - 1) }
            close(fd)
            message = String(localized: "Chiave esportata in \(url.lastPathComponent).")
        }
    }

    private func delete(_ kind: XizKeychain.Kind, _ name: String) {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Eliminare «\(name)» dal Portachiavi?")
        alert.informativeText = kind == .identity
            ? String(localized: "Senza questa chiave non potrai più aprire le cartelle degli archivi destinati a te, a meno di averne una copia.")
            : String(localized: "Non potrai più firmare con questa chiave; le firme già fatte restano valide.")
        alert.addButton(withTitle: String(localized: "Elimina"))
        alert.addButton(withTitle: String(localized: "Annulla"))
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        XizKeychain.delete(kind, name: name)
        reload()
    }

    /// A name in a small alert (nil if cancelled or empty).
    static func askName(_ title: String, default value: String) -> String? {
        let alert = NSAlert()
        alert.messageText = title
        alert.addButton(withTitle: String(localized: "OK"))
        alert.addButton(withTitle: String(localized: "Annulla"))
        let field = NSTextField(string: value)
        field.frame = NSRect(x: 0, y: 0, width: 280, height: 24)
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        let name = field.stringValue.trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? nil : name
    }
}
