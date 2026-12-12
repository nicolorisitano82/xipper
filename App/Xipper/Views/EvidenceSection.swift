import SwiftUI
import XipperKit

/// Inspector section «Prova d'esistenza»: the RFC 4998 evidence records next to the archive
/// (`nome.xiz.ers`), what they cover, until when to renew them; stamp and renew with the authority
/// set in Settings › Keys.
struct EvidenceSection: View {
    let url: URL
    @State private var reports: [EvidenceReport]?
    @State private var problem: String?
    @State private var busy = false
    @State private var revision = 0

    var body: some View {
        Section("Prova d'esistenza") {
            if let reports, !reports.isEmpty {
                ForEach(Array(reports.enumerated()), id: \.offset) { i, r in
                    VStack(alignment: .leading, spacing: 2) {
                        LabeledContent(reports.count > 1 ? String(localized: "Registro \(i + 1)") : String(localized: "Registro"),
                                       value: r.valid ? String(localized: "Valido") : String(localized: "Non valido"))
                        Text(detail(r)).font(.caption).foregroundStyle(r.valid ? Color.secondary : Color.red)
                        if r.valid, let e = r.expires {
                            Text("Da rinnovare entro il \(e.formatted(date: .abbreviated, time: .omitted))")
                                .font(.caption).foregroundStyle(r.needsRenewal() ? Color.orange : Color.secondary)
                        }
                    }
                }
            } else {
                Text("Nessuna. Una marca temporale rinnovabile (RFC 4998), in un file accanto all'archivio, prova che esisteva già oggi, anche quando le firme e gli algoritmi di oggi non basteranno più.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let problem { Text(problem).font(.caption).foregroundStyle(.red) }
            let authority = KeyVault.timestampURL
            HStack {
                if reports?.contains(where: \.wholeFile) != true {
                    Button("Marca ora", systemImage: "clock.badge.checkmark") { act(stamp: true) }
                        .help("Chiede una marca temporale per l'archivio com'è adesso")
                }
                if let reports, reports.contains(where: \.valid) {
                    Button("Rinnova", systemImage: "arrow.clockwise") { act(stamp: false) }
                        .help("Aggiunge una marca su quelle già presenti, prima che scada il certificato dell'autorità")
                }
            }
            .buttonStyle(.glass).controlSize(.large).frame(maxWidth: .infinity)
            .disabled(authority == nil || busy)
            if authority == nil {
                Text("Serve un'autorità di marcatura temporale: Impostazioni › Chiavi.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .task(id: "\(url.path)|\(revision)") {
            let u = url
            reports = await Task.detached { () -> [EvidenceReport]? in
                guard FileManager.default.fileExists(atPath: Xipper.evidencePath(for: u).path) else { return nil }
                return try? Xipper.verifyEvidence(u)
            }.value
        }
    }

    private func detail(_ r: EvidenceReport) -> String {
        var parts: [String] = []
        if let since = r.since { parts.append(String(localized: "Esisteva il \(since.formatted(date: .abbreviated, time: .shortened))")) }
        if let n = r.coveredSegments, let total = r.segmentCount, n < total {
            parts.append(String(localized: "copre fino alla versione \(n) di \(total)"))
        }
        if let authority = r.chains.last?.last?.authority, !authority.isEmpty { parts.append(authority) }
        if !r.valid, let p = r.problems.first { parts.append(p) }
        return parts.joined(separator: " · ")
    }

    private func act(stamp: Bool) {
        guard let authority = KeyVault.timestampURL else { return }
        busy = true
        problem = nil
        let u = url
        Task {
            let error = await Task.detached { () -> String? in
                do {
                    if stamp { try Xipper.stampEvidence(u, timestamp: .authority(authority, credentials: nil)) }
                    else { try Xipper.renewEvidence(u, timestamp: .authority(authority, credentials: nil)) }
                    return nil
                } catch { return "\(error)" }
            }.value
            problem = error
            busy = false
            revision += 1
        }
    }
}
