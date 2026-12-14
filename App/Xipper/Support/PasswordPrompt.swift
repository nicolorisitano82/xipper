import AppKit
import SwiftUI

/// Asks for the password as soon as a job stops for one, in its own window in front of everything:
/// the line in the jobs HUD alone is easy to miss, above all for an extraction started in the Finder.
/// One window per job; "Password…" in the HUD brings it back.
@MainActor
enum PasswordPrompt {
    private static var panels: [UUID: NSPanel] = [:]

    static func ask(for job: Job) {
        guard case let .needsPassword(wrong) = job.state else { return }
        if let panel = panels[job.id] {
            NSApp.activate()
            panel.makeKeyAndOrderFront(nil)
            return
        }
        let id = job.id
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 440, height: 240),
                            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        panel.title = String(localized: "Password richiesta")
        panel.isReleasedWhenClosed = false
        panel.level = .floating
        panel.hidesOnDeactivate = false
        let view = PasswordSheet(mode: .open(wrong: wrong), archiveName: job.title, onDone: { password, remember in
            close(id)
            if let password { JobCenter.shared.retry(job, password: password, remember: remember) }
        }, archiveURL: job.archive)
        let host = NSHostingController(rootView: view)
        panel.contentViewController = host
        panel.setContentSize(host.view.fittingSize)
        panel.center()
        let offset = CGFloat(panels.count) * 24  // several archives at once: a cascade, not a pile
        panel.setFrameOrigin(NSPoint(x: panel.frame.minX + offset, y: panel.frame.minY - offset))
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: panel, queue: .main) { _ in
            MainActor.assumeIsolated { _ = panels.removeValue(forKey: id) }
        }
        panels[id] = panel
        NSApp.activate()
        panel.makeKeyAndOrderFront(nil)
        NSApp.requestUserAttention(.criticalRequest)
    }

    /// The job was answered, retried or dismissed.
    static func close(_ id: UUID) {
        guard let panel = panels.removeValue(forKey: id) else { return }
        panel.orderOut(nil)
        panel.close()
    }
}
