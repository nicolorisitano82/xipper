import AppKit
import SwiftUI

/// Finder actions that only make files (extract, compress, test) work in the background, as the
/// Archive Utility does: when Xipper was started for them, its window stays hidden, the Dock icon
/// shows the progress, a notification tells the result and the app quits once nothing is left.
/// A job that needs the user (a password, the safety limit, entries it could not write) brings the
/// window back; so does clicking the Dock icon. A Xipper already open is not brought to the front.
@MainActor
enum BackgroundSession {
    /// Set by the app delegate when launching.
    static var launchedAt = Date()
    /// Started (or found idle) by a Finder action: no window wanted until a job needs the user.
    private(set) static var active = false
    /// The home window, found by `HomeWindowFinder` (SwiftUI opens it at launch).
    private static weak var homeWindow: NSWindow?

    /// A Finder action that runs jobs only. Returns whether Xipper should come to the front.
    static func begin() -> Bool {
        let fresh = Date().timeIntervalSince(launchedAt) < 5
        let idle = !NSApp.windows.contains { isDocumentWindow($0) && $0 !== homeWindow }
            && !(homeWindow?.isVisible ?? false)
        guard active || fresh || idle else { return false }  // the user is working in Xipper
        active = true
        homeWindow?.orderOut(nil)
        return false
    }

    /// A window the user looks at: not the menu bar item, not a panel.
    private static func isDocumentWindow(_ w: NSWindow) -> Bool {
        w.isVisible && w.level == .normal && !(w is NSPanel)
    }

    /// The home window appeared (at launch it does so on its own).
    static func found(_ window: NSWindow) {
        homeWindow = window
        if active { window.orderOut(nil) }
    }

    /// The user wants Xipper (Dock icon, a job that asks something): the window comes back.
    static func end() {
        guard active else { return }
        active = false
        homeWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate()
    }

    /// A job ended: show the window if one waits for the user, quit when everything is done.
    static func jobEnded(_ jobs: [Job]) {
        guard active else { return }
        let waiting = jobs.contains {
            switch $0.state {
            case .needsPassword, .needsOverride: true
            default: !$0.blocked.isEmpty
            }
        }
        if waiting { end(); return }
        guard !jobs.contains(where: \.isRunning) else { return }
        // With the menu bar item on, Xipper stays there; otherwise it goes, as it came.
        guard !Preferences.defaults.bool(forKey: PrefKey.menuBarExtra) else { return }
        // A moment for the notification and the Dock icon to settle.
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            let shown = NSApp.windows.contains(where: isDocumentWindow)
            if active && !shown && !JobCenter.shared.jobs.contains(where: \.isRunning) { NSApp.terminate(nil) }
        }
    }
}

/// Finds the NSWindow that hosts the home view.
struct HomeWindowFinder: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Probe() }
    func updateNSView(_ nsView: NSView, context: Context) {}

    private final class Probe: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            MainActor.assumeIsolated { BackgroundSession.found(window) }
        }
    }
}

