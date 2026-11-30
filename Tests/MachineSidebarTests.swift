import AppKit
import SwiftTerm
import SwiftUI
import Testing
@testable import RUWAC

@MainActor
struct MachineSidebarTests {
    @Test func defaultsToOverlayAndKeepsDockWidthUsable() {
        var panel = MachineSidebarPresentation()
        #expect(!panel.isVisible(pinned: false))
        #expect(panel.isVisible(pinned: true))
        panel.toggle(pinned: true)
        #expect(!panel.isVisible(pinned: true))
        panel.show()
        let dismissedPinned = panel.dismissOverlay(pinned: true)
        let dismissedOverlay = panel.dismissOverlay(pinned: false)
        #expect(!dismissedPinned && dismissedOverlay)
        #expect(!panel.isVisible(pinned: false))
        #expect(MachineSidebarPresentation(showInitially: true).isVisible(pinned: false))

        #expect(MachineSidebarPresentation.width(.nan, available: 900, pinned: false) == 260)
        #expect(MachineSidebarPresentation.width(100, available: 900, pinned: false) == 200)
        #expect(MachineSidebarPresentation.width(490, available: 900, pinned: false) == 420)
        #expect(MachineSidebarPresentation.width(420, available: 660, pinned: true) == 300)
    }

    @Test func pinningAndResizingKeepTheSameMountedTerminalProcess() async throws {
        let surface = TerminalSurface(launch: TerminalLaunch(executable: "/bin/sh",
            arguments: ["-c", "printf 'SIDEBAR READY'; exec /bin/cat"]))
        let options = LayoutOptions()
        let probe = MountProbe(surface: surface)
        let rect = NSRect(x: 0, y: 0, width: 900, height: 470)
        let window = NSWindow(contentRect: rect, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let host = NSHostingView(rootView: LayoutFixture(options: options, probe: probe))
        host.frame = rect
        window.contentView = host
        defer { surface.close(); window.close() }

        try await wait {
            surface.view.window === window &&
                String(decoding: surface.view.getTerminal().getBufferAsData(), as: UTF8.self).contains("SIDEBAR READY")
        }
        let mount = try #require(probe.mount)
        let originalWidth = mount.frame.width
        #expect(originalWidth > 800)

        options.visible = true
        try await wait { probe.sidebarVisible }
        #expect(abs(mount.frame.width - originalWidth) < 2)

        options.pinned = true
        try await wait { abs(mount.frame.width - (originalWidth - 260)) < 2 }
        options.width = 400
        try await wait { abs(mount.frame.width - (originalWidth - 400)) < 2 }
        options.visible = false
        try await wait { abs(mount.frame.width - originalWidth) < 2 && !probe.sidebarVisible }

        #expect(probe.mounts == 1)
        #expect(surface.view.superview === mount && surface.view.window === window)
        #expect(surface.view.process.running)
        surface.view.send(txt: "SAME PTY\r")
        try await wait { String(decoding: surface.view.getTerminal().getBufferAsData(), as: UTF8.self).contains("SAME PTY") }
    }

    private func wait(_ ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(8)
        while !ready() {
            guard ContinuousClock.now < deadline else { throw DesktopError.timeout }
            try await Task.sleep(for: .milliseconds(25))
        }
    }

    @Observable
    fileprivate final class LayoutOptions {
        var visible = false
        var pinned = false
        var width = 260.0
    }

    private final class MountProbe {
        let surface: TerminalSurface
        weak var mount: TerminalMount?
        var mounts = 0
        var sidebarVisible = false

        init(surface: TerminalSurface) { self.surface = surface }
    }

    private struct LayoutFixture: View {
        @Bindable var options: LayoutOptions
        let probe: MountProbe

        var body: some View {
            MachineSidebarLayout(visible: options.visible, pinned: options.pinned, preferredWidth: $options.width) {
                MountedTerminal(probe: probe)
            } sidebar: {
                Text("Machines")
                    .onAppear { probe.sidebarVisible = true }
                    .onDisappear { probe.sidebarVisible = false }
            }
        }
    }

    private struct MountedTerminal: NSViewRepresentable {
        let probe: MountProbe

        func makeNSView(context: Context) -> TerminalMount {
            let mount = TerminalMount(frame: .zero)
            mount.attach(probe.surface, owned: false)
            probe.mount = mount
            probe.mounts += 1
            return mount
        }

        func updateNSView(_ view: TerminalMount, context: Context) {}
    }
}
