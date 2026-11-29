import AppKit
import SwiftTerm
import Testing
@testable import RUWAC

@MainActor
struct TerminalLinksTests {
    @Test func recognizesDocumentLinksAndRejectsLaunchableOrRemoteTargets() throws {
        let root = try fixtureDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let document = root.appending(path: "Local 文書.txt")
        try Data("fixture".utf8).write(to: document)

        let canonical = document.resolvingSymlinksInPath()
        #expect(TerminalLinks.fileURL(document.path) == canonical)
        #expect(TerminalLinks.fileURL(document.absoluteString) == canonical)
        #expect(TerminalLinks.fileURL("file://localhost" + document.path(percentEncoded: true)) == canonical)
        #expect(TerminalLinks.fileURL("file://example.invalid" + document.path(percentEncoded: true)) == nil)
        #expect(TerminalLinks.fileURL("file://" + document.path(percentEncoded: true) + "#fragment") == nil)
        #expect(TerminalLinks.fileURL("relative.txt") == nil)
        #expect(TerminalLinks.fileURL(root.path) == nil)
        #expect(TerminalLinks.fileURL(root.appending(path: "missing.txt").path) == nil)

        let launcher = root.appending(path: "shortcut.webloc")
        try Data().write(to: launcher)
        #expect(TerminalLinks.fileURL(launcher.path) == nil)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: document.path)
        #expect(TerminalLinks.fileURL(document.path) == nil)

        #expect(TerminalLinks.visibleWord(in: Array("see (/tmp/foo(bar).txt), next"), at: 12) == "/tmp/foo(bar).txt")
        #expect(TerminalLinks.webURL("https://example.invalid/docs")?.host == "example.invalid")
        #expect(TerminalLinks.webURL("https://user@example.invalid/docs") == nil)
    }

    @Test func opensPlainAndExplicitDocumentLinksFromALiveLocalTerminal() async throws {
        let root = try fixtureDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let plain = root.appending(path: "文書.txt")
        let named = root.appending(path: "Named report.txt")
        try Data().write(to: plain)
        try Data().write(to: named)

        let binary = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac").path
        let engine = LocalEngine(binary: binary, runtime: root, stateFile: root.appending(path: "history.json"),
                                 pinnedSocket: root.appending(path: "control.sock").path)
        let server = engine.launch(["serve"])
        let daemon = Process()
        daemon.executableURL = URL(filePath: server.executable)
        daemon.arguments = server.arguments
        daemon.standardOutput = FileHandle.nullDevice
        daemon.standardError = FileHandle.nullDevice
        try daemon.run()
        defer { if daemon.isRunning { daemon.terminate() }; daemon.waitUntilExit() }
        try await waitUntil { FileManager.default.fileExists(atPath: engine.socket) }

        let output = #"printf 'Plain (%s)\n\033]8;;%s\007Fixture document\033]8;;\007\n' "$1" "$2"; exec /bin/sleep 30"#
        let command = TerminalLaunch(executable: "/bin/sh", arguments: ["-c", output, "fixture", plain.path, named.absoluteString])
        let created = try await engine.create(name: "Link fixture", command: command)
        let route = DraftDestination(localSession: created.session, socket: created.socket)
        let surface = TerminalSurface(launch: created.launch)
        let bounds = NSRect(x: 0, y: 0, width: 660, height: 340)
        let window = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let mount = TerminalMount(frame: bounds)
        window.contentView = mount
        mount.attach(surface, owned: true)
        defer { mount.detach(); window.close() }

        let view = surface.view
        view.draftDestination = route
        view.fileLinksAllowed = true
        view.linkEngine = { engine }
        var opened: [URL] = []
        view.linkOpener = { opened.append($0) }
        let terminal = view.getTerminal()
        try await waitUntil {
            terminal.link(at: .screen(Position(col: 2, row: 1)), mode: .explicitOnly) == named.absoluteString
        }
        #expect(await TerminalLinks.verifyLocalPane(route, engine: engine))
        try click(view, row: 0, column: 9, with: .control)
        try await waitUntil { opened.count == 1 }
        #expect(opened == [plain.resolvingSymlinksInPath()])
        try click(view, row: 1, column: 2, with: .command)
        try await waitUntil { opened.count == 2 }
        #expect(opened == [plain, named].map { $0.resolvingSymlinksInPath() })

        view.fileLinksAllowed = false
        view.linkEngine = { Issue.record("Disabled file links must not query the engine"); return engine }
        try click(view, row: 1, column: 2, with: .control)
        #expect(opened == [plain, named].map { $0.resolvingSymlinksInPath() })

        // Detach the renderer so that it does not close the exited split
        // before the route check can inspect the retained pane.
        mount.detach()
        try await waitUntil { !view.process.running }
        let engineClient = engine.client
        let original = try #require(try await engineClient.panes(in: route.session, on: .local).first)
        let split: Split = try await engineClient.request(
            "pane.create", params: ["window": original.window.id, "argv": ["/bin/sh", "-c", "printf fixture; /bin/sleep 0.2"]], on: .local
        )
        try await waitUntil {
            try await engineClient.panes(in: route.session, on: .local).contains {
                $0.pane.id == split.pane && $0.pane.ended
            }
        }
        let selected: Selection = try await engineClient.request("pane.select", params: ["pane": original.pane.id], on: .local)
        #expect(selected.selected == original.pane.id)
        #expect(await !TerminalLinks.verifyLocalPane(route, engine: engine))
    }

    private struct Split: Decodable { let pane: String }
    private struct Selection: Decodable { let selected: String }

    private func fixtureDirectory() throws -> URL {
        let root = URL(filePath: "/private/tmp").appending(path: "rwlink-" + UUID().uuidString.prefix(12))
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        return root
    }

    private func click(_ view: WorkspaceTerminalView, row: Int, column: Int,
                       with flags: NSEvent.ModifierFlags) throws {
        let window = try #require(view.window)
        let size = try #require(view.cellSizeInPixels(source: view.getTerminal()))
        let scale = window.backingScaleFactor
        let point = view.convert(NSPoint(x: (CGFloat(column) + 0.5) * CGFloat(size.width) / scale,
                                         y: view.bounds.height - (CGFloat(row) + 0.5) * CGFloat(size.height) / scale),
                                 to: nil)
        let down = try #require(NSEvent.mouseEvent(with: .leftMouseDown, location: point, modifierFlags: flags,
                                                  timestamp: 0, windowNumber: window.windowNumber, context: nil,
                                                  eventNumber: 1, clickCount: 1, pressure: 1))
        let up = try #require(NSEvent.mouseEvent(with: .leftMouseUp, location: point, modifierFlags: flags,
                                                timestamp: 0, windowNumber: window.windowNumber, context: nil,
                                                eventNumber: 2, clickCount: 1, pressure: 0))
        view.mouseDown(with: down)
        view.mouseUp(with: up)
    }

    private func waitUntil(_ ready: () async throws -> Bool) async throws {
        let limit = ContinuousClock.now + .seconds(6)
        while try await !ready() {
            guard ContinuousClock.now < limit else { throw POSIXError(.ETIMEDOUT) }
            try await Task.sleep(for: .milliseconds(30))
        }
    }
}
