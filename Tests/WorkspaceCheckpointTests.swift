import AppKit
import SwiftTerm
import Testing
@testable import RUWAC

@MainActor
struct WorkspaceCheckpointTests {
    @Test(arguments: [nil, "engine-0.4.91.sock", "engine-0.4.91m10.sock"] as [String?])
    func reopensStoppedSavedTerminalOnItsOriginalSocket(endpoint: String?) async throws {
        let root = URL(filePath: "/private/tmp").appending(path: "rwcheckpoint-" + UUID().uuidString.prefix(10))
        let runtime = root.appending(path: "runtime")
        let storage = root.appending(path: "storage")
        let engineHistories = storage.appending(path: "engines")
        let files = FileManager.default
        for directory in [root, runtime, storage, engineHistories] {
            try files.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        }
        defer { try? files.removeItem(at: root) }

        let binary = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac").path
        let prior = ProcessInfo.processInfo.environment["RUWAC_PREVIOUS_PORT_ENGINE"] ?? binary
        let base = storage.appending(path: "history.json")
        let engine = LocalEngine(binary: binary, runtime: runtime, stateFile: base)
        let socket = try engine.socket(for: endpoint)
        let stateFile = endpoint == nil ? base : engineHistories.appending(
            path: socket.utf8.map { String(format: "%02x", $0) }.joined() + ".json"
        )
        let original = LocalEngine(binary: prior, runtime: runtime, stateFile: stateFile, pinnedSocket: socket)
        let launch = original.launch(["serve"])
        let daemon = Process()
        daemon.executableURL = URL(filePath: launch.executable)
        daemon.arguments = launch.arguments
        daemon.standardOutput = FileHandle.nullDevice
        daemon.standardError = FileHandle.nullDevice
        try daemon.run()
        defer { if daemon.isRunning { daemon.terminate() }; daemon.waitUntilExit() }
        try await waitUntil { files.fileExists(atPath: socket) }

        let counter = root.appending(path: "command-runs")
        let marker = "SAVED ORIGINAL TRANSCRIPT"
        let command = #"printf 'once\n' >> "$1"; printf '%s\n' "$2"; exec /bin/sleep 60"#
        let id = try await original.client.createSession(named: "Checkpoint fixture", on: .local,
            arguments: ["/bin/sh", "-c", command, "fixture", counter.path, marker])
        let saved = DesktopSession(sessionID: id, name: "Checkpoint fixture", engine: nil, socket: socket, sizePolicy: nil)
        let before = try #require(try await original.client.panes(in: saved, on: .local).first)
        struct Receipt: Decodable { let checkpointed: Bool }
        struct Stop: Decodable { let stopped: Bool }
        struct Health: Decodable { let pid: Int }

        let output: DesktopCapture = try await original.client.request("pane.wait",
            params: ["pane": before.pane.id, "contains": marker, "timeout_ms": 4000], on: .local)
        #expect(output.text.contains(marker) && !output.ended)
        let oldPID: Health = try await original.client.request("health", params: [:], on: .local)
        let receipt: Receipt = try await original.client.request("daemon.checkpoint", params: [:], on: .local)
        #expect(receipt.checkpointed)
        let live = try await engine.sessionCatalog()
        #expect(live.unavailable == 0 && live.sessions.count == 1)
        #expect(live.sessions.first?.sessionID == id && live.sessions.first?.isDormant == false)
        let stopped: Stop = try await original.client.request("daemon.stop", params: [:], on: .local)
        #expect(stopped.stopped)
        try await waitUntil { !daemon.isRunning && !files.fileExists(atPath: socket) }
        let checkpoint = try Data(contentsOf: stateFile)
        try files.removeItem(at: runtime)
        try files.createDirectory(at: runtime, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])

        let damagedSocket = try engine.socket(for: "engine-0.4.91m4.sock")
        let damaged = engineHistories.appending(path: damagedSocket.utf8.map { String(format: "%02x", $0) }.joined() + ".json")
        let invalid = Data("{\"schema\":".utf8)
        try invalid.write(to: damaged)
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: damaged.path)
        let dormant = try await engine.sessionCatalog()
        #expect(dormant.unavailable == 1 && dormant.sessions.count == 1)
        let found = try #require(dormant.sessions.first)
        #expect(found.isDormant && found.sessionID == id && found.socket == socket)
        #expect(!files.fileExists(atPath: socket) && !files.fileExists(atPath: damagedSocket))
        #expect(try Data(contentsOf: stateFile) == checkpoint)
        #expect(try Data(contentsOf: damaged) == invalid)

        // Startup under a wrong session ID must leave the original checkpoint alone.
        let fakeSession = "session_" + String(repeating: "0", count: 32)
        let recovery = LocalEngine(binary: binary, runtime: runtime, stateFile: stateFile, pinnedSocket: socket)
        await #expect(throws: DesktopError.self) {
            try await recovery.command(socket: socket).run(["serve", "--restore-session", fakeSession], input: nil)
        }
        #expect(!files.fileExists(atPath: socket))
        #expect(try Data(contentsOf: stateFile) == checkpoint)

        defer { stopDaemon(on: socket, engine: engine) }
        let explicitlyOpened = endpoint == "engine-0.4.91.sock"
        if explicitlyOpened {
            try await engine.reopen(found.sessionID, socket: try #require(found.socket))
        }
        let record = SavedWorkspace.Tab(kind: .localSession, title: "Saved transcript", session: id, engineEndpoint: endpoint)
        let workspaces = WorkspaceInventory()
        defer { workspaces.closeConnections() }
        let layout = SavedWorkspace(name: "Fixture", tabs: [record], selected: record.id)
        workspaces.apply(layout, machines: [], localEngine: engine)
        let tab = try #require(workspaces.tabs.first)
        #expect(tab.state.daemonLaunch == nil && files.fileExists(atPath: socket) == explicitlyOpened)
        let frame = NSRect(x: 0, y: 0, width: 660, height: 340)
        let window = NSWindow(contentRect: frame, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        defer { window.close() }
        let mount = WorkspacePaneMount(frame: frame)
        window.contentView = mount
        mount.mount(tab, owner: workspaces.id, active: true)
        window.contentView?.layoutSubtreeIfNeeded()
        try await waitUntil { tab.state.terminalEnded || tab.state.daemonIssue != nil }
        #expect(tab.state.daemonIssue == nil)
        #expect(tab.state.terminalEnded && tab.state.sessionSocket == socket)
        let attachment = try #require(tab.state.daemonLaunch)
        let screen = tab.state.terminal(for: attachment).view.getTerminal().getBufferAsData()
        #expect(String(decoding: screen, as: UTF8.self).contains(marker))

        let after = try #require(try await engine.client.panes(in: saved, on: .local).first)
        #expect(after.pane.ended && after.pane.id == before.pane.id && after.window.id == before.window.id)
        let renewed: Health = try await engine.client.request("health", params: [:], on: .local, socket: socket)
        #expect(renewed.pid != oldPID.pid)
        #expect(try String(contentsOf: counter, encoding: .utf8) == "once\n")
        try await engine.reopen(id, socket: socket)
        let same: Health = try await engine.client.request("health", params: [:], on: .local, socket: socket)
        #expect(same.pid == renewed.pid)
        let recovered = try await engine.sessionCatalog()
        #expect(recovered.sessions.count == 1 && recovered.sessions.first?.isDormant == false)
        #expect(recovered.sessions.first?.id == found.id && recovered.unavailable == 1)

        if endpoint != nil {
            let missing = try engine.socket(for: "engine-0.4.91m7.sock")
            await #expect(throws: DesktopError.self) { try await engine.reopen(id, socket: missing) }
            #expect(!files.fileExists(atPath: missing) && !files.fileExists(atPath: base.path))
            defer { stopDaemon(on: engine.socket, engine: engine) }
            let new = try await engine.createSession(named: "Fresh work", arguments: ["/bin/sleep", "30"])
            #expect(new.socket == engine.socket && new.socket != socket)
            let both = try await engine.sessionCatalog()
            #expect(Set(both.sessions.map(\.sessionID)) == [id, new.session] && both.unavailable == 1)
        }
    }

    private func stopDaemon(on socket: String, engine: LocalEngine) {
        guard FileManager.default.fileExists(atPath: socket) else { return }
        let launch = engine.launch(["rpc", "daemon.stop"], socket: socket)
        let process = Process()
        process.executableURL = URL(filePath: launch.executable)
        process.arguments = launch.arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        if (try? process.run()) != nil { process.waitUntilExit() }
    }

    private func waitUntil(_ ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(12)
        while !ready() {
            guard ContinuousClock.now < deadline else { throw DesktopError.timeout }
            try await Task.sleep(for: .milliseconds(30))
        }
    }
}
