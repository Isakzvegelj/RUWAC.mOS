import AppKit
import Foundation
import Testing
@testable import RUWAC

@MainActor
struct UpdatedWorkspaceTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_PREVIOUS_PORT_ENGINE"] != nil))
    func opensAnIndependentMacWorkspaceAndReusesItsRegisteredOwner() async throws {
        let oldBinary = try #require(ProcessInfo.processInfo.environment["RUWAC_PREVIOUS_PORT_ENGINE"])
        let root = URL(filePath: "/private/tmp").appending(path: "rwupdate-" + UUID().uuidString.prefix(12))
        let runtime = root.appending(path: "run")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: runtime, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let history = root.appending(path: "history.json")
        let old = LocalEngine(binary: oldBinary, runtime: runtime, stateFile: history)
        let binary = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac").path
        let engine = LocalEngine(binary: binary, runtime: runtime, stateFile: history)
        let launch = old.launch(["serve"])
        let existing = Process()
        existing.executableURL = URL(filePath: launch.executable)
        existing.arguments = launch.arguments
        existing.standardOutput = FileHandle.nullDevice
        existing.standardError = FileHandle.nullDevice
        try existing.run()
        defer { if existing.isRunning { existing.terminate() }; existing.waitUntilExit() }
        _ = try await waitFor { FileManager.default.fileExists(atPath: old.socket) ? true : nil }
        let original = try await old.client.createSession(named: "Original terminal", on: .local,
            arguments: ["/bin/sh", "-c", "printf 'original terminal fixture\\n'; exec /bin/sleep 90"])
        let route = DesktopSession(sessionID: original, name: "Original terminal", engine: nil, socket: old.socket, sizePolicy: nil)
        let pane = try #require(try await old.client.panes(in: route, on: .local).first)
        struct ProcessIdentity: Decodable { let pid: Int }
        let oldDaemon: ProcessIdentity = try await old.client.request("health", params: [:], on: .local)
        let child: ProcessIdentity = try await old.client.request("job.query", params: ["pane": pane.id], on: .local)

        let windows = WorkspaceWindows(scopedLaunch: false)
        let prepared = try await engine.prepareUpdatedWorkspace()
        #expect(prepared.socket != old.socket && prepared.guiPID == nil)
        defer {
            let stop = engine.launch(["rpc", "daemon.stop"], socket: prepared.socket)
            let cleanup = Process()
            cleanup.executableURL = URL(filePath: stop.executable)
            cleanup.arguments = stop.arguments
            cleanup.standardOutput = FileHandle.nullDevice
            cleanup.standardError = FileHandle.nullDevice
            if (try? cleanup.run()) != nil { cleanup.waitUntilExit() }
        }
        try await windows.openUpdatedEngine(using: engine)
        let owner = try await waitFor { try await engine.prepareUpdatedWorkspace().guiPID }
        let application = try #require(NSRunningApplication(processIdentifier: owner))
        defer { application.terminate() }
        #expect(application.bundleURL?.resolvingSymlinksInPath() == Bundle.main.bundleURL.resolvingSymlinksInPath())
        #expect(owner != ProcessInfo.processInfo.processIdentifier)
        let snapshot = try await waitFor { try? await workspace(engine: engine, socket: prepared.socket) }
        #expect(snapshot.views.contains { $0.kind == "workspace" })
        #expect(!windows.openingUpdatedEngine)

        try await windows.openUpdatedEngine(using: engine)
        let repeated = try await engine.prepareUpdatedWorkspace()
        #expect(repeated.guiPID == owner && repeated.socket == prepared.socket)
        #expect(try await workspace(engine: engine, socket: prepared.socket).instance == snapshot.instance)
        let persisted: ProcessIdentity = try await old.client.request("health", params: [:], on: .local)
        let persistedChild: ProcessIdentity = try await old.client.request("job.query", params: ["pane": pane.id], on: .local)
        #expect(persisted.pid == oldDaemon.pid && persistedChild.pid == child.pid)
        #expect(try await old.client.capture(pane, on: .local).text.contains("original terminal fixture"))
    }

    private struct Snapshot: Decodable {
        struct View: Decodable { let kind: String }
        let instance: String
        let views: [View]
        enum CodingKeys: String, CodingKey { case instance = "gui_instance"; case views }
    }

    private func workspace(engine: LocalEngine, socket: String) async throws -> Snapshot {
        let output = try await engine.command(socket: socket).run(["workspace", "list", "--json"], input: nil)
        struct Reply: Decodable { let result: Snapshot }
        return try JSONDecoder().decode(Reply.self, from: output).result
    }

    private func waitFor<T>(_ read: () async throws -> T?) async throws -> T {
        let limit = ContinuousClock.now + .seconds(12)
        repeat {
            if let result = try await read() { return result }
            try await Task.sleep(for: .milliseconds(75))
        } while ContinuousClock.now < limit
        throw DesktopError.timeout
    }
}
