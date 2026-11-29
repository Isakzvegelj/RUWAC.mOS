import AppKit
import Foundation
import Testing
@testable import RUWAC

@MainActor
struct WorkspaceAPITests {
    @Test func installedCLIInspectsMovesFocusAndRebuildsAnExistingLayout() async throws {
        let directory = URL(filePath: "/tmp/ruwac-api-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let suite = "org.ruwac.api-test." + UUID().uuidString
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let windows = WorkspaceWindows(preferences: preferences)
        let first = WorkspaceInventory()
        let second = WorkspaceInventory()
        let a = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 660, height: 410), styleMask: [.titled],
                         backing: .buffered, defer: false)
        let b = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 660, height: 410), styleMask: [.titled],
                         backing: .buffered, defer: false)
        a.isReleasedWhenClosed = false
        b.isReleasedWhenClosed = false
        defer { a.close(); b.close() }
        windows.attach(first, to: a)
        windows.attach(second, to: b)
        let session = WorkspaceTab(title: "Generated terminal", icon: "terminal",
                                   content: .missing, session: "session_" + String(repeating: "1", count: 32))
        let files = WorkspaceTab(title: "Generated files", icon: "folder", content: .files(.example, autoConnect: false))
        let desktop = WorkspaceTab(title: "Generated RDP", icon: "display", content: .remoteDesktop(.example, autoConnect: false))
        first.adopt(session)
        first.adopt(files)
        first.adopt(desktop)
        first.selected = session.id
        let layout = WorkspaceLayout.tab(session.id).joined(with: .tab(files.id), along: .sideBySide)
        first.splits = [layout]

        let socket = directory.appending(path: "control.sock")
        let endpoint = directory.appending(path: "control.gui.sock")
        var profile = MachineDetails()
        profile.connection = .both
        profile.group = "Fixtures"
        profile.favorite = true
        profile.ssh.identityFile = "/fixture-private-identity"
        profile.rdp.host = "desktop.fixture"
        profile.rdp.username = "fixture"
        let machine = Machine(name: "Generated dual", host: "ssh.fixture", user: "fixture", port: 2222, details: profile)
        let api = WorkspaceAPI(windows: windows, socket: socket.path) { [machine] }
        let server = try WorkspaceSocket(directory: directory, handler: api.handle)
        defer { withExtendedLifetime(server) {} }
        #expect(throws: POSIXError.self) { try WorkspaceSocket(directory: directory, handler: api.handle) }
        #expect(!FileManager.default.fileExists(atPath: socket.path))

        let permissions = try FileManager.default.attributesOfItem(atPath: endpoint.path)
        #expect(permissions[.posixPermissions] as? Int == 0o600)
        let list = try await rpc(socket, "workspace", "list", "--json")
        let views = try #require(list["result"]?["views"] as? [[String: Any]])
        let filesID = try #require(views.first { $0["kind"] as? String == "files" }?["id"] as? String)
        let rootID = try #require(views.first { $0["kind"] as? String == "files" }?["tab"] as? String)
        let denied = try await rpc(socket, "workspace", "focus", "--id", filesID)
        #expect(denied["error"]?["code"] as? String == "PERMISSION_DENIED")
        #expect(first.selected == session.id)

        windows.allowAutomationFocus = true
        let focus = try await rpc(socket, "workspace", "focus", "--id", filesID)
        #expect(focus["result"]?["focused_view"] as? String == filesID)
        #expect(first.selected == files.id)

        let watch = try await rpc(socket, "workspace", "events", "subscribe", "--types", "layout", "--json")
        let subscription = try #require(watch["result"]?["subscription"] as? String)
        let cursor = try #require(watch["result"]?["cursor"] as? Int)
        #expect(first.move(layout, to: second))
        let after = try await rpc(socket, "workspace", "activate", "--id", rootID)
        #expect(after["result"]?["focused_view"] as? String == filesID)
        #expect(second.selected == files.id)
        #expect(!FileManager.default.fileExists(atPath: socket.path))
        let poll = try await rpc(socket, "workspace", "events", "poll", "--subscription", subscription,
                                 "--after", String(cursor), "--limit", "10", "--json")
        let events = try #require(poll["result"]?["events"] as? [[String: Any]])
        #expect(events.contains { event in
            let data = event["data"] as? [String: String]
            return event["kind"] as? String == "layout" && data == ["id": rootID, "change": "changed"]
        })
        let unsubscribed = try await rpc(socket, "workspace", "events", "unsubscribe", "--subscription", subscription, "--json")
        #expect(unsubscribed["result"]?["unsubscribed"] as? Bool == true)
        let stale = try await rpc(socket, "workspace", "events", "poll", "--subscription", subscription,
                                  "--after", String(cursor), "--limit", "10", "--json")
        #expect(stale["error"]?["code"] as? String == "STALE_SUBSCRIPTION")

        let firstPage = try await rpc(socket, "host", "list", "--limit", "1", "--json")
        #expect(firstPage["result"]?["total"] as? Int == 2)
        let next = try #require(firstPage["result"]?["next_offset"] as? Int)
        let token = try #require(firstPage["result"]?["snapshot"] as? String)
        let secondPage = try await rpc(socket, "host", "list", "--limit", "1", "--offset", String(next),
                                       "--snapshot", token, "--json")
        let endpoints = try #require(firstPage["result"]?["endpoints"] as? [[String: Any]])
            + (try #require(secondPage["result"]?["endpoints"] as? [[String: Any]]))
        let ssh = try #require(endpoints.first { $0["protocol"] as? String == "SSH" })
        let rdp = try #require(endpoints.first { $0["protocol"] as? String == "RDP" })
        let rdpProfile = try #require(rdp["id"] as? String)
        #expect(ssh["id"] as? String != rdpProfile)
        #expect(ssh["server"] as? String == "ssh.fixture:2222")
        let allowedKeys: Set<String> = ["id", "machine_id", "name", "group", "protocol", "server", "username", "favorite", "tags"]
        #expect(endpoints.allSatisfy { Set($0.keys) == allowedKeys })
        let query = try await rpc(socket, "host", "query", "--id", rdpProfile, "--json")
        let queried = try #require(query["result"]?["endpoint"] as? [String: Any])
        #expect(queried["id"] as? String == rdpProfile)
        let wrongFilter = try await rpc(socket, "host", "list", "--protocol", "SSH", "--offset", String(next),
                                        "--snapshot", token, "--json")
        #expect(wrongFilter["error"]?["code"] as? String == "STALE_SNAPSHOT")

        let remote = try await rpc(socket, "rdp", "list", "--json")
        let desktops = try #require(remote["result"]?["views"] as? [[String: Any]])
        let desktopID = try #require(desktops.first?["id"] as? String)
        #expect(desktops.first?["phase"] as? String == "disconnected")
        let deniedDisconnect = try await rpc(socket, "rdp", "disconnect", "--id", desktopID)
        #expect(deniedDisconnect["error"]?["code"] as? String == "PERMISSION_DENIED")
        let deniedOpen = try await rpc(socket, "rdp", "open", "--profile", rdpProfile, "--json")
        #expect(deniedOpen["error"]?["code"] as? String == "PERMISSION_DENIED")
        windows.allowAutomationRDP = true
        let missingPassword = try await rpc(socket, "rdp", "open", "--profile", rdpProfile, "--json")
        #expect(missingPassword["error"]?["code"] as? String == "INVALID_PROFILE")

        let snapshot = try await rpc(socket, "workspace", "save", "--name", "Generated workspace")
        let snapshotID = try #require(snapshot["result"]?["id"] as? String)
        let saved = try await rpc(socket, "workspace", "saved", "--json")
        let rows = try #require(saved["result"]?["saved_workspaces"] as? [[String: Any]])
        #expect(rows.first?["id"] as? String == snapshotID)
        let restored = try await rpc(socket, "workspace", "restore", "--id", snapshotID)
        #expect(restored["result"]?["terminal_processes_started"] as? Bool == false)
        #expect(restored["result"]?["remote_connections_started"] as? Bool == false)
    }

    @Test func retriesSavedWorkspaceRequestsAndMovesTheLiveViewsIntoOneNewWindow() async throws {
        let directory = URL(filePath: "/tmp/ruwac-saved-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let suite = "org.ruwac.saved-test." + UUID().uuidString
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let windows = WorkspaceWindows(preferences: preferences)
        let source = WorkspaceInventory()
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 660, height: 410), styleMask: [.titled],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let mount = WorkspacePaneMount(frame: window.contentView?.bounds ?? window.frame)
        window.contentView = mount
        windows.attach(source, to: window)
        defer { for owner in windows.inventories { owner.window?.close(); owner.closeConnections() } }

        let receipt = directory.appending(path: "terminal-pid")
        let launch = TerminalLaunch(executable: "/bin/sh", arguments: [
            "-c", #"printf '%s\n' "$$" >> "$1"; exec /bin/sleep 30"#,
            "saved-workspace-fixture", receipt.path,
        ])
        let terminal = WorkspaceTab(title: "Generated PTY", icon: "terminal", content: .terminal(launch),
                                    session: "session_" + String(repeating: "2", count: 32))
        let files = WorkspaceTab(title: "Generated Files", icon: "folder", content: .files(.example, autoConnect: false),
                                 directory: "/fixture-directory")
        let desktop = WorkspaceTab(title: "Generated RDP", icon: "display", content: .remoteDesktop(.example, autoConnect: false))
        let secondDesktop = WorkspaceTab(title: "Another RDP View", icon: "display", content: .remoteDesktop(.example, autoConnect: false))
        for view in [terminal, files, desktop, secondDesktop] { source.adopt(view) }
        let split = WorkspaceLayout.tab(terminal.id).joined(with: .tab(files.id), along: .sideBySide)
        source.splits = [split]
        source.selected = files.id
        mount.mount(terminal, owner: source.id, active: true)
        var pid: pid_t?
        let deadline = ContinuousClock.now + .seconds(5)
        while pid == nil && ContinuousClock.now < deadline {
            pid = (try? String(contentsOf: receipt, encoding: .utf8)).flatMap {
                pid_t($0.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            if pid == nil { try await Task.sleep(for: .milliseconds(25)) }
        }
        let process = try #require(pid)
        defer { _ = kill(process, SIGTERM) }

        let socket = directory.appending(path: "control.sock")
        let api = WorkspaceAPI(windows: windows, socket: socket.path) { [] }
        let server = try WorkspaceSocket(directory: directory, handler: api.handle)
        defer { withExtendedLifetime(server) {} }
        windows.allowAutomationFocus = true
        let save = ["name": "Generated saved workspace"]
        let saved = try await rawRPC(socket, "workspace.save", params: save, key: "save", id: "original")
        let savedResult = try #require(saved["result"] as? [String: Any])
        let savedID = try #require(savedResult["id"] as? String)
        let replay = try await rawRPC(socket, "workspace.save", params: save, key: "save", id: "retry")
        #expect(replay["id"] as? String == "retry")
        #expect((replay["result"] as? [String: Any])?["id"] as? String == savedID)
        let conflict = try await rawRPC(socket, "workspace.save", params: ["name": "Different"], key: "save")
        #expect((conflict["error"] as? [String: String])?["code"] == "IDEMPOTENCY_CONFLICT")
        let entries = try await rpc(socket, "workspace", "saved", "--json")
        #expect((entries["result"]?["saved_workspaces"] as? [[String: Any]])?.count == 1)
        let invalid = try await rawRPC(socket, "workspace.list", params: [:], key: "unsupported")
        #expect((invalid["error"] as? [String: String])?["code"] == "INVALID_REQUEST")

        let extra = WorkspaceTab(title: "Unrelated view", icon: "terminal", content: .missing)
        source.adopt(extra)
        let other = WorkspaceInventory()
        let otherWindow = NSWindow(contentRect: window.frame, styleMask: [.titled], backing: .buffered, defer: false)
        otherWindow.isReleasedWhenClosed = false
        windows.attach(other, to: otherWindow)
        #expect(source.move(.tab(files.id), to: other))
        let requested = ["id": savedID]
        let open = try await rawRPC(socket, "workspace.openWindow", params: requested, key: "window")
        #expect((open["result"] as? [String: Any])?["tabs"] as? Int == 3)
        let newWindow = try #require(windows.inventories.last)
        #expect(newWindow !== source && newWindow !== other)
        #expect(newWindow.tabs.map(\.id) == [terminal.id, files.id, desktop.id, secondDesktop.id])
        #expect(newWindow.tabs[0] === terminal && newWindow.tabs[1] === files)
        #expect(newWindow.tabs[2].state.desktop === desktop.state.desktop)
        #expect(newWindow.tabs[3].state.desktop === secondDesktop.state.desktop)
        #expect(newWindow.selected == files.id)
        #expect(newWindow.splits.first?.tabIDs == split.tabIDs)
        #expect(newWindow.splits.first?.tabIdentity != split.tabIdentity)
        #expect(source.tabs.map(\.id) == [extra.id])
        #expect(other.tabs.isEmpty)
        #expect(files.state.fileDirectory == "/fixture-directory")

        windows.allowAutomationFocus = false
        let revoked = try await rawRPC(socket, "workspace.openWindow", params: requested, key: "window")
        #expect((revoked["error"] as? [String: String])?["code"] == "PERMISSION_DENIED")
        windows.allowAutomationFocus = true
        let repeatedOpen = try await rawRPC(socket, "workspace.openWindow", params: requested, key: "window", id: "again")
        #expect(repeatedOpen["id"] as? String == "again")
        #expect((repeatedOpen["result"] as? [String: Any])?["tabs"] as? Int == 3)
        #expect(windows.inventories.count == 3 && windows.inventories.last === newWindow)
        #expect(kill(process, 0) == 0)
        let launches = try String(contentsOf: receipt, encoding: .utf8).split(whereSeparator: \.isNewline)
        #expect(launches == [Substring(String(process))])
    }

    private func rpc(_ socket: URL, _ arguments: String...) async throws -> [String: [String: Any]] {
        try await runCLI(socket, arguments: arguments).compactMapValues { $0 as? [String: Any] }
    }

    @Test func acceptsSelectionOnlyInTheForegroundAndPastesItOnlyOnAUserAction() async throws {
        let directory = URL(filePath: "/tmp/ruwac-selection-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        var foreground: NSWindow?
        let windows = WorkspaceWindows(selection: WorkspaceSelection(foreground: { foreground }))
        let source = WorkspaceInventory()
        let other = WorkspaceInventory()
        let bounds = NSRect(x: 0, y: 0, width: 660, height: 410)
        let window = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
        let otherWindow = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        otherWindow.isReleasedWhenClosed = false
        windows.attach(source, to: window)
        windows.attach(other, to: otherWindow)
        defer { window.close(); otherWindow.close() }

        let socket = directory.appending(path: "control.sock")
        let api = WorkspaceAPI(windows: windows, socket: socket.path) { [] }
        let server = try WorkspaceSocket(directory: directory, handler: api.handle)
        defer { withExtendedLifetime(server) {} }
        let payload = "Živjo 👩‍💻\nsecond line"
        let denied = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": payload])
        #expect((denied["error"] as? [String: String])?["code"] == "PRIMARY_REFUSED")
        windows.selection.allowOffers = true
        let background = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": payload])
        #expect((background["error"] as? [String: String])?["code"] == "PRIMARY_REFUSED")
        foreground = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
        let unrelated = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": payload])
        #expect((unrelated["error"] as? [String: String])?["code"] == "PRIMARY_REFUSED")

        foreground = window
        let describe = try await rpc(socket, "workspace", "describe", "--json")
        let flags = try #require(describe["result"]?["permissions"] as? [String: Bool])
        #expect(flags["primary_write"] == true && flags["clipboard_read"] == false && flags["remote_input"] == false)
        let malformed = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": payload, "unexpected": "x"])
        #expect((malformed["error"] as? [String: String])?["code"] == "INVALID_REQUEST")
        for text in ["", "x\0y", String(repeating: "π", count: WorkspaceSelection.maximumBytes / 2 + 1)] {
            let invalid = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": text])
            #expect((invalid["error"] as? [String: String])?["code"] == "PRIMARY_REFUSED")
        }
        let limit = String(repeating: "π", count: WorkspaceSelection.maximumBytes / 2)
        let maximum = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": limit])
        #expect((maximum["result"] as? [String: Bool]) == ["offered": true])
        #expect(windows.selection.text(in: window) == limit)

        foreground = otherWindow
        NotificationCenter.default.post(name: NSWindow.didResignKeyNotification, object: window)
        #expect(windows.selection.text(in: otherWindow) == nil)
        foreground = window
        #expect(windows.selection.text(in: window) == nil)

        let received = directory.appending(path: "received")
        let expected = Data(("\u{1B}[200~" + payload + "\u{1B}[201~").utf8)
        let command = TerminalLaunch(executable: "/bin/sh", arguments: [
            "-c", #"/bin/stty raw -echo; printf 'Generated terminal selection\r\n\033[?2004h'; exec /bin/dd bs=1 count="$2" of="$1" 2>/dev/null"#,
            "selection-fixture", received.path, String(expected.count),
        ])
        let surface = TerminalSurface(launch: command)
        defer { surface.close() }
        let mount = TerminalMount(frame: bounds)
        window.contentView = mount
        mount.attach(surface, owned: false)
        surface.view.workspaceSelection = windows.selection
        try await waitUntil { surface.view.getTerminal().bracketedPasteMode }

        let clipboardVersion = NSPasteboard.general.changeCount
        let controls = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": "incomplete\u{1B}[201~"])
        #expect((controls["result"] as? [String: Bool]) == ["offered": true])
        surface.view.pasteSelection(nil)
        #expect((try? Data(contentsOf: received))?.isEmpty != false)
        let offer = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": payload])
        #expect((offer["result"] as? [String: Bool]) == ["offered": true])
        #expect((try? Data(contentsOf: received))?.isEmpty != false)
        #expect(NSPasteboard.general.changeCount == clipboardVersion)
        surface.view.pasteSelection(nil)
        try await waitUntil { (try? Data(contentsOf: received)) == expected }
        #expect(NSPasteboard.general.changeCount == clipboardVersion)

        let released = try #require(NSEvent.mouseEvent(with: .leftMouseUp, location: NSPoint(x: 10, y: 10),
                                                       modifierFlags: [.shift], timestamp: 0, windowNumber: window.windowNumber,
                                                       context: nil, eventNumber: 0, clickCount: 1, pressure: 0))
        surface.view.selection.select(row: 0)
        surface.view.mouseUp(with: released)
        #expect(windows.selection.text(in: window)?.contains("Generated terminal selection") == true)
        windows.selection.allowOffers = false
        foreground = otherWindow
        #expect(windows.selection.text(in: otherWindow)?.contains("Generated terminal selection") == true)

        windows.selection.allowOffers = true
        let replacement = try await rawRPC(socket, "clipboard.primary.offer", params: ["text": "Replacement selection"])
        #expect((replacement["result"] as? [String: Bool]) == ["offered": true])
        windows.selection.allowOffers = false
        #expect(windows.selection.text(in: otherWindow) == nil)
    }

    private func waitUntil(_ ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while !ready() {
            guard ContinuousClock.now < deadline else { throw POSIXError(.ETIMEDOUT) }
            try await Task.sleep(for: .milliseconds(25))
        }
    }

    private func rawRPC(_ socket: URL, _ method: String, params: [String: String], key: String? = nil,
                        id: String = "fixture") async throws -> [String: Any] {
        var request: [String: Any] = ["version": 0, "id": id, "method": method, "params": params]
        if let key { request["idempotency_key"] = key }
        let data = try JSONSerialization.data(withJSONObject: request)
        return try await runCLI(socket, arguments: ["gui-request"], input: data)
    }

    private func runCLI(_ socket: URL, arguments: [String], input: Data? = nil) async throws -> [String: Any] {
        let executable = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac")
        let output = try await Task.detached { () -> Data in
            let process = Process()
            let pipe = Pipe()
            let stdin = input.map { _ in Pipe() }
            process.executableURL = executable
            process.arguments = ["--socket", socket.path] + arguments
            process.standardInput = stdin as Any? ?? FileHandle.nullDevice
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            try process.run()
            if let input, let stdin {
                try stdin.fileHandleForWriting.write(contentsOf: input)
                try stdin.fileHandleForWriting.close()
            }
            let bytes = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return bytes
        }.value
        return try #require(try JSONSerialization.jsonObject(with: output) as? [String: Any])
    }
}
