import AppKit
import Darwin
import Foundation
import SwiftUI
import Testing
@testable import RUWAC

@MainActor
struct WorkspaceInventoryTests {
    @Test func remembersDetachedWindowLayoutAtQuitAndForgetsExplicitlyClosedWindows() throws {
        let suite = "org.ruwac.workspace-test." + UUID().uuidString
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let started = WorkspaceWindows(preferences: preferences)
        let kept = started.open(withTitle: "Will restore")
        let removed = started.open(withTitle: "Will close")
        let first = WorkspaceTab(title: "Desktop", icon: "display", content: .remoteDesktop(.example, autoConnect: false))
        let files = WorkspaceTab(title: "Files", icon: "folder", content: .files(.example, autoConnect: false),
                                 directory: "/generated")
        kept.adopt(first)
        kept.adopt(files)
        kept.selected = files.id
        kept.splits = [WorkspaceLayout.tab(first.id).joined(with: .tab(files.id), along: .stacked)]
        removed.adopt(.example)
        let original = try #require(kept.window)
        let geometry = original.frame
        started.close(removed)
        started.prepareToQuit()
        started.close(kept)
        original.close()

        let restarted = WorkspaceWindows(preferences: preferences)
        var reopened: [(SavedWorkspace, WorkspaceInventory)] = []
        restarted.restoreDetached { reopened.append(($0, $1)) }
        restarted.restoreDetached { reopened.append(($0, $1)) }
        defer {
            for (_, item) in reopened {
                item.window?.close()
                restarted.close(item)
            }
        }
        let (checkpoint, target) = try #require(reopened.first)
        #expect(reopened.count == 1)
        #expect(checkpoint.tabs.map(\.kind) == [.desktop, .files])
        #expect(checkpoint.tabs.last?.directory == "/generated")
        #expect(checkpoint.selected == files.id)
        #expect(checkpoint.splitLayouts == kept.splits)
        #expect(target.window?.frame == WorkspaceWindows.visibleFrame(for: geometry, screens: NSScreen.screens.map(\.visibleFrame)))
    }

    @Test func recoversWindowGeometryWhenTheOriginalDisplayIsGone() {
        let display = CGRect(x: 0, y: 23, width: 1280, height: 750)
        let lost = CGRect(x: -2300, y: 100, width: 1500, height: 600)
        let restored = WorkspaceWindows.visibleFrame(for: lost, screens: [display])
        #expect(restored == CGRect(x: 0, y: 98, width: 1280, height: 600))
    }

    @Test func routesATabDropToTheFrontWorkspaceWindow() throws {
        let suite = "org.ruwac.workspace-drag-test." + UUID().uuidString
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let windows = WorkspaceWindows(preferences: preferences)
        let source = WorkspaceInventory()
        let target = WorkspaceInventory()
        let (first, _) = testWindow()
        let (second, _) = testWindow()
        defer { first.close(); second.close() }
        let display = try #require(NSScreen.main).visibleFrame
        first.setFrame(CGRect(x: display.minX + 20, y: display.midY - 90, width: 260, height: 180), display: false)
        second.setFrame(CGRect(x: display.midX + 20, y: display.midY - 90, width: 260, height: 180), display: false)
        first.orderFrontRegardless()
        second.orderFrontRegardless()
        windows.attach(source, to: first)
        windows.attach(target, to: second)
        let moved = WorkspaceTab.example
        source.adopt(moved)
        source.selected = moved.id

        windows.finishDrag(.tab(moved.id), from: source, at: CGPoint(x: first.frame.midX, y: first.frame.midY))
        #expect(source.tabs.first === moved)
        windows.finishDrag(.tab(moved.id), from: source, at: CGPoint(x: second.frame.midX, y: second.frame.midY))
        #expect(source.tabs.isEmpty)
        #expect(target.tabs.first === moved)
        #expect(target.selected == moved.id)
    }

    @Test func movesExistingLiveViewsAndTheirSplitBetweenWindows() throws {
        let source = WorkspaceInventory()
        let target = WorkspaceInventory(detached: true)
        let terminal = WorkspaceTab(title: "Terminal", icon: "terminal", content: .missing, session: "test")
        let remote = WorkspaceTab(title: "Desktop", icon: "display", content: .remoteDesktop(.example, autoConnect: false))
        let files = WorkspaceTab(title: "Files", icon: "folder", content: .machine(.example, autoLoad: false))
        for tab in [terminal, remote, files] { source.adopt(tab) }
        source.selected = remote.id
        let layout = WorkspaceLayout.tab(terminal.id).joined(with: .tab(remote.id), along: .sideBySide)
        source.splits = [layout]
        let originalWorker = try #require(remote.state.desktop)

        source.move(layout, to: target)
        #expect(source.tabs.map(\.id) == [files.id])
        #expect(source.selected == files.id)
        #expect(source.splits.isEmpty)
        #expect(target.splits == [layout])
        #expect(target.selected == remote.id)
        #expect(target.tabs[0] === terminal)
        #expect(terminal.saved.session == "test")
        #expect(target.tabs[1].state.desktop === originalWorker)

        target.move(.tab(remote.id), to: source)
        #expect(target.tabs.map(\.id) == [terminal.id])
        #expect(target.splits.isEmpty)
        #expect(source.selected == remote.id)
        #expect(source.tabs.last === remote)
        #expect(remote.owner == source.id)
        #expect(files.state.transfers === source.tabs.first?.state.transfers)
    }

    @Test func reparentsAnAttachedTerminalWithoutRestartingItsProcess() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let receipt = folder.appending(path: "process")
        let launch = TerminalLaunch(executable: "/bin/sh", arguments: [
            "-c", #"printf '%s\n' "$$" >> "$1"; exec /bin/sleep 30"#,
            "test-terminal", receipt.path,
        ])
        let terminal = WorkspaceTab(title: "Generated Terminal", icon: "terminal", content: .terminal(launch))
        let source = WorkspaceInventory()
        let target = WorkspaceInventory(detached: true)
        source.adopt(terminal)
        source.selected = terminal.id
        let (first, firstMount) = testWindow()
        let (second, secondMount) = testWindow()
        defer { first.close(); second.close() }

        firstMount.mount(terminal, owner: source.id, active: true)
        let process = try await waitUntil { () -> pid_t? in
            guard let contents = try? String(contentsOf: receipt, encoding: .utf8) else { return nil }
            return pid_t(contents.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        defer { _ = kill(process, SIGTERM) }
        source.move(.tab(terminal.id), to: target)
        secondMount.mount(terminal, owner: target.id, active: true)
        firstMount.unmount()
        first.close()
        try await Task.sleep(for: .milliseconds(200))

        #expect(terminal.hostingView.superview === secondMount)
        #expect(terminal.hostingView.window === second)
        #expect(kill(process, 0) == 0)
        let launches = try String(contentsOf: receipt, encoding: .utf8).split(whereSeparator: \.isNewline)
        #expect(launches == [Substring(String(process))])
    }

    @Test func additiveOpenPreservesAPartialSplitUntilExplicitRestore() throws {
        let windows = WorkspaceWindows()
        let owner = WorkspaceInventory()
        let terminal = WorkspaceTab(title: "Existing session", icon: "terminal", content: .missing,
                                    session: "session_" + String(repeating: "a", count: 32))
        let extras = [WorkspaceTab(title: "First extra", icon: "folder", content: .missing),
                      WorkspaceTab(title: "Second extra", icon: "folder", content: .missing)]
        for view in [terminal] + extras { owner.adopt(view) }
        let splitID = UUID()
        let extraSplit = WorkspaceLayout.tab(extras[0].id).joined(with: .tab(extras[1].id), along: .stacked)
        let oldLayout = WorkspaceLayout.split(id: splitID, axis: .sideBySide, fraction: 0.4,
                                              first: .tab(terminal.id), second: extraSplit)
        owner.splits = [oldLayout]
        owner.selected = extras[0].id
        let alias = SavedWorkspace.Tab(kind: .localSession, title: "Saved session", session: terminal.state.session)
        let files = SavedWorkspace.Tab(kind: .files, title: "Saved files", machine: Machine.example.id)
        let newLayout = WorkspaceLayout.split(id: splitID, axis: .sideBySide, fraction: 0.6,
                                              first: .tab(alias.id), second: .tab(files.id))
        let saved = SavedWorkspace(name: "Generated restore", tabs: [alias, files], selected: files.id, splitLayouts: [newLayout])

        #expect(throws: SavedWorkspace.OpenError.incompleteTab) {
            try windows.applySaved(saved, to: owner, machines: [], restore: false)
        }
        #expect(owner.rootLayouts == [oldLayout])
        #expect(owner.selected == extras[0].id)

        let report = try windows.applySaved(saved, to: owner, machines: [], restore: true)
        #expect(report.aliases == [alias.id: terminal.id])
        #expect(report.opened == [splitID] && report.additionalViews == 2)
        #expect(owner.rootLayouts.count == 2)
        #expect(owner.rootLayouts.first { $0.tabIdentity == splitID }?.tabIDs == [terminal.id, files.id])
        #expect(owner.rootLayouts.first { $0.tabIdentity != splitID }?.tabIDs == extras.map(\.id))
        #expect(owner.selected == files.id)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_DYNAMIC_RDP_FIXTURE"] != nil))
    func startsDynamicRemoteDesktopAtItsAllocatedViewport() async throws {
        for (portIndex, mounting) in ["ordered", "layout", "key"].enumerated() {
            try await observeDynamicViewport(mounting: mounting, portIndex: portIndex)
        }
    }

    private func observeDynamicViewport(mounting: String, portIndex: Int) async throws {
        let env = ProcessInfo.processInfo.environment
        let fixture = URL(filePath: try #require(env["RUWAC_DYNAMIC_RDP_FIXTURE"]))
        let ports = try JSONDecoder().decode(RDPFixturePorts.self, from: Data(contentsOf: fixture))
        try #require(ports.ports.indices.contains(portIndex))
        let port = ports.ports[portIndex]
        let preferences = URL(filePath: try #require(env["RUWAC_WINDOW_FIXTURE_PLIST"]))
        let values = try PropertyListDecoder().decode([String: Data].self, from: Data(contentsOf: preferences))
        let data = try #require(values["mac-machines-v1"])
        var machine = try #require(JSONDecoder().decode([Machine].self, from: data).first)
        var profile = machine.profile
        let priorPort = try #require(profile.rdp.port)
        let trust = try #require(profile.rdp.trust)
        profile.rdp.port = port
        profile.rdp.trust = trust.replacingOccurrences(of: "@\(priorPort):", with: "@\(port):")
        profile.rdp.display = .dynamic
        machine.details = profile
        machine.groupCredentials = GroupCredentialRouting(sshAccount: nil,
            rdpSource: .init(id: machine.id, settings: profile.rdp), sshIssue: nil, rdpIssue: nil)

        func canvas(in view: NSView) -> RDPImageView? {
            if let canvas = view as? RDPImageView { return canvas }
            return view.subviews.lazy.compactMap { canvas(in: $0) }.first
        }

        let worker = RDPWorker()
        var credentialReads = 0
        var events: [String] = []
        let workspace = RemoteDesktopWorkspace(machine: machine, active: false, worker: worker, readServicePassword: { _, _ in
            credentialReads += 1
            return "generated-local-only"
        }, traceStartup: { event in
            if events.count < 24 { events.append(event) }
        }) { _ in
            Issue.record("The fixture certificate should already be pinned.")
        }
        let bounds = NSRect(x: 0, y: 0, width: 802, height: 544)
        let window = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let hosting = NSHostingView(rootView: workspace)
        if mounting != "ordered" { hosting.frame = bounds }
        window.contentView = hosting
        window.setContentSize(bounds.size)
        if mounting == "key" { window.makeKeyAndOrderFront(nil) }
        else { window.orderFront(nil) }
        if mounting != "ordered" { hosting.layoutSubtreeIfNeeded() }
        defer { worker.close(); window.close() }

        func startupValue<T>(_ stage: String, _ read: () -> T?) async -> T? {
            do {
                return try await waitUntil(read)
            } catch {
                let phases = ["ready", "connecting", "connected", "reconnecting", "display_change", "disconnected", "error"]
                let phase = phases.contains(worker.phase) ? worker.phase : "other"
                let certificateOffered = worker.certificate != nil
                let mountedSize = RDPViewportSize(hosting.bounds.size)
                let width = mountedSize?.width ?? 0
                let height = mountedSize?.height ?? 0
                let state = [
                    "Hosting size \(width) × \(height).",
                    "Credential reads \(credentialReads). Attempted \(worker.attemptedConnection).",
                    "Phase \(phase). Certificate offered \(certificateOffered). Decoded updates \(worker.decodedUpdates).",
                ].joined(separator: " ")
                let trace = events.joined(separator: " | ")
                Issue.record("RDPLifecycle \(mounting) failed awaiting \(stage). \(state) Trace [\(trace)]")
                return nil
            }
        }

        guard let image = await startupValue("the first decoded frame", { worker.frame }),
              let allocated = await startupValue("the mounted canvas", {
                  canvas(in: hosting).flatMap { RDPViewportSize($0.bounds.size) }
              }) else { return }
        #expect(credentialReads == 1)
        #expect(allocated.width != 1_280)
        #expect(image.width == allocated.width)
        #expect(image.height == allocated.height)
        let trace = events.joined(separator: " | ")
        print("RDPLifecycle \(mounting) observed frame \(image.width)x\(image.height) with \(credentialReads) credential read(s). Trace [\(trace)]")
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"] != nil))
    func opensSavedLayoutWithTheSameAuthenticatedRDPAndFilesViews() async throws {
        let env = ProcessInfo.processInfo.environment
        let fixturePath = try #require(env["RUWAC_WINDOW_FIXTURE_PLIST"])
        let markerPath = try #require(env["RUWAC_WINDOW_FIXTURE_ACCEPTED"])
        let bytes = try Data(contentsOf: URL(filePath: fixturePath))
        let preferences = try PropertyListDecoder().decode([String: Data].self, from: bytes)
        let data = try #require(preferences["mac-machines-v1"])
        let machine = try #require(JSONDecoder().decode([Machine].self, from: data).first)

        let suite = "org.ruwac.saved-connection-test." + UUID().uuidString
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let windows = WorkspaceWindows(preferences: defaults)
        let source = WorkspaceInventory()
        let desktop = WorkspaceTab(title: "Generated Desktop", icon: "display",
                                   content: .remoteDesktop(machine, autoConnect: false))
        let files = WorkspaceTab(title: "Generated Files", icon: "folder",
                                 content: .files(machine, autoConnect: false))
        files.state.filesOpened = true
        source.adopt(desktop)
        source.adopt(files)
        source.selected = desktop.id
        let layout = WorkspaceLayout.tab(desktop.id).joined(with: .tab(files.id), along: .sideBySide)
        source.splits = [layout]
        let (first, firstMount) = testWindow()
        windows.attach(source, to: first)
        defer { for owner in windows.inventories { owner.window?.close(); owner.closeConnections() } }

        let originalFiles = files.hostingView
        let originalDesktop = desktop.hostingView
        let worker = try #require(desktop.state.desktop)
        firstMount.mount(desktop, owner: source.id, active: true)
        try worker.start(settings: machine.profile.rdp, password: "generated-local-only")
        _ = try await waitUntil { worker.frame }
        _ = try await waitUntil { files.state.fileDirectory ?? (try? String(contentsOfFile: markerPath, encoding: .utf8)) }
        let before = try Data(contentsOf: URL(filePath: markerPath))

        let folder = try await FileTransfers.listDirectory("~", on: machine)
        #expect(folder.entries.contains { $0.name == "window-move-marker.txt" })
        firstMount.mount(files, owner: source.id, active: true)
        _ = try await waitUntil { files.state.fileDirectory }
        let checkpoint = try #require(source.checkpoint)
        let target = try windows.openSavedInNewWindow(checkpoint, machines: [machine])
        _ = try await waitUntil { files.mountedHost?.window === target.window ? true : nil }
        #expect(files.hostingView === originalFiles)
        #expect(files.state.filesOpened)
        #expect(files.state.fileDirectory == folder.path)
        first.close()
        try await Task.sleep(for: .milliseconds(200))

        #expect(desktop.hostingView === originalDesktop)
        #expect(desktop.mountedHost?.window === target.window)
        #expect(worker.isRunning && worker.frame != nil)
        #expect(try Data(contentsOf: URL(filePath: markerPath)) == before)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_ACCEPTED"] != nil))
    func replacesJustThePreviousGNOMEConnectionAcrossWindowsAndCancelsSupersededStarts() async throws {
        let env = ProcessInfo.processInfo.environment
        let fixturePath = try #require(env["RUWAC_WINDOW_FIXTURE_PLIST"])
        let markerPath = try #require(env["RUWAC_WINDOW_FIXTURE_ACCEPTED"])
        let fixture = URL(filePath: markerPath).deletingLastPathComponent()
        let settingsPath = fixture.appending(path: "server-ready.json")
        let server = try JSONDecoder().decode(RDPFixturePorts.self, from: Data(contentsOf: settingsPath))
        let port = try #require(server.ports.dropFirst(2).first)
        let accepted = fixture.appending(path: "accepted-marker-2.json")
        let preferences = try PropertyListDecoder().decode([String: Data].self, from: Data(contentsOf: URL(filePath: fixturePath)))
        let saved = try #require(preferences["mac-machines-v1"])
        let machine = try #require(JSONDecoder().decode([Machine].self, from: saved).first)

        var login = machine.profile.rdp
        let trust = try #require(login.trust)
        let previousPort = try #require(login.port)
        login.port = port
        login.trust = trust.replacingOccurrences(of: "@\(previousPort):", with: "@\(port):")
        login.reconnect = false
        login.server = .gnomeRemoteLogin
        var sharing = login
        sharing.server = .gnomeDesktopSharing
        var standard = login
        standard.server = .standard

        let windows = WorkspaceWindows()
        let (firstWindow, _) = testWindow()
        let (secondWindow, _) = testWindow()
        let firstInventory = WorkspaceInventory()
        let secondInventory = WorkspaceInventory()
        let first = WorkspaceTab(title: "First RDP", icon: "display", content: .remoteDesktop(machine, autoConnect: false))
        let competing = WorkspaceTab(title: "Competing RDP", icon: "display", content: .remoteDesktop(machine, autoConnect: false))
        let latest = WorkspaceTab(title: "Latest RDP", icon: "display", content: .remoteDesktop(machine, autoConnect: false))
        firstInventory.adopt(first)
        secondInventory.adopt(competing)
        secondInventory.adopt(latest)
        windows.attach(firstInventory, to: firstWindow)
        windows.attach(secondInventory, to: secondWindow)
        defer {
            windows.close(firstInventory)
            windows.close(secondInventory)
            firstWindow.close()
            secondWindow.close()
        }

        let original = try #require(first.state.desktop)
        let queued = try #require(competing.state.desktop)
        let winner = try #require(latest.state.desktop)
        let password = "generated-local-only"
        try original.start(settings: login, password: password)
        _ = try await waitUntil { original.frame }
        let firstReceipt = try Data(contentsOf: accepted)

        #expect(throws: DesktopError.self) { try queued.start(settings: sharing, password: "") }
        #expect(original.isRunning && original.frame != nil)
        try queued.start(settings: sharing, password: password)
        #expect(original.phase == "ready" && original.frame == nil && original.message.contains("replaced"))
        #expect(queued.phase == "connecting" && queued.message.contains("previous GNOME"))
        try winner.start(settings: login, password: password)
        #expect(queued.phase == "ready" && queued.message.contains("replaced"))
        #expect(winner.phase == "connecting" && winner.message.contains("previous GNOME"))
        try await Task.sleep(for: .milliseconds(300))
        #expect(try Data(contentsOf: accepted) == firstReceipt)
        _ = try await waitUntil { winner.frame }
        #expect(queued.frame == nil)
        let secondReceipt = try Data(contentsOf: accepted)
        #expect(secondReceipt != firstReceipt)

        try queued.start(settings: sharing, password: password)
        #expect(winner.phase == "ready" && queued.isRunning)
        queued.close()
        try await Task.sleep(for: .milliseconds(1_650))
        #expect(try Data(contentsOf: accepted) == secondReceipt)

        try original.start(settings: standard, password: password)
        _ = try await waitUntil { original.frame }
        try winner.start(settings: standard, password: password)
        #expect(original.phase == "connected" && original.frame != nil)
        #expect(winner.isRunning && !winner.message.contains("previous GNOME"))
        original.close()
        _ = try await waitUntil { winner.frame }
    }

    @Test func movesASizingControllerWithoutChangingItsAttachedClient() async throws {
        let directory = URL(filePath: "/private/tmp").appending(path: "rwsize-" + UUID().uuidString.prefix(12))
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let engine = LocalEngine(binary: Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac").path,
                                 runtime: directory, stateFile: directory.appending(path: "history.json"))
        let server = engine.launch(["serve"])
        let daemon = Process()
        daemon.executableURL = URL(filePath: server.executable)
        daemon.arguments = server.arguments
        daemon.standardOutput = FileHandle.nullDevice
        daemon.standardError = FileHandle.nullDevice
        try daemon.run()
        defer { if daemon.isRunning { daemon.terminate() }; daemon.waitUntilExit() }
        _ = try await waitUntil { FileManager.default.fileExists(atPath: engine.socket) ? true : nil }

        let id = try await engine.client.createSession(named: "Shared fixture", on: .local,
                                                       arguments: ["/bin/sh", "-c", "printf 'movable live terminal\\n'; exec /bin/sleep 90"],
                                                       sizePolicy: .controllerOwned)
        let sessions = try await engine.client.sessions(on: .local)
        let session = try #require(sessions.first { $0.sessionID == id })
        let routes = try await engine.client.panes(in: session, on: .local)
        let route = try #require(routes.first)
        struct ProcessIdentity: Decodable, Equatable {
            let session: String
            let window: String
            let pane: String
            let pid: Int
            let paneEnded: Bool

            enum CodingKeys: String, CodingKey {
                case session, window, pane, pid
                case paneEnded = "pane_ended"
            }
        }
        func currentProcess() async throws -> ProcessIdentity {
            try await engine.client.request("job.query", params: ["pane": route.pane.id], on: .local, socket: engine.socket)
        }
        let originalProcess = try await currentProcess()
        #expect(originalProcess.session == id && originalProcess.window == route.window.id)
        #expect(originalProcess.pane == route.pane.id && originalProcess.pid > 1 && !originalProcess.paneEnded)
        let arguments = try engine.client.terminalArguments(for: route, on: .local)
        let attach = engine.launch(arguments, sizingControl: true)
        let launch = TerminalLaunch(executable: attach.executable, arguments: [
            #"RUWAC_SHORTCUTS={"prefix":"Ctrl+A"}"#, "RUWAC_KEYMAP={}",
        ] + attach.arguments)

        let source = WorkspaceInventory()
        let destination = WorkspaceInventory()
        let (first, firstMount) = testWindow()
        let (second, secondMount) = testWindow()
        let (third, _) = testWindow()
        let thirdMount = TerminalMount(frame: .zero)
        third.contentView = thirdMount
        first.setContentSize(NSSize(width: 560, height: 385))
        second.setContentSize(NSSize(width: 510, height: 350))
        third.setContentSize(NSSize(width: 435, height: 295))
        let controller = WorkspaceTab(title: "Controller", icon: "terminal", content: .terminal(launch),
                                      session: id, sessionSocket: engine.socket)
        source.adopt(controller)
        let menu = TerminalSizingControl()
        let viewing = TerminalSurface(launch: launch, sizingControl: menu)
        defer {
            for inventory in [source, destination] { inventory.closeConnections() }
            thirdMount.detach()
            first.close()
            second.close()
            third.close()
        }
        firstMount.mount(controller, owner: source.id, active: true)
        thirdMount.attach(viewing, owned: true)
        let controlling = controller.state.terminal(for: launch)
        func screen(_ terminal: TerminalSurface) -> String {
            String(decoding: terminal.view.getTerminal().getBufferAsData(), as: UTF8.self)
        }
        func type(_ text: String, into terminal: TerminalSurface) {
            terminal.view.send(data: Array(text.utf8)[...])
        }
        func send(_ command: String, to terminal: TerminalSurface) {
            type("\u{1}:" + command + "\r", into: terminal)
        }
        func waitForConfirmation(_ label: String) async throws {
            _ = try await waitUntil { screen(viewing).contains(label) ? true : nil }
        }
        func waitForViewer() async throws {
            _ = try await waitUntil { screen(viewing).contains("Viewer") ? true : nil }
        }

        _ = try await waitUntil { [controlling, viewing].allSatisfy { screen($0).contains("Viewer") } ? true : nil }
        let untouched = try await engine.client.sizingStatus(for: session, on: .local)
        #expect(!untouched.controllerPresent)
        #expect(menu.isReady)
        let firstCols = controlling.view.getTerminal().cols
        send("size claim", to: controlling)
        let claimed = try await waitForGrid(in: session, engine: engine) {
            $0.controllerPresent && $0.cols == firstCols
        }
        _ = try await waitUntil { screen(controlling).contains("Controller") ? true : nil }

        let previousViewerCols = viewing.view.getTerminal().cols
        third.setContentSize(NSSize(width: 680, height: 360))
        _ = try await waitUntil { viewing.view.getTerminal().cols != previousViewerCols ? true : nil }
        try await Task.sleep(for: .milliseconds(180))
        #expect(try await engine.client.sizingStatus(for: session, on: .local) == claimed)

        #expect(source.move(.tab(controller.id), to: destination))
        secondMount.mount(controller, owner: destination.id, active: true)
        firstMount.unmount()
        first.close()
        _ = try await waitUntil { controlling.view.window === second && controlling.view.getTerminal().cols != firstCols ? true : nil }
        let newCols = controlling.view.getTerminal().cols
        let moved = try await waitForGrid(in: session, engine: engine) { $0.controllerPresent && $0.cols == newCols }
        #expect(controller.state.terminal(for: launch) === controlling)
        #expect(try await currentProcess() == originalProcess)

        send("size takeover", to: viewing)
        try await waitForConfirmation("Replace the sizing controller")
        type("\r", into: viewing)
        try await waitForViewer()
        #expect(try await engine.client.sizingStatus(for: session, on: .local) == moved)

        menu.open()
        try await waitForConfirmation("Replace the sizing controller")
        send("size release", to: controlling)
        _ = try await waitForGrid(in: session, engine: engine) { !$0.controllerPresent && $0.cols == newCols }
        send("size claim", to: controlling)
        _ = try await waitForGrid(in: session, engine: engine) { $0.controllerPresent && $0.cols == newCols }
        type("y", into: viewing)
        try await waitForViewer()
        #expect(try await engine.client.sizingStatus(for: session, on: .local) == moved)

        let takeoverCols = viewing.view.getTerminal().cols
        menu.open()
        try await waitForConfirmation("Replace the sizing controller")
        type("y", into: viewing)
        _ = try await waitForGrid(in: session, engine: engine) { $0.controllerPresent && $0.cols == takeoverCols }
        _ = try await waitUntil { screen(controlling).contains("Viewer") && screen(viewing).contains("Controller") ? true : nil }
        menu.open()
        try await waitForConfirmation("Release sizing control")
        type("y", into: viewing)
        _ = try await waitForGrid(in: session, engine: engine) { !$0.controllerPresent && $0.cols == takeoverCols }

        send("size claim", to: controlling)
        _ = try await waitForGrid(in: session, engine: engine) { $0.controllerPresent && $0.cols == newCols }
        let checkpoint = try #require(destination.checkpoint)
        let saved = try JSONDecoder().decode(SavedWorkspace.self, from: JSONEncoder().encode(checkpoint))
        controlling.close()
        _ = try await waitForGrid(in: session, engine: engine) { !$0.controllerPresent && $0.cols == newCols }

        secondMount.unmount()
        let reopened = WorkspaceInventory()
        defer { reopened.closeConnections() }
        reopened.apply(saved, machines: [], localEngine: engine)
        let restored = try #require(reopened.tabs.first)
        #expect(restored.state.session == id && restored.state.sessionSocket == engine.socket)
        secondMount.mount(restored, owner: reopened.id, active: true)
        guard case .terminal(let savedLaunch) = restored.content else { throw DesktopError.invalidReply }
        restored.state.reopenSavedTerminal(savedLaunch)
        let restoredLaunch = try await waitUntil { restored.state.daemonLaunch }
        let restoredSurface = restored.state.terminal(for: restoredLaunch)
        _ = try await waitUntil { screen(restoredSurface).contains("movable live terminal") ? true : nil }
        #expect(try await currentProcess() == originalProcess)
        let after = try await engine.client.panes(in: session, on: .local)
        #expect(after.map(\.pane.id) == [originalProcess.pane])
    }

    private func waitForGrid(in session: DesktopSession, engine: LocalEngine,
                             _ ready: (TerminalSizingStatus) -> Bool) async throws -> TerminalSizingStatus {
        let deadline = ContinuousClock.now + .seconds(5)
        repeat {
            let current = try await engine.client.sizingStatus(for: session, on: .local)
            if ready(current) { return current }
            try await Task.sleep(for: .milliseconds(75))
        } while ContinuousClock.now < deadline
        throw DesktopError.timeout
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_OLDER_ENGINE"] != nil))
    func routesNewMacTerminalsAroundALiveOlderEngineAndRestoresTheExactSocket() async throws {
        let previous = try #require(ProcessInfo.processInfo.environment["RUWAC_OLDER_ENGINE"])
        try await verifyEngineRouting(previousBinary: previous, previousHasMacRevision: false)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_PREVIOUS_PORT_ENGINE"] != nil))
    func givesNewTerminalsTheUpdatedMacRevisionWhilePreservingExistingWork() async throws {
        let previous = try #require(ProcessInfo.processInfo.environment["RUWAC_PREVIOUS_PORT_ENGINE"])
        try await verifyEngineRouting(previousBinary: previous, previousHasMacRevision: true)
    }

    private func verifyEngineRouting(previousBinary: String, previousHasMacRevision: Bool) async throws {
        let directory = URL(filePath: "/private/tmp").appending(path: "rwroute-" + UUID().uuidString.prefix(12))
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let binary = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac").path
        let history = directory.appending(path: "history.json")
        let previous = LocalEngine(binary: previousBinary, runtime: directory, stateFile: history)
        let installed = LocalEngine(binary: binary, runtime: directory, stateFile: history)
        let launch = previous.launch(["serve"])
        let oldDaemon = Process()
        oldDaemon.executableURL = URL(filePath: launch.executable)
        oldDaemon.arguments = launch.arguments
        oldDaemon.standardOutput = FileHandle.nullDevice
        oldDaemon.standardError = FileHandle.nullDevice
        try oldDaemon.run()
        defer { if oldDaemon.isRunning { oldDaemon.terminate() }; oldDaemon.waitUntilExit() }

        struct Health: Decodable { let pid: Int32 }
        func health(_ socket: String) async throws -> Health {
            try await installed.client.request("health", params: [:], on: .local, socket: socket)
        }
        struct Checkpoint: Decodable { let checkpointed: Bool }
        let initialSocket = installed.socket
        _ = try await waitUntil { FileManager.default.fileExists(atPath: initialSocket) ? true : nil }
        let original = try await previous.client.createSession(named: "Original fixture", on: .local,
            arguments: ["/bin/sh", "-c", "printf 'old engine retained\\n'; exec /bin/sleep 45"])
        let originalPID = try await health(initialSocket).pid
        struct EngineVersion: Decodable {
            let package: String
            let macPortRevision: Int?
            enum CodingKeys: String, CodingKey { case package; case macPortRevision = "mac_port_revision" }
        }
        let before: EngineVersion = try await previous.client.request("version", params: [:], on: .local)
        let oldRouteFile = directory.appending(path: "route.json")
        let oldRouteBytes = try JSONSerialization.data(withJSONObject: ["version": 1, "socket": initialSocket, "engine": before.package])
        try oldRouteBytes.write(to: oldRouteFile)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: oldRouteFile.path)

        struct Job: Decodable { let pid: Int }
        let originalSession = DesktopSession(sessionID: original, name: "Original fixture", engine: nil,
                                             socket: initialSocket, sizePolicy: nil)
        let originalPane = try #require(try await previous.client.panes(in: originalSession, on: .local).first?.pane.id)
        func originalJob() async throws -> Job {
            try await previous.client.request("job.query", params: ["pane": originalPane], on: .local)
        }
        let childPID = try await originalJob().pid
        let command = TerminalLaunch(executable: "/bin/sh", arguments: [
            "-c", "printf 'new engine terminal\\n'; exec /bin/sleep 45",
        ])
        defer {
            let entries = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
            for endpoint in entries where LocalEngine.isEngineEndpoint(endpoint) {
                let stop = installed.launch(["rpc", "daemon.stop", "--params", "{}"],
                                            socket: directory.appending(path: endpoint).path)
                let cleanup = Process()
                cleanup.executableURL = URL(filePath: stop.executable)
                cleanup.arguments = stop.arguments
                cleanup.standardOutput = FileHandle.nullDevice
                cleanup.standardError = FileHandle.nullDevice
                if (try? cleanup.run()) != nil { cleanup.waitUntilExit() }
            }
        }
        let created = try await installed.create(name: "New fixture", command: command)
        #expect(created.socket != initialSocket)
        #expect(try await health(initialSocket).pid == originalPID)
        #expect(try await health(created.socket).pid != originalPID)
        #expect(try await originalJob().pid == childPID)
        let after: EngineVersion = try await installed.client.request("version", params: [:], on: .local, socket: created.socket)
        let revision = try #require(after.macPortRevision)
        #expect(after.package == Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String)
        #expect((before.macPortRevision != nil) == previousHasMacRevision)
        let oldCore = before.package.split(separator: ".").compactMap { Int($0) }
        let newCore = after.package.split(separator: ".").compactMap { Int($0) }
        try #require(oldCore.count == 3 && newCore.count == 3)
        let oldVersion = oldCore + [before.macPortRevision ?? 0]
        let newVersion = newCore + [revision]
        #expect(oldVersion.lexicographicallyPrecedes(newVersion))
        #expect(URL(filePath: created.socket).lastPathComponent == "engine-\(after.package)m\(revision).sock")
        #expect(try Data(contentsOf: oldRouteFile) == oldRouteBytes)

        let sessions = try await installed.client.sessions(on: .local)
        let oldSession = try #require(sessions.first { $0.sessionID == original })
        let newSession = try #require(sessions.first { $0.sessionID == created.session })
        #expect(oldSession.socket == initialSocket && newSession.socket == created.socket)
        #expect(oldSession.engine != newSession.engine)
        #expect(newSession.engine == "\(after.package)m\(revision)")
        let oldPanes = try await installed.client.panes(in: oldSession, on: .local)
        let oldRoute = try #require(oldPanes.first)
        #expect(try await installed.client.capture(oldRoute, on: .local).text.contains("old engine retained"))
        let legacy = SavedWorkspace.Tab(kind: .localSession, title: "Legacy layout", session: original)
        let restoredLegacy = WorkspaceInventory()
        restoredLegacy.apply(SavedWorkspace(name: "Legacy", tabs: [legacy], selected: legacy.id),
                             machines: [], localEngine: installed)
        #expect(restoredLegacy.tabs.first?.state.sessionSocket == initialSocket)

        let tab = WorkspaceTab(title: "New fixture", icon: "terminal", content: .terminal(created.launch),
                               session: created.session, sessionSocket: created.socket)
        let source = WorkspaceInventory()
        source.adopt(tab)
        source.selected = tab.id
        let checkpoint = try #require(source.checkpoint)
        let encoded = try JSONEncoder().encode(checkpoint)
        let saved = try JSONDecoder().decode(SavedWorkspace.self, from: encoded)
        #expect(saved.tabs.first?.engineEndpoint == URL(filePath: created.socket).lastPathComponent)
        let target = WorkspaceInventory()
        target.apply(saved, machines: [], localEngine: installed)
        let reopened = try #require(target.tabs.first)
        #expect(reopened.state.sessionSocket == created.socket)
        #expect(reopened.state.draftDestination?.session.socket == created.socket)
        let (window, mount) = testWindow()
        defer { target.closeConnections(); window.close() }
        mount.mount(reopened, owner: target.id, active: true)
        guard case .terminal(let restoredLaunch) = reopened.content else { throw DesktopError.invalidReply }
        let surface = reopened.state.terminal(for: restoredLaunch)
        _ = try await waitUntil {
            let screen = surface.view.getTerminal().getBufferAsData()
            return String(decoding: screen, as: UTF8.self).contains("new engine terminal") ? true : nil
        }

        let desktop = try WorkspaceSocket(directory: directory) { _, _ in nil }
        defer { withExtendedLifetime(desktop) {} }
        struct Closed: Decodable { let closed: String }
        let closed: Closed = try await installed.client.request("pane.close", params: ["pane": oldRoute.pane.id],
                                                               on: .local, socket: initialSocket)
        #expect(closed.closed == oldRoute.pane.id)
        let later = try await installed.createSession(named: "Second fixture", arguments: ["/bin/sleep", "30"],
                                                     sizePolicy: .controllerOwned)
        #expect(later.socket == created.socket)
        #expect(try await health(initialSocket).pid == originalPID)

        let receipt: Checkpoint = try await installed.client.request("daemon.checkpoint", params: [:], on: .local,
                                                                    socket: created.socket)
        #expect(receipt.checkpointed)
        let histories = directory.appending(path: "engines")
        _ = try await waitUntil {
            (try? FileManager.default.contentsOfDirectory(atPath: histories.path))?.contains { $0.hasSuffix(".json") } == true
                ? true : nil
        }
        #expect(throws: DesktopError.invalidTarget) { try installed.socket(for: "../control.sock") }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_FEDORA_GNOME_RDP_FIXTURE"] != nil))
    func movesLiveFedoraGNOMEDesktopAndReceivesAnotherFrame() async throws {
        let filename = try #require(ProcessInfo.processInfo.environment["RUWAC_FEDORA_GNOME_RDP_FIXTURE"])
        let descriptor = try JSONDecoder().decode(FedoraGNOMEFixture.self, from: Data(contentsOf: URL(filePath: filename)))
        try #require((1024...65535).contains(descriptor.port))
        try #require(Machine.syntax(descriptor.certificateSHA256, #"\A[0-9a-f]{64}\z"#))
        let credentials = try String(contentsOf: URL(filePath: descriptor.passwordFile), encoding: .utf8)
        let password = credentials.trimmingCharacters(in: .newlines)
        let pin = "pin-sha256:\(descriptor.certificateSHA256)@\(descriptor.port):127.0.0.1"
        var settings = RDPPreferences(host: "127.0.0.1", port: descriptor.port, username: "fixture",
                                      display: .fit, reconnect: false, server: .gnomeDesktopSharing)
        let machine = Machine(name: "Generated Fedora GNOME", details: MachineDetails(connection: .remoteDesktop, rdp: settings))
        let tab = WorkspaceTab(title: "Generated Fedora GNOME", icon: "display", content: .remoteDesktop(machine, autoConnect: false))
        let worker = try #require(tab.state.desktop)
        defer { worker.close() }
        let source = WorkspaceInventory()
        let target = WorkspaceInventory(detached: true)
        source.adopt(tab)
        source.selected = tab.id
        let (first, firstMount) = testWindow()
        let (second, secondMount) = testWindow()
        defer { first.close(); second.close() }
        firstMount.mount(tab, owner: source.id, active: true)
        let originalView = tab.hostingView

        try worker.start(settings: settings, password: password, width: 960, height: 720)
        let review = try await waitUntil { worker.certificate }
        #expect(review.token == pin)
        #expect(worker.frame == nil)
        settings.trust = pin
        try worker.start(settings: settings, password: password, width: 960, height: 720)
        let initial = try await waitUntil { worker.phase == "connected" ? worker.frame : nil }
        #expect(initial.width == 960 && initial.height == 720)
        let generation = worker.transportGeneration
        let updates = worker.decodedUpdates

        try #require(source.move(.tab(tab.id), to: target))
        secondMount.mount(tab, owner: target.id, active: true)
        firstMount.unmount()
        first.close()
        #expect(tab.hostingView === originalView)
        #expect(originalView.window === second)
        #expect(worker.isRunning && worker.transportGeneration == generation)
        worker.send(["kind": "resize", "width": 800, "height": 600, "scale": 100])
        let resized = try await waitUntil { () -> CGImage? in
            guard worker.phase == "connected", let frame = worker.frame,
                  frame.width == 800, frame.height == 600 else { return nil }
            return frame
        }
        #expect(resized.width == 800 && resized.height == 600)
        #expect(worker.decodedUpdates > updates)
        #expect(tab.hostingView.window === second && tab.state.desktop === worker)
    }

    private struct FedoraGNOMEFixture: Decodable {
        let port: Int
        let certificateSHA256: String
        let passwordFile: String
    }

    private struct RDPFixturePorts: Decodable { let ports: [Int] }

    private func testWindow() -> (NSWindow, WorkspacePaneMount) {
        let bounds = NSRect(x: 0, y: 0, width: 600, height: 400)
        let window = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let mount = WorkspacePaneMount(frame: bounds)
        window.contentView = mount
        return (window, mount)
    }

    private func waitUntil<T>(_ read: () -> T?) async throws -> T {
        let limit = ContinuousClock.now + .seconds(6)
        repeat {
            if let value = read() { return value }
            try await Task.sleep(for: .milliseconds(30))
        } while ContinuousClock.now < limit
        throw POSIXError(.ETIMEDOUT)
    }
}
