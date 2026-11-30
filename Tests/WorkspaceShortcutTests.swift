import AppKit
import SwiftTerm
import Testing
@testable import RUWAC

@MainActor
struct WorkspaceShortcutTests {
    @Test func twoRowsKeepTheExistingWorkspaceOrder() {
        #expect(WorkspaceTabRows.ranges(count: 0, twoRows: true) == [0..<0])
        #expect(WorkspaceTabRows.ranges(count: 1, twoRows: true) == [0..<1])
        #expect(WorkspaceTabRows.ranges(count: 19, twoRows: true) == [0..<10, 10..<19])
        #expect(WorkspaceTabRows.ranges(count: 19, twoRows: false) == [0..<19])
    }

    @Test func routesHostKeysAndDefersRightOptionUntilTheChordIsKnown() throws {
        let (window, shortcut) = windowWithShortcuts()
        defer { shortcut.stop(); window.close() }
        let sink = ModifierReceiver()
        window.contentView?.addSubview(sink)
        try #require(window.makeFirstResponder(sink))
        shortcut.tabCount = 20
        var picks: [Int] = []
        var modes: [Bool] = []
        var hints: [Bool] = []
        var machineOpens = 0
        var agentOpens = 0
        shortcut.selectTab = { picks.append($0) }
        shortcut.modeChanged = { modes.append($0) }
        shortcut.hintsChanged = { hints.append($0) }
        shortcut.openMachines = { machineOpens += 1 }
        shortcut.openAgents = { agentOpens += 1 }

        let left = NSEvent.ModifierFlags(rawValue: NSEvent.ModifierFlags.option.rawValue | WorkspaceShortcutView.leftOptionMask)
        let right = NSEvent.ModifierFlags(rawValue: NSEvent.ModifierFlags.option.rawValue | WorkspaceShortcutView.rightOptionMask)
        func route(_ type: NSEvent.EventType, _ key: UInt16, _ flags: NSEvent.ModifierFlags, _ time: Double,
                   text: String = "", repeatKey: Bool = false) throws -> NSEvent? {
            let event = try keyboard(type, key, flags, time, text: text, repeatKey: repeatKey)
            return shortcut.handle(event)
        }

        _ = try route(.flagsChanged, 58, left, 1)
        #expect(hints.last == true)
        #expect(try route(.keyDown, 18, left, 1.1, text: "1") == nil)
        #expect(try route(.keyDown, 18, left, 1.2, text: "1", repeatKey: true) == nil)
        #expect(try route(.keyUp, 18, left, 1.3, text: "1") == nil)
        #expect(try route(.keyDown, 18, left, 1.7, text: "1") == nil)
        #expect(try route(.keyUp, 18, left, 1.8, text: "1") == nil)
        #expect(picks == [0, 10])
        _ = try route(.flagsChanged, 58, [], 2)
        #expect(hints.last == false)

        #expect(try route(.flagsChanged, 61, right, 3) == nil)
        #expect(try route(.flagsChanged, 61, [], 3.1) == nil)
        #expect(modes == [true] && shortcut.mapsKeys && sink.modifiers.isEmpty)
        #expect(try route(.keyDown, 18, left, 3.2, text: "1") != nil)
        #expect(try route(.keyUp, 18, left, 3.3, text: "1") != nil)
        #expect(try route(.keyDown, 46, left, 3.35, text: "m") == nil)
        #expect(try route(.keyUp, 46, left, 3.4, text: "m") == nil)
        #expect(machineOpens == 1 && picks == [0, 10])

        #expect(try route(.keyDown, 0, left, 3.5, text: "a") == nil)
        #expect(try route(.keyDown, 0, left, 3.6, text: "a", repeatKey: true) == nil)
        #expect(try route(.keyUp, 0, left, 3.7, text: "a") == nil)
        #expect(try route(.keyDown, 0, right, 3.8, text: "a") != nil)
        #expect(try route(.keyUp, 0, right, 3.9, text: "a") != nil)
        #expect(agentOpens == 1)

        #expect(try route(.flagsChanged, 61, right, 4) == nil)
        #expect(try route(.keyDown, 19, right, 4.1, text: "2") != nil)
        #expect(sink.modifiers == [right.rawValue])
        #expect(try route(.keyUp, 19, right, 4.2, text: "2") != nil)
        #expect(try route(.flagsChanged, 61, [], 4.3) != nil)
        #expect(modes == [true])

        #expect(try route(.flagsChanged, 61, right, 5) == nil)
        NotificationCenter.default.post(name: NSWindow.didResignKeyNotification, object: window)
        _ = try route(.flagsChanged, 61, [], 5.1)
        #expect(modes == [true])
        #expect(try route(.flagsChanged, 61, right, 6) == nil)
        #expect(try route(.flagsChanged, 61, [], 6.1) == nil)
        #expect(modes == [true, false])
    }

    @Test func escapeClosesOnlyAnUnpinnedMachinesOverlay() throws {
        let (window, shortcut) = windowWithShortcuts()
        defer { shortcut.stop(); window.close() }
        var sidebar = MachineSidebarPresentation()
        var pinned = false
        shortcut.openMachines = { sidebar.toggle(pinned: pinned) }
        shortcut.dismissMachines = { sidebar.dismissOverlay(pinned: pinned) }
        let left = NSEvent.ModifierFlags(rawValue: NSEvent.ModifierFlags.option.rawValue | WorkspaceShortcutView.leftOptionMask)
        #expect(shortcut.handle(try keyboard(.keyDown, 46, left, 1, text: "m")) == nil)
        #expect(shortcut.handle(try keyboard(.keyUp, 46, left, 1.1, text: "m")) == nil)
        #expect(sidebar.isVisible(pinned: pinned))
        #expect(shortcut.handle(try keyboard(.keyDown, 53, [], 1.2)) == nil)
        #expect(shortcut.handle(try keyboard(.keyUp, 53, [], 1.3)) == nil)
        #expect(!sidebar.isVisible(pinned: pinned))
        #expect(shortcut.handle(try keyboard(.keyDown, 53, [], 1.4)) != nil)
        #expect(shortcut.handle(try keyboard(.keyUp, 53, [], 1.5)) != nil)
        pinned = true
        sidebar.show()
        #expect(shortcut.handle(try keyboard(.keyDown, 53, [], 1.6)) != nil)
        #expect(shortcut.handle(try keyboard(.keyUp, 53, [], 1.7)) != nil)
        #expect(sidebar.isVisible(pinned: pinned))
    }

    @Test func mapKeysPassesMetaAndRightOptionTypesLayoutTextIntoARealPTY() async throws {
        let root = URL(filePath: "/private/tmp").appending(path: "rwmap-" + UUID().uuidString.prefix(12))
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let output = root.appending(path: "keys")
        let script = #"stty raw -echo; printf 'READY'; exec /bin/dd bs=1 count=3 of="$1" 2>/dev/null"#
        let terminal = TerminalSurface(launch: TerminalLaunch(
            executable: "/bin/sh", arguments: ["-c", script, "fixture", output.path]
        ))
        let (window, shortcut) = windowWithShortcuts()
        defer { shortcut.stop(); terminal.close(); window.close() }
        let content = try #require(window.contentView)
        let mount = TerminalMount(frame: content.bounds)
        content.addSubview(mount)
        mount.attach(terminal, owned: false)
        try #require(window.makeFirstResponder(terminal.view))
        try await wait {
            String(decoding: terminal.view.getTerminal().getBufferAsData(), as: UTF8.self).contains("READY")
        }
        shortcut.tabCount = 2
        var picks: [Int] = []
        shortcut.selectTab = { picks.append($0) }
        let left = NSEvent.ModifierFlags(rawValue: NSEvent.ModifierFlags.option.rawValue | WorkspaceShortcutView.leftOptionMask)
        let right = NSEvent.ModifierFlags(rawValue: NSEvent.ModifierFlags.option.rawValue | WorkspaceShortcutView.rightOptionMask)
        let digit = try keyboard(.keyDown, 18, left, 1, text: "1")
        #expect(shortcut.handle(digit) == nil)
        _ = shortcut.handle(try keyboard(.keyUp, 18, left, 1.1, text: "1"))
        #expect(picks == [0])
        shortcut.mapsKeys = true
        let forwarded = try #require(shortcut.handle(digit))
        terminal.view.keyDown(with: forwarded)
        _ = shortcut.handle(try keyboard(.keyUp, 18, left, 1.2, text: "1"))
        let layout = try keyboard(.keyDown, 19, right, 2, text: "@", unmodified: "2")
        #expect(shortcut.handle(layout) == nil)
        try await wait { (try? Data(contentsOf: output).count) == 3 }
        #expect(try Data(contentsOf: output) == Data([0x1b, 0x31, 0x40]))
        #expect(picks == [0])
    }

    private func windowWithShortcuts() -> (NSWindow, WorkspaceShortcutView) {
        let frame = NSRect(x: 0, y: 0, width: 660, height: 340)
        let window = NSWindow(contentRect: frame, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let content = NSView(frame: frame)
        window.contentView = content
        let shortcut = WorkspaceShortcutView(frame: .zero, isWindowActive: { _ in true })
        content.addSubview(shortcut)
        return (window, shortcut)
    }

    private func keyboard(_ type: NSEvent.EventType, _ key: UInt16, _ flags: NSEvent.ModifierFlags, _ time: Double,
                          text: String = "", repeatKey: Bool = false, unmodified: String? = nil) throws -> NSEvent {
        try #require(NSEvent.keyEvent(with: type, location: .zero, modifierFlags: flags, timestamp: time,
                                     windowNumber: 0, context: nil, characters: text,
                                     charactersIgnoringModifiers: unmodified ?? text, isARepeat: repeatKey, keyCode: key))
    }

    private func wait(_ ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(6)
        while !ready() {
            guard ContinuousClock.now < deadline else { throw DesktopError.timeout }
            try await Task.sleep(for: .milliseconds(30))
        }
    }

    private final class ModifierReceiver: NSView {
        override var acceptsFirstResponder: Bool { true }
        var modifiers: [UInt] = []
        override func flagsChanged(with event: NSEvent) { modifiers.append(event.modifierFlags.rawValue) }
    }
}
