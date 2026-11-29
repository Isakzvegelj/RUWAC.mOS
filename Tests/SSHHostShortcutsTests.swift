import AppKit
import Foundation
import Testing
@testable import RUWAC

@MainActor
struct SSHHostShortcutsTests {
    @Test func listsRecentSSHWithoutCountingRDPAndRechecksTheSavedRoute() throws {
        let now = Date(timeIntervalSinceReferenceDate: 8_000)
        func profile(_ name: String, connection: MachineConnection = .ssh, lastSSH: Date? = nil) -> Machine {
            Machine(name: name, host: "\(name).example",
                    details: MachineDetails(connection: connection, lastUsed: now, lastSSHUsed: lastSSH))
        }
        let older = profile("legacy")
        let rdpOnly = profile("desktop", connection: .remoteDesktop)
        let mixed = profile("both", connection: .both)
        let current = profile("recent", connection: .both, lastSSH: now.addingTimeInterval(1))
        var favorite = profile("favorite", lastSSH: now.addingTimeInterval(-1))
        favorite.details?.favorite = true
        let menu = SSHHostShortcuts([older, rdpOnly, mixed, current, .local, .example, favorite])
        #expect(menu.saved.map(\.id) == [favorite.id, mixed.id, older.id, current.id])
        #expect(menu.recent.map(\.id) == [current.id, older.id, favorite.id])
        let many = (0..<12).map { profile("host\($0)", lastSSH: now.addingTimeInterval(Double($0))) }
        #expect(SSHHostShortcuts(many).recent.map(\.id) == Array(many.suffix(8).reversed()).map(\.id))

        var changed = current
        changed.details?.lastUsed = now.addingTimeInterval(20)
        #expect(SSHHostShortcuts.currentConnection(changed, matches: current))
        changed.details?.ssh.startupCommand = "printf changed"
        #expect(!SSHHostShortcuts.currentConnection(changed, matches: current))
        changed = current
        changed.port = 2222
        #expect(!SSHHostShortcuts.currentConnection(changed, matches: current))
    }

    @Test func quickProfileUsesOpenSSHDefaultsAndSharesLibraryUndo() throws {
        let preferenceName = "RUWACQuickSSHFixture.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: preferenceName))
        defer { preferences.removePersistentDomain(forName: preferenceName) }
        let store = MachineLibraryStore(preferences: preferences)
        let terminal = try QuickSSHMachine.profile(host: "  host-alias  ", provider: nil)
        let agent = try QuickSSHMachine.profile(host: "::1", provider: .kimi)
        #expect(terminal.name == "host-alias" && terminal.user.isEmpty && terminal.port == nil)
        #expect(try terminal.sshArguments().suffix(2) == ["--", "host-alias"])
        #expect(agent.profile.agents.enabled == [.kimi])
        #expect(!agent.profile.agents.installMissing && agent.profile.agents.updateRemoteRUWAC == nil)
        for invalid in ["", "-oControlPath=none", "user@fixture.example", "two hosts", "fixture.example:22"] {
            #expect(throws: DesktopError.self) { try QuickSSHMachine.profile(host: invalid, provider: nil) }
        }
        try store.addQuickMachine(terminal)
        #expect(SSHHostShortcuts(store.effectiveMachines()).recent.isEmpty)
        let mark = Date(timeIntervalSinceReferenceDate: 8_005)
        store.markUsed(terminal.id, at: mark, usedSSH: true)
        store.markUsed(terminal.id, at: mark.addingTimeInterval(4))
        #expect(store.effectiveMachines().first?.profile.lastSSHUsed == mark)
        try store.addQuickMachine(agent)
        store.undoOrRedo()
        #expect(store.effectiveMachines().map(\.id) == [terminal.id])
        #expect(store.effectiveMachines().first?.profile.lastSSHUsed == mark)
        store.undoOrRedo()
        #expect(store.effectiveMachines().map(\.id) == [terminal.id, agent.id])
        #expect(throws: DesktopError.self) { try store.addQuickMachine(agent) }
    }

    @Test func terminalMenuSendsTheSavedProfileToItsCurrentWindow() throws {
        let frame = CGRect(x: 0, y: 0, width: 300, height: 220)
        func makeWindow() -> NSWindow {
            let result = NSWindow(contentRect: frame, styleMask: [.titled], backing: .buffered, defer: false)
            result.isReleasedWhenClosed = false
            return result
        }
        let first = makeWindow()
        let second = makeWindow()
        let terminal = WorkspaceTerminalView(frame: frame)
        defer { terminal.removeFromSuperview(); first.close(); second.close() }
        first.contentView?.addSubview(terminal)

        let reviewed = Machine(name: "Fixture", host: "host.example")
        let menu = NSMenu()
        terminal.addSSHShortcuts(to: menu, from: [reviewed])
        let item = try #require(menu.item(withTitle: "Saved SSH Hosts")?.submenu?.item(withTitle: reviewed.name))
        let action = try #require(item.action)
        let observer = ShortcutObserver()
        let handle = NotificationCenter.default.addObserver(forName: SSHHostShortcuts.requested, object: nil, queue: nil) {
            notification in
            guard let recipient = notification.object as? NSWindow,
                  let request = notification.userInfo?["request"] as? SSHHostShortcuts.Request,
                  case .connect(let profile) = request else { return }
            let identity = ObjectIdentifier(recipient)
            MainActor.assumeIsolated {
                observer.recipient = identity
                observer.profile = profile
            }
        }
        defer { NotificationCenter.default.removeObserver(handle) }

        terminal.removeFromSuperview()
        second.contentView?.addSubview(terminal)
        #expect(NSApp.sendAction(action, to: item.target, from: item))
        #expect(observer.recipient == ObjectIdentifier(second))
        #expect(observer.profile == reviewed)
    }

    @MainActor private final class ShortcutObserver {
        var recipient: ObjectIdentifier?
        var profile: Machine?
    }
}
