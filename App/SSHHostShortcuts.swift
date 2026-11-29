import AppKit
import SwiftUI

struct SSHHostShortcuts {
    static let requested = Notification.Name("RUWAC.Workspace.SSHShortcut")

    enum Request {
        case connect(Machine)
        case add
    }

    let recent: [Machine]
    let saved: [Machine]

    init(_ machines: [Machine]) {
        saved = machines.filter { !$0.isExample && !$0.isLocal && (try? $0.sshArguments()) != nil }
            .sorted {
                if $0.profile.favorite != $1.profile.favorite { return $0.profile.favorite }
                let groupOrder = $0.profile.group.localizedStandardCompare($1.profile.group)
                if groupOrder != .orderedSame { return groupOrder == .orderedAscending }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        recent = Array(saved.compactMap { machine -> (Machine, Date)? in
            let lastSSH = machine.profile.lastSSHUsed ?? (machine.profile.connection == .ssh ? machine.profile.lastUsed : nil)
            return lastSSH.map { (machine, $0) }
        }.sorted { $0.1 > $1.1 }.prefix(8).map(\.0))
    }

    static func currentConnection(_ current: Machine, matches reviewed: Machine) -> Bool {
        guard current.id == reviewed.id,
              let options = try? current.sshArguments(),
              options == (try? reviewed.sshArguments()),
              current.profile.ssh.startupCommand == reviewed.profile.ssh.startupCommand else { return false }
        return current.profile.ssh.savedPassword != true || SSHCredentials.samePasswordAccount(current, reviewed)
    }
}

struct SSHHostShortcutItems: View {
    let shortcuts: SSHHostShortcuts
    let request: (SSHHostShortcuts.Request) -> Void

    var body: some View {
        Button("Add Terminal Machine…") { request(.add) }
        if !shortcuts.recent.isEmpty {
            Menu("Recent SSH Connections") { connections(shortcuts.recent) }
        }
        if !shortcuts.saved.isEmpty {
            Menu("Saved SSH Hosts") { connections(shortcuts.saved) }
        }
    }

    private func connections(_ machines: [Machine]) -> some View {
        ForEach(machines) { machine in
            Button(machine.name) { request(.connect(machine)) }.help(machine.host)
        }
    }
}

struct QuickSSHMachine: View {
    enum Mode: String, Identifiable {
        case terminal = "Add Terminal Machine"
        case agent = "Add Agent Machine"
        var id: Self { self }
    }

    @Environment(\.dismiss) private var dismiss
    @FocusState private var hostFocused: Bool
    @State private var host = ""
    @State private var provider: RemoteAgent?
    @State private var issue: String?
    let mode: Mode
    let save: (Machine, RemoteAgent?, Bool) throws -> Void

    init(mode: Mode, save: @escaping (Machine, RemoteAgent?, Bool) throws -> Void) {
        self.mode = mode
        self.save = save
        _provider = State(initialValue: mode == .agent ? .codex : nil)
    }

    static func profile(host input: String, provider: RemoteAgent?) throws -> Machine {
        let host = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Machine.validHost(host) else { throw DesktopError.failed("Enter a single SSH host or OpenSSH alias.") }
        var details = MachineDetails()
        if let provider { details.agents.enabled.insert(provider) }
        return Machine(name: host, host: host, details: details)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Text(mode.rawValue).font(.title2.bold())
            TextField("SSH host or OpenSSH alias", text: $host).focused($hostFocused)
            Picker("Open", selection: $provider) {
                Text("Terminal").tag(RemoteAgent?.none)
                ForEach(RemoteAgent.allCases) { Text($0.title).tag(Optional($0)) }
            }
            Text("OpenSSH supplies the login, port, and key. To change them, edit the machine in Machines.")
                .foregroundStyle(.secondary)
            if let issue { Text(issue).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") { submit(connect: false) }
                Button("Save & Connect") { submit(connect: true) }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 430)
        .onAppear { hostFocused = true }
    }

    private func submit(connect: Bool) {
        do {
            let machine = try Self.profile(host: host, provider: provider)
            try save(machine, provider, connect)
            dismiss()
        } catch {
            issue = error.localizedDescription
        }
    }
}
