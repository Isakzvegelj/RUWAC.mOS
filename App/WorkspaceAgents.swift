import SwiftUI

@MainActor
struct AgentSessionHistory {
    static let key = "mac-agent-sessions-v1"
    var preferences = UserDefaults.standard

    struct Entry: Codable, Equatable {
        let session: String
        let socket: String
        let recipe: TerminalRecipe
        var terminal: LiveTerminalIdentity? = nil

        var id: String { "\(socket)\u{0}\(session)" }
    }

    struct Row: Identifiable, Equatable {
        let entry: Entry
        let session: DesktopSession?
        let provider: RemoteAgent
        let machineName: String?

        var id: String { entry.id }
        var title: String { session?.name ?? [machineName, provider.title].compactMap { $0 }.joined(separator: " · ") }

        func includes(_ query: String) -> Bool {
            let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
            return query.isEmpty || [title, provider.title, machineName].compactMap { $0 }.contains {
                $0.localizedCaseInsensitiveContains(query)
            }
        }
    }

    func remember(_ entry: Entry) {
        guard case .agent = entry.recipe,
              (try? DesktopClient.requireID(entry.session, kind: "session")) != nil,
              (try? DesktopClient.requireSocketPath(entry.socket)) != nil else { return }
        var entry = entry
        let previous = entries
        if entry.terminal == nil { entry.terminal = previous.first { $0.id == entry.id }?.terminal }
        let recent = [entry] + previous.filter { $0.id != entry.id }
        if let data = try? JSONEncoder().encode(Array(recent.prefix(256))) {
            preferences.set(data, forKey: Self.key)
        }
    }

    func rows(_ sessions: [DesktopSession], defaultSocket: String?, machines: [Machine]) -> [Row] {
        let byRoute = Dictionary(grouping: sessions) { "\($0.socket ?? defaultSocket ?? "")\u{0}\($0.sessionID)" }
        let rows = entries.compactMap { entry -> Row? in
            guard case .agent(let machineID, let provider) = entry.recipe else { return nil }
            let matches = byRoute[entry.id] ?? []
            return Row(entry: entry, session: matches.count == 1 ? matches.first : nil,
                       provider: provider, machineName: machines.first { $0.id == machineID }?.name)
        }
        return rows.filter { $0.session != nil } + rows.filter { $0.session == nil }
    }

    private var entries: [Entry] {
        guard let data = preferences.data(forKey: Self.key) else { return [] }
        return (try? JSONDecoder().decode([Entry].self, from: data)) ?? []
    }
}

struct WorkspaceAgents: View {
    @Environment(\.dismiss) private var dismiss
    @State private var sessions: [DesktopSession] = []
    @State private var query = ""
    @State private var loading = true
    @State private var issue: String?
    @State private var opening: Task<Void, Never>?
    let machines: [Machine]
    let history: AgentSessionHistory
    let open: (AgentSessionHistory.Entry, DesktopSession, LocalEngine) async throws -> Void
    let launch: (RemoteAgent, Machine) -> Void
    let addMachine: () -> Void
    let manageMachines: () -> Void
    @State private var engine: LocalEngine?

    static func hosts(_ machines: [Machine]) -> [Machine] {
        machines.filter {
            !$0.profile.agents.enabled.isEmpty && (try? $0.sshArguments()) != nil
        }.sorted {
            if $0.profile.favorite != $1.profile.favorite { return $0.profile.favorite }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Agents").font(.title2.bold())
            List {
                Section("Agent Sessions") {
                    let rows = history.rows(sessions, defaultSocket: engine?.socket, machines: machines)
                    let visible = rows.filter { $0.includes(query) }
                    if loading {
                        ProgressView().controlSize(.small).accessibilityLabel("Loading agent sessions")
                    } else if opening != nil {
                        ProgressView().controlSize(.small).accessibilityLabel("Opening agent terminal")
                    } else if let issue {
                        Text(issue).foregroundStyle(.secondary)
                    }
                    if rows.isEmpty {
                        if !loading { Text("No saved agent sessions").foregroundStyle(.secondary) }
                    } else {
                        TextField("Find saved session", text: $query)
                        if visible.isEmpty { Text("No matching sessions").foregroundStyle(.secondary) }
                        ForEach(visible) { row in
                            Button {
                                guard let session = row.session, let engine, opening == nil else { return }
                                issue = nil
                                opening = Task {
                                    defer { opening = nil }
                                    do {
                                        try await open(row.entry, session, engine)
                                    } catch where !Task.isCancelled {
                                        issue = error.localizedDescription
                                    } catch {}
                                }
                            } label: {
                                AgentSessionLabel(row: row, client: engine?.client)
                            }
                            .buttonStyle(.borderless)
                            .disabled(row.session == nil || engine == nil || opening != nil)
                        }
                    }
                }
                Section("Saved Agent Hosts") {
                    let hosts = Self.hosts(machines)
                    if hosts.isEmpty { Text("Enable a provider on a machine with SSH access.").foregroundStyle(.secondary) }
                    ForEach(hosts) { machine in
                        LabeledContent(machine.name) {
                            HStack {
                                ForEach(RemoteAgent.allCases.filter(machine.profile.agents.enabled.contains)) { agent in
                                    Button(agent.title) { launch(agent, machine) }.buttonStyle(.borderless)
                                }
                            }
                        }
                    }
                }
            }
            HStack {
                Button("Add Agent Machine…", action: addMachine)
                Button("Manage Machines…", action: manageMachines)
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(16)
        .frame(width: 520, height: 420)
        .onDisappear { opening?.cancel() }
        .task {
            do {
                let local = try LocalEngine.open()
                let catalog = try await local.sessionCatalog()
                try Task.checkCancellation()
                engine = local
                sessions = catalog.sessions
            } catch where !Task.isCancelled {
                issue = error.localizedDescription
            } catch {}
            loading = false
        }
    }
}

private struct AgentSessionLabel: View {
    private enum Activity {
        case unknown
        case running(lastOutput: Date?)
    }

    let row: AgentSessionHistory.Row
    let client: DesktopClient?
    @State private var activity = Activity.unknown

    var body: some View {
        VStack(alignment: .leading) {
            Label(row.title, systemImage: row.session?.isDormant == true ? "clock" : "terminal")
            if row.session == nil {
                Text("Saved terminal unavailable").font(.caption).foregroundStyle(.secondary)
            } else if case .running(let lastOutput) = activity {
                if let lastOutput {
                    Text("Last output \(lastOutput, style: .relative) ago")
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("Running").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .task(id: row) {
            activity = .unknown
            guard let client, let terminal = row.entry.terminal, let session = row.session,
                  !session.isDormant else { return }
            while !Task.isCancelled {
                do {
                    let age = try await client.requireLiveTerminal(terminal, session: row.entry.session, socket: row.entry.socket)
                    try Task.checkCancellation()
                    let lastOutput = age.flatMap { milliseconds -> Date? in
                        let seconds = Double(milliseconds) / 1_000
                        guard seconds <= ProcessInfo.processInfo.systemUptime else { return nil }
                        return Date.now.addingTimeInterval(-seconds)
                    }
                    activity = .running(lastOutput: lastOutput)
                    try await Task.sleep(for: .seconds(8))
                } catch where !Task.isCancelled {
                    activity = .unknown
                    return
                } catch {
                    return
                }
            }
        }
    }
}
