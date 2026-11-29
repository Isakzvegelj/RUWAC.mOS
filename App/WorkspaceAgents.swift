import SwiftUI

@MainActor
struct AgentSessionHistory {
    static let key = "mac-agent-sessions-v1"
    var preferences = UserDefaults.standard

    struct Entry: Codable, Equatable {
        let session: String
        let socket: String
        let recipe: TerminalRecipe

        var id: String { "\(socket)\u{0}\(session)" }
    }

    struct Match: Identifiable, Equatable {
        let entry: Entry
        let session: DesktopSession

        var id: String { entry.id }
    }

    func remember(_ entry: Entry) {
        guard case .agent = entry.recipe,
              (try? DesktopClient.requireID(entry.session, kind: "session")) != nil,
              (try? DesktopClient.requireSocketPath(entry.socket)) != nil else { return }
        let recent = [entry] + entries.filter { $0.id != entry.id }
        if let data = try? JSONEncoder().encode(Array(recent.prefix(256))) {
            preferences.set(data, forKey: Self.key)
        }
    }

    func matches(_ sessions: [DesktopSession], defaultSocket: String) -> [Match] {
        let byRoute = Dictionary(grouping: sessions) { "\($0.socket ?? defaultSocket)\u{0}\($0.sessionID)" }
        return entries.compactMap { entry in
            guard case .agent = entry.recipe, let rows = byRoute[entry.id], rows.count == 1,
                  let session = rows.first else { return nil }
            return Match(entry: entry, session: session)
        }
    }

    private var entries: [Entry] {
        guard let data = preferences.data(forKey: Self.key) else { return [] }
        return (try? JSONDecoder().decode([Entry].self, from: data)) ?? []
    }
}

struct WorkspaceAgents: View {
    @Environment(\.dismiss) private var dismiss
    @State private var sessions: [AgentSessionHistory.Match] = []
    @State private var loading = true
    @State private var issue: String?
    let machines: [Machine]
    let history: AgentSessionHistory
    let open: (AgentSessionHistory.Match, LocalEngine) -> Void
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
                    if loading {
                        ProgressView().controlSize(.small).accessibilityLabel("Loading agent sessions")
                    } else if let issue {
                        Text(issue).foregroundStyle(.secondary)
                    } else if sessions.isEmpty {
                        Text("No saved agent sessions").foregroundStyle(.secondary)
                    }
                    ForEach(sessions) { match in
                        Button {
                            if let engine { open(match, engine) }
                        } label: {
                            Label(match.session.name, systemImage: match.session.isDormant ? "clock" : "terminal")
                        }
                        .buttonStyle(.borderless)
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
        .task {
            do {
                let local = try LocalEngine.open()
                let catalog = try await local.sessionCatalog()
                try Task.checkCancellation()
                engine = local
                sessions = history.matches(catalog.sessions, defaultSocket: local.socket)
            } catch where !Task.isCancelled {
                issue = error.localizedDescription
            } catch {}
            loading = false
        }
    }
}
