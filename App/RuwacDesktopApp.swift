import AppKit
import SwiftUI
import SwiftTerm

@main
struct RuwacDesktopApp: App {
    var body: some Scene {
        WindowGroup { MachinesWindow() }
            .defaultSize(width: 1120, height: 720)
    }
}

private struct MachinesWindow: View {
    @AppStorage("mac-machines-v1") private var stored = Data()
    @State private var selection: Machine.ID? = Machine.example.id
    @State private var editing: Machine?

    private var machines: [Machine] {
        (try? JSONDecoder().decode([Machine].self, from: stored)) ?? []
    }

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                Section("Saved machines") {
                    ForEach(machines) { machine in
                        Label(machine.name, systemImage: "server.rack")
                            .tag(machine.id)
                            .contextMenu {
                                Button("Edit Machine") { editing = machine }
                                Button("Remove Bookmark", role: .destructive) {
                                    save(machines.filter { $0.id != machine.id })
                                    if selection == machine.id { selection = Machine.example.id }
                                }
                            }
                    }
                }
                Section("Demo") {
                    Label(Machine.example.name, systemImage: "terminal")
                        .tag(Machine.example.id)
                }
            }
            .navigationTitle("Machines")
            .navigationSplitViewColumnWidth(min: 180, ideal: 215, max: 280)
            .toolbar {
                ToolbarItem { Button("Add Machine", systemImage: "plus") { editing = Machine() } }
            }
        } detail: {
            if let machine = ([Machine.example] + machines).first(where: { $0.id == selection }) {
                DesktopWorkspace(machine: machine).id(machine)
            } else {
                ContentUnavailableView("Choose a Machine", systemImage: "server.rack")
            }
        }
        .sheet(item: $editing) { machine in
            MachineEditor(machine: machine) { updated in
                var rows = machines
                if let index = rows.firstIndex(where: { $0.id == updated.id }) {
                    rows[index] = updated
                } else {
                    rows.append(updated)
                }
                save(rows)
                selection = updated.id
                editing = nil
            }
        }
    }

    private func save(_ rows: [Machine]) {
        guard let data = try? JSONEncoder().encode(rows) else { return }
        stored = data
    }
}

private struct MachineEditor: View {
    @Environment(\.dismiss) private var dismiss
    @State var machine: Machine
    @State private var issue: String?
    let save: (Machine) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("SSH Machine").font(.title2.bold())
            Form {
                TextField("Name", text: $machine.name)
                TextField("Host or SSH alias", text: $machine.host)
                TextField("SSH user", text: $machine.user, prompt: Text("Use SSH configuration"))
                TextField("Port", value: $machine.port, format: .number.grouping(.never), prompt: Text("22"))
                TextField("Remote RUWAC command", text: $machine.executable)
            }
            Text("RUWAC uses your OpenSSH configuration and known hosts. Verify the host key and set up key authentication before connecting.")
                .foregroundStyle(.secondary)
            if let issue { Text(issue).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") {
                    do { try machine.validate(); save(machine) }
                    catch { issue = error.localizedDescription }
                }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(22)
        .frame(width: 480)
    }
}

private struct DesktopWorkspace: View {
    private enum Page: String, CaseIterable { case sessions = "Sessions", files = "Files", web = "Web Preview" }
    let machine: Machine
    @State private var page = Page.sessions
    @State private var showRDP = false
    @State private var rdpAddress = ""
    @State private var actionError: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(machine.name).font(.headline)
                    Text(machine.isExample ? "Local demo" : machine.host)
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if !machine.isExample {
                    Picker("Workspace", selection: $page) {
                        ForEach(Page.allCases, id: \.self) { Text($0.rawValue) }
                    }.pickerStyle(.segmented).labelsHidden().fixedSize()
                    Button("Open Remote Desktop", systemImage: "display") {
                        rdpAddress = machine.host
                        showRDP = true
                    }.labelStyle(.iconOnly).help("Open in your installed Remote Desktop client")
                }
            }.padding(14)
            Divider()
            switch page {
            case .sessions: SessionWorkspace(machine: machine, client: DesktopClient(command: SSHCommand()))
            case .files: FilesWorkspace(machine: machine)
            case .web: PreviewWorkspace(machine: machine)
            }
        }
        .sheet(isPresented: $showRDP) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Open Remote Desktop").font(.title2.bold())
                TextField("Host or host:port", text: $rdpAddress)
                Text("Opens a compatible Remote Desktop client already installed on this Mac.")
                    .foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Cancel") { showRDP = false }
                    Button("Open") { openRDP() }.keyboardShortcut(.defaultAction)
                }
            }.padding(22).frame(width: 430)
        }
        .alert("Remote Desktop", isPresented: Binding(get: { actionError != nil }, set: { if !$0 { actionError = nil } })) {
            Button("OK") { actionError = nil }
        } message: { Text(actionError ?? "") }
    }

    private func openRDP() {
        guard rdpAddress.range(of: #"\A(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?\z"#,
                               options: .regularExpression) != nil,
              let url = URL(string: "rdp://full%20address=s:\(rdpAddress)") else {
            showRDP = false
            actionError = "Enter a valid Remote Desktop address."
            return
        }
        showRDP = false
        if !NSWorkspace.shared.open(url) { actionError = "No installed application handles Remote Desktop links." }
    }
}

private struct SessionWorkspace: View {
    let machine: Machine
    let client: DesktopClient
    @State private var sessions: [DesktopSession] = []
    @State private var session: DesktopSession?
    @State private var pane: PaneRoute?
    @State private var refresh = 0
    @State private var paneRefresh = 0
    @State private var issue: String?
    @State private var loading = true
    @State private var name = ""
    @State private var showCreate = false
    @State private var confirmWindow = false
    @State private var actionIssue: String?
    @State private var writing = false

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack {
                    Text("Sessions").font(.headline)
                    Spacer()
                    Button("Refresh Sessions", systemImage: "arrow.clockwise") { refresh += 1 }
                        .labelStyle(.iconOnly).help("Refresh sessions")
                    if !machine.isExample {
                        Button("New Session", systemImage: "plus") { name = ""; showCreate = true }
                            .labelStyle(.iconOnly).help("New session").disabled(writing)
                    }
                }.padding(12)
                if loading {
                    ProgressView("Loading sessions…").frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if let issue {
                    StatusPanel(title: "Connection Failed", message: issue) { refresh += 1 }
                } else if sessions.isEmpty {
                    ContentUnavailableView("No Sessions", systemImage: "rectangle.stack")
                } else {
                    List(sessions, selection: $session) { row in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(row.name.isEmpty ? row.sessionID : row.name)
                            if let engine = row.engine {
                                Text("Engine \(engine)").font(.caption).foregroundStyle(.secondary)
                            }
                        }.tag(row)
                    }.frame(minHeight: 100, idealHeight: 175, maxHeight: 240)
                    Divider()
                    if let session {
                        HStack {
                            Text("Windows").font(.headline)
                            Spacer()
                            Button("Refresh Windows", systemImage: "arrow.clockwise") { paneRefresh += 1 }
                                .labelStyle(.iconOnly).help("Refresh windows")
                            if !machine.isExample {
                                Button("New Window", systemImage: "macwindow.badge.plus") { confirmWindow = true }
                                    .labelStyle(.iconOnly).help("New terminal window").disabled(writing)
                            }
                        }.padding(12)
                        PaneList(machine: machine, session: session, client: client, selection: $pane)
                            .id(PaneLoadKey(session: session.id, refresh: paneRefresh))
                    }
                }
            }.frame(minWidth: 235, idealWidth: 285, maxWidth: 375)

            if let pane, pane.session.id == session?.id {
                PaneDetail(machine: machine, route: pane, client: client).id(pane)
            } else {
                ContentUnavailableView("Choose a Terminal", systemImage: "terminal")
            }
        }
        .task(id: refresh) { await loadSessions() }
        .onChange(of: session) { _, _ in pane = nil }
        .sheet(isPresented: $showCreate) {
            VStack(alignment: .leading, spacing: 12) {
                Text("New RUWAC Session").font(.title2.bold())
                TextField("Session name", text: $name)
                HStack {
                    Spacer()
                    Button("Cancel") { showCreate = false }
                    Button("Create") {
                        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        showCreate = false
                        Task { await create(name: title, session: nil) }
                    }.keyboardShortcut(.defaultAction).disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }.padding(22).frame(width: 385)
        }
        .confirmationDialog("Start a new shell in this RUWAC session?", isPresented: $confirmWindow, titleVisibility: .visible) {
            if let session { Button("New Window") { Task { await create(name: nil, session: session) } } }
        }
        .alert("RUWAC Action Failed", isPresented: Binding(get: { actionIssue != nil }, set: { if !$0 { actionIssue = nil } })) {
            Button("OK") { actionIssue = nil }
        } message: { Text(actionIssue ?? "") }
    }

    private func loadSessions() async {
        loading = true
        issue = nil
        do {
            let found = try await client.sessions(on: machine)
            try Task.checkCancellation()
            sessions = found
            session = found.first(where: { $0.id == session?.id }) ?? found.first
        } catch where !Task.isCancelled { issue = error.localizedDescription }
        catch { return }
        loading = false
    }

    private func create(name: String?, session: DesktopSession?) async {
        guard !writing else { return }
        writing = true
        defer { writing = false }
        do {
            if let name { try await client.createSession(named: name, on: machine); refresh += 1 }
            if let session { try await client.createWindow(in: session, on: machine); paneRefresh += 1 }
        } catch { actionIssue = error.localizedDescription }
    }
}

private struct PaneLoadKey: Hashable { let session: String; let refresh: Int }

private struct PaneList: View {
    let machine: Machine
    let session: DesktopSession
    let client: DesktopClient
    @Binding var selection: PaneRoute?
    @State private var rows: [PaneRoute]?
    @State private var issue: String?
    @State private var attempt = 0

    var body: some View {
        Group {
            if let issue {
                StatusPanel(title: "Windows Unavailable", message: issue) { attempt += 1 }
            } else if let rows {
                if rows.isEmpty { ContentUnavailableView("No Terminals", systemImage: "terminal") }
                else {
                    List(rows, selection: $selection) { route in
                        Label {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(route.window.name.isEmpty ? "Terminal" : route.window.name)
                                let index = route.window.panes.firstIndex(of: route.pane.id) ?? 0
                                Text(route.pane.ended ? "Ended · saved output" : "Pane \(index + 1)")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: { Image(systemName: route.pane.ended ? "archivebox" : "terminal") }
                            .tag(route)
                    }
                }
            } else { ProgressView("Loading windows…").frame(maxWidth: .infinity, maxHeight: .infinity) }
        }
        .task(id: attempt) {
            issue = nil
            do {
                let found = try await client.panes(in: session, on: machine)
                try Task.checkCancellation()
                rows = found
                selection = found.first(where: { $0.pane.id == selection?.pane.id }) ?? found.first
            } catch where !Task.isCancelled { issue = error.localizedDescription }
            catch {}
        }
    }
}

private struct PaneDetail: View {
    let machine: Machine
    let route: PaneRoute
    let client: DesktopClient
    @State private var loading = true
    @State private var capture: DesktopCapture?
    @State private var issue: String?
    @State private var arguments: [String]?
    @State private var refresh = 0

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(route.window.name).font(.headline)
                    Text(arguments != nil ? "Non-sizing terminal" : capture?.ended == true ? "Saved output" : "Read-only snapshot")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if arguments != nil {
                    Button("Detach") { arguments = nil; refresh += 1 }
                } else {
                    Button("Refresh", systemImage: "arrow.clockwise") { refresh += 1 }.labelStyle(.iconOnly).help("Refresh snapshot")
                    if !machine.isExample, capture?.ended == false, issue == nil {
                        Button("Open Window Terminal", systemImage: "terminal") {
                            do { arguments = try client.terminalArguments(for: route, on: machine) }
                            catch { issue = error.localizedDescription }
                        }
                    }
                }
            }.padding(14)
            Divider()
            if let arguments {
                LiveTerminal(arguments: arguments)
            } else if loading {
                ProgressView("Fetching snapshot…").frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let issue {
                StatusPanel(title: "Snapshot Unavailable", message: issue) { refresh += 1 }
            } else if let capture {
                if capture.text.isEmpty { ContentUnavailableView("No Output", systemImage: "terminal") }
                else {
                    ScrollView([.vertical, .horizontal]) {
                        Text(verbatim: capture.text).font(.system(.body, design: .monospaced))
                            .textSelection(.enabled).padding(16)
                    }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }
            }
        }
        .frame(minWidth: 360, maxWidth: .infinity, maxHeight: .infinity)
        .task(id: refresh) {
            loading = true
            issue = nil
            do { capture = try await client.capture(route, on: machine) }
            catch where !Task.isCancelled { issue = error.localizedDescription }
            catch { return }
            loading = false
        }
    }
}

private struct LiveTerminal: NSViewRepresentable {
    let arguments: [String]

    func makeCoordinator() -> TerminalCoordinator { TerminalCoordinator() }

    func makeNSView(context: Context) -> LocalProcessTerminalView {
        let view = LocalProcessTerminalView(frame: .zero)
        context.coordinator.view = view
        view.terminalDelegate = context.coordinator
        view.startProcess(executable: "/usr/bin/ssh", args: arguments)
        DispatchQueue.main.async { view.window?.makeFirstResponder(view) }
        return view
    }

    func updateNSView(_ nsView: LocalProcessTerminalView, context: Context) {}

    static func dismantleNSView(_ nsView: LocalProcessTerminalView, coordinator: TerminalCoordinator) { nsView.terminate() }
}

@MainActor
private final class TerminalCoordinator: @preconcurrency TerminalViewDelegate {
    weak var view: LocalProcessTerminalView?

    func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
        view?.sizeChanged(source: source, newCols: newCols, newRows: newRows)
    }

    func send(source: TerminalView, data: ArraySlice<UInt8>) { view?.send(source: source, data: data) }
    func setTerminalTitle(source: TerminalView, title: String) {}
    func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
    func scrolled(source: TerminalView, position: Double) {}
    func bell(source: TerminalView) {}
    func clipboardCopy(source: TerminalView, content: Data) {}
    func clipboardRead(source: TerminalView) -> Data? { nil }
    func iTermContent(source: TerminalView, content: ArraySlice<UInt8>) {}
    func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}

    func requestOpenLink(source: TerminalView, link: String, params: [String: String]) {
        guard let url = URL(string: link), let scheme = url.scheme?.lowercased(),
              ["https", "http"].contains(scheme), url.host() != nil else { return }
        NSWorkspace.shared.open(url)
    }
}

struct StatusPanel: View {
    let title: String
    let message: String
    let retry: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: "exclamationmark.circle")
        } description: { Text(message).textSelection(.enabled) }
        actions: { Button("Retry", action: retry) }
    }
}
