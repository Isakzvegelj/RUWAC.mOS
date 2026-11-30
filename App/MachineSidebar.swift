import SwiftUI

enum MachineListFilter: String, CaseIterable, Identifiable {
    case all = "All", favorites = "Favorites", recent = "Recent"
    var id: Self { self }

    func matching(_ machines: [Machine], query: String) -> [Machine] {
        machines.filter { machine in
            machine.matches(query) && (self != .favorites || machine.profile.favorite) &&
                (self != .recent || machine.profile.lastUsed != nil)
        }.sorted {
            if self == .recent, $0.profile.lastUsed != $1.profile.lastUsed {
                return ($0.profile.lastUsed ?? .distantPast) > ($1.profile.lastUsed ?? .distantPast)
            }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }
}

struct MachineSidebarPresentation {
    private var visibility: Bool?
    static let defaultWidth = 260.0

    init(showInitially: Bool = false) {
        visibility = showInitially ? true : nil
    }

    func isVisible(pinned: Bool) -> Bool { visibility ?? pinned }

    mutating func toggle(pinned: Bool) { visibility = !isVisible(pinned: pinned) }

    mutating func show() { visibility = true }

    @discardableResult
    mutating func dismissOverlay(pinned: Bool) -> Bool {
        guard !pinned, isVisible(pinned: pinned) else { return false }
        visibility = false
        return true
    }

    static func width(_ preferred: Double, available: Double, pinned: Bool) -> Double {
        let maximum = max(200, min(420, available - (pinned ? 360 : 0)))
        return min(maximum, max(200, preferred.isFinite ? preferred : defaultWidth))
    }
}

struct MachineSidebarLayout<Workspace: View, Sidebar: View>: View {
    let visible: Bool
    let pinned: Bool
    @Binding var preferredWidth: Double
    @ViewBuilder var workspace: () -> Workspace
    @ViewBuilder var sidebar: () -> Sidebar
    @GestureState private var dragWidth: Double?

    var body: some View {
        GeometryReader { geometry in
            let width = MachineSidebarPresentation.width(dragWidth ?? preferredWidth,
                                                         available: geometry.size.width, pinned: pinned)
            workspace()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(.leading, visible && pinned ? width : 0)
                .overlay(alignment: .leading) {
                    if visible {
                        sidebar()
                            .frame(width: width)
                            .frame(maxHeight: .infinity)
                            .background(.regularMaterial)
                            .overlay(alignment: .trailing) {
                                Divider()
                                resizeHandle(width: width, available: geometry.size.width)
                            }
                            .shadow(color: .black.opacity(pinned ? 0 : 0.18), radius: 8, x: 4)
                    }
                }
                .coordinateSpace(name: "machines-sidebar-layout")
        }
    }

    private func resizeHandle(width: Double, available: Double) -> some View {
        Color.clear
            .frame(width: 8)
            .contentShape(Rectangle())
            .offset(x: 4)
            .gesture(DragGesture(minimumDistance: 2, coordinateSpace: .named("machines-sidebar-layout"))
                .updating($dragWidth) { value, draft, _ in
                    draft = MachineSidebarPresentation.width(value.location.x, available: available, pinned: pinned)
                }
                .onEnded { value in
                    preferredWidth = MachineSidebarPresentation.width(value.location.x, available: available, pinned: pinned)
                })
            .accessibilityElement()
            .accessibilityLabel("Machines sidebar width")
            .accessibilityValue("(Int(width)) points")
            .accessibilityAdjustableAction { direction in
                switch direction {
                case .increment:
                    preferredWidth = MachineSidebarPresentation.width(width + 10, available: available, pinned: pinned)
                case .decrement:
                    preferredWidth = MachineSidebarPresentation.width(width - 10, available: available, pinned: pinned)
                @unknown default: break
                }
            }
            .help("Drag to resize Machines")
    }
}

struct MachineSidebar: View {
    let machines: [Machine]
    let pinned: Bool
    let setPinned: () -> Void
    let close: () -> Void
    let manage: () -> Void
    let edit: (Machine) -> Void
    let favorite: (Machine) -> Void
    let resolve: (Machine) -> Machine
    let launch: (MachineLibrary.Action, Machine) -> Void

    @FocusState private var searchFocused: Bool
    @State private var query = ""
    @State private var filter = MachineListFilter.all
    @AppStorage("mac-machine-collapsed-groups-v1") private var collapsed = ""

    private var matches: [Machine] { filter.matching(machines, query: query) }

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                Text("Machines").font(.headline)
                Spacer()
                Button(pinned ? "Unpin Machines" : "Pin Machines", systemImage: pinned ? "pin.fill" : "pin", action: setPinned)
                    .accessibilityValue(pinned ? "Pinned" : "Unpinned")
                    .help(pinned ? "Unpin Machines" : "Keep Machines beside the workspace")
                Button("Hide Machines", systemImage: "xmark", action: close)
                    .help("Hide Machines")
            }
            .buttonStyle(.borderless)
            .labelStyle(.iconOnly)
            TextField("Search machines", text: $query)
                .textFieldStyle(.roundedBorder)
                .focused($searchFocused)
                .onSubmit {
                    if let machine = matches.first { connect(machine) }
                }
            Picker("Show machines", selection: $filter) {
                ForEach(MachineListFilter.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            if matches.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "server.rack").font(.title2)
                    Text(machines.isEmpty ? "No Saved Machines" : "No Matching Machines")
                }
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                machineList
            }
            Divider()
            HStack {
                Button("Local Sessions") { launch(.workspace, .local) }
                Spacer(minLength: 4)
                Button("Manage Machines…", systemImage: "gearshape", action: manage)
                    .labelStyle(.iconOnly)
                    .help("Manage saved profiles and groups")
            }
            .controlSize(.small)
        }
        .padding(10)
        .onAppear {
            if !pinned { searchFocused = true }
        }
        .accessibilityIdentifier("machines-sidebar")
    }

    private var machineList: some View {
        let results = matches
        let groups = Dictionary(grouping: results, by: \.profile.group)
        return ScrollView {
            LazyVStack(alignment: .leading, spacing: 7) {
                if filter == .recent {
                    ForEach(results, content: row)
                } else {
                    ForEach(groups.keys.sorted { $0.localizedStandardCompare($1) == .orderedAscending }, id: \.self) { group in
                        if group.isEmpty {
                            ForEach(groups[group] ?? [], content: row)
                        } else {
                            DisclosureGroup(group, isExpanded: expansion(for: group)) {
                                ForEach(groups[group] ?? [], content: row)
                            }
                        }
                    }
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func row(_ machine: Machine) -> some View {
        let effective = resolve(machine)
        let hasSSH = machine.profile.connection.usesSSH
        let hasRDP = machine.profile.connection.usesRDP
        let endpoint = hasRDP ? effective.profile.rdp.host : effective.host
        let subtitle = (hasRDP ? "RDP" : "SSH") + (endpoint.isEmpty ? "" : " · " + endpoint)
            + (hasRDP && hasSSH ? " + SSH" : "")
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Button(machine.profile.favorite ? "Remove from Favorites" : "Add to Favorites",
                       systemImage: machine.profile.favorite ? "star.fill" : "star") { favorite(machine) }
                    .buttonStyle(.borderless)
                    .labelStyle(.iconOnly)
                    .accessibilityLabel(machine.profile.favorite ? "Remove \(machine.name) from Favorites" : "Add \(machine.name) to Favorites")
                Button { connect(machine) } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(machine.name).lineLimit(1)
                        Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Connect to \(machine.name) by \(hasRDP ? "Remote Desktop" : "SSH")")
                .help("Connect to \(machine.name)")
                Button("Edit Machine…", systemImage: "pencil") { edit(machine) }
                    .buttonStyle(.borderless)
                    .labelStyle(.iconOnly)
                    .accessibilityLabel("Edit \(machine.name)")
            }
            if hasSSH {
                HStack(spacing: 8) {
                    Button("SSH Terminal", systemImage: "terminal") { launch(.shell, machine) }
                        .accessibilityLabel("Open SSH Terminal for \(machine.name)")
                        .help("Open SSH Terminal")
                    Button("Files", systemImage: "folder") { launch(.files, machine) }
                        .accessibilityLabel("Open Files for \(machine.name)")
                        .help("Open Files")
                    ForEach(RemoteAgent.allCases.filter(machine.profile.agents.enabled.contains)) { agent in
                        Button(agent.title, systemImage: agentSymbol(agent)) { launch(.agent(agent), machine) }
                            .accessibilityLabel("Open \(agent.title) for \(machine.name)")
                            .help("Open \(agent.title)")
                    }
                }
                .buttonStyle(.borderless)
                .labelStyle(.iconOnly)
                .controlSize(.small)
                .padding(.leading, 22)
            }
        }
        .contextMenu { actions(for: machine) }
    }

    private func agentSymbol(_ agent: RemoteAgent) -> String {
        switch agent {
        case .codex: "chevron.left.forwardslash.chevron.right"
        case .claude: "asterisk"
        case .kimi: "moon"
        }
    }

    @ViewBuilder private func actions(for machine: Machine) -> some View {
        if machine.profile.connection.usesRDP {
            Button("Remote Desktop") { launch(.remoteDesktop, machine) }
        }
        if machine.profile.connection.usesSSH {
            Button("SSH Terminal") { launch(.shell, machine) }
            Button("Files") { launch(.files, machine) }
            Button("RUWAC Sessions") { launch(.workspace, machine) }
            ForEach(RemoteAgent.allCases.filter(machine.profile.agents.enabled.contains)) { agent in
                Button(agent.title) { launch(.agent(agent), machine) }
            }
        }
    }

    private func connect(_ machine: Machine) {
        launch(machine.profile.connection.usesRDP ? .remoteDesktop : .shell, machine)
    }

    private func expansion(for group: String) -> Binding<Bool> {
        Binding {
            !query.isEmpty || !collapsed.split(separator: "\n").contains(Substring(group))
        } set: { expanded in
            guard query.isEmpty else { return }
            var groups = Set(collapsed.split(separator: "\n").map(String.init))
            if expanded { groups.remove(group) } else { groups.insert(group) }
            collapsed = groups.sorted().joined(separator: "\n")
        }
    }
}
