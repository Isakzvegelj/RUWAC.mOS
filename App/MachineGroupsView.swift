import SwiftUI

struct MachineGroupsView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var draft = MachineGroup()
    @State private var previous: MachineGroup?
    @State private var original: MachineGroup?
    @State private var selected: MachineGroup.ID?
    @State private var issue: String?
    @State private var confirmDelete = false
    let groups: [MachineGroup]
    let machines: [Machine]
    let openMachineIDs: () -> Set<Machine.ID>
    let store: MachineLibraryStore

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Network Groups").font(.title2.bold())
            HSplitView {
                VStack(alignment: .leading) {
                    List(groups.sorted { $0.path.localizedStandardCompare($1.path) == .orderedAscending },
                         selection: $selected) { group in
                        Text(verbatim: group.path).tag(group.id)
                    }
                    Button("New Group", systemImage: "plus") { load(nil) }
                    if let previous {
                        Button("Duplicate…") {
                            load(nil)
                            draft = previous
                            draft.id = UUID()
                            draft.path += " Copy"
                            original = previous
                        }
                        Button("Delete Group…", role: .destructive) { confirmDelete = true }
                    }
                }.frame(minWidth: 165)
                Form {
                    Section("Group") {
                        TextField("Full path", text: $draft.path, prompt: Text("Organization/Region/Team"))
                        TextField("Network label", text: $draft.network)
                        TextField("Gateway", text: $draft.gateway)
                            .help("Stored as group metadata.")
                        TextField("Default username", text: $draft.username)
                        Picker("Credential profile", selection: $draft.credentialProfile) {
                            Text("None").tag(nil as Machine.ID?)
                            ForEach(machines) { machine in
                                Text(verbatim: machine.name).tag(Optional(machine.id))
                            }
                            if let id = draft.credentialProfile, !machines.contains(where: { $0.id == id }) {
                                Text("Missing profile").tag(Optional(id))
                            }
                        }
                    }
                    Section("SSH") {
                        TextField("Jump host alias", text: $draft.jumpHost)
                        TextField("Identity file", text: $draft.identityFile)
                        Toggle("Use the identity’s Keychain passphrase", isOn: $draft.useIdentityKeychain)
                            .disabled(draft.identityFile.isEmpty)
                        TextField("Known hosts file", text: $draft.knownHostsFile)
                    }
                    Section("Remote Desktop") {
                        TextField("PEM CA file", text: $draft.rdpCAFile)
                        Picker("Display", selection: $draft.display) {
                            ForEach(RDPPreferences.Display.allCases) { Text($0.rawValue).tag($0) }
                        }
                        Picker("Clipboard", selection: $draft.clipboard) {
                            ForEach(RDPPreferences.ClipboardPolicy.allCases) { Text($0.title).tag($0) }
                        }
                    }
                }.formStyle(.grouped).frame(minWidth: 390)
            }
            if let issue { Text(verbatim: issue).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(original == nil ? "Save Group" : "Duplicate Group") { save() }
                    .disabled(draft.path.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 700, height: 590)
        .onChange(of: selected) { _, id in
            if let group = groups.first(where: { $0.id == id }), previous?.id != group.id { load(group) }
        }
        .confirmationDialog("Delete Group and Its Machine Profiles?", isPresented: $confirmDelete) {
            Button("Delete Group and Profiles", role: .destructive) {
                guard let previous else { return }
                do {
                    try store.editGroups(.delete(previous, openMachines: openMachineIDs()))
                    load(nil)
                } catch { issue = error.localizedDescription }
            }
        } message: {
            Text("This also removes nested groups. Undo in Machines can restore the library.")
        }
    }

    private func load(_ group: MachineGroup?) {
        selected = group?.id
        previous = group
        original = nil
        draft = group ?? MachineGroup()
        issue = nil
    }

    private func save() {
        var group = draft
        group.path = group.path.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        do {
            if let original { try store.editGroups(.duplicate(group, original: original)) }
            else { try store.editGroups(.save(group, previous: previous)) }
            load(group)
        } catch { issue = error.localizedDescription }
    }
}
