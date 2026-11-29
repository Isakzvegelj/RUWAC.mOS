import SwiftUI

struct RemminaCredentialImportView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var sourceID: Machine.ID?
    @State private var kind: RemminaCredentialImport.Kind
    @State private var path = ""
    @State private var request: UUID?
    @State private var issue: String?
    @State private var outcome: String?
    let sources: [Machine]
    let destinations: [RemminaCredentialImport.Destination]
    let save: (String, RemminaCredentialImport.Destination, Machine) throws -> Bool

    init(sources: [Machine], destinations: [RemminaCredentialImport.Destination],
         save: @escaping (String, RemminaCredentialImport.Destination, Machine) throws -> Bool) {
        self.sources = sources
        self.destinations = destinations
        self.save = save
        _kind = State(initialValue: destinations.first?.kind ?? .ssh)
    }

    private var source: Machine? { sources.first { $0.id == sourceID } }
    private var destination: RemminaCredentialImport.Destination? { destinations.first { $0.kind == kind } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Import Remmina Password").font(.title2.bold())
            if let destination {
                LabeledContent("Save to Keychain for") { Text(verbatim: destination.endpoint.label) }
            }
            Group {
                if destinations.count > 1 {
                    Picker("Connection type", selection: $kind) {
                        ForEach(destinations, id: \.kind) { Text($0.kind.rawValue).tag($0.kind) }
                    }.pickerStyle(.segmented)
                }
                Picker("Linux SSH source", selection: $sourceID) {
                    Text("Choose a saved machine").tag(nil as Machine.ID?)
                    ForEach(sources) { machine in
                        let address = machine.host.contains(":") ? "[\(machine.host)]" : machine.host
                        let account = machine.user.isEmpty ? "" : "\(machine.user)@"
                        let port = machine.port.map { ":\($0)" } ?? ""
                        Text(verbatim: "\(machine.name) · \(account)\(address)\(port)").tag(Optional(machine.id))
                    }
                }
                TextField("Remmina file on Linux", text: $path, prompt: Text("~/…/profile.remmina"))
                    .textFieldStyle(.roundedBorder)
            }.disabled(request != nil || outcome != nil)
            Text("RUWAC checks that the selected Remmina file matches the displayed endpoint, then copies its service password from Linux Secret Service. Existing Keychain passwords take precedence.")
                .foregroundStyle(.secondary)
            if sources.isEmpty { Text("A saved SSH connection to the Linux source is required.").foregroundStyle(.secondary) }
            if let issue { Text(verbatim: issue).foregroundStyle(.red) }
            if let outcome { Text(verbatim: outcome) }
            HStack {
                if request != nil { ProgressView().controlSize(.small) }
                Spacer()
                Button(outcome == nil ? "Cancel" : "Done") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Copy Password to Keychain") { request = UUID() }
                    .disabled(source == nil || destination == nil || !RemminaCredentialImport.validSourcePath(path) ||
                              request != nil || outcome != nil)
            }
        }
        .padding(20)
        .frame(width: 545)
        .task(id: request) {
            guard request != nil, let source, let destination else { return }
            issue = nil
            do {
                let secret = try await RemminaCredentialImport.retrieve(from: source, path: path, for: destination)
                try Task.checkCancellation()
                let inserted = try save(secret, destination, source)
                outcome = inserted ? "Password copied to Keychain." : "Keychain already has a password for this endpoint."
            } catch where !Task.isCancelled {
                issue = error.localizedDescription
            } catch {}
            if !Task.isCancelled { request = nil }
        }
    }
}
