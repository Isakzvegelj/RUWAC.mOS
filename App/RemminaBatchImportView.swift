import SwiftUI

struct RemminaBatchImportView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var includePasswords = false
    @State private var sourceID: Machine.ID?
    @State private var directory = ""
    @State private var issue: String?
    @State private var prepared: RemminaBulkCredentials.Import?
    @State private var running = false
    @State private var results: [Int: PasswordResult] = [:]
    let batch: RemminaImport.Batch
    let machines: [Machine]
    let groups: [MachineGroup]
    let store: MachineLibraryStore
    let describeEndpoint: (Machine) -> String
    let select: (Machine.ID) -> Void

    private enum PasswordResult {
        case copied, existing, failed(String)

        var message: String {
            switch self {
            case .copied: "Copied to Keychain"
            case .existing: "Already in Keychain"
            case .failed(let error): error
            }
        }
    }

    private var sources: [Machine] {
        MachineGroupResolver(groups: groups, machines: machines).effectiveMachines
            .filter { (try? $0.sshArguments()) != nil }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Review Remmina Import").font(.title2.bold())
            if let prepared { resultsView(prepared) }
            else { reviewView }
        }
        .padding(20)
        .frame(width: 620)
        .task(id: running) {
            guard running, let prepared else { return }
            for job in prepared.jobs {
                do {
                    try Task.checkCancellation()
                    try store.recheckRemminaPasswordDestination(job.destination, source: prepared.source)
                    let password = try await RemminaCredentialImport.retrieve(
                        from: prepared.source, path: job.path, for: job.destination)
                    try Task.checkCancellation()
                    let copied = try store.importRemminaPassword(password, for: job.destination,
                                                                 confirmedSource: prepared.source,
                                                                 credentialBatch: prepared.id)
                    results[job.id] = copied ? .copied : .existing
                } catch where !Task.isCancelled {
                    results[job.id] = .failed(error.localizedDescription)
                } catch { return }
            }
            running = false
        }
    }

    private var reviewView: some View {
        let review = batch.review(in: machines)
        let additions = review.additions
        let jobs = includePasswords ? RemminaBulkCredentials.jobs(for: review, machines: machines, groups: groups,
                                                                  directory: directory) : []
        let passwordIDs = Set(jobs.map(\.id))
        let available = sources
        let source = available.first { $0.id == sourceID }
        return VStack(alignment: .leading, spacing: 12) {
            Text("\(additions.count) new · \(review.duplicates) duplicates · \(review.unreadable) unreadable or unsupported")
                .foregroundStyle(.secondary)
            List(review.rows) { row in
                if let profile = row.candidate.profile {
                    LabeledContent {
                        Text(row.duplicate ? "Duplicate" : "Add")
                    } label: {
                        let group = profile.profile.group
                        Text(verbatim: group.isEmpty ? profile.name : "\(group) / \(profile.name)")
                        Text(verbatim: describeEndpoint(profile))
                        if includePasswords && RemminaBulkCredentials.validDirectory(directory) {
                            Text(passwordIDs.contains(row.id) ? "Password selected" : "No unique password match")
                        }
                    }
                } else {
                    LabeledContent {
                        Text("Skipped")
                    } label: {
                        Text(verbatim: row.candidate.fileName)
                    }
                }
            }.frame(minHeight: 160, maxHeight: 280)
            Toggle("Include saved passwords from Linux Secret Service", isOn: $includePasswords)
                .disabled(available.isEmpty)
            if includePasswords {
                Picker("Linux SSH source", selection: $sourceID) {
                    Text("Choose a saved machine").tag(nil as Machine.ID?)
                    ForEach(available) { machine in
                        let address = machine.host.contains(":") ? "[\(machine.host)]" : machine.host
                        let account = machine.user.isEmpty ? "" : "\(machine.user)@"
                        let port = machine.port.map { ":\($0)" } ?? ""
                        Text(verbatim: "\(machine.name) · \(account)\(address)\(port)").tag(Optional(machine.id))
                    }
                }
                TextField("Remmina folder on Linux", text: $directory, prompt: Text("~/…/remmina"))
                    .textFieldStyle(.roundedBorder)
                Text("RUWAC looks for the reviewed filenames in that folder. Existing Keychain passwords take precedence.")
                    .foregroundStyle(.secondary)
            }
            if review.exceedsLibraryLimit {
                Text("This import would exceed the 1,000-profile library limit.").foregroundStyle(.red)
            } else if let issue {
                Text(verbatim: issue).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(includePasswords ? "Import Profiles and Passwords" : "Import Profiles") {
                    do {
                        if includePasswords, let source {
                            let run = try store.beginRemminaCredentialBatch(
                                batch, reviewed: review, approvedJobs: jobs, source: source, directory: directory)
                            if let first = run.firstImported { select(first) }
                            prepared = run
                            running = true
                        } else {
                            select(try store.importRemmina(batch, reviewed: review))
                            dismiss()
                        }
                    } catch { issue = error.localizedDescription }
                }
                .disabled(review.exceedsLibraryLimit || (includePasswords ? source == nil || jobs.isEmpty : additions.isEmpty))
            }
        }
    }

    private func resultsView(_ run: RemminaBulkCredentials.Import) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("\(run.profilesAdded) profiles added · \(results.count) of \(run.jobs.count) passwords checked")
                .foregroundStyle(.secondary)
            List(run.jobs) { job in
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: job.name)
                    Text(verbatim: job.destination.endpoint.label).font(.caption)
                    Text(verbatim: results[job.id]?.message ?? (running ? "Waiting…" : "Skipped"))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }.frame(minHeight: 200, maxHeight: 340)
            HStack {
                if running { ProgressView().controlSize(.small) }
                Spacer()
                if running {
                    Button("Stop Import") { running = false }.keyboardShortcut(.cancelAction)
                } else {
                    Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
                }
            }
        }
    }
}
