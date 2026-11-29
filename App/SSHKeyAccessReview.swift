import SwiftUI

struct SSHKeyAccessReview: View {
    @Environment(\.dismiss) private var dismiss
    @State private var results: [Machine.ID: SSHKeyAccess.Result] = [:]
    @State private var lastChecked: [Machine.ID: Date] = [:]
    @State private var selected: Set<Machine.ID> = []
    @State private var request: Request?
    @State private var reviewAdditions = false
    @State private var issue: String?
    let targets: [SSHKeyAccess.Target]
    let save: ([SSHKeyAccess.Addition]) throws -> Void

    private let access = SSHKeyAccess()

    private enum Request: Equatable {
        case check, confirm
    }

    private var additions: [SSHKeyAccess.Addition] {
        targets.compactMap { target in
            guard target.addsEndpoint, selected.contains(target.id), let result = results[target.id],
                  result.access == .verified else { return nil }
            return SSHKeyAccess.Addition(target: target, result: result)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(reviewAdditions ? "Review SSH Endpoints" : "SSH Key Access").font(.title2.bold())
            if reviewAdditions {
                Text("Add the verified SSH endpoint to each selected machine.")
                List(additions) { addition in
                    if let destination = addition.result.destination {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: addition.target.source.name)
                            Text(verbatim: (addition.result.route + [destination]).map(\.label).joined(separator: " → "))
                            if let fingerprint = addition.result.fingerprint { Text(verbatim: fingerprint) }
                        }
                    }
                }
            } else {
                Text("Check saved machines using existing OpenSSH keys and verified host keys. You can review SSH additions for RDP-only profiles after a successful check.")
                    .foregroundStyle(.secondary)
                List(targets) { target in
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: target.source.name)
                            Text(verbatim: results[target.id]?.destination?.label ?? target.probe.host)
                                .font(.caption)
                            Text(verbatim: results[target.id]?.message ?? (request == .check ? "Waiting…" : "Unchecked"))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if target.addsEndpoint {
                            Toggle("Add SSH", isOn: Binding(get: { selected.contains(target.id) }, set: { checked in
                                if checked { selected.insert(target.id) } else { selected.remove(target.id) }
                            }))
                            .disabled(results[target.id]?.access != .verified || request != nil)
                        }
                    }
                }
            }
            if let issue { Text(verbatim: issue).foregroundStyle(.red) }
            HStack {
                if request != nil { ProgressView().controlSize(.small) }
                Spacer()
                if reviewAdditions {
                    Button("Back") { reviewAdditions = false; issue = nil }
                        .disabled(request != nil)
                    Button("Confirm Additions") { request = .confirm }
                        .disabled(request != nil || additions.isEmpty)
                } else {
                    Button("Check Now") { request = .check }
                        .disabled(request != nil || targets.isEmpty)
                    Button("Review Additions…") { reviewAdditions = true; issue = nil }
                        .disabled(request != nil || additions.isEmpty)
                }
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 650, height: 460)
        .task(id: request) {
            guard let request else { return }
            issue = nil
            do {
                switch request {
                case .check:
                    selected.removeAll()
                    results.removeAll()
                    let deadline = ContinuousClock.now + .seconds(120)
                    await withTaskGroup(of: (Machine.ID, SSHKeyAccess.Result?).self) { group in
                        let order = targets.sorted {
                            (lastChecked[$0.id] ?? .distantPast) < (lastChecked[$1.id] ?? .distantPast)
                        }
                        var remaining = order.makeIterator()
                        for _ in 0..<4 {
                            guard let target = remaining.next() else { break }
                            submit(target, to: &group)
                        }
                        for await (id, result) in group {
                            guard !Task.isCancelled else { group.cancelAll(); break }
                            results[id] = result
                            lastChecked[id] = .now
                            if ContinuousClock.now < deadline, let next = remaining.next() {
                                submit(next, to: &group)
                            }
                        }
                    }
                    if !Task.isCancelled && results.count < targets.count {
                        issue = "Some endpoints were outside this check’s time limit."
                    }
                case .confirm:
                    let approved = additions
                    let deadline = ContinuousClock.now + .seconds(120)
                    for addition in approved {
                        guard ContinuousClock.now < deadline else {
                            throw DesktopError.failed("SSH verification reached its time limit. Review fewer endpoints at once.")
                        }
                        let current = try await access.check(addition.target.probe)
                        guard current == addition.result else {
                            throw DesktopError.failed("SSH access changed after review. Run a fresh check before adding endpoints.")
                        }
                    }
                    try Task.checkCancellation()
                    try save(approved)
                    dismiss()
                }
            } catch where !Task.isCancelled {
                issue = error.localizedDescription
            } catch {}
            if !Task.isCancelled { self.request = nil }
        }
    }

    private func submit(_ target: SSHKeyAccess.Target,
                        to group: inout TaskGroup<(Machine.ID, SSHKeyAccess.Result?)>) {
        let access = access
        group.addTask { (target.id, try? await access.check(target.probe)) }
    }
}
