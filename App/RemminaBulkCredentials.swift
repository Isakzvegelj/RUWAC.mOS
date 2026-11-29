import Foundation

enum RemminaBulkCredentials {
    struct Job: Equatable, Identifiable, Sendable {
        let id: Int
        let name: String
        let path: String
        let destination: RemminaCredentialImport.Destination
    }

    struct Import: Sendable {
        let id: UUID
        let firstImported: Machine.ID?
        let profilesAdded: Int
        let jobs: [Job]
        let source: Machine
    }

    static func validDirectory(_ value: String) -> Bool {
        (value.hasPrefix("/") || value.hasPrefix("~/")) &&
            Machine.singleLine(value, limit: 1_024)
    }

    static func jobs(for review: RemminaImport.Batch.Review, machines: [Machine],
                     groups: [MachineGroup], directory: String) -> [Job] {
        guard validDirectory(directory) else { return [] }
        let planned = machines + review.additions
        let resolver = MachineGroupResolver(groups: groups, machines: planned)
        let candidates = review.rows.compactMap { row -> Job? in
            guard let profile = row.candidate.profile else { return nil }
            let name = row.candidate.fileName
            let separator = directory.hasSuffix("/") ? "" : "/"
            let path = directory + separator + name
            guard !name.isEmpty, !name.contains("/"), RemminaCredentialImport.validSourcePath(path) else { return nil }
            let matches = planned.filter {
                $0.name == profile.name && $0.profile.group == profile.profile.group && RemminaImport.sameEndpoint(profile, $0)
            }
            guard matches.count == 1, let match = matches.first else { return nil }
            let kind: RemminaCredentialImport.Kind = profile.profile.connection == .ssh ? .ssh : .rdp
            guard let file = try? RemminaCredentialImport.Destination(profile, kind: kind),
                  let target = try? RemminaCredentialImport.Destination(resolver.resolve(match), kind: kind),
                  file.endpoint == target.endpoint else { return nil }
            return Job(id: row.id, name: profile.name, path: path, destination: target)
        }
        // More than one file for a single Keychain account needs a separate, explicit review.
        let copies = Dictionary(grouping: candidates, by: \.destination)
        return candidates.filter { copies[$0.destination]?.count == 1 }
    }
}
