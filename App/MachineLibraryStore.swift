import Foundation

struct MachineLibraryStore {
    static let libraryKey = "mac-machines-v1"
    static let groupsKey = "mac-machine-groups-v1"
    static let historyKey = "mac-machines-history-v1"

    struct History: Codable {
        var rows: [Machine]
        var groups: [MachineGroup]?
        var isRedo = false
        var credentialBatch: UUID?
    }

    var preferences = UserDefaults.standard

    func loadGroups() -> [MachineGroup]? {
        guard let data = preferences.data(forKey: Self.groupsKey), !data.isEmpty else { return [] }
        return try? JSONDecoder().decode([MachineGroup].self, from: data)
    }

    func effectiveMachines() -> [Machine] {
        MachineGroupResolver(groups: loadGroups() ?? [], machines: load() ?? []).effectiveMachines
    }

    func edit(forgetting forgotten: Machine? = nil, _ change: (inout [Machine]) throws -> Void) rethrows {
        guard let current = load() else { return }
        var edited = current
        try change(&edited)
        edited = preservingActivity(in: edited, from: current, restoring: false)

        var previous = current
        let resolver = MachineGroupResolver(groups: loadGroups() ?? [], machines: current)
        if let forgotten, let index = previous.firstIndex(where: { SSHCredentials.samePasswordAccount(resolver.resolveOwnCredentials($0), forgotten) }) {
            var profile = previous[index].profile
            profile.ssh.savedPassword = false
            previous[index].details = profile
        }
        if edited == previous || edited == current {
            if edited != current { write(edited) }
            if let forgotten { removeForgottenPasswordReference(for: forgotten) }
        } else {
            write(edited, history: History(rows: previous))
        }
    }

    private func checkedRemminaReview(
        _ batch: RemminaImport.Batch, approved: RemminaImport.Batch.Review, in rows: [Machine]
    ) throws -> RemminaImport.Batch.Review {
        let current = batch.review(in: rows)
        guard current.additions.map(\.id) == approved.additions.map(\.id) else {
            throw DesktopError.failed("The library changed during review. Review the updated list before importing.")
        }
        guard !current.exceedsLibraryLimit else {
            throw DesktopError.failed("This import would exceed the 1,000-profile library limit.")
        }
        return current
    }

    func importRemmina(_ batch: RemminaImport.Batch, reviewed: RemminaImport.Batch.Review) throws -> Machine.ID {
        guard let rows = load() else { throw DesktopError.failed("The Machines library is unavailable.") }
        let additions = try checkedRemminaReview(batch, approved: reviewed, in: rows).additions
        guard let first = additions.first else { throw DesktopError.failed("There are no new profiles to add to the library.") }
        write(rows + additions, history: History(rows: rows))
        return first.id
    }

    func beginRemminaCredentialBatch(
        _ batch: RemminaImport.Batch, reviewed: RemminaImport.Batch.Review,
        approvedJobs: [RemminaBulkCredentials.Job], source: Machine, directory: String
    ) throws -> RemminaBulkCredentials.Import {
        guard let rows = load(), let groups = loadGroups(), let savedSource = rows.first(where: { $0.id == source.id }) else {
            throw DesktopError.failed("The Machines library or selected Linux source is unavailable.")
        }
        let review = try checkedRemminaReview(batch, approved: reviewed, in: rows)
        let currentSource = MachineGroupResolver(groups: groups, machines: rows).resolve(savedSource)
        let jobs = RemminaBulkCredentials.jobs(for: review, machines: rows, groups: groups, directory: directory)
        guard !jobs.isEmpty, jobs == approvedJobs,
              RemminaCredentialImport.configuredSourceMatches(source, current: currentSource) else {
            throw DesktopError.failed("The reviewed Linux source or password destinations changed. Review the updated list.")
        }
        let id = UUID()
        let additions = review.additions
        if !additions.isEmpty {
            write(rows + additions, history: History(rows: rows, credentialBatch: id))
        }
        // Keep the source's authentication unchanged until its own password is the last job.
        let changesSource: (RemminaBulkCredentials.Job) -> Bool = {
            $0.destination.machineID == currentSource.id && $0.destination.kind == .ssh
        }
        let orderedJobs = jobs.filter { !changesSource($0) } + jobs.filter(changesSource)
        return RemminaBulkCredentials.Import(id: id, firstImported: additions.first?.id, profilesAdded: additions.count,
                                             jobs: orderedJobs, source: currentSource)
    }

    private func checkedRemminaPasswordDestination(
        _ destination: RemminaCredentialImport.Destination, source: Machine
    ) throws -> (rows: [Machine], index: Int, target: Machine) {
        guard let machines = load(), let groups = loadGroups(),
              let index = machines.firstIndex(where: { $0.id == destination.machineID }),
              let rawSource = machines.first(where: { $0.id == source.id }) else {
            throw DesktopError.failed("The Linux source or destination is no longer in Machines.")
        }
        let resolver = MachineGroupResolver(groups: groups, machines: machines)
        let current = resolver.resolve(machines[index])
        guard try RemminaCredentialImport.Destination(current, kind: destination.kind) == destination,
              RemminaCredentialImport.configuredSourceMatches(source, current: resolver.resolve(rawSource)) else {
            throw DesktopError.failed("The saved connection changed during import. Review it and try again.")
        }
        return (machines, index, current)
    }

    func recheckRemminaPasswordDestination(_ destination: RemminaCredentialImport.Destination, source: Machine) throws {
        _ = try checkedRemminaPasswordDestination(destination, source: source)
    }

    func importRemminaPassword(
        _ password: String, for destination: RemminaCredentialImport.Destination, confirmedSource: Machine,
        credentialBatch: UUID? = nil, insert: ((String, Machine, RemminaCredentialImport.Kind) throws -> Bool)? = nil
    ) throws -> Bool {
        let (machines, index, current) = try checkedRemminaPasswordDestination(destination, source: confirmedSource)
        guard try (insert ?? Self.insertCredential)(password, current, destination.kind) else { return false }
        if destination.kind == .ssh, machines[index].profile.ssh.savedPassword != true {
            var updated = machines
            var profile = machines[index].profile
            profile.ssh.savedPassword = true
            updated[index].details = profile
            let currentHistory = preferences.data(forKey: Self.historyKey).flatMap {
                try? JSONDecoder().decode(History.self, from: $0)
            }
            let coalesces = credentialBatch != nil && currentHistory?.credentialBatch == credentialBatch &&
                currentHistory?.isRedo == false
            write(updated, history: coalesces ? nil : History(rows: machines, credentialBatch: credentialBatch))
        }
        return true
    }

    private static func insertCredential(
        _ password: String, on machine: Machine, kind: RemminaCredentialImport.Kind
    ) throws -> Bool {
        switch kind {
        case .ssh: try SSHCredentials.insertPasswordIfMissing(password, for: machine)
        case .rdp: try RDPKeychain.insertServicePasswordIfMissing(password, for: machine)
        }
    }

    func addVerifiedSSH(_ additions: [SSHKeyAccess.Addition]) throws {
        guard !additions.isEmpty else { return }
        var applied = false
        let groups = loadGroups() ?? []
        try edit { rows in
            let resolver = MachineGroupResolver(groups: groups, machines: rows)
            for addition in additions {
                guard let index = rows.firstIndex(where: { $0.id == addition.id }),
                      SSHKeyAccess.Target(source: rows[index], resolve: resolver.resolve).probe == addition.target.probe,
                      let updated = addition.applying(to: rows[index]) else {
                    throw DesktopError.failed("A saved machine changed after review. Run a fresh check.")
                }
                rows[index] = updated
            }
            applied = true
        }
        guard applied else { throw DesktopError.failed("The Machines library is unavailable.") }
    }

    enum GroupEdit {
        case save(MachineGroup, previous: MachineGroup?)
        case duplicate(MachineGroup, original: MachineGroup)
        case delete(MachineGroup, openMachines: Set<Machine.ID>)
    }

    func editGroups(_ change: GroupEdit) throws {
        guard let savedGroups = loadGroups(), let savedRows = load() else {
            throw DesktopError.failed("The saved group library could not be read.")
        }
        var groups = savedGroups
        var rows = savedRows

        func requireSource(_ group: MachineGroup) throws {
            guard groups.contains(group) else {
                throw DesktopError.failed("This group changed in another window. Reopen its settings.")
            }
        }

        switch change {
        case .save(let edited, let previous):
            if let previous {
                try requireSource(previous)
                if edited.path != previous.path {
                    let prefix = previous.path.count
                    for index in groups.indices where MachineGroup.contains(groups[index].path, in: previous.path) {
                        groups[index].path = edited.path + groups[index].path.dropFirst(prefix)
                    }
                    moveMembers(in: &rows, from: previous.path, to: edited.path)
                }
                if let index = groups.firstIndex(where: { $0.id == previous.id }) { groups[index] = edited }
            } else {
                groups.append(edited)
            }
        case .duplicate(let edited, let original):
            try requireSource(original)
            guard edited.path != original.path else {
                throw DesktopError.failed("Choose a different path for the duplicate group.")
            }
            let children = savedGroups.filter { $0.id != original.id && MachineGroup.contains($0.path, in: original.path) }
            groups.append(edited)
            groups.append(contentsOf: children.map {
                var copy = $0
                copy.id = UUID()
                copy.path = edited.path + $0.path.dropFirst(original.path.count)
                return copy
            })
            var copies = savedRows.filter { MachineGroup.contains($0.profile.group, in: original.path) }
            moveMembers(in: &copies, from: original.path, to: edited.path)
            rows.append(contentsOf: copies.map {
                var copy = $0
                copy.id = UUID()
                copy.details?.ssh.savedPassword = nil
                copy.details?.lastUsed = nil
                return copy
            })
        case .delete(let group, let openMachines):
            try requireSource(group)
            guard !rows.contains(where: { MachineGroup.contains($0.profile.group, in: group.path) && openMachines.contains($0.id) }) else {
                throw DesktopError.failed("Close this group’s open machine views before deleting its profiles.")
            }
            groups.removeAll { MachineGroup.contains($0.path, in: group.path) }
            rows.removeAll { MachineGroup.contains($0.profile.group, in: group.path) }
        }
        guard Set(groups.map(\.path)).count == groups.count, Set(groups.map(\.id)).count == groups.count else {
            throw DesktopError.failed("A group already uses this path.")
        }
        guard groups.count <= 1_000, rows.count <= 1_000,
              rows.allSatisfy({ Machine.singleLine($0.profile.group, limit: 1_024) }) else {
            throw DesktopError.failed("The change exceeds the group or machine library limit.")
        }
        for group in groups { try group.validate() }
        guard groups != savedGroups || rows != savedRows else { return }
        write(rows, groups: groups, history: History(rows: savedRows, groups: savedGroups))
    }

    private func moveMembers(in rows: inout [Machine], from old: String, to new: String) {
        for index in rows.indices where MachineGroup.contains(rows[index].profile.group, in: old) {
            var profile = rows[index].profile
            profile.group = new + profile.group.dropFirst(old.count)
            rows[index].details = profile
        }
    }

    func undoOrRedo() {
        guard let current = load(),
              let data = preferences.data(forKey: Self.historyKey),
              let history = try? JSONDecoder().decode(History.self, from: data) else { return }
        let restored = preservingActivity(in: history.rows, from: current, restoring: true)
        let groups: [MachineGroup]?
        if history.groups != nil {
            guard let currentGroups = loadGroups() else { return }
            groups = currentGroups
        } else {
            groups = nil
        }
        write(restored, groups: history.groups, history: History(rows: current, groups: groups, isRedo: !history.isRedo))
    }

    func addQuickMachine(_ machine: Machine) throws {
        try machine.validate()
        var saved = false
        try edit { rows in
            guard rows.count < 1_000, !rows.contains(where: { $0.id == machine.id }) else {
                throw DesktopError.failed("The Machines library could not add another profile.")
            }
            rows.append(machine)
            saved = true
        }
        guard saved else { throw DesktopError.failed("The Machines library is unavailable.") }
    }

    func toggleFavorite(_ id: Machine.ID) {
        edit { rows in
            guard let index = rows.firstIndex(where: { $0.id == id }) else { return }
            var profile = rows[index].profile
            profile.favorite.toggle()
            rows[index].details = profile
        }
    }

    func markUsed(_ id: Machine.ID, at time: Date = .now, usedSSH: Bool = false) {
        guard var rows = load(), let index = rows.firstIndex(where: { $0.id == id }) else { return }
        var profile = rows[index].profile
        profile.lastUsed = time
        if usedSSH { profile.lastSSHUsed = time }
        rows[index].details = profile
        write(rows)
    }

    func updateTrust(_ trust: String?, for opened: Machine) {
        guard var rows = load(), let index = rows.firstIndex(where: { $0.id == opened.id }),
              sameRDPEndpoint(rows[index].profile.rdp, opened.profile.rdp) else { return }
        var profile = rows[index].profile
        profile.rdp.trust = trust
        profile.rdp.useSystemTrust = trust == nil ? true : nil
        rows[index].details = profile
        write(rows)
    }

    private func load() -> [Machine]? {
        guard let data = preferences.data(forKey: Self.libraryKey), !data.isEmpty else { return [] }
        return try? JSONDecoder().decode([Machine].self, from: data)
    }

    private func preservingActivity(in rows: [Machine], from current: [Machine], restoring: Bool) -> [Machine] {
        rows.map { row in
            guard let live = current.first(where: { $0.id == row.id }) else { return row }
            var profile = row.profile
            profile.lastUsed = live.profile.lastUsed
            profile.lastSSHUsed = live.profile.lastSSHUsed
            if sameRDPEndpoint(profile.rdp, live.profile.rdp) {
                profile.rdp.trust = live.profile.rdp.trust
                profile.rdp.useSystemTrust = live.profile.rdp.useSystemTrust
            } else if !restoring {
                profile.rdp.trust = nil
                profile.rdp.useSystemTrust = nil
            }
            guard profile != row.profile else { return row }
            var updated = row
            updated.details = profile
            return updated
        }
    }

    private func sameRDPEndpoint(_ a: RDPPreferences, _ b: RDPPreferences) -> Bool {
        a.host == b.host && a.port == b.port
    }

    private func removeForgottenPasswordReference(for forgotten: Machine) {
        guard let data = preferences.data(forKey: Self.historyKey),
              var history = try? JSONDecoder().decode(History.self, from: data),
              let index = history.rows.firstIndex(where: { $0.id == forgotten.id }) else { return }
        let resolver = MachineGroupResolver(groups: history.groups ?? loadGroups() ?? [], machines: history.rows)
        guard SSHCredentials.samePasswordAccount(resolver.resolveOwnCredentials(history.rows[index]), forgotten) else { return }
        var profile = history.rows[index].profile
        profile.ssh.savedPassword = false
        history.rows[index].details = profile
        guard let encoded = try? JSONEncoder().encode(history) else { return }
        preferences.set(encoded, forKey: Self.historyKey)
    }

    private func write(_ rows: [Machine], groups: [MachineGroup]? = nil, history: History? = nil) {
        let encoder = JSONEncoder()
        guard let data = try? encoder.encode(rows) else { return }
        let historyData = history.flatMap { try? encoder.encode($0) }
        let groupData = groups.flatMap { try? encoder.encode($0) }
        guard (history == nil || historyData != nil), (groups == nil || groupData != nil) else { return }
        if let historyData { preferences.set(historyData, forKey: Self.historyKey) }
        if let groupData { preferences.set(groupData, forKey: Self.groupsKey) }
        preferences.set(data, forKey: Self.libraryKey)
    }
}
