import Foundation
import Testing
@testable import RUWAC

struct RemminaBulkCredentialsTests {
    @Test func plansOnlyUniqueMatchesForTheReviewedEndpointAndAccount() throws {
        let desktop = rdp("Desktop", host: "rdp.fixture", account: "person")
        let existing = rdp("Desktop", host: "rdp.fixture", account: "person")
        let wrongUser = rdp("Desktop", host: "rdp.fixture", account: "other")
        let newShell = ssh("New shell", host: "ssh.fixture")
        let ambiguous = ssh("Ambiguous", host: "ambiguous.fixture")
        let firstAmbiguous = ssh("Ambiguous", host: "ambiguous.fixture")
        let secondAmbiguous = ssh("Ambiguous", host: "ambiguous.fixture")
        let unsafeName = ssh("Nested filename", host: "nested.fixture")
        let source = [existing, firstAmbiguous, secondAmbiguous]
        let input = batch([("desktop.remmina", desktop), ("different-account.remmina", wrongUser),
                           ("ssh.remmina", newShell), ("ambiguous.remmina", ambiguous),
                           ("nested/file.remmina", unsafeName)])
        let review = input.review(in: source)
        let jobs = RemminaBulkCredentials.jobs(for: review, machines: source, groups: [], directory: "~/remmina")
        #expect(jobs.map(\.destination.machineID) == [existing.id, newShell.id])
        #expect(jobs.map(\.path) == ["~/remmina/desktop.remmina", "~/remmina/ssh.remmina"])
        #expect(jobs.map(\.destination.kind) == [.rdp, .ssh])
        #expect(RemminaBulkCredentials.jobs(for: review, machines: source, groups: [], directory: "relative").isEmpty)

        let repeated = batch([("desktop-a.remmina", desktop), ("desktop-b.remmina", desktop)])
        #expect(RemminaBulkCredentials.jobs(for: repeated.review(in: source), machines: source,
                                         groups: [], directory: "/fixture").isEmpty)
    }

    @Test func coalescesMetadataAndPasswordFlagsInOneUndoAndKeepsTheSourceUntilLast() throws {
        let suite = "RemminaBulkCredentialsTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let source = ssh("Source", host: "source.fixture")
        let first = ssh("First", host: "first.fixture")
        let second = ssh("Second", host: "second.fixture")
        let before = [source]
        store.edit { $0 = before }
        let input = batch([("source.remmina", source), ("first.remmina", first), ("second.remmina", second)])
        let review = input.review(in: before)
        let jobs = RemminaBulkCredentials.jobs(for: review, machines: before, groups: [], directory: "/fixtures")
        let run = try store.beginRemminaCredentialBatch(input, reviewed: review, approvedJobs: jobs, source: source,
                                                       directory: "/fixtures")
        #expect(run.profilesAdded == 2)
        #expect(run.jobs.map(\.destination.machineID) == [first.id, second.id, source.id])
        for job in run.jobs {
            try store.recheckRemminaPasswordDestination(job.destination, source: run.source)
            let inserted = try store.importRemminaPassword(UUID().uuidString, for: job.destination,
                confirmedSource: run.source, credentialBatch: run.id) { _, _, _ in true }
            #expect(inserted)
        }
        #expect(store.effectiveMachines().count == 3)
        #expect(store.effectiveMachines().allSatisfy { $0.profile.ssh.savedPassword == true })
        store.undoOrRedo()
        #expect(store.effectiveMachines() == before)
        store.undoOrRedo()
        #expect(store.effectiveMachines().count == 3)
        #expect(store.effectiveMachines().allSatisfy { $0.profile.ssh.savedPassword == true })
    }

    @Test func importsExistingPasswordsWhenThereAreNoNewProfilesAndRefusesStalePlans() throws {
        let suite = "RemminaBulkCredentialsTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let source = ssh("Source", host: "source.fixture")
        let target = ssh("Existing", host: "existing.fixture")
        let rows = [source, target]
        store.edit { $0 = rows }
        let input = batch([("existing.remmina", target)])
        let review = input.review(in: rows)
        let jobs = RemminaBulkCredentials.jobs(for: review, machines: rows, groups: [], directory: "/fixtures")
        store.edit { $0[0].port = 2222 }
        #expect(throws: DesktopError.self) {
            try store.beginRemminaCredentialBatch(input, reviewed: review, approvedJobs: jobs, source: source,
                                                  directory: "/fixtures")
        }
        store.edit { $0 = rows }
        let run = try store.beginRemminaCredentialBatch(input, reviewed: review, approvedJobs: jobs, source: source,
                                                       directory: "/fixtures")
        #expect(run.profilesAdded == 0 && run.firstImported == nil)
        let job = try #require(run.jobs.first)
        let preserved = try store.importRemminaPassword(UUID().uuidString, for: job.destination,
            confirmedSource: source, credentialBatch: run.id) { _, _, _ in false }
        #expect(!preserved)
        #expect(store.effectiveMachines() == rows)
        let inserted = try store.importRemminaPassword(UUID().uuidString, for: job.destination,
            confirmedSource: source, credentialBatch: run.id) { _, _, _ in true }
        #expect(inserted)
        store.undoOrRedo()
        #expect(store.effectiveMachines() == rows)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_REMMINA_CREDENTIAL_FIXTURE"] == "1"))
    func bulkMigrationKeepsSuccessfulCopiesAndMetadataWhenOneRemoteFileChanged() async throws {
        let file = try #require(ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"])
        let fixture = try PropertyListDecoder().decode([String: Data].self, from: Data(contentsOf: URL(filePath: file)))
        let raw = try #require(fixture[MachineLibraryStore.libraryKey])
        let source = try #require(try JSONDecoder().decode([Machine].self, from: raw).first)
        let fixtureRoot = URL(filePath: source.profile.ssh.knownHostsFile).deletingLastPathComponent()
        let root = fixtureRoot.appending(path: "bulk-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.copyItem(at: fixtureRoot.appending(path: "remmina-fixture-secret"),
                                         to: root.appending(path: "remmina-fixture-secret"))

        let office = ssh("Office", host: "bulk-shell.fixture")
        let desktop = rdp("Desktop", host: "bulk-desktop.fixture", account: "person")
        let changed = rdp("Changed", host: "bulk-changed.fixture", account: "person")
        let files = [("bulk-shell.remmina", office, "fixture"), ("bulk-desktop.remmina", desktop, "person"),
                     ("bulk-changed.remmina", changed, "other")]
        for (name, profile, account) in files {
            let shell = profile.profile.connection == .ssh
            let address = shell ? profile.host : profile.profile.rdp.host
            try """
            [remmina]
            protocol=\(shell ? "SSH" : "RDP")
            server=\(address)
            username=\(account)
            password=.
            """.write(to: root.appending(path: name), atomically: true, encoding: .utf8)
        }

        let suite = "RemminaBulkCredentialsTests.real.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let rows = [source, desktop]
        store.edit { $0 = rows }
        let input = batch(files.map { ($0.0, $0.1) })
        let review = input.review(in: rows)
        let jobs = RemminaBulkCredentials.jobs(for: review, machines: rows, groups: [], directory: root.path)
        let run = try store.beginRemminaCredentialBatch(input, reviewed: review, approvedJobs: jobs, source: source,
                                                       directory: root.path)
        let expected = try String(contentsOf: root.appending(path: "remmina-fixture-secret"), encoding: .utf8)
        var imports: [Machine.ID] = []
        var failed: [Machine.ID] = []
        for job in run.jobs {
            do {
                try store.recheckRemminaPasswordDestination(job.destination, source: source)
                let secret = try await RemminaCredentialImport.retrieve(from: source, path: job.path, for: job.destination)
                _ = try store.importRemminaPassword(secret, for: job.destination, confirmedSource: source,
                                                    credentialBatch: run.id) { password, machine, _ in
                    #expect(password == expected)
                    imports.append(machine.id)
                    return true
                }
            } catch {
                failed.append(job.destination.machineID)
            }
        }
        #expect(imports == [office.id, desktop.id])
        #expect(failed == [changed.id])
        #expect(store.effectiveMachines().contains(where: { $0.id == changed.id }))
        #expect(store.effectiveMachines().first(where: { $0.id == office.id })?.profile.ssh.savedPassword == true)
        store.undoOrRedo()
        #expect(store.effectiveMachines() == rows)
    }

    private func batch(_ files: [(String, Machine)]) -> RemminaImport.Batch {
        RemminaImport.Batch(candidates: files.enumerated().map { index, file in
            .init(id: index, fileName: file.0, profile: file.1)
        })
    }

    private func ssh(_ name: String, host: String) -> Machine {
        Machine(name: name, host: host, user: "fixture", port: 22)
    }

    private func rdp(_ name: String, host: String, account: String) -> Machine {
        Machine(name: name, details: MachineDetails(connection: .remoteDesktop,
            rdp: RDPPreferences(host: host, username: account)))
    }
}
