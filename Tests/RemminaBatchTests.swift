import Foundation
import Testing
@testable import RUWAC

struct RemminaBatchTests {
    @Test func reviewsAChosenFolderAndFilesWithoutFollowingLinksOrReadingOtherFileTypes() throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "ruwac-remmina-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }

        let first = directory.appending(path: "01.remmina")
        try profile("Office", server: "test.example:22").write(to: first, atomically: true, encoding: .utf8)
        try profile("Office", server: "TEST.EXAMPLE").write(to: directory.appending(path: "02.remmina"),
                                                           atomically: true, encoding: .utf8)
        try profile("Alternative", server: "test.example", protocolName: "RDP").write(
            to: directory.appending(path: "03.remmina"), atomically: true, encoding: .utf8)
        try profile("Unsupported", server: "test.example", protocolName: "VNC").write(
            to: directory.appending(path: "04.remmina"), atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(at: directory.appending(path: "05.remmina"), withDestinationURL: first)
        try Data(repeating: 65, count: 262_145).write(to: directory.appending(path: "06.remmina"))
        try profile("Ignore", server: "test.example").write(
            to: directory.appending(path: "ignore.txt"), atomically: true, encoding: .utf8)
        let nested = directory.appending(path: "nested")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: false)
        try profile("Nested", server: "test.example").write(
            to: nested.appending(path: "07.remmina"), atomically: true, encoding: .utf8)

        guard case .single(let single) = try RemminaImport.readSelection([first]) else {
            Issue.record("Expected the single-profile review.")
            return
        }
        #expect(single.name == "Office")
        guard case .batch(let batch) = try RemminaImport.readSelection([directory, first]) else {
            Issue.record("Expected the batch review.")
            return
        }
        let review = batch.review(in: [])
        #expect(review.rows.map(\.candidate.fileName) == [
            "01.remmina", "02.remmina", "03.remmina", "04.remmina", "05.remmina", "06.remmina",
        ])
        #expect(review.additions.map(\.name) == ["Office", "Alternative"])
        #expect(review.duplicates == 1)
        #expect(review.unreadable == 3)
        let encoded = String(decoding: try JSONEncoder().encode(review.additions), as: UTF8.self)
        #expect(!encoded.contains("dummy-password"))
        #expect(!encoded.contains("fixture-key"))
    }

    @Test func commitsOneApprovedBatchAndRestoresExistingProfilesThroughUndoAndRedo() throws {
        let suite = "RemminaBatchTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let duplicate = try RemminaImport.parse(profile("Existing", server: "saved.example:3389", protocolName: "RDP"),
                                               fallbackName: "Duplicate")
        var existing = duplicate
        existing.id = UUID()
        existing.details?.connection = .both
        existing.host = "shell.example"
        existing.details?.rdp.trust = "verified-pin"
        existing.details?.favorite = true
        existing.details?.ssh.savedPassword = true
        store.edit { $0.append(existing) }

        let ssh = try RemminaImport.parse(profile("SSH", server: "new.example"), fallbackName: "SSH")
        let rdp = try RemminaImport.parse(profile("RDP", server: "new.example", protocolName: "RDP"), fallbackName: "RDP")
        let batch = batch(of: [duplicate, ssh, rdp])
        let review = batch.review(in: [existing])
        #expect(review.duplicates == 1)
        #expect(try store.importRemmina(batch, reviewed: review) == ssh.id)
        #expect(try saved(in: preferences) == [existing, ssh, rdp])
        store.undoOrRedo()
        #expect(try saved(in: preferences) == [existing])
        store.undoOrRedo()
        #expect(try saved(in: preferences) == [existing, ssh, rdp])
    }

    @Test func rejectsAChangedImportPlanWithoutWritingAndChecksTheLibraryLimit() throws {
        let suite = "RemminaBatchTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let ssh = try RemminaImport.parse(profile("SSH", server: "new.example"), fallbackName: "SSH")
        let rdp = try RemminaImport.parse(profile("RDP", server: "new.example", protocolName: "RDP"), fallbackName: "RDP")
        let batch = batch(of: [ssh, rdp])
        let originalReview = batch.review(in: [])
        var existing = ssh
        existing.id = UUID()
        store.edit { $0.append(existing) }
        let oldHistory = preferences.data(forKey: MachineLibraryStore.historyKey)
        #expect(throws: DesktopError.self) { try store.importRemmina(batch, reviewed: originalReview) }
        #expect(try saved(in: preferences) == [existing])
        #expect(preferences.data(forKey: MachineLibraryStore.historyKey) == oldHistory)

        let full = (0..<1_000).map { Machine(name: "Fixture \($0)", host: "fixture.example") }
        #expect(batch.review(in: full).exceedsLibraryLimit)
        #expect(!batch.review(in: Array(full.dropLast(2))).exceedsLibraryLimit)
    }

    private func saved(in preferences: UserDefaults) throws -> [Machine] {
        let data = try #require(preferences.data(forKey: MachineLibraryStore.libraryKey))
        return try JSONDecoder().decode([Machine].self, from: data)
    }

    private func batch(of profiles: [Machine]) -> RemminaImport.Batch {
        RemminaImport.Batch(candidates: profiles.enumerated().map { offset, profile in
            RemminaImport.Batch.Candidate(id: offset, fileName: "fixture-\(offset).remmina", profile: profile)
        })
    }

    private func profile(_ name: String, server: String, protocolName: String = "SSH") -> String {
        """
        [remmina]
        name=\(name)
        group=Fixture
        server=\(server)
        protocol=\(protocolName)
        username=fixture
        password=dummy-password
        ssh_privatekey=/tmp/fixture-key
        """
    }
}
