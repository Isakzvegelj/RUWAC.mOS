import Foundation
import Testing
@testable import RUWAC

struct MachineLibraryStoreTests {
    @Test func restoresADurableSingleEditAndCanRedoIt() throws {
        let suite = "MachineLibraryStoreTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let machine = Machine(name: "Original", host: "example.test")
        let imported = Machine(name: "Imported", host: "another.example.test")

        // A library saved before the Undo feature has the same on-disk format.
        preferences.set(try JSONEncoder().encode([machine]), forKey: MachineLibraryStore.libraryKey)
        store.edit { $0.append(imported) }
        store.edit { $0[0].name = "Renamed" }
        store.edit { _ in }
        MachineLibraryStore(preferences: preferences).undoOrRedo()

        #expect(try rows(preferences) == [machine, imported])
        #expect(try history(preferences).isRedo)
        store.undoOrRedo()
        #expect(try rows(preferences).map(\.name) == ["Renamed", "Imported"])

        store.edit { $0.removeFirst() }
        #expect(try rows(preferences) == [imported])
        store.undoOrRedo()
        #expect(try rows(preferences).map(\.id) == [machine.id, imported.id])
        store.edit { $0.removeLast() }
        #expect(try !history(preferences).isRedo)
        store.undoOrRedo()
        #expect(try rows(preferences).map(\.id) == [machine.id, imported.id])
    }

    @Test func keepsLiveActivityAndCertificateChangesWhenRestoringMetadata() throws {
        let suite = "MachineLibraryStoreTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        var machine = Machine(name: "Original", host: "example.test", details: MachineDetails())
        machine.details?.connection = .both
        machine.details?.rdp.host = "rdp.example.test"
        machine.details?.rdp.trust = "original pin"
        machine.details?.ssh.savedPassword = true
        store.edit { $0.append(machine) }
        store.edit {
            $0[0].name = "Renamed"
            $0[0].details?.favorite = true
        }
        let recent = Date(timeIntervalSinceReferenceDate: 100)
        store.markUsed(machine.id, at: recent)
        store.updateTrust("verified replacement", for: machine)
        store.undoOrRedo()

        let restored = try #require(try rows(preferences).first)
        #expect(restored.id == machine.id)
        #expect(restored.name == machine.name)
        #expect(!restored.profile.favorite)
        #expect(restored.profile.ssh.savedPassword == true)
        #expect(restored.profile.rdp.trust == "verified replacement")
        #expect(restored.profile.lastUsed == recent)

        store.updateTrust(nil, for: restored)
        store.undoOrRedo()
        let redone = try #require(try rows(preferences).first)
        #expect(redone.name == "Renamed")
        #expect(redone.profile.favorite)
        #expect(redone.profile.rdp.trust == nil)
        #expect(redone.profile.lastUsed == recent)
    }

    @Test func restoresOriginalEndpointWithoutRestoringAForgottenPassword() throws {
        let suite = "MachineLibraryStoreTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        var machine = Machine(name: "Original", host: "example.test", details: MachineDetails())
        machine.details?.rdp.host = "rdp.example.test"
        machine.details?.rdp.trust = "original pin"
        machine.details?.ssh.savedPassword = true
        store.edit { $0.append(machine) }
        store.edit(forgetting: machine) {
            $0[0].host = "another.example.test"
            $0[0].details?.rdp.host = "rdp2.example.test"
            $0[0].details?.ssh.savedPassword = false
        }
        let changed = try #require(try rows(preferences).first)
        #expect(changed.profile.rdp.trust == nil)
        store.updateTrust("old connection update", for: machine)
        #expect(try rows(preferences).first?.profile.rdp.trust == nil)
        store.updateTrust("new endpoint pin", for: changed)
        store.undoOrRedo()

        let restored = try #require(try rows(preferences).first)
        #expect(restored.host == machine.host)
        #expect(restored.profile.ssh.savedPassword == false)
        #expect(restored.profile.rdp.host == machine.profile.rdp.host)
        #expect(restored.profile.rdp.trust == "original pin")
        store.undoOrRedo()
        #expect(try rows(preferences).first?.profile.rdp.trust == "new endpoint pin")
    }

    @Test func credentialOnlyRemovalLeavesEarlierMetadataUndoAvailable() throws {
        let suite = "MachineLibraryStoreTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        var machine = Machine(name: "Original", host: "example.test", details: MachineDetails())
        machine.details?.ssh.savedPassword = true
        store.edit { $0.append(machine) }
        store.edit { $0[0].name = "Renamed" }
        store.edit(forgetting: machine) { $0[0].details?.ssh.savedPassword = false }
        store.undoOrRedo()

        let restored = try #require(try rows(preferences).first)
        #expect(restored.name == "Original")
        #expect(restored.profile.ssh.savedPassword == false)
    }

    private func rows(_ preferences: UserDefaults) throws -> [Machine] {
        let data = try #require(preferences.data(forKey: MachineLibraryStore.libraryKey))
        return try JSONDecoder().decode([Machine].self, from: data)
    }

    private func history(_ preferences: UserDefaults) throws -> MachineLibraryStore.History {
        let data = try #require(preferences.data(forKey: MachineLibraryStore.historyKey))
        return try JSONDecoder().decode(MachineLibraryStore.History.self, from: data)
    }
}
