import CryptoKit
import Foundation
import Testing
@testable import RUWAC

struct RemminaCredentialImportTests {
    private struct FedoraSecretServiceFixture: Decodable {
        let port: Int
        let identityFile: String
        let knownHostsFile: String
        let remoteDirectory: String
        let expectedSHA256: String
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_FEDORA_SECRET_SERVICE_FIXTURE"] != nil))
    func retrievesTheReviewedCredentialFromFedoraSecretService() async throws {
        let filename = try #require(ProcessInfo.processInfo.environment["RUWAC_FEDORA_SECRET_SERVICE_FIXTURE"])
        let fixture = try JSONDecoder().decode(FedoraSecretServiceFixture.self,
                                               from: Data(contentsOf: URL(filePath: filename)))
        try #require((1024...65535).contains(fixture.port))
        try #require(Machine.syntax(fixture.remoteDirectory, #"\A/tmp/ruwac-keyring-fixture\.[a-zA-Z0-9]+\z"#))
        try #require(Machine.syntax(fixture.expectedSHA256, #"\A[0-9a-f]{64}\z"#))
        let ssh = SSHPreferences(identityFile: fixture.identityFile, knownHostsFile: fixture.knownHostsFile)
        let source = Machine(name: "Fedora keyring fixture", host: "127.0.0.1", user: "fixture", port: fixture.port,
                             details: MachineDetails(ssh: ssh))
        let target = Machine(name: "Reviewed fixture", details: MachineDetails(connection: .remoteDesktop,
            rdp: RDPPreferences(host: "desk.example", port: 3390, username: "fixture", domain: "Example")))
        let destination = try RemminaCredentialImport.Destination(target, kind: .rdp)
        let migrated = try await RemminaCredentialImport.retrieve(from: source,
            path: fixture.remoteDirectory + "/valid.remmina", for: destination)
        let digest = SHA256.hash(data: Data(migrated.utf8)).map { String(format: "%02x", $0) }.joined()
        #expect(digest == fixture.expectedSHA256)

        for (profile, message) in [
            ("missing", "The selected password is missing or the Remmina keyring is locked on Linux."),
            ("other-account", "The Linux Remmina profile and the reviewed endpoint differ. Check the host, port, protocol, and account."),
            ("symlink", "The Linux source could not read the selected Remmina profile.")
        ] {
            let path = fixture.remoteDirectory + "/" + profile + ".remmina"
            await #expect(throws: DesktopError.failed(message)) {
                try await RemminaCredentialImport.retrieve(from: source, path: path, for: destination)
            }
        }
    }

    @Test func keepsProtectedOutputSeparateAndEnforcesItsBound() async throws {
        let generated = Data(UUID().uuidString.utf8)
        let result = try await SSHCommand(executable: "/bin/sh", outputLimit: 128)
            .captureSecret(["-c", "printf 'private diagnostics' >&2; exec /bin/cat"], input: generated)
        #expect(result == generated)
        do {
            _ = try await SSHCommand(executable: "/bin/cat", outputLimit: 8).captureSecret([], input: generated)
            Issue.record("Expected protected output to reach its limit.")
        } catch {
            #expect(error as? DesktopError == .outputLimit)
        }
        do {
            _ = try await SSHCommand(executable: "/bin/sh").captureSecret(
                ["-c", "printf 'private failure' >&2; exit 1"], input: Data())
            Issue.record("Expected protected capture to fail.")
        } catch {
            #expect(!error.localizedDescription.contains("private failure"))
        }
    }

    @Test func preservesExistingPasswordAndRechecksBothSavedConnectionsBeforeWriting() throws {
        let suite = "RemminaCredentialImportTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let source = Machine(name: "Source", host: "source.fixture", user: "owner")
        let target = Machine(name: "Destination", host: "ssh.fixture", user: "fixture")
        let destination = try RemminaCredentialImport.Destination(target, kind: .ssh)
        #expect(RemminaCredentialImport.matchesSSHConfig("hostname SSH.FIXTURE\nuser fixture\nport 22\n", destination.endpoint))
        #expect(!RemminaCredentialImport.matchesSSHConfig("hostname ssh.fixture\nuser fixture\nport 2022\n", destination.endpoint))
        #expect(!RemminaCredentialImport.matchesSSHConfig("hostname different.fixture\nuser fixture\nport 22\n", destination.endpoint))
        let generated = UUID().uuidString
        store.edit { $0 = [source, target] }
        let history = preferences.data(forKey: MachineLibraryStore.historyKey)
        let duplicate = try store.importRemminaPassword(generated, for: destination, confirmedSource: source) { _, _, _ in false }
        #expect(!duplicate)
        #expect(store.effectiveMachines().last?.profile.ssh.savedPassword == nil)
        #expect(preferences.data(forKey: MachineLibraryStore.historyKey) == history)
        let inserted = try store.importRemminaPassword(generated, for: destination, confirmedSource: source) { password, machine, kind in
            password == generated && machine.id == target.id && kind == .ssh
        }
        #expect(inserted)
        #expect(store.effectiveMachines().last?.profile.ssh.savedPassword == true)
        let bytes = try #require(preferences.data(forKey: MachineLibraryStore.libraryKey))
        #expect(!String(decoding: bytes, as: UTF8.self).contains(generated))
        store.undoOrRedo()
        #expect(store.effectiveMachines().last?.profile.ssh.savedPassword == nil)

        store.edit { $0[0].port = 2222 }
        #expect(throws: DesktopError.self) {
            try store.importRemminaPassword(generated, for: destination, confirmedSource: source) { _, _, _ in
                Issue.record("A changed source should prevent a Keychain write.")
                return true
            }
        }
        store.edit { $0[0] = source; $0[1].user = "changed" }
        #expect(throws: DesktopError.self) {
            try store.importRemminaPassword(generated, for: destination, confirmedSource: source) { _, _, _ in
                Issue.record("A changed destination should prevent a Keychain write.")
                return true
            }
        }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_REMMINA_CREDENTIAL_FIXTURE"] == "1"))
    func retrievesOnlyTheMatchingRemminaItemThroughAuthenticatedOpenSSH() async throws {
        let file = try #require(ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"])
        let fixture = try PropertyListDecoder().decode([String: Data].self, from: Data(contentsOf: URL(filePath: file)))
        let raw = try #require(fixture[MachineLibraryStore.libraryKey])
        let source = try #require(try JSONDecoder().decode([Machine].self, from: raw).first)
        let root = URL(filePath: source.profile.ssh.knownHostsFile).deletingLastPathComponent()
        let target = Machine(name: "Fixture", details: MachineDetails(connection: .remoteDesktop,
            rdp: RDPPreferences(host: "::1", port: 3390, username: "fixture", domain: "Example")))
        let destination = try RemminaCredentialImport.Destination(target, kind: .rdp)
        let expected = try String(contentsOf: root.appending(path: "remmina-fixture-secret"), encoding: .utf8)
        let usage = root.appending(path: "remmina-fixture-lookups")

        func write(_ name: String, account: String = "fixture", password: String = ".") throws -> URL {
            let path = root.appending(path: name + ".remmina")
            try """
            [remmina]
            name=Reviewed fixture
            protocol=RDP
            server=[0:0:0:0:0:0:0:1]:3390
            username=\(account)
            domain=Example
            password=\(password)
            """.write(to: path, atomically: true, encoding: .utf8)
            return path
        }

        let wrong = try write("wrong", account: "other")
        let nonKeyring = try write("non-keyring", password: UUID().uuidString)
        let valid = try write("valid")
        let link = root.appending(path: "link.remmina")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: valid)
        for path in [wrong, nonKeyring, link] {
            await #expect(throws: DesktopError.self) {
                try await RemminaCredentialImport.retrieve(from: source, path: path.path, for: destination)
            }
        }
        #expect(!FileManager.default.fileExists(atPath: usage.path))

        let copied = try await RemminaCredentialImport.retrieve(from: source, path: valid.path, for: destination)
        #expect(copied == expected)
        let changed = try write("changed")
        await #expect(throws: DesktopError.self) {
            try await RemminaCredentialImport.retrieve(from: source, path: changed.path, for: destination)
        }
        let sshProfile = root.appending(path: "shell.remmina")
        try """
        [remmina]
        protocol=SSH
        server=ssh.fixture
        username=fixture
        password=.
        """.write(to: sshProfile, atomically: true, encoding: .utf8)
        let sshTarget = Machine(name: "SSH", host: "ssh.fixture", user: "fixture", port: 22)
        let sshDestination = try RemminaCredentialImport.Destination(sshTarget, kind: .ssh)
        let shell = try await RemminaCredentialImport.retrieve(from: source, path: sshProfile.path, for: sshDestination)
        #expect(shell == expected)
        let calls = try String(contentsOf: usage, encoding: .utf8)
        #expect(calls.split(whereSeparator: \.isNewline) == ["valid.remmina", "changed.remmina", "shell.remmina"])
    }
}
