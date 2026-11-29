import CryptoKit
import Foundation
import Testing
@testable import RUWAC

struct SSHKeyAccessTests {
    @Test func reportsAuthenticationOutcomesFromTheClientLog() {
        let fingerprint = "SHA256:" + String(repeating: "A", count: 43)
        let diagnostic = #"debug1: Server accepts key: fixture ED25519 "# + fingerprint
        let verified = diagnostic + "\n" + #"Authenticated to example.test using "publickey"."#
        #expect(SSHKeyAccess.parse(status: 0, diagnostics: verified).fingerprint == fingerprint)
        #expect(SSHKeyAccess.parse(status: 0, diagnostics: diagnostic).access == .notVerified)
        #expect(SSHKeyAccess.parse(status: 255, diagnostics: "Host key verification failed.").access == .unknownHost)
        #expect(SSHKeyAccess.parse(status: 255, diagnostics: "REMOTE HOST IDENTIFICATION HAS CHANGED").access == .changedHostKey)
        #expect(SSHKeyAccess.parse(status: 255, diagnostics: "Permission denied (publickey).").access == .notVerified)
        #expect(SSHKeyAccess.parse(status: 255, diagnostics: #"Authenticated using "publickey" with partial success."#).access == .needsInteraction)
        #expect(SSHKeyAccess.parse(status: 255, diagnostics: "Permission denied (password).").access == .needsInteraction)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"] != nil))
    func verifiesExactKeyAndProtectsHostTrustOverRealOpenSSH() async throws {
        var fixture = try fixtureProfile()
        let paths = fixture.profile.ssh
        fixture.details?.ssh.savedPassword = true
        fixture.details?.ssh.startupCommand = "exit 124"
        let access = SSHKeyAccess(configurationFile: "/dev/null")
        let originalTrust = try Data(contentsOf: URL(filePath: paths.knownHostsFile))
        let result = try await access.check(fixture)
        #expect(result.access == .verified)
        let expected = try fingerprint(at: paths.identityFile + ".pub")
        #expect(result.fingerprint == expected)
        #expect(result.destination?.account == fixture.user)
        #expect(result.destination?.port == fixture.port)
        #expect(try Data(contentsOf: URL(filePath: paths.knownHostsFile)) == originalTrust)

        let root = URL(filePath: paths.knownHostsFile).deletingLastPathComponent()
        let empty = root.appending(path: "ssh-check-empty")
        try Data().write(to: empty)
        fixture.details?.ssh.knownHostsFile = empty.path
        #expect(try await access.check(fixture).access == .unknownHost)
        #expect(try Data(contentsOf: empty).isEmpty)

        let wrongTrust = root.appending(path: "ssh-check-wrong-trust")
        let identity = try String(contentsOfFile: paths.identityFile + ".pub", encoding: .utf8)
        let changedKey = "[127.0.0.1]:\(try #require(fixture.port)) " + identity
        try changedKey.write(to: wrongTrust, atomically: true, encoding: .utf8)
        fixture.details?.ssh.knownHostsFile = wrongTrust.path
        #expect(try await access.check(fixture).access == .changedHostKey)
        #expect(try String(contentsOf: wrongTrust, encoding: .utf8) == changedKey)

        fixture.details?.ssh.identityFile = root.appending(path: "host").path
        fixture.details?.ssh.knownHostsFile = paths.knownHostsFile
        #expect(try await access.check(fixture).access == .notVerified)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_SSH_JUMP_FIXTURE"] == "1"))
    func followsConfiguredJumpAndDeclinesAnArbitraryProxyCommand() async throws {
        let fixture = try fixtureProfile()
        let paths = fixture.profile.ssh
        let root = URL(filePath: paths.knownHostsFile).deletingLastPathComponent()
        let file = root.appending(path: "ssh-check-config")
        let unexpected = root.appending(path: "ssh-check-proxy-ran")
        let port = try #require(fixture.port)
        try """
        Host target multi jump second custom
            HostName 127.0.0.1
            Port \(port)
            User \(fixture.user)
            UserKnownHostsFile "\(paths.knownHostsFile)"
            IdentityFile "\(paths.identityFile)"
            IdentitiesOnly yes
        Host target
            ProxyJump jump
        Host multi
            ProxyJump jump,second
        Host custom
            ProxyCommand /usr/bin/touch \(unexpected.path)
        """.write(to: file, atomically: true, encoding: .utf8)

        let access = SSHKeyAccess(configurationFile: file.path)
        let result = try await access.check(Machine(name: "Jump", host: "target"))
        #expect(result.access == .verified)
        #expect(result.route.count == 1)
        #expect(result.fingerprint == (try fingerprint(at: paths.identityFile + ".pub")))
        let multiple = try await access.check(Machine(name: "Two jumps", host: "multi"))
        #expect(multiple.access == .verified)
        #expect(multiple.route.count == 2)
        #expect(multiple.fingerprint == result.fingerprint)
        let rejected = try await access.check(Machine(name: "Custom", host: "custom"))
        #expect(rejected.access == .needsInteraction)
        #expect(!FileManager.default.fileExists(atPath: unexpected.path))
    }

    @Test func attachesVerifiedSSHToTheSameRDPIdentityAndRejectsAStaleBatch() throws {
        let suite = "SSHKeyAccessTests.\(UUID())"
        let preferences = try #require(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let store = MachineLibraryStore(preferences: preferences)
        let machine = Machine(name: "Desktop", details: MachineDetails(
            connection: .remoteDesktop, favorite: true,
            rdp: RDPPreferences(host: "desktop.example", port: 3390, username: "rdp-user", trust: "pin")
        ))
        let target = SSHKeyAccess.Target(source: machine)
        #expect(target.probe.user.isEmpty && target.probe.port == nil)
        let result = SSHKeyAccess.Result(access: .verified, destination: .init(host: target.probe.host, account: "ssh-user", port: 2222))
        let addition = SSHKeyAccess.Addition(target: target, result: result)
        let stale = SSHKeyAccess.Addition(target: .init(source: Machine()), result: result)
        store.edit { $0.append(machine) }
        #expect(throws: DesktopError.self) { try store.addVerifiedSSH([addition, stale]) }
        #expect(try rows(preferences) == [machine])
        try store.addVerifiedSSH([addition])
        let saved = try #require(try rows(preferences).first)
        #expect(saved.id == machine.id && saved.profile.connection == .both && saved.profile.favorite)
        #expect(saved.profile.rdp == machine.profile.rdp)
        #expect(saved.host == target.probe.host && saved.user == "ssh-user" && saved.port == 2222)
        store.undoOrRedo()
        #expect(try rows(preferences) == [machine])
    }

    private func rows(_ preferences: UserDefaults) throws -> [Machine] {
        let data = try #require(preferences.data(forKey: MachineLibraryStore.libraryKey))
        return try JSONDecoder().decode([Machine].self, from: data)
    }

    private func fixtureProfile() throws -> Machine {
        let path = try #require(ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"])
        let values = try PropertyListDecoder().decode([String: Data].self, from: Data(contentsOf: URL(filePath: path)))
        let profiles = try #require(values[MachineLibraryStore.libraryKey])
        return try #require(try JSONDecoder().decode([Machine].self, from: profiles).first)
    }

    private func fingerprint(at path: String) throws -> String {
        let fields = try String(contentsOfFile: path, encoding: .utf8).split(whereSeparator: \.isWhitespace)
        let encoded = try #require(fields.dropFirst().first)
        let key = try #require(Data(base64Encoded: String(encoded)))
        return "SHA256:" + Data(SHA256.hash(data: key)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }
}
