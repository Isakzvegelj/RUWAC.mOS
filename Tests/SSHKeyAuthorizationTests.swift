import Foundation
import Testing
@testable import RUWAC

struct SSHKeyAuthorizationTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_KEY_AUTHORIZATION_FIXTURE"] != nil))
    func authorizesOnlyTheReviewedKeyThroughRealOpenSSH() async throws {
        let path = try #require(ProcessInfo.processInfo.environment["RUWAC_KEY_AUTHORIZATION_FIXTURE"])
        let root = URL(fileURLWithPath: path)
        let identity = root.appending(path: "selected key")
        let publicFile = root.appending(path: "selected key.pub")
        let publicKey = try String(contentsOf: publicFile, encoding: .utf8)
        let known = root.appending(path: "known").path
        let config = root.appending(path: "client")
        let endpoint = try String(contentsOf: root.appending(path: "endpoint"), encoding: .utf8).split(separator: "\n")
        let account = String(endpoint[0])
        let port = try #require(Int(endpoint[1]))
        let initial = try String(contentsOf: root.appending(path: "original"), encoding: .utf8)
        let authorized = root.appending(path: "home/.ssh/authorized_keys")
        let readAuthorized = { try String(contentsOf: authorized, encoding: .utf8) }

        let machine = Machine(name: "Generated Authorization", host: "authorization-fixture",
                              details: MachineDetails(ssh: SSHPreferences(identityFile: identity.path, knownHostsFile: known)))
        let direct = Machine(name: "Exact Key", host: "127.0.0.1", user: account, port: port, details: machine.details)
        let exact = SSHKeyAccess(configurationFile: "/dev/null")
        #expect(try await exact.check(direct).access == .notVerified)

        let review = try await SSHKeyAuthorization(machine: machine, access: SSHKeyAccess(configurationFile: config.path))
        #expect(review.route.destination == .init(host: "127.0.0.1", account: account, port: port))
        #expect(try readAuthorized() == initial)
        var stale = machine
        stale.port = port == 65_535 ? port - 1 : port + 1
        #expect(throws: DesktopError.self) { try review.terminal(for: stale) }
        try (publicKey + publicKey).write(to: publicFile, atomically: true, encoding: .utf8)
        #expect(throws: DesktopError.self) { try review.terminal(for: machine) }
        try publicKey.write(to: publicFile, atomically: true, encoding: .utf8)
        #expect(try readAuthorized() == initial)

        let launch = try review.terminal(for: machine)
        #expect(launch.arguments.contains("StrictHostKeyChecking=yes"))
        #expect(launch.arguments.contains("ControlPath=none"))
        #expect(launch.arguments.contains("-T"))
        #expect(launch.arguments.last?.contains("LOCAL-KEY-COMMENT-FIXTURE") == false)
        let output = try await SSHCommand(executable: launch.executable).run(launch.arguments, input: nil)
        #expect(String(decoding: output, as: UTF8.self).contains("Public key authorized."))
        let installed = initial + "\n" + review.key.algorithm + " " + review.key.blob + "\n"
        #expect(try readAuthorized() == installed)
        let verified = try await exact.check(direct)
        #expect(verified.access == .verified && verified.fingerprint == review.key.fingerprint)

        let restricted = initial + "\n" + "no-port-forwarding " + review.key.algorithm + " " + review.key.blob + "\n"
        try restricted.write(to: authorized, atomically: false, encoding: .utf8)
        let repeatOutput = try await SSHCommand(executable: launch.executable).run(launch.arguments, input: nil)
        #expect(String(decoding: repeatOutput, as: UTF8.self).contains("existing access rules were kept"))
        #expect(try readAuthorized() == restricted)
    }
}
