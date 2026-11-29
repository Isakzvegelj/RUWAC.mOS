import CryptoKit
import Darwin
import Foundation
import SwiftUI

struct SSHKeyAuthorization: Sendable {
    struct PublicKey: Equatable, Sendable {
        let algorithm: String
        let blob: String
        let fingerprint: String

        init(identity: String) throws {
            guard !identity.isEmpty else {
                throw DesktopError.failed("Save an explicit SSH identity file in Advanced SSH first.")
            }
            let identityPath = NSString(string: identity).expandingTildeInPath
            let path = identityPath.hasSuffix(".pub") ? identityPath : identityPath + ".pub"
            let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
            guard descriptor >= 0 else { throw Self.invalid }
            let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            defer { try? file.close() }
            var stat = Darwin.stat()
            guard fstat(descriptor, &stat) == 0, stat.st_mode & S_IFMT == S_IFREG,
                  let bytes = try file.read(upToCount: 16_385), bytes.count <= 16_384,
                  let text = String(data: bytes, encoding: .utf8) else { throw Self.invalid }
            let lines = text.split(whereSeparator: \.isNewline)
            guard lines.count == 1, let line = lines.first else { throw Self.invalid }
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 2 else { throw Self.invalid }
            let algorithm = String(fields[0])
            let encoded = String(fields[1])
            guard Machine.syntax(algorithm, #"\A(?:ssh-(?:ed25519|rsa)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\z"#),
                  let binary = Data(base64Encoded: encoded), binary.count > 4 + algorithm.utf8.count,
                  binary.prefix(4).reduce(0, { ($0 << 8) | Int($1) }) == algorithm.utf8.count,
                  binary.dropFirst(4).prefix(algorithm.utf8.count).elementsEqual(algorithm.utf8) else {
                throw Self.invalid
            }
            self.algorithm = algorithm
            blob = binary.base64EncodedString()
            fingerprint = "SHA256:" + Data(SHA256.hash(data: binary)).base64EncodedString().dropLast()
        }

        private static let invalid = DesktopError.failed("The selected identity needs a readable file containing one supported SSH public key.")
    }

    let machine: Machine
    let key: PublicKey
    let route: SSHKeyAccess.AuthorizationRoute

    init(machine: Machine, access: SSHKeyAccess = SSHKeyAccess()) async throws {
        let key = try PublicKey(identity: machine.profile.ssh.identityFile)
        self.machine = machine
        self.key = key
        route = try await access.authorizationRoute(for: machine)
    }

    func terminal(for current: Machine) throws -> TerminalLaunch {
        guard current.id == machine.id,
              try TerminalLaunch.reviewedSSHConnection(current, interactive: false) ==
                TerminalLaunch.reviewedSSHConnection(machine, interactive: false),
              current.profile.ssh.savedPassword != true || SSHCredentials.samePasswordAccount(current, machine),
              try PublicKey(identity: current.profile.ssh.identityFile) == key else {
            throw DesktopError.failed("The SSH profile or public key changed. Review it again before authorizing.")
        }
        let script = try AgentScripts.read("AuthorizeSSHKey")
        let command = TerminalLaunch.shell(["python3", "-I", "-c", script, route.destination.account, key.algorithm, key.blob])
        return TerminalLaunch.authenticated(route.arguments + [command], on: current)
    }
}

struct SSHKeyAuthorizationView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var approved: SSHKeyAuthorization?
    @State private var issue: String?
    let machine: Machine
    let authorize: (SSHKeyAuthorization) throws -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Authorize SSH Public Key").font(.title2.bold())
            if let approved {
                LabeledContent("SSH destination", value: approved.route.destination.label)
                if !approved.route.jumps.isEmpty {
                    LabeledContent("Via", value: approved.route.jumps.map(\.label).joined(separator: " → "))
                }
                LabeledContent("Key fingerprint", value: approved.key.fingerprint).textSelection(.enabled)
                Text("Authorize this key for the selected account using its current SSH login. The private key stays on this Mac.")
            } else if issue == nil {
                ProgressView("Reading the selected public key and SSH route…").controlSize(.small)
            }
            if let issue { Text(issue).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Open Authorization in Terminal") {
                    guard let approved else { return }
                    do { try authorize(approved); dismiss() }
                    catch { issue = error.localizedDescription }
                }
                .disabled(approved == nil || issue != nil)
            }
        }
        .padding(20)
        .frame(width: 560)
        .task {
            do { approved = try await SSHKeyAuthorization(machine: machine) }
            catch is CancellationError {}
            catch { issue = error.localizedDescription }
        }
    }
}
