import Foundation

enum RemminaCredentialImport {
    enum Kind: String, CaseIterable, Identifiable, Sendable {
        case ssh = "SSH"
        case rdp = "RDP"

        var id: Self { self }
    }

    struct Destination: Hashable, Sendable {
        struct Endpoint: Codable, Hashable, Sendable {
            let protocolName: String
            let host: String
            let port: Int
            let account: String
            let domain: String

            enum CodingKeys: String, CodingKey {
                case protocolName = "protocol", host, port, account, domain
            }

            var label: String {
                let address = host.contains(":") ? "[\(host)]" : host
                let user = domain.isEmpty ? account : "\(domain)\\\(account)"
                return "\(protocolName) · \(user)@\(address):\(port)"
            }
        }

        let machineID: Machine.ID
        let kind: Kind
        let endpoint: Endpoint
        let sshKeychainAccount: String?
        let sshArguments: [String]?

        init(_ machine: Machine, kind: Kind) throws {
            machineID = machine.id
            self.kind = kind
            switch kind {
            case .ssh:
                let inherited = machine.profile.inheritance
                guard machine.profile.connection.usesSSH, !machine.user.isEmpty,
                      inherited?.connection != true || inherited?.sshCredential != true else {
                    throw DesktopError.failed("Choose a saved SSH endpoint with its own account.")
                }
                sshArguments = try machine.sshArguments()
                endpoint = Endpoint(protocolName: kind.rawValue, host: machine.host.lowercased(), port: machine.port ?? 22,
                                    account: machine.user, domain: "")
                sshKeychainAccount = SSHCredentials.endpointAccount(for: machine)
            case .rdp:
                let settings = machine.profile.rdp
                let inherited = machine.profile.inheritance
                guard machine.profile.connection.usesRDP, !settings.username.isEmpty,
                      inherited?.connection != true || inherited?.rdpCredential != true else {
                    throw DesktopError.failed("Choose a saved Remote Desktop endpoint with its own account.")
                }
                try settings.validate()
                endpoint = Endpoint(protocolName: kind.rawValue, host: settings.host.lowercased(), port: settings.port ?? 3389,
                                    account: settings.username, domain: settings.domain)
                sshKeychainAccount = nil
                sshArguments = nil
            }
        }

        static func available(for machine: Machine) -> [Destination] {
            Kind.allCases.compactMap { try? Destination(machine, kind: $0) }
        }
    }

    private struct Request: Encodable {
        let version = 1
        let path: String
        let target: Destination.Endpoint
    }

    private struct Reply: Decodable {
        let version: Int
        let password: String?
        let error: String?
    }

    static func validSourcePath(_ path: String) -> Bool {
        (path.hasPrefix("/") || path.hasPrefix("~/")) && path.lowercased().hasSuffix(".remmina") &&
            Machine.singleLine(path, limit: 1_024)
    }

    static func retrieve(from source: Machine, path: String, for destination: Destination) async throws -> String {
        guard validSourcePath(path) else { throw DesktopError.failed("Enter the absolute or ~/ path to a Remmina profile on Linux.") }
        guard let script = Bundle.main.url(forResource: "RemminaCredential", withExtension: "py", subdirectory: "Resources") else {
            throw DesktopError.failed("The Remmina credential resource is missing.")
        }
        let helper = try String(contentsOf: script, encoding: .utf8)
        try await verifyDestinationTransport(destination)
        let policy = [
            "StrictHostKeyChecking=yes", "VerifyHostKeyDNS=no", "UpdateHostKeys=no", "ControlMaster=no",
            "ControlPersist=no", "ControlPath=none", "PermitLocalCommand=no", "RemoteCommand=none",
            "RequestTTY=no", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes",
        ].flatMap { ["-o", $0] }
        let arguments = try policy + source.sshArguments() + [TerminalLaunch.shell(["python3", "-I", "-c", helper])]
        let request = try JSONEncoder().encode(Request(path: path, target: destination.endpoint))
        let output = try await SSHCommand(outputLimit: 32_768, timeout: 20).authenticated(for: source)
            .captureSecret(arguments, input: request)
        let password = try decode(output, kind: destination.kind)
        try await verifyDestinationTransport(destination)
        return password
    }

    private static func verifyDestinationTransport(_ destination: Destination) async throws {
        guard let arguments = destination.sshArguments else { return }
        let config = try await SSHCommand(outputLimit: 65_536, timeout: 4).run(["-G"] + arguments, input: nil)
        guard matchesSSHConfig(String(decoding: config, as: UTF8.self), destination.endpoint) else {
            throw DesktopError.failed("OpenSSH resolves a different destination. Use its exact host, port and username in Machines before importing.")
        }
    }

    static func matchesSSHConfig(_ configuration: String, _ endpoint: Destination.Endpoint) -> Bool {
        let fields = configuration.split(whereSeparator: \.isNewline).reduce(into: [String: String]()) { result, line in
            let pair = line.split(separator: " ", maxSplits: 1).map(String.init)
            if pair.count == 2, result[pair[0]] == nil { result[pair[0]] = pair[1] }
        }
        return fields["hostname"]?.lowercased() == endpoint.host && fields["user"] == endpoint.account &&
            fields["port"].flatMap(Int.init) == endpoint.port
    }

    static func configuredSourceMatches(_ source: Machine, current: Machine) -> Bool {
        guard source.id == current.id, let requested = try? source.sshArguments(),
              let live = try? current.sshArguments(), requested == live else { return false }
        return source.profile.ssh.savedPassword != true || SSHCredentials.samePasswordAccount(source, current)
    }

    private static func decode(_ output: Data, kind: Kind) throws -> String {
        guard let reply = try? JSONDecoder().decode(Reply.self, from: output), reply.version == 1 else {
            throw DesktopError.invalidReply
        }
        if let password = reply.password, reply.error == nil,
           !password.isEmpty, password.utf8.count <= (kind == .ssh ? 1_024 : 4_096),
           Machine.singleLine(password, limit: 4_096) { return password }
        let message: String
        switch reply.error {
        case "endpoint-changed": message = "The Linux Remmina profile and the reviewed endpoint differ. Check the host, port, protocol, and account."
        case "not-in-keyring": message = "The Linux profile does not use a Remmina password saved in Secret Service."
        case "secret-service-unavailable": message = "The Linux source needs its Secret Service tool."
        case "keyring-locked-or-missing": message = "The selected password is missing or the Remmina keyring is locked on Linux."
        case "lookup-timed-out": message = "The Linux keyring did not respond in time."
        case "invalid-password", nil: message = "The selected password is empty or unsupported."
        default: message = "The Linux source could not read the selected Remmina profile."
        }
        throw DesktopError.failed(message)
    }
}
