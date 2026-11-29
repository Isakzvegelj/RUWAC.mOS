import Foundation

struct SSHKeyAccess: Sendable {
    enum Access: Equatable, Sendable {
        case verified, notVerified, unknownHost, changedHostKey, needsInteraction, unavailable
    }

    struct Destination: Equatable, Sendable {
        let host: String
        let account: String
        let port: Int

        var label: String {
            let address = host.contains(":") ? "[\(host)]" : host
            return "\(account)@\(address):\(port)"
        }
    }

    struct Result: Equatable, Sendable {
        let access: Access
        var destination: Destination?
        var route: [Destination] = []
        var fingerprint: String?
        var issue: String?

        var message: String {
            if let issue { return issue }
            switch access {
            case .verified: return fingerprint.map { "Verified key login · \($0)" } ?? "Verified key login"
            case .notVerified: return "Public-key login was not verified."
            case .unknownHost: return "Host key has no verified match."
            case .changedHostKey: return "Host key changed. Verify the server identity."
            case .needsInteraction: return "SSH requires interactive authentication."
            case .unavailable: return "SSH is unreachable or the check timed out."
            }
        }
    }

    struct Target: Identifiable, Sendable {
        let source: Machine
        let probe: Machine

        var id: Machine.ID { source.id }
        var addsEndpoint: Bool { !source.profile.connection.usesSSH }

        init(source: Machine, resolve: (Machine) -> Machine = { $0 }) {
            self.source = source
            if source.profile.connection.usesSSH {
                probe = resolve(source)
            } else {
                var settings = MachineDetails(group: source.profile.group)
                settings.inheritance = source.profile.inheritance
                settings.inheritance?.sshCredential = false
                let candidate = Machine(id: source.id, name: source.name, host: source.profile.rdp.host, details: settings)
                probe = resolve(candidate)
            }
        }
    }

    struct Addition: Identifiable, Sendable {
        let target: Target
        let result: Result

        var id: Machine.ID { target.id }

        func applying(to current: Machine) -> Machine? {
            guard target.addsEndpoint, result.access == .verified, let destination = result.destination,
                  current.id == target.id, current.profile.connection == .remoteDesktop,
                  current.profile.rdp.host == target.source.profile.rdp.host,
                  current.profile.group == target.source.profile.group,
                  current.profile.inheritance == target.source.profile.inheritance else { return nil }
            var updated = current
            var details = current.profile
            details.connection = .both
            details.ssh = SSHPreferences()
            details.inheritance?.sshCredential = false
            updated.details = details
            // Keep the alias and pin the checked account and port to this profile.
            updated.host = target.probe.host
            updated.user = destination.account
            updated.port = destination.port
            guard (try? updated.validate()) != nil else { return nil }
            return updated
        }
    }

    private struct Plan: Equatable {
        let arguments: [String]
        let destination: Destination
        let route: [Destination]
        let configuration: [String]
    }

    var configurationFile: String?

    private static let policy = [
        "BatchMode=yes", "ControlMaster=no", "ControlPath=none", "ControlPersist=no",
        "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "PubkeyAuthentication=yes",
        "PreferredAuthentications=publickey", "HostbasedAuthentication=no", "GSSAPIAuthentication=no",
        "StrictHostKeyChecking=yes", "CheckHostIP=no", "VerifyHostKeyDNS=no", "UpdateHostKeys=no",
        "AddKeysToAgent=no", "ConnectTimeout=6", "ForwardAgent=no", "ForwardX11=no",
        "ClearAllForwardings=yes", "RequestTTY=no", "PermitLocalCommand=no", "RemoteCommand=none",
        "NumberOfPasswordPrompts=0", "ProxyUseFdpass=no",
    ].flatMap { ["-o", $0] }

    func check(_ machine: Machine) async throws -> Result {
        var keys = machine
        var details = keys.profile
        details.ssh.savedPassword = false
        keys.details = details
        keys.groupCredentials = nil
        do {
            let arguments = try keys.sshArguments()
            let before = try await resolve(arguments, deadline: ContinuousClock.now + .seconds(8))
            let captured = try await command(timeout: 15).captureSSHDiagnostics(
                Self.policy + ["-o", "LogLevel=DEBUG1"] + before.arguments + ["true"]
            )
            let after = try await resolve(arguments, deadline: ContinuousClock.now + .seconds(8))
            guard before == after else {
                return Result(access: .needsInteraction, issue: "The OpenSSH route changed during verification.")
            }
            var result = Self.parse(status: captured.status, diagnostics: String(decoding: captured.output, as: UTF8.self))
            result.destination = before.destination
            result.route = before.route
            return result
        } catch is CancellationError {
            throw CancellationError()
        } catch DesktopError.timeout {
            return Result(access: .unavailable)
        } catch DesktopError.failed(let message) {
            return Result(access: .needsInteraction, issue: message)
        } catch {
            return Result(access: .unavailable, issue: "The SSH key check could not be completed.")
        }
    }

    struct AuthorizationRoute: Sendable {
        let destination: Destination
        let jumps: [Destination]
        let arguments: [String]
    }

    func authorizationRoute(for machine: Machine) async throws -> AuthorizationRoute {
        let base = try TerminalLaunch.reviewedSSHConnection(machine, interactive: false)
        let plan = try await resolve(base, deadline: ContinuousClock.now + .seconds(8))
        let endpoint = plan.destination
        // Retain the alias for SSH identity and trust settings, but pin the reviewed transport.
        let pinned = ["-o", "HostName=\(endpoint.host)", "-l", endpoint.account, "-p", String(endpoint.port),
                      "-o", "ProxyUseFdpass=no"]
        let direct = plan.route.isEmpty ? ["-o", "ProxyCommand=none"] : []
        let configuration = configurationFile.map { ["-F", $0] } ?? []
        return AuthorizationRoute(destination: endpoint, jumps: plan.route,
                                  arguments: configuration + pinned + direct + plan.arguments)
    }

    private func command(timeout: TimeInterval) -> SSHCommand {
        SSHCommand(fixedArguments: configurationFile.map { ["-F", $0] } ?? [], timeout: timeout,
                   environment: ["LC_ALL": "C", "SSH_ASKPASS_REQUIRE": "never", "SSH_ASKPASS": "/usr/bin/false"])
    }

    private func resolve(_ base: [String], carrying preceding: [String]? = nil,
                         deadline: ContinuousClock.Instant, depth: Int = 0) async throws -> Plan {
        guard depth <= 8, ContinuousClock.now < deadline else {
            throw DesktopError.failed("The SSH jump route exceeds the verification limit.")
        }
        // A preceding list is an explicit route inherited from the target's ProxyJump.
        let routeOverride = preceding == nil ? [] : ["-o", "ProxyJump=none", "-o", "ProxyCommand=none"]
        let config = try await command(timeout: 5).run(Self.policy + routeOverride + ["-G"] + base, input: nil)
        let text = String(decoding: config, as: UTF8.self)
        let fields = text.split(separator: "\n").reduce(into: [String: String]()) { values, line in
            let pair = line.split(separator: " ", maxSplits: 1).map(String.init)
            if pair.count == 2, values[pair[0]] == nil { values[pair[0]] = pair[1] }
        }
        guard let host = fields["hostname"], Machine.validHost(host),
              let account = fields["user"], Machine.singleLine(account, limit: 255), !account.isEmpty,
              let rawPort = fields["port"], let port = Int(rawPort), (1...65_535).contains(port) else {
            throw DesktopError.failed("OpenSSH did not return a usable destination.")
        }
        if preceding == nil, let proxy = fields["proxycommand"], proxy != "none" {
            throw DesktopError.failed("This ProxyCommand requires an interactive SSH check.")
        }
        let destination = Destination(host: host, account: account, port: port)
        let jumps = preceding ?? (fields["proxyjump"].flatMap { $0 == "none" ? nil : $0 }?
            .split(separator: ",").map(String.init) ?? [])
        guard let last = jumps.last else {
            let direct = preceding == nil ? base : routeOverride + base
            return Plan(arguments: direct, destination: destination, route: [], configuration: [text])
        }

        let explicit = jumps.count > 1 ? Array(jumps.dropLast()) : nil
        let hop = try await resolve(Self.jumpArguments(last), carrying: explicit, deadline: deadline, depth: depth + 1)
        let address = "[\(destination.host)]:\(destination.port)"
        let configFlag = configurationFile.map { ["-F", $0] } ?? []
        // The forwarding command is local. Quote all tokens and escape OpenSSH's percent expansion.
        let forwarding = ["/usr/bin/ssh"] + configFlag + Self.policy + ["-o", "LogLevel=ERROR", "-W", address] + hop.arguments
        let proxy = forwarding.map { DesktopClient.quote($0.replacingOccurrences(of: "%", with: "%%")) }.joined(separator: " ")
        var arguments = base
        if let jump = arguments.firstIndex(of: "-J") { arguments.removeSubrange(jump...jump + 1) }
        return Plan(arguments: ["-o", "ProxyCommand=\(proxy)"] + arguments,
                    destination: destination, route: hop.route + [hop.destination], configuration: [text] + hop.configuration)
    }

    private static func jumpArguments(_ jump: String) throws -> [String] {
        let split = jump.split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false)
        let account = split.count == 2 ? String(split[0]) : ""
        var host = String(split.last ?? "")
        var port: Int?
        if host.hasPrefix("["), let end = host.firstIndex(of: "]") {
            let tail = host[host.index(after: end)...]
            host = String(host[host.index(after: host.startIndex)..<end])
            if !tail.isEmpty {
                guard tail.first == ":", let value = Int(tail.dropFirst()), (1...65_535).contains(value) else {
                    throw DesktopError.invalidMachine
                }
                port = value
            }
        } else if host.filter({ $0 == ":" }).count == 1, let colon = host.firstIndex(of: ":") {
            guard let value = Int(host[host.index(after: colon)...]), (1...65_535).contains(value) else {
                throw DesktopError.invalidMachine
            }
            port = value
            host = String(host[..<colon])
        }
        guard Machine.validHost(host), account.isEmpty || Machine.syntax(account, #"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z"#) else {
            throw DesktopError.invalidMachine
        }
        return (account.isEmpty ? [] : ["-l", account]) + (port.map { ["-p", String($0)] } ?? []) + ["--", host]
    }

    static func parse(status: Int32, diagnostics: String) -> Result {
        let lines = diagnostics.split(whereSeparator: \.isNewline)
        if status == 0,
           let authenticated = lines.firstIndex(where: { $0.hasPrefix("Authenticated to ") && $0.hasSuffix(" using \"publickey\".") }) {
            let fingerprint = lines[..<authenticated].reversed().first { $0.hasPrefix("debug1: Server accepts key:") }?
                .split(whereSeparator: \.isWhitespace).first { token in
                    Machine.syntax(String(token), #"\ASHA256:[A-Za-z0-9+/]{43}\z"#)
                }.map(String.init)
            return Result(access: .verified, fingerprint: fingerprint)
        }
        let text = diagnostics.lowercased()
        if text.contains("remote host identification has changed") || text.contains("host key for ") && text.contains("has changed") {
            return Result(access: .changedHostKey)
        }
        if text.contains("host key verification failed") || text.contains("host key is known") {
            return Result(access: .unknownHost)
        }
        if text.contains("partial success") { return Result(access: .needsInteraction) }
        if let methods = text.components(separatedBy: "permission denied (").last, methods != text {
            return Result(access: methods.prefix(while: { $0 != ")" }).contains("publickey") ? .notVerified : .needsInteraction)
        }
        if status == 0 || text.contains("too many authentication failures") { return Result(access: .notVerified) }
        return Result(access: .unavailable)
    }
}
