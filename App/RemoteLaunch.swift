import AppKit
import Foundation

struct TerminalLaunch: Hashable, Sendable {
    let executable: String
    let arguments: [String]
    let isSSH: Bool

    init(executable: String = "/usr/bin/ssh", arguments: [String], isSSH: Bool = false) {
        self.executable = executable
        self.arguments = arguments
        self.isSSH = isSSH
    }

    static func ssh(to machine: Machine) throws -> TerminalLaunch {
        let connection = try machine.sshArguments(interactive: true, allowPrompt: true)
        let command = machine.profile.ssh.startupCommand
        let terminal = command.isEmpty ? [] : [shell(["bash", "-lic", command + "\nexec bash -il"])]
        return authenticated(connection + terminal, on: machine)
    }

    static func setupRemoteRUWAC(on machine: Machine, installer: @Sendable (String) throws -> String = RemoteRUWACSetup.command) throws -> TerminalLaunch {
        let options = try reviewedSSHConnection(machine)
        return authenticated(options + [shell(["bash", "-lc", try installer(machine.executable)])], on: machine)
    }

    static func reviewedSSHConnection(_ machine: Machine, interactive: Bool = true) throws -> [String] {
        let options = ["ControlMaster=no", "ControlPath=none", "ControlPersist=no",
                       "VerifyHostKeyDNS=no", "PermitLocalCommand=no", "RemoteCommand=none"]
            .flatMap { ["-o", $0] }
        return try options + machine.sshArguments(interactive: interactive, allowPrompt: true)
    }

    static func agent(_ agent: RemoteAgent, on machine: Machine, scripts: AgentScripts) throws -> TerminalLaunch {
        let preferences = machine.profile.agents
        try preferences.validate()
        guard preferences.enabled.contains(agent) else { throw DesktopError.invalidTarget }
        var command = preferences.command(for: agent)
        if preferences.installMissing {
            command = shell(["python3", "-c", try scripts.bootstrap(), agent.rawValue, command])
        }
        let remote: [String]
        switch preferences.backend {
        case .ruwac:
            let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
            guard let version, Machine.syntax(version, #"\A[0-9]+\.[0-9]+\.[0-9]+\z"#) else {
                throw DesktopError.failed("RUWAC is missing its upstream version.")
            }
            remote = ["python3", "-c", try scripts.persistent(), machine.executable, "", agent.rawValue,
                      command, preferences.sharedSession, version]
        case .screen:
            remote = ["screen", "-xRR", "-S", agent.rawValue, "bash", "-lic", command]
        case .tmux:
            remote = ["tmux", "new-session", "-A", "-s", agent.rawValue, "bash", "-lic", command]
        case .direct:
            remote = ["bash", "-lic", command]
        }
        if preferences.backend == .ruwac, preferences.updateRemoteRUWAC == true {
            let options = try reviewedSSHConnection(machine)
            let setup = try scripts.setup(machine.executable)
            let operation = """
            bash -c "$1" || echo 'RUWAC update check failed. Trying the installed CLI.'
            shift
            exec "$@"
            """
            let command = ["bash", "-lc", operation, "ruwac-agent", setup] + remote
            return authenticated(options + [shell(command)], on: machine)
        }
        return authenticated(try machine.sshArguments(interactive: true, allowPrompt: true) + [shell(remote)], on: machine)
    }

    static func authenticated(_ options: [String], on machine: Machine) -> TerminalLaunch {
        let launch = SSHCredentials.launch(for: machine)
        guard !launch.environment.isEmpty else {
            return TerminalLaunch(executable: launch.executable, arguments: options, isSSH: true)
        }
        let entries = launch.environment.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }
        return TerminalLaunch(executable: "/usr/bin/env", arguments: entries + [launch.executable] + options, isSSH: true)
    }

    static func shell(_ words: [String]) -> String {
        words.map(DesktopClient.quote).joined(separator: " ")
    }
}

struct AgentScripts: Sendable {
    let bootstrap: @Sendable () throws -> String
    let persistent: @Sendable () throws -> String
    var setup: @Sendable (String) throws -> String = RemoteRUWACSetup.command

    static let bundled = AgentScripts(
        bootstrap: { try read("ProviderBootstrap") },
        persistent: { try read("PersistentAgent") }
    )

    static func read(_ resource: String, withExtension suffix: String = "py") throws -> String {
        guard let file = Bundle.main.url(forResource: resource, withExtension: suffix, subdirectory: "Resources") else {
            throw DesktopError.failed("The RUWAC installation is missing a remote launcher resource.")
        }
        return try String(contentsOf: file, encoding: .utf8)
    }
}

enum RemoteRUWACSetup {
    static func command(_ executable: String) throws -> String {
        let setup = try AgentScripts.read("RemoteRUWACSetup", withExtension: "sh")
        let updater = try AgentScripts.read("RemoteRUWACUpdater")
        // Encoding the script avoids shell-quote expansion in SSH's single command argument.
        let payload = Data(updater.utf8).base64EncodedString()
        return TerminalLaunch.shell(["bash", "-c", setup, "ruwac-remote-setup", executable, payload])
    }
}

@MainActor
enum ExternalRemoteDesktop {
    static func open(_ preferences: RDPPreferences) throws {
        let content = try preferences.connectionFile()
        let folder = FileManager.default.temporaryDirectory.appending(path: "ruwac-rdp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let connection = folder.appending(path: "RUWAC.rdp")
        do {
            try Data(content.utf8).write(to: connection, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: connection.path)
            guard NSWorkspace.shared.open(connection) else {
                throw DesktopError.failed("Install an application that can open Remote Desktop (.rdp) files.")
            }
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
        // The associated client can read the document asynchronously after Launch Services returns.
        Task {
            try? await Task.sleep(for: .seconds(60))
            try? FileManager.default.removeItem(at: folder)
        }
    }
}
