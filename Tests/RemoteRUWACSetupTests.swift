import Foundation
import Testing
@testable import RUWAC

struct RemoteRUWACSetupTests {
    @Test func standaloneSetupUsesPinnedInteractiveSSH() throws {
        let machine = Machine(name: "Linux fixture", host: "linux.example", user: "fixture", port: 2222,
                              executable: "/opt/RUWAC CLI/ruwac")
        let launch = try TerminalLaunch.setupRemoteRUWAC(on: machine) {
            TerminalLaunch.shell(["printf", "%s", $0])
        }
        #expect(launch.isSSH)
        for option in ["-tt", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ControlPath=none",
                       "VerifyHostKeyDNS=no", "PermitLocalCommand=no", "RemoteCommand=none"] {
            #expect(launch.arguments.contains(option))
        }
        #expect(Array(launch.arguments.dropLast().suffix(6)) == ["-p", "2222", "-l", "fixture", "--", "linux.example"])
        let command = try #require(launch.arguments.last)
        let result = try runShell(command)
        #expect(result.status == 0)
        #expect(result.output == "/opt/RUWAC CLI/ruwac")
    }

    @Test func launcherContinuesAfterAnOptedInUpdateFails() throws {
        let scripts = AgentScripts(bootstrap: { "" },
                                  persistent: { "print('PERSISTENT_FIXTURE')" },
                                  setup: { _ in "echo SETUP_FIXTURE; false" })
        let olderPreferences = #"{"enabled":["codex"],"commands":[],"backend":"RUWAC","installMissing":false,"sharedSession":""}"#
        let older = try JSONDecoder().decode(AgentPreferences.self, from: Data(olderPreferences.utf8))
        #expect(older.updateRemoteRUWAC == nil)
        var machine = Machine(name: "Linux fixture", host: "linux.example",
                              details: MachineDetails(agents: older))
        let unchanged = try TerminalLaunch.agent(.codex, on: machine, scripts: scripts)
        #expect(unchanged.arguments.last?.contains("SETUP_FIXTURE") == false)

        machine.details?.agents.updateRemoteRUWAC = true
        let optedIn = try TerminalLaunch.agent(.codex, on: machine, scripts: scripts)
        let command = try #require(optedIn.arguments.last)
        let result = try runShell(command)
        #expect(result.status == 0)
        #expect(result.output.split(separator: "\n").map(String.init) == [
            "SETUP_FIXTURE", "RUWAC update check failed. Trying the installed CLI.", "PERSISTENT_FIXTURE"
        ])

        for backend in [AgentBackend.direct, .screen, .tmux] {
            machine.details?.agents.backend = backend
            let alternate = try TerminalLaunch.agent(.codex, on: machine, scripts: scripts)
            #expect(alternate.arguments.last?.contains("SETUP_FIXTURE") == false)
        }
    }

    @Test func bundledScriptsFitInOneRemoteProcessArgument() throws {
        let executable = "/" + String(repeating: "'", count: 1_023)
        let machine = Machine(name: "Linux fixture", host: "linux.example", executable: executable,
                              details: MachineDetails(agents: AgentPreferences(
                                enabled: [.codex], commands: [.codex: String(repeating: "'", count: 1_024)],
                                installMissing: true, updateRemoteRUWAC: true
                              )))
        let setup = try TerminalLaunch.setupRemoteRUWAC(on: machine)
        let agent = try TerminalLaunch.agent(.codex, on: machine, scripts: .bundled)
        for launch in [setup, agent] {
            let command = try #require(launch.arguments.last)
            #expect(command.contains("ruwac-remote-setup"))
            #expect(command.utf8.count < 128 * 1_024)
        }
    }

    private func runShell(_ command: String) throws -> (status: Int32, output: String) {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", command]
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: output, as: UTF8.self))
    }
}
