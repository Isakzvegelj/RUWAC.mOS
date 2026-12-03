import Foundation
import Testing
@testable import RUWAC

struct DesktopProtocolTests {
    private let host = Machine(name: "Lab", host: "lab.example", user: "operator", port: 2222)

    @Test func sshUsesKnownHostsAndSafeArguments() throws {
        let args = try host.sshArguments()
        #expect(args.contains("StrictHostKeyChecking=yes"))
        #expect(args.contains("ForwardAgent=no"))
        #expect(args.suffix(2) == ["--", "lab.example"])
        #expect(DesktopClient.quote("a'b") == "'a'\\''b'")
        var invalid = host
        invalid.host = "-oProxyCommand=invalid"
        #expect(throws: DesktopError.invalidMachine) { try invalid.sshArguments() }
    }

    @Test func readsBothPolicyRowsAndUsesEngineSocketForTheExactWindow() async throws {
        let socket = "/tmp/generated-ruwac/older's.sock"
        let session = "session_" + String(repeating: "a", count: 32)
        let window = "window_" + String(repeating: "b", count: 32)
        let pane = "pane_" + String(repeating: "c", count: 32)
        let client = DesktopClient(command: TestCommand { args, input in
            if input == nil {
                #expect(args.last == "'ruwac' '-ls' '--json'")
                return ["version": 0, "result": [
                    ["id": session, "name": "Same name", "engine": "0.4.85", "engine_socket": socket, "size_policy": "controller_owned"],
                    ["id": session, "name": "Same name", "engine": "0.4.81", "engine_socket": "/tmp/sock"],
                ]]
            }
            #expect(args.last == "'ruwac' '--socket' \(DesktopClient.quote(socket)) 'request'")
            let payload = try #require(input)
            let request = try #require(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            let id = try #require(request["id"] as? String)
            switch request["method"] as? String {
            case "window.list": return ["version": 0, "id": id, "result": [["id": window, "name": "Build", "panes": [pane]]]]
            case "pane.list": return ["version": 0, "id": id, "result": [["id": pane, "window": window, "ended": false]]]
            default: return ["version": 0, "id": id, "result": ["pane": pane, "text": "λ", "ended": false]]
            }
        })
        let sessions = try await client.sessions(on: host)
        #expect(sessions[0].id != sessions[1].id)
        #expect(sessions[0].sizePolicy == "controller_owned")
        let routes = try await client.panes(in: sessions[0], on: host)
        let route = try #require(routes.first)
        #expect(try await client.capture(route, on: host).text == "λ")
        let invocation = try client.terminalArguments(for: route, on: host)
        #expect(invocation.first == "-tt")
        #expect(invocation.last?.hasSuffix("'--window' '\(window)' '--viewer'") == true)
    }

    @Test func optsInOnlyOnCompatibleEnginesAndUsesTheSelectedSocketForStatus() async throws {
        let session = "session_" + String(repeating: "a", count: 32)
        let socket = "/tmp/generated-engine/retained.sock"
        let client = DesktopClient(command: TestCommand { args, input in
            let payload = try #require(input)
            let request = try #require(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            let id = try #require(request["id"] as? String)
            let params = try #require(request["params"] as? [String: Any])
            switch request["method"] as? String {
            case "capabilities":
                #expect(args.last == "'ruwac' 'request'")
                return ["version": 0, "id": id, "result": ["controller_owned_sizing": 1]]
            case "session.create":
                #expect(params["size_policy"] as? String == "controller_owned")
                return ["version": 0, "id": id, "result": ["session": session]]
            case "session.size":
                #expect(args.last == "'ruwac' '--socket' '\(socket)' 'request'")
                #expect(params["session"] as? String == session)
                return ["version": 0, "id": id, "result": [
                    "session": session, "rows": 31, "cols": 90, "controller_present": true,
                ]]
            default: throw DesktopError.invalidReply
            }
        })
        #expect(try await client.createSession(named: "Shared", on: host, sizePolicy: .controllerOwned) == session)
        let route = DesktopSession(sessionID: session, name: "Shared", engine: "0.4.91", socket: socket,
                                   sizePolicy: "controller_owned")
        #expect(try await client.sizingStatus(for: route, on: host) ==
                    TerminalSizingStatus(session: session, rows: 31, cols: 90, controllerPresent: true))

        let old = DesktopClient(command: TestCommand { _, input in
            let payload = try #require(input)
            let request = try #require(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            let id = try #require(request["id"] as? String)
            let params = try #require(request["params"] as? [String: Any])
            if request["method"] as? String == "capabilities" {
                return ["version": 0, "id": id, "result": [:] as [String: Any]]
            }
            #expect(request["method"] as? String == "session.create")
            #expect(params["name"] as? String == "Legacy")
            #expect(params["size_policy"] == nil)
            return ["version": 0, "id": id, "result": ["session": session]]
        })
        await #expect(throws: DesktopError.failed("This RUWAC engine does not support controller-owned sizing.")) {
            try await old.createSession(named: "Shared", on: host, sizePolicy: .controllerOwned)
        }
        #expect(try await old.createSession(named: "Legacy", on: host) == session)
    }

    @Test func localSizingStatusUsesTheListedEngineSocket() async throws {
        let session = "session_" + String(repeating: "a", count: 32)
        let socket = "/tmp/generated-engine/other.sock"
        let endpoint = DesktopSession(sessionID: session, name: "Shared", engine: nil, socket: socket,
                                      sizePolicy: "controller_owned")
        let client = DesktopClient(command: TestCommand { _, _ in throw DesktopError.invalidReply }) { selected in
            #expect(selected == socket)
            return TestCommand { args, input in
                #expect(args == ["request"])
                let payload = try #require(input)
                let request = try #require(JSONSerialization.jsonObject(with: payload) as? [String: Any])
                let id = try #require(request["id"] as? String)
                #expect(request["method"] as? String == "session.size")
                return ["version": 0, "id": id, "result": [
                    "session": session, "rows": 29, "cols": 74, "controller_present": false,
                ]]
            }
        }
        #expect(try await client.sizingStatus(for: endpoint, on: .local).cols == 74)
    }

    @Test func verifiesSavedAgentPaneOnItsOriginalEngine() async throws {
        let session = "session_" + String(repeating: "a", count: 32)
        let window = "window_" + String(repeating: "b", count: 32)
        let pane = "pane_" + String(repeating: "c", count: 32)
        let socket = "/tmp/generated-engine/retained.sock"
        let target = LiveTerminalIdentity(window: window, pane: pane, pid: 1234)

        func client(pid: Int, phase: String, reportedWindow: String, reportedSession: String,
                    outputAge: Int? = 1250) -> DesktopClient {
            DesktopClient(command: TestCommand { _, _ in throw DesktopError.invalidReply }) { usedSocket in
                #expect(usedSocket == socket)
                return TestCommand { arguments, input in
                    #expect(arguments == ["request"])
                    let payload = try #require(input)
                    let request = try #require(JSONSerialization.jsonObject(with: payload) as? [String: Any])
                    let id = try #require(request["id"] as? String)
                    switch request["method"] as? String {
                    case "session.create":
                        return ["version": 0, "id": id, "result": [
                            "session": session, "pane": pane, "window": window, "pid": 1234,
                        ]]
                    case "job.query":
                        #expect((request["params"] as? [String: String])?["pane"] == pane)
                        return ["version": 0, "id": id, "result": [
                            "id": pane, "session": reportedSession, "window": reportedWindow,
                            "phase": phase, "pid": pid, "last_output_age_ms": outputAge.map { $0 as Any } ?? NSNull(),
                        ]]
                    default: throw DesktopError.invalidReply
                    }
                }
            }
        }

        let original = client(pid: 1234, phase: "running", reportedWindow: window, reportedSession: session)
        let receipt = try await original.createSessionDetails(named: "Generated agent", on: .local, socket: socket)
        #expect(receipt.initialTerminal == target)
        #expect(try await original.requireLiveTerminal(target, session: session, socket: socket) == 1250)
        let noOutput = client(pid: 1234, phase: "running", reportedWindow: window, reportedSession: session,
                              outputAge: nil)
        #expect(try await noOutput.requireLiveTerminal(target, session: session, socket: socket) == nil)
        let wrongWindow = "window_" + String(repeating: "d", count: 32)
        let wrongSession = "session_" + String(repeating: "e", count: 32)
        for decoy in [
            client(pid: 1235, phase: "running", reportedWindow: window, reportedSession: session),
            client(pid: 1234, phase: "ended", reportedWindow: window, reportedSession: session),
            client(pid: 1234, phase: "running", reportedWindow: wrongWindow, reportedSession: session),
            client(pid: 1234, phase: "running", reportedWindow: window, reportedSession: wrongSession),
        ] {
            await #expect(throws: DesktopError.failed("The saved agent terminal is no longer available.")) {
                try await decoy.requireLiveTerminal(target, session: session, socket: socket)
            }
        }
    }

    @Test func verifiesCorrelationAndProvidesOfflineDemo() async throws {
        let client = DesktopClient(command: TestCommand { _, _ in ["version": 0, "id": "wrong", "result": ["session": "fake"]] })
        await #expect(throws: DesktopError.invalidReply) {
            try await client.createSession(named: "Example", on: host)
        }
        let sessions = try await client.sessions(on: .example)
        let session = try #require(sessions.first)
        let panes = try await client.panes(in: session, on: .example)
        #expect(panes.map(\.pane.ended) == [false, true])
    }
}

private struct TestCommand: DesktopCommand {
    let reply: @Sendable ([String], Data?) throws -> [String: Any]

    func run(_ arguments: [String], input: Data?) async throws -> Data {
        try JSONSerialization.data(withJSONObject: reply(arguments, input))
    }
}
