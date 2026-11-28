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
        let socket = "/run/user/1000/ruwac/older's.sock"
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
