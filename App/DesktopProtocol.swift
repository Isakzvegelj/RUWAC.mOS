import Foundation

struct Machine: Identifiable, Codable, Hashable, Sendable {
    var id = UUID()
    var name = ""
    var host = ""
    var user = ""
    var port: Int?
    var executable = "ruwac"

    static let example = Machine(id: UUID(uuidString: "AFA0A717-58D6-43E2-9D1F-FAFC0B35A932")!, name: "Sample workspace")
    var isExample: Bool { id == Self.example.id }

    func validate() throws {
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              host.range(of: #"\A[A-Za-z0-9_][A-Za-z0-9_.:-]{0,252}\z"#, options: .regularExpression) != nil,
              user.isEmpty || user.range(of: #"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z"#, options: .regularExpression) != nil,
              port.map((1...65_535).contains) ?? true,
              executable == "ruwac" || (executable.hasPrefix("/") && executable.utf8.count <= 1_024 &&
                  !executable.utf8.contains(0) && !executable.contains(where: \.isNewline)) else {
            throw DesktopError.invalidMachine
        }
    }

    func sshArguments(interactive: Bool = false) throws -> [String] {
        try validate()
        var args = [interactive ? "-tt" : "-T", "-o", "StrictHostKeyChecking=yes",
                    "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes", "-o", "ForwardAgent=no",
                    "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=7"]
        if let port { args += ["-p", String(port)] }
        if !user.isEmpty { args += ["-l", user] }
        return args + ["--", host]
    }
}

struct DesktopSession: Decodable, Identifiable, Hashable, Sendable {
    let sessionID: String
    let name: String
    let engine: String?
    let socket: String?
    let sizePolicy: String?

    var id: String { "\(socket ?? "")\u{0}\(sessionID)" }

    enum CodingKeys: String, CodingKey {
        case sessionID = "id", name, engine, socket = "engine_socket", sizePolicy = "size_policy"
    }
}

struct DesktopWindow: Decodable, Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let panes: [String]
}

struct DesktopPane: Decodable, Identifiable, Hashable, Sendable {
    let id: String
    let window: String
    let ended: Bool
}

struct PaneRoute: Identifiable, Hashable, Sendable {
    let session: DesktopSession
    let window: DesktopWindow
    let pane: DesktopPane
    var id: String { pane.id }
}

struct DesktopCapture: Decodable, Sendable {
    let pane: String
    let text: String
    let ended: Bool
    let buffer: String?
    let format: String?
}

enum DesktopError: LocalizedError, Equatable {
    case invalidMachine, invalidTarget, invalidReply, outputLimit, timeout
    case failed(String), refused(String)

    var errorDescription: String? {
        switch self {
        case .invalidMachine: "Enter a name, a valid SSH host or alias, and a valid port. The RUWAC command must be ruwac or an absolute path."
        case .invalidTarget: "The selected RUWAC target is invalid. Refresh the session list."
        case .invalidReply: "The server did not return the expected RUWAC reply."
        case .outputLimit: "The remote command exceeded the output limit."
        case .timeout: "The remote command timed out. Refresh its state before repeating an action."
        case .failed(let message): message
        case .refused(let code): "RUWAC refused the operation (\(code)). Refresh the session list before trying again."
        }
    }
}

protocol DesktopCommand: Sendable {
    func run(_ arguments: [String], input: Data?) async throws -> Data
}

struct DesktopClient: Sendable {
    let command: any DesktopCommand

    func sessions(on machine: Machine) async throws -> [DesktopSession] {
        if machine.isExample { return [Self.demoSession] }
        // The CLI aggregates live engines and annotates their socket paths where needed.
        let reply = try await command.run(invocation(machine, remote: [machine.executable, "-ls", "--json"]), input: nil)
        let rows = try decode(Envelope<[DesktopSession]>.self, from: reply).value()
        guard Set(rows.map(\.id)).count == rows.count else { throw DesktopError.invalidReply }
        return rows
    }

    func panes(in session: DesktopSession, on machine: Machine) async throws -> [PaneRoute] {
        if machine.isExample { return Self.demoPanes }
        try Self.requireID(session.sessionID, kind: "session")
        let parameters = ["session": session.sessionID]
        let windows: [DesktopWindow] = try await request("window.list", params: parameters, on: machine, socket: session.socket)
        let panes: [DesktopPane] = try await request("pane.list", params: parameters, on: machine, socket: session.socket)
        let byID = Dictionary(grouping: panes, by: \.id)
        guard Set(windows.map(\.id)).count == windows.count, byID.values.allSatisfy({ $0.count == 1 }) else {
            throw DesktopError.invalidReply
        }
        // A window can change between the two reads. Require matching membership in both replies.
        return windows.flatMap { window in
            Set(window.panes).count == window.panes.count ? window.panes.compactMap { id in
                guard let pane = byID[id]?.first, pane.window == window.id else { return nil }
                return PaneRoute(session: session, window: window, pane: pane)
            } : []
        }
    }

    func capture(_ route: PaneRoute, on machine: Machine) async throws -> DesktopCapture {
        if machine.isExample {
            return DesktopCapture(pane: route.pane.id, text: route.pane.ended ?
                "Review finished.\nProcess exited with status 0.\n" :
                "RUWAC workspace sample\n[09:41] 24 checks passed\n[09:41] Waiting for the next change…\n", ended: route.pane.ended,
                buffer: "active", format: "plain")
        }
        try Self.requireID(route.pane.id, kind: "pane")
        let snapshot: DesktopCapture = try await request("pane.capture", params: [
            "pane": route.pane.id, "lines": 200, "buffer": "active", "format": "plain",
        ], on: machine, socket: route.session.socket)
        guard snapshot.pane == route.pane.id, snapshot.buffer == nil || snapshot.buffer == "active",
              snapshot.format == nil || snapshot.format == "plain" else { throw DesktopError.invalidReply }
        return snapshot
    }

    func createSession(named name: String, on machine: Machine) async throws {
        guard !machine.isExample, !name.isEmpty, name.utf8.count <= 256, !name.contains(where: \.isNewline), !name.utf8.contains(0) else {
            throw DesktopError.invalidTarget
        }
        let _: Created = try await request("session.create", params: ["name": name], on: machine)
    }

    func createWindow(in session: DesktopSession, on machine: Machine) async throws {
        guard !machine.isExample else { throw DesktopError.invalidTarget }
        try Self.requireID(session.sessionID, kind: "session")
        let _: CreatedWindow = try await request("window.create", params: ["session": session.sessionID], on: machine, socket: session.socket)
    }

    func terminalArguments(for route: PaneRoute, on machine: Machine) throws -> [String] {
        try Self.requireID(route.session.sessionID, kind: "session")
        try Self.requireID(route.window.id, kind: "window")
        let remote = try remoteArguments(machine, socket: route.session.socket,
            command: ["attach", "--session", route.session.sessionID, "--window", route.window.id, "--viewer"])
        return try invocation(machine, remote: remote, interactive: true)
    }

    private func request<Value: Decodable>(
        _ method: String, params: [String: Any], on machine: Machine, socket: String? = nil
    ) async throws -> Value {
        let id = UUID().uuidString
        let input = try JSONSerialization.data(withJSONObject: ["version": 0, "id": id, "method": method, "params": params])
        let remote = try remoteArguments(machine, socket: socket, command: ["request"])
        let data = try await command.run(invocation(machine, remote: remote), input: input)
        let reply = try decode(Envelope<Value>.self, from: data)
        guard reply.id == id else { throw DesktopError.invalidReply }
        return try reply.value()
    }

    private func remoteArguments(_ machine: Machine, socket: String?, command: [String]) throws -> [String] {
        guard let socket else { return [machine.executable] + command }
        guard socket.hasPrefix("/"), socket.utf8.count <= 1_024,
              !socket.contains(where: \.isNewline), !socket.utf8.contains(0) else { throw DesktopError.invalidTarget }
        return [machine.executable, "--socket", socket] + command
    }

    static func quote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func invocation(_ machine: Machine, remote: [String], interactive: Bool = false) throws -> [String] {
        try machine.sshArguments(interactive: interactive) + [remote.map(Self.quote).joined(separator: " ")]
    }

    private func decode<Value: Decodable>(_ type: Value.Type, from data: Data) throws -> Value {
        guard let value = try? JSONDecoder().decode(type, from: data) else { throw DesktopError.invalidReply }
        return value
    }

    private static func requireID(_ value: String, kind: String) throws {
        guard value.range(of: "\\A\(kind)_[a-f0-9]{32}\\z", options: .regularExpression) != nil else {
            throw DesktopError.invalidTarget
        }
    }

    private struct Envelope<Value: Decodable>: Decodable {
        let version: Int
        let id: String?
        let result: Value?
        let error: Refusal?

        enum CodingKeys: String, CodingKey { case version, id, result, error }

        init(from decoder: any Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            version = try fields.decode(Int.self, forKey: .version)
            id = try fields.decodeIfPresent(String.self, forKey: .id)
            switch (fields.contains(.result), fields.contains(.error)) {
            case (true, false):
                result = try fields.decode(Value.self, forKey: .result)
                error = nil
            case (false, true):
                result = nil
                error = try fields.decode(Refusal.self, forKey: .error)
            default: throw DesktopError.invalidReply
            }
        }

        func value() throws -> Value {
            guard version == 0 else { throw DesktopError.invalidReply }
            if let error { throw DesktopError.refused(error.code) }
            guard let result else { throw DesktopError.invalidReply }
            return result
        }
    }

    private struct Refusal: Decodable { let code: String }
    private struct Created: Decodable { let session: String }
    private struct CreatedWindow: Decodable { let window: String }

    private static let demoSession = DesktopSession(sessionID: "session_" + String(repeating: "a", count: 32),
        name: "Workbench", engine: "0.4.85", socket: nil, sizePolicy: "controller_owned")
    private static let demoPanes = ["Build log", "Archived review"].enumerated().map { index, title in
        let pane = "pane_" + String(repeating: String(index + 1), count: 32)
        let window = DesktopWindow(id: "window_" + String(repeating: String(index + 1), count: 32), name: title, panes: [pane])
        return PaneRoute(session: demoSession, window: window, pane: DesktopPane(id: pane, window: window.id, ended: index != 0))
    }
}
