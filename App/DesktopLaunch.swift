import Foundation

struct DesktopLaunch {
    let socket: String
    let sessions: [String]
    let showMachines: Bool
    let reuseEngineWorkspace: Bool

    static let isScoped = CommandLine.arguments.dropFirst().first == "--ruwac-cli"
    static let current = try? parse(Array(CommandLine.arguments.dropFirst()))

    static func parse(_ arguments: [String]) throws -> Self {
        guard arguments.first == "--ruwac-cli" else { throw DesktopError.invalidTarget }
        var values = arguments.dropFirst().makeIterator()
        var socket: String?
        var sessions: [String] = []
        var modes: Set<String> = []
        while let flag = values.next() {
            switch flag {
            case "--socket":
                guard socket == nil, let value = values.next() else { throw DesktopError.invalidTarget }
                try DesktopClient.requireSocketPath(value)
                socket = value
            case "--session":
                guard let value = values.next(), sessions.count < 64, !sessions.contains(value) else {
                    throw DesktopError.invalidTarget
                }
                try DesktopClient.requireID(value, kind: "session")
                sessions.append(value)
            case "--show-machines", "--allow-workspace-control", "--allow-rdp-control", "--reuse-engine-workspace":
                guard modes.insert(flag).inserted else { throw DesktopError.invalidTarget }
            default:
                throw DesktopError.invalidTarget
            }
        }
        let reuse = modes.contains("--reuse-engine-workspace")
        guard let socket, !reuse || (sessions.isEmpty && modes.count == 1) else { throw DesktopError.invalidTarget }
        return Self(socket: socket, sessions: sessions, showMachines: modes.contains("--show-machines"),
                    reuseEngineWorkspace: reuse)
    }
}
