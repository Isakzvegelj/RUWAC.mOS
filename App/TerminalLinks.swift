import AppKit
import Darwin

enum TerminalLinks {
    static func webURL(_ raw: String) -> URL? {
        guard valid(raw), !raw.contains(where: \.isWhitespace),
              let parts = URLComponents(string: raw),
              let scheme = parts.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = parts.host, !host.isEmpty, parts.user == nil, parts.password == nil else { return nil }
        return parts.url
    }

    static func fileURL(_ raw: String) -> URL? {
        guard valid(raw) else { return nil }
        let path: String
        if raw.hasPrefix("/"), !raw.hasPrefix("//") {
            path = raw
        } else {
            guard let parts = URLComponents(string: raw), parts.scheme?.lowercased() == "file",
                  ["", "localhost"].contains(parts.host?.lowercased() ?? ""),
                  parts.user == nil, parts.password == nil, parts.port == nil,
                  parts.query == nil, parts.fragment == nil else { return nil }
            path = parts.path
        }
        guard valid(path), path.hasPrefix("/"), !path.hasPrefix("//") else { return nil }
        let file = URL(filePath: path).resolvingSymlinksInPath()
        var info = stat()
        guard stat(file.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o111 == 0,
              let metadata = try? file.resourceValues(forKeys: [.isAliasFileKey]),
              metadata.isAliasFile == false,
              !launchableFileExtensions.contains(file.pathExtension.lowercased()) else { return nil }
        return file
    }

    /// A plain path is bounded by whitespace on the displayed row. Keep
    /// balanced punctuation inside the target, including IPv6 host brackets.
    static func visibleWord(in cells: [Character], at column: Int) -> String? {
        guard cells.indices.contains(column), !cells[column].isWhitespace else { return nil }
        var first = column
        var end = column + 1
        while first > 0, !cells[first - 1].isWhitespace { first -= 1 }
        while end < cells.count, !cells[end].isWhitespace { end += 1 }
        var token = cells[first..<end]
        while let first = token.first, "([{<\"'".contains(first) { token = token.dropFirst() }
        while let last = token.last, ">,;!.'\"".contains(last) { token = token.dropLast() }
        for (close, open): (Character, Character) in [(")", "("), ("]", "["), ("}", "{")] {
            if token.last == close, token.filter({ $0 == close }).count > token.filter({ $0 == open }).count {
                token = token.dropLast()
            }
        }
        return token.isEmpty ? nil : String(token)
    }

    static func verifyLocalPane(_ destination: DraftDestination, engine: LocalEngine) async -> Bool {
        guard destination.machine.isLocal else { return false }
        let client = engine.client(socket: destination.session.socket ?? engine.socket)
        do {
            let panes = try await client.panes(in: destination.session, on: .local)
            // Without an exact pane route, a split or a terminal-window switch
            // could make a visible line belong to a different program.
            guard panes.count == 1, let route = panes.first, !route.pane.ended,
                  destination.pane == nil || destination.pane == route.pane.id else { return false }
            let job: LinkJob = try await client.request("job.query", params: ["pane": route.pane.id],
                                                        on: .local, socket: destination.session.socket)
            guard job.pane == route.pane.id, job.session == destination.session.sessionID,
                  job.selected, job.phase == "running", job.paneEnded == false,
                  let foreground = job.foreground?.command, let command = job.command else { return false }
            return isDirectProcess(command) && isDirectProcess(foreground)
        } catch {
            return false
        }
    }

    private static func isDirectProcess(_ name: String) -> Bool {
        !name.isEmpty && !indirectProcesses.contains(name.lowercased())
    }

    private static func valid(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 8192 && !text.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
    }

    private static let indirectProcesses: Set<String> = [
        "ssh", "slogin", "mosh", "mosh-client", "telnet", "rlogin", "tmux", "screen", "ruwac",
    ]
    private static let launchableFileExtensions: Set<String> = [
        "alias", "app", "application", "bat", "cmd", "command", "desktop", "dmg", "exe",
        "inetloc", "internetlocation", "msi", "pkg", "scpt", "scptd", "url", "webloc", "workflow",
    ]

    private struct LinkJob: Decodable {
        struct Foreground: Decodable { let command: String? }
        let pane: String
        let session: String
        let selected: Bool
        let phase: String
        let paneEnded: Bool
        let command: String?
        let foreground: Foreground?

        enum CodingKeys: String, CodingKey {
            case pane, session, selected, phase, command, foreground
            case paneEnded = "pane_ended"
        }
    }
}
