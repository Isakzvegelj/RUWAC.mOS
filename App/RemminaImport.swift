import Darwin
import Foundation

enum RemminaImport {
    private static let maximumFileBytes = 262_144
    private static let maximumProfiles = 1_000

    enum Selection: Identifiable, Sendable {
        case single(Machine)
        case batch(Batch)

        var id: UUID {
            switch self {
            case .single(let machine): machine.id
            case .batch(let batch): batch.id
            }
        }
    }

    struct Batch: Identifiable, Sendable {
        let id = UUID()
        let candidates: [Candidate]

        struct Candidate: Identifiable, Sendable {
            let id: Int
            let fileName: String
            let profile: Machine?
        }

        struct Review {
            struct Row: Identifiable {
                let candidate: Candidate
                let duplicate: Bool

                var id: Candidate.ID { candidate.id }
            }

            let rows: [Row]
            let exceedsLibraryLimit: Bool

            var additions: [Machine] { rows.filter { !$0.duplicate }.compactMap(\.candidate.profile) }
            var duplicates: Int { rows.lazy.filter(\.duplicate).count }
            var unreadable: Int { rows.lazy.filter { $0.candidate.profile == nil }.count }
        }

        func review(in library: [Machine]) -> Review {
            var existing = Set(library.flatMap(ProfileKey.keys))
            let rows = candidates.map { candidate in
                let keys = candidate.profile.map(ProfileKey.keys) ?? []
                let duplicate = keys.contains(where: existing.contains)
                if !duplicate { existing.formUnion(keys) }
                return Review.Row(candidate: candidate, duplicate: duplicate)
            }
            return Review(rows: rows, exceedsLibraryLimit:
                library.count + rows.lazy.filter { $0.candidate.profile != nil && !$0.duplicate }.count > maximumProfiles)
        }
    }

    private struct ProfileKey: Hashable {
        let group: String
        let name: String
        let host: String
        let port: Int
        let connection: MachineConnection

        static func keys(_ machine: Machine) -> [Self] {
            let profile = machine.profile
            var keys: [Self] = []
            if profile.connection.usesSSH {
                keys.append(Self(group: profile.group, name: machine.name, host: machine.host.lowercased(),
                                 port: machine.port ?? 22, connection: .ssh))
            }
            if profile.connection.usesRDP {
                keys.append(Self(group: profile.group, name: machine.name, host: profile.rdp.host.lowercased(),
                                 port: profile.rdp.port ?? 3389, connection: .remoteDesktop))
            }
            return keys
        }
    }

    static func readSelection(_ urls: [URL]) throws -> Selection {
        var candidates: [Batch.Candidate] = []
        var seen: Set<String> = []
        for url in urls {
            let accessed = url.startAccessingSecurityScopedResource()
            defer { if accessed { url.stopAccessingSecurityScopedResource() } }
            let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            let files: [URL]
            if values?.isDirectory == true, values?.isSymbolicLink == false {
                files = try profileFiles(in: url)
            } else if urls.count == 1 {
                return .single(try read(url))
            } else {
                files = [url]
            }
            for file in files where seen.insert(file.standardizedFileURL.path).inserted {
                guard candidates.count < maximumProfiles else { throw tooManyFiles() }
                candidates.append(Batch.Candidate(id: candidates.count, fileName: file.lastPathComponent,
                                                  profile: try? read(file)))
            }
        }
        guard !candidates.isEmpty else {
            throw DesktopError.failed("The selection contains no .remmina profile files.")
        }
        return .batch(Batch(candidates: candidates))
    }

    private static func profileFiles(in directory: URL) throws -> [URL] {
        // Remmina keeps its saved profiles in one directory.
        guard let entries = FileManager.default.enumerator(
            at: directory, includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles, .skipsSubdirectoryDescendants, .skipsPackageDescendants]
        ) else { throw DesktopError.failed("The Remmina folder could not be opened.") }
        var files: [URL] = []
        for case let file as URL in entries where file.pathExtension.lowercased() == "remmina" {
            guard files.count < maximumProfiles else { throw tooManyFiles() }
            files.append(file)
        }
        return files.sorted {
            let first = $0.lastPathComponent
            let second = $1.lastPathComponent
            let order = first.localizedStandardCompare(second)
            return order == .orderedSame ? first < second : order == .orderedAscending
        }
    }

    private static func tooManyFiles() -> DesktopError {
        .failed("Choose up to 1,000 Remmina profile files for one review.")
    }

    static func read(_ url: URL) throws -> Machine {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { throw DesktopError.failed("The Remmina file could not be opened.") }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? file.close() }
        var details = stat()
        guard fstat(descriptor, &details) == 0, details.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              details.st_size <= off_t(maximumFileBytes) else {
            throw DesktopError.failed("Choose a regular Remmina profile file up to 256 KiB.")
        }
        var bytes = Data()
        while bytes.count <= maximumFileBytes,
              let chunk = try file.read(upToCount: maximumFileBytes + 1 - bytes.count), !chunk.isEmpty {
            bytes.append(chunk)
        }
        guard bytes.count <= maximumFileBytes, let content = String(data: bytes, encoding: .utf8) else {
            throw DesktopError.failed("Choose a UTF-8 Remmina profile file up to 256 KiB.")
        }
        return try parse(content, fallbackName: url.deletingPathExtension().lastPathComponent)
    }

    static func parse(_ content: String, fallbackName: String) throws -> Machine {
        let allowed: Set<String> = ["name", "group", "labels", "protocol", "server", "username", "domain"]
        var values: [String: String] = [:]
        var inProfile = false
        for raw in content.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                inProfile = line.lowercased() == "[remmina]"
                continue
            }
            guard inProfile, let separator = line.firstIndex(of: "=") else { continue }
            let key = line[..<separator].trimmingCharacters(in: .whitespaces).lowercased()
            guard allowed.contains(key) else { continue }
            values[key] = line[line.index(after: separator)...].trimmingCharacters(in: .whitespaces)
        }
        guard let server = values["server"], let protocolName = values["protocol"]?.uppercased() else {
            throw DesktopError.failed("This file has no Remmina connection profile.")
        }
        let (host, port) = try endpoint(server)
        let username = values["username"] ?? ""
        let name = values["name"].flatMap { $0.isEmpty ? nil : $0 } ?? fallbackName
        var machine = Machine(name: name)
        var details = MachineDetails(group: values["group"] ?? "",
                                     tags: (values["labels"] ?? "").split(separator: ",").map {
                                         $0.trimmingCharacters(in: .whitespaces)
                                     }.filter { !$0.isEmpty })
        switch protocolName {
        case "SSH":
            machine.host = host
            machine.port = port
            machine.user = username
        case "RDP":
            details.connection = .remoteDesktop
            details.rdp = RDPPreferences(host: host, port: port, username: username, domain: values["domain"] ?? "")
        default:
            throw DesktopError.failed("Import supports Remmina SSH and Remote Desktop profiles.")
        }
        machine.details = details
        try machine.validate()
        return machine
    }

    static func sameEndpoint(_ incoming: Machine, _ saved: Machine) -> Bool {
        if incoming.profile.connection == .ssh, saved.profile.connection.usesSSH {
            return incoming.host.caseInsensitiveCompare(saved.host) == .orderedSame && incoming.user == saved.user &&
                (incoming.port ?? 22) == (saved.port ?? 22)
        }
        if incoming.profile.connection == .remoteDesktop, saved.profile.connection.usesRDP {
            let lhs = incoming.profile.rdp
            let rhs = saved.profile.rdp
            return lhs.host.caseInsensitiveCompare(rhs.host) == .orderedSame && lhs.username == rhs.username &&
                lhs.domain == rhs.domain && (lhs.port ?? 3389) == (rhs.port ?? 3389)
        }
        return false
    }

    private static func endpoint(_ address: String) throws -> (String, Int?) {
        var host = address
        var port: String?
        if address.hasPrefix("["), let end = address.firstIndex(of: "]") {
            host = String(address[address.index(after: address.startIndex)..<end])
            let suffix = address[address.index(after: end)...]
            if !suffix.isEmpty {
                guard suffix.first == ":" else { throw DesktopError.invalidMachine }
                port = String(suffix.dropFirst())
            }
        } else if address.filter({ $0 == ":" }).count == 1, let colon = address.firstIndex(of: ":") {
            host = String(address[..<colon])
            port = String(address[address.index(after: colon)...])
        }
        guard Machine.validHost(host), port.map({ Int($0).map((1...65_535).contains) ?? false }) ?? true else {
            throw DesktopError.failed("The Remmina profile contains an invalid endpoint.")
        }
        return (host, port.flatMap(Int.init))
    }
}
