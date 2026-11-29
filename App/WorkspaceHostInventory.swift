import CryptoKit
import Foundation

/// Same-account clients receive endpoint metadata. Credential and trust storage are omitted.
@MainActor
enum WorkspaceHostInventory {
    private static let pageLimit = 128 * 1024

    static func exchange(_ method: String, _ params: [String: Any], machines: [Machine]) throws -> [String: Any] {
        typealias Failure = WorkspaceAPI.Failure
        let invalid = Failure("INVALID_REQUEST", "Invalid host inventory parameters")
        let rows = machines.flatMap(project).sorted { ($0["id"] as? String ?? "") < ($1["id"] as? String ?? "") }
        if method == "host.query" {
            guard params.count == 1, let id = params["id"] as? String,
                  WorkspaceAPI.parse(id, kind: "endpoint") != nil else { throw invalid }
            guard let row = rows.first(where: { $0["id"] as? String == id }) else {
                throw Failure("STALE_PROFILE", "Endpoint not present in the machine library")
            }
            return ["endpoint": row]
        }
        guard params.keys.allSatisfy(["query", "group", "protocol", "favorites", "offset", "limit", "snapshot"].contains) else {
            throw invalid
        }
        func text(_ key: String, limit: Int) throws -> String {
            guard let value = params[key] else { return "" }
            guard let string = value as? String, Machine.singleLine(string, limit: limit) else { throw invalid }
            return string
        }
        func number(_ key: String, default fallback: Int) throws -> Int {
            guard let value = params[key] else { return fallback }
            guard let number = WorkspaceAPI.integer(value) else { throw invalid }
            return number
        }
        let query = try text("query", limit: 256).lowercased()
        let group = try text("group", limit: 1024)
        let protocolName = try text("protocol", limit: 3)
        let offset = try number("offset", default: 0)
        let limit = try number("limit", default: 50)
        let supplied = try text("snapshot", limit: 64)
        let favorites = WorkspaceAPI.boolean(params["favorites"]) ?? false
        guard ["", "SSH", "RDP"].contains(protocolName), (0...1000).contains(offset), (1...50).contains(limit),
              params["favorites"] == nil || WorkspaceAPI.boolean(params["favorites"]) != nil,
              offset == 0 || !supplied.isEmpty,
              supplied.isEmpty || supplied.count == 64 && supplied.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
            throw invalid
        }
        let matches = rows.filter { row in
            let values = ["name", "group", "server", "label", "network", "protocol"].compactMap { row[$0] as? String }
            let searchable = (values + (row["tags"] as? [String] ?? [])).joined(separator: " ").lowercased()
            return (protocolName.isEmpty || row["protocol"] as? String == protocolName)
                && (group.isEmpty || row["group"] as? String == group)
                && (!favorites || row["favorite"] as? Bool == true)
                && (query.isEmpty || searchable.contains(query))
        }
        let serialized = try JSONSerialization.data(withJSONObject: [query, group, protocolName, favorites, matches],
                                                    options: .sortedKeys)
        let token = SHA256.hash(data: serialized).map { String(format: "%02x", $0) }.joined()
        if !supplied.isEmpty, supplied != token {
            throw Failure("STALE_SNAPSHOT", "Machine inventory or filters changed. Restart pagination.")
        }
        guard offset <= matches.count else { throw invalid }
        var page: [[String: Any]] = []
        var bytes = 1024
        for row in matches.dropFirst(offset).prefix(limit) {
            let size = try JSONSerialization.data(withJSONObject: row).count + 1
            guard bytes + size <= pageLimit else { break }
            page.append(row)
            bytes += size
        }
        if page.isEmpty, offset < matches.count { throw Failure("LIMIT", "Endpoint exceeds inventory page budget") }
        let next = offset + page.count
        return ["endpoints": page, "total": matches.count, "offset": offset, "snapshot": token,
                "next_offset": next < matches.count ? next as Any : NSNull(),
                "page_byte_limit": pageLimit, "source": "native-machine-library"]
    }

    private static func project(_ machine: Machine) -> [[String: Any]] {
        let profile = machine.profile
        var result: [[String: Any]] = []
        func endpoint(_ protocolName: String, id: String, host: String, port: Int?, username: String) -> [String: Any] {
            let bracketHost = host.contains(":") ? "[\(host)]" : host
            return ["id": id, "machine_id": WorkspaceAPI.id("machine", machine.id), "name": machine.name,
                    "group": profile.group, "protocol": protocolName,
                    "server": port.map { "\(bracketHost):\($0)" } ?? host,
                    "username": username, "favorite": profile.favorite, "tags": profile.tags]
        }
        if profile.connection.usesSSH {
            let digest = SHA256.hash(data: Data(("ruwac-mac-ssh:" + machine.id.uuidString).utf8))
            let id = "endpoint_" + digest.prefix(16).map { String(format: "%02x", $0) }.joined()
            result.append(endpoint("SSH", id: id, host: machine.host, port: machine.port, username: machine.user))
        }
        if profile.connection.usesRDP {
            let rdp = profile.rdp
            result.append(endpoint("RDP", id: WorkspaceAPI.id("endpoint", machine.id), host: rdp.host,
                                   port: rdp.port, username: rdp.username))
        }
        return result
    }
}
