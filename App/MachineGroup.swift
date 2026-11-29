import Foundation

struct MachineGroup: Identifiable, Codable, Hashable, Sendable {
    struct Inheritance: Codable, Hashable, Sendable {
        var connection = false
        var presentation = false
        var sshCredential = false
        var rdpCredential = false
    }

    var id = UUID()
    var path = ""
    var username = ""
    var network = ""
    var gateway = ""
    var identityFile = ""
    var useIdentityKeychain = false
    var knownHostsFile = ""
    var jumpHost = ""
    var rdpCAFile = ""
    var display: RDPPreferences.Display = .dynamic
    var clipboard: RDPPreferences.ClipboardPolicy = .off
    var credentialProfile: Machine.ID?

    static func contains(_ path: String, in root: String) -> Bool {
        !root.isEmpty && (root == path || path.hasPrefix(root + "/"))
    }

    func validate() throws {
        guard !path.isEmpty, Machine.singleLine(path, limit: 1_024),
              !path.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }),
              Machine.singleLine(username, limit: 255),
              Machine.singleLine(network, limit: 1_024), Machine.singleLine(gateway, limit: 1_024),
              rdpCAFile.isEmpty || ((rdpCAFile.hasPrefix("/") || rdpCAFile.hasPrefix("~/")) &&
                                    Machine.singleLine(rdpCAFile, limit: 1_024)) else {
            throw DesktopError.failed("Enter a valid full group path and one-line connection defaults. An RDP CA file needs an absolute or ~/ path.")
        }
        try SSHPreferences(identityFile: identityFile, knownHostsFile: knownHostsFile, jumpHost: jumpHost).validate()
    }
}

struct GroupCredentialRouting: Hashable, Sendable {
    struct RDPSource: Hashable, Sendable {
        let id: Machine.ID
        let settings: RDPPreferences
    }

    var sshAccount: String?
    var rdpSource: RDPSource?
    var sshIssue: String?
    var rdpIssue: String?
}

struct MachineGroupResolver {
    let groups: [MachineGroup]
    let machines: [Machine]

    var effectiveMachines: [Machine] { machines.map(resolve) }

    func resolveOwnCredentials(_ raw: Machine) -> Machine {
        applyingDefaults(to: raw, chain: hierarchy(for: raw.profile.group))
    }

    func resolve(_ raw: Machine) -> Machine {
        guard let inheritance = raw.profile.inheritance, inheritance.connection || inheritance.presentation else { return raw }
        let chain = hierarchy(for: raw.profile.group)
        var effective = applyingDefaults(to: raw, chain: chain)
        guard inheritance.connection, inheritance.sshCredential || inheritance.rdpCredential else { return effective }

        let sourceID = chain.compactMap(\.credentialProfile).first
        let source = machines.first { $0.id == sourceID }.map(resolveOwnCredentials)
        var route = GroupCredentialRouting()
        var details = effective.profile
        if details.connection.usesSSH && inheritance.sshCredential {
            if let source, source.profile.connection.usesSSH, source.profile.ssh.savedPassword == true {
                route.sshAccount = SSHCredentials.endpointAccount(for: source)
                details.ssh.savedPassword = true
                if effective.user.isEmpty { effective.user = source.user }
            } else {
                route.sshIssue = "The group needs a profile with a saved SSH password."
            }
        }
        if details.connection.usesRDP && inheritance.rdpCredential {
            if let source, source.profile.connection.usesRDP {
                let settings = source.profile.rdp
                route.rdpSource = .init(id: source.id, settings: RDPPreferences(
                    host: settings.host, port: settings.port, username: settings.username, domain: settings.domain
                ))
                if details.rdp.username.isEmpty { details.rdp.username = settings.username }
            } else {
                route.rdpIssue = "The group needs a Remote Desktop credential profile."
            }
        }
        effective.details = details
        effective.groupCredentials = route
        return effective
    }

    private func hierarchy(for path: String) -> [MachineGroup] {
        groups.filter { MachineGroup.contains(path, in: $0.path) }.sorted { $0.path.count > $1.path.count }
    }

    private func applyingDefaults(to raw: Machine, chain: [MachineGroup]) -> Machine {
        guard let inheritance = raw.profile.inheritance, let nearestGroup = chain.first else { return raw }
        var effective = raw
        var details = raw.profile
        if inheritance.presentation && details.connection.usesRDP {
            details.rdp.display = nearestGroup.display
            details.rdp.clipboardPolicy = nearestGroup.clipboard
        }
        if inheritance.connection {
            func nearest(_ field: KeyPath<MachineGroup, String>) -> String {
                chain.lazy.map { $0[keyPath: field] }.first { !$0.isEmpty } ?? ""
            }
            if details.network?.isEmpty != false { details.network = nearest(\.network) }
            if details.gateway?.isEmpty != false { details.gateway = nearest(\.gateway) }
            if details.connection.usesSSH {
                if effective.user.isEmpty { effective.user = nearest(\.username) }
                if details.ssh.jumpHost.isEmpty { details.ssh.jumpHost = nearest(\.jumpHost) }
                if details.ssh.knownHostsFile.isEmpty { details.ssh.knownHostsFile = nearest(\.knownHostsFile) }
                if details.ssh.identityFile.isEmpty, let donor = chain.first(where: { !$0.identityFile.isEmpty }) {
                    details.ssh.identityFile = donor.identityFile
                    details.ssh.saveIdentityPassphrase = donor.useIdentityKeychain
                }
            }
            if details.connection.usesRDP {
                if details.rdp.username.isEmpty { details.rdp.username = nearest(\.username) }
                if details.rdp.trust?.isEmpty != false, details.rdp.useSystemTrust != true {
                    let path = nearest(\.rdpCAFile)
                    if !path.isEmpty { details.rdp.trust = NSString(string: path).expandingTildeInPath }
                }
            }
        }
        effective.details = details
        return effective
    }
}
