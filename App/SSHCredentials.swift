import CryptoKit
import Foundation
import Security

enum SSHCredentials {
    private static let service = "com.pzb.ruwac.mac.ssh"

    struct Launch {
        let executable: String
        var environment: [String: String] = [:]
    }

    static func launch(for machine: Machine) -> Launch {
        let systemSSH = Launch(executable: "/usr/bin/ssh")
        guard machine.profile.ssh.savedPassword == true,
              let helper = Bundle.main.url(forResource: "SSHAskpass", withExtension: "sh", subdirectory: "Resources"),
              let wrapper = Bundle.main.url(forResource: "SSHWithPassword", withExtension: "sh", subdirectory: "Resources"),
              FileManager.default.isExecutableFile(atPath: helper.path),
              FileManager.default.isExecutableFile(atPath: wrapper.path) else { return systemSSH }
        return Launch(executable: wrapper.path, environment: [
            "SSH_ASKPASS": helper.path, "SSH_ASKPASS_REQUIRE": "force", "LC_ALL": "C",
            "RUWAC_SSH_KEYCHAIN_ACCOUNT": account(for: machine),
        ])
    }

    static func passwordExists(for machine: Machine) throws -> Bool {
        var find = query(for: machine)
        find[kSecMatchLimit as String] = kSecMatchLimitOne
        let code = SecItemCopyMatching(find as CFDictionary, nil)
        if code == errSecItemNotFound { return false }
        guard code == errSecSuccess else { throw error("check") }
        return true
    }

    static func password(for machine: Machine) throws -> String {
        var find = query(for: machine)
        find[kSecMatchLimit as String] = kSecMatchLimitOne
        find[kSecReturnData as String] = true
        var result: CFTypeRef?
        let code = SecItemCopyMatching(find as CFDictionary, &result)
        guard code == errSecSuccess, let bytes = result as? Data,
              let value = String(data: bytes, encoding: .utf8), !value.isEmpty else {
            throw error("read")
        }
        return value
    }

    static func save(_ password: String, for machine: Machine) throws {
        guard !password.isEmpty, Machine.singleLine(password, limit: 1_024) else {
            throw DesktopError.failed("Enter an SSH password on one line.")
        }
        guard machine.groupCredentials?.sshAccount == nil else { throw error("replace a shared") }
        let query = query(for: machine)
        let secret = Data(password.utf8)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: secret] as CFDictionary)
        if status == errSecItemNotFound {
            var item = query
            item[kSecValueData as String] = secret
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw error("save") }
        } else if status != errSecSuccess { throw error("save") }
    }

    static func insertPasswordIfMissing(_ password: String, for machine: Machine) throws -> Bool {
        guard machine.groupCredentials?.sshAccount == nil,
              !password.isEmpty, Machine.singleLine(password, limit: 1_024) else { throw error("import") }
        var attributes = query(for: machine)
        attributes[kSecValueData as String] = Data(password.utf8)
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem { return false }
        guard status == errSecSuccess else { throw error("import") }
        return true
    }

    static func forget(_ machine: Machine) throws {
        guard machine.groupCredentials?.sshAccount == nil else { throw error("remove a shared") }
        let status = SecItemDelete(query(for: machine) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw error("remove") }
    }

    private static func query(for machine: Machine) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: account(for: machine)]
    }

    static func samePasswordAccount(_ first: Machine, _ second: Machine) -> Bool {
        account(for: first) == account(for: second)
    }

    private static func account(for machine: Machine) -> String {
        machine.groupCredentials?.sshAccount ?? endpointAccount(for: machine)
    }

    static func endpointAccount(for machine: Machine) -> String {
        let endpoint = [machine.id.uuidString, machine.host.lowercased(), String(machine.port ?? 22), machine.user,
                        machine.profile.ssh.jumpHost, machine.profile.ssh.knownHostsFile].joined(separator: "\u{0}")
        return SHA256.hash(data: Data(endpoint.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func error(_ action: String) -> DesktopError {
        .failed("RUWAC could not \(action) the SSH password in Keychain.")
    }
}
