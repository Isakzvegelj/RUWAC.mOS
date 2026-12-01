import AppKit
import Darwin
import SwiftUI
import WebKit

struct PreviewWorkspace: View {
    let machine: Machine
    @State private var port = 3000
    @State private var url: URL?
    @State private var issue: String?
    @State private var connecting = false
    @State private var connection: Task<Void, Never>?
    @State private var tunnel = PreviewTunnel()

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Remote loopback port")
                TextField("Port", value: $port, format: .number.grouping(.never)).frame(width: 65)
                Spacer()
                if let url {
                    Button("Open in Browser", systemImage: "safari") { NSWorkspace.shared.open(url) }
                    Button("Close Preview") { disconnect() }
                } else {
                    Button("Open Preview", systemImage: "safari") { connect() }
                        .disabled(connecting || !(1...65_535).contains(port))
                }
            }.padding(12)
            Divider()
            if let url { LocalWebView(url: url).id(url) }
            else if connecting { ProgressView("Opening SSH tunnel…").frame(maxWidth: .infinity, maxHeight: .infinity) }
            else if let issue { StatusPanel(title: "Preview Unavailable", message: issue, retry: connect) }
            else {
                ContentUnavailableView("Preview a Remote Service", systemImage: "safari",
                    description: Text("Connect to a web service running on the selected machine’s loopback address."))
            }
        }
        .onDisappear { disconnect() }
    }

    private func connect() {
        guard !connecting, (1...65_535).contains(port) else { return }
        let remotePort = port
        connecting = true
        issue = nil
        connection = Task {
            do {
                let preview = try await tunnel.connect(to: machine, port: remotePort)
                try Task.checkCancellation()
                url = preview
            } catch where !Task.isCancelled { issue = error.localizedDescription }
            catch { return }
            connecting = false
        }
    }

    private func disconnect() {
        connection?.cancel()
        connection = nil
        tunnel.close()
        url = nil
        connecting = false
    }
}

@MainActor
final class PreviewTunnel {
    private let command: any DesktopCommand
    private var process: Process?
    private var directory: URL?

    init(command: any DesktopCommand = SSHCommand(timeout: 2)) {
        self.command = command
    }

    func connect(to machine: Machine, port: Int) async throws -> URL {
        try Task.checkCancellation()
        close()
        guard (1...65_535).contains(port), !machine.isExample else { throw DesktopError.invalidTarget }
        let root = URL(filePath: "/tmp/ruwac-preview-\(UUID().uuidString.prefix(12))", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        directory = root
        let control = root.appending(path: "ssh").path
        let ssh = Process()
        let launch = SSHCredentials.launch(for: machine)
        ssh.executableURL = URL(filePath: launch.executable)
        if !launch.environment.isEmpty {
            ssh.environment = ProcessInfo.processInfo.environment.merging(launch.environment) { _, new in new }
        }
        ssh.standardInput = FileHandle.nullDevice
        ssh.standardOutput = FileHandle.nullDevice
        ssh.standardError = FileHandle.nullDevice
        do {
            ssh.arguments = try Array(machine.sshArguments().dropLast(2)) + [
                "-M", "-S", control, "-N", "-o", "ControlPersist=no", "-o", "PermitLocalCommand=no", "--", machine.host,
            ]
            try ssh.run()
            process = ssh
            let deadline = ProcessInfo.processInfo.systemUptime + 10
            let client = ["-F", "/dev/null", "-S", control]
            while ssh.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
                try Task.checkCancellation()
                if FileManager.default.fileExists(atPath: control),
                   (try? await command.run(client + ["-O", "check", "--", machine.host], input: nil)) != nil {
                    try Task.checkCancellation()
                    guard directory == root else { throw CancellationError() }
                    let local = try Self.availablePort()
                    _ = try await command.run(client + ["-o", "ExitOnForwardFailure=yes", "-O", "forward",
                        "-L", "127.0.0.1:\(local):127.0.0.1:\(port)", "--", machine.host], input: nil)
                    try Task.checkCancellation()
                    guard directory == root else { throw CancellationError() }
                    guard let url = URL(string: "http://127.0.0.1:\(local)/") else { throw DesktopError.invalidTarget }
                    return url
                }
                try await Task.sleep(for: .milliseconds(150))
            }
            throw DesktopError.failed("Could not start the SSH tunnel. Check the machine’s host key, SSH credentials, and forwarding policy.")
        } catch {
            if directory == root { close() }
            throw error
        }
    }

    func close() {
        if let process, process.isRunning { process.terminate() }
        process = nil
        if let directory { try? FileManager.default.removeItem(at: directory) }
        directory = nil
    }

    private static func availablePort() throws -> UInt16 {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw POSIXError(.EIO) }
        defer { Darwin.close(descriptor) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, size) }
        }
        guard bound == 0 else { throw POSIXError(.EADDRNOTAVAIL) }
        let named = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &size) }
        }
        guard named == 0 else { throw POSIXError(.EIO) }
        return UInt16(bigEndian: address.sin_port)
    }
}

private struct LocalWebView: NSViewRepresentable {
    let url: URL

    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = context.coordinator
        view.load(URLRequest(url: url))
        return view
    }

    func updateNSView(_ nsView: WKWebView, context: Context) {}
    func makeCoordinator() -> Navigation { Navigation(port: url.port) }

    final class Navigation: NSObject, WKNavigationDelegate {
        let port: Int?
        init(port: Int?) { self.port = port }

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
            guard let url = action.request.url, url.host() == "127.0.0.1", url.port == port, url.scheme == "http" else {
                return .cancel
            }
            return .allow
        }
    }
}
