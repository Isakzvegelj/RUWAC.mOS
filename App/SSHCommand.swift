import Darwin
import Foundation

struct SSHCommand: DesktopCommand {
    var executable = "/usr/bin/ssh"
    var fixedArguments: [String] = []
    var outputLimit = 1_048_577

    var timeout: TimeInterval = 15
    var environment: [String: String] = [:]

    func authenticated(for machine: Machine) -> SSHCommand {
        var command = self
        let launch = SSHCredentials.launch(for: machine)
        command.executable = launch.executable
        command.environment = launch.environment
        return command
    }

    func run(_ arguments: [String], input: Data?) async throws -> Data {
        try await run(arguments, input: input, holdInputOpen: false)
    }

    struct Captured: Sendable {
        let output: Data
        let status: Int32
    }

    /// OpenSSH's private client log excludes remote command output and banners.
    func captureSSHDiagnostics(_ arguments: [String]) async throws -> Captured {
        try await capture(arguments, input: nil, holdInputOpen: false, mode: .diagnostics)
    }

    func captureSecret(_ arguments: [String], input: Data) async throws -> Data {
        try await capture(arguments, input: input, holdInputOpen: false, mode: .secret).output
    }

    private enum CaptureMode { case ordinary, diagnostics, secret }

    func runWhileInputOpen(_ arguments: [String]) async throws -> Data {
        try await run(arguments, input: nil, holdInputOpen: true)
    }

    private func run(_ arguments: [String], input: Data?, holdInputOpen: Bool) async throws -> Data {
        try await capture(arguments, input: input, holdInputOpen: holdInputOpen, mode: .ordinary).output
    }

    private func capture(_ arguments: [String], input: Data?, holdInputOpen: Bool, mode: CaptureMode) async throws -> Captured {
        let worker = Task.detached(priority: .userInitiated) {
            try runBlocking(arguments, input: input, holdInputOpen: holdInputOpen, mode: mode)
        }
        return try await withTaskCancellationHandler {
            try await worker.value
        } onCancel: {
            worker.cancel()
        }
    }

    private func runBlocking(_ arguments: [String], input: Data?, holdInputOpen: Bool,
                             mode: CaptureMode) throws -> Captured {
        try Task.checkCancellation()
        let files = FileManager.default
        let root = files.temporaryDirectory.appending(path: "ruwac-ssh-\(UUID().uuidString)")
        try files.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: root) }

        let stdin = root.appending(path: "stdin")
        let stdout = root.appending(path: "stdout")
        let stderr = root.appending(path: "stderr")
        let clientLog = root.appending(path: "ssh-client")
        try (input ?? Data()).write(to: stdin)
        let inputHandle = try FileHandle(forReadingFrom: stdin)
        let secretOutput = mode == .secret ? Pipe() : nil
        let outputHandle: FileHandle?
        let errorHandle: FileHandle?
        if let secretOutput {
            let fd = secretOutput.fileHandleForReading.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw POSIXError(.EIO) }
            outputHandle = nil
            errorHandle = nil
        } else {
            try Data().write(to: stdout)
            try Data().write(to: stderr)
            outputHandle = try FileHandle(forWritingTo: stdout)
            errorHandle = try FileHandle(forWritingTo: stderr)
        }
        defer {
            try? inputHandle.close()
            try? outputHandle?.close()
            try? errorHandle?.close()
            try? secretOutput?.fileHandleForReading.close()
        }

        let process = Process()
        process.executableURL = URL(filePath: executable)
        let logHandle: FileHandle?
        if mode == .diagnostics {
            guard files.createFile(atPath: clientLog.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw POSIXError(.EIO)
            }
            logHandle = try FileHandle(forReadingFrom: clientLog)
        } else {
            logHandle = nil
        }
        defer { try? logHandle?.close() }
        let logging = mode == .diagnostics ? ["-E", clientLog.path] : []
        process.arguments = fixedArguments + logging + arguments
        if !environment.isEmpty {
            process.environment = ProcessInfo.processInfo.environment.merging(environment) { _, new in new }
        }
        let control = holdInputOpen ? Pipe() : nil
        if let control { process.standardInput = control } else { process.standardInput = inputHandle }
        if let secretOutput { process.standardOutput = secretOutput } else { process.standardOutput = outputHandle }
        process.standardError = errorHandle ?? FileHandle.nullDevice
        try process.run()
        try? secretOutput?.fileHandleForWriting.close()
        defer {
            if let control {
                try? control.fileHandleForWriting.close()
                let revocationDeadline = ProcessInfo.processInfo.systemUptime + 0.3
                while process.isRunning && ProcessInfo.processInfo.systemUptime < revocationDeadline {
                    Thread.sleep(forTimeInterval: 0.02)
                }
            }
            if process.isRunning {
                process.terminate()
                let exitDeadline = ProcessInfo.processInfo.systemUptime + 0.3
                while process.isRunning && ProcessInfo.processInfo.systemUptime < exitDeadline {
                    Thread.sleep(forTimeInterval: 0.02)
                }
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            }
            process.waitUntilExit()
        }

        var protectedOutput = Data()
        func checkLimits() throws {
            if let secretOutput {
                try drain(secretOutput.fileHandleForReading, into: &protectedOutput)
            }
            guard try (outputHandle.map(length) ?? 0) <= outputLimit,
                  try (errorHandle.map(length) ?? 0) <= 65_536,
                  try (logHandle.map(length) ?? 0) <= 262_144 else { throw DesktopError.outputLimit }
        }

        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        repeat {
            try Task.checkCancellation()
            try checkLimits()
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw DesktopError.timeout }
            if process.isRunning { Thread.sleep(forTimeInterval: 0.025) }
        } while process.isRunning
        try checkLimits()
        if mode == .diagnostics {
            return Captured(output: try Data(contentsOf: clientLog), status: process.terminationStatus)
        }
        if mode == .secret {
            guard process.terminationStatus == 0 else {
                throw DesktopError.failed("The Linux source could not complete the credential request.")
            }
            return Captured(output: protectedOutput, status: 0)
        }
        if process.terminationStatus != 0 {
            let bytes = try Data(contentsOf: stderr)
            let clean = String(decoding: bytes, as: UTF8.self).unicodeScalars.filter {
                !CharacterSet.controlCharacters.contains($0) || $0.value == 10
            }
            let message = String(String.UnicodeScalarView(clean)).trimmingCharacters(in: .whitespacesAndNewlines)
            throw DesktopError.failed(message.isEmpty ? "SSH or RUWAC exited with status \(process.terminationStatus)." : String(message.prefix(800)))
        }
        return Captured(output: try Data(contentsOf: stdout), status: process.terminationStatus)
    }

    private func drain(_ handle: FileHandle, into output: inout Data) throws {
        var chunk = [UInt8](repeating: 0, count: 4_096)
        while true {
            try Task.checkCancellation()
            let count = chunk.withUnsafeMutableBytes {
                Darwin.read(handle.fileDescriptor, $0.baseAddress, $0.count)
            }
            if count > 0 {
                guard output.count + count <= outputLimit else { throw DesktopError.outputLimit }
                output.append(contentsOf: chunk.prefix(count))
            } else if count == 0 || errno == EAGAIN || errno == EWOULDBLOCK {
                return
            } else if errno != EINTR {
                throw POSIXError(.EIO)
            }
        }
    }

    private func length(_ handle: FileHandle) throws -> Int {
        var result = stat()
        guard fstat(handle.fileDescriptor, &result) == 0 else { throw POSIXError(.EIO) }
        return Int(result.st_size)
    }
}
