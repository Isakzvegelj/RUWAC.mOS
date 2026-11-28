import Darwin
import Foundation

struct SSHCommand: DesktopCommand {
    var outputLimit = 1_048_577
    var timeout: TimeInterval = 15

    func run(_ arguments: [String], input: Data?) async throws -> Data {
        let worker = Task.detached(priority: .userInitiated) {
            try runBlocking(arguments, input: input)
        }
        return try await withTaskCancellationHandler {
            try await worker.value
        } onCancel: {
            worker.cancel()
        }
    }

    private func runBlocking(_ arguments: [String], input: Data?) throws -> Data {
        try Task.checkCancellation()
        let files = FileManager.default
        let root = files.temporaryDirectory.appending(path: "ruwac-ssh-\(UUID().uuidString)")
        try files.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: root) }

        let stdin = root.appending(path: "stdin")
        let stdout = root.appending(path: "stdout")
        let stderr = root.appending(path: "stderr")
        try (input ?? Data()).write(to: stdin)
        try Data().write(to: stdout)
        try Data().write(to: stderr)
        let inputHandle = try FileHandle(forReadingFrom: stdin)
        let outputHandle = try FileHandle(forWritingTo: stdout)
        let errorHandle = try FileHandle(forWritingTo: stderr)
        defer {
            try? inputHandle.close()
            try? outputHandle.close()
            try? errorHandle.close()
        }

        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/ssh")
        process.arguments = arguments
        process.standardInput = inputHandle
        process.standardOutput = outputHandle
        process.standardError = errorHandle
        try process.run()
        defer {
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

        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        repeat {
            try Task.checkCancellation()
            guard try length(outputHandle) <= outputLimit, try length(errorHandle) <= 65_536 else {
                throw DesktopError.outputLimit
            }
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw DesktopError.timeout }
            if process.isRunning { Thread.sleep(forTimeInterval: 0.025) }
        } while process.isRunning
        guard try length(outputHandle) <= outputLimit, try length(errorHandle) <= 65_536 else {
            throw DesktopError.outputLimit
        }
        if process.terminationStatus != 0 {
            let bytes = try Data(contentsOf: stderr)
            let clean = String(decoding: bytes, as: UTF8.self).unicodeScalars.filter {
                !CharacterSet.controlCharacters.contains($0) || $0.value == 10
            }
            let message = String(String.UnicodeScalarView(clean)).trimmingCharacters(in: .whitespacesAndNewlines)
            throw DesktopError.failed(message.isEmpty ? "SSH or RUWAC exited with status \(process.terminationStatus)." : String(message.prefix(800)))
        }
        return try Data(contentsOf: stdout)
    }

    private func length(_ handle: FileHandle) throws -> Int {
        var result = stat()
        guard fstat(handle.fileDescriptor, &result) == 0 else { throw POSIXError(.EIO) }
        return Int(result.st_size)
    }
}
