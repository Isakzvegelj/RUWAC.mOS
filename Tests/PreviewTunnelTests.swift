import Foundation
import Testing
@testable import RUWAC

struct PreviewTunnelTests {
    @MainActor
    @Test(.enabled(if: ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"] != nil),
          .timeLimit(.minutes(1)))
    func cancelledAttemptLeavesTheReplacementLoopbackTunnelUsable() async throws {
        let path = try #require(ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"])
        let preferences = URL(filePath: path)
        let values = try PropertyListDecoder().decode([String: Data].self, from: Data(contentsOf: preferences))
        let profiles = try #require(values[MachineLibraryStore.libraryKey])
        let machine = try #require(JSONDecoder().decode([Machine].self, from: profiles).first)
        let portFile = preferences.deletingLastPathComponent().appending(path: "preview-port")
        let remotePort = try #require(Int(String(contentsOf: portFile, encoding: .utf8)))
        let gate = PreviewCheckGate()
        let tunnel = PreviewTunnel(command: gate)
        let original = Task {
            defer { gate.finish() }
            return try await tunnel.connect(to: machine, port: remotePort)
        }
        defer {
            original.cancel()
            tunnel.close()
        }

        var reachedCheck = false
        for await _ in gate.entered {
            reachedCheck = true
            break
        }
        try #require(reachedCheck, "The original tunnel never reached its SSH control check")
        let replacement = try await tunnel.connect(to: machine, port: remotePort)
        original.cancel()
        await #expect(throws: CancellationError.self) { try await original.value }

        #expect(replacement.host() == "127.0.0.1")
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 4
        configuration.timeoutIntervalForResource = 5
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let (body, response) = try await session.data(from: replacement)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)
        #expect(body == Data("RUWAC generated web preview".utf8))
    }
}

private actor PreviewCheckGate: DesktopCommand {
    let entered: AsyncStream<Void>
    private nonisolated let signal: AsyncStream<Void>.Continuation
    private var paused = false

    init() {
        let channel = AsyncStream<Void>.makeStream()
        entered = channel.stream
        signal = channel.continuation
    }

    nonisolated func finish() {
        signal.finish()
    }

    func run(_ arguments: [String], input: Data?) async throws -> Data {
        if arguments.contains("check") && !paused {
            paused = true
            signal.yield(())
            signal.finish()
            try await Task.sleep(for: .seconds(30))
        }
        return try await SSHCommand(timeout: 2).run(arguments, input: input)
    }
}
