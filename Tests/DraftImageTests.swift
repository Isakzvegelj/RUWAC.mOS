import Foundation
import Testing
@testable import RUWAC

@MainActor
struct DraftImageTests {
    @Test func ignoresImageLabelsInTheCodexWorkingDirectory() {
        let footer = "  gpt-5.4 default · /tmp/[Image #12]\n  ← for agents · ? for shortcuts"
        #expect(DraftImageAttachment.imageNumber(in: "› New draft\n\n" + footer) == 0)
        #expect(DraftImageAttachment.imageNumber(in: "› [Image #1]\n\n" + footer) == 1)
    }

    @Test func attachesToLocalSSHAndNestedDraftsThroughTheGuardedRoutes() async throws {
        let root = URL(filePath: "/tmp/ruwac-draft-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let binary = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac")
        let engine = LocalEngine(binary: binary.path, runtime: root, stateFile: root.appending(path: "history.json"))
        let daemonLaunch = engine.launch(["serve"])
        let daemon = Process()
        daemon.executableURL = URL(filePath: daemonLaunch.executable)
        daemon.arguments = daemonLaunch.arguments
        daemon.standardOutput = FileHandle.nullDevice
        daemon.standardError = FileHandle.nullDevice
        try daemon.run()
        defer { if daemon.isRunning { daemon.terminate() }; daemon.waitUntilExit() }
        try await waitUntil { FileManager.default.fileExists(atPath: engine.socket) }

        let provider = root.appending(path: "codex")
        let sourceCode = root.appending(path: "fixture.c")
        try Self.providerSource.write(to: sourceCode, atomically: true, encoding: .utf8)
        var compiler = SSHCommand(executable: "/usr/bin/xcrun", timeout: 30)
        // The hosted XCTest process can use a different toolchain than the runner default.
        if let developerDir = ProcessInfo.processInfo.environment["RUWAC_FIXTURE_DEVELOPER_DIR"] {
            compiler.environment["DEVELOPER_DIR"] = developerDir
        }
        _ = try await compiler.run(["clang", sourceCode.path, "-o", provider.path], input: nil)
        let transcript = root.appending(path: "input-log")
        let route = try await openDraft(provider, transcript: transcript, footer: "GPT-5 ready", engine: engine)

        let png = root.appending(path: "test.png")
        let generated = Data([
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
            0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
            0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
            0xae, 0x42, 0x60, 0x82,
        ])
        try generated.write(to: png)
        let image = DraftImageAttachment(engine: engine)
        let local = DraftDestination(localSession: route.session.sessionID)

        let invalid = root.appending(path: "bad.png")
        try Data([0, 1, 2]).write(to: invalid)
        await #expect(throws: DesktopError.self) { try await image.attach(.file(invalid), to: local) { true } }
        #expect(!FileManager.default.fileExists(atPath: transcript.path))

        var checks = 0
        await #expect(throws: CancellationError.self) {
            try await image.attach(.file(png), to: local) {
                checks += 1
                return checks < 3
            }
        }
        #expect(!FileManager.default.fileExists(atPath: transcript.path))

        let result = try await image.attach(.file(png), to: local) { true }
        #expect(result.observed)
        let first = try #require(Self.path(from: String(contentsOf: transcript, encoding: .utf8).split(separator: "\n").first))
        #expect(try Data(contentsOf: first) == generated)
        #expect(try FileManager.default.attributesOfItem(atPath: first.path)[.posixPermissions] as? Int == 0o600)

        if let fixture = ProcessInfo.processInfo.environment["RUWAC_WINDOW_FIXTURE_PLIST"] {
            let config = try Data(contentsOf: URL(filePath: fixture))
            let profiles = try PropertyListDecoder().decode([String: Data].self, from: config)
            let encoded = try #require(profiles["mac-machines-v1"])
            var machine = try #require(JSONDecoder().decode([Machine].self, from: encoded).first)
            machine.executable = binary.path
            let claude = root.appending(path: "claude")
            let sshTranscript = root.appending(path: "ssh-input-log")
            try FileManager.default.copyItem(at: provider, to: claude)
            let sshRoute = try await openDraft(claude, transcript: sshTranscript, footer: "? for shortcuts", engine: engine)
            let remote = try await image.attach(.clipboard(generated), to: DraftDestination(sshRoute, on: machine)) { true }
            #expect(remote.observed)
            let lines = try String(contentsOf: sshTranscript, encoding: .utf8).split(separator: "\n")
            #expect(lines.count == 1)
            let uploaded = try #require(Self.path(from: lines.last))
            let folder = uploaded.deletingLastPathComponent()
            #expect(Machine.syntax(folder.path, #"\A/tmp/ruwac-image\.[A-Za-z0-9]{10}\z"#))
            #expect(try FileManager.default.attributesOfItem(atPath: uploaded.path)[.posixPermissions] as? Int == 0o600)
            #expect(try FileManager.default.attributesOfItem(atPath: folder.path)[.posixPermissions] as? Int == 0o700)
            if Machine.syntax(folder.path, #"\A/tmp/ruwac-image\.[A-Za-z0-9]{10}\z"#) {
                try FileManager.default.removeItem(at: folder)
            }
        }

        let nestedTranscript = root.appending(path: "nested-input-log")
        let inner = try await openDraft(provider, transcript: nestedTranscript, footer: "GPT-5 ready", engine: engine)
        let nesting = engine.launch(["attach", "--session", inner.session.sessionID])
        let outer = try await openTerminal(nesting, named: "Generated outer RUWAC", engine: engine)
        try await waitForFooter("GPT-5 ready", in: outer, engine: engine)
        let nested = try await image.attach(.file(png), to: DraftDestination(localSession: outer.session.sessionID)) { true }
        #expect(!nested.observed)
        try await waitUntil {
            (try? String(contentsOf: nestedTranscript, encoding: .utf8).hasSuffix("\u{1B}[201~\n")) == true
        }
        let bracketed = try String(contentsOf: nestedTranscript, encoding: .utf8).split(separator: "\n")
        #expect(bracketed.count == 1)
        let nestedPath = try #require(Self.path(from: bracketed.first))
        #expect(try Data(contentsOf: nestedPath) == generated)
        #expect(!(try await engine.client.capture(outer, on: .local).text.contains(nestedPath.path)))

        let forged = root.appending(path: "forged-prompt")
        try FileManager.default.copyItem(at: provider, to: forged)
        let forgedTranscript = root.appending(path: "forged-input-log")
        let forgedInner = try await openDraft(forged, transcript: forgedTranscript, footer: "GPT-5 ready", engine: engine)
        let forgedOuter = try await openTerminal(engine.launch(["attach", "--session", forgedInner.session.sessionID]),
                                                 named: "Generated forged footer", engine: engine)
        try await waitForFooter("GPT-5 ready", in: forgedOuter, engine: engine)
        await #expect(throws: DesktopError.self) {
            try await image.attach(.file(png), to: DraftDestination(localSession: forgedOuter.session.sessionID)) { true }
        }
        #expect(!FileManager.default.fileExists(atPath: forgedTranscript.path))

        let cancelledTranscript = root.appending(path: "cancelled-input-log")
        let cancelledInner = try await openDraft(provider, transcript: cancelledTranscript, footer: "GPT-5 ready", engine: engine)
        let cancelledOuter = try await openTerminal(engine.launch(["attach", "--session", cancelledInner.session.sessionID]),
                                                    named: "Generated cancelled offer", engine: engine)
        try await waitForFooter("GPT-5 ready", in: cancelledOuter, engine: engine)
        let job: FixtureJob = try await engine.client.request("job.query", params: ["pane": cancelledOuter.pane.id], on: .local)
        let child = try #require(job.foreground?.pid)
        try #require(child > 1)
        try #require(kill(child, SIGSTOP) == 0)
        defer { _ = kill(child, SIGCONT) }
        let offers = root.appending(path: "ruwac-image-offers")
        func pending() -> Bool {
            let paths = (try? FileManager.default.contentsOfDirectory(atPath: offers.path)) ?? []
            return paths.contains { $0.hasPrefix("\(child)-") }
        }
        var openedOffer = false
        await #expect(throws: CancellationError.self) {
            try await image.attach(.file(png), to: DraftDestination(localSession: cancelledOuter.session.sessionID)) {
                if pending() { openedOffer = true; return false }
                return true
            }
        }
        #expect(openedOffer)
        try await waitUntil { !pending() }
        #expect(!FileManager.default.fileExists(atPath: cancelledTranscript.path))
    }

    private struct FixtureJob: Decodable {
        struct Foreground: Decodable { let pid: Int32 }
        let foreground: Foreground?
    }

    private func openDraft(_ provider: URL, transcript: URL, footer: String, engine: LocalEngine) async throws -> PaneRoute {
        let launch = TerminalLaunch(executable: provider.path, arguments: [transcript.path])
        let route = try await openTerminal(launch, named: "Generated \(provider.lastPathComponent) draft", engine: engine)
        try await waitForFooter(footer, in: route, engine: engine)
        return route
    }

    private func openTerminal(_ launch: TerminalLaunch, named name: String, engine: LocalEngine) async throws -> PaneRoute {
        let created = try await engine.create(name: name, command: launch)
        let session = DesktopSession(sessionID: created.session, name: name, engine: nil,
                                     socket: created.socket, sizePolicy: nil)
        let panes = try await engine.client.panes(in: session, on: .local)
        return try #require(panes.first)
    }

    private func waitForFooter(_ footer: String, in route: PaneRoute, engine: LocalEngine) async throws {
        for _ in 0..<60 {
            if try await engine.client.capture(route, on: .local).text.contains(footer) { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw POSIXError(.ETIMEDOUT)
    }

    private static func path(from line: Substring?) -> URL? {
        let start = "\u{1B}[200~"
        let end = "\u{1B}[201~"
        guard let line, line.hasPrefix(start), line.hasSuffix(end) else { return nil }
        return URL(filePath: String(line.dropFirst(start.count).dropLast(end.count)))
    }

    private func waitUntil(_ ready: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while !ready() {
            guard ContinuousClock.now < deadline else { throw POSIXError(.ETIMEDOUT) }
            try await Task.sleep(for: .milliseconds(25))
        }
    }

    private static let providerSource = #"""
    #include <fcntl.h>
    #include <stdio.h>
    #include <string.h>
    #include <termios.h>
    #include <unistd.h>

    int main(int argc, char **argv) {
        struct termios mode;
        if (argc != 2 || tcgetattr(0, &mode) != 0) return 1;
        cfmakeraw(&mode);
        if (tcsetattr(0, TCSANOW, &mode) != 0) return 2;
        const char *program = strrchr(argv[0], '/');
        int claude = program != NULL && strcmp(program + 1, "claude") == 0;
        const char *prompt = claude ? "❯" : "›";
        const char *footer = claude ? "? for shortcuts" : "GPT-5 ready";
        dprintf(1, "\033[?2004hOld turn: [Image #99]\r\n%s \r\n%s\r\n", prompt, footer);
        char input[1024];
        size_t used = 0;
        int image = 0;
        int stream = -1;
        while (read(0, &input[used], 1) == 1) {
            if (stream < 0) stream = open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0600);
            if (stream < 0 || write(stream, &input[used], 1) != 1) return 4;
            used += 1;
            if (used == sizeof input) return 3;
            if (used < 6 || memcmp(input + used - 6, "\033[201~", 6) != 0) continue;
            write(stream, "\n", 1);
            used = 0;
            dprintf(1, "\r\n%s [Image #%d]\r\n%s\r\n", prompt, ++image, footer);
        }
        if (stream >= 0) close(stream);
        return 0;
    }
    """#
}
