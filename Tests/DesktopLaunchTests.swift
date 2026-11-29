import Testing
@testable import RUWAC

struct DesktopLaunchTests {
    private let session = "session_" + String(repeating: "a", count: 32)

    @Test func menuLaunchUsesOnlyTheEngineSocket() throws {
        let address = ["--ruwac-cli", "--socket", "/tmp/engine-0.4.91m14.sock"]
        let requested = address + ["--reuse-engine-workspace"]
        #expect(try DesktopLaunch.parse(requested).reuseEngineWorkspace)
        #expect(throws: DesktopError.invalidTarget) {
            try DesktopLaunch.parse(requested + ["--allow-workspace-control"])
        }
        #expect(throws: DesktopError.invalidTarget) {
            try DesktopLaunch.parse(requested + ["--session", "session_" + String(repeating: "1", count: 32)])
        }
    }

    @Test func acceptsASelectedEngineAndStableSessions() throws {
        let launch = try DesktopLaunch.parse([
            "--ruwac-cli", "--socket", "/tmp/generated-engine/engine-0.4.91.sock",
            "--session", session, "--show-machines",
        ])
        #expect(launch.socket == "/tmp/generated-engine/engine-0.4.91.sock")
        #expect(launch.sessions == [session])
        #expect(launch.showMachines)
    }

    @Test func rejectsDuplicateOrAmbiguousRequests() {
        #expect(throws: DesktopError.invalidTarget) {
            try DesktopLaunch.parse(["--ruwac-cli", "--socket", "relative.sock"])
        }
        #expect(throws: DesktopError.invalidTarget) {
            try DesktopLaunch.parse([
                "--ruwac-cli", "--socket", "/tmp/generated.sock",
                "--session", session, "--session", session,
            ])
        }
        #expect(throws: DesktopError.invalidTarget) {
            try DesktopLaunch.parse(["--ruwac-cli", "--socket", "/tmp/generated.sock", "--session", "name"])
        }
    }
}
