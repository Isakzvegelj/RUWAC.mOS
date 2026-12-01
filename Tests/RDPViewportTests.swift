import Foundation
import Testing
@testable import RUWAC

struct RDPViewportTests {
    @Test func convertsAnAllocatedViewportToSupportedDesktopDimensions() throws {
        #expect(RDPViewportSize(.zero) == nil)
        #expect(RDPViewportSize(CGSize(width: 0, height: 900)) == nil)
        #expect(RDPViewportSize(CGSize(width: CGFloat.infinity, height: 900)) == nil)
        let normal = try #require(RDPViewportSize(CGSize(width: 1_401.75, height: 868.5)))
        #expect(normal.width == 1_400)
        #expect(normal.height == 868)
        let clamped = try #require(RDPViewportSize(CGSize(width: 9_000, height: 100)))
        #expect(clamped.width == 4_096)
        #expect(clamped.height == 200)
    }

    @Test func requiresAStableAllocatedViewportBeforeConnecting() throws {
        let start = ContinuousClock.now
        let first = try #require(RDPViewportSize(CGSize(width: 1_280, height: 720)))
        let resized = try #require(RDPViewportSize(CGSize(width: 1_400, height: 868)))
        var viewport = RDPViewportStability()
        #expect(viewport.settled(at: start) == nil)
        viewport.record(first, at: start + .milliseconds(5))
        #expect(viewport.settled(at: start + .milliseconds(104)) == nil)
        viewport.record(resized, at: start + .milliseconds(105))
        #expect(viewport.settled(at: start + .milliseconds(204)) == nil)
        viewport.record(resized, at: start + .milliseconds(204))
        #expect(viewport.settled(at: start + .milliseconds(205)) == resized)
        viewport.record(nil, at: start + .milliseconds(206))
        #expect(viewport.settled(at: start + .milliseconds(206)) == nil)
        viewport.record(resized, at: start + .milliseconds(220))
        #expect(viewport.settled(at: start + .milliseconds(319)) == nil)
        #expect(viewport.settled(at: start + .milliseconds(320)) == resized)
    }
}
