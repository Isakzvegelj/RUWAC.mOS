import Foundation

struct RDPViewportSize: Equatable, Sendable {
    let width: Int
    let height: Int

    init?(_ size: CGSize) {
        guard size.width.isFinite, size.height.isFinite, size.width > 0, size.height > 0 else { return nil }
        width = Int(min(4_096, max(200, size.width))) & ~1
        height = Int(min(4_096, max(200, size.height)))
    }
}

struct RDPViewportStability {
    private var size: RDPViewportSize?
    private var changedAt: ContinuousClock.Instant?

    mutating func record(_ sample: RDPViewportSize?, at now: ContinuousClock.Instant) {
        guard size != sample else { return }
        size = sample
        changedAt = now
    }

    func settled(at now: ContinuousClock.Instant) -> RDPViewportSize? {
        guard let changedAt, now - changedAt >= .milliseconds(100) else { return nil }
        return size
    }
}
