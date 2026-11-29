import CoreGraphics
import Foundation

enum WorkspaceSplitAxis: String, Codable, CaseIterable, Identifiable {
    case sideBySide, stacked

    var id: Self { self }

    var action: String {
        switch self {
        case .sideBySide: "Split Right with"
        case .stacked: "Split Below with"
        }
    }
}

indirect enum WorkspaceLayout: Codable, Equatable {
    case tab(UUID)
    case split(id: UUID, axis: WorkspaceSplitAxis, fraction: Double, first: WorkspaceLayout, second: WorkspaceLayout)

    var tabIDs: [UUID] {
        switch self {
        case .tab(let id): [id]
        case .split(_, _, _, let first, let second): first.tabIDs + second.tabIDs
        }
    }

    var firstTab: UUID {
        switch self {
        case .tab(let id): id
        case .split(_, _, _, let first, _): first.firstTab
        }
    }

    var tabIdentity: UUID {
        switch self {
        case .tab(let id), .split(let id, _, _, _, _): id
        }
    }

    func joined(with other: WorkspaceLayout, along axis: WorkspaceSplitAxis) -> WorkspaceLayout {
        .split(id: UUID(), axis: axis, fraction: 0.5, first: self, second: other)
    }

    /// Prune unavailable tabs and collapse each divider that lost one side.
    func replacingTabs(_ replacements: [UUID: UUID], freshSplitIDs: Bool = false) -> WorkspaceLayout? {
        switch self {
        case .tab(let id):
            return replacements[id].map(Self.tab)
        case .split(let id, let axis, let fraction, let first, let second):
            let a = first.replacingTabs(replacements, freshSplitIDs: freshSplitIDs)
            let b = second.replacingTabs(replacements, freshSplitIDs: freshSplitIDs)
            if let a, let b { return .split(id: freshSplitIDs ? UUID() : id, axis: axis, fraction: fraction, first: a, second: b) }
            return a ?? b
        }
    }

    func resizing(_ dividerID: UUID, to value: Double) -> WorkspaceLayout {
        switch self {
        case .tab:
            return self
        case .split(let id, let axis, let fraction, let first, let second):
            if id == dividerID {
                return .split(id: id, axis: axis, fraction: Self.limit(value), first: first, second: second)
            }
            return .split(id: id, axis: axis, fraction: fraction,
                          first: first.resizing(dividerID, to: value), second: second.resizing(dividerID, to: value))
        }
    }

    func geometry(in bounds: CGRect) -> WorkspaceGeometry {
        var geometry = WorkspaceGeometry()
        place(in: bounds, into: &geometry)
        return geometry
    }

    private static func limit(_ ratio: Double) -> Double {
        guard ratio.isFinite else { return 0.5 }
        return min(0.8, max(0.2, ratio))
    }

    private func place(in bounds: CGRect, into geometry: inout WorkspaceGeometry) {
        switch self {
        case .tab(let id):
            geometry.tabs[id] = bounds
        case .split(let id, let axis, let fraction, let first, let second):
            let horizontal = axis == .sideBySide
            let available = horizontal ? bounds.width : bounds.height
            let thickness = min(8, available)
            let division = max(0, available - thickness) * Self.limit(fraction)
            let edge: CGRectEdge = horizontal ? .minXEdge : .minYEdge
            let leading = bounds.divided(atDistance: division, from: edge)
            let gap = leading.remainder.divided(atDistance: thickness, from: edge)
            geometry.dividers.append(.init(id: id, axis: axis, frame: gap.slice, container: bounds))
            first.place(in: leading.slice, into: &geometry)
            second.place(in: gap.remainder, into: &geometry)
        }
    }
}

struct WorkspaceGeometry {
    struct Divider: Identifiable {
        let id: UUID
        let axis: WorkspaceSplitAxis
        let frame: CGRect
        let container: CGRect

        func fraction(at point: CGPoint) -> Double {
            if axis == .sideBySide {
                return (point.x - container.minX - frame.width / 2) / max(1, container.width - frame.width)
            }
            return (point.y - container.minY - frame.height / 2) / max(1, container.height - frame.height)
        }
    }

    var tabs: [UUID: CGRect] = [:]
    var dividers: [Divider] = []
}
