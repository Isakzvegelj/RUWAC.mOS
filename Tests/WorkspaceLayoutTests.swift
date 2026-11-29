import CoreGraphics
import Foundation
import Testing
@testable import RUWAC

struct WorkspaceLayoutTests {
    @Test func nestedViewsKeepTheirIdentitiesWhenResizedOrSeparated() throws {
        let left = UUID()
        let upper = UUID()
        let lower = UUID()
        let layout = WorkspaceLayout.tab(left).joined(
            with: WorkspaceLayout.tab(upper).joined(with: .tab(lower), along: .stacked),
            along: .sideBySide
        )
        let bounds = CGRect(x: 0, y: 0, width: 1_000, height: 600)
        let first = layout.geometry(in: bounds)
        #expect(first.tabs[left] == CGRect(x: 0, y: 0, width: 496, height: 600))
        #expect(first.tabs[upper] == CGRect(x: 504, y: 0, width: 496, height: 296))
        #expect(first.tabs[lower] == CGRect(x: 504, y: 304, width: 496, height: 296))

        let divider = try #require(first.dividers.first)
        let resized = layout.resizing(divider.id, to: 0.25)
        #expect(resized.geometry(in: bounds).tabs[left]?.width == 248)
        #expect(resized.tabIDs == [left, upper, lower])

        let reopened = UUID()
        let pruned = try #require(resized.replacingTabs([left: left, lower: reopened]))
        #expect(pruned.tabIDs == [left, reopened])
        #expect(pruned.geometry(in: bounds).dividers.count == 1)
    }

    @Test func savesSplitLayoutAndReadsEarlierWorkspaces() throws {
        let first = SavedWorkspace.Tab(kind: .machine, title: "A")
        let second = SavedWorkspace.Tab(kind: .desktop, title: "B")
        let layout = WorkspaceLayout.tab(first.id).joined(with: .tab(second.id), along: .stacked)
        let workspace = SavedWorkspace(name: "Mixed", tabs: [first, second], selected: second.id, splitLayouts: [layout])
        let encoded = try JSONEncoder().encode(workspace)
        #expect(try JSONDecoder().decode(SavedWorkspace.self, from: encoded) == workspace)

        var older = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        older.removeValue(forKey: "splitLayouts")
        let earlier = try JSONDecoder().decode(SavedWorkspace.self, from: JSONSerialization.data(withJSONObject: older))
        #expect(earlier.splitLayouts == nil)
        #expect(earlier.selected == second.id)
        #expect(earlier.tabs == [first, second])
    }
}
