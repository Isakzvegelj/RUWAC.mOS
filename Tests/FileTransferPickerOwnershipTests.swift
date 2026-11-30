import AppKit
import Testing
@testable import RUWAC

@MainActor
struct FileTransferPickerOwnershipTests {
    @Test func refusesMissingOwnersAndLeavesAnOccupiedSheetQueueAlone() throws {
        let directory = RemoteDirectory(path: "/fixture", parent: "/", entries: [], truncated: false)
        let item = RemoteFile(name: "generated.txt", directory: false, link: false, size: 1)
        let picker = FileTransferPicker.download(.sftp, directory, item)
        let panel = try picker.makePanel()
        picker.present(panel, in: { nil }) { _ in
            Issue.record("An ownerless picker returned a selection.")
        }
        #expect(panel.sheetParent == nil)
        #expect(!panel.isVisible)

        let owner = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 300),
                             styleMask: [.titled], backing: .buffered, defer: false)
        owner.isReleasedWhenClosed = false
        owner.orderFront(nil)
        defer { owner.close() }
        let existing = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 160, height: 80),
                                styleMask: [.titled], backing: .buffered, defer: false)
        existing.isReleasedWhenClosed = false
        owner.beginSheet(existing, completionHandler: nil)
        defer {
            if owner.sheets.contains(panel) { owner.endSheet(panel) }
            owner.endSheet(existing)
            existing.close()
        }
        try #require(owner.attachedSheet === existing)
        picker.present(panel, in: { owner }) { _ in
            Issue.record("A picker returned a selection while another sheet owned the window.")
        }
        #expect(owner.attachedSheet === existing)
        #expect(owner.sheets.count == 1)
        #expect(panel.sheetParent == nil)
    }
}
