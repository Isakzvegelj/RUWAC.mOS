import AppKit
import SwiftTerm
import Testing
@testable import RUWAC

@MainActor
struct TerminalAccessibilityTests {
    @Test func exposesVisibleTerminalLinesAndWideCharactersForReading() throws {
        let bounds = NSRect(x: 0, y: 0, width: 640, height: 240)
        let window = NSWindow(contentRect: bounds, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        defer { window.close() }
        let terminal = WorkspaceTerminalView(frame: bounds)
        window.contentView = terminal
        terminal.feed(text: "Read this line\r\nWide: 文🙂 e\u{301}\r\n\r\nLast line")
        let expected = "Read this line\nWide: 文🙂 e\u{301}\n\nLast line"
        #expect(terminal.isAccessibilityElement())
        #expect(terminal.accessibilityRole() == .textArea)
        #expect(terminal.accessibilityLabel() == "Terminal output")
        #expect(terminal.accessibilityValue() as? String == expected)
        #expect(!terminal.isAccessibilitySelectorAllowed(#selector(NSView.setAccessibilityValue(_:))))
        #expect(terminal.accessibilityVisibleCharacterRange() == NSRange(location: 0, length: expected.utf16.count))

        let wideRange = terminal.accessibilityRange(forLine: 1)
        #expect(terminal.accessibilityString(for: wideRange) == "Wide: 文🙂 e\u{301}\n")
        #expect(terminal.accessibilityLine(for: wideRange.location + 3) == 1)
        #expect(terminal.accessibilityLine(for: expected.utf16.count) == 3)
        #expect(terminal.accessibilityString(for: terminal.accessibilityRange(forLine: 2)) == "\n")
        #expect(terminal.accessibilityRange(forLine: 4).location == NSNotFound)
        #expect(terminal.accessibilityLine(for: -1) == NSNotFound)
        #expect(terminal.accessibilityString(for: NSRange(location: Int.max, length: 4)) == nil)
        let first = terminal.accessibilityFrame(for: terminal.accessibilityRange(forLine: 0))
        let second = terminal.accessibilityFrame(for: wideRange)
        #expect(first.width > 0 && first.height > 0)
        #expect(second.width == first.width && second.maxY <= first.minY + 1)

        terminal.feed(text: "\u{1b}[2J\u{1b}[HNew visible text")
        #expect(terminal.accessibilityValue() as? String == "New visible text")
    }

    @Test func omitsScrolledOffHistoryFromTheLiveAccessibilityValue() throws {
        let terminal = WorkspaceTerminalView(frame: NSRect(x: 0, y: 0, width: 460, height: 180))
        let rows = terminal.getTerminal().rows
        try #require(rows > 3)
        terminal.feed(text: "Hidden history marker\r\n" + String(repeating: "Visible fixture line\r\n", count: rows + 3) + "Current prompt")
        let visible = try #require(terminal.accessibilityValue() as? String)
        #expect(visible.contains("Current prompt"))
        #expect(!visible.contains("Hidden history marker"))
    }
}
