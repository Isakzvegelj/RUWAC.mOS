import AppKit
import SwiftUI

struct WorkspaceShortcutMonitor: NSViewRepresentable {
    let openMachines: () -> Void
    let dismissMachines: () -> Bool
    let openAgents: () -> Void
    let selectTab: (Int) -> Void
    let tabCount: Int
    @Binding var mapsKeys: Bool
    @Binding var showHints: Bool

    func makeNSView(context: Context) -> WorkspaceShortcutView {
        WorkspaceShortcutView(frame: .zero)
    }

    func updateNSView(_ view: WorkspaceShortcutView, context: Context) {
        view.openMachines = openMachines
        view.dismissMachines = dismissMachines
        view.openAgents = openAgents
        view.selectTab = selectTab
        view.tabCount = tabCount
        view.mapsKeys = mapsKeys
        view.modeChanged = { self.mapsKeys = $0 }
        view.hintsChanged = { self.showHints = $0 }
    }

    static func dismantleNSView(_ view: WorkspaceShortcutView, coordinator: ()) {
        view.stop()
    }
}

final class WorkspaceShortcutView: NSView {
    // Side-specific flags from IOKit IOLLEvent.h.
    static let rightOptionMask: UInt = 0x40
    static let leftOptionMask: UInt = 0x20
    private static let rightOptionKey: UInt16 = 61
    private static let digitKeys: [UInt16: Int] = [
        18: 0, 19: 1, 20: 2, 21: 3, 23: 4, 22: 5, 26: 6, 28: 7, 25: 8, 29: 9,
    ]
    private static let shortcutModifiers: NSEvent.ModifierFlags = [.shift, .control, .option, .command, .function]
    private static let monitored: NSEvent.EventTypeMask = [
        .flagsChanged, .keyDown, .keyUp, .leftMouseDown, .rightMouseDown, .otherMouseDown,
        .leftMouseUp, .rightMouseUp, .otherMouseUp, .scrollWheel,
    ]

    var openMachines: (() -> Void)?
    var dismissMachines: (() -> Bool)?
    var openAgents: (() -> Void)?
    var selectTab: ((Int) -> Void)?
    var modeChanged: ((Bool) -> Void)?
    var hintsChanged: ((Bool) -> Void)?
    var tabCount = 0
    var mapsKeys = false {
        didSet {
            guard oldValue != mapsKeys else { return }
            lastTabKey = nil
        }
    }

    private let isWindowActive: (NSWindow) -> Bool
    private var monitor: Any?
    private var hintsVisible = false
    private var heldKeys: Set<UInt16> = []
    private var capturedKeys: Set<UInt16> = []
    private var lastTabKey: (index: Int, time: TimeInterval)?
    private var deferredRightOption: NSEvent?
    private weak var rightOptionResponder: NSResponder?

    override convenience init(frame frameRect: NSRect) {
        self.init(frame: frameRect, isWindowActive: { $0.isKeyWindow })
    }

    init(frame frameRect: NSRect, isWindowActive: @escaping (NSWindow) -> Bool) {
        self.isWindowActive = isWindowActive
        super.init(frame: frameRect)
    }

    required init?(coder: NSCoder) {
        isWindowActive = { $0.isKeyWindow }
        super.init(coder: coder)
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        stop()
        guard let window else { return }
        let notifications = NotificationCenter.default
        notifications.addObserver(self, selector: #selector(cancelGesture), name: NSWindow.didResignKeyNotification, object: window)
        notifications.addObserver(self, selector: #selector(cancelGesture), name: NSWindow.willBeginSheetNotification, object: window)
        monitor = NSEvent.addLocalMonitorForEvents(matching: Self.monitored) { [weak self] event in
            guard let self else { return event }
            return self.handle(event)
        }
    }

    func stop() {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        NotificationCenter.default.removeObserver(self)
        cancelGesture()
    }

    @objc private func cancelGesture() {
        deferredRightOption = nil
        rightOptionResponder = nil
        heldKeys.removeAll()
        capturedKeys.removeAll()
        lastTabKey = nil
        updateHints(false)
    }

    func handle(_ event: NSEvent) -> NSEvent? {
        guard let window, isWindowActive(window), window.attachedSheet == nil,
              event.window == nil || event.window === window else { return event }

        let modifiers = event.modifierFlags.intersection(Self.shortcutModifiers)
        let sides = event.modifierFlags.rawValue
        let left = sides & Self.leftOptionMask != 0
        let right = sides & Self.rightOptionMask != 0
        let hostOption = modifiers == .option && !right
        updateHints(hostOption && !mapsKeys)

        if event.type == .flagsChanged, event.keyCode == Self.rightOptionKey {
            if let pending = deferredRightOption {
                let sameResponder = rightOptionResponder === window.firstResponder
                if right { return nil }
                deferredRightOption = nil
                rightOptionResponder = nil
                if modifiers.isEmpty, sameResponder, event.timestamp - pending.timestamp <= 0.8 {
                    mapsKeys.toggle()
                    modeChanged?(mapsKeys)
                }
                return nil
            }
            if right, modifiers == .option, !left, heldKeys.isEmpty, NSEvent.pressedMouseButtons == 0 {
                deferredRightOption = event
                rightOptionResponder = window.firstResponder
                return nil
            }
            return event
        }

        if let pending = deferredRightOption {
            // A real chord must reach the same responder with its modifier first.
            if let responder = rightOptionResponder, window.firstResponder === responder {
                responder.flagsChanged(with: pending)
            }
            deferredRightOption = nil
            rightOptionResponder = nil
        }

        switch event.type {
        case .keyUp:
            heldKeys.remove(event.keyCode)
            if capturedKeys.remove(event.keyCode) != nil { return nil }
            return deliverLayoutKey(event, to: window.firstResponder) ? nil : event
        case .keyDown:
            heldKeys.insert(event.keyCode)
            if capturedKeys.contains(event.keyCode) { return nil }
            if modifiers.isEmpty, event.keyCode == 53, dismissMachines?() == true {
                capturedKeys.insert(event.keyCode)
                return nil
            }
            if hostOption {
                let letter = event.charactersIgnoringModifiers?.lowercased()
                let action: (() -> Void)?
                switch (letter, event.keyCode) {
                case ("m", _), (nil, 46): action = openMachines
                case ("a", _), (nil, 0): action = openAgents
                default: action = nil
                }
                if let action {
                    capturedKeys.insert(event.keyCode)
                    lastTabKey = nil
                    if !event.isARepeat { action() }
                    return nil
                }
            }
            if hostOption, !mapsKeys, let tab = Self.digitKeys[event.keyCode] {
                capturedKeys.insert(event.keyCode)
                if !event.isARepeat { pressTab(tab, at: event.timestamp) }
                return nil
            }
            lastTabKey = nil
            return deliverLayoutKey(event, to: window.firstResponder) ? nil : event
        default:
            return event
        }
    }

    private func deliverLayoutKey(_ event: NSEvent, to responder: NSResponder?) -> Bool {
        let sides = event.modifierFlags.rawValue
        guard sides & Self.rightOptionMask != 0, sides & Self.leftOptionMask == 0,
              event.modifierFlags.intersection([.command, .control, .function]).isEmpty,
              let terminal = responder as? WorkspaceTerminalView else { return false }
        let saved = terminal.optionAsMetaKey
        terminal.optionAsMetaKey = false
        defer { terminal.optionAsMetaKey = saved }
        if event.type == .keyDown {
            terminal.keyDown(with: event)
        } else {
            terminal.keyUp(with: event)
        }
        return true
    }

    private func pressTab(_ index: Int, at time: TimeInterval) {
        if let last = lastTabKey, last.index == index, time - last.time <= 0.8, index + 10 < tabCount {
            lastTabKey = nil
            selectTab?(index + 10)
        } else {
            lastTabKey = (index, time)
            if index < tabCount { selectTab?(index) }
        }
    }

    private func updateHints(_ visible: Bool) {
        guard hintsVisible != visible else { return }
        hintsVisible = visible
        hintsChanged?(visible)
    }
}

enum WorkspaceTabRows {
    static func ranges(count: Int, twoRows: Bool) -> [Range<Int>] {
        guard twoRows, count > 1 else { return [0..<count] }
        let first = (count + 1) / 2
        return [0..<first, first..<count]
    }
}
