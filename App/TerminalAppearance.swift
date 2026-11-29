import AppKit
import SwiftTerm
import SwiftUI

enum TerminalAppearance {
    static let fontKey = "mac-terminal-font-v1"
    static let sizeKey = "mac-terminal-size-v1"
    static let spacingKey = "mac-terminal-spacing-v1"
    static let paletteKey = "mac-terminal-palette-v1"
    static let vividKey = "mac-terminal-vivid-ansi-v1"
    static let defaultSize = Int(NSFont.systemFontSize)
    static let sizes = 9...18
    static let spacing = [95, 100, 115, 130, 145]
    static let fonts = ["Menlo", "Monaco", "JetBrains Mono", "IBM Plex Mono", "Fira Code",
                        "Source Code Pro", "Red Hat Mono", "Ubuntu Mono"]

    static func font(named name: String, points: Int) -> NSFont {
        let size = CGFloat(sizes.contains(points) ? points : defaultSize)
        if fonts.contains(name), let font = NSFont(name: name, size: size), font.isFixedPitch { return font }
        return .monospacedSystemFont(ofSize: size, weight: .regular)
    }

    static func lineSpacing(_ percent: Int) -> CGFloat {
        spacing.contains(percent) ? CGFloat(percent) / 100 : 1
    }

    enum Palette: String, CaseIterable, Identifiable {
        case standard = "System Default"
        case graphite = "Graphite"
        case nocturne = "Nocturne"
        case fjord = "Fjord"
        case ember = "Ember"
        case paper = "Paper"
        case contrast = "High Contrast"

        var id: Self { self }

        func colors(vivid: Bool) -> (background: NSColor, foreground: NSColor, ansi: [SwiftTerm.Color])? {
            guard let preset = Self.presets[self] else { return nil }
            let hex = vivid ? preset.vivid : preset.ansi
            return (Self.color(preset.background), Self.color(preset.foreground), hex.map {
                SwiftTerm.Color(red: UInt16(($0 >> 16) & 255) * 257,
                                green: UInt16(($0 >> 8) & 255) * 257,
                                blue: UInt16($0 & 255) * 257)
            })
        }

        private static func color(_ hex: UInt32) -> NSColor {
            NSColor(srgbRed: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255,
                    blue: CGFloat(hex & 255) / 255, alpha: 1)
        }

        // Fedora desktop terminal presets, including both variants of the 16 ANSI colors.
        private static let presets: [Self: (background: UInt32, foreground: UInt32, ansi: [UInt32], vivid: [UInt32])] = [
            .graphite: (0x131416, 0xd9dade,
                [0x23221f, 0xf0737a, 0x8fcf86, 0xe2c27a, 0x6fa8ff, 0xc39ae8, 0x76cfd0, 0xd9dade,
                 0x41413d, 0xff999f, 0xb5f7ac, 0xffe9a0, 0x94cfff, 0xeac0ff, 0x9df7f8, 0xfeffff],
                [0x23221f, 0xc01c28, 0x26a269, 0xc88800, 0x3584e4, 0xa347ba, 0x2aa1b3, 0xd9dade,
                 0x41413d, 0xf66151, 0x33da7a, 0xe9ad0c, 0x2a7bde, 0xc061cb, 0x33c7de, 0xfeffff]),
            .nocturne: (0x121320, 0xdcdce6,
                [0x20211a, 0xee8a9a, 0x9fd3a6, 0xe6c98a, 0x8fa2f0, 0xb9a6f2, 0x86cfe0, 0xdcdce6,
                 0x3e3f37, 0xffb0c0, 0xc5fbcc, 0xfff0b0, 0xb4c8ff, 0xdfccff, 0xadf7ff, 0xfefeff],
                [0x20211a, 0xc01c28, 0x26a269, 0xc88800, 0x3584e4, 0xa347ba, 0x2aa1b3, 0xdcdce6,
                 0x3e3f37, 0xf66151, 0x33da7a, 0xe9ad0c, 0x2a7bde, 0xc061cb, 0x33c7de, 0xfefeff]),
            .fjord: (0x262a33, 0xd8dee9,
                [0x27221a, 0xd36c76, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x88c0d0, 0xd8dee9,
                 0x454138, 0xfd919a, 0xc9e5b1, 0xfff3b1, 0xa6c7e8, 0xdbb3d3, 0xaee7f8, 0xf9ffff],
                [0x27221a, 0xc01c28, 0x26a269, 0xc88800, 0x3584e4, 0xa347ba, 0x2aa1b3, 0xd8dee9,
                 0x454138, 0xf66151, 0x33da7a, 0xe9ad0c, 0x2a7bde, 0xc061cb, 0x33c7de, 0xf9ffff]),
            .ember: (0x181613, 0xe6d6ae,
                [0x192648, 0xfb4934, 0xb8bb26, 0xfabd2f, 0x83a598, 0xd3869b, 0x8ec07c, 0xe6d6ae,
                 0x36466a, 0xff745b, 0xdee259, 0xffe562, 0xa8cbbd, 0xfcabc1, 0xb4e7a1, 0xfffed5],
                [0x192648, 0xc01c28, 0x26a269, 0xc88800, 0x3584e4, 0xa347ba, 0x2aa1b3, 0xe6d6ae,
                 0x36466a, 0xf66151, 0x33da7a, 0xe9ad0c, 0x2a7bde, 0xc061cb, 0x33c7de, 0xfffed5]),
            .paper: (0xfbfaf7, 0x262624,
                [0xdededf, 0xbd3328, 0x2f7a2b, 0x8a6400, 0x2a5bbf, 0x8a3fa8, 0x17797a, 0x262624,
                 0xb7b7b9, 0x930000, 0x005700, 0x664200, 0x073697, 0x661682, 0x005658, 0x0b0b09],
                [0xdededf, 0xbd3328, 0x2f7a2b, 0x8a6400, 0x2a5bbf, 0x8a3fa8, 0x17797a, 0x262624,
                 0xb7b7b9, 0x930000, 0x005700, 0x664200, 0x073697, 0x661682, 0x005658, 0x0b0b09]),
            .contrast: (0x000000, 0xffffff,
                [0x000000, 0xff6b6b, 0x5dfc8a, 0xffe066, 0x74b9ff, 0xff9cf5, 0x5ef1ff, 0xffffff,
                 0x060606, 0xff928f, 0x8affb0, 0xfffe85, 0x9ae0ff, 0xffc3ff, 0x8affff, 0xffffff],
                [0x000000, 0xc01c28, 0x26a269, 0xc88800, 0x3584e4, 0xa347ba, 0x2aa1b3, 0xffffff,
                 0x060606, 0xf66151, 0x33da7a, 0xe9ad0c, 0x2a7bde, 0xc061cb, 0x33c7de, 0xffffff]),
        ]
    }
}

struct TerminalAppearanceSettings: View {
    @AppStorage(TerminalAppearance.fontKey) private var family = ""
    @AppStorage(TerminalAppearance.sizeKey) private var size = TerminalAppearance.defaultSize
    @AppStorage(TerminalAppearance.spacingKey) private var spacing = 100
    @AppStorage(TerminalAppearance.paletteKey) private var palette = TerminalAppearance.Palette.standard
    @AppStorage(TerminalAppearance.vividKey) private var vivid = true

    var body: some View {
        Form {
            Picker("Terminal font", selection: $family) {
                Text("System Monospaced").tag("")
                ForEach(TerminalAppearance.fonts.filter { NSFont(name: $0, size: 12)?.isFixedPitch == true || $0 == family },
                        id: \.self) { Text($0).tag($0) }
            }
            Picker("Font size", selection: $size) {
                ForEach(TerminalAppearance.sizes, id: \.self) { Text("\($0) pt").tag($0) }
            }
            Picker("Line spacing", selection: $spacing) {
                ForEach(TerminalAppearance.spacing, id: \.self) { Text("\($0)%").tag($0) }
            }
            Picker("Color scheme", selection: $palette) {
                ForEach(TerminalAppearance.Palette.allCases) { Text($0.rawValue).tag($0) }
            }
            Toggle("Vivid ANSI colors", isOn: $vivid).disabled(palette == .standard || palette == .paper)
        }
        .formStyle(.grouped)
        .frame(width: 400)
        .padding(8)
    }
}

extension WorkspaceTerminalView {
    func applyAppearance(family: String, size: Int, spacing: Int,
                         palette: TerminalAppearance.Palette, vivid: Bool) {
        let desiredFont = TerminalAppearance.font(named: family, points: size)
        if font != desiredFont { font = desiredFont }
        let desiredSpacing = TerminalAppearance.lineSpacing(spacing)
        if lineSpacing != desiredSpacing { lineSpacing = desiredSpacing }
        if displayPalette != palette || (palette != .standard && displayPaletteVivid != vivid) {
            let defaults = defaultTerminalColors
            let colors = palette.colors(vivid: vivid)
            nativeBackgroundColor = colors?.background ?? defaults.background
            nativeForegroundColor = colors?.foreground ?? defaults.foreground
            caretColor = colors?.foreground ?? defaults.caret
            installColors(colors?.ansi ?? SwiftTerm.Color.terminalAppColors)
            displayPalette = palette
            displayPaletteVivid = vivid
        }
    }
}
