import SwiftUI

struct Palette: Equatable {
    let dark: Bool
    let bg0, bg1, bg2, bg3, elev, glow: Color
    let line, line1: Color
    let text, soft, muted: Color
    let accent, onAccent: Color
    let slot, slotLine, off: Color
    let danger, dangerBg, onDanger: Color
    let warn, okBg, qr, scrim: Color

    static let light = Palette(
        dark: false,
        bg0: .hex(0xF3F8F6), bg1: .hex(0xFFFFFF), bg2: .hex(0xEAF3F0), bg3: .hex(0xDCEBE6), elev: .hex(0xFFFFFF), glow: .hex(0xD5F0E6),
        line: .hex(0xD3E2DD), line1: .hex(0xB4CCC5),
        text: .hex(0x0A1F1C), soft: .hex(0x2F4A45), muted: .hex(0x52706A),
        accent: .hex(0x0B7F66), onAccent: .hex(0xFFFFFF),
        slot: .hex(0xDFF3EC), slotLine: .hex(0x6FB8A4), off: .hex(0xC9DAD5),
        danger: .hex(0xC0392F), dangerBg: .hex(0xFDE6E3), onDanger: .hex(0xFFFFFF),
        warn: .hex(0x8A5A00), okBg: .hex(0xDFF3EC), qr: .hex(0xD5F0E6), scrim: .hex(0x0A1F1C).opacity(0.45)
    )
    static let night = Palette(
        dark: true,
        bg0: .hex(0x0A1A1C), bg1: .hex(0x10282A), bg2: .hex(0x132F31), bg3: .hex(0x1B4143), elev: .hex(0x163537), glow: .hex(0x0F3231),
        line: .hex(0x1F4244), line1: .hex(0x33565A),
        text: .hex(0xEAFAF6), soft: .hex(0xC4DCD7), muted: .hex(0x93B3AF),
        accent: .hex(0x5EE6C4), onAccent: .hex(0x04201A),
        slot: .hex(0x15383A), slotLine: .hex(0x3A8577), off: .hex(0x274447),
        danger: .hex(0xFF7D73), dangerBg: .hex(0x3A1D20), onDanger: .hex(0x2A0705),
        warn: .hex(0xFFD166), okBg: .hex(0x15383A), qr: .hex(0x5EE6C4), scrim: .hex(0x020A0B).opacity(0.7)
    )
}

extension Color {
    static func hex(_ value: UInt32) -> Color {
        Color(.sRGB, red: Double(value >> 16 & 0xFF) / 255, green: Double(value >> 8 & 0xFF) / 255, blue: Double(value & 0xFF) / 255)
    }
}

extension EnvironmentValues {
    @Entry var palette = Palette.night
}

func grotesk(_ size: CGFloat, _ weight: CGFloat, _ type: DynamicTypeSize) -> Font {
    let traits = UITraitCollection(preferredContentSizeCategory: UIContentSizeCategory(type))
    let scaled = UIFontMetrics.default.scaledValue(for: size, compatibleWith: traits)
    let descriptor = UIFontDescriptor(fontAttributes: [
        .family: "Schibsted Grotesk",
        UIFontDescriptor.AttributeName(rawValue: kCTFontVariationAttribute as String): [0x7767_6874: weight],
    ])
    return Font(UIFont(descriptor: descriptor, size: scaled) as CTFont)
}

enum Ink {
    case text, muted, accent, danger, warn, custom(Color)
}

struct Txt: View {
    @Environment(\.palette) private var p
    @Environment(\.dynamicTypeSize) private var type
    let text: Text
    var size: CGFloat = 16
    var weight: CGFloat = 400
    var ink: Ink = .text
    var align: TextAlignment = .leading
    var spacing: CGFloat = 0
    var gap: CGFloat = 3

    init(_ text: String, size: CGFloat = 16, weight: CGFloat = 400, ink: Ink = .text, align: TextAlignment = .leading, spacing: CGFloat = 0, gap: CGFloat = 3) {
        self.init(Text(verbatim: text), size: size, weight: weight, ink: ink, align: align, spacing: spacing, gap: gap)
    }

    init(_ text: Text, size: CGFloat = 16, weight: CGFloat = 400, ink: Ink = .text, align: TextAlignment = .leading, spacing: CGFloat = 0, gap: CGFloat = 3) {
        self.text = text
        self.size = size
        self.weight = weight
        self.ink = ink
        self.align = align
        self.spacing = spacing
        self.gap = gap
    }

    private var color: Color {
        switch ink {
        case .text: p.text
        case .muted: p.muted
        case .accent: p.accent
        case .danger: p.danger
        case .warn: p.warn
        case let .custom(color): color
        }
    }

    var body: some View {
        text.font(grotesk(size, weight, type)).tracking(spacing * size).foregroundStyle(color)
            .multilineTextAlignment(align).lineSpacing(gap).fixedSize(horizontal: false, vertical: true)
    }
}

struct Title: View {
    @Environment(\.palette) private var p
    @Environment(\.dynamicTypeSize) private var type
    let first: String
    let second: String
    let size: CGFloat

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(verbatim: first).foregroundStyle(p.text)
            Text(verbatim: second).foregroundStyle(p.muted)
        }
        .font(grotesk(size, 800, min(type, .accessibility1))).tracking(-0.035 * size).lineSpacing(-2)
        .minimumScaleFactor(0.6).fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine).accessibilityAddTraits(.isHeader)
    }
}

struct Para: View {
    @Environment(\.palette) private var p
    let text: String
    var bold: [String] = []

    var body: some View {
        var rich = AttributedString(text)
        for word in bold {
            if let range = rich.range(of: word) {
                rich[range].foregroundColor = p.text
                rich[range].inlinePresentationIntent = .stronglyEmphasized
            }
        }
        return Txt(Text(rich), size: 17, ink: .muted, gap: 5)
    }
}
