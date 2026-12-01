import SwiftUI

struct Pressed: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.opacity(configuration.isPressed ? 0.7 : 1).contentShape(.rect)
    }
}

extension View {
    func dashed(_ color: Color, _ radius: CGFloat, _ width: CGFloat = 2) -> some View {
        overlay {
            RoundedRectangle(cornerRadius: radius, style: .circular)
                .strokeBorder(color, style: StrokeStyle(lineWidth: width, dash: [3 * width, 2 * width])).allowsHitTesting(false)
        }
    }

    func outlined(_ color: Color, _ radius: CGFloat, _ width: CGFloat = 1) -> some View {
        overlay { RoundedRectangle(cornerRadius: radius, style: .circular).strokeBorder(color, lineWidth: width).allowsHitTesting(false) }
    }

    func filled(_ color: Color, _ radius: CGFloat) -> some View {
        background(color, in: RoundedRectangle(cornerRadius: radius, style: .circular))
    }
}

struct DashLine: View {
    @Environment(\.palette) private var p
    var body: some View {
        Path { $0.addLines([CGPoint(x: 0, y: 0.75), CGPoint(x: 4000, y: 0.75)]) }
            .stroke(p.line1, style: StrokeStyle(lineWidth: 1.5, dash: [4.5, 3])).frame(height: 1.5).clipped().accessibilityHidden(true)
    }
}

enum Look { case primary, ghost, danger }

struct GateButton: View {
    @Environment(\.palette) private var p
    @Environment(\.isEnabled) private var enabled
    let text: String
    var look = Look.primary
    var big = true
    let action: () -> Void

    init(_ text: String, _ look: Look = .primary, big: Bool = true, action: @escaping () -> Void) {
        self.text = text
        self.look = look
        self.big = big
        self.action = action
    }

    var body: some View {
        let (fill, ink): (Color, Color) = switch look {
        case .primary: (p.accent, p.onAccent)
        case .ghost: (p.bg1, p.text)
        case .danger: (p.danger, p.onDanger)
        }
        let radius: CGFloat = big ? 16 : 14
        Button(action: action) {
            Txt(text, size: big ? 16.5 : 16, weight: 700, ink: .custom(ink), align: .center)
                .padding(.horizontal, 22).padding(.vertical, 8)
                .frame(maxWidth: big ? .infinity : nil, minHeight: big ? 56 : 48)
                .filled(fill, radius).outlined(look == .ghost ? p.line1 : .clear, radius)
        }
        .buttonStyle(Pressed()).opacity(enabled ? 1 : 0.55)
    }
}

struct Way: View {
    @Environment(\.palette) private var p
    @Environment(\.isEnabled) private var enabled
    let text: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                ScanMark(color: p.text, size: 18)
                Txt(text, size: 16.5, weight: 600)
            }
            .frame(maxWidth: .infinity, minHeight: 56).dashed(p.line1, 20)
        }
        .buttonStyle(Pressed()).opacity(enabled ? 1 : 0.55)
    }
}

struct TextLink: View {
    let text: String
    var bad = false
    let action: () -> Void

    init(_ text: String, bad: Bool = false, action: @escaping () -> Void) {
        self.text = text
        self.bad = bad
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            Txt(text, size: 15.5, weight: 600, ink: bad ? .danger : .accent).frame(minHeight: 46)
        }
        .buttonStyle(Pressed())
    }
}

struct Notice: View {
    @Environment(\.palette) private var p
    let error: String
    var ok = ""

    var body: some View {
        let text = error.isEmpty ? ok : error
        if !text.isEmpty {
            let tint = error.isEmpty ? p.accent : p.danger
            Txt(text, size: 14.5, weight: 600, ink: .custom(tint))
                .padding(.horizontal, 14).padding(.vertical, 12).frame(maxWidth: .infinity, alignment: .leading)
                .filled(error.isEmpty ? p.okBg : p.dangerBg, 12).outlined(tint.opacity(0.3), 12)
        }
    }
}

struct Field: View {
    @Environment(\.palette) private var p
    @Environment(\.dynamicTypeSize) private var type
    let label: String
    @Binding var text: String
    var hint = ""
    var secret = false
    var keyboard = UIKeyboardType.default
    var content: UITextContentType?
    var capitals = TextInputAutocapitalization.never
    var submit = SubmitLabel.next
    var done: () -> Void = {}

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Txt(label, size: 14.5, weight: 500, ink: .muted).accessibilityHidden(true)
            Group {
                if secret {
                    SecureField("", text: $text, prompt: prompt)
                } else {
                    TextField("", text: $text, prompt: prompt)
                }
            }
            .font(grotesk(16, 400, type)).foregroundStyle(p.text).tint(p.accent)
            .keyboardType(keyboard).textContentType(content).textInputAutocapitalization(capitals).autocorrectionDisabled()
            .submitLabel(submit).onSubmit(done)
            .padding(.horizontal, 16).frame(minHeight: 54).filled(p.bg1, 14).outlined(p.line1, 14, 1.5)
            .accessibilityLabel(label)
        }
    }

    private var prompt: Text { Text(verbatim: hint).foregroundStyle(p.muted.opacity(0.7)) }
}

struct CodeField: View {
    @Environment(\.palette) private var p
    @Binding var code: String
    let done: () -> Void
    @FocusState private var focused: Bool

    var body: some View {
        ZStack {
            TextField("", text: $code).keyboardType(.numberPad).textContentType(.oneTimeCode).focused($focused)
                .foregroundStyle(.clear).tint(.clear).accessibilityLabel("6-digit code")
                .onChange(of: code) {
                    let clean = String(code.filter(\.isNumber).prefix(6))
                    if clean != code { code = clean }
                }
            HStack(spacing: 7) {
                let digits = Array(code)
                ForEach(0 ..< 6, id: \.self) { i in
                    ZStack {
                        if i < digits.count {
                            RoundedRectangle(cornerRadius: 16).fill(p.accent)
                            Txt(String(digits[i]), size: 26, weight: 800, ink: .custom(p.onAccent))
                        } else {
                            Color.clear.dashed(i == digits.count ? p.accent : p.line1, 16)
                        }
                    }
                    .frame(maxWidth: .infinity).frame(height: 62)
                }
            }
            .contentShape(.rect).onTapGesture { focused = true }.accessibilityHidden(true)
        }
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("Done") { focused = false }
            }
        }
        .onAppear { focused = true }
    }
}

struct Logo: View {
    var size: CGFloat = 72
    var body: some View { Image("Logo").resizable().frame(width: size, height: size).accessibilityHidden(true) }
}

struct AppTile: View {
    @Environment(\.palette) private var p
    let app: AppItem
    let base: String
    let size: CGFloat

    private var letter: some View {
        Txt(app.name.first.map { String($0).uppercased() } ?? "?", size: size * 0.43, weight: 800, ink: .custom(.white))
            .dynamicTypeSize(.large).frame(width: size, height: size).background(Color(hslHue: Double(hueOf(app.name))))
    }

    var body: some View {
        Group {
            if app.icon.isEmpty {
                letter
            } else {
                RemoteImage(url: URL(string: base + app.icon), size: size) { letter }
            }
        }
        .frame(width: size, height: size).clipShape(.rect(cornerRadius: size * 0.27)).accessibilityHidden(true)
    }
}

extension Color {
    init(hslHue: Double) {
        let s = 0.52, l = 0.42
        let v = l + s * min(l, 1 - l)
        self.init(hue: hslHue / 360, saturation: 2 * (1 - l / v), brightness: v)
    }
}

struct KeyHole: Shape {
    func path(in rect: CGRect) -> Path {
        let u = rect.height / 18
        var path = Path()
        path.addEllipse(in: CGRect(x: -4.2, y: -7.6, width: 8.4, height: 8.4))
        path.addLines([CGPoint(x: -2, y: -1), CGPoint(x: 2, y: -1), CGPoint(x: 3.7, y: 8.5), CGPoint(x: -3.7, y: 8.5)])
        path.closeSubpath()
        return path.applying(CGAffineTransform(translationX: rect.midX, y: rect.minY + 8 * u).scaledBy(x: u, y: u))
    }
}

struct Ring: Shape {
    let half: CGFloat
    let corner: CGFloat

    func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / 500
        let r = half - corner
        var path = Path()
        path.move(to: CGPoint(x: 0, y: -half))
        path.addLine(to: CGPoint(x: r, y: -half))
        path.addArc(center: CGPoint(x: r, y: -r), radius: corner, startAngle: .degrees(-90), endAngle: .degrees(0), clockwise: false)
        path.addLine(to: CGPoint(x: half, y: r))
        path.addArc(center: CGPoint(x: r, y: r), radius: corner, startAngle: .degrees(0), endAngle: .degrees(90), clockwise: false)
        path.addLine(to: CGPoint(x: -r, y: half))
        path.addArc(center: CGPoint(x: -r, y: r), radius: corner, startAngle: .degrees(90), endAngle: .degrees(180), clockwise: false)
        path.addLine(to: CGPoint(x: -half, y: -r))
        path.addArc(center: CGPoint(x: -r, y: -r), radius: corner, startAngle: .degrees(180), endAngle: .degrees(270), clockwise: false)
        path.closeSubpath()
        return path.applying(CGAffineTransform(translationX: rect.midX, y: rect.midY).scaledBy(x: s, y: s))
    }
}

struct LockRing: View {
    @Environment(\.palette) private var p
    let sides: [Int]

    var body: some View {
        GeometryReader { geo in
            let s = min(geo.size.width, geo.size.height) / 500
            ZStack {
                ForEach(0 ..< 24, id: \.self) { i in
                    let at = (Double(i) - 2.5 + 24).truncatingRemainder(dividingBy: 24)
                    let on = i % 6 < (sides.indices.contains(i / 6) ? sides[i / 6] : 0)
                    Ring(half: 230, corner: 150).trim(from: (at - 0.35) / 24, to: (at + 0.35) / 24)
                        .stroke(on ? p.accent : p.off, lineWidth: 30 * s)
                }
                Ring(half: 104, corner: 40).fill(p.accent)
                KeyHole().fill(p.bg0).frame(width: 140 * s, height: 151 * s).offset(y: 2 * s)
            }
        }
        .aspectRatio(1, contentMode: .fit)
    }
}

struct ScanMark: View {
    let color: Color
    var size: CGFloat = 22

    var body: some View {
        Canvas { context, area in
            let u = area.width / 24
            var path = Path()
            for (x, y, dx, dy) in [(4.0, 4.0, 1.0, 1.0), (20, 4, -1, 1), (20, 20, -1, -1), (4, 20, 1, -1)] {
                path.move(to: CGPoint(x: x, y: y + 4 * dy))
                path.addLine(to: CGPoint(x: x, y: y + 2 * dy))
                path.addQuadCurve(to: CGPoint(x: x + 2 * dx, y: y), control: CGPoint(x: x, y: y))
                path.addLine(to: CGPoint(x: x + 4 * dx, y: y))
            }
            path.addLines([CGPoint(x: 7, y: 12), CGPoint(x: 17, y: 12)])
            context.stroke(path.applying(CGAffineTransform(scaleX: u, y: u)), with: .color(color), style: StrokeStyle(lineWidth: 2.2 * u, lineCap: .round))
        }
        .frame(width: size, height: size).accessibilityHidden(true)
    }
}

struct Back: View {
    @Environment(\.palette) private var p
    let text: String
    var ink = Ink.muted
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: "chevron.left").font(.system(size: 13, weight: .bold)).foregroundStyle(p.muted).accessibilityHidden(true)
                Txt(text, size: 15.5, weight: 600, ink: ink)
            }
            .frame(minHeight: 46)
        }
        .buttonStyle(Pressed())
    }
}

struct SlotBox: View {
    @Environment(\.palette) private var p
    let title: String
    let text: String
    let on: Bool

    var body: some View {
        let ink = Ink.custom(on ? p.onAccent : p.text)
        VStack(alignment: .leading, spacing: 3) {
            Txt(title, size: 17, weight: 700, ink: ink)
            Txt(text, size: 14.5, ink: ink)
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .frame(maxWidth: .infinity, minHeight: 84, maxHeight: .infinity, alignment: .leading)
        .filled(on ? p.accent : .clear, 20).dashed(on ? .clear : p.line1, 20)
        .accessibilityElement(children: .combine)
    }
}

enum SlotState { case on, soft, empty }

struct WideSlot<Trailing: View>: View {
    @Environment(\.palette) private var p
    let title: String
    let text: String
    let state: SlotState
    @ViewBuilder let trailing: Trailing

    var body: some View {
        let ink = state == .on ? p.onAccent : p.text
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 3) {
                Txt(title, size: 19, weight: 700, ink: .custom(ink))
                if !text.isEmpty { Txt(text, size: 14.5, ink: state == .on ? .custom(ink.opacity(0.85)) : .muted) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            trailing.fixedSize(horizontal: true, vertical: false)
        }
        .padding(.horizontal, 22).padding(.vertical, 14).frame(maxWidth: .infinity, minHeight: 88)
        .filled(state == .on ? p.accent : state == .soft ? p.slot : .clear, 24)
        .outlined(state == .soft ? p.slotLine : .clear, 24, 2).dashed(state == .empty ? p.line1 : .clear, 24)
    }
}

struct Row<Trailing: View>: View {
    @Environment(\.palette) private var p
    let main: String
    var dim = ""
    @ViewBuilder let trailing: Trailing

    var body: some View {
        VStack(spacing: 0) {
            DashLine()
            HStack(spacing: 16) {
                Txt(Text("\(Text(verbatim: main).foregroundStyle(p.text))\(Text(verbatim: dim.isEmpty ? "" : "  \(dim)").foregroundStyle(p.muted))"), size: 15.5)
                    .frame(maxWidth: .infinity, alignment: .leading)
                trailing.fixedSize(horizontal: true, vertical: false)
            }
            .frame(minHeight: 54)
        }
    }
}

struct RowsEnd: View {
    var body: some View { DashLine() }
}

struct Grid<Item: View>: View {
    let count: Int
    let columns: Int
    let gap: CGFloat
    @ViewBuilder let item: (Int) -> Item

    var body: some View {
        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: gap), count: columns), spacing: gap) {
            ForEach(0 ..< count, id: \.self) { item($0) }
        }
    }
}

struct Copyable: View {
    @Environment(\.palette) private var p
    let text: String

    var body: some View {
        HStack(spacing: 12) {
            Text(verbatim: text).font(.system(.footnote, design: .monospaced)).foregroundStyle(p.text).frame(maxWidth: .infinity, alignment: .leading)
            TextLink("Copy") { copySecret(text) }
        }
        .padding(.horizontal, 14).filled(p.bg0, 13).outlined(p.line1, 13, 1.5)
    }
}

@MainActor
func copySecret(_ text: String) {
    UIPasteboard.general.setItems([["public.utf8-plain-text": text]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)])
}

struct RemoteImage<Fallback: View>: View {
    let url: URL?
    let size: CGFloat
    @ViewBuilder let fallback: Fallback
    @State private var image: UIImage?
    @State private var failed = false

    var body: some View {
        Group {
            if let image {
                Image(uiImage: image).resizable().scaledToFill().frame(width: size, height: size)
            } else if failed {
                fallback
            } else {
                Color.clear
            }
        }
        .task(id: url) {
            image = nil
            failed = false
            guard let url else {
                failed = true
                return
            }
            let loaded = await Images.shared.load(url)
            if Task.isCancelled { return }
            image = loaded
            failed = loaded == nil
        }
    }
}
