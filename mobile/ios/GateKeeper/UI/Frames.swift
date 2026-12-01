import SwiftUI

struct Backdrop: View {
    @Environment(\.palette) private var p
    let centre: Bool

    var body: some View {
        GeometryReader { geo in
            p.bg0.overlay {
                RadialGradient(
                    colors: [p.glow, p.bg0],
                    center: centre ? UnitPoint(x: 0.5, y: 0.45) : UnitPoint(x: 0.7, y: 380 / max(geo.size.height, 1)),
                    startRadius: 0, endRadius: centre ? 760 : 620
                )
            }
        }
        .ignoresSafeArea()
    }
}

/// The strip beside the content on iPhone Duo, where the clock and camera are.
struct SideStrip {
    let trailing: Bool
    let width: CGFloat
    let top: CGFloat

    var edge: Edge.Set { trailing ? .trailing : .leading }

    @MainActor
    init?(_ geo: GeometryProxy) {
        let insets = geo.safeAreaInsets
        guard abs(insets.leading - insets.trailing) >= 60 else { return nil }
        trailing = insets.trailing > insets.leading
        width = max(insets.leading, insets.trailing)
        var bottom: CGFloat = 0
        if #available(iOS 27.1, *) {
            for region in geo.reservedRegions(kind: .occlusion, layoutDirectionBehavior: .fixed) {
                let inStrip = trailing ? region.frame.minX >= geo.size.width - 1 : region.frame.maxX <= 1
                if inStrip, region.frame.minY < 100 { bottom = max(bottom, region.frame.maxY) }
            }
        }
        top = bottom > 0 ? bottom : 174
    }
}

/// A page with one column in the middle, or two side by side on a short wide screen.
struct GatePage<Head: View, Content: View>: View {
    @ViewBuilder let head: Head
    @ViewBuilder let content: Content

    var body: some View {
        GeometryReader { geo in
            let strip = SideStrip(geo)
            let full = geo.size.width + (strip?.width ?? 0)
            let short = geo.size.height < 500 && full >= 600 || strip != nil && full >= 800
            let tight = full < 360 || geo.size.height < 620
            let beside = strip != nil && full < 600
            ScrollView {
                Group {
                    if short {
                        HStack(spacing: 40) {
                            VStack(alignment: .leading, spacing: 14) { head }.frame(maxWidth: .infinity, alignment: .leading)
                            VStack(alignment: .leading, spacing: 12) { content }.frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxWidth: 780)
                    } else {
                        VStack(alignment: .leading, spacing: tight ? 10 : 16) {
                            VStack(alignment: .leading, spacing: tight ? 10 : 16) { head }
                                .padding(strip?.edge ?? [], beside ? 64 : 0)
                                .frame(minHeight: beside ? (strip?.top ?? 0) - 16 : nil, alignment: .bottomLeading)
                            content
                        }
                        .frame(maxWidth: 410)
                    }
                }
                .padding(.horizontal, 22).padding(.vertical, tight ? 12 : 24)
                .frame(maxWidth: .infinity, minHeight: geo.size.height)
            }
            .scrollBounceBehavior(.basedOnSize).scrollDismissesKeyboard(.interactively)
            .padding(strip?.edge ?? [], -(strip?.width ?? 0))
        }
        .background(Backdrop(centre: true))
    }
}

struct GateTitle: View {
    let first: String
    let second: String
    var body: some View {
        ViewThatFits(in: .horizontal) {
            Title(first: first, second: second, size: 40).lineLimit(1)
            Title(first: first, second: second, size: 34).lineLimit(1)
            Title(first: first, second: second, size: 34)
        }
    }
}

struct PanelLayout {
    let wide: Bool
    let short: Bool
    let small: Bool
    let columns: Int
    let title: CGFloat
}

/// A panel page: the heading and the stage side by side when wide, else heading, stage, details.
struct PanelPage<Kicker: View, Picture: View, Details: View, Stage: View>: View {
    let model: AppModel
    let first: String
    let second: String
    let lede: String
    var long = false
    @ViewBuilder let kicker: Kicker
    @ViewBuilder let picture: Picture
    @ViewBuilder let details: Details
    @ViewBuilder let stage: (PanelLayout) -> Stage

    private func head(_ l: PanelLayout) -> some View {
        Group {
            kicker.frame(minHeight: 30)
            HStack(spacing: 16) {
                picture
                Title(first: first, second: second, size: l.title)
            }
            if !lede.isEmpty { Para(text: lede) }
            Notice(error: model.error, ok: model.notice)
        }
    }

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let strip = SideStrip(geo)
            let short = geo.size.height < 500 && w >= 600
            let fold = strip != nil && w >= 700 && !short
            let wide = w >= 980 || fold
            let columns = wide || short ? 3 : min(5, max(3, Int(w / 170)))
            let l = PanelLayout(
                wide: wide, short: short, small: columns == 3 && (!wide || fold) && !short, columns: columns,
                title: short ? 32 : fold ? 44 : wide ? 54 : w < 600 ? 38 : 48
            )
            let side: CGFloat = w < 600 ? 20 : 32
            let left = fold ? (w + (strip?.width ?? 0)) / 2 - 20 - side - (strip?.trailing == false ? strip?.width ?? 0 : 0) : min(500, w * (short ? 0.46 : 0.4))
            ScrollView {
                VStack(spacing: 0) {
                    if model.demo, !model.plain { DemoBar(model: model) }
                    if wide || short {
                        HStack(alignment: short || long ? .top : .center, spacing: short ? 30 : fold ? 40 : 60) {
                            VStack(alignment: .leading, spacing: short ? 11 : 18) {
                                head(l)
                                details
                            }
                            .frame(width: left, alignment: .leading)
                            VStack(alignment: .leading, spacing: 14) { stage(l) }.frame(maxWidth: .infinity)
                        }
                        .frame(maxWidth: 1216, minHeight: short ? nil : max(0, geo.size.height - (strip == nil ? 160 : 60)))
                    } else {
                        VStack(alignment: .leading, spacing: 16) {
                            head(l)
                            stage(l)
                            details
                        }
                        .frame(maxWidth: 900, alignment: .leading)
                    }
                }
                .padding(.horizontal, side).padding(.top, short ? 10 : 14).frame(maxWidth: .infinity)
                .padding(.bottom, strip != nil ? 24 : short ? 64 : 96)
            }
            .scrollDismissesKeyboard(.interactively)
            .overlay(alignment: .bottom) {
                if strip == nil, !model.panel.mustChangePassword { Dock(model: model, short: short, narrow: w < 560, logo: wide) }
            }
            .overlay {
                if let strip, !model.panel.mustChangePassword { SideDock(model: model, strip: strip, height: geo.size.height) }
            }
        }
        .background(Backdrop(centre: false))
    }
}

private struct DemoBar: View {
    @Environment(\.palette) private var p
    let model: AppModel

    var body: some View {
        Button(action: model.signOut) {
            HStack {
                Txt("Demo, nothing is sent", size: 15, weight: 600, ink: .warn)
                Spacer()
                Txt("Leave", size: 15, weight: 600, ink: .warn)
            }
            .padding(.horizontal, 16).frame(maxWidth: 1216, minHeight: 48).dashed(p.warn, 16)
        }
        .buttonStyle(Pressed()).padding(.bottom, 12)
    }
}

private struct Dock: View {
    @Environment(\.palette) private var p
    let model: AppModel
    let short: Bool
    let narrow: Bool
    let logo: Bool
    @State private var menu = false

    private func item(_ text: String, _ on: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Txt(text, size: narrow ? 13.5 : 15.5, weight: on ? 700 : 500, ink: on ? .custom(p.onAccent) : .muted)
                .lineLimit(1).minimumScaleFactor(0.7)
                .padding(.horizontal, narrow ? 2 : 16).frame(maxWidth: narrow ? .infinity : nil, minHeight: short ? 40 : 48, maxHeight: short ? 40 : 48)
                .filled(on ? p.accent : .clear, 15)
        }
        .buttonStyle(Pressed()).accessibilityAddTraits(on ? .isSelected : [])
    }

    private func go(_ page: Page) {
        menu = false
        model.go(page)
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            if menu {
                Color.black.opacity(0.001).ignoresSafeArea().onTapGesture { menu = false }.accessibilityHidden(true)
                MoreMenu(model: model) { menu = false }
                    .frame(maxWidth: .infinity, alignment: narrow ? .trailing : .center)
                    .padding(.horizontal, 12).padding(.bottom, short ? 58 : 80)
            }
            HStack(spacing: 3) {
                if logo { Logo(size: 44).padding(.trailing, 8) }
                item("Home", !menu && model.page != .security && model.page != .devices) { go(.home) }
                item("Security", !menu && model.page == .security) { go(.security) }
                Button {
                    menu = false
                    model.scan()
                } label: {
                    ScanMark(color: p.accent).frame(width: 48, height: short ? 40 : 48).dashed(p.slotLine, 15)
                }
                .buttonStyle(Pressed()).accessibilityLabel("Scan a QR code")
                item("Devices", !menu && model.page == .devices) { go(.devices) }
                if logo { p.line1.frame(width: 1, height: 26).padding(.horizontal, 6) }
                item("More", menu) { menu.toggle() }
            }
            .dynamicTypeSize(...DynamicTypeSize.xxLarge)
            .padding(short ? 4 : 7).filled(p.bg1, 22).outlined(p.line1, 22)
            .shadow(color: .black.opacity(p.dark ? 0.35 : 0.12), radius: 20, y: 10)
            .padding(.horizontal, 12).padding(.bottom, short ? 2 : 6)
        }
    }
}

private struct SideDock: View {
    @Environment(\.palette) private var p
    let model: AppModel
    let strip: SideStrip
    let height: CGFloat
    @State private var menu = false

    private func go(_ page: Page) {
        menu = false
        model.go(page)
    }

    var body: some View {
        let row = min(58, max(40, (height - strip.top - 34) / 5))
        ZStack(alignment: strip.trailing ? .bottomTrailing : .bottomLeading) {
            if menu {
                Color.black.opacity(0.001).ignoresSafeArea().onTapGesture { menu = false }.accessibilityHidden(true)
                MoreMenu(model: model) { menu = false }.padding(.horizontal, 10).padding(.bottom, 6)
            }
            VStack(spacing: 3) {
                item("Home", !menu && model.page != .security && model.page != .devices, row) { go(.home) }
                item("Security", !menu && model.page == .security, row) { go(.security) }
                Button {
                    menu = false
                    model.scan()
                } label: {
                    ScanMark(color: p.accent).frame(maxWidth: .infinity).frame(height: row).dashed(p.slotLine, 15)
                }
                .buttonStyle(Pressed()).accessibilityLabel("Scan a QR code")
                item("Devices", !menu && model.page == .devices, row) { go(.devices) }
                item("More", menu, row) { menu.toggle() }
            }
            .dynamicTypeSize(...DynamicTypeSize.xLarge)
            .padding(6).frame(width: strip.width - 8).filled(p.bg1, 22).outlined(p.line1, 22)
            .shadow(color: .black.opacity(p.dark ? 0.35 : 0.12), radius: 20, y: 10)
            .frame(width: strip.width).padding(.bottom, 4)
            .offset(x: strip.trailing ? strip.width : -strip.width)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: strip.trailing ? .bottomTrailing : .bottomLeading)
    }

    private func item(_ text: String, _ on: Bool, _ row: CGFloat, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Txt(text, size: 12.5, weight: on ? 700 : 500, ink: on ? .custom(p.onAccent) : .muted)
                .lineLimit(1).minimumScaleFactor(0.6).padding(.horizontal, 2)
                .frame(maxWidth: .infinity).frame(height: row).filled(on ? p.accent : .clear, 15)
        }
        .buttonStyle(Pressed()).accessibilityAddTraits(on ? .isSelected : [])
    }
}

private struct MoreMenu: View {
    @Environment(\.palette) private var p
    let model: AppModel
    let close: () -> Void

    private func row(_ text: String, _ action: @escaping () -> Void) -> some View {
        Button {
            close()
            action()
        } label: {
            Txt(text, size: 15).frame(maxWidth: .infinity, minHeight: 46, alignment: .leading)
        }
        .buttonStyle(Pressed())
    }

    private func toggle(_ text: String, _ on: Bool, _ action: @escaping () -> Void) -> some View {
        Toggle(isOn: Binding(get: { on }, set: { _ in action() })) { Txt(text, size: 15) }.tint(p.accent).frame(minHeight: 46)
    }

    var body: some View {
        ViewThatFits(in: .vertical) {
            content
            ScrollView { content }
        }
        .frame(width: 290).filled(p.elev, 20).outlined(p.line1, 20)
        .shadow(color: .black.opacity(p.dark ? 0.5 : 0.18), radius: 28, y: 14)
        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 0) {
            Txt(model.panel.user.email, size: 13.5, ink: .muted)
            Txt(model.demo ? "Demo" : model.address, size: 13.5, ink: .muted).padding(.bottom, 6)
            HStack {
                Txt("Theme", size: 15)
                Spacer()
                HStack(spacing: 0) {
                    ForEach([("light", "Light"), ("auto", "System"), ("dark", "Dark")], id: \.0) { value, label in
                        let on = model.theme == value
                        Button { model.theme = value } label: {
                            Txt(label, size: 13, weight: 600, ink: on ? .accent : .muted).padding(.horizontal, 9).frame(minHeight: 40).filled(on ? p.bg3 : .clear, 9)
                        }
                        .buttonStyle(Pressed()).accessibilityAddTraits(on ? .isSelected : [])
                    }
                }
                .padding(3).filled(p.bg1, 12).outlined(p.line, 12)
            }
            .frame(minHeight: 52)
            toggle("Open apps in the browser", model.browser) { model.browser.toggle() }
            if !model.demo { toggle("App lock", model.lock) { Task { await model.switchLock() } } }
            row("Edit profile") { model.go(.profile) }
            row("About and licences") { model.go(.about) }
            row(model.demo ? "Leave the demo" : "Sign out", model.signOut)
        }
        .padding(.horizontal, 20).padding(.vertical, 14)
    }
}
