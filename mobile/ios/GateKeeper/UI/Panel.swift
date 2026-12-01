import SwiftUI

private struct Ask {
    let title: String
    let yes: String
    let run: () -> Void
}

private extension View {
    func asking(_ ask: Binding<Ask?>) -> some View {
        alert(ask.wrappedValue?.title ?? "", isPresented: Binding(get: { ask.wrappedValue != nil }, set: { if !$0 { ask.wrappedValue = nil } }), presenting: ask.wrappedValue) { a in
            Button(a.yes, role: .destructive, action: a.run)
            Button("Cancel", role: .cancel) {}
        }
    }
}

private struct Kicker: View {
    let text: String
    var body: some View { Txt(text, size: 15.5, weight: 600, ink: .accent) }
}

private struct Avatar: View {
    let model: AppModel
    var body: some View {
        if model.panel.user.hasAvatar {
            RemoteImage(url: URL(string: "\(model.base)/avatar/\(model.panel.user.id)?v=\(model.avatarVersion)"), size: 72) { Color.clear }
                .frame(width: 72, height: 72).clipShape(.rect(cornerRadius: 22)).accessibilityHidden(true)
        }
    }
}

private struct Slots: View {
    let s: Security
    let columns: Int
    var action: (() -> Void)?

    var body: some View {
        let items = [
            ("Passkeys", s.passkeys.isEmpty ? "None" : "\(s.passkeys.count) added", !s.passkeys.isEmpty),
            ("Authenticator", s.totp ? "On" : "Off", s.totp),
            ("Password", s.password ? "Set" : "Not set", s.password),
            ("Recovery", s.totp ? "\(s.recovery) of \(s.recoveryTotal) left" : "None", s.totp && s.recovery >= s.recoveryTotal - 1),
        ]
        Grid(count: 4, columns: columns, gap: 11) { i in
            let box = SlotBox(title: items[i].0, text: items[i].1, on: items[i].2)
            if let action {
                Button(action: action) { box }.buttonStyle(Pressed())
            } else {
                box
            }
        }
    }
}

struct HomePage: View {
    @Environment(\.palette) private var p
    let model: AppModel

    var body: some View {
        let panel = model.panel
        PanelPage(
            model: model, first: "Hi \(panel.user.firstName).", second: "Where to?",
            lede: panel.apps.isEmpty ? "You have no apps yet." : "Tap an app to open it.", long: panel.apps.count > 9
        ) {
            Kicker(text: panel.user.email)
        } picture: {
            Avatar(model: model)
        } details: {
            VStack(spacing: 0) {
                ForEach(panel.devices.sorted { $0.current && !$1.current }.prefix(3)) { d in
                    if d.current {
                        Row(main: "This device", dim: d.name) { Txt("Now", size: 15, ink: .muted) }
                    } else {
                        Row(main: d.name, dim: timeAgo(d.lastSeen)) { TextLink("Sign out") { model.signOutDevice(d.id) } }
                    }
                }
                if panel.devices.count > 3 {
                    Row(main: "", dim: "\(panel.devices.count) devices in all") { TextLink("See them") { model.go(.devices) } }
                }
                RowsEnd()
            }
            GateButton("Edit profile", .ghost, big: false) { model.go(.profile) }
        } stage: { l in
            if panel.apps.isEmpty, panel.others.isEmpty {
                VStack(spacing: 4) {
                    Txt("No apps yet", size: 17, weight: 700)
                    Txt("An admin gives you keys to apps.", size: 14.5, ink: .muted, align: .center)
                }
                .padding(18).frame(maxWidth: .infinity, minHeight: 160).dashed(p.line1, 20)
            } else {
                let small = l.columns == 3 && !l.wide && !l.short
                let radius: CGFloat = small ? 22 : 30
                let count = panel.apps.count + (panel.others.isEmpty ? 0 : 1)
                Grid(count: count, columns: l.columns, gap: small ? 11 : 14) { i in
                    if i < panel.apps.count {
                        let app = panel.apps[i]
                        Button { model.open("app", app.key) } label: {
                            VStack(spacing: small ? 9 : 13) {
                                AppTile(app: app, base: model.base, size: small ? 54 : 72)
                                Txt(app.name, size: small ? 14 : 18, weight: 700, align: .center).lineLimit(2)
                            }
                            .padding(.horizontal, 6).padding(.vertical, 12).frame(maxWidth: .infinity, minHeight: small ? 120 : 160, maxHeight: .infinity)
                            .filled(p.slot, radius).outlined(p.slotLine, radius, 2)
                        }
                        .buttonStyle(Pressed()).disabled(model.busy)
                    } else {
                        Button { model.go(.ask) } label: {
                            VStack(spacing: 9) {
                                KeyHole().fill(p.line1).frame(width: 26, height: 30)
                                Txt("Ask for\nanother app", size: small ? 14 : 16, weight: 600, ink: .muted, align: .center)
                            }
                            .padding(.horizontal, 6).padding(.vertical, 12).frame(maxWidth: .infinity, minHeight: small ? 120 : 160, maxHeight: .infinity)
                            .dashed(p.line1, radius)
                        }
                        .buttonStyle(Pressed())
                    }
                }
            }
            Slots(s: panel.security, columns: l.columns >= 4 ? 4 : 2) { model.go(.security) }
        }
    }
}

struct SecurityPage: View {
    let model: AppModel
    @State private var ask: Ask?

    private func next(_ action: String) {
        switch action {
        case "passkey": model.open("passkey")
        case "totp": model.go(.totpSetUp)
        default: model.go(.newCodes)
        }
    }

    var body: some View {
        let s = model.panel.security
        PanelPage(model: model, first: s.headline, second: s.open, lede: s.hint) {
            Kicker(text: "Security")
        } picture: {} details: {
            VStack(spacing: 0) {
                ForEach(s.passkeys) { k in
                    Row(main: k.name, dim: "passkey, " + (k.lastUsed == 0 ? "added \(timeAgo(k.created))" : "used \(timeAgo(k.lastUsed))")) {
                        TextLink("Remove", bad: true) { ask = Ask(title: "Remove the passkey \(k.name)?", yes: "Remove") { model.removePasskey(k.id) } }
                    }
                }
                Row(main: "Authenticator") {
                    if s.totp {
                        TextLink("New codes") { model.go(.newCodes) }
                        TextLink("Remove", bad: true) { model.go(.totpRemove) }
                    } else {
                        TextLink("Set up") { model.go(.totpSetUp) }
                    }
                }
                Row(main: "Password") {
                    if s.password { TextLink("Change") { model.go(.password) } } else { Txt("Not set", size: 15, ink: .muted) }
                }
                RowsEnd()
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { buttons(s) }
                VStack(alignment: .leading, spacing: 10) { buttons(s) }
            }
        } stage: { l in
            LockRing(sides: s.sides).frame(maxWidth: l.short ? 170 : l.wide ? 330 : 250).frame(maxWidth: .infinity)
                .accessibilityElement().accessibilityLabel("\(s.headline) \(s.open)")
            Slots(s: s, columns: l.columns >= 4 ? 4 : 2)
        }
        .asking($ask)
    }

    @ViewBuilder
    private func buttons(_ s: Security) -> some View {
        if !s.next.isEmpty { GateButton(s.nextLabel, big: false) { next(s.next) }.disabled(model.busy) }
        if !s.passkeys.isEmpty { GateButton("Add a passkey", .ghost, big: false) { model.open("passkey") }.disabled(model.busy) }
    }
}

struct DevicesPage: View {
    @Environment(\.palette) private var p
    let model: AppModel
    @State private var ask: Ask?

    var body: some View {
        let panel = model.panel
        let n = panel.devices.count
        PanelPage(
            model: model, first: n == 1 ? "1 device." : "\(n) devices.", second: n == 1 ? "Just this one." : "All yours?",
            lede: "If you do not know one, sign it out and change your password.", long: n + panel.accounts.count > 6
        ) {
            Kicker(text: "Devices and accounts")
        } picture: {} details: {
            if n > 1 {
                GateButton("Sign out the others", .danger, big: false) {
                    ask = Ask(title: "Sign out on every other device?", yes: "Sign out", run: model.signOutOthers)
                }
            }
        } stage: { _ in
            Txt("Signed in on", size: 19, weight: 700)
            ForEach(panel.devices.sorted { $0.current && !$1.current }) { d in
                if d.current {
                    WideSlot(title: "This device", text: [d.name, d.ip].filter { !$0.isEmpty }.joined(separator: ", "), state: .on) {
                        Txt("You", size: 15, ink: .custom(p.onAccent))
                    }
                } else {
                    WideSlot(title: d.name, text: [d.ip, timeAgo(d.lastSeen)].filter { !$0.isEmpty }.joined(separator: ", "), state: .soft) {
                        TextLink("Sign out") { model.signOutDevice(d.id) }
                    }
                }
            }
            if !panel.accounts.isEmpty {
                Txt("Connected accounts", size: 19, weight: 700).padding(.top, 10)
                ForEach(panel.accounts, id: \.provider) { a in
                    if a.id.isEmpty {
                        WideSlot(title: a.label, text: "Not connected", state: .empty) { TextLink("Connect") { model.open("connect", a.provider) } }
                    } else {
                        WideSlot(title: a.label, text: a.email, state: .soft) {
                            if a.last {
                                Txt("Your only way in", size: 14, ink: .muted)
                            } else {
                                TextLink("Disconnect") { ask = Ask(title: "Disconnect \(a.label)?", yes: "Disconnect") { model.disconnect(a.id) } }
                            }
                        }
                    }
                }
            }
        }
        .asking($ask)
    }
}

private struct HomeBack: View {
    let model: AppModel
    var body: some View { Back(text: "Home", ink: .accent, action: model.back) }
}

struct AskPage: View {
    let model: AppModel
    var body: some View {
        PanelPage(model: model, first: "Ask for", second: "a key.", lede: "An admin gets your request.", long: model.panel.others.count > 9) {
            HomeBack(model: model)
        } picture: {} details: {} stage: { _ in
            VStack(spacing: 0) {
                ForEach(model.panel.others) { app in
                    DashLine()
                    HStack(spacing: 13) {
                        AppTile(app: app, base: model.base, size: 38)
                        Txt(app.name, size: 15.5)
                        Spacer()
                        if app.requested {
                            Txt("Asked", size: 15, ink: .muted)
                        } else {
                            TextLink("Ask") { model.ask(app.key) }.disabled(model.busy)
                        }
                    }
                    .frame(minHeight: 58)
                }
                RowsEnd()
            }
        }
    }
}

struct ProfilePage: View {
    @Environment(\.palette) private var p
    let model: AppModel
    @State private var name = ""

    var body: some View {
        let user = model.panel.user
        PanelPage(model: model, first: "Your", second: "profile.", lede: "Your name and picture are shown to admins and to apps that ask for them.") {
            HomeBack(model: model)
        } picture: {
            Avatar(model: model)
        } details: {
            VStack(spacing: 0) {
                Row(main: "Picture", dim: "from Gravatar") {
                    TextLink(user.hasAvatar ? "Get it again" : "Use it", action: model.fetchAvatar).disabled(model.busy)
                }
                RowsEnd()
            }
        } stage: { _ in
            VStack(alignment: .leading, spacing: 16) {
                Field(label: "Name", text: $name, content: .name, capitals: .words, submit: .done) { model.saveName(name) }
                VStack(alignment: .leading, spacing: 7) {
                    Txt("Email", size: 14.5, weight: 500, ink: .muted)
                    Text(verbatim: user.email).font(.system(.subheadline, design: .monospaced)).foregroundStyle(p.text)
                }
                HStack(spacing: 10) {
                    GateButton("Save", big: false) { model.saveName(name) }.disabled(model.busy)
                    GateButton("Cancel", .ghost, big: false, action: model.back)
                }
            }
            .frame(maxWidth: 640, alignment: .leading)
        }
        .onAppear { name = user.name }
    }
}

struct AboutPage: View {
    let model: AppModel
    private let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    private let licence = Bundle.main.url(forResource: "OFL", withExtension: "txt").flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""

    var body: some View {
        PanelPage(model: model, first: "GateKeeper", second: version, lede: "Free and open source. github.com/chr0nzz/gatekeeper", long: true) {
            HomeBack(model: model)
        } picture: {} details: {} stage: { _ in
            Txt("Schibsted Grotesk", size: 19, weight: 700)
            Txt(licence, size: 12.5, ink: .muted)
        }
    }
}
