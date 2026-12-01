import CoreImage.CIFilterBuiltins
import SwiftUI

struct WelcomePage: View {
    @Environment(\.palette) private var p
    @Bindable var model: AppModel

    var body: some View {
        GatePage {
            Logo()
            GateTitle(first: "Where is", second: "your GateKeeper?")
        } content: {
            Notice(error: model.error)
            Field(label: "Address", text: $model.address, hint: "auth.example.com", keyboard: .URL, content: .URL, submit: .go) { model.signIn() }
            GateButton(model.busy ? "One moment" : "Continue") { model.signIn() }.disabled(model.busy)
            HStack(spacing: 14) {
                DashLine()
                Txt("or", size: 15, ink: .muted)
                DashLine()
            }
            Way(text: "Scan QR", action: model.scan).disabled(model.busy)
            TextLink("Try demo", action: model.tryDemo).disabled(model.busy)
        }
    }
}

struct MessagePage<Content: View>: View {
    let first: String
    let second: String
    let text: String
    var bold = ""
    var alsoBold = ""
    var error = ""
    @ViewBuilder let content: Content

    var body: some View {
        GatePage {
            Logo()
            GateTitle(first: first, second: second)
        } content: {
            Para(text: text, bold: [bold, alsoBold].filter { !$0.isEmpty })
            Notice(error: error)
            content
        }
    }
}

struct LoadingPage: View {
    var body: some View {
        Logo().frame(maxWidth: .infinity, maxHeight: .infinity).ignoresSafeArea().background(Backdrop(centre: true))
    }
}

struct PairingPage: View {
    @Environment(\.palette) private var p
    let model: AppModel
    let host: String
    let number: String

    var body: some View {
        GatePage {
            Logo()
            GateTitle(first: "Now look at", second: "the other screen")
        } content: {
            Para(text: "Say yes there if it shows this number.")
            Txt(number, size: 64, weight: 800, ink: .accent, align: .center, spacing: 0.06)
                .padding(10).frame(maxWidth: .infinity).dashed(p.slotLine, 24)
            Para(text: "Waiting for \(host)", bold: [host])
            GateButton("Cancel", .ghost, action: model.useAnotherAddress)
        }
    }
}

struct LockedPage: View {
    let model: AppModel
    var body: some View {
        GatePage {
            Logo()
            GateTitle(first: "Locked.", second: "Is it you?")
        } content: {
            Notice(error: model.error)
            GateButton("Unlock") { Task { await model.unlock() } }
            TextLink("Sign out", action: model.signOut)
        }
        .task { await model.unlock() }
    }
}

struct ApprovePage: View {
    let model: AppModel
    let token: String
    let device: String
    let ip: String
    var body: some View {
        let name = model.panel.user.name.isEmpty ? model.panel.user.email : model.panel.user.name
        MessagePage(
            first: "Sign in", second: "on that screen?",
            text: "The screen with the QR code will be signed in as \(name). It is \(device) at \(ip). Say yes only if you are looking at it now.", bold: name, alsoBold: device, error: model.error
        ) {
            GateButton("Yes, sign in") { model.approve(token) }.disabled(model.busy)
            GateButton("No", .ghost, action: model.back)
        }
    }
}

struct PasswordPage: View {
    let model: AppModel
    @State private var current = ""
    @State private var new = ""
    @State private var again = ""
    @State private var code = ""

    private func send() {
        if new != again { model.error = "Passwords do not match" } else { model.changePassword(current, new, code) }
    }

    var body: some View {
        let panel = model.panel
        GatePage {
            if panel.mustChangePassword {
                GateTitle(first: "Set a new", second: "password")
                Para(text: "The admin of \(model.address) asks \(panel.user.email) for a new password before you go on.")
            } else {
                Back(text: "Back", action: model.back)
                GateTitle(first: "Change your", second: "password")
                Para(text: "You are signed out on every other device.")
            }
        } content: {
            Notice(error: model.error)
            Field(label: "Password you have now", text: $current, secret: true, content: .password)
            Field(label: "New password, at least \(panel.passwordMinLength) characters", text: $new, secret: true, content: .newPassword)
            Field(label: "New password again", text: $again, secret: true, content: .newPassword, submit: panel.totp ? .next : .done) { if !panel.totp { send() } }
            if panel.totp { Field(label: "Authenticator code", text: $code, keyboard: .numberPad, content: .oneTimeCode) }
            GateButton("Change password", action: send).disabled(model.busy || current.isEmpty || new.isEmpty)
            if panel.mustChangePassword { TextLink("Sign out", action: model.signOut) }
        }
    }
}

struct CodePage: View {
    let model: AppModel
    let first: String
    let second: String
    let text: String
    let button: String
    var look = Look.primary
    let send: (String) -> Void
    @State private var code = ""

    var body: some View {
        GatePage {
            Back(text: "Back", action: model.back)
            Logo()
            GateTitle(first: first, second: second)
        } content: {
            Para(text: text)
            Notice(error: model.error)
            CodeField(code: $code) { send(code) }
            GateButton(button, look) { send(code) }.disabled(model.busy || code.count != 6)
        }
    }
}

struct QrImage: View {
    @Environment(\.palette) private var p
    let text: String

    private var image: UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        let colour = CIFilter.falseColor()
        colour.inputImage = filter.outputImage
        colour.color0 = CIColor(color: UIColor(p.dark ? p.onAccent : p.text))
        colour.color1 = CIColor(color: UIColor(p.qr))
        guard let output = colour.outputImage, let cg = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: cg)
    }

    var body: some View {
        if let image {
            Image(uiImage: image).interpolation(.none).resizable().frame(width: 190, height: 190)
                .padding(14).filled(p.qr, 22).accessibilityLabel("QR code")
        }
    }
}

struct TotpSetUpPage: View {
    @Environment(\.openURL) private var openURL
    let model: AppModel
    @State private var code = ""

    var body: some View {
        GatePage {
            Back(text: "Back", action: model.back)
            GateTitle(first: "Add this", second: "to your app")
            Para(text: "Open your authenticator here, or scan the code from another phone. Then enter the 6 digits.")
        } content: {
            Notice(error: model.error)
            if let setup = model.totpSetup {
                GateButton("Open authenticator app") {
                    guard let url = URL(string: setup.uri) else { return }
                    openURL(url) { if !$0 { model.error = "No authenticator app found on this device." } }
                }
                QrImage(text: setup.uri)
                Copyable(text: setup.secret)
                CodeField(code: $code) { model.confirmTotp(code) }
                GateButton("Turn on", .ghost) { model.confirmTotp(code) }.disabled(model.busy || code.count != 6)
            }
        }
    }
}

struct CodesPage: View {
    @Environment(\.palette) private var p
    let model: AppModel
    let codes: [String]

    var body: some View {
        GatePage {
            GateTitle(first: "Save these", second: "now")
            Para(text: "Each code works once. They are not shown again.")
        } content: {
            Grid(count: codes.count, columns: 2, gap: 10) { i in
                Text(verbatim: codes[i]).font(.system(.subheadline, design: .monospaced)).foregroundStyle(p.text).lineLimit(1).minimumScaleFactor(0.6)
                    .padding(.vertical, 13).frame(maxWidth: .infinity).filled(p.slot, 14).outlined(p.slotLine, 14, 2)
            }
            GateButton("I saved them", action: model.back)
            GateButton("Copy all", .ghost) { copySecret(codes.joined(separator: "\n")) }
        }
    }
}

struct SignedInPages: View {
    let model: AppModel

    var body: some View {
        switch model.page {
        case .home: HomePage(model: model)
        case .security: SecurityPage(model: model)
        case .devices: DevicesPage(model: model)
        case .ask: AskPage(model: model)
        case .profile: ProfilePage(model: model)
        case .about: AboutPage(model: model)
        case .password: PasswordPage(model: model)
        case .totpSetUp: TotpSetUpPage(model: model)
        case .newCodes:
            CodePage(
                model: model, first: "New", second: "recovery codes",
                text: "Your old ones stop working. Enter the code your authenticator shows now.", button: "Make new codes", send: model.newCodes
            )
        case .totpRemove:
            CodePage(
                model: model, first: "Remove your", second: "authenticator?",
                text: "Enter the code it shows now. After this you get codes by email.", button: "Remove", look: .danger, send: model.removeTotp
            )
        case let .showCodes(codes): CodesPage(model: model, codes: codes)
        case let .approve(token, device, ip): ApprovePage(model: model, token: token, device: device, ip: ip)
        case .approved:
            MessagePage(first: "Done.", second: "It is signed in.", text: "The other screen goes on by itself.") {
                GateButton("Back to Home") { model.go(.home) }
            }
        case let .wrongCode(host):
            MessagePage(first: "Not", second: "your GateKeeper", text: "This code is from \(host). You are signed in to \(model.address).", bold: host) {
                GateButton("Scan again", action: model.scanAgain)
                GateButton("Back", .ghost, action: model.back)
            }
        }
    }
}
