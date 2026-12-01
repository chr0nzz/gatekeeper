import SafariServices
import SwiftUI

@main
struct GateKeeperApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            Root(model: model)
                .preferredColorScheme(model.theme == "dark" ? .dark : model.theme == "light" ? .light : nil)
                .onChange(of: phase, initial: true) { _, now in
                    switch now {
                    case .active:
                        let sheet = model.opening != nil
                        model.shown()
                        Cover.shared.hide(after: model.locked && sheet ? 0.8 : 0)
                    case .inactive: if model.hidesSecrets { Cover.shared.show() }
                    case .background:
                        if model.hidesSecrets { Cover.shared.show() }
                        model.hidden()
                    @unknown default: break
                    }
                }
                .task { start() }
        }
    }

    private func start() {
        #if DEBUG
            let args = ProcessInfo.processInfo.arguments
            func value(_ name: String) -> String? { args.firstIndex(of: name).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } }
            if let theme = value("-theme") { model.theme = theme }
            guard args.contains("-demo") else { return }
            model.plain = args.contains("-plain")
            model.tryDemo()
            switch value("-page") {
            case "security": model.go(.security)
            case "devices": model.go(.devices)
            case "ask": model.go(.ask)
            case "profile": model.go(.profile)
            case "password": model.go(.password)
            case "newcodes": model.go(.newCodes)
            case "about": model.go(.about)
            case "approve": model.go(.approve(token: "demo", device: "Firefox · Linux", ip: "10.0.1.40"))
            case "scan": model.scan()
            default: break
            }
        #endif
    }
}

private struct Root: View {
    @Environment(\.colorScheme) private var scheme
    @Bindable var model: AppModel

    var body: some View {
        let palette = scheme == .dark ? Palette.night : Palette.light
        screen
        .environment(\.palette, palette).tint(palette.accent)
        .sheet(item: $model.opening) { Safari(url: $0.url).ignoresSafeArea() }
    }

    @ViewBuilder
    private var screen: some View {
        if model.locked {
            LockedPage(model: model)
        } else if model.scanning {
            ScanPage(model: model)
        } else {
            switch model.gate {
            case .welcome: WelcomePage(model: model)
            case .loading: LoadingPage()
            case .panel: SignedInPages(model: model)
            case let .confirmServer(base, token):
                MessagePage(first: "Sign in", second: "to \(hostOf(base))?", text: "Say yes only if this is your GateKeeper.", error: model.error) {
                    GateButton(model.busy ? "One moment" : "Yes, go on") { model.pair(base, token) }.disabled(model.busy)
                    GateButton("No", .ghost, action: model.useAnotherAddress)
                }
            case let .confirmAccount(base, email, secret):
                MessagePage(first: "Is this", second: "you?", text: "You will be signed in to \(hostOf(base)) as \(email).", bold: email, error: model.error) {
                    GateButton(model.busy ? "One moment" : "Yes, that is me") { model.confirmAccount(base, secret) }.disabled(model.busy)
                    GateButton("No", .ghost, action: model.useAnotherAddress)
                }
            case let .pairing(base, number, _): PairingPage(model: model, host: hostOf(base), number: number)
            case let .tooOld(host):
                MessagePage(first: "Update", second: "GateKeeper first", text: "\(host) runs a version that does not know the app yet. Ask your admin to update it.", bold: host, error: model.error) {
                    GateButton("Try again") { model.signIn() }.disabled(model.busy)
                    GateButton("Use another address", .ghost, action: model.useAnotherAddress)
                }
            case let .noAnswer(host):
                MessagePage(first: "No answer", second: "from \(host)", text: "Check your connection or VPN. You are still signed in.") {
                    GateButton("Try again", action: model.retry)
                    GateButton("Sign out", .ghost, action: model.signOut)
                }
            case let .ended(host):
                MessagePage(first: "Signed out", second: "of \(host)", text: "Your session ended or was signed out on another device.", error: model.error) {
                    GateButton("Sign in again") { model.signIn(again: true) }.disabled(model.busy)
                    GateButton("Use another address", .ghost, action: model.useAnotherAddress)
                }
            }
        }
    }
}

/// Covers everything, sheets and alerts too, while the app is not in front.
@MainActor
private final class Cover {
    static let shared = Cover()
    private var window: UIWindow?
    private var hiding: Task<Void, Never>?

    func show() {
        hiding?.cancel()
        guard window == nil, let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first else { return }
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        window.rootViewController = UIHostingController(rootView: CoverPage())
        window.isHidden = false
        self.window = window
    }

    func hide(after seconds: Double) {
        hiding = Task {
            if seconds > 0 { try? await Task.sleep(for: .seconds(seconds)) }
            if Task.isCancelled { return }
            window?.isHidden = true
            window = nil
        }
    }
}

private struct CoverPage: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View { LoadingPage().environment(\.palette, scheme == .dark ? .night : .light) }
}

private struct Safari: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context _: Context) -> SFSafariViewController { SFSafariViewController(url: url) }
    func updateUIViewController(_: SFSafariViewController, context _: Context) {}
}
