import AuthenticationServices
import LocalAuthentication
import Observation
import SafariServices
import SwiftUI

enum Gate: Equatable {
    case welcome, loading, panel
    case tooOld(String)
    case confirmServer(base: String, token: String)
    case confirmAccount(base: String, email: String, secret: String)
    case pairing(base: String, number: String, secret: String)
    case noAnswer(String)
    case ended(String)
}

enum Page: Hashable {
    case home, security, devices, ask, profile, password, totpSetUp, newCodes, totpRemove, about, approved
    case showCodes([String])
    case approve(token: String, device: String, ip: String)
    case wrongCode(String)

    var isTab: Bool { self == .home || self == .security || self == .devices }
}

struct Opening: Identifiable {
    let id = UUID()
    let url: URL
}

@MainActor
@Observable
final class AppModel {
    static let scheme = "dev.xyzlab.gatekeeper"

    @ObservationIgnored private let store = Store()
    @ObservationIgnored private var api: (any GateApi)?
    @ObservationIgnored private var pairing: Task<Void, Never>?
    @ObservationIgnored private var refreshing: Task<Void, Never>?
    @ObservationIgnored private var running: Task<Void, Never>?
    @ObservationIgnored private var turn = 0
    @ObservationIgnored private var hiddenAt: ContinuousClock.Instant?

    private(set) var gate = Gate.welcome
    private(set) var panel = PanelState()
    private(set) var pages: [Page] = [.home]
    private(set) var busy = false
    private(set) var scanning = false
    private(set) var scanError = ""
    private(set) var totpSetup: TotpSetup?
    private(set) var locked = false
    private(set) var avatarVersion = 0
    private(set) var demo = false
    private(set) var signedIn = false
    var plain = false
    var address = ""
    var error = ""
    var notice = ""
    var opening: Opening?
    var theme = "auto" { didSet { store.theme = theme } }
    var browser = false { didSet { store.browser = browser } }
    private(set) var lock = false

    var base: String { demo ? "" : store.base ?? "" }
    var page: Page { pages.last ?? .home }
    private var host: String { demo ? "auth.example.com" : hostOf(base) }

    init() {
        theme = store.theme
        browser = store.browser
        lock = store.lock
        address = hostOf(store.base ?? "")
        if let base = store.base, let token = store.token {
            use(HttpApi(base, token: token))
            locked = lock
            gate = .loading
        }
    }

    private func use(_ api: (any GateApi)?) {
        self.api = api
        signedIn = api != nil
        demo = api is DemoApi
    }

    func unlock() async {
        if await owner("Unlock GateKeeper") { locked = false }
    }

    func switchLock() async {
        if await owner(lock ? "Turn off app lock" : "Turn on app lock") {
            lock.toggle()
            store.lock = lock
        }
    }

    private func owner(_ reason: String) async -> Bool {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            error = "Set a passcode on this device first."
            return false
        }
        return (try? await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }

    func shown() {
        if lock, signedIn, !demo, let hiddenAt, ContinuousClock.now - hiddenAt > .seconds(60) {
            locked = true
            opening = nil
        }
        hiddenAt = nil
        if signedIn { refresh() }
    }

    func hidden() {
        if hiddenAt == nil { hiddenAt = .now }
    }

    var hidesSecrets: Bool {
        if lock { return true }
        if case .showCodes = page { return true }
        return page == .totpSetUp || page == .password
    }

    private func run(_ work: @escaping () async throws -> Void, after: @escaping () -> Void = {}) {
        guard !busy else { return }
        busy = true
        error = ""
        let from = api
        turn += 1
        let mine = turn
        running = Task {
            defer { if turn == mine { busy = false } }
            do {
                try await work()
                if api === from, turn == mine { after() }
            } catch let problem as ApiError {
                if api === from, turn == mine { failed(problem) }
            } catch {}
        }
    }

    private func failed(_ problem: ApiError) {
        switch problem {
        case .signedOut: if signedIn { ended() }
        case .noAnswer: error = "No answer from \(host.isEmpty ? address : host). Check your connection or VPN."
        case let .refused(text): error = text
        case .notGateKeeper, .tooOld: error = "This GateKeeper cannot be used."
        }
    }

    private func ended() {
        let host = host
        forget()
        gate = .ended(host)
    }

    private func stopWork() {
        running?.cancel()
        turn += 1
        busy = false
    }

    private func forget() {
        refreshing?.cancel()
        refreshing = nil
        stopWork()
        pairing?.cancel()
        opening = nil
        if !demo { store.token = nil }
        use(nil)
        panel = PanelState()
        locked = false
        scanning = false
        totpSetup = nil
        error = ""
        notice = ""
        pages = [.home]
    }

    func useAnotherAddress() {
        pairing?.cancel()
        switch gate {
        case let .confirmAccount(base, _, secret), let .pairing(base, _, secret): refuse(base, secret)
        default: break
        }
        stopWork()
        error = ""
        gate = .welcome
    }

    private func refuse(_ base: String, _ secret: String) {
        Task { try? await HttpApi(base).refusePairing(secret) }
    }

    func signIn(again: Bool = false) {
        guard let typed = normaliseAddress(again ? store.base ?? "" : address) else {
            error = "Enter an address like auth.example.com."
            return
        }
        run { [self] in
            guard let base = await lookUp(typed) else { return }
            let verifier = randomText()
            let state = randomText(16)
            guard var link = URLComponents(string: base + "/app/authorize") else { return }
            link.queryItems = [URLQueryItem(name: "challenge", value: challengeOf(verifier)), URLQueryItem(name: "state", value: state)]
            guard let url = link.url, let answer = await Browser.shared.signIn(url),
                  let items = URLComponents(url: answer, resolvingAgainstBaseURL: false)?.queryItems,
                  items.first(where: { $0.name == "state" })?.value == state,
                  let code = items.first(where: { $0.name == "code" })?.value else { return }
            let token = try await HttpApi(base).redeem(code, verifier)
            if Task.isCancelled { return }
            start(base, token)
        }
    }

    private func lookUp(_ base: String) async -> String? {
        do {
            let info = try await HttpApi(base).info()
            return Task.isCancelled ? nil : normaliseAddress(info.url) ?? base
        } catch _ where Task.isCancelled {
            return nil
        } catch ApiError.tooOld {
            gate = .tooOld(hostOf(base))
        } catch ApiError.notGateKeeper {
            error = "No GateKeeper at \(hostOf(base)). Check the address."
        } catch {
            self.error = "No answer from \(hostOf(base)). Check the address, your connection or VPN."
        }
        return nil
    }

    private func start(_ base: String, _ token: String) {
        pairing?.cancel()
        store.base = base
        store.token = token
        address = hostOf(base)
        use(HttpApi(base, token: token))
        pages = [.home]
        gate = .loading
        refresh()
    }

    func tryDemo() {
        if busy { return }
        pairing?.cancel()
        error = ""
        use(DemoApi())
        pages = [.home]
        gate = .loading
        refresh()
    }

    func signOut() {
        let old = demo ? nil : api
        forget()
        gate = .welcome
        Task { await SFSafariViewController.DataStore.default.clearWebsiteData() }
        guard let old else { return }
        Task {
            do { try await old.logout() } catch ApiError.noAnswer {
                if gate == .welcome { error = "Signed out here, but your server did not answer. Sign this device out under Devices on the web." }
            } catch {}
        }
    }

    func refresh() {
        guard let api, refreshing == nil else { return }
        refreshing = Task {
            defer { if !Task.isCancelled { refreshing = nil } }
            do {
                try await load(api)
            } catch {
                guard self.api === api, !Task.isCancelled else { return }
                if error as? ApiError == .signedOut { ended() } else if gate != .panel { gate = .noAnswer(host) }
            }
        }
    }

    private func load(_ from: any GateApi) async throws {
        let fresh = try await from.state()
        guard api === from else { return }
        panel = fresh
        gate = .panel
        if fresh.mustChangePassword {
            if page != .password { pages = [.password] }
        } else if pages.count == 1, !page.isTab {
            pages = [.home]
        }
    }

    func retry() {
        gate = .loading
        refresh()
    }

    private func change(_ work: @escaping (any GateApi) async throws -> Void, after: @escaping () -> Void = {}) {
        guard let api else { return }
        run({ [self] in
            try await work(api)
            try await load(api)
        }, after: after)
    }

    func go(_ next: Page) {
        error = ""
        notice = ""
        if next.isTab {
            pages = next == .home ? [.home] : [.home, next]
            refresh()
        } else {
            pages.append(next)
        }
        if next == .totpSetUp { beginTotp() }
    }

    func back() {
        error = ""
        if pages.count > 1 { pages.removeLast() }
    }

    private func done(_ text: String) {
        back()
        notice = text
    }

    private func beginTotp() {
        totpSetup = nil
        guard let api else { return }
        run { [self] in
            let setup = try await api.beginTotp()
            guard isOtpLink(setup.uri) else { throw ApiError.refused("Something went wrong. Try again.") }
            if self.api === api { totpSetup = setup }
        }
    }

    func saveName(_ name: String) { change({ try await $0.setName(name) }, after: { [self] in done("Name saved.") }) }
    func fetchAvatar() {
        change({ try await $0.fetchAvatar() }, after: { [self] in
            avatarVersion += 1
            notice = "Picture saved."
        })
    }
    func ask(_ key: String) { change { try await $0.ask(key) } }
    func removePasskey(_ id: String) { change { try await $0.removePasskey(id) } }
    func signOutDevice(_ id: String) { change { try await $0.signOutDevice(id) } }
    func signOutOthers() { change { try await $0.signOutOthers() } }
    func disconnect(_ id: String) { change { try await $0.disconnect(id) } }
    func removeTotp(_ code: String) { change({ try await $0.removeTotp(code) }, after: { [self] in done("Authenticator removed.") }) }
    func changePassword(_ current: String, _ new: String, _ code: String) {
        change({ try await $0.changePassword(current, new, code) }, after: { [self] in
            if page == .password { back() }
            notice = "Password changed. All other sessions have been signed out."
        })
    }

    private func showCodes(_ work: @escaping (any GateApi) async throws -> [String]) {
        guard let api else { return }
        run { [self] in
            let codes = try await work(api)
            guard self.api === api else { return }
            back()
            pages.append(.showCodes(codes))
            try? await load(api)
        }
    }

    func confirmTotp(_ code: String) {
        guard let secret = totpSetup?.secret else { return }
        showCodes { try await $0.confirmTotp(secret, code) }
    }

    func newCodes(_ code: String) { showCodes { try await $0.newCodes(code) } }

    func open(_ kind: String, _ id: String = "") {
        guard let api else { return }
        notice = ""
        run { [self] in
            let text = try await api.openLink(kind, id)
            guard self.api === api, !locked else { return }
            guard let text else {
                notice = "In the demo nothing opens outside the app."
                return
            }
            guard normaliseAddress(text) == base, let url = URL(string: text) else { throw ApiError.refused("Something went wrong. Try again.") }
            if browser, kind == "app" { await UIApplication.shared.open(url) } else { opening = Opening(url: url) }
        }
    }

    func scan() {
        scanError = ""
        scanning = true
    }

    func stopScan() { scanning = false }

    func scanned(_ text: String) {
        guard scanning, !busy else { return }
        switch readCode(text) {
        case let .pair(base, token):
            if signedIn {
                scanError = "You are already signed in here."
            } else {
                scanning = false
                error = ""
                gate = .confirmServer(base: base, token: token)
            }
        case let .approve(from, token):
            if !signedIn {
                scanError = "Sign in to the app first, then scan this code."
            } else if !demo, from != base {
                scanning = false
                pages.append(.wrongCode(hostOf(from)))
            } else {
                approveSoon(token)
            }
        case .unknown:
            scanError = "This is not a GateKeeper code."
        }
    }

    func sampleCode() { approveSoon("demo") }

    private func approveSoon(_ token: String) {
        guard let api else { return }
        scanning = false
        run { [self] in
            let asker = try await api.checkQr(token)
            if self.api === api { pages.append(.approve(token: token, device: asker.device, ip: asker.ip)) }
        }
    }

    func scanAgain() {
        back()
        scan()
    }

    func approve(_ token: String) {
        guard let api else { return }
        run { [self] in
            try await api.approveQr(token)
            guard self.api === api else { return }
            back()
            pages.append(.approved)
            try? await load(api)
        }
    }

    func pair(_ from: String, _ token: String) {
        run { [self] in
            guard let base = await lookUp(from) else { return }
            guard case .confirmServer = gate else { return }
            let api = HttpApi(base)
            let claim = try await api.claim(token)
            guard !Task.isCancelled, case .confirmServer = gate else { return refuse(base, claim.secret) }
            gate = .pairing(base: base, number: claim.number, secret: claim.secret)
            pairing = Task { await waitForAnswer(base, api, claim.secret) }
        }
    }

    func confirmAccount(_ base: String, _ secret: String) {
        run { [self] in
            let token = try await HttpApi(base).confirmPairing(secret)
            if Task.isCancelled { return }
            start(base, token)
        }
    }

    private func waitForAnswer(_ base: String, _ api: HttpApi, _ secret: String) async {
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(2))
            if Task.isCancelled { return }
            do {
                let answer = try await api.pollPairing(secret)
                if Task.isCancelled { return }
                if answer.status == "approved" {
                    gate = .confirmAccount(base: base, email: answer.email ?? "", secret: secret)
                    return
                }
                if answer.status == "refused" {
                    gate = .welcome
                    error = "The other screen said no, or it took too long."
                    return
                }
            } catch ApiError.noAnswer {
                continue
            } catch {
                if Task.isCancelled { return }
                gate = .welcome
                if case let .refused(text)? = error as? ApiError { self.error = text }
                return
            }
        }
    }
}

@MainActor
final class Browser: NSObject, ASWebAuthenticationPresentationContextProviding {
    static let shared = Browser()
    private var session: ASWebAuthenticationSession?
    private var turn = 0
    private var waiting: CheckedContinuation<URL?, Never>?

    func signIn(_ url: URL) async -> URL? {
        finish(nil)
        return await withCheckedContinuation { done in
            waiting = done
            turn += 1
            let mine = turn
            let session = ASWebAuthenticationSession(url: url, callback: .customScheme(AppModel.scheme)) { [weak self] answer, _ in
                Task { @MainActor in
                    if self?.turn == mine { self?.finish(answer) }
                }
            }
            session.presentationContextProvider = self
            self.session = session
            if !session.start() { finish(nil) }
        }
    }

    private func finish(_ answer: URL?) {
        waiting?.resume(returning: answer)
        waiting = nil
        session = nil
    }

    func presentationAnchor(for _: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? ASPresentationAnchor()
    }
}
