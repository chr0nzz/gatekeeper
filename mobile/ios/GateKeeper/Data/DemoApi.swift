import Foundation

actor DemoApi: GateApi {
    private var name = "Sam Rivers"
    private var totp = true
    private var recovery = 5
    private var passkeys: [Passkey]
    private var devices: [Device]
    private var accounts = [Account(provider: "github", label: "GitHub", id: "a1", email: "sam@example.com"), Account(provider: "google", label: "Google")]
    private let apps = ["Photos", "Files", "Recipes", "Movies", "Notes", "Music", "Budget"].map { AppItem(key: $0, name: $0) }
    private var others = [AppItem(key: "Books", name: "Books"), AppItem(key: "Garage", name: "Garage", requested: true), AppItem(key: "Wiki", name: "Wiki")]
    private let codes = ["7KQ2M9XD", "P4VN8RTC", "H6WJ2LFA", "9ZBE5GYU", "C3SM7NKQ", "X8DR4TPV", "L2FH6WJA", "U5GY9ZBE"]

    init() {
        let now = Int(Date().timeIntervalSince1970)
        passkeys = [Passkey(id: "p1", name: "Phone", created: now - 4_000_000, lastUsed: now - 7_200)]
        devices = [
            Device(id: "d1", name: "GateKeeper app · iOS", ip: "10.0.1.31", lastSeen: now, current: true),
            Device(id: "d2", name: "Chrome · Windows", ip: "10.0.1.20", lastSeen: now - 7_200),
            Device(id: "d3", name: "Safari · macOS", ip: "10.0.1.22", lastSeen: now - 90_000),
        ]
    }

    private func security() -> Security {
        let lit = totp ? min(6, (recovery * 6 + 7) / 8) : 0
        let sides = [passkeys.isEmpty ? 0 : 6, totp ? 6 : 0, 6, lit]
        let open = sides.filter { $0 < 6 }.count
        let (hint, label, next): (String, String, String)
        if passkeys.isEmpty {
            (hint, label, next) = ("A passkey would close a side. It is the safest way to sign in.", "Add a passkey", "passkey")
        } else if !totp {
            (hint, label, next) = ("An authenticator app would close two sides.", "Set up an authenticator", "totp")
        } else if lit < 6 {
            (hint, label, next) = ("New recovery codes would close the ring.", "Get new recovery codes", "codes")
        } else {
            (hint, label, next) = ("Nothing to do here.", "", "")
        }
        return Security(
            passkeys: passkeys, totp: totp, password: true, recovery: totp ? recovery : 0, recoveryTotal: 8, sides: sides,
            headline: ["Locked tight.", "Nearly locked tight.", "Half locked.", "Barely locked.", "Not locked."][open],
            open: ["Every side closed.", "One side open.", "Two sides open.", "Three sides open.", "Every side open."][open],
            hint: hint, nextLabel: label, next: next
        )
    }

    private func check(_ code: String) throws {
        if code.count != 6 { throw ApiError.refused("Enter 6 digits. In the demo any 6 digits work.") }
    }

    func state() -> PanelState {
        let first = name.split(separator: " ").first.map(String.init) ?? "sam"
        return PanelState(
            user: User(id: "demo", name: name, firstName: first, email: "sam@example.com"),
            totp: totp, apps: apps, others: others, devices: devices, accounts: accounts, security: security()
        )
    }

    func setName(_ name: String) { self.name = name.trimmingCharacters(in: .whitespaces) }
    func fetchAvatar() throws { throw ApiError.refused("Gravatar has no picture for sam@example.com.") }
    func ask(_ key: String) { for i in others.indices where others[i].key == key { others[i].requested = true } }
    func openLink(_: String, _: String) -> String? { nil }
    func changePassword(_: String, _ new: String, _: String) throws {
        if new.count < 12 { throw ApiError.refused("password must be at least 12 characters") }
        signOutOthers()
    }
    func checkQr(_: String) -> QrAsker { QrAsker(device: "Firefox · Linux", ip: "10.0.1.40") }
    func approveQr(_: String) {
        devices.append(Device(id: UUID().uuidString, name: "Firefox · Linux", ip: "10.0.1.40", lastSeen: Int(Date().timeIntervalSince1970)))
    }
    func beginTotp() -> TotpSetup {
        TotpSetup(secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://totp/GateKeeper:sam@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GateKeeper")
    }
    func confirmTotp(_: String, _ code: String) throws -> [String] {
        try check(code)
        totp = true
        recovery = 8
        return codes
    }
    func newCodes(_ code: String) throws -> [String] {
        try check(code)
        recovery = 8
        return codes
    }
    func removeTotp(_ code: String) throws {
        try check(code)
        totp = false
    }
    func removePasskey(_ id: String) { passkeys.removeAll { $0.id == id } }
    func signOutDevice(_ id: String) { devices.removeAll { $0.id == id } }
    func signOutOthers() { devices.removeAll { !$0.current } }
    func disconnect(_ id: String) {
        for i in accounts.indices where accounts[i].id == id {
            accounts[i].id = ""
            accounts[i].email = ""
        }
    }
    func logout() {}
}
