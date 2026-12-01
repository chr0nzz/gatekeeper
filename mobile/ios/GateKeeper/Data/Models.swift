import Foundation

struct ServerInfo: Decodable, Sendable {
    var app = ""
    var api = 0
    var url = ""
}

struct User: Decodable, Sendable, Equatable {
    var id = ""
    var name = ""
    var firstName = ""
    var email = ""
    var hasAvatar = false
}

struct AppItem: Decodable, Sendable, Identifiable {
    var key: String
    var name: String
    var icon = ""
    var requested = false
    var id: String { key }
}

struct Device: Decodable, Sendable, Identifiable {
    var id: String
    var name: String
    var ip = ""
    var lastSeen = 0
    var current = false
}

struct Passkey: Decodable, Sendable, Identifiable {
    var id: String
    var name: String
    var created = 0
    var lastUsed = 0
}

struct Account: Decodable, Sendable, Identifiable {
    var provider: String
    var label: String
    var id = ""
    var email = ""
    var last = false
}

struct Security: Decodable, Sendable {
    var passkeys: [Passkey] = []
    var totp = false
    var password = false
    var recovery = 0
    var recoveryTotal = 8
    var sides = [0, 0, 0, 0]
    var headline = ""
    var open = ""
    var hint = ""
    var nextLabel = ""
    var next = ""
}

struct PanelState: Sendable {
    var user = User()
    var mustChangePassword = false
    var passwordMinLength = 12
    var totp = false
    var apps: [AppItem] = []
    var others: [AppItem] = []
    var devices: [Device] = []
    var accounts: [Account] = []
    var security = Security()
}

extension PanelState: Decodable {
    enum Key: String, CodingKey {
        case user, mustChangePassword, passwordMinLength, totp, apps, others, devices, accounts, security
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        user = try c.decode(User.self, forKey: .user)
        mustChangePassword = try c.decode(Bool.self, forKey: .mustChangePassword)
        passwordMinLength = try c.decode(Int.self, forKey: .passwordMinLength)
        totp = try c.decodeIfPresent(Bool.self, forKey: .totp) ?? false
        apps = try c.decodeIfPresent([AppItem].self, forKey: .apps) ?? []
        others = try c.decodeIfPresent([AppItem].self, forKey: .others) ?? []
        devices = try c.decodeIfPresent([Device].self, forKey: .devices) ?? []
        accounts = try c.decodeIfPresent([Account].self, forKey: .accounts) ?? []
        security = try c.decodeIfPresent(Security.self, forKey: .security) ?? Security()
    }
}

struct PairClaim: Decodable, Sendable {
    var secret: String
    var number: String
}

struct SignInAnswer: Decodable, Sendable {
    var status: String
    var token: String?
    var email: String?
}

struct QrAsker: Decodable, Sendable {
    var device: String
    var ip: String
}

struct TotpSetup: Decodable, Sendable {
    var secret: String
    var uri: String
}

struct Codes: Decodable, Sendable {
    var codes: [String]
}

struct OpenLink: Decodable, Sendable {
    var url: String
}

struct ApiProblem: Decodable, Sendable {
    var error: String
}
