import CryptoKit
import Foundation

private func origin(_ c: URLComponents) -> String? {
    guard c.scheme?.lowercased() == "https", c.user == nil, c.password == nil, let host = c.encodedHost?.lowercased(),
          host.wholeMatch(of: /[a-z0-9._-]+|\[[0-9a-f:.]+\]/) != nil else { return nil }
    guard let port = c.port, port != 443 else { return "https://\(host)" }
    guard (1 ... 65535).contains(port) else { return nil }
    return "https://\(host):\(port)"
}

func normaliseAddress(_ input: String) -> String? {
    let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !text.isEmpty, !text.contains(where: \.isWhitespace) else { return nil }
    guard let parts = URLComponents(string: text.contains("://") ? text : "https://\(text)") else { return nil }
    return origin(parts)
}

func isOtpLink(_ link: String) -> Bool { link.hasPrefix("otpauth://totp/") && link.count <= 600 }

func isToken(_ text: String) -> Bool { text.wholeMatch(of: /[A-Za-z0-9_-]{16,256}/) != nil }

func hostOf(_ base: String) -> String {
    base.hasPrefix("https://") ? String(base.dropFirst(8)) : base
}

enum Scanned: Equatable {
    case pair(base: String, token: String)
    case approve(base: String, token: String)
    case unknown
}

func readCode(_ text: String) -> Scanned {
    guard let c = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)), let base = origin(c) else { return .unknown }
    switch c.path {
    case "/app/pair":
        if let token = c.fragment, !token.isEmpty { return .pair(base: base, token: token) }
    case "/login/qr/approve":
        if let token = c.queryItems?.first(where: { $0.name == "token" })?.value, !token.isEmpty { return .approve(base: base, token: token) }
    default:
        break
    }
    return .unknown
}

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

func randomText(_ count: Int = 32) -> String {
    var generator = SystemRandomNumberGenerator()
    return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }).base64URL
}

func challengeOf(_ verifier: String) -> String {
    Data(SHA256.hash(data: Data(verifier.utf8))).base64URL
}

func hueOf(_ name: String) -> Int {
    var hash: UInt32 = 0x811c_9dc5
    for byte in name.utf8 { hash = (hash ^ UInt32(byte)) &* 16_777_619 }
    return Int(hash % 24) * 15
}

func timeAgo(_ unix: Int, now: Int = Int(Date().timeIntervalSince1970)) -> String {
    let s = now - unix
    switch s {
    case ..<120: return "just now"
    case ..<3600: return "\(s / 60)m ago"
    case ..<86400: return "\(s / 3600)h ago"
    default: return "\((s + 43200) / 86400)d ago"
    }
}
