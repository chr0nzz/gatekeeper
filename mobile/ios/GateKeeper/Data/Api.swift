import Foundation
import UIKit

enum ApiError: Error, Equatable {
    case signedOut, noAnswer, notGateKeeper, tooOld
    case refused(String)
}

private let wrong = "Something went wrong. Try again."

protocol GateApi: AnyObject, Sendable {
    func state() async throws -> PanelState
    func setName(_ name: String) async throws
    func fetchAvatar() async throws
    func ask(_ key: String) async throws
    func openLink(_ kind: String, _ id: String) async throws -> String?
    func changePassword(_ current: String, _ new: String, _ code: String) async throws
    func checkQr(_ token: String) async throws -> QrAsker
    func approveQr(_ token: String) async throws
    func beginTotp() async throws -> TotpSetup
    func confirmTotp(_ secret: String, _ code: String) async throws -> [String]
    func newCodes(_ code: String) async throws -> [String]
    func removeTotp(_ code: String) async throws
    func removePasskey(_ id: String) async throws
    func signOutDevice(_ id: String) async throws
    func signOutOthers() async throws
    func disconnect(_ id: String) async throws
    func logout() async throws
}

private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_: URLSession, task _: URLSessionTask, willPerformHTTPRedirection _: HTTPURLResponse, newRequest _: URLRequest) async -> URLRequest? { nil }
}

private let session: URLSession = {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 20
    config.httpShouldSetCookies = false
    config.httpCookieAcceptPolicy = .never
    return URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
}()

final class HttpApi: GateApi {
    private let base: String
    private let token: String?
    private let agent: String

    @MainActor
    init(_ base: String, token: String? = nil) {
        self.base = base
        self.token = token
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        agent = "GateKeeperApp/\(version) (\(UIDevice.current.model); iOS \(UIDevice.current.systemVersion))"
    }

    private func execute(_ method: String, _ path: String, _ body: [String: String]?) async throws -> (Int, Data) {
        guard let url = URL(string: base + path) else { throw ApiError.refused(wrong) }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue(agent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try? JSONEncoder().encode(body)
        }
        guard let (data, response) = try? await session.data(for: request), let http = response as? HTTPURLResponse else { throw ApiError.noAnswer }
        return (http.statusCode, data)
    }

    private func decode<T: Decodable>(_ data: Data) -> T? {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try? decoder.decode(T.self, from: data)
    }

    @discardableResult
    private func call(_ method: String, _ path: String, _ body: [String: String]? = nil) async throws -> Data {
        let (status, data) = try await execute(method, path, body)
        switch status {
        case 200: return data
        case 401: throw ApiError.signedOut
        case 502, 503, 504: throw ApiError.noAnswer
        default:
            let problem: ApiProblem? = decode(data)
            throw ApiError.refused(problem.map(\.error).flatMap { $0.isEmpty ? nil : $0 } ?? wrong)
        }
    }

    private func read<T: Decodable>(_ method: String, _ path: String, _ body: [String: String]? = nil) async throws -> T {
        guard let value: T = decode(try await call(method, path, body)) else { throw ApiError.refused(wrong) }
        return value
    }

    private func post(_ path: String, _ body: [String: String] = [:]) async throws {
        try await call("POST", "/app/api/\(path)", body)
    }

    private func delete(_ path: String, _ id: String) async throws {
        let safe = id.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-_"))) ?? ""
        try await call("DELETE", "/app/api/\(path)/\(safe)")
    }

    func info() async throws -> ServerInfo {
        let (status, data) = try await execute("GET", "/app/info", nil)
        if status == 200, let info: ServerInfo = decode(data), info.app == "gatekeeper" { return info }
        if (502 ... 504).contains(status) { throw ApiError.noAnswer }
        let (_, manifest) = try await execute("GET", "/manifest.json", nil)
        throw String(decoding: manifest, as: UTF8.self).contains("GateKeeper") ? ApiError.tooOld : ApiError.notGateKeeper
    }

    func redeem(_ code: String, _ verifier: String) async throws -> String {
        let answer: SignInAnswer = try await read("POST", "/app/api/token", ["code": code, "verifier": verifier])
        guard let token = answer.token, isToken(token) else { throw ApiError.refused(wrong) }
        return token
    }

    func claim(_ pairing: String) async throws -> PairClaim { try await read("POST", "/app/api/pair", ["token": pairing]) }
    func pollPairing(_ secret: String) async throws -> SignInAnswer { try await read("POST", "/app/api/pair/poll", ["secret": secret]) }

    func confirmPairing(_ secret: String) async throws -> String {
        let answer: SignInAnswer = try await read("POST", "/app/api/pair/poll", ["secret": secret, "answer": "yes"])
        guard let token = answer.token, isToken(token) else { throw ApiError.refused(wrong) }
        return token
    }

    func refusePairing(_ secret: String) async throws { try await call("POST", "/app/api/pair/poll", ["secret": secret, "answer": "no"]) }

    func state() async throws -> PanelState { try await read("GET", "/app/api/state") }
    func setName(_ name: String) async throws { try await post("name", ["name": name]) }
    func fetchAvatar() async throws { try await post("avatar") }
    func ask(_ key: String) async throws { try await post("ask", ["key": key]) }
    func openLink(_ kind: String, _ id: String) async throws -> String? {
        let link: OpenLink = try await read("POST", "/app/api/open", ["kind": kind, "id": id])
        return link.url
    }
    func changePassword(_ current: String, _ new: String, _ code: String) async throws {
        try await post("password", ["current": current, "new": new, "code": code])
    }
    func checkQr(_ token: String) async throws -> QrAsker { try await read("POST", "/app/api/qr", ["token": token]) }
    func approveQr(_ token: String) async throws { try await post("qr/approve", ["token": token]) }
    func beginTotp() async throws -> TotpSetup { try await read("POST", "/app/api/totp/begin", [:]) }
    func confirmTotp(_ secret: String, _ code: String) async throws -> [String] {
        let answer: Codes = try await read("POST", "/app/api/totp/confirm", ["secret": secret, "code": code])
        return answer.codes
    }
    func newCodes(_ code: String) async throws -> [String] {
        let answer: Codes = try await read("POST", "/app/api/totp/codes", ["code": code])
        return answer.codes
    }
    func removeTotp(_ code: String) async throws { try await post("totp/remove", ["code": code]) }
    func removePasskey(_ id: String) async throws { try await delete("passkeys", id) }
    func signOutDevice(_ id: String) async throws { try await delete("sessions", id) }
    func signOutOthers() async throws { try await post("sessions/others") }
    func disconnect(_ id: String) async throws { try await delete("accounts", id) }
    func logout() async throws { try await post("logout") }
}
