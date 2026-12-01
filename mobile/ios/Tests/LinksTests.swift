@testable import GateKeeper
import Foundation
import Testing

@Suite struct LinksTests {
    @Test func addresses() {
        for text in ["auth.example.com", " AUTH.example.com ", "https://auth.example.com/login?x=1", "https://auth.example.com:443"] {
            #expect(normaliseAddress(text) == "https://auth.example.com")
        }
        #expect(normaliseAddress("auth.example.com:8443") == "https://auth.example.com:8443")
        for text in ["", "http://auth.example.com", "two words", "https://", "javascript:alert(1)", "https://user:pass@auth.example.com", "auth.example.com:0", "auth.example.com:99999", "https://good.com%40evil.com", "https://a%5Bb"] {
            #expect(normaliseAddress(text) == nil, "\(text)")
        }
    }

    @Test func codes() {
        #expect(readCode("https://auth.example.com/app/pair#abc") == .pair(base: "https://auth.example.com", token: "abc"))
        #expect(readCode("https://auth.example.com/login/qr/approve?token=t-1") == .approve(base: "https://auth.example.com", token: "t-1"))
        for text in ["http://auth.example.com/app/pair#abc", "https://auth.example.com/app/pair", "https://auth.example.com/app/pair#", "https://auth.example.com/other#abc", "hello", "WIFI:S:x;;", "https://auth.example.com/login/qr/approve?token="] {
            #expect(readCode(text) == .unknown, "\(text)")
        }
    }

    @Test func challenge() {
        #expect(challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        #expect(randomText().count == 43)
        #expect(randomText() != randomText())
    }

    @Test func sameColoursAsTheWeb() {
        #expect(hueOf("Photos") == 0)
        #expect(hueOf("Grafana") == 165)
    }

    @Test func tokensAndLinks() {
        #expect(isToken(randomText()))
        for bad in ["", "short", String(repeating: "a", count: 20) + "\n", String(repeating: "é", count: 20)] { #expect(!isToken(bad)) }
        #expect(isOtpLink("otpauth://totp/GateKeeper:a?secret=X"))
        for bad in ["https://evil.com", "tel:1", "otpauth://hotp/x", ""] { #expect(!isOtpLink(bad)) }
    }

    @Test func times() {
        #expect(timeAgo(1000, now: 1100) == "just now")
        #expect(timeAgo(1000, now: 1300) == "5m ago")
        #expect(timeAgo(0, now: 7300) == "2h ago")
        #expect(timeAgo(0, now: 172_800) == "2d ago")
    }

    @Test func stateFromTheServer() throws {
        let json = #"{"user":{"id":"u","name":"","first_name":"a","email":"a@example.com","has_avatar":false},"must_change_password":false,"password_min_length":12,"totp":true,"apps":[{"key":"k","name":"n","icon":"/app-icon/k?v=1","requested":false}],"others":[],"devices":[{"id":"d","name":"x","ip":"1","last_seen":5,"current":true}],"accounts":[],"security":{"passkeys":[{"id":"p","name":"n","created":1,"last_used":0}],"totp":true,"password":true,"recovery":8,"recovery_total":8,"sides":[6,6,6,6],"headline":"h","open":"o","hint":"i","next_label":"","next":""}}"#
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let state = try decoder.decode(PanelState.self, from: Data(json.utf8))
        #expect(state.devices[0].lastSeen == 5 && state.security.recoveryTotal == 8 && state.apps[0].icon == "/app-icon/k?v=1")
        let forced = try decoder.decode(PanelState.self, from: Data(#"{"user":{"id":"u","name":"","first_name":"a","email":"e","has_avatar":false},"must_change_password":true,"password_min_length":8,"totp":false}"#.utf8))
        #expect(forced.mustChangePassword && forced.apps.isEmpty)
    }
}
