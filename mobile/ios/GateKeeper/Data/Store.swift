import Foundation
import Security

@MainActor
final class Store {
    private let defaults = UserDefaults.standard
    private let service = "dev.xyzlab.gatekeeper"

    init() {
        if !defaults.bool(forKey: "installed") {
            token = nil
            defaults.set(true, forKey: "installed")
        }
    }

    var base: String? {
        get { defaults.string(forKey: "base") }
        set { defaults.set(newValue, forKey: "base") }
    }
    var theme: String {
        get { defaults.string(forKey: "theme") ?? "auto" }
        set { defaults.set(newValue, forKey: "theme") }
    }
    var lock: Bool {
        get { defaults.bool(forKey: "lock") }
        set { defaults.set(newValue, forKey: "lock") }
    }
    var browser: Bool {
        get { defaults.bool(forKey: "browser") }
        set { defaults.set(newValue, forKey: "browser") }
    }

    private var query: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: "token"]
    }

    var token: String? {
        get {
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query.merging([kSecReturnData: true]) { $1 } as CFDictionary, &result)
            guard status == errSecSuccess, let data = result as? Data else { return nil }
            return String(data: data, encoding: .utf8)
        }
        set {
            SecItemDelete(query as CFDictionary)
            guard let newValue else { return }
            let item = query.merging([kSecValueData: Data(newValue.utf8), kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]) { $1 }
            SecItemAdd(item as CFDictionary, nil)
        }
    }
}
