import Foundation
import Security

/// Stores secrets (Omada password or client secret, Ollama API key) in the macOS Keychain.
enum Keychain {
    static let service = "OmadaDock"
    static let legacyService = "OmadaPill"   // the app's previous name

    /// Reads from the current service; if empty, recovers the item saved under the old name and copies it over.
    static func get(_ account: String) -> String {
        let v = read(account, service: service)
        if !v.isEmpty { return v }
        let old = read(account, service: legacyService)
        if !old.isEmpty { set(old, for: account) }
        return old
    }

    private static func read(_ account: String, service: String) -> String {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account,
                                kSecReturnData as String: true]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return "" }
        let v = String(decoding: d, as: UTF8.self)
        return account == "omadaPassword" ? v : v.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func set(_ value: String, for account: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
        // Passwords may contain intentional spaces: store them as they are.
        let value = account == "omadaPassword" ? value : value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return }
        var add = q
        add[kSecValueData as String] = Data(value.utf8)
        SecItemAdd(add as CFDictionary, nil)
    }
}
