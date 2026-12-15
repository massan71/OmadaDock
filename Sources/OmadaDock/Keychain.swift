import Foundation
import Security

/// Salva i segreti (client secret Omada, API key RedPill) nel Portachiavi di macOS.
enum Keychain {
    static let service = "OmadaDock"
    static let legacyService = "OmadaPill"   // nome precedente dell'app

    /// Legge dal servizio attuale; se vuoto, recupera dal vecchio nome e lo copia nel nuovo.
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
        // Le password possono contenere spazi voluti: le salvo così come sono.
        let value = account == "omadaPassword" ? value : value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return }
        var add = q
        add[kSecValueData as String] = Data(value.utf8)
        SecItemAdd(add as CFDictionary, nil)
    }
}
