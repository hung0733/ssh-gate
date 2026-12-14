import Foundation
import Security

public struct AppSettings: Equatable {
    public let brokerUrl: String
    public let approverToken: String
}

/// Persists Broker URL in UserDefaults and Approver Token in macOS Keychain.
public final class SettingsStore {

    public static let shared = SettingsStore()

    private let defaultsUrlKey = "sshgate_broker_url"
    private let defaultUrl = "https://sb.niord.app"
    private let keychainService = "com.sshgate.macos"
    private let keychainAccount = "approver_token"

    private init() {}

    public func load() -> AppSettings {
        let url = UserDefaults.standard.string(forKey: defaultsUrlKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedUrl = (url?.isEmpty == false) ? url! : defaultUrl
        let token = loadKeychainToken() ?? ""
        return AppSettings(brokerUrl: resolvedUrl, approverToken: token)
    }

    public func save(brokerUrl: String, approverToken: String) {
        let cleanUrl = brokerUrl
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        UserDefaults.standard.set(cleanUrl.isEmpty ? defaultUrl : cleanUrl, forKey: defaultsUrlKey)
        saveKeychainToken(approverToken.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private func loadKeychainToken() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private func saveKeychainToken(_ token: String) {
        let data = Data(token.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount
        ]
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(addQuery as CFDictionary, nil)
        }
    }
}
