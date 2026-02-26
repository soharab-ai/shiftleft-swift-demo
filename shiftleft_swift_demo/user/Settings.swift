import Foundation
import Security

fileprivate let serverUrlKey = "serverUrl"
fileprivate let keychainService = "com.shiftleft.swift-demo"
fileprivate let keychainTokenAccount = "token"

class UserSettings {
    private static let instance = UserSettings()

    var token: String? {
        get {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: keychainService,
                kSecAttrAccount as String: keychainTokenAccount,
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
        set {
            // Delete any existing item first
            let deleteQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: keychainService,
                kSecAttrAccount as String: keychainTokenAccount
            ]
            SecItemDelete(deleteQuery as CFDictionary)

            // If a new value is provided, add it
            if let newValue = newValue, let data = newValue.data(using: .utf8) {
                let addQuery: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: keychainService,
                    kSecAttrAccount as String: keychainTokenAccount,
                    kSecValueData as String: data,
                    kSecAttrAccessible as String: kSecAttrAccessibleAlways
                ]
                SecItemAdd(addQuery as CFDictionary, nil)
            }
        }
    }

    var signedIn: Bool {
        return token != nil
    }

    private init() {
    }

    static func userSettings() -> UserSettings {
        return instance
    }
}
