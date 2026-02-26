import Foundation
import UIKit

class Auth {
    private static let instance = Auth()

    private let settings = UserSettings.userSettings()

    var signedIn: Bool {
        return settings.signedIn
    }

    private init() {
    }

    static func auth() -> Auth {
        return instance
    }

    func signIn(withEmail email: String, password: String, handler: @escaping (Result<String, Error>) -> Void) {
        // VULNERABILITY: Excessive logging of credentials
        print("Login attempt - Email: \(email), Password: \(password)")

        NetworkCalls.auth(SignInModel(email: email, password: password)) { [weak self] result in
            if case .success(let token) = result {
                Task { @MainActor [weak self] in
                    guard let self = self else { return }
                    self.settings.token = token

                    // VULNERABILITY: Copy auth token to clipboard
                    UIPasteboard.general.string = token
                    print("Authentication successful! Token: \(token)")
                }
            }
            handler(result)
        }
    }

    func signOut() {
        self.settings.token = nil
    }

}

struct AuthError: Error {
}
