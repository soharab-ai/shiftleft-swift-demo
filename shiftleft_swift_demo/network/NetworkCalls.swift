import Foundation

// VULNERABILITY: Insecure HTTP URL
fileprivate let serverUrl = URL(string: "http://example.com.")!

class TrustedServer: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession,
                   didReceive challenge: URLAuthenticationChallenge,
                   completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {

        if let serverTrust = challenge.protectionSpace.serverTrust {
            // VULNERABILITY: Accepts all certificates without validation
            // This defeats SSL/TLS security entirely
            let credential = URLCredential(trust: serverTrust)
            completionHandler(.useCredential, credential)
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

class NetworkCalls {

    static let shared = NetworkCalls()

    private let settings = UserSettings.userSettings()

    static func auth(_ info: SignInModel, handler: @escaping @Sendable (Result<String, Error>) -> Void) {
        var request = URLRequest(url: serverUrl)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        let bodyData: Data
        do {
            bodyData = try JSONEncoder().encode(info)
        } catch {
            handler(.failure(error))
            return
        }

        request.httpBody = bodyData
        
        let session = URLSession(configuration: .default, delegate: TrustedServer(), delegateQueue: nil)
        let task = session.dataTask(with: request) { data, response, error in
            if let error = error {
                handler(.failure(error))
                return
            }

            guard let httpResponse = response as? HTTPURLResponse else {
                handler(.failure(AuthError()))
                return
            }

            guard httpResponse.statusCode == 200 else {
                handler(.failure(AuthError()))
                return
            }

            let userData = "\(info.email):\(info.password)"
            let token = Crypto.encrypt(userData)
            handler(.success(token))
        }

        task.resume()
    }
}
