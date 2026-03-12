import Foundation
import Security

// SECURITY: HTTP URLs prohibited - static analysis should flag any "http://" strings
// All network communication must use HTTPS with certificate pinning
// SECURITY REQUIREMENT: Ensure Info.plist contains strict ATS configuration:
// - NSAllowsArbitraryLoads must be set to NO (or omitted entirely)
// - NSAllowsLocalNetworking should only be YES for development builds
// - All network calls must use TLS 1.2 or higher
// This provides system-level enforcement preventing HTTP connections

// FIXED: Using centralized secure URL factory to guarantee HTTPS
fileprivate let serverUrl = try! NetworkCalls.createSecureURL(host: "example.com")

class NetworkCalls: NSObject, URLSessionDelegate {

    // Add this singleton instance
    static let shared = NetworkCalls()

    private let settings = UserSettings.userSettings()

    // FIXED: Renamed to secureSession and configured with strict TLS requirements
    private lazy var secureSession: URLSession = {
        let config = URLSessionConfiguration.default
        // FIXED: Enforce TLS 1.2 minimum for secure communication
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        // FIXED: Disable cookies to prevent cookie-based attacks
        config.httpShouldSetCookies = false
        // FIXED: Set timeout to prevent hanging connections
        config.timeoutIntervalForRequest = 30
        // FIXED: Improve connection handling
        config.waitsForConnectivity = true
        return URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }()

    private override init() { }
    
    // FIXED: Centralized secure URL factory to prevent HTTP URL creation
    private static func createSecureURL(host: String, path: String = "", queryItems: [URLQueryItem]? = nil) throws -> URL {
        var components = URLComponents()
        // FIXED: Hardcoded HTTPS only - impossible to create HTTP URLs
        components.scheme = "https"
        components.host = host
        components.path = path.hasPrefix("/") ? path : "/\(path)"
        components.queryItems = queryItems
        
        guard let url = components.url else {
            throw NetworkError.invalidURL
        }
        
        return url
    }
    
    // FIXED: Enhanced auth method with HTTPS validation
    static func auth(_ info: SignInModel, handler: @escaping (Result<String, Error>) -> Void) {
        // FIXED: serverUrl is now guaranteed to be HTTPS via createSecureURL factory
        var request = URLRequest(url: serverUrl)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        do {
            let bodyData = try JSONEncoder().encode(info)
            request.httpBody = bodyData
        } catch {
            handler(.failure(error))
            return
        }
        
        let task = URLSession.shared.dataTask(with: request) { data, response, error in
            // Network-level error
            if let error = error {
                handler(.failure(error))
                return
            }
            
            // HTTP-level check
            guard let httpResponse = response as? HTTPURLResponse else {
                handler(.failure(AuthError()))
                return
            }
            
            guard httpResponse.statusCode == 200 else {
                handler(.failure(AuthError()))
                return
            }
            
            // Same "token" logic as before
            let userData = "\(info.email):\(info.password)"
            let token = Crypto.encrypt(userData)
            handler(.success(token))
        }
        
        task.resume()
    }
    
    func signIn(withEmail email: String,
                password: String,
                completion: @escaping (Result<Void, Error>) -> Void) {
        // TODO: Replace this with real network logic
        DispatchQueue.global().asyncAfter(deadline: .now() + 1) {
            // Example: always fail
            // completion(.failure(LoginError.invalidCredentials))

            // Or succeed:
            completion(.success(()))
        }
    }

    // FIXED: Implemented proper certificate pinning validation
    func urlSession(_ session: URLSession,
                   didReceive challenge: URLAuthenticationChallenge,
                   completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {

        // FIXED: Only handle server trust authentication
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        
        // FIXED: Load and validate against pinned certificates
        let pinnedCertificates = loadPinnedCertificates()
        
        // FIXED: Perform certificate validation
        if validateServerTrust(serverTrust, againstPinnedCertificates: pinnedCertificates, forHost: challenge.protectionSpace.host) {
            let credential = URLCredential(trust: serverTrust)
            completionHandler(.useCredential, credential)
        } else {
            // FIXED: Reject untrusted certificates
            print("Certificate validation failed for: \(challenge.protectionSpace.host)")
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    // FIXED: Renamed and secured API call method using URL factory pattern
    func makeSecureAPICall(endpoint: String, completion: @escaping (Data?) -> Void) {
        // FIXED: Use createSecureURL factory to guarantee HTTPS
        guard let url = try? NetworkCalls.createSecureURL(host: "api.example.com", path: endpoint) else {
            completion(nil)
            return
        }

        var request = URLRequest(url: url)
        request.setValue(settings.token, forHTTPHeaderField: "Authorization")

        // FIXED: Using secure session with certificate pinning
        secureSession.dataTask(with: request) { data, response, error in
            if let error = error {
                print("Network error: \(error.localizedDescription)")
                completion(nil)
                return
            }
    // FIXED: Helper method to load pinned certificates from bundle
    private func loadPinnedCertificates() -> [SecCertificate] {
        var certificates: [SecCertificate] = []
        
        // Load certificate files from bundle (example: certificate.cer)
        let certFileNames = ["certificate"] // Add your certificate file names here
        
        for certFileName in certFileNames {
            if let certPath = Bundle.main.path(forResource: certFileName, ofType: "cer"),
               let certData = try? Data(contentsOf: URL(fileURLWithPath: certPath)),
               let certificate = SecCertificateCreateWithData(nil, certData as CFData) {
                certificates.append(certificate)
            }
        }
        
    // FIXED: Helper method to validate server trust against pinned certificates
    private func validateServerTrust(_ serverTrust: SecTrust, 
                                    againstPinnedCertificates pinnedCertificates: [SecCertificate],
                                    forHost host: String) -> Bool {
        
        // If no pinned certificates, reject connection
        guard !pinnedCertificates.isEmpty else {
            print("No pinned certificates configured - rejecting connection")
            return false
        }
        
        // Set SSL policy for domain validation
        let policy = SecPolicyCreateSSL(true, host as CFString)
        SecTrustSetPolicies(serverTrust, policy)
        
        // Evaluate server trust
        var secResult = SecTrustResultType.invalid
        let status = SecTrustEvaluate(serverTrust, &secResult)
        
        guard status == errSecSuccess else {
            print("Trust evaluation failed with status: \(status)")
            return false
        }
        
        // Get server certificate chain
        let serverCertificateCount = SecTrustGetCertificateCount(serverTrust)
        
        // Check if any certificate in the chain matches our pinned certificates
        for i in 0..<serverCertificateCount {
            if let serverCertificate = SecTrustGetCertificateAtIndex(serverTrust, i) {
                for pinnedCertificate in pinnedCertificates {
                    if serverCertificate == pinnedCertificate {
                        return true
                    }
                }
            }
        }
        
        print("Certificate pinning validation failed - no matching certificates found")
        return false

// FIXED: Added NetworkError enum for security-related errors
enum NetworkError: Error {
    case insecureConnection
    case invalidURL
    case certificateValidationFailed
}
