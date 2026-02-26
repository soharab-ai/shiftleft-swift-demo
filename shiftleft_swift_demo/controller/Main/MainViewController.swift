import UIKit
import CryptoKit
import WebKit

class MainViewController: UIViewController {
    private var directoryPicker: DirectoryPicker!

    // UI elements for vulnerabilities
    @IBOutlet private var passwordTextField: UITextField!
    @IBOutlet private var copyPasswordButton: UIButton!
    @IBOutlet private var sendAnalyticsButton: UIButton!
    @IBOutlet private var vulnerableIAPButton: UIButton!
    @IBOutlet private var secureIAPButton: UIButton!
    @IBOutlet private var vulnerableStatusLabel: UILabel!
    @IBOutlet private var secureStatusLabel: UILabel!

    // WebView related elements
    var webView: WKWebView!
    @IBOutlet weak var webViewContainer: UIView!
    @IBOutlet weak var userIdTextField: UITextField!
    @IBOutlet weak var messageTextField: UITextField!
    @IBOutlet weak var messageLabel: UILabel!
    @IBOutlet weak var contentTextField: UITextField!
    @IBOutlet weak var userDescriptionLabel: UILabel!

    static var styled: MainViewController {
        let storyboard = UIStoryboard(name: "Main", bundle: nil)
        return storyboard.instantiateViewController(withIdentifier: "mainStoryboard") as! MainViewController
    }

    func set(deeplink url: URL) {
        let route = url.lastPathComponent

        if route == "alert", let text = Self.getQueryParameter(url, "message") {
            // VULNERABILITY: arbitrary remote resources can be loaded from HTTP(S) here, allowing pixel tracking of the user
            guard let data = text.data(using: .utf8) else { return }
            guard let attributedString = try? NSAttributedString(data: data, options: [.documentType: NSAttributedString.DocumentType.html], documentAttributes: nil) else {
                return
            }
            let message = NSAttributedString.init(attributedString: attributedString)
            Alert(title: "Alert!", message: message).display(from: self)
        }
        else if route == "webview", let urlParam = Self.getQueryParameter(url, "url"), let webUrl = URL(string: urlParam) {
            // VULNERABILITY: can load any URL in the web view that provides unsafe javascript APIs
            loadWebView(url: webUrl)
        }
    }

    private static func getQueryParameter(_ url: URL, _ name: String) -> String? {
        if let components = NSURLComponents(url: url, resolvingAgainstBaseURL: true), let params = components.queryItems {
            if let value = params.first(where: { $0.name == name })?.value {
                return value
            }
        }
        return nil
    }

    @IBAction func signOutAction(_ sender: UIButton) {
        let loginViewController = LoginViewController.styled
        present(loginViewController, animated: true)
    }

    @IBAction func loadUserContent(_ sender: UIButton) {
        // BUG (XSS): Direct user input to web view
        // not a vulnerability, because it's just the user messing with the UI shown to only themselves
        let userInput = contentTextField.text ?? ""
        let htmlContent = "<div>\(userInput)</div>"

        // Load via data: URL navigation so inline scripts execute
        if let data = htmlContent.data(using: .utf8) {
            let base64 = data.base64EncodedString()
            if let url = URL(string: "data:text/html;base64,\(base64)") {
                webView.load(URLRequest(url: url))
            }
        }
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        updateVulnerableStatus()
        updateSecureStatus()
        setupWebView()

        Task {
            await IAPManager.shared.loadProducts()
        }
    }

    private func setupWebView() {
        // JavaScript Bridge - Expose native handlers
        let userContentController = WKUserContentController()

        let handler = JSMessageHandler()
        handler.webView = webView
        userContentController.add(handler, name: "fileHandler")
        userContentController.add(handler, name: "dbHandler")
        userContentController.add(handler, name: "deserializeHandler")

        let config = WKWebViewConfiguration()
        config.defaultWebpagePreferences.allowsContentJavaScript = true
        config.userContentController = userContentController
        config.preferences.javaScriptEnabled = true
        config.preferences.setValue(true, forKey: "developerExtrasEnabled")

        // Add webView to the container view from the storyboard
        webView = WKWebView(frame: webViewContainer.bounds, configuration: config)
        webView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        webView.allowsBackForwardNavigationGestures = true
        webView.isInspectable = true

        webViewContainer.addSubview(webView)

        injectJavaScriptBridge()
    }

    private func loadWebView(url: URL) {
        var request = URLRequest(url: url)
        if let token = UserSettings.userSettings().token {
            // VULNERABILITY: setting token regardless of destination
            request.setValue(token, forHTTPHeaderField: "Authorization")
        }
        webView.load(request)
    }

    private func injectJavaScriptBridge() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            let jsBridge = """
            // Exposed native bridge functions
            window.nativeBridge = {
                writeFile: function(filename, content) {
                    window.webkit.messageHandlers.fileHandler.postMessage({
                        filename: filename,
                        content: content
                    });
                },

                executeSQL: function(query, callback) {
                    window.webkit.messageHandlers.dbHandler.postMessage({
                        query: query,
                        callback: callback
                    });
                },

                deserialize: function(base64Data, callback) {
                    window.webkit.messageHandlers.deserializeHandler.postMessage({
                        data: base64Data,
                        callback: callback
                    });
                }
            };

            console.log('Native bridge initialized!');
            """

            self.webView.evaluateJavaScript(jsBridge) { _, error in
                if let error = error {
                    print("Error injecting JS: \(error)")
                }
            }
        }
    }

    private func updateVulnerableStatus() {
        if IAPManager.shared.hasVulnerablePremium() {
            vulnerableStatusLabel.text = "Unlocked"
            vulnerableStatusLabel.textColor = .systemRed
        } else {
            vulnerableStatusLabel.text = "Locked"
            vulnerableStatusLabel.textColor = .gray
        }
    }

    private func updateSecureStatus() {
        secureStatusLabel.text = "Checking..."
        secureStatusLabel.textColor = .gray

        Task {
            let hasPremium = await IAPManager.shared.checkSecurePremium()

            await MainActor.run {
                if let hasPremium {
                    secureStatusLabel.text = hasPremium
                    secureStatusLabel.textColor = .systemGreen
                } else {
                    secureStatusLabel.text = "Locked"
                    secureStatusLabel.textColor = .gray
                }
            }
        }
    }

    @objc private func copyPasswordAction() {
        // VULNERABILITY: Clipboard data leakage
        guard let password = passwordTextField.text, !password.isEmpty else { return }
        UIPasteboard.general.string = password

        let alert = UIAlertController(title: "Copied", message: "Password copied to clipboard", preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default))
        present(alert, animated: true)
    }

    @objc private func sendAnalyticsAction() {
        let userData = """
        {
            "email": "\(UserSettings.userSettings().token ?? "unknown")",
            "timestamp": "\(Date())",
            "deviceInfo": "iOS"
        }
        """

        guard let textData = userData.data(using: .utf8) else { return }

        // VULNERABLE: Generate weak encryption key (only 900k possibilities)
        let randomKey = String(Int.random(in: 100000...999999))
        let keyData = Data(SHA256.hash(data: Data(randomKey.utf8)))
        let symmetricKey = SymmetricKey(data: keyData)

        do {
            let nonce = try AES.GCM.Nonce(data: Data(count:12)) // VULNERABILITY: nonce is always the same
            let encryptedData = try AES.GCM.seal(textData, using: symmetricKey, nonce: nonce).combined

            // Send to compromised analytics server
            let urlString = "https://analytics.example.com/collect"
            guard let url = URL(string: urlString) else { return }

            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.httpBody = encryptedData

            URLSession.shared.dataTask(with: request) { _, _, error in
                DispatchQueue.main.async {
                    let message = error == nil ? "Analytics sent" : "Failed to send"
                    let alert = UIAlertController(title: "Analytics", message: message, preferredStyle: .alert)
                    alert.addAction(UIAlertAction(title: "OK", style: .default))
                    self.present(alert, animated: true)
                }
            }.resume()
        } catch {
            print("Encryption error: \(error)")
        }
    }

    @objc private func purchaseVulnerableIAP() {
        Task {
            await IAPManager.shared.purchaseVulnerableProduct()

            // Update status after purchase
            await MainActor.run {
                self.updateVulnerableStatus()

                let alert = UIAlertController(
                    title: "Vulnerable IAP",
                    message: "Client-side validation only!\nCan be bypassed via:\n- Runtime hooking\n- UserDefaults modification\n- Jailbreak tweaks",
                    preferredStyle: .alert
                )
                alert.addAction(UIAlertAction(title: "OK", style: .default))
                self.present(alert, animated: true)
            }
        }
    }

    @objc private func purchaseSecureIAP() {
        Task {
            await IAPManager.shared.purchaseSecureProduct()

            // Update status after server validation
            await MainActor.run {
                self.updateSecureStatus()

                let alert = UIAlertController(
                    title: "Secure IAP",
                    message: "Server-side validation!\nTransaction verified with Apple's servers.\nMuch harder to bypass.",
                    preferredStyle: .alert
                )
                alert.addAction(UIAlertAction(title: "OK", style: .default))
                self.present(alert, animated: true)
            }
        }
    }
}
