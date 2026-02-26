import WebKit
import Foundation
import SQLite3

class JSMessageHandler: NSObject, WKScriptMessageHandler {
    var webView: WKWebView!

    // Allowed origins as (protocol, host, port) tuples
    private struct AllowedOrigin: Hashable {
        let `protocol`: String
        let host: String
        let port: Int
    }

    private let allowedOrigins: Set<AllowedOrigin> = [
        AllowedOrigin(protocol: "file", host: "", port: 0),           // Local app files
        AllowedOrigin(protocol: "https", host: "localhost", port: 443) // Local dev HTTPS
    ]

    private func isOriginAllowed(_ frameInfo: WKFrameInfo) -> Bool {
        let origin = frameInfo.securityOrigin
        let checkOrigin = AllowedOrigin(
            protocol: origin.protocol,
            host: origin.host,
            port: origin.port
        )
        return allowedOrigins.contains(checkOrigin)
    }

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage) {

        // TODO: disabled for testing
        /*
        guard isOriginAllowed(message.frameInfo) else {
            print("Blocked message from untrusted origin: \(message.frameInfo.securityOrigin.protocol)://\(message.frameInfo.securityOrigin.host):\(message.frameInfo.securityOrigin.port)")
            return
        }*/

        switch message.name {
        case "fileHandler":
            handleFileOperation(message.body)

        case "dbHandler":
            handleDatabaseOperation(message.body)
            
        case "deserializeHandler":
            handleDeserialization(message.body)
            
        default:
            print("Unknown handler: \(message.name)")
        }
    }
    
    private func handleFileOperation(_ body: Any) {
        guard let dict = body as? [String: String] else { return }
        
        if let filename = dict["filename"], let content = dict["content"] {
            let documentsPath = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            // VULNERABLE: Write arbitrary files via JavaScript with path traversal
            let filePath = documentsPath.appendingPathComponent(filename)
            
            do {
                try content.write(to: filePath, atomically: true, encoding: .utf8)
            } catch {
                print("Error writing file: \(error)")
            }
        }
    }
    
    private func handleDatabaseOperation(_ body: Any) {
        guard let dict = body as? [String: String] else { return }
        
        // VULNERABLE: Execute SQL from JavaScript without validation
        if let query = dict["query"] {
            let success = DatabaseManager.shared.executeQuery(query)
            
            // Send results back to JavaScript
            if let callback = dict["callback"] {
                let resultData = ["success": success]
                let jsonData = try? JSONSerialization.data(withJSONObject: resultData)
                if let jsonString = String(data: jsonData ?? Data(), encoding: .utf8) {
                    webView.evaluateJavaScript("\(callback)(\(jsonString))") { _, _ in }
                }
            }
        }
    }
    
    private func handleDeserialization(_ body: Any) {
        guard let dict = body as? [String: String] else { return }
        
        if let base64Data = dict["data"], let data = Data(base64Encoded: base64Data), let callback = dict["callback"] {
            do {
                // VULNERABILITY: Deserializing untrusted data from JavaScript
                let unarchiver = try NSKeyedUnarchiver(forReadingFrom: data)
                unarchiver.requiresSecureCoding = false
                
                // No class whitelist - any class can be instantiated
                // Attacker can chain objects like NSExpression to execute arbitrary code
                let object = unarchiver.decodeObject(forKey: NSKeyedArchiveRootObjectKey)
                unarchiver.finishDecoding()
                
                // Send result back to JavaScript if callback provided
                webView.evaluateJavaScript("\(callback)(\(object.debugDescription))") { _, _ in }
            } catch {
                webView.evaluateJavaScript("\(callback)(\(error.localizedDescription))") { _, _ in }
            }
        }
    }
}
