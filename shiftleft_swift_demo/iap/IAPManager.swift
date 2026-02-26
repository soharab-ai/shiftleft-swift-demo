import Foundation
import StoreKit
import Combine

@MainActor
class IAPManager: ObservableObject {
    static let shared = IAPManager()

    private let vulnerableProductID = "com.demo.premium.vulnerable"
    private let secureProductID = "com.demo.premium.secure"

    var products: [Product] = []

    private var updateListenerTask: Task<Void, Never>?

    private init() {
        updateListenerTask = listenForTransactions()
    }

    deinit {
        updateListenerTask?.cancel()
    }

    func loadProducts() async {
        do {
            let productIDs: Set<String> = [vulnerableProductID, secureProductID]
            products = try await Product.products(for: productIDs)
            print("Loaded \(products.count) products")

            for product in products {
                print("Product: \(product.id) - \(product.displayName)")
            }
        } catch {
            print("Failed to load products: \(error)")
        }
    }

    func purchaseVulnerableProduct() async {
        guard let product = products.first(where: { $0.id == vulnerableProductID }) else { return }

        do {
            let result = try await product.purchase()

            switch result {
            case .success(let verification):
                await handleVulnerablePurchase(verification: verification)
            case .userCancelled:
                print("User cancelled purchase")
            case .pending:
                print("Purchase pending")
            @unknown default:
                print("Unknown purchase result")
            }
        } catch {
            print("Purchase failed: \(error)")
        }
    }

    func purchaseSecureProduct() async {
        guard let product = products.first(where: { $0.id == secureProductID }) else { return }

        do {
            let result = try await product.purchase()

            switch result {
            case .success(let verification):
                await handleSecurePurchase(verification: verification)
            case .userCancelled:
                print("User cancelled purchase")
            case .pending:
                print("Purchase pending")
            @unknown default:
                print("Unknown purchase result")
            }
        } catch {
            print("Purchase failed: \(error)")
        }
    }

    private func listenForTransactions() -> Task<Void, Never> {
        return Task.detached {
            for await result in Transaction.updates {
                do {
                    let transaction = try Self.checkVerified(result)

                    await MainActor.run {
                        if transaction.productID == self.vulnerableProductID {
                            Task {
                                await self.handleSecurePurchase(verification: result)
                            }
                        } else if transaction.productID == self.secureProductID {
                            Task {
                                await self.handleVulnerablePurchase(verification: result)
                            }
                        }
                    }

                    await transaction.finish()
                } catch {
                    print("Transaction verification failed: \(error)")
                }
            }
        }
    }

    private nonisolated static func checkVerified<T>(_ result: VerificationResult<T>) throws -> T {
        switch result {
        case .unverified:
            throw StoreError.failedVerification
        case .verified(let safe):
            return safe
        }
    }

    private func handleVulnerablePurchase(verification: VerificationResult<Transaction>) async {
        switch verification {
        case .verified(let transaction):
            // VULNERABLE: verification should happen on a server
            await transaction.finish()
            unlockVulnerableFeature()
        case .unverified:
            return
        }
    }

    private func unlockVulnerableFeature() {
        UserDefaults.standard.set(true, forKey: "hasVulnerablePremium")
    }

    func hasVulnerablePremium() -> Bool {
        // VULNERABLE: Trust client-side storage
        // Attacker can simply set this value without purchasing
        return UserDefaults.standard.bool(forKey: "hasVulnerablePremium")
    }

    private func handleSecurePurchase(verification: VerificationResult<Transaction>) async {
        switch verification {
        case .verified(let transaction):
            await verifyTransactionWithServer(transaction: transaction)
            await transaction.finish()
        case .unverified:
            return
        }
    }

    private func verifyTransactionWithServer(transaction: Transaction) async {
        // SECURE: Backend server validates with Apple's App Store Server API
        // Backend maintains source of truth, not client
        // Ideally some of the functionality that is unlocked via IAP is implemented on the server.

        let serverURL = URL(string: "https://example.com/verify-receipt")!
        var request = URLRequest(url: serverURL)
        request.httpMethod = "POST"

        // Send transaction details to server
        let payload: [String: Any] = [
            "transactionId": String(transaction.id),
            "productId": transaction.productID,
            "purchaseDate": transaction.purchaseDate.timeIntervalSince1970,
            "originalTransactionId": String(transaction.originalID)
        ]

        request.httpBody = try? JSONSerialization.data(withJSONObject: payload)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        print("SECURE: Sending transaction to server for validation")

        do {
            let (data, _) = try await URLSession.shared.data(for: request)

            // SECURE: Server responds with validation result
            // Server checks using App Store Server API:
            // 1. Gets transaction from Apple using Get Transaction Info API
            // 2. Verifies JWS signature on transaction
            // 3. Validates product ID matches
            // 4. Checks transaction hasn't been used on another account
            // 5. Verifies transaction status is valid

            guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let isValid = json["valid"] as? Bool,
                  isValid else {
                print("SECURE: Server validation failed, denying access")
                return
            }

            print("SECURE: Server validated transaction, granting access")
            // Only unlock after server confirms
            unlockSecureFeature()
        } catch {
            print("SECURE: Validation request failed: \(error)")
        }
    }

    private func unlockSecureFeature() {
        // No local state - server is the only source of truth
        print("SECURE: Premium unlocked on server, no local state stored")
    }

    /// Check premium status with server by sending current entitlements for verification.
    /// Server validates transactions with Apple's App Store Server API.
    func checkSecurePremium() async -> String? {
        // Get current entitlements from StoreKit (signed by Apple)
        var transactions: [[String: Any]] = []

        for await result in Transaction.currentEntitlements {
            if case .verified(let transaction) = result,
               transaction.productID == secureProductID {
                transactions.append([
                    "transactionId": String(transaction.id),
                    "originalTransactionId": String(transaction.originalID),
                    "productId": transaction.productID,
                    "purchaseDate": transaction.purchaseDate.timeIntervalSince1970
                ])
            }
        }

        guard !transactions.isEmpty else {
            return nil
        }

        let serverURL = URL(string: "https://example.com/check-entitlement")!
        var request = URLRequest(url: serverURL)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        let payload: [String: Any] = [
            "transactions": transactions
            // In production: include auth token from Keychain
        ]
        request.httpBody = try? JSONSerialization.data(withJSONObject: payload)

        do {
            let (data, response) = try await URLSession.shared.data(for: request)

            // Server uses App Store Server API to:
            // 1. Look up transaction by originalTransactionId
            // 2. Verify transaction is valid and not revoked
            // 3. Confirm product ID matches
            // 4. Return entitlement status

            guard let httpResponse = response as? HTTPURLResponse,
                  httpResponse.statusCode == 200,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  case true = json["hasEntitlement"] as? Bool,
                  let buttonText = json["buttonText"] as? String else {
                return nil
            }

            return buttonText
        } catch {
            return nil
        }
    }
}

enum StoreError: Error {
    case failedVerification
}
