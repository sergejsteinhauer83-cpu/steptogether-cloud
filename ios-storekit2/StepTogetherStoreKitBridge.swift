import Foundation
import StoreKit
import WebKit

/// Official Apple StoreKit 2 Bridge for StepTogether iOS / iPadOS WebView Shell.
/// Register on WKUserContentController:
///   let iapBridge = StepTogetherStoreKitBridge(webView: webView)
///   webView.configuration.userContentController.add(iapBridge, name: "stepTogetherIAP")
@available(iOS 15.0, *)
final class StepTogetherStoreKitBridge: NSObject, WKScriptMessageHandler {
    private weak var webView: WKWebView?
    private var updatesTask: Task<Void, Never>?

    init(webView: WKWebView) {
        self.webView = webView
        super.init()
        startTransactionUpdatesListener()
    }

    deinit {
        updatesTask?.cancel()
    }

    private func startTransactionUpdatesListener() {
        updatesTask = Task.detached(priority: .background) { [weak self] in
            for await verificationResult in Transaction.updates {
                if case .verified(let tx) = verificationResult {
                    await tx.finish()
                    await self?.deliverResult([
                        "ok": true,
                        "platform": "apple",
                        "productId": tx.productID,
                        "transactionId": String(tx.id),
                        "originalTransactionId": String(tx.originalID),
                        "signedTransactionInfo": verificationResult.jwsRepresentation
                    ])
                }
            }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any],
              let action = body["action"] as? String else { return }
        let callbackId = (body["callbackId"] as? String) ?? ""

        if action == "purchase", let productId = body["productId"] as? String {
            Task { await purchaseProduct(productId: productId, callbackId: callbackId) }
        } else if action == "restore" {
            Task { await restoreActiveEntitlements(callbackId: callbackId) }
        }
    }

    private func purchaseProduct(productId: String, callbackId: String) async {
        do {
            let products = try await Product.products(for: [productId])
            guard let product = products.first else {
                await deliverResult(["ok": false, "callbackId": callbackId, "error": "product_not_found"])
                return
            }
            let result = try await product.purchase()
            switch result {
            case .success(let verification):
                switch verification {
                case .verified(let transaction):
                    await transaction.finish()
                    await deliverResult([
                        "ok": true,
                        "callbackId": callbackId,
                        "platform": "apple",
                        "productId": transaction.productID,
                        "transactionId": String(transaction.id),
                        "originalTransactionId": String(transaction.originalID),
                        "signedTransactionInfo": verification.jwsRepresentation
                    ])
                case .unverified(_, _):
                    await deliverResult(["ok": false, "callbackId": callbackId, "error": "unverified_jws"])
                }
            case .userCancelled:
                await deliverResult(["ok": false, "callbackId": callbackId, "error": "purchase_cancelled"])
            case .pending:
                await deliverResult(["ok": false, "callbackId": callbackId, "error": "purchase_pending"])
            @unknown default:
                await deliverResult(["ok": false, "callbackId": callbackId, "error": "unknown_purchase_state"])
            }
        } catch {
            await deliverResult(["ok": false, "callbackId": callbackId, "error": error.localizedDescription])
        }
    }

    private func restoreActiveEntitlements(callbackId: String) async {
        try? await AppStore.sync()
        var receipts: [[String: Any]] = []
        for await verification in Transaction.currentEntitlements {
            if case .verified(let tx) = verification {
                receipts.append([
                    "platform": "apple",
                    "productId": tx.productID,
                    "transactionId": String(tx.id),
                    "originalTransactionId": String(tx.originalID),
                    "signedTransactionInfo": verification.jwsRepresentation
                ])
            }
        }
        await deliverResult([
            "ok": true,
            "callbackId": callbackId,
            "receipts": receipts
        ])
    }

    @MainActor
    private func deliverResult(_ dict: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: []),
              let jsonStr = String(data: data, encoding: .utf8),
              let quotedData = try? JSONSerialization.data(withJSONObject: [jsonStr], options: []),
              let arrStr = String(data: quotedData, encoding: .utf8) else { return }
        let arg = String(arrStr.dropFirst().dropLast())
        let js = "window.__onNativeStorePurchaseResult && window.__onNativeStorePurchaseResult(\(arg))"
        webView?.evaluateJavaScript(js, completionHandler: nil)
    }
}
