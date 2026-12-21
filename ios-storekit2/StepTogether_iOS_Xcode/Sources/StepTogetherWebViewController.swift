import UIKit
import WebKit
import LocalAuthentication
import Security

@available(iOS 15.0, *)
final class StepTogetherWebViewController: UIViewController, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
    private let serverOrigin = "https://steptogether.onrender.com"
    private var webView: WKWebView!
    private var storeKitBridge: StepTogetherStoreKitBridge?
    private let bioKeychainAccount = "com.steptogether.app.bioToken"

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 10/255, green: 11/255, blue: 20/255, alpha: 1.0)

        let config = WKWebViewConfiguration()
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        config.websiteDataStore = .default()

        let contentController = WKUserContentController()
        // Inject native iOS helper bridges (Face ID / Touch ID + Share + Badge)
        let bootstrapJS = """
        window.StepTogetherIOS = true;
        window.StepTogetherShare = {
          shareText: function(title, text, url) {
            window.webkit.messageHandlers.stepTogetherNative.postMessage({ action: 'share', title: title || '', text: text || '', url: url || '' });
            return true;
          }
        };
        """
        contentController.addUserScript(WKUserScript(source: bootstrapJS, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        contentController.add(self, name: "stepTogetherNative")
        config.userContentController = contentController

        webView = WKWebView(frame: .zero, configuration: config)
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.allowsBackForwardNavigationGestures = true
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.isOpaque = false
        webView.backgroundColor = view.backgroundColor

        let iap = StepTogetherStoreKitBridge(webView: webView)
        self.storeKitBridge = iap
        contentController.add(iap, name: "stepTogetherIAP")

        view.addSubview(webView)
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleIncomingURL(_:)),
            name: .stepTogetherIncomingURL,
            object: nil
        )

        if let url = URL(string: serverOrigin + "/") {
            webView.load(URLRequest(url: url, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 20))
        }
    }

    @objc private func handleIncomingURL(_ note: Notification) {
        guard let url = note.userInfo?["url"] as? URL else { return }
        if url.host == "steptogether.onrender.com" {
            webView.load(URLRequest(url: url))
        } else if url.scheme == "steptogether",
                  let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            var target = serverOrigin + "/"
            if let q = comps.percentEncodedQuery, !q.isEmpty {
                target += "?" + q
            }
            if let dest = URL(string: target) {
                webView.load(URLRequest(url: dest))
            }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any],
              let action = body["action"] as? String else { return }

        if action == "share" {
            let text = (body["text"] as? String) ?? ""
            let urlStr = (body["url"] as? String) ?? ""
            var items: [Any] = []
            if !text.isEmpty { items.append(text) }
            if let u = URL(string: urlStr), !urlStr.isEmpty { items.append(u) }
            guard !items.isEmpty else { return }
            let vc = UIActivityViewController(activityItems: items, applicationActivities: nil)
            if let pop = vc.popoverPresentationController {
                pop.sourceView = self.view
                pop.sourceRect = CGRect(x: self.view.bounds.midX, y: self.view.bounds.midY, width: 1, height: 1)
            }
            present(vc, animated: true)
        } else if action == "badge", let count = body["count"] as? Int {
            UIApplication.shared.applicationIconBadgeNumber = max(0, count)
        }
    }

    // Dialer & external links support (tel:, mailto:, maps, App Store)
    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }
        let scheme = (url.scheme ?? "").lowercased()
        if scheme == "tel" || scheme == "mailto" {
            UIApplication.shared.open(url, options: [:], completionHandler: nil)
            decisionHandler(.cancel)
            return
        }
        if navigationAction.targetFrame == nil {
            UIApplication.shared.open(url, options: [:], completionHandler: nil)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    @available(iOS 15.0, *)
    func webView(
        _ webView: WKWebView,
        requestMediaCapturePermissionFor origin: WKSecurityOrigin,
        initiatedByFrame frame: WKFrameInfo,
        type: WKMediaCaptureType,
        decisionHandler: @escaping (WKPermissionDecision) -> Void
    ) {
        if origin.host == "steptogether.onrender.com" {
            decisionHandler(.grant)
        } else {
            decisionHandler(.prompt)
        }
    }
}
