import SwiftUI
import UIKit

@main
struct StepTogetherApp: App {
    @UIApplicationDelegateAdaptor(StepTogetherAppDelegate.self) var appDelegate

    var body: some Scene {
        WindowGroup {
            StepTogetherRootView()
                .ignoresSafeArea()
                .onOpenURL { url in
                    NotificationCenter.default.post(
                        name: .stepTogetherIncomingURL,
                        object: nil,
                        userInfo: ["url": url]
                    )
                }
        }
    }
}

extension Notification.Name {
    static let stepTogetherIncomingURL = Notification.Name("StepTogetherIncomingURL")
}

final class StepTogetherAppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        continue userActivity: NSUserActivity,
        restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void
    ) -> Bool {
        if userActivity.activityType == NSUserActivityTypeBrowsingWeb,
           let url = userActivity.webpageURL {
            NotificationCenter.default.post(
                name: .stepTogetherIncomingURL,
                object: nil,
                userInfo: ["url": url]
            )
            return true
        }
        return false
    }
}

struct StepTogetherRootView: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> StepTogetherWebViewController {
        StepTogetherWebViewController()
    }

    func updateUIViewController(_ uiViewController: StepTogetherWebViewController, context: Context) {}
}
