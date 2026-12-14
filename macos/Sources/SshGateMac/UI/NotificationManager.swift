import AppKit
import Foundation
import UserNotifications

@MainActor
public final class NotificationManager: NSObject, UNUserNotificationCenterDelegate {

    public static let shared = NotificationManager()
    public var onNotificationTapped: ((String) -> Void)?

    private override init() {
        super.init()
    }

    public func configure() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    public func postRequestNotification(_ req: AccessRequest) {
        let content = UNMutableNotificationContent()
        let titleKey = req.privileged ? "notif_title_privileged" : "notif_title"
        let titleFmt = NSLocalizedString(titleKey, bundle: .module, comment: "")
        let bodyFmt = NSLocalizedString("notif_body", bundle: .module, comment: "")
        content.title = String(format: titleFmt, req.serverId)
        content.body = String(format: bodyFmt, req.principal, req.ttlSeconds, req.reason)
        content.sound = .default
        content.userInfo = ["request_id": req.id]

        let request = UNNotificationRequest(
            identifier: "sshgate-\(req.id)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)
    }

    public func removeNotification(for requestId: String) {
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["sshgate-\(requestId)"])
    }

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound, .list])
    }

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let reqId = response.notification.request.content.userInfo["request_id"] as? String ?? ""
        Task { @MainActor in
            NSApp.activate(ignoringOtherApps: true)
            self.onNotificationTapped?(reqId)
        }
        completionHandler()
    }
}
