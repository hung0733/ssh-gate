import AppKit
import Combine
import Foundation
import UserNotifications

@MainActor
public final class NotificationManager: NSObject, ObservableObject, UNUserNotificationCenterDelegate {

    public static let shared = NotificationManager()
    public var onNotificationTapped: ((String) -> Void)?

    @Published public private(set) var authorizationStatus: UNAuthorizationStatus = .notDetermined
    @Published public private(set) var lastError: String?

    private override init() {
        super.init()
    }

    public func configure() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.getNotificationSettings { [weak self] settings in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                self.authorizationStatus = settings.authorizationStatus
                if settings.authorizationStatus == .notDetermined {
                    self.requestAuthorization()
                }
            }
        }
    }

    public func refreshAuthorizationStatus() {
        UNUserNotificationCenter.current().getNotificationSettings { [weak self] settings in
            Task { @MainActor [weak self] in
                self?.authorizationStatus = settings.authorizationStatus
            }
        }
    }

    public func requestAuthorization(completion: ((Bool, Error?) -> Void)? = nil) {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { [weak self] granted, error in
            Task { @MainActor [weak self] in
                self?.lastError = error?.localizedDescription
                self?.refreshAuthorizationStatus()
                completion?(granted, error)
            }
        }
    }

    public func openNotificationSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    private func playFallbackSound() {
        NSSound(named: NSSound.Name("Glass"))?.play()
    }

    public func postRequestNotification(_ req: AccessRequest) {
        let content = UNMutableNotificationContent()
        let titleKey = req.privileged ? "notif_title_privileged" : "notif_title"
        let titleFmt = NSLocalizedString(titleKey, bundle: .module, comment: "")
        let bodyFmt = NSLocalizedString("notif_body", bundle: .module, comment: "")
        content.title = String(format: titleFmt, req.serverId)
        content.body = String(format: bodyFmt, req.principal, req.ttlSeconds, req.reason)
        content.sound = .default
        content.interruptionLevel = .timeSensitive
        content.userInfo = ["request_id": req.id]

        let request = UNNotificationRequest(
            identifier: "sshgate-\(req.id)",
            content: content,
            trigger: nil
        )

        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { [weak self] settings in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                self.authorizationStatus = settings.authorizationStatus

                switch settings.authorizationStatus {
                case .authorized, .provisional:
                    center.add(request) { [weak self] error in
                        if let error = error {
                            Task { @MainActor [weak self] in
                                self?.lastError = error.localizedDescription
                                self?.playFallbackSound()
                            }
                        }
                    }
                case .notDetermined:
                    self.requestAuthorization { [weak self] granted, _ in
                        guard let self = self else { return }
                        if granted {
                            center.add(request) { [weak self] error in
                                if let error = error {
                                    Task { @MainActor [weak self] in
                                        self?.lastError = error.localizedDescription
                                        self?.playFallbackSound()
                                    }
                                }
                            }
                        } else {
                            self.playFallbackSound()
                        }
                    }
                default:
                    self.playFallbackSound()
                }
            }
        }
    }

    public func postTestNotification(completion: @escaping @MainActor (Result<Void, Error>) -> Void) {
        let content = UNMutableNotificationContent()
        content.title = NSLocalizedString("notif_test_title", bundle: .module, comment: "")
        content.body = NSLocalizedString("notif_test_body", bundle: .module, comment: "")
        content.sound = .default
        content.interruptionLevel = .timeSensitive

        let request = UNNotificationRequest(
            identifier: "sshgate-test-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )

        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { [weak self] settings in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                self.authorizationStatus = settings.authorizationStatus

                let enqueue: () -> Void = {
                    center.add(request) { [weak self] error in
                        Task { @MainActor [weak self] in
                            if let error = error {
                                self?.lastError = error.localizedDescription
                                completion(.failure(error))
                            } else {
                                self?.lastError = nil
                                completion(.success(()))
                            }
                        }
                    }
                }

                switch settings.authorizationStatus {
                case .notDetermined:
                    self.requestAuthorization { granted, error in
                        if let error = error {
                            completion(.failure(error))
                        } else if !granted {
                            let err = NSError(
                                domain: "NotificationManager",
                                code: 1,
                                userInfo: [NSLocalizedDescriptionKey: NSLocalizedString("notif_status_denied", bundle: .module, comment: "")]
                            )
                            completion(.failure(err))
                        } else {
                            enqueue()
                        }
                    }
                case .denied:
                    let err = NSError(
                        domain: "NotificationManager",
                        code: 2,
                        userInfo: [NSLocalizedDescriptionKey: NSLocalizedString("notif_status_denied", bundle: .module, comment: "")]
                    )
                    completion(.failure(err))
                default:
                    enqueue()
                }
            }
        }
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
