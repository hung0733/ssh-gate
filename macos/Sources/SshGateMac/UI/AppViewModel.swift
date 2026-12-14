import AppKit
import Combine
import Foundation

@MainActor
public final class AppViewModel: ObservableObject {

    @Published public var connectionState: ConnectionState = .disconnected
    @Published public var pendingRequests: [AccessRequest] = []
    @Published public var highlightedRequestId: String?
    @Published public var caFingerprint: String = ""
    @Published public var isCaRegistered: Bool = false
    @Published public var statusBanner: String?
    @Published public var isBannerError: Bool = false
    @Published public var brokerUrl: String
    @Published public var approverToken: String

    private let brokerClient = BrokerClient()
    private let settingsStore = SettingsStore.shared

    public init() {
        let saved = settingsStore.load()
        self.brokerUrl = saved.brokerUrl
        self.approverToken = saved.approverToken

        brokerClient.onConnectionChange = { [weak self] state in
            guard let self = self else { return }
            self.connectionState = state
            if state == .connected {
                self.checkCaRegistration()
            }
        }
        brokerClient.onRequestsChange = { [weak self] list in
            self?.pendingRequests = list
        }
        brokerClient.onNewRequest = { req in
            NotificationManager.shared.postRequestNotification(req)
        }
        brokerClient.onError = { [weak self] msg in
            self?.showBanner(String(format: NSLocalizedString("msg_error", bundle: .module, comment: ""), msg), isError: true)
        }

        refreshCaInfo()
        if !saved.approverToken.isEmpty {
            brokerClient.connect(brokerUrl: saved.brokerUrl, approverToken: saved.approverToken)
        }
    }

    public func refreshCaInfo() {
        do {
            caFingerprint = try SecureEnclaveCaManager.shared.getCaFingerprintSha256()
        } catch {
            showBanner(error.localizedDescription, isError: true)
        }
    }

    public func saveSettings(url: String, token: String) {
        isCaRegistered = false
        settingsStore.save(brokerUrl: url, approverToken: token)
        let saved = settingsStore.load()
        brokerUrl = saved.brokerUrl
        approverToken = saved.approverToken
        brokerClient.connect(brokerUrl: saved.brokerUrl, approverToken: saved.approverToken, force: true)
    }

    public func reconnect(force: Bool = true) {
        brokerClient.connect(brokerUrl: brokerUrl, approverToken: approverToken, force: force)
    }

    public func sendTestNotification() {
        NotificationManager.shared.postTestNotification { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .success:
                self.showBanner(NSLocalizedString("notif_test_sent", bundle: .module, comment: ""), isError: false)
            case .failure(let error):
                self.showBanner(
                    String(format: NSLocalizedString("notif_error", bundle: .module, comment: ""), error.localizedDescription),
                    isError: true
                )
            }
        }
    }

    public func registerCa() {
        Task {
            do {
                let line = try SecureEnclaveCaManager.shared.getAuthorizedCaKeyLine()
                try await brokerClient.registerCa(label: "macos-secure-enclave", publicKeyLine: line)
                isCaRegistered = true
                showBanner(NSLocalizedString("ca_registered_msg", bundle: .module, comment: ""), isError: false)
            } catch {
                showBanner(String(format: NSLocalizedString("msg_error", bundle: .module, comment: ""), error.localizedDescription), isError: true)
            }
        }
    }

    public func copyCaKey() {
        do {
            let line = try SecureEnclaveCaManager.shared.getAuthorizedCaKeyLine()
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(line, forType: .string)
            showBanner(NSLocalizedString("ca_copied_msg", bundle: .module, comment: ""), isError: false)
        } catch {
            showBanner(error.localizedDescription, isError: true)
        }
    }

    public func approveRequest(_ req: AccessRequest) {
        let reasonKey = req.privileged ? "biometric_reason_privileged" : "biometric_reason"
        let reasonFmt = NSLocalizedString(reasonKey, bundle: .module, comment: "")
        let reason = String(format: reasonFmt, req.serverId)

        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let cert = try OpenSshCertSigner.signUserCertificate(
                    requestId: req.id,
                    subjectAuthorizedKey: req.publicKey,
                    serverIdFromUi: req.serverId,
                    privileged: req.privileged,
                    ttlSeconds: req.ttlSeconds,
                    biometricReason: reason
                )
                guard let self = self else { return }
                try await self.brokerClient.approveRequest(requestId: req.id, certificate: cert)
                await MainActor.run {
                    NotificationManager.shared.removeNotification(for: req.id)
                    self.showBanner(NSLocalizedString("msg_approved", bundle: .module, comment: ""), isError: false)
                }
            } catch {
                guard let self = self else { return }
                await MainActor.run {
                    self.showBanner(
                        String(format: NSLocalizedString("msg_error", bundle: .module, comment: ""), error.localizedDescription),
                        isError: true
                    )
                }
            }
        }
    }

    public func rejectRequest(_ req: AccessRequest) {
        Task {
            do {
                try await brokerClient.rejectRequest(requestId: req.id)
                NotificationManager.shared.removeNotification(for: req.id)
                showBanner(NSLocalizedString("msg_rejected", bundle: .module, comment: ""), isError: false)
            } catch {
                showBanner(String(format: NSLocalizedString("msg_error", bundle: .module, comment: ""), error.localizedDescription), isError: true)
            }
        }
    }

    private func checkCaRegistration() {
        let fp = caFingerprint
        guard !fp.isEmpty else { return }
        Task {
            if let registered = try? await brokerClient.isCaFingerprintRegistered(fingerprint: fp) {
                isCaRegistered = registered
            }
        }
    }

    private func showBanner(_ msg: String, isError: Bool) {
        statusBanner = msg
        isBannerError = isError
    }
}
