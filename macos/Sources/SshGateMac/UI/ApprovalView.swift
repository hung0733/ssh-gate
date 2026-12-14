import AppKit
import SwiftUI

private func L(_ key: String) -> String {
    NSLocalizedString(key, bundle: .module, comment: "")
}

public struct ApprovalView: View {

    @ObservedObject var viewModel: AppViewModel
    var showWindowButton: Bool = true
    @Environment(\.openWindow) private var openWindow

    @State private var showSettings = false
    @State private var draftUrl = ""
    @State private var draftToken = ""
    @State private var nowEpoch: TimeInterval = Date().timeIntervalSince1970

    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    public init(viewModel: AppViewModel, showWindowButton: Bool = true) {
        self.viewModel = viewModel
        self.showWindowButton = showWindowButton
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerBar
            connectionBanner
            if let banner = viewModel.statusBanner {
                Text(banner)
                    .font(.caption)
                    .foregroundColor(viewModel.isBannerError ? .red : .green)
                    .lineLimit(2)
            }
            if showSettings {
                settingsCard
            } else {
                caCard
                Divider()
                requestsSection
            }
            Divider()
            footerBar
        }
        .padding(14)
        .frame(width: 400)
        .onReceive(timer) { date in
            nowEpoch = date.timeIntervalSince1970
        }
    }

    private var headerBar: some View {
        HStack {
            Image(systemName: "lock.shield.fill")
                .foregroundColor(.accentColor)
            Text(L("app_name"))
                .font(.headline)
            Spacer()
            Button {
                viewModel.reconnect(force: true)
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.borderless)
            .help(L("btn_reconnect"))

            Button {
                draftUrl = viewModel.brokerUrl
                draftToken = viewModel.approverToken
                showSettings.toggle()
            } label: {
                Image(systemName: "gearshape")
            }
            .buttonStyle(.borderless)
            .help(L("settings_title"))
        }
    }

    private var connectionBanner: some View {
        let (label, color): (String, Color) = {
            switch viewModel.connectionState {
            case .connected:
                return (L("status_connected"), Color.green)
            case .connecting:
                return (L("status_connecting"), Color.orange)
            case .disconnected:
                return (L("status_disconnected"), Color.red)
            }
        }()

        return HStack(spacing: 8) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
            Text(label)
                .font(.subheadline.weight(.medium))
            Spacer()
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(color.opacity(0.14))
        .cornerRadius(6)
    }

    private var caCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(L("ca_section_title"))
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if viewModel.isCaRegistered {
                    Text(L("ca_status_registered"))
                        .font(.caption2.weight(.semibold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.green)
                        .cornerRadius(4)
                }
            }
            Text(String(format: L("ca_fingerprint_label"), viewModel.caFingerprint))
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
            HStack(spacing: 8) {
                if !viewModel.isCaRegistered {
                    Button(L("ca_register_btn")) {
                        viewModel.registerCa()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                Button(L("ca_copy_btn")) {
                    viewModel.copyCaKey()
                }
                .controlSize(.small)
            }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor))
        .cornerRadius(8)
    }

    private var requestsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L("pending_section_title"))
                .font(.subheadline.weight(.semibold))

            if viewModel.pendingRequests.isEmpty {
                Text(L("no_pending_requests"))
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .padding(.vertical, 8)
            } else {
                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(viewModel.pendingRequests) { req in
                            requestCard(req)
                        }
                    }
                }
                .frame(maxHeight: 280)
            }
        }
    }

    private func requestCard(_ req: AccessRequest) -> some View {
        let remaining = max(0, Int64(req.expiresAtEpochSec - nowEpoch))
        let isHighlighted = req.id == viewModel.highlightedRequestId

        return VStack(alignment: .leading, spacing: 5) {
            if req.privileged {
                Text(L("badge_privileged"))
                    .font(.caption.weight(.bold))
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.red)
                    .cornerRadius(4)
            }
            Text(String(format: L("label_server"), req.serverId, req.host, req.port))
                .font(.subheadline.weight(.bold))
            Text(String(format: L("label_principal"), req.principal))
                .font(.caption)
            Text(String(format: L("label_ttl"), req.ttlSeconds))
                .font(.caption)
            Text(String(format: L("label_key_fp"), req.keyFingerprint))
                .font(.system(.caption2, design: .monospaced))
            Text(String(format: L("label_reason"), req.reason))
                .font(.caption)
            Text(String(format: L("label_expires_in"), remaining))
                .font(.caption2.weight(.medium))
                .foregroundColor(.red)

            HStack {
                Spacer()
                Button(L("btn_reject")) {
                    viewModel.rejectRequest(req)
                }
                .controlSize(.small)

                Button(L("btn_approve")) {
                    viewModel.approveRequest(req)
                }
                .buttonStyle(.borderedProminent)
                .tint(req.privileged ? .red : .green)
                .controlSize(.small)
            }
            .padding(.top, 4)
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(
                    req.privileged ? Color.red : (isHighlighted ? Color.accentColor : Color.gray.opacity(0.2)),
                    lineWidth: (req.privileged || isHighlighted) ? 2 : 1
                )
        )
        .cornerRadius(8)
    }

    private var settingsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L("settings_title"))
                .font(.subheadline.weight(.semibold))
            Text(L("settings_broker_url"))
                .font(.caption)
            TextField("https://sb.niord.app", text: $draftUrl)
                .textFieldStyle(.roundedBorder)
            Text(L("settings_approver_token"))
                .font(.caption)
            SecureField("", text: $draftToken)
                .textFieldStyle(.roundedBorder)

            HStack {
                Spacer()
                Button(L("settings_cancel")) {
                    showSettings = false
                }
                Button(L("settings_save")) {
                    viewModel.saveSettings(url: draftUrl, token: draftToken)
                    showSettings = false
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor))
        .cornerRadius(8)
    }

    private var footerBar: some View {
        HStack {
            if showWindowButton {
                Button(L("btn_open_window")) {
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "approval")
                }
                .buttonStyle(.borderless)
                .font(.caption)
            }
            Spacer()
            Button(L("btn_quit")) {
                NSApp.terminate(nil)
            }
            .buttonStyle(.borderless)
            .font(.caption)
            .foregroundColor(.secondary)
        }
    }
}
