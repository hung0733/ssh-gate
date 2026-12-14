import AppKit
import SwiftUI

@main
struct SshGateMacApp: App {

    @StateObject private var viewModel = AppViewModel()
    @Environment(\.openWindow) private var openWindow

    init() {
        NotificationManager.shared.configure()
    }

    var body: some Scene {
        MenuBarExtra {
            ApprovalView(viewModel: viewModel, showWindowButton: true)
                .onAppear {
                    wireNotificationTap()
                }
        } label: {
            if viewModel.pendingRequests.isEmpty {
                Image(systemName: "lock.shield")
            } else {
                Label("\(viewModel.pendingRequests.count)", systemImage: "lock.shield.fill")
            }
        }
        .menuBarExtraStyle(.window)

        Window(NSLocalizedString("app_name", bundle: .module, comment: ""), id: "approval") {
            ApprovalView(viewModel: viewModel, showWindowButton: false)
                .onAppear {
                    wireNotificationTap()
                }
        }
        .windowResizability(.contentSize)
    }

    private func wireNotificationTap() {
        NotificationManager.shared.onNotificationTapped = { reqId in
            if !reqId.isEmpty {
                viewModel.highlightedRequestId = reqId
            }
            openWindow(id: "approval")
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}
