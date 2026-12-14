import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        Task { @MainActor in
            NotificationManager.shared.configure()
        }
    }
}

@main
struct SshGateMacApp: App {

    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var viewModel = AppViewModel()
    @Environment(\.openWindow) private var openWindow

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
