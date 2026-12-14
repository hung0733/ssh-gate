import Foundation

@MainActor
public final class BrokerClient: NSObject {

    public var onConnectionChange: ((ConnectionState) -> Void)?
    public var onRequestsChange: (([AccessRequest]) -> Void)?
    public var onNewRequest: ((AccessRequest) -> Void)?
    public var onError: ((String) -> Void)?

    private var urlSession: URLSession!
    private var wsTask: URLSessionWebSocketTask?
    private var pingTimer: Timer?
    private var reconnectTask: Task<Void, Never>?

    private var currentUrl = ""
    private var currentToken = ""
    private var shouldStayConnected = false
    private var hasReceivedInitialSnapshot = false
    private var notifiedRequestIds = Set<String>()
    private var state: ConnectionState = .disconnected {
        didSet { onConnectionChange?(state) }
    }
    private var pendingRequests: [AccessRequest] = [] {
        didSet { onRequestsChange?(pendingRequests) }
    }

    public override init() {
        super.init()
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 15
        self.urlSession = URLSession(configuration: config)
    }

    public func connect(brokerUrl: String, approverToken: String, force: Bool = false) {
        let nextUrl = brokerUrl
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let nextToken = approverToken.trimmingCharacters(in: .whitespacesAndNewlines)

        if !force &&
            shouldStayConnected &&
            nextUrl == currentUrl &&
            nextToken == currentToken &&
            state != .disconnected {
            return
        }

        currentUrl = nextUrl
        currentToken = nextToken
        shouldStayConnected = true
        reconnectTask?.cancel()
        openWebSocket()
    }

    public func disconnect() {
        shouldStayConnected = false
        reconnectTask?.cancel()
        pingTimer?.invalidate()
        pingTimer = nil
        let old = wsTask
        wsTask = nil
        old?.cancel(with: .goingAway, reason: nil)
        state = .disconnected
    }

    private func openWebSocket() {
        guard !currentUrl.isEmpty, !currentToken.isEmpty else {
            state = .disconnected
            return
        }

        let old = wsTask
        pingTimer?.invalidate()
        pingTimer = nil
        state = .connecting

        let wsBase: String
        if currentUrl.hasPrefix("https://") {
            wsBase = "wss://" + currentUrl.dropFirst("https://".count)
        } else if currentUrl.hasPrefix("http://") {
            wsBase = "ws://" + currentUrl.dropFirst("http://".count)
        } else {
            wsBase = "ws://" + currentUrl
        }

        guard let url = URL(string: "\(wsBase)/api/v1/ws") else {
            state = .disconnected
            return
        }

        var req = URLRequest(url: url)
        req.setValue("Bearer \(currentToken)", forHTTPHeaderField: "Authorization")

        let task = urlSession.webSocketTask(with: req)
        wsTask = task
        old?.cancel(with: .goingAway, reason: nil)
        task.resume()

        // Mark connected once initial receive or ping succeeds; start receive loop immediately.
        task.sendPing { [weak self] error in
            Task { @MainActor [weak self] in
                guard let self = self, self.wsTask === task else { return }
                if let error = error {
                    self.handleSocketFailure(task: task, error: error)
                } else {
                    self.state = .connected
                    self.startPingTimer(for: task)
                }
            }
        }
        receiveLoop(for: task)
    }

    private func startPingTimer(for task: URLSessionWebSocketTask) {
        pingTimer?.invalidate()
        pingTimer = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self = self, self.wsTask === task else { return }
                task.sendPing { [weak self] err in
                    if let err = err {
                        Task { @MainActor [weak self] in
                            self?.handleSocketFailure(task: task, error: err)
                        }
                    }
                }
            }
        }
    }

    private func receiveLoop(for task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            Task { @MainActor [weak self] in
                guard let self = self, self.wsTask === task else { return }
                switch result {
                case .success(let msg):
                    if self.state != .connected {
                        self.state = .connected
                        self.startPingTimer(for: task)
                    }
                    switch msg {
                    case .string(let text):
                        self.handleWsText(text)
                    case .data(let data):
                        if let text = String(data: data, encoding: .utf8) {
                            self.handleWsText(text)
                        }
                    @unknown default:
                        break
                    }
                    self.receiveLoop(for: task)
                case .failure(let error):
                    self.handleSocketFailure(task: task, error: error)
                }
            }
        }
    }

    private func handleSocketFailure(task: URLSessionWebSocketTask, error: Error) {
        guard wsTask === task else { return }
        pingTimer?.invalidate()
        pingTimer = nil
        wsTask = nil
        state = .disconnected
        if shouldStayConnected {
            scheduleReconnect()
        }
    }

    private func scheduleReconnect() {
        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard let self = self, !Task.isCancelled, self.shouldStayConnected else { return }
            self.openWebSocket()
        }
    }

    private func handleWsText(_ text: String) {
        guard let data = text.data(using: .utf8),
              let env = try? JSONDecoder().decode(WsEnvelope.self, from: data) else {
            return
        }
        switch env.type {
        case "snapshot":
            let list = (env.requests ?? []).filter { $0.status == "pending" }
            pendingRequests = list
            if !hasReceivedInitialSnapshot {
                hasReceivedInitialSnapshot = true
                for req in list {
                    notifiedRequestIds.insert(req.id)
                }
            } else {
                for req in list where !notifiedRequestIds.contains(req.id) {
                    notifiedRequestIds.insert(req.id)
                    onNewRequest?(req)
                }
            }
        case "new_request":
            guard let req = env.request, req.status == "pending" else { return }
            let isNew = !notifiedRequestIds.contains(req.id)
            notifiedRequestIds.insert(req.id)
            pendingRequests = pendingRequests.filter { $0.id != req.id } + [req]
            if isNew {
                onNewRequest?(req)
            }
        case "request_updated", "ack":
            guard let req = env.request else { return }
            if req.status == "pending" {
                pendingRequests = pendingRequests.map { $0.id == req.id ? req : $0 }
            } else {
                pendingRequests = pendingRequests.filter { $0.id != req.id }
            }
        case "error":
            if let msg = env.message {
                onError?(msg)
            }
        default:
            break
        }
    }

    public func approveRequest(requestId: String, certificate: String) async throws {
        let body = try JSONSerialization.data(withJSONObject: ["certificate": certificate])
        _ = try await performRequest(path: "/api/v1/requests/\(requestId)/approve", method: "POST", body: body)
        pendingRequests = pendingRequests.filter { $0.id != requestId }
    }

    public func rejectRequest(requestId: String) async throws {
        _ = try await performRequest(path: "/api/v1/requests/\(requestId)/reject", method: "POST", body: Data("{}".utf8))
        pendingRequests = pendingRequests.filter { $0.id != requestId }
    }

    public func registerCa(label: String, publicKeyLine: String) async throws {
        let body = try JSONSerialization.data(withJSONObject: [
            "label": label,
            "public_key": publicKeyLine
        ])
        _ = try await performRequest(path: "/api/v1/cas", method: "POST", body: body)
    }

    public func isCaFingerprintRegistered(fingerprint: String) async throws -> Bool {
        guard !currentUrl.isEmpty, !currentToken.isEmpty, !fingerprint.isEmpty else {
            return false
        }
        let data = try await performRequest(path: "/api/v1/cas", method: "GET", body: nil)
        let decoded = try JSONDecoder().decode(CaListResponse.self, from: data)
        return decoded.cas.contains { $0.fingerprint == fingerprint }
    }

    private func performRequest(path: String, method: String, body: Data?) async throws -> Data {
        guard let url = URL(string: currentUrl + path) else {
            throw NSError(domain: "BrokerClient", code: -1, userInfo: [NSLocalizedDescriptionKey: "Invalid Broker URL"])
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("Bearer \(currentToken)", forHTTPHeaderField: "Authorization")
        if let body = body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (data, response) = try await urlSession.data(for: req)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            let errText = String(data: data, encoding: .utf8) ?? ""
            throw NSError(
                domain: "BrokerClient",
                code: http.statusCode,
                userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode): \(errText)"]
            )
        }
        return data
    }
}
