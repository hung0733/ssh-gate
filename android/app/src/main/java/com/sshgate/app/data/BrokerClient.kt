package com.sshgate.app.data

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.util.concurrent.TimeUnit

enum class ConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED
}

data class AccessRequest(
    val id: String,
    val serverId: String,
    val host: String,
    val port: Int,
    val targetLinuxUser: String,
    val principal: String,
    val privileged: Boolean = false,
    val publicKey: String,
    val keyFingerprint: String,
    val reason: String,
    val ttlSeconds: Int,
    val status: String,
    val expiresAtEpochSec: Long
)

class BrokerClient(private val scope: CoroutineScope) {

    private val client = OkHttpClient.Builder()
        .pingInterval(20, TimeUnit.SECONDS)
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    private val _connectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _pendingRequests = MutableStateFlow<List<AccessRequest>>(emptyList())
    val pendingRequests: StateFlow<List<AccessRequest>> = _pendingRequests.asStateFlow()

    private val _events = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val events: SharedFlow<String> = _events.asSharedFlow()

    @Volatile
    private var webSocket: WebSocket? = null
    private var reconnectJob: Job? = null
    private var currentUrl: String = ""
    private var currentToken: String = ""
    private var shouldStayConnected = false

    fun connect(brokerUrl: String, approverToken: String, force: Boolean = false) {
        val nextUrl = brokerUrl.trim().trimEnd('/')
        val nextToken = approverToken.trim()
        if (!force &&
            shouldStayConnected &&
            nextUrl == currentUrl &&
            nextToken == currentToken &&
            _connectionState.value != ConnectionState.DISCONNECTED
        ) {
            return
        }
        currentUrl = nextUrl
        currentToken = nextToken
        shouldStayConnected = true
        reconnectJob?.cancel()
        openWebSocket()
    }

    fun disconnect() {
        shouldStayConnected = false
        reconnectJob?.cancel()
        val old = webSocket
        webSocket = null
        old?.close(1000, "client_paused")
        _connectionState.value = ConnectionState.DISCONNECTED
    }

    private fun openWebSocket() {
        if (currentUrl.isBlank() || currentToken.isBlank()) {
            _connectionState.value = ConnectionState.DISCONNECTED
            return
        }
        val old = webSocket
        _connectionState.value = ConnectionState.CONNECTING

        val wsUrl = when {
            currentUrl.startsWith("https://") -> "wss://" + currentUrl.removePrefix("https://")
            currentUrl.startsWith("http://") -> "ws://" + currentUrl.removePrefix("http://")
            else -> "ws://$currentUrl"
        } + "/api/v1/ws"

        val req = Request.Builder()
            .url(wsUrl)
            .addHeader("Authorization", "Bearer $currentToken")
            .build()

        val newWs = client.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                if (webSocket !== this@BrokerClient.webSocket) return
                _connectionState.value = ConnectionState.CONNECTED
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                if (webSocket !== this@BrokerClient.webSocket) return
                handleWsMessage(text)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (webSocket !== this@BrokerClient.webSocket) return
                _connectionState.value = ConnectionState.DISCONNECTED
                scheduleReconnect()
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                if (webSocket !== this@BrokerClient.webSocket) return
                _connectionState.value = ConnectionState.DISCONNECTED
                if (shouldStayConnected) {
                    scheduleReconnect()
                }
            }
        })
        webSocket = newWs
        old?.cancel()
    }

    private fun scheduleReconnect() {
        if (!shouldStayConnected) return
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            delay(3000)
            if (shouldStayConnected) {
                openWebSocket()
            }
        }
    }

    private fun handleWsMessage(text: String) {
        val obj = runCatching { JSONObject(text) }.getOrNull() ?: return
        when (obj.optString("type")) {
            "snapshot" -> {
                val arr = obj.optJSONArray("requests") ?: JSONArray()
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        parseRequest(arr.getJSONObject(i))?.let { add(it) }
                    }
                }.filter { it.status == "pending" }
                _pendingRequests.value = list
            }

            "new_request" -> {
                val reqObj = obj.optJSONObject("request") ?: return
                val req = parseRequest(reqObj) ?: return
                if (req.status == "pending") {
                    _pendingRequests.value = (_pendingRequests.value.filterNot { it.id == req.id } + req)
                }
            }

            "request_updated", "ack" -> {
                val reqObj = obj.optJSONObject("request") ?: return
                val req = parseRequest(reqObj) ?: return
                if (req.status == "pending") {
                    _pendingRequests.value = _pendingRequests.value.map { if (it.id == req.id) req else it }
                } else {
                    _pendingRequests.value = _pendingRequests.value.filterNot { it.id == req.id }
                }
            }

            "error" -> {
                val msg = obj.optString("message", "unknown error")
                _events.tryEmit("error:$msg")
            }
        }
    }

    suspend fun approveRequest(requestId: String, certificate: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val payload = JSONObject()
                    .put("certificate", certificate)
                    .toString()
                    .toRequestBody("application/json".toMediaType())

                val req = Request.Builder()
                    .url("$currentUrl/api/v1/requests/$requestId/approve")
                    .addHeader("Authorization", "Bearer $currentToken")
                    .post(payload)
                    .build()

                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        val errBody = resp.body?.string().orEmpty()
                        error("HTTP ${resp.code}: $errBody")
                    }
                }
                _pendingRequests.value = _pendingRequests.value.filterNot { it.id == requestId }
            }
        }

    suspend fun rejectRequest(requestId: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val req = Request.Builder()
                    .url("$currentUrl/api/v1/requests/$requestId/reject")
                    .addHeader("Authorization", "Bearer $currentToken")
                    .post("{}".toRequestBody("application/json".toMediaType()))
                    .build()

                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        val errBody = resp.body?.string().orEmpty()
                        error("HTTP ${resp.code}: $errBody")
                    }
                }
                _pendingRequests.value = _pendingRequests.value.filterNot { it.id == requestId }
            }
        }

    suspend fun registerCa(label: String, publicKeyLine: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val payload = JSONObject()
                    .put("label", label)
                    .put("public_key", publicKeyLine)
                    .toString()
                    .toRequestBody("application/json".toMediaType())

                val req = Request.Builder()
                    .url("$currentUrl/api/v1/cas")
                    .addHeader("Authorization", "Bearer $currentToken")
                    .post(payload)
                    .build()

                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        val errBody = resp.body?.string().orEmpty()
                        error("HTTP ${resp.code}: $errBody")
                    }
                }
            }
        }

    suspend fun isCaFingerprintRegistered(fingerprint: String): Result<Boolean> =
        withContext(Dispatchers.IO) {
            runCatching {
                if (currentUrl.isBlank() || currentToken.isBlank() || fingerprint.isBlank()) {
                    return@runCatching false
                }
                val req = Request.Builder()
                    .url("$currentUrl/api/v1/cas")
                    .addHeader("Authorization", "Bearer $currentToken")
                    .get()
                    .build()

                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        val errBody = resp.body?.string().orEmpty()
                        error("HTTP ${resp.code}: $errBody")
                    }
                    val bodyStr = resp.body?.string().orEmpty()
                    val arr = JSONObject(bodyStr).optJSONArray("cas") ?: JSONArray()
                    for (i in 0 until arr.length()) {
                        if (arr.getJSONObject(i).optString("fingerprint") == fingerprint) {
                            return@runCatching true
                        }
                    }
                    false
                }
            }
        }

    suspend fun registerFcmToken(fcmToken: String, label: String = "android"): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                if (currentUrl.isBlank() || currentToken.isBlank() || fcmToken.isBlank()) {
                    return@runCatching
                }
                postFcmToken(currentUrl, currentToken, fcmToken, label, client)
            }
        }

    private fun parseRequest(obj: JSONObject): AccessRequest? {
        val id = obj.optString("id")
        if (id.isBlank()) return null
        val expiresStr = obj.optString("expires_at")
        val expiresSec = runCatching { Instant.parse(expiresStr).epochSecond }.getOrDefault(0L)
        return AccessRequest(
            id = id,
            serverId = obj.optString("server_id"),
            host = obj.optString("host"),
            port = obj.optInt("port", 22),
            targetLinuxUser = obj.optString("target_linux_user"),
            principal = obj.optString("principal"),
            privileged = obj.optBoolean("privileged", false),
            publicKey = obj.optString("public_key"),
            keyFingerprint = obj.optString("key_fingerprint"),
            reason = obj.optString("reason"),
            ttlSeconds = obj.optInt("ttl_seconds", 300),
            status = obj.optString("status"),
            expiresAtEpochSec = expiresSec
        )
    }

    companion object {
        private val sharedClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .build()

        fun postFcmToken(
            brokerUrl: String,
            approverToken: String,
            fcmToken: String,
            label: String = "android",
            httpClient: OkHttpClient = sharedClient
        ) {
            val base = brokerUrl.trim().trimEnd('/')
            val payload = JSONObject()
                .put("token", fcmToken)
                .put("label", label)
                .toString()
                .toRequestBody("application/json".toMediaType())

            val req = Request.Builder()
                .url("$base/api/v1/devices/fcm")
                .addHeader("Authorization", "Bearer ${approverToken.trim()}")
                .post(payload)
                .build()

            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) {
                    val errBody = resp.body?.string().orEmpty()
                    error("HTTP ${resp.code}: $errBody")
                }
            }
        }
    }
}
