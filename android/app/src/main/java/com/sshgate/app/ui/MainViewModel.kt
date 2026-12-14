package com.sshgate.app.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.google.firebase.messaging.FirebaseMessaging
import com.sshgate.app.crypto.HardwareCaManager
import com.sshgate.app.crypto.OpenSshCertSigner
import com.sshgate.app.data.AccessRequest
import com.sshgate.app.data.AppSettings
import com.sshgate.app.data.BrokerClient
import com.sshgate.app.data.ConnectionState
import com.sshgate.app.data.SettingsRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.security.Signature

class MainViewModel(app: Application) : AndroidViewModel(app) {

    private val settingsRepo = SettingsRepository(app)
    private val brokerClient = BrokerClient(viewModelScope)

    private val _settings = MutableStateFlow(settingsRepo.load())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    val connectionState: StateFlow<ConnectionState> = brokerClient.connectionState
    val pendingRequests: StateFlow<List<AccessRequest>> = brokerClient.pendingRequests

    private val _highlightedRequestId = MutableStateFlow<String?>(null)
    val highlightedRequestId: StateFlow<String?> = _highlightedRequestId.asStateFlow()

    private val _caFingerprint = MutableStateFlow("")
    val caFingerprint: StateFlow<String> = _caFingerprint.asStateFlow()

    private val _isCaRegistered = MutableStateFlow(false)
    val isCaRegistered: StateFlow<Boolean> = _isCaRegistered.asStateFlow()

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    init {
        refreshCaInfo()
        viewModelScope.launch {
            connectionState.collect { state ->
                if (state == ConnectionState.CONNECTED) {
                    checkCaRegistration()
                    syncFcmToken()
                }
            }
        }
        val s = _settings.value
        if (s.approverToken.isNotBlank()) {
            brokerClient.connect(s.brokerUrl, s.approverToken)
        }
    }

    fun refreshCaInfo() {
        runCatching {
            _caFingerprint.value = HardwareCaManager.getCaFingerprintSha256()
        }.onFailure {
            _statusBanner.value = it.message
        }
    }

    fun getAuthorizedCaLine(): String = HardwareCaManager.getAuthorizedCaKeyLine()

    fun setHighlightedRequest(requestId: String?) {
        _highlightedRequestId.value = requestId
    }

    fun saveAndReconnect(brokerUrl: String, approverToken: String) {
        _isCaRegistered.value = false
        settingsRepo.save(brokerUrl, approverToken)
        val updated = settingsRepo.load()
        _settings.value = updated
        brokerClient.connect(updated.brokerUrl, updated.approverToken, force = true)
    }

    private fun checkCaRegistration() {
        val fp = _caFingerprint.value
        if (fp.isBlank()) return
        viewModelScope.launch {
            brokerClient.isCaFingerprintRegistered(fp)
                .onSuccess { registered -> _isCaRegistered.value = registered }
        }
    }

    private fun syncFcmToken() {
        FirebaseMessaging.getInstance().token.addOnSuccessListener { token ->
            if (!token.isNullOrBlank()) {
                viewModelScope.launch {
                    brokerClient.registerFcmToken(token)
                }
            }
        }
    }

    fun reconnect(force: Boolean = false) {
        val s = _settings.value
        brokerClient.connect(s.brokerUrl, s.approverToken, force = force)
    }

    fun disconnect() {
        brokerClient.disconnect()
    }

    fun registerCaWithBroker(successMsg: String, errPrefix: (String) -> String) {
        viewModelScope.launch {
            val line = runCatching { HardwareCaManager.getAuthorizedCaKeyLine() }
                .getOrElse {
                    _statusBanner.value = errPrefix(it.message ?: "CA error")
                    return@launch
                }
            brokerClient.registerCa("android-keystore", line)
                .onSuccess {
                    _isCaRegistered.value = true
                    _statusBanner.value = successMsg
                }
                .onFailure { _statusBanner.value = errPrefix(it.message ?: "HTTP error") }
        }
    }

    fun completeBiometricApproval(
        request: AccessRequest,
        unlockedSignature: Signature,
        approvedMsg: String,
        errPrefix: (String) -> String
    ) {
        viewModelScope.launch {
            val certResult = runCatching {
                // Construct principal directly from UI-verified serverId and privileged flag.
                val safePrincipal = if (request.privileged) {
                    "llm-root@${request.serverId}"
                } else {
                    "llm@${request.serverId}"
                }
                OpenSshCertSigner.signUserCertificate(
                    requestId = request.id,
                    subjectAuthorizedKey = request.publicKey,
                    principalFromUi = safePrincipal,
                    ttlSeconds = request.ttlSeconds,
                    unlockedSignature = unlockedSignature
                )
            }
            val cert = certResult.getOrElse {
                _statusBanner.value = errPrefix(it.message ?: "Signing failed")
                return@launch
            }
            brokerClient.approveRequest(request.id, cert)
                .onSuccess { _statusBanner.value = approvedMsg }
                .onFailure { _statusBanner.value = errPrefix(it.message ?: "Approval failed") }
        }
    }

    fun rejectRequest(requestId: String, rejectedMsg: String, errPrefix: (String) -> String) {
        viewModelScope.launch {
            brokerClient.rejectRequest(requestId)
                .onSuccess { _statusBanner.value = rejectedMsg }
                .onFailure { _statusBanner.value = errPrefix(it.message ?: "Reject failed") }
        }
    }

    fun clearBanner() {
        _statusBanner.value = null
    }
}
