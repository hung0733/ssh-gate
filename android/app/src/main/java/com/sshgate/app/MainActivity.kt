package com.sshgate.app

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.sshgate.app.crypto.HardwareCaManager
import com.sshgate.app.data.AccessRequest
import com.sshgate.app.data.ConnectionState
import com.sshgate.app.ui.MainViewModel
import kotlinx.coroutines.delay

class MainActivity : FragmentActivity() {

    private val viewModel: MainViewModel by viewModels()

    private val requestNotificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleDeepLink(intent)
        ensureNotificationPermission()

        setContent {
            MaterialTheme {
                SshGateScreen(
                    viewModel = viewModel,
                    onApproveWithBiometric = { req -> launchBiometricPrompt(req) }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
    }

    override fun onResume() {
        super.onResume()
        viewModel.reconnect(force = false)
    }

    override fun onPause() {
        super.onPause()
        viewModel.disconnect()
    }

    private fun ensureNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun handleDeepLink(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme == "sshgate" && data.host == "request") {
            val reqId = data.lastPathSegment
            if (!reqId.isNullOrBlank()) {
                viewModel.setHighlightedRequest(reqId)
            }
        }
    }

    private fun launchBiometricPrompt(request: AccessRequest) {
        val cryptoObject = runCatching { HardwareCaManager.createBiometricCryptoObject() }
            .getOrElse { return }

        val executor = ContextCompat.getMainExecutor(this)
        val approvedMsg = getString(R.string.msg_approved)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val sig = result.cryptoObject?.signature ?: return
                    viewModel.completeBiometricApproval(
                        request = request,
                        unlockedSignature = sig,
                        approvedMsg = approvedMsg,
                        errPrefix = { msg -> getString(R.string.msg_error, msg) }
                    )
                }
            }
        )

        val titleRes = if (request.privileged) R.string.biometric_title_privileged else R.string.biometric_title
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(titleRes))
            .setSubtitle(
                getString(
                    R.string.biometric_subtitle,
                    request.serverId,
                    request.principal,
                    request.ttlSeconds
                )
            )
            .setNegativeButtonText(getString(R.string.biometric_cancel))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, cryptoObject)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SshGateScreen(
    viewModel: MainViewModel,
    onApproveWithBiometric: (AccessRequest) -> Unit
) {
    val context = LocalContext.current
    val connState by viewModel.connectionState.collectAsState()
    val requests by viewModel.pendingRequests.collectAsState()
    val highlightedId by viewModel.highlightedRequestId.collectAsState()
    val caFingerprint by viewModel.caFingerprint.collectAsState()
    val isCaRegistered by viewModel.isCaRegistered.collectAsState()
    val settings by viewModel.settings.collectAsState()
    val banner by viewModel.statusBanner.collectAsState()

    val snackbarHostState = remember { SnackbarHostState() }
    var showSettings by remember { mutableStateOf(false) }

    var nowEpoch by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(Unit) {
        while (true) {
            nowEpoch = System.currentTimeMillis() / 1000L
            delay(1000L)
        }
    }

    LaunchedEffect(banner) {
        banner?.let {
            snackbarHostState.showSnackbar(it)
            viewModel.clearBanner()
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.app_name)) },
                actions = {
                    IconButton(onClick = { viewModel.reconnect(force = true) }) {
                        Icon(Icons.Default.Refresh, contentDescription = stringResource(R.string.btn_reconnect))
                    }
                    IconButton(onClick = { showSettings = true }) {
                        Icon(Icons.Default.Settings, contentDescription = stringResource(R.string.settings_title))
                    }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                ConnectionStatusBanner(connState)
            }

            item {
                CaKeyCard(
                    fingerprint = caFingerprint,
                    isRegistered = isCaRegistered,
                    onRegister = {
                        viewModel.registerCaWithBroker(
                            successMsg = context.getString(R.string.ca_registered_msg),
                            errPrefix = { msg -> context.getString(R.string.msg_error, msg) }
                        )
                    },
                    onCopy = {
                        val line = viewModel.getAuthorizedCaLine()
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        clipboard.setPrimaryClip(ClipData.newPlainText("ssh-ca", line))
                    }
                )
            }

            item {
                Text(
                    text = stringResource(R.string.pending_section_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            if (requests.isEmpty()) {
                item {
                    Text(
                        text = stringResource(R.string.no_pending_requests),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(requests, key = { it.id }) { req ->
                    RequestCard(
                        request = req,
                        isHighlighted = req.id == highlightedId,
                        remainingSec = (req.expiresAtEpochSec - nowEpoch).coerceAtLeast(0L),
                        onApprove = { onApproveWithBiometric(req) },
                        onReject = {
                            viewModel.rejectRequest(
                                requestId = req.id,
                                rejectedMsg = context.getString(R.string.msg_rejected),
                                errPrefix = { msg -> context.getString(R.string.msg_error, msg) }
                            )
                        }
                    )
                }
            }
        }
    }

    if (showSettings) {
        SettingsDialog(
            initialUrl = settings.brokerUrl,
            initialToken = settings.approverToken,
            onDismiss = { showSettings = false },
            onSave = { url, token ->
                viewModel.saveAndReconnect(url, token)
                showSettings = false
            }
        )
    }
}

@Composable
private fun ConnectionStatusBanner(state: ConnectionState) {
    val (label, bgColor) = when (state) {
        ConnectionState.CONNECTED -> stringResource(R.string.status_connected) to Color(0xFF1B5E20)
        ConnectionState.CONNECTING -> stringResource(R.string.status_connecting) to Color(0xFFE65100)
        ConnectionState.DISCONNECTED -> stringResource(R.string.status_disconnected) to Color(0xFFB71C1C)
    }
    Surface(
        color = bgColor,
        shape = MaterialTheme.shapes.small,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = label,
            color = Color.White,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            style = MaterialTheme.typography.labelLarge
        )
    }
}

@Composable
private fun CaKeyCard(
    fingerprint: String,
    isRegistered: Boolean,
    onRegister: () -> Unit,
    onCopy: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(stringResource(R.string.ca_section_title), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                if (isRegistered) {
                    Surface(
                        color = Color(0xFF1B5E20),
                        shape = MaterialTheme.shapes.extraSmall
                    ) {
                        Text(
                            text = stringResource(R.string.ca_status_registered),
                            color = Color.White,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }
            Text(
                text = stringResource(R.string.ca_fingerprint_label, fingerprint),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!isRegistered) {
                    Button(onClick = onRegister) {
                        Text(stringResource(R.string.ca_register_btn))
                    }
                }
                OutlinedButton(onClick = onCopy) {
                    Text(stringResource(R.string.ca_copy_btn))
                }
            }
        }
    }
}

@Composable
private fun RequestCard(
    request: AccessRequest,
    isHighlighted: Boolean,
    remainingSec: Long,
    onApprove: () -> Unit,
    onReject: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        border = when {
            request.privileged -> BorderStroke(2.dp, Color(0xFFB71C1C))
            isHighlighted -> BorderStroke(2.dp, MaterialTheme.colorScheme.primary)
            else -> null
        },
        elevation = CardDefaults.cardElevation(defaultElevation = 3.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (request.privileged) {
                Surface(
                    color = Color(0xFFB71C1C),
                    shape = MaterialTheme.shapes.extraSmall,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = stringResource(R.string.badge_privileged),
                        color = Color.White,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                    )
                }
            }
            Text(
                text = stringResource(R.string.label_server, request.serverId, request.host, request.port),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold
            )
            Text(stringResource(R.string.label_principal, request.principal), style = MaterialTheme.typography.bodyMedium)
            Text(stringResource(R.string.label_ttl, request.ttlSeconds), style = MaterialTheme.typography.bodyMedium)
            Text(
                text = stringResource(R.string.label_key_fp, request.keyFingerprint),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )
            Text(stringResource(R.string.label_reason, request.reason), style = MaterialTheme.typography.bodyMedium)
            Text(
                text = stringResource(R.string.label_expires_in, remainingSec),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.error
            )
            Spacer(modifier = Modifier.height(4.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)
            ) {
                OutlinedButton(onClick = onReject) {
                    Text(stringResource(R.string.btn_reject))
                }
                Button(
                    onClick = onApprove,
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF1B5E20))
                ) {
                    Text(stringResource(R.string.btn_approve))
                }
            }
        }
    }
}

@Composable
private fun SettingsDialog(
    initialUrl: String,
    initialToken: String,
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit
) {
    var url by remember { mutableStateOf(initialUrl) }
    var token by remember { mutableStateOf(initialToken) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.settings_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text(stringResource(R.string.settings_broker_url)) },
                    singleLine = true
                )
                OutlinedTextField(
                    value = token,
                    onValueChange = { token = it },
                    label = { Text(stringResource(R.string.settings_approver_token)) },
                    singleLine = true
                )
            }
        },
        confirmButton = {
            Button(onClick = { onSave(url, token) }) {
                Text(stringResource(R.string.settings_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.settings_cancel))
            }
        }
    )
}
