package com.nullkey.vault.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.SecretRevealRow
import com.nullkey.vault.ui.components.SecureModalDialog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.CreatedShareResultBytes
import uniffi.apm_mobile_ffi.ShareEntryView
import uniffi.apm_mobile_ffi.ShareStatusView

/**
 * `SCR-23` Global Zero-Knowledge Secure Share Admin (`apm-share-relay` + `HKDF` Web Worker).
 */
@Composable
fun ShareAdminScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onCopySensitive: (String, ByteArray) -> Unit,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf<ShareStatusView?>(null) }
    var relayUrl by remember { mutableStateOf("") }
    var shares by remember { mutableStateOf<List<ShareEntryView>>(emptyList()) }
    var title by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var ttlSecs by remember { mutableLongStateOf(3600L) }
    var maxViews by remember { mutableIntStateOf(1) }
    var busy by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }
    var createdShare by remember { mutableStateOf<CreatedShareResultBytes?>(null) }
    var rotatedOtpPair by remember { mutableStateOf<Pair<String, ByteArray>?>(null) }

    fun reload() {
        runCatching {
            val st = container.engine.shareStatus(epoch)
            status = st
            if (relayUrl.isBlank()) relayUrl = st.relayUrl
            shares = container.engine.shareList(epoch)
        }.onFailure {
            statusMsg = it.message
            isError = true
        }
    }

    LaunchedEffect(epoch) { reload() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Text("Global Secure Share", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }

        statusMsg?.let { msg ->
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = if (isError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(msg, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
        }

        if (status?.strictOfflineMode == true) {
            Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.errorContainer, modifier = Modifier.fillMaxWidth()) {
                Text(
                    "Strict Offline Mode is ON. Disable it in Security Hub (requires Master Password) before contacting your self-hosted Share Relay.",
                    modifier = Modifier.padding(14.dp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Self-Hosted Relay URL", style = MaterialTheme.typography.titleMedium)
                OutlinedTextField(
                    value = relayUrl,
                    onValueChange = { relayUrl = it },
                    label = { Text("https://relay.example.com") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = {
                        runCatching {
                            relayUrl = container.engine.shareSetRelayUrl(epoch, relayUrl)
                            statusMsg = "Relay URL saved."
                            isError = false
                            reload()
                        }.onFailure { statusMsg = it.message; isError = true }
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Save Relay URL") }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Create Zero-Knowledge Share", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Encrypted client-side with HKDF-SHA256 + AES-256-GCM. The `#fragment` key NEVER touches the relay server.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("Label (local only)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = secret,
                    onValueChange = { secret = it },
                    label = { Text("Secret to share") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(900L to "15m", 3600L to "1h", 21600L to "6h", 86400L to "24h").forEach { (secs, lbl) ->
                        FilterChip(selected = ttlSecs == secs, onClick = { ttlSecs = secs }, label = { Text(lbl) })
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(1, 3, 5).forEach { v ->
                        FilterChip(selected = maxViews == v, onClick = { maxViews = v }, label = { Text("$v view${if (v > 1) "s" else ""}") })
                    }
                }
                Button(
                    onClick = {
                        busy = true
                        val bytes = secret.encodeToByteArray()
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                try {
                                    Result.success(
                                        container.engine.shareCreate(
                                            expectedEpoch = epoch,
                                            title = title,
                                            secretUtf8 = bytes.copyOf(),
                                            ttlSecs = ttlSecs.toULong(),
                                            maxViews = maxViews.toUInt(),
                                        ),
                                    )
                                } catch (t: Throwable) {
                                    Result.failure(t)
                                } finally {
                                    bytes.fill(0)
                                }
                            }
                            busy = false
                            secret = ""
                            res.onSuccess {
                                createdShare = it
                                title = ""
                                statusMsg = "Share link created."
                                isError = false
                                reload()
                            }.onFailure {
                                statusMsg = it.message
                                isError = true
                            }
                        }
                    },
                    enabled = !busy && secret.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Create Encrypted Link") }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Share Admin (${status?.activeCount ?: 0} active)", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                runCatching { withContext(Dispatchers.IO) { container.engine.shareRevokeAll(epoch) } }
                                    .onSuccess { statusMsg = "Revoked $it share(s)."; isError = false; reload() }
                                    .onFailure { statusMsg = it.message; isError = true }
                            }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Revoke All") }
                    OutlinedButton(
                        onClick = {
                            runCatching { container.engine.shareClearHistory(epoch) }
                                .onSuccess { statusMsg = "Cleared $it ended share(s)."; isError = false; reload() }
                                .onFailure { statusMsg = it.message; isError = true }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Clear History") }
                }

                if (shares.isEmpty()) {
                    Text("No shares recorded.", style = MaterialTheme.typography.bodySmall)
                } else {
                    shares.forEach { s ->
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("${s.title} · ${s.status.uppercase()}", style = MaterialTheme.typography.titleSmall)
                                Text(
                                    "ID: ${s.shareId.take(12)}… · Max views: ${s.maxViews}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                )
                                if (s.status == "active") {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        TextButton(onClick = {
                                            scope.launch {
                                                runCatching {
                                                    withContext(Dispatchers.IO) {
                                                        container.engine.shareExtend(epoch, s.shareId, 3600uL)
                                                    }
                                                }.onSuccess { statusMsg = "Extended (+1h, capped at 24h max)."; isError = false; reload() }
                                                    .onFailure { statusMsg = it.message; isError = true }
                                            }
                                        }) { Text("+1h") }
                                        TextButton(onClick = {
                                            scope.launch {
                                                runCatching {
                                                    withContext(Dispatchers.IO) {
                                                        container.engine.shareRegenerateOtp(epoch, s.shareId)
                                                    }
                                                }.onSuccess { rotatedOtpPair = it.shareId to it.otpCodeUtf8 }
                                                    .onFailure { statusMsg = it.message; isError = true }
                                            }
                                        }) { Text("New OTP") }
                                        TextButton(onClick = {
                                            scope.launch {
                                                runCatching {
                                                    withContext(Dispatchers.IO) {
                                                        container.engine.shareRevoke(epoch, s.shareId)
                                                    }
                                                }.onSuccess { statusMsg = "Revoked share."; isError = false; reload() }
                                                    .onFailure { statusMsg = it.message; isError = true }
                                            }
                                        }) { Text("Revoke", color = MaterialTheme.colorScheme.error) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(24.dp))
    }

    createdShare?.let { res ->
        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = {
                res.shareUrlUtf8.fill(0)
                res.otpCodeUtf8.fill(0)
                createdShare = null
            },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Share Created (One-Time View)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text("Send the link and 6-digit OTP via separate channels.", style = MaterialTheme.typography.bodySmall)
                SecretRevealRow(label = "Share Link", secretBytes = res.shareUrlUtf8, onCopy = onCopySensitive)
                SecretRevealRow(label = "6-Digit OTP", secretBytes = res.otpCodeUtf8, onCopy = onCopySensitive)
                Button(
                    onClick = {
                        res.shareUrlUtf8.fill(0)
                        res.otpCodeUtf8.fill(0)
                        createdShare = null
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Done & Wipe") }
            }
        }
    }

    rotatedOtpPair?.let { (sid, otpBytes) ->
        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = {
                otpBytes.fill(0)
                rotatedOtpPair = null
            },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Rotated OTP (${sid.take(8)}…)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                SecretRevealRow(label = "New 6-Digit OTP", secretBytes = otpBytes, onCopy = onCopySensitive)
                Button(
                    onClick = {
                        otpBytes.fill(0)
                        rotatedOtpPair = null
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Done & Wipe") }
            }
        }
    }
}
