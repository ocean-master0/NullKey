package com.nullkey.vault.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.sync.DiscoveredLanPeer
import com.nullkey.vault.sync.LanMdnsDiscovery
import com.nullkey.vault.sync.LanSyncCoordinator
import com.nullkey.vault.sync.SyncOpResult
import com.nullkey.vault.sync.SyncthingSafWorker
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.SensitiveActionAuthSheet
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.BootstrapResultView
import uniffi.apm_mobile_ffi.PairedDeviceView
import uniffi.apm_mobile_ffi.SyncOverviewView
import uniffi.apm_mobile_ffi.SyncthingStatusView
import java.io.File
import java.util.UUID

/**
 * `SCR-11` Desktop Sync, Firewall Troubleshooting, Paired Devices & 1-Way `.pqbak` Backup.
 */
@Composable
fun DesktopSyncScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onOpenQrSync: () -> Unit,
    onOpenPepperExport: () -> Unit,
    onTwofaDowngradeDetected: () -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val coordinator = remember(container) { LanSyncCoordinator(container) }

    var overview by remember { mutableStateOf<SyncOverviewView?>(null) }
    var devices by remember { mutableStateOf<List<PairedDeviceView>>(emptyList()) }
    var selectedPeerId by remember { mutableStateOf<String?>(null) }
    var hostInput by remember { mutableStateOf("") }
    var portInput by remember { mutableStateOf("49152") }
    var busy by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }
    var rotationConflictMsg by remember { mutableStateOf<String?>(null) }
    var revokeTarget by remember { mutableStateOf<PairedDeviceView?>(null) }
    var pqbakPasswordDialog by remember { mutableStateOf<PqbakDialogMode?>(null) }
    var syncthingStatus by remember { mutableStateOf<SyncthingStatusView?>(null) }
    var syncthingDir by remember { mutableStateOf("") }
    var safTreeUri by remember { mutableStateOf<String?>(null) }
    var mdnsActive by remember { mutableStateOf(false) }
    var mdnsPeers by remember { mutableStateOf<List<DiscoveredLanPeer>>(emptyList()) }
    var pakeCode by remember { mutableStateOf("") }
    var pakeStatus by remember { mutableStateOf<String?>(null) }

    val mdns = remember(context) {
        LanMdnsDiscovery(
            context = context,
            ipValidator = { ip -> runCatching { container.engine.pakeIsValidLanIp(ip) }.getOrDefault(false) },
            onPeersChanged = { mdnsPeers = it },
        )
    }

    DisposableEffect(Unit) {
        onDispose { mdns.stop() }
    }

    fun reload() {
        runCatching {
            overview = container.engine.getSyncOverview(epoch)
            devices = container.engine.listPairedDevices(epoch)
            syncthingStatus = container.engine.syncSyncthingStatus(epoch)
            if (syncthingDir.isBlank()) {
                syncthingDir = syncthingStatus?.dirPath.orEmpty()
            }
            if (selectedPeerId == null) {
                selectedPeerId = devices.firstOrNull { !it.revoked }?.deviceId
            }
            if (overview?.pendingTwofaDowngrade == true) {
                onTwofaDowngradeDetected()
            }
        }.onFailure {
            statusMsg = it.message
            isError = true
        }
    }

    val syncthingTreeLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
            safTreeUri = uri.toString()
            statusMsg = "Paired SAF Syncthing tree URI."
            isError = false
        }.onFailure {
            statusMsg = it.message ?: "Failed persisting SAF tree permission."
            isError = true
        }
    }

    LaunchedEffect(epoch) { reload() }

    val exportPqbakLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri: Uri? ->
        val mode = pqbakPasswordDialog as? PqbakDialogMode.Export ?: return@rememberLauncherForActivityResult
        pqbakPasswordDialog = null
        if (uri == null) {
            mode.passwordBytes.fill(0)
            return@rememberLauncherForActivityResult
        }
        busy = true
        scope.launch {
            val tmp = File(context.cacheDir, "pqbak_out_${UUID.randomUUID()}.pqbak")
            try {
                when (val res = coordinator.exportPqbak(epoch, mode.passwordBytes, tmp.absolutePath)) {
                    is SyncOpResult.Success -> {
                        withContext(Dispatchers.IO) {
                            context.contentResolver.openOutputStream(uri)?.use { out ->
                                tmp.inputStream().use { inp -> inp.copyTo(out) }
                            } ?: error("Unable to open SAF output stream.")
                        }
                        statusMsg = "Exported 1-way .pqbak (${res.value} bytes)."
                        isError = false
                    }
                    is SyncOpResult.Failure -> {
                        statusMsg = res.message
                        isError = true
                    }
                    else -> {
                        statusMsg = "Export cancelled."
                        isError = true
                    }
                }
            } catch (t: Throwable) {
                statusMsg = t.message ?: "Failed writing .pqbak."
                isError = true
            } finally {
                wipeAndDelete(tmp)
                busy = false
            }
        }
    }

    val importPqbakLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        val mode = pqbakPasswordDialog as? PqbakDialogMode.Import ?: return@rememberLauncherForActivityResult
        pqbakPasswordDialog = null
        if (uri == null) {
            mode.passwordBytes.fill(0)
            return@rememberLauncherForActivityResult
        }
        busy = true
        scope.launch {
            val tmp = File(context.cacheDir, "pqbak_in_${UUID.randomUUID()}.pqbak")
            try {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { inp ->
                        tmp.outputStream().use { out -> inp.copyTo(out) }
                    } ?: error("Unable to open SAF input stream.")
                }
                when (val res = coordinator.importPqbak(epoch, mode.passwordBytes, tmp.absolutePath)) {
                    is SyncOpResult.Success -> {
                        val m = res.value
                        statusMsg = "Restored .pqbak (v${m.schemaVersion}, ${m.passwords} logins, ${m.notes} notes)."
                        isError = false
                        reload()
                    }
                    is SyncOpResult.Failure -> {
                        statusMsg = res.message
                        isError = true
                    }
                    else -> {
                        statusMsg = "Import cancelled."
                        isError = true
                    }
                }
            } catch (t: Throwable) {
                statusMsg = t.message ?: "Failed importing .pqbak."
                isError = true
            } finally {
                wipeAndDelete(tmp)
                busy = false
            }
        }
    }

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
            Text("Desktop Sync", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }

        if (busy) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            OutlinedButton(
                onClick = { coordinator.cancelActiveSync() },
                modifier = Modifier.fillMaxWidth().height(48.dp),
             shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) {
                Text("Cancel Sync")
            }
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

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Sync Overview", style = MaterialTheme.typography.titleMedium)
                val ov = overview
                if (ov != null) {
                    Text("Active profile: ${ov.profileId}", style = MaterialTheme.typography.bodySmall)
                    Text(
                        "Paired peers: ${ov.pairedCount} · Revoked: ${ov.revokedCount} · Trash: ${ov.trashedCount}",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        "Last HLC: ${ov.lastSyncHlc ?: "Never synced"}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Button(onClick = onOpenQrSync, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                    Text("  Scan Desktop Sync QR")
                }
            }
        }

        // Phase 6E: Camera-Free LAN Discovery (mDNS _nullkey._tcp. + Ristretto255 SPAKE2 PAKE)
        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Camera-Free LAN Discovery (mDNS + PAKE)", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Discovers NullKey Desktop peers on your private Wi-Fi (_nullkey._tcp.) and prepares an RFC 9382 SPAKE2 pairing commitment without a camera.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = {
                        if (mdnsActive) {
                            mdns.stop()
                            mdnsActive = false
                            mdnsPeers = emptyList()
                        } else {
                            mdns.start()
                            mdnsActive = true
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (mdnsActive) "Stop LAN Discovery" else "Discover Nearby Desktop Peers")
                }
                if (mdnsPeers.isNotEmpty()) {
                    mdnsPeers.forEach { peer ->
                        FilterChip(
                            selected = hostInput == peer.hostIp,
                            onClick = {
                                hostInput = peer.hostIp
                                portInput = peer.port.toString()
                                statusMsg = "Selected ${peer.serviceName} (${peer.hostIp}:${peer.port})."
                                isError = false
                            },
                            label = { Text("${peer.serviceName} · ${peer.hostIp}:${peer.port}") },
                        )
                    }
                } else if (mdnsActive) {
                    Text("Scanning local Wi-Fi for _nullkey._tcp. peers…", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = hostInput,
                        onValueChange = { hostInput = it },
                        label = { Text("Desktop IP") },
                        singleLine = true,
                        modifier = Modifier.weight(2f),
                    )
                    OutlinedTextField(
                        value = portInput,
                        onValueChange = { portInput = it.filter(Char::isDigit) },
                        label = { Text("Port") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                }
                OutlinedTextField(
                    value = pakeCode,
                    onValueChange = { pakeCode = it },
                    label = { Text("Pairing Code (min 6 chars/digits)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = {
                        val port = portInput.toUShortOrNull()
                        val targetHost = hostInput.trim()
                        if (targetHost.isEmpty() || port == null || port == 0.toUShort()) {
                            pakeStatus = "Select a discovered Desktop peer or enter host/port above first."
                            return@OutlinedButton
                        }
                        busy = true
                        pakeStatus = "Connecting via SPAKE2 + ML-KEM-1024…"
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                runCatching {
                                    container.engine.syncPakeLanPeer(epoch, targetHost, port, pakeCode.trim())
                                }
                            }
                            busy = false
                            res.onSuccess { s ->
                                pakeStatus = "2-way sync complete! (sent ${s.itemsSent}, received ${s.itemsReceived}) incl. passkeys & tags."
                                statusMsg = pakeStatus
                                isError = false
                                if (s.twofaDowngradePending) onTwofaDowngradeDetected()
                                reload()
                            }.onFailure { err ->
                                pakeStatus = err.message?.removePrefix("msg=") ?: "PAKE sync failed."
                                isError = true
                            }
                        }
                    },
                    enabled = !busy && pakeCode.trim().length >= 6,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Sync via 6-Digit Code (No Camera)")
                }
                pakeStatus?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Paired Repeat Sync (No QR)", style = MaterialTheme.typography.titleMedium)
                val activePeers = devices.filter { !it.revoked }
                if (activePeers.isEmpty()) {
                    Text(
                        "No active paired Desktop peers yet. Pair via QR first.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        activePeers.forEach { p ->
                            FilterChip(
                                selected = selectedPeerId == p.deviceId,
                                onClick = { selectedPeerId = p.deviceId },
                                label = { Text(p.label) },
                            )
                        }
                    }
                    OutlinedTextField(
                        value = hostInput,
                        onValueChange = { hostInput = it },
                        label = { Text("Desktop LAN IP (e.g. 192.168.1.50)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = portInput,
                        onValueChange = { portInput = it.filter(Char::isDigit) },
                        label = { Text("Port") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            val peer = selectedPeerId ?: return@Button
                            val port = portInput.toUShortOrNull()
                            if (port == null || port == 0.toUShort()) {
                                statusMsg = "Enter a valid port (1–65535)."
                                isError = true
                                return@Button
                            }
                            busy = true
                            scope.launch {
                                when (val res = coordinator.syncPaired(epoch, peer, hostInput.trim(), port)) {
                                    is SyncOpResult.Success -> {
                                        val s = res.value
                                        statusMsg = "Synced with ${s.peerDeviceId} (sent ${s.itemsSent}, recv ${s.itemsReceived})."
                                        isError = false
                                        if (s.twofaDowngradePending) onTwofaDowngradeDetected()
                                        reload()
                                    }
                                    is SyncOpResult.RotationConflict -> {
                                        rotationConflictMsg = res.message
                                    }
                                    is SyncOpResult.ProfileMismatch -> {
                                        statusMsg = res.message
                                        isError = true
                                    }
                                    is SyncOpResult.Cancelled -> {
                                        statusMsg = "Sync cancelled."
                                        isError = false
                                    }
                                    is SyncOpResult.WrongMode -> {
                                        statusMsg = "QR is in 'pair' mode — switch Desktop to 'Sync Paired Phone'."
                                        isError = true
                                    }
                                    is SyncOpResult.Failure -> {
                                        statusMsg = res.message
                                        isError = true
                                    }
                                }
                                busy = false
                            }
                        },
                        enabled = !busy && selectedPeerId != null && hostInput.isNotBlank(),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                    ) {
                        Icon(Icons.Rounded.Sync, contentDescription = null)
                        Text("  Sync Now")
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Paired Devices", style = MaterialTheme.typography.titleMedium)
                if (devices.isEmpty()) {
                    Text("No paired devices recorded.", style = MaterialTheme.typography.bodySmall)
                } else {
                    devices.forEach { dev ->
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp).fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        "${dev.label}${if (dev.revoked) " (REVOKED)" else ""}",
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    Text(
                                        "FP: ${dev.pqVkFpSha3.take(16)}… · Epoch ${dev.peerDekEpoch}",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                if (!dev.revoked) {
                                    TextButton(onClick = { revokeTarget = dev }) {
                                        Text("Revoke", color = MaterialTheme.colorScheme.error)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("1-Way `.pqbak` Backup & Restore", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Export a post-quantum encrypted snapshot via SAF (zero cloud SDK). Always keep a matching pepper.key offline backup.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = { pqbakPasswordDialog = PqbakDialogMode.PendingExport },
                    enabled = !busy,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text("Export .pqbak Snapshot")
                }
                OutlinedButton(
                    onClick = { pqbakPasswordDialog = PqbakDialogMode.PendingImport },
                    enabled = !busy,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text("Import .pqbak into Active Profile")
                }
                OutlinedButton(
                    onClick = onOpenPepperExport,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text("Export pepper.key Recovery File")
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Syncthing Auto-Sync (Write-Once)", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Immutable `nk_<profile>_<dev>_<hlc>.pqbak` files eliminate SAF overwrite storms. Writes `.tmp` first (`.stignore` adds `*.tmp`) and prunes only this device's older files beyond latest 2.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                syncthingStatus?.let { st ->
                    Text(
                        ".stignore: ${if (st.stignoreReady) "Ready (*.tmp)" else "Pending"} · Own: ${st.ownFilesCount} · Peer: ${st.peerFilesCount}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                OutlinedTextField(
                    value = syncthingDir,
                    onValueChange = { syncthingDir = it },
                    label = { Text("Local Syncthing Staging Folder Path") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                val saved = container.engine.syncSyncthingSetDir(epoch, syncthingDir)
                                syncthingDir = saved
                                statusMsg = "Syncthing folder saved (.stignore verified)."
                                isError = false
                                reload()
                            }.onFailure { statusMsg = it.message; isError = true }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Save Folder") }
                    OutlinedButton(
                        onClick = { syncthingTreeLauncher.launch(null) },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Pick SAF Tree") }
                }
                Button(
                    onClick = {
                        busy = true
                        scope.launch {
                            runCatching {
                                withContext(Dispatchers.IO) {
                                    container.engine.syncSyncthingSyncNow(epoch)
                                }
                            }.onSuccess { r ->
                                statusMsg = "Exported ${r.exportedFile} (pruned ${r.prunedOwnCount}, validated ${r.peerFilesValidated}/${r.peerFilesFound} peer files)."
                                isError = false
                                reload()
                            }.onFailure {
                                statusMsg = it.message
                                isError = true
                            }
                            busy = false
                        }
                    },
                    enabled = !busy && syncthingDir.isNotBlank(),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Syncthing Sync Now") }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(
                        selected = false,
                        onClick = { SyncthingSafWorker.schedule(context, 15L, safTreeUri); statusMsg = "Scheduled Syncthing worker (15m)."; isError = false },
                        label = { Text("Auto 15m") },
                    )
                    FilterChip(
                        selected = false,
                        onClick = { SyncthingSafWorker.schedule(context, 60L, safTreeUri); statusMsg = "Scheduled Syncthing worker (1h)."; isError = false },
                        label = { Text("Auto 1h") },
                    )
                    FilterChip(
                        selected = false,
                        onClick = { SyncthingSafWorker.cancel(context); statusMsg = "Background Syncthing worker stopped."; isError = false },
                        label = { Text("Off") },
                    )
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainerLow, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Firewall & LAN Troubleshooting", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text(
                    "• Windows Firewall: allow NullKey Desktop on Private network only.\n" +
                        "• Router AP Isolation: disable guest/client isolation or use a phone hotspot.\n" +
                        "• Private VPN: WireGuard / Tailscale CGNAT (100.64.0.0/10) IPs are supported.\n" +
                        "• DNS names, loopback, link-local, and public IPs are blocked for security.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(modifier = Modifier.height(24.dp))
    }

    revokeTarget?.let { target ->
        SensitiveActionAuthSheet(
            container = container,
            epoch = epoch,
            captureProtection = captureProtection,
            title = "Revoke '${target.label}'?",
            description = "Verify with biometrics or Master Password. Revocation is permanent in `local_state.db`.",
            confirmLabel = "Revoke Peer",
            onDismiss = { revokeTarget = null },
            onAuthenticated = { pwBytes, _ ->
                revokeTarget = null
                runCatching {
                    container.engine.revokePairedDevice(epoch, pwBytes.copyOf(), target.deviceId)
                    reload()
                    statusMsg = "Revoked '${target.label}'."
                    isError = false
                }.onFailure {
                    statusMsg = it.message ?: "Failed revoking device."
                    isError = true
                }.also { pwBytes.fill(0) }
            },
        )
    }

    when (pqbakPasswordDialog) {
        PqbakDialogMode.PendingExport -> SensitiveActionAuthSheet(
            container = container,
            epoch = epoch,
            captureProtection = captureProtection,
            title = "Confirm `.pqbak` Export",
            description = "Verify with biometrics or Master Password before creating the PQ-sealed snapshot.",
            confirmLabel = "Choose Destination",
            onDismiss = { pqbakPasswordDialog = null },
            onAuthenticated = { pwBytes, _ ->
                pqbakPasswordDialog = PqbakDialogMode.Export(pwBytes)
                exportPqbakLauncher.launch("nullkey_vault_backup.pqbak")
            },
        )
        PqbakDialogMode.PendingImport -> PasswordConfirmDialog(
            captureProtection = captureProtection,
            title = "Confirm `.pqbak` Import",
            description = "Re-enter your Master Password. A pre-restore snapshot is saved automatically.",
            confirmLabel = "Choose `.pqbak` File",
            onDismiss = { pqbakPasswordDialog = null },
            onConfirm = { pwBytes ->
                pqbakPasswordDialog = PqbakDialogMode.Import(pwBytes)
                importPqbakLauncher.launch(arrayOf("*/*"))
            },
        )
        else -> Unit
    }

    rotationConflictMsg?.let { msg ->
        IncomingRotationWizardDialog(
            captureProtection = captureProtection,
            conflictMessage = msg,
            onStartRepair = {
                rotationConflictMsg = null
                onOpenQrSync()
            },
            onDismiss = { rotationConflictMsg = null },
        )
    }
}

/**
 * `SCR-28` Incoming `FullKeyRotation` Wizard modal.
 */
@Composable
fun IncomingRotationWizardDialog(
    captureProtection: Boolean,
    conflictMessage: String,
    onStartRepair: () -> Unit,
    onDismiss: () -> Unit,
) {
    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDismiss) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Peer Key Rotation Detected", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(conflictMessage, style = MaterialTheme.typography.bodyMedium)
            Text(
                "To prevent silent downgrade or key hijack, verify the Desktop fingerprint in person and scan a fresh QR session to complete rotation.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDismiss) { Text("Later") }
                Button(onClick = onStartRepair) { Text("Scan Fresh QR") }
            }
        }
    }
}

/**
 * `SCR-29` `TWOFA_DISABLED_BY_SYNC` Confirm Modal wired to `confirmTwofaDowngrade`.
 */
@Composable
fun TwofaDowngradeConfirmDialog(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onResolved: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDismiss) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Confirm 2FA Disable from Sync", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(
                "A paired peer disabled Login 2FA. Enter your Master Password to confirm disabling 2FA on this phone, or Keep 2FA Enabled.",
                style = MaterialTheme.typography.bodyMedium,
            )
            SecurePasswordField(
                value = password,
                onValueChange = { password = it; errorMsg = null },
                label = "Master Password",
                imeAction = ImeAction.Done,
            )
            errorMsg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        val pw = password.encodeToByteArray()
                        runCatching { container.engine.confirmTwofaDowngrade(epoch, pw.copyOf(), false) }
                            .onSuccess {
                                password = ""
                                onResolved("Kept Login 2FA enabled on this device.")
                            }
                            .onFailure { errorMsg = it.message }
                            .also { pw.fill(0) }
                    },
                    modifier = Modifier.weight(1f).height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Keep 2FA") }
                Button(
                    onClick = {
                        val pw = password.encodeToByteArray()
                        runCatching { container.engine.confirmTwofaDowngrade(epoch, pw.copyOf(), true) }
                            .onSuccess {
                                password = ""
                                onResolved("Login 2FA disabled as requested.")
                            }
                            .onFailure { errorMsg = it.message }
                            .also { pw.fill(0) }
                    },
                    modifier = Modifier.weight(1f).height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Accept Disable") }
            }
        }
    }
}

/**
 * Staged QR bootstrap unlock confirmation dialog (`commitBootstrap` / `discardBootstrap`).
 */
@Composable
fun BootstrapCommitDialog(
    captureProtection: Boolean,
    staged: BootstrapResultView,
    onCommit: (ByteArray) -> Unit,
    onDiscard: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDiscard) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Verify Staged Desktop Vault", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(
                "Received profile '${staged.profileName}' (${staged.profileId}).\n" +
                    "Server PQ FP: ${staged.serverFpSha3.take(24)}…\n" +
                    "Enter its Master Password to decrypt & commit this pairing.",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
            SecurePasswordField(
                value = password,
                onValueChange = { password = it },
                label = "Master Password",
                imeAction = ImeAction.Done,
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDiscard) { Text("Discard") }
                Button(
                    onClick = {
                        val pw = password.encodeToByteArray()
                        password = ""
                        onCommit(pw)
                    },
                    enabled = password.isNotEmpty(),
                ) { Text("Verify & Pair") }
            }
        }
    }
}

@Composable
private fun PasswordConfirmDialog(
    captureProtection: Boolean,
    title: String,
    description: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (ByteArray) -> Unit,
) {
    var pw by remember { mutableStateOf("") }
    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDismiss) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text(description, style = MaterialTheme.typography.bodySmall)
            SecurePasswordField(
                value = pw,
                onValueChange = { pw = it },
                label = "Master Password",
                imeAction = ImeAction.Done,
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDismiss) { Text("Cancel") }
                Button(
                    onClick = {
                        val bytes = pw.encodeToByteArray()
                        pw = ""
                        onConfirm(bytes)
                    },
                    enabled = pw.isNotEmpty(),
                ) { Text(confirmLabel) }
            }
        }
    }
}

private sealed interface PqbakDialogMode {
    data object PendingExport : PqbakDialogMode
    data object PendingImport : PqbakDialogMode
    data class Export(val passwordBytes: ByteArray) : PqbakDialogMode
    data class Import(val passwordBytes: ByteArray) : PqbakDialogMode
}

private fun wipeAndDelete(file: File) {
    runCatching {
        if (file.exists() && file.length() in 1L..(1024L * 1024L)) {
            file.writeBytes(ByteArray(file.length().toInt()))
        }
        file.delete()
    }
}
