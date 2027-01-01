package com.nullkey.vault.ui.screens

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.view.SurfaceView
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.common.MediaMetadata
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.DefaultLoadControl
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import coil3.ImageLoader
import coil3.compose.AsyncImage
import coil3.request.CachePolicy
import coil3.request.ImageRequest
import coil3.request.allowHardware
import com.nullkey.vault.AppContainer
import com.nullkey.vault.qsafe.SafeImageFetcher
import com.nullkey.vault.qsafe.SafeImageRef
import com.nullkey.vault.qsafe.SafeMediaDataSource
import com.nullkey.vault.qsafe.SafePdfProxyHandle
import com.nullkey.vault.qsafe.SafSafeStorageBridge
import com.nullkey.vault.ui.components.PreferenceSwitchRow
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.SecurePasswordField
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.QsafeBinaryPeekView
import uniffi.apm_mobile_ffi.QsafeEntryView
import uniffi.apm_mobile_ffi.QsafeIntegrityView
import uniffi.apm_mobile_ffi.QsafeSummaryView
import uniffi.apm_mobile_ffi.QsafeTextPreviewView
import uniffi.apm_mobile_ffi.SafeFdEntry
import java.io.File
import java.util.UUID

/**
 * `SCR-21` Quantum Safe Home & Browser (`.nksafe`):
 * - Registry lives inside the encrypted vault (`qsafe_anchors` fail-closed anti-rollback!).
 * - App-Private `.nksafe` create/open/encrypt/export (Rust enforces `no_copy`!).
 * - Clear guidance that USB-C OTG / SD SAF trees use `SafeStorage` read/stream first.
 */
@Composable
fun QuantumSafeHomeScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onOpenPreview: (safeId: String, entry: QsafeEntryView) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var safes by remember { mutableStateOf<List<QsafeSummaryView>>(emptyList()) }
    var activeSafeId by remember { mutableStateOf<String?>(null) }
    var currentParentId by remember { mutableStateOf<String?>(null) }
    var entries by remember { mutableStateOf<List<QsafeEntryView>>(emptyList()) }
    var integrity by remember { mutableStateOf<QsafeIntegrityView?>(null) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    var showCreateDialog by remember { mutableStateOf(false) }
    var showRegisterDialog by remember { mutableStateOf(false) }
    var pendingSafUri by remember { mutableStateOf<Uri?>(null) }
    var pendingSafPw by remember { mutableStateOf("") }
    var unlockTarget by remember { mutableStateOf<QsafeSummaryView?>(null) }
    var importNoCopy by remember { mutableStateOf(false) }

    val openSafTreeLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION,
            )
        }
        pendingSafUri = uri
        pendingSafPw = ""
    }

    fun reloadSafes() {
        runCatching { container.engine.qsafeListRegistered(epoch) }
            .onSuccess { list ->
                safes = list
                if (activeSafeId != null && list.none { it.safeId == activeSafeId && it.isUnlocked }) {
                    activeSafeId = null
                    entries = emptyList()
                }
            }
            .onFailure {
                statusMsg = it.message
                isError = true
            }
    }

    fun reloadEntries() {
        val sid = activeSafeId ?: return
        runCatching { container.engine.qsafeListEntries(epoch, sid, currentParentId) }
            .onSuccess { entries = it }
            .onFailure {
                statusMsg = it.message
                isError = true
            }
    }

    LaunchedEffect(epoch) { reloadSafes() }
    LaunchedEffect(activeSafeId, currentParentId) { reloadEntries() }

    val importFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        val sid = activeSafeId ?: return@rememberLauncherForActivityResult
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val tmp = File(context.cacheDir, "qsafe_in_${UUID.randomUUID()}.bin")
            try {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { inp ->
                        tmp.outputStream().use { out -> inp.copyTo(out) }
                    } ?: error("Cannot read selected file.")
                }
                val added = withContext(Dispatchers.IO) {
                    container.engine.qsafeEncryptFile(epoch, sid, tmp.absolutePath, currentParentId, importNoCopy)
                }
                statusMsg = "Encrypted $added file(s) into Quantum Safe."
                isError = false
                reloadSafes()
                reloadEntries()
            } catch (t: Throwable) {
                statusMsg = t.message ?: "Failed encrypting file."
                isError = true
            } finally {
                runCatching {
                    if (tmp.exists() && tmp.length() in 1L..(1024L * 1024L)) {
                        tmp.writeBytes(ByteArray(tmp.length().toInt()))
                    }
                    tmp.delete()
                }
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
            IconButton(onClick = {
                if (activeSafeId != null && currentParentId != null) {
                    currentParentId = null
                } else {
                    onBack()
                }
            }) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Text("Quantum Safe (.nksafe)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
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
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Registered Safes", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { showCreateDialog = true }, modifier = Modifier.weight(1f)) {
                        Text("Create Safe")
                    }
                    OutlinedButton(onClick = { showRegisterDialog = true }, modifier = Modifier.weight(1f)) {
                        Text("Open Folder")
                    }
                }
                OutlinedButton(
                    onClick = { openSafTreeLauncher.launch(null) },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) {
                    Text("Open USB / SD Card (SAF Read-Only Stream)")
                }
                if (safes.isEmpty()) {
                    Text(
                        "No `.nksafe` containers registered yet. Create one in App-Private storage or point to a synced folder.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    safes.forEach { s ->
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
                                    Text(s.label, style = MaterialTheme.typography.titleSmall)
                                    Text(
                                        "${s.mode} · Anchor seq: ${s.anchorSeq ?: "—"}",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                if (s.isUnlocked) {
                                    Row {
                                        TextButton(onClick = { activeSafeId = s.safeId; currentParentId = null }) {
                                            Text("Browse")
                                        }
                                        IconButton(onClick = {
                                            container.engine.qsafeLock(s.safeId)
                                            container.safeChunkCache.clear()
                                            reloadSafes()
                                        }) {
                                            Icon(Icons.Rounded.Lock, contentDescription = "Lock Safe")
                                        }
                                    }
                                } else {
                                    TextButton(onClick = { unlockTarget = s }) {
                                        Icon(Icons.Rounded.LockOpen, contentDescription = null)
                                        Text(" Unlock")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        activeSafeId?.let { sid ->
            Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Safe Entries", style = MaterialTheme.typography.titleMedium)
                        TextButton(onClick = {
                            runCatching { container.engine.qsafeVerifyIntegrity(epoch, sid, true) }
                                .onSuccess {
                                    integrity = it
                                    statusMsg = if (it.ok) "Integrity OK (seq ${it.manifestSeq}, ${it.checkedEntries} checked)." else "INTEGRITY ALERT!"
                                    isError = !it.ok
                                }
                                .onFailure { statusMsg = it.message; isError = true }
                        }) {
                            Icon(Icons.Rounded.Shield, contentDescription = null)
                            Text(" Verify")
                        }
                    }

                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = importNoCopy, onCheckedChange = { importNoCopy = it })
                            Text("Mark new files `no_copy`", style = MaterialTheme.typography.bodySmall)
                        }
                        Button(onClick = { importFileLauncher.launch(arrayOf("*/*")) }) {
                            Text("Encrypt File")
                        }
                    }

                    integrity?.let { rep ->
                        if (!rep.ok) {
                            Text(
                                "Rollback=${rep.anchorRollbackDetected}, HashMismatch=${rep.manifestHashMismatch}, Missing=${rep.missingBlobsCount}, Corrupt=${rep.corruptedBlobsCount}",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }

                    if (entries.isEmpty()) {
                        Text("Empty folder.", style = MaterialTheme.typography.bodySmall)
                    } else {
                        entries.forEach { entry ->
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                onClick = {
                                    if (entry.kind == "folder") {
                                        currentParentId = entry.id
                                    } else {
                                        onOpenPreview(sid, entry)
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier.padding(12.dp).fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Icon(
                                            if (entry.kind == "folder") Icons.Rounded.Folder else Icons.Rounded.InsertDriveFile,
                                            contentDescription = null,
                                        )
                                        Column(modifier = Modifier.padding(start = 10.dp).weight(1f)) {
                                            Text(entry.name, style = MaterialTheme.typography.titleSmall)
                                            Text(
                                                "${entry.category} · ${entry.plainSize} B${if (entry.noCopy) " · NO_COPY" else ""}",
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                    }
                                    if (entry.kind == "file") {
                                        PreferenceSwitchRow(
                                            title = "No-copy protection",
                                            subtitle = "Blocks exporting a plaintext copy",
                                            checked = entry.noCopy,
                                            onCheckedChange = { flag ->
                                                runCatching {
                                                    container.engine.qsafeSetNoCopy(epoch, sid, entry.id, flag)
                                                    reloadEntries()
                                                }.onFailure { statusMsg = it.message; isError = true }
                                            },
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainerLow, modifier = Modifier.fillMaxWidth()) {
            Text(
                "Fail-closed anti-rollback checks `qsafe_anchors` on every unlock. Unplugging USB-C immediately locks open Safes and zeros the in-memory chunk cache. `no_copy` is enforced in Rust.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(14.dp),
            )
        }
    }

    pendingSafUri?.let { safUri ->
        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = { pendingSafUri = null; pendingSafPw = "" },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Unlock USB / SD Safe (SAF)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Text(
                    "Streams encrypted `.nkblob` files read-only via seekable `ParcelFileDescriptor` (`pread`). Zero temp plaintext on disk.",
                    style = MaterialTheme.typography.bodySmall,
                )
                SecurePasswordField(
                    value = pendingSafPw,
                    onValueChange = { pendingSafPw = it },
                    label = "Safe Password",
                    imeAction = ImeAction.Done,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { pendingSafUri = null; pendingSafPw = "" }, modifier = Modifier.weight(1f)) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            val pwBytes = pendingSafPw.encodeToByteArray()
                            pendingSafPw = ""
                            pendingSafUri = null
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    val bridge = SafSafeStorageBridge(context, safUri)
                                    val detached = mutableListOf<SafeFdEntry>()
                                    var ownershipTransferred = false
                                    try {
                                        bridge.indexSafeTree()
                                        for (rel in bridge.listIndexedRelPaths()) {
                                            if (rel == "safe.header.json" || rel == "manifest.nkidx" || rel.startsWith("blobs/")) {
                                                detached.add(SafeFdEntry(rel, bridge.detachReadOnlyFd(rel)))
                                            }
                                        }
                                        ownershipTransferred = true
                                        Result.success(
                                            container.engine.qsafeUnlockFromSaf(
                                                epoch,
                                                safUri.toString(),
                                                detached,
                                                pwBytes.copyOf(),
                                            ),
                                        )
                                    } catch (t: Throwable) {
                                        if (!ownershipTransferred) {
                                            detached.forEach { fd ->
                                                runCatching { android.os.ParcelFileDescriptor.adoptFd(fd.rawFd).close() }
                                            }
                                        }
                                        Result.failure(t)
                                    } finally {
                                        pwBytes.fill(0)
                                        bridge.close()
                                    }
                                }
                                res.onSuccess {
                                    activeSafeId = it.safeId
                                    currentParentId = null
                                    statusMsg = "Unlocked SAF Safe '${it.label}' (read-only stream)."
                                    isError = false
                                    reloadSafes()
                                }.onFailure {
                                    statusMsg = it.message ?: "Failed unlocking SAF Safe."
                                    isError = true
                                }
                            }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Unlock SAF") }
                }
            }
        }
    }

    if (showCreateDialog) {
        CreateSafeDialog(
            captureProtection = captureProtection,
            defaultDir = File(context.filesDir, "safes/safe_${UUID.randomUUID().toString().take(8)}").absolutePath,
            onDismiss = { showCreateDialog = false },
            onCreate = { path, label, mode, pwBytes ->
                showCreateDialog = false
                scope.launch {
                    val res = withContext(Dispatchers.Default) {
                        try {
                            Result.success(container.engine.qsafeCreateLocal(epoch, path, label, pwBytes.copyOf(), mode, false))
                        } catch (t: Throwable) {
                            Result.failure(t)
                        } finally {
                            pwBytes.fill(0)
                        }
                    }
                    res.onSuccess {
                        activeSafeId = it.safeId
                        currentParentId = null
                        statusMsg = "Created Safe '${it.label}'."
                        isError = false
                        reloadSafes()
                    }.onFailure {
                        statusMsg = it.message
                        isError = true
                    }
                }
            },
        )
    }

    if (showRegisterDialog) {
        RegisterSafeDialog(
            captureProtection = captureProtection,
            onDismiss = { showRegisterDialog = false },
            onRegister = { path ->
                showRegisterDialog = false
                runCatching { container.engine.qsafeRegisterLocal(epoch, path, null) }
                    .onSuccess {
                        statusMsg = "Registered '${it.label}'."
                        isError = false
                        reloadSafes()
                    }
                    .onFailure { statusMsg = it.message; isError = true }
            },
        )
    }

    unlockTarget?.let { target ->
        UnlockSafeDialog(
            captureProtection = captureProtection,
            safe = target,
            onDismiss = { unlockTarget = null },
            onUnlock = { pwBytes ->
                unlockTarget = null
                scope.launch {
                    val res = withContext(Dispatchers.Default) {
                        try {
                            Result.success(container.engine.qsafeUnlock(epoch, target.safeId, pwBytes.copyOf()))
                        } catch (t: Throwable) {
                            Result.failure(t)
                        } finally {
                            pwBytes.fill(0)
                        }
                    }
                    res.onSuccess {
                        activeSafeId = it.safeId
                        currentParentId = null
                        statusMsg = "Unlocked '${it.label}' (${it.entryCount} entries)."
                        isError = false
                        reloadSafes()
                    }.onFailure {
                        statusMsg = it.message ?: "Unlock rejected (wrong password or rollback/fork detected)."
                        isError = true
                    }
                }
            },
        )
    }
}

/**
 * `SCR-22` Quantum Safe Zero-Disk Preview Viewer:
 * - Video / Audio: `ExoPlayer` (`DefaultLoadControl <= 24 MiB`) + `SurfaceView.setSecure(true)`
 *   + [SafeMediaDataSource] (zero plaintext temp files, hidden `MediaMetadata` title!).
 * - PDF: `StorageManager.openProxyFileDescriptor()` seekable FD (NEVER `createPipe()`!) + `PdfRenderer`.
 * - Image: Coil 3 `AsyncImage` backed by [SafeImageFetcher] (`allowHardware(false)`, caches DISABLED).
 * - Text / Key & Hex: honors `no_copy` (`DisableSelection` + hides Export button).
 */
@OptIn(UnstableApi::class)
@Composable
fun QuantumSafePreviewScreen(
    container: AppContainer,
    epoch: ULong,
    safeId: String,
    entry: QsafeEntryView,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var statusMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                }
                Text(
                    if (entry.noCopy) "Protected Preview" else entry.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
            }
            if (!entry.noCopy) {
                TextButton(onClick = {
                    scope.launch {
                        val outDir = File(context.getExternalFilesDir(null) ?: context.filesDir, "qsafe_exports").absolutePath
                        runCatching {
                            withContext(Dispatchers.IO) {
                                container.engine.qsafeExportEntry(epoch, safeId, entry.id, outDir)
                            }
                        }.onSuccess {
                            Toast.makeText(context, "Exported to $outDir", Toast.LENGTH_SHORT).show()
                        }.onFailure {
                            statusMsg = it.message
                        }
                    }
                }) {
                    Text("Export")
                }
            }
        }

        statusMsg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

        when (entry.category) {
            "video", "audio" -> {
                val player = remember(safeId, entry.id) {
                    val loadControl = DefaultLoadControl.Builder()
                        .setTargetBufferBytes(24 * 1024 * 1024)
                        .setBufferDurationsMs(1500, 15000, 1000, 1500)
                        .build()
                    val dsFactory = SafeMediaDataSource.Factory(
                        engine = container.engine,
                        epoch = epoch,
                        safeId = safeId,
                        entryId = entry.id,
                        plainSize = entry.plainSize.toLong(),
                        cache = container.safeChunkCache,
                    )
                    // Never expose real filename inside MediaSession / lockscreen metadata!
                    val mediaItem = MediaItem.Builder()
                        .setUri("nksafe://$safeId/${entry.id}")
                        .setMediaMetadata(MediaMetadata.Builder().setTitle("NullKey Safe Media").build())
                        .build()
                    val source = ProgressiveMediaSource.Factory(dsFactory).createMediaSource(mediaItem)
                    ExoPlayer.Builder(context)
                        .setLoadControl(loadControl)
                        .build()
                        .apply {
                            setMediaSource(source)
                            prepare()
                            playWhenReady = true
                        }
                }
                DisposableEffect(player) {
                    onDispose {
                        player.release()
                        container.safeChunkCache.clear()
                    }
                }
                AndroidView(
                    factory = { ctx ->
                        PlayerView(ctx).apply {
                            this.player = player
                            (videoSurfaceView as? SurfaceView)?.setSecure(true)
                        }
                    },
                    modifier = Modifier.fillMaxWidth().height(320.dp),
                )
            }

            "pdf" -> {
                var pageIndex by remember { mutableIntStateOf(0) }
                var pageCount by remember { mutableIntStateOf(0) }
                var pageBitmap by remember { mutableStateOf<Bitmap?>(null) }

                val handle = remember(safeId, entry.id) {
                    runCatching {
                        SafePdfProxyHandle.open(
                            context = context,
                            engine = container.engine,
                            epoch = epoch,
                            safeId = safeId,
                            entryId = entry.id,
                            plainSize = entry.plainSize.toLong(),
                        )
                    }.onFailure { statusMsg = it.message }.getOrNull()
                }
                val renderer = remember(handle) {
                    handle?.let { runCatching { PdfRenderer(it.pfd) }.onFailure { statusMsg = it.message }.getOrNull() }
                }

                DisposableEffect(handle, renderer) {
                    onDispose {
                        pageBitmap?.recycle()
                        pageBitmap = null
                        runCatching { renderer?.close() }
                        handle?.close()
                    }
                }

                LaunchedEffect(renderer, pageIndex) {
                    val r = renderer ?: return@LaunchedEffect
                    pageCount = r.pageCount
                    if (r.pageCount > 0) {
                        val safeIdx = pageIndex.coerceIn(0, r.pageCount - 1)
                        val rendered = withContext(Dispatchers.IO) {
                            r.openPage(safeIdx).use { p ->
                                val bmp = Bitmap.createBitmap(
                                    p.width.coerceAtLeast(1),
                                    p.height.coerceAtLeast(1),
                                    Bitmap.Config.ARGB_8888,
                                )
                                p.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                                bmp
                            }
                        }
                        pageBitmap?.recycle()
                        pageBitmap = rendered
                    }
                }

                pageBitmap?.let { bmp ->
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "PDF page ${pageIndex + 1}",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                    )
                }
                if (pageCount > 0) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        OutlinedButton(onClick = { pageIndex = (pageIndex - 1).coerceAtLeast(0) }, enabled = pageIndex > 0) {
                            Text("Prev")
                        }
                        Text("Page ${pageIndex + 1} / $pageCount", style = MaterialTheme.typography.bodyMedium)
                        OutlinedButton(onClick = { pageIndex = (pageIndex + 1).coerceAtMost(pageCount - 1) }, enabled = pageIndex < pageCount - 1) {
                            Text("Next")
                        }
                    }
                }
            }

            "image" -> {
                val imageLoader = remember(container) {
                    ImageLoader.Builder(context)
                        .components {
                            add(SafeImageFetcher.Factory(container.engine, container.safeChunkCache))
                        }
                        .memoryCachePolicy(CachePolicy.DISABLED)
                        .diskCachePolicy(CachePolicy.DISABLED)
                        .build()
                }
                DisposableEffect(imageLoader) {
                    onDispose { imageLoader.shutdown() }
                }
                val request = remember(safeId, entry.id) {
                    ImageRequest.Builder(context)
                        .data(SafeImageRef(epoch, safeId, entry.id, entry.plainSize.toLong()))
                        .allowHardware(false)
                        .memoryCachePolicy(CachePolicy.DISABLED)
                        .diskCachePolicy(CachePolicy.DISABLED)
                        .build()
                }
                AsyncImage(
                    model = request,
                    imageLoader = imageLoader,
                    contentDescription = if (entry.noCopy) "Protected image" else entry.name,
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                )
            }

            "text", "key" -> {
                var textPreview by remember { mutableStateOf<QsafeTextPreviewView?>(null) }
                LaunchedEffect(safeId, entry.id) {
                    runCatching {
                        withContext(Dispatchers.IO) {
                            container.engine.qsafePreviewText(epoch, safeId, entry.id)
                        }
                    }.onSuccess { textPreview = it }
                        .onFailure { statusMsg = it.message }
                }
                textPreview?.let { p ->
                    val content = remember(p) {
                        val s = p.contentUtf8.decodeToString()
                        p.contentUtf8.fill(0)
                        s
                    }
                    Surface(shape = RoundedCornerShape(16.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.weight(1f).fillMaxWidth()) {
                        Column(modifier = Modifier.verticalScroll(rememberScrollState()).padding(14.dp)) {
                            if (p.noCopy) {
                                DisableSelection {
                                    Text(content, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                }
                            } else {
                                SelectionContainer {
                                    Text(content, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                }
            }

            else -> {
                var hexPeek by remember { mutableStateOf<QsafeBinaryPeekView?>(null) }
                LaunchedEffect(safeId, entry.id) {
                    runCatching {
                        withContext(Dispatchers.IO) {
                            container.engine.qsafePreviewHex(epoch, safeId, entry.id)
                        }
                    }.onSuccess { hexPeek = it }
                        .onFailure { statusMsg = it.message }
                }
                hexPeek?.let { h ->
                    Surface(shape = RoundedCornerShape(16.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.weight(1f).fillMaxWidth()) {
                        Text(
                            h.hexDump,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.verticalScroll(rememberScrollState()).padding(14.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CreateSafeDialog(
    captureProtection: Boolean,
    defaultDir: String,
    onDismiss: () -> Unit,
    onCreate: (path: String, label: String, mode: String, pwBytes: ByteArray) -> Unit,
) {
    var path by remember { mutableStateOf(defaultDir) }
    var label by remember { mutableStateOf("My Quantum Safe") }
    var mode by remember { mutableStateOf("dual_lock") }
    var pw by remember { mutableStateOf("") }

    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDismiss) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Create Quantum Safe", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            OutlinedTextField(value = label, onValueChange = { label = it }, label = { Text("Safe Label") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = path, onValueChange = { path = it }, label = { Text("Directory Path") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("dual_lock" to "Dual-Lock", "vault_bound" to "Vault-Bound", "portable_password" to "Portable").forEach { (id, text) ->
                    FilterChip(selected = mode == id, onClick = { mode = id }, label = { Text(text) })
                }
            }
            SecurePasswordField(
                value = pw,
                onValueChange = { pw = it },
                label = "Safe Password (min 8 chars)",
                imeAction = ImeAction.Done,
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDismiss) { Text("Cancel") }
                Button(
                    onClick = {
                        val bytes = pw.encodeToByteArray()
                        pw = ""
                        onCreate(path, label, mode, bytes)
                    },
                    enabled = pw.length >= 8 && label.isNotBlank() && path.isNotBlank(),
                ) { Text("Create") }
            }
        }
    }
}

@Composable
private fun RegisterSafeDialog(
    captureProtection: Boolean,
    onDismiss: () -> Unit,
    onRegister: (path: String) -> Unit,
) {
    var path by remember { mutableStateOf("") }
    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDismiss) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Open Existing `.nksafe`", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            OutlinedTextField(value = path, onValueChange = { path = it }, label = { Text("Folder containing safe.header.json") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDismiss) { Text("Cancel") }
                Button(onClick = { onRegister(path) }, enabled = path.isNotBlank()) { Text("Register") }
            }
        }
    }
}

@Composable
private fun UnlockSafeDialog(
    captureProtection: Boolean,
    safe: QsafeSummaryView,
    onDismiss: () -> Unit,
    onUnlock: (ByteArray) -> Unit,
) {
    var pw by remember { mutableStateOf("") }
    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDismiss) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Unlock '${safe.label}'", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            SecurePasswordField(
                value = pw,
                onValueChange = { pw = it },
                label = "Safe Password",
                imeAction = ImeAction.Done,
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDismiss) { Text("Cancel") }
                Button(
                    onClick = {
                        val bytes = pw.encodeToByteArray()
                        pw = ""
                        onUnlock(bytes)
                    },
                    enabled = pw.isNotEmpty(),
                ) { Text("Unlock") }
            }
        }
    }
}
