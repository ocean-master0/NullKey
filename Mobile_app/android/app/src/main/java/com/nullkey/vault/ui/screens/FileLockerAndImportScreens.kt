package com.nullkey.vault.ui.screens

import android.content.Context
import android.graphics.BitmapFactory
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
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
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.cleanUserMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.OtpMigrationPreviewView
import uniffi.apm_mobile_ffi.VaultFileView
import uniffi.apm_mobile_ffi.VaultImportPreviewView
import java.io.File
import java.util.UUID

private const val MAX_LOCKER_PICK_BYTES = 50L * 1024L * 1024L
private const val MAX_IMPORT_PICK_BYTES = 25L * 1024L * 1024L

private fun queryDisplayName(context: Context, uri: Uri, fallback: String): String {
    val raw = runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }.getOrNull()
    val safe = raw?.trim()?.replace(Regex("[\\\\/\\x00]"), "_").orEmpty()
    return safe.ifBlank { fallback }.take(160)
}

private fun copySafUriBounded(
    context: Context,
    uri: Uri,
    subdir: String,
    filename: String,
    maxBytes: Long,
): File {
    val dir = File(context.cacheDir, "$subdir/${UUID.randomUUID()}").apply { mkdirs() }
    val dest = File(dir, filename)
    try {
        context.contentResolver.openInputStream(uri)?.use { input ->
            dest.outputStream().use { out ->
                val buf = ByteArray(16 * 1024)
                var total = 0L
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > maxBytes) {
                        error("Selected file exceeds ${maxBytes / (1024L * 1024L)} MiB safety limit.")
                    }
                    out.write(buf, 0, n)
                }
            }
        } ?: error("Cannot open selected document.")
        return dest
    } catch (t: Throwable) {
        bestEffortWipe(dir)
        throw t
    }
}

private fun bestEffortWipe(target: File) {
    runCatching {
        if (target.isFile) {
            val len = target.length()
            if (len in 1..4_194_304L) {
                target.writeBytes(ByteArray(len.toInt()))
            }
            target.delete()
        } else if (target.isDirectory) {
            target.listFiles()?.forEach { bestEffortWipe(it) }
            target.delete()
        }
    }
}

private fun formatFileBytes(bytes: ULong): String {
    val b = bytes.toLong()
    return when {
        b < 1024L -> "$b B"
        b < 1024L * 1024L -> String.format("%.1f KiB", b / 1024.0)
        else -> String.format("%.2f MiB", b / (1024.0 * 1024.0))
    }
}

private fun isImageName(name: String): Boolean {
    val lower = name.lowercase()
    return lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".webp")
}

private fun isTextName(name: String): Boolean {
    val lower = name.lowercase()
    return lower.endsWith(".txt") || lower.endsWith(".md") || lower.endsWith(".json") ||
        lower.endsWith(".csv") || lower.endsWith(".pem") || lower.endsWith(".pub") ||
        lower.endsWith(".key") || lower.endsWith(".asc") || lower.endsWith(".gpg")
}

/**
 * `Phase 6A` / `SCR-25`: Encrypted File Locker (`NKFILE1` 64 KiB XChaCha20-Poly1305 chunks).
 * Uses SAF pickers (`SuppressAutoLockGuard`) + shredded cache staging + `FLAG_SECURE` modal preview.
 */
@Composable
fun FileLockerScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var files by remember { mutableStateOf<List<VaultFileView>>(emptyList()) }
    var notesInput by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }
    var previewTitle by remember { mutableStateOf<String?>(null) }
    var previewText by remember { mutableStateOf<String?>(null) }
    var previewImage by remember { mutableStateOf<android.graphics.Bitmap?>(null) }
    var pendingExportId by remember { mutableStateOf<String?>(null) }
    var pendingDelete by remember { mutableStateOf<VaultFileView?>(null) }

    BackHandler(onBack = onBack)

    fun reload() {
        runCatching { container.engine.lockerListFiles(epoch) }
            .onSuccess { files = it }
            .onFailure { statusMsg = it.cleanUserMessage("Failed loading locker."); isError = true }
    }

    LaunchedEffect(epoch) { reload() }

    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        statusMsg = null
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                var staged: File? = null
                try {
                    val name = queryDisplayName(context, uri, "document.bin")
                    staged = copySafUriBounded(context, uri, "locker_in", name, MAX_LOCKER_PICK_BYTES)
                    Result.success(
                        container.engine.lockerImportFile(
                            expectedEpoch = epoch,
                            sourcePath = staged.absolutePath,
                            notes = notesInput.trim(),
                            shredSource = true,
                        ),
                    )
                } catch (t: Throwable) {
                    Result.failure(t)
                } finally {
                    staged?.parentFile?.let { bestEffortWipe(it) }
                }
            }
            busy = false
            res.onSuccess {
                notesInput = ""
                statusMsg = "Locked '${it.file.filename}' (${formatFileBytes(it.file.plainSizeBytes)})."
                isError = false
                reload()
            }.onFailure {
                statusMsg = it.cleanUserMessage("Import failed.")
                isError = true
            }
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val fileId = pendingExportId
        pendingExportId = null
        if (uri == null || fileId == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                val outDir = File(context.cacheDir, "locker_out/${UUID.randomUUID()}").apply { mkdirs() }
                val tmp = File(outDir, "export.bin")
                try {
                    val origName = container.engine.lockerExportDecrypted(epoch, fileId, tmp.absolutePath)
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        tmp.inputStream().use { inp -> inp.copyTo(out) }
                    } ?: error("Cannot write destination document.")
                    Result.success(origName)
                } catch (t: Throwable) {
                    Result.failure(t)
                } finally {
                    bestEffortWipe(outDir)
                }
            }
            busy = false
            res.onSuccess {
                statusMsg = "Exported '$it' (temp staging wiped)."
                isError = false
            }.onFailure {
                statusMsg = it.cleanUserMessage("Export failed.")
                isError = true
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
            Text("Encrypted File Locker", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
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

        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("Lock Document or Key (<= 50 MiB)", style = MaterialTheme.typography.titleMedium)
                }
                Text(
                    "Encrypted with 64 KiB XChaCha20-Poly1305 chunks + SHA-256 verification. Staging copy is wiped immediately.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = notesInput,
                    onValueChange = { notesInput = it },
                    label = { Text("Notes (optional, encrypted)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                NkPrimaryButton(
                    text = if (busy) "Processing…" else "Pick & Encrypt File",
                    icon = Icons.Rounded.FileUpload,
                    enabled = !busy,
                    onClick = {
                        container.acquireSuppressAutoLock(120_000L)
                        importLauncher.launch(arrayOf("*/*"))
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        Text("Locked Files (${files.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)

        if (files.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    "No files locked yet. Store recovery codes, SSH keys, PDFs, or ID scans safely inside your encrypted vault.",
                    modifier = Modifier.padding(16.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            files.forEach { f ->
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(f.filename, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        Text(
                            "${f.mimeHint} · ${formatFileBytes(f.plainSizeBytes)} · ${f.chunkCount} chunk(s)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (f.notes.isNotBlank()) {
                            Text(f.notes, style = MaterialTheme.typography.bodySmall)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (f.isTextPreviewable && (isTextName(f.filename) || isImageName(f.filename))) {
                                NkOutlinedButton(
                                    text = "Preview",
                                    icon = Icons.Rounded.Visibility,
                                    compact = true,
                                    enabled = !busy,
                                    onClick = {
                                        busy = true
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) {
                                                runCatching {
                                                    if (isImageName(f.filename)) {
                                                        val b = container.engine.lockerPreviewBytes(epoch, f.id)
                                                        try {
                                                            val opts = BitmapFactory.Options().apply {
                                                                inPreferredConfig = android.graphics.Bitmap.Config.ARGB_8888
                                                            }
                                                            val bmp = BitmapFactory.decodeByteArray(
                                                                b.contentBytes,
                                                                0,
                                                                b.contentBytes.size,
                                                                opts,
                                                            ) ?: error("Unable to decode image preview.")
                                                            Triple(b.filename, null, bmp)
                                                        } finally {
                                                            b.contentBytes.fill(0)
                                                        }
                                                    } else {
                                                        val bytes = container.engine.lockerPreviewText(epoch, f.id)
                                                        try {
                                                            Triple(f.filename, bytes.decodeToString(), null)
                                                        } finally {
                                                            bytes.fill(0)
                                                        }
                                                    }
                                                }
                                            }
                                            busy = false
                                            res.onSuccess { (title, txt, bmp) ->
                                                previewTitle = title
                                                previewText = txt
                                                previewImage = bmp
                                            }.onFailure {
                                                statusMsg = it.cleanUserMessage("Preview failed.")
                                                isError = true
                                            }
                                        }
                                    },
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            NkOutlinedButton(
                                text = "Save As",
                                icon = Icons.Rounded.Download,
                                compact = true,
                                enabled = !busy,
                                onClick = {
                                    pendingExportId = f.id
                                    container.acquireSuppressAutoLock(120_000L)
                                    exportLauncher.launch(f.filename)
                                },
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { pendingDelete = f }, enabled = !busy) {
                                Icon(Icons.Rounded.Delete, contentDescription = "Delete", tint = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(24.dp))
    }

    if (previewTitle != null) {
        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = {
                previewImage?.recycle()
                previewImage = null
                previewText = null
                previewTitle = null
            },
        ) {
            Column(
                modifier = Modifier
                    .padding(18.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(previewTitle.orEmpty(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                previewImage?.let { bmp ->
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = previewTitle,
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.fillMaxWidth().height(320.dp),
                    )
                }
                previewText?.let { txt ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            txt,
                            modifier = Modifier.padding(12.dp),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
                NkPrimaryButton(
                    text = "Close & Clear",
                    compact = true,
                    onClick = {
                        previewImage?.recycle()
                        previewImage = null
                        previewText = null
                        previewTitle = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }

    pendingDelete?.let { target ->
        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = { pendingDelete = null },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Delete Locked File?", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Text("Permanently remove '${target.filename}' and its encrypted .nkblob from this vault?", style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NkOutlinedButton(
                        text = "Cancel",
                        compact = true,
                        onClick = { pendingDelete = null },
                        modifier = Modifier.weight(1f),
                    )
                    NkPrimaryButton(
                        text = "Delete",
                        compact = true,
                        onClick = {
                            val id = target.id
                            pendingDelete = null
                            runCatching { container.engine.lockerDeleteFile(epoch, id) }
                                .onSuccess { statusMsg = "Deleted locked file."; isError = false; reload() }
                                .onFailure { statusMsg = it.cleanUserMessage("Delete failed."); isError = true }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

/**
 * `Phase 6B`: Bulk Import for Google Authenticator `otpauth-migration://` QR/URI
 * + Chrome CSV, Bitwarden JSON, KeePass 2.x XML, and Generic CSV (`<= 25 MiB`).
 */
@Composable
fun BulkImportScreen(
    container: AppContainer,
    epoch: ULong,
    initialMigrationUri: String? = null,
    onScanMigrationQr: () -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var mode by remember { mutableStateOf(if (!initialMigrationUri.isNullOrBlank()) "totp" else "vault") }
    var conflictPolicy by remember { mutableStateOf("skip") }
    var formatHint by remember { mutableStateOf("auto") }
    var migrationUri by remember { mutableStateOf(initialMigrationUri.orEmpty()) }
    var migrationPreview by remember { mutableStateOf<OtpMigrationPreviewView?>(null) }
    var stagedImportPath by remember { mutableStateOf<String?>(null) }
    var vaultPreview by remember { mutableStateOf<VaultImportPreviewView?>(null) }
    var busy by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    BackHandler {
        stagedImportPath?.let { File(it).parentFile?.let(::bestEffortWipe) }
        stagedImportPath = null
        onBack()
    }

    LaunchedEffect(initialMigrationUri) {
        if (!initialMigrationUri.isNullOrBlank()) {
            val bytes = initialMigrationUri.encodeToByteArray()
            try {
                migrationPreview = container.engine.previewOtpauthMigration(bytes.copyOf())
            } catch (t: Throwable) {
                statusMsg = t.cleanUserMessage("Invalid migration QR.")
                isError = true
            } finally {
                bytes.fill(0)
            }
        }
    }

    val fileLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        statusMsg = null
        vaultPreview = null
        stagedImportPath?.let { File(it).parentFile?.let(::bestEffortWipe) }
        stagedImportPath = null
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    val name = queryDisplayName(context, uri, "import.csv")
                    val staged = copySafUriBounded(context, uri, "bulk_import", name, MAX_IMPORT_PICK_BYTES)
                    val prev = container.engine.vaultImportPreview(epoch, staged.absolutePath, formatHint)
                    Result.success(staged.absolutePath to prev)
                } catch (t: Throwable) {
                    Result.failure(t)
                }
            }
            busy = false
            res.onSuccess { (path, prev) ->
                stagedImportPath = path
                vaultPreview = prev
                statusMsg = "Preview ready (${prev.detectedFormat}). Review before committing."
                isError = false
            }.onFailure {
                statusMsg = it.cleanUserMessage("Failed parsing import file.")
                isError = true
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
                stagedImportPath?.let { File(it).parentFile?.let(::bestEffortWipe) }
                stagedImportPath = null
                onBack()
            }) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Text("Bulk Import", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = mode == "vault", onClick = { mode = "vault"; statusMsg = null }, label = { Text("CSV / JSON / XML") })
            FilterChip(selected = mode == "totp", onClick = { mode = "totp"; statusMsg = null }, label = { Text("Google Auth QR") })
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

        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Conflict Policy", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("skip" to "Skip", "rename" to "Rename", "overwrite" to "Overwrite").forEach { (k, lbl) ->
                        FilterChip(selected = conflictPolicy == k, onClick = { conflictPolicy = k }, label = { Text(lbl) })
                    }
                }
            }
        }

        if (mode == "vault") {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Import Passwords & Notes", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Supports Chrome/Edge CSV, Bitwarden JSON, KeePass 2.x XML, and Generic CSV (<= 25 MiB). Plaintext staging copy is shredded on commit.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("auto" to "Auto", "chrome_csv" to "Chrome", "bitwarden_json" to "Bitwarden", "keepass_xml" to "KeePass").forEach { (k, lbl) ->
                            FilterChip(selected = formatHint == k, onClick = { formatHint = k }, label = { Text(lbl) })
                        }
                    }
                    NkPrimaryButton(
                        text = if (busy) "Reading…" else "Choose Import File",
                        icon = Icons.Rounded.FileUpload,
                        enabled = !busy,
                        onClick = {
                            container.acquireSuppressAutoLock(120_000L)
                            fileLauncher.launch(arrayOf("text/*", "application/json", "application/xml", "*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            vaultPreview?.let { prev ->
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Preview · ${prev.detectedFormat}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(
                            "Logins: ${prev.totalPasswords} (${prev.newPasswords} new, ${prev.conflictPasswords} conflicts)\nNotes: ${prev.totalNotes} (${prev.newNotes} new, ${prev.conflictNotes} conflicts)\nSkipped invalid: ${prev.skippedCount} · Phishing warnings: ${prev.phishingWarningCount}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        prev.phishingWarnings.take(5).forEach { w ->
                            Text("⚠ $w", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                        }
                        NkPrimaryButton(
                            text = if (busy) "Importing…" else "Commit Import & Wipe Temp",
                            enabled = !busy && stagedImportPath != null,
                            onClick = {
                                val path = stagedImportPath ?: return@NkPrimaryButton
                                busy = true
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        try {
                                            Result.success(
                                                container.engine.vaultImportCommit(
                                                    expectedEpoch = epoch,
                                                    filePath = path,
                                                    formatHint = formatHint,
                                                    conflictPolicy = conflictPolicy,
                                                    shredSource = true,
                                                ),
                                            )
                                        } catch (t: Throwable) {
                                            Result.failure(t)
                                        } finally {
                                            File(path).parentFile?.let(::bestEffortWipe)
                                        }
                                    }
                                    busy = false
                                    stagedImportPath = null
                                    vaultPreview = null
                                    res.onSuccess {
                                        statusMsg = "Imported ${it.importedPasswords} login(s), ${it.updatedPasswords} updated, ${it.importedNotes} note(s), ${it.skippedConflicts} conflict(s) skipped."
                                        isError = false
                                    }.onFailure {
                                        statusMsg = it.cleanUserMessage("Import commit failed.")
                                        isError = true
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        TextButton(
                            onClick = {
                                stagedImportPath?.let { File(it).parentFile?.let(::bestEffortWipe) }
                                stagedImportPath = null
                                vaultPreview = null
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("Discard Staging File") }
                    }
                }
            }
        } else {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Google Authenticator Export QR", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Scan or paste an `otpauth-migration://offline?data=...` URI (100% offline protobuf decoder, zero cloud, HOTP/MD5 safely skipped).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    NkOutlinedButton(
                        text = "Scan Migration QR",
                        icon = Icons.Rounded.QrCodeScanner,
                        onClick = onScanMigrationQr,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = migrationUri,
                        onValueChange = { migrationUri = it; migrationPreview = null },
                        label = { Text("otpauth-migration://offline?data=...") },
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    NkPrimaryButton(
                        text = "Preview Accounts",
                        enabled = !busy && migrationUri.isNotBlank(),
                        onClick = {
                            val bytes = migrationUri.encodeToByteArray()
                            try {
                                migrationPreview = container.engine.previewOtpauthMigration(bytes.copyOf())
                                statusMsg = null
                            } catch (t: Throwable) {
                                migrationPreview = null
                                statusMsg = t.cleanUserMessage("Invalid migration URI.")
                                isError = true
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            migrationPreview?.let { prev ->
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "Found ${prev.totalEntries} account(s) · ${prev.supportedCount} supported, ${prev.skippedCount} skipped",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        prev.entries.take(20).forEach { e ->
                            val meta = if (e.supported) "${e.algorithm} · ${e.digits}d" else "SKIP: ${e.skipReason}"
                            Text(
                                "${e.label}${if (e.account.isNotBlank()) " (${e.account})" else ""} — $meta",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (e.supported) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error,
                            )
                        }
                        if (prev.entries.size > 20) {
                            Text("…and ${prev.entries.size - 20} more.", style = MaterialTheme.typography.bodySmall)
                        }
                        NkPrimaryButton(
                            text = if (busy) "Importing…" else "Import ${prev.supportedCount} TOTP Account(s)",
                            enabled = !busy && prev.supportedCount > 0u,
                            onClick = {
                                busy = true
                                val bytes = migrationUri.encodeToByteArray()
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        try {
                                            Result.success(
                                                container.engine.importOtpauthMigration(
                                                    expectedEpoch = epoch,
                                                    rawUriUtf8 = bytes.copyOf(),
                                                    conflictPolicy = conflictPolicy,
                                                ),
                                            )
                                        } catch (t: Throwable) {
                                            Result.failure(t)
                                        } finally {
                                            bytes.fill(0)
                                        }
                                    }
                                    busy = false
                                    migrationUri = ""
                                    migrationPreview = null
                                    res.onSuccess {
                                        statusMsg = "Imported ${it.importedCount} TOTP, ${it.updatedCount} updated, ${it.skippedConflicts} conflict(s) skipped, ${it.skippedUnsupported} unsupported skipped."
                                        isError = false
                                    }.onFailure {
                                        statusMsg = it.cleanUserMessage("Migration import failed.")
                                        isError = true
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(24.dp))
    }
}
