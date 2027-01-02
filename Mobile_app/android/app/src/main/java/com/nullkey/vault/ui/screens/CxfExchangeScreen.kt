package com.nullkey.vault.ui.screens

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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.cleanUserMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.CxfImportPreviewView
import java.io.File
import java.util.UUID

/**
 * FIDO `CXF / CXP` Credential Exchange Screen:
 * - Exports real `6D` passkeys + passwords + notes + cards + identities.
 * - Recommended `NKCX1` portable Argon2id + XChaCha20-Poly1305 encrypted envelope (or explicit
 *   plaintext FIDO CXF JSON with warning).
 * - Imports `.nkcx` or `.cxf.json` with preview counts, conflict policy & temp file shred.
 */
@Composable
fun CxfExchangeScreen(
    container: AppContainer,
    epoch: ULong,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var masterPw by remember { mutableStateOf("") }
    var exportPass by remember { mutableStateOf("") }
    var allowPlaintext by remember { mutableStateOf(false) }
    var incPasswords by remember { mutableStateOf(true) }
    var incPasskeys by remember { mutableStateOf(true) }
    var incNotes by remember { mutableStateOf(true) }
    var incCards by remember { mutableStateOf(true) }
    var incIdentities by remember { mutableStateOf(true) }
    var pendingExportBytes by remember { mutableStateOf<ByteArray?>(null) }

    var importPass by remember { mutableStateOf("") }
    var importFilePath by remember { mutableStateOf<String?>(null) }
    var importPreview by remember { mutableStateOf<CxfImportPreviewView?>(null) }
    var conflictPolicy by remember { mutableStateOf("skip") }

    var busy by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    val saveDocLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri: Uri? ->
        val bytes = pendingExportBytes
        pendingExportBytes = null
        if (uri == null || bytes == null) {
            bytes?.fill(0)
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                        ?: error("Could not open save destination.")
                }
            }
            bytes.fill(0)
            ok.onSuccess {
                statusMsg = "Saved CXF credential exchange file."
                isError = false
            }.onFailure {
                statusMsg = it.cleanUserMessage("Failed saving file.")
                isError = true
            }
        }
    }

    val openDocLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val copied = withContext(Dispatchers.IO) {
                runCatching {
                    val tmp = File(context.cacheDir, "cxf_in_${UUID.randomUUID()}.json")
                    context.contentResolver.openInputStream(uri)?.use { inp ->
                        tmp.outputStream().use { out -> inp.copyTo(out) }
                    } ?: error("Cannot read selected file.")
                    tmp.absolutePath
                }
            }
            busy = false
            copied.onSuccess { path ->
                importFilePath?.let { runCatching { File(it).delete() } }
                importFilePath = path
                importPreview = null
                statusMsg = "File staged. Tap 'Preview Import' (enter passphrase if .nkcx)."
                isError = false
            }.onFailure {
                statusMsg = it.cleanUserMessage("Could not open file.")
                isError = true
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Spacer(modifier = Modifier.width(4.dp))
            Icon(Icons.Rounded.SwapHoriz, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Spacer(modifier = Modifier.width(8.dp))
            Text("Credential Exchange (CXF)", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        statusMsg?.let { msg ->
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = if (isError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(msg, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
        }

        // Export Card
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Export Vault + Passkeys", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    "Exports in FIDO CXF v1.0 format. Setting an export passphrase wraps everything in portable Argon2id + XChaCha20-Poly1305 (.nkcx).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SecurePasswordField(
                    value = masterPw,
                    onValueChange = { masterPw = it },
                    label = "Master Password (required)",
                    imeAction = ImeAction.Next,
                )
                SecurePasswordField(
                    value = exportPass,
                    onValueChange = { exportPass = it },
                    label = "Export Passphrase (>= 8 chars, recommended)",
                    imeAction = ImeAction.Done,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = allowPlaintext, onCheckedChange = { allowPlaintext = it })
                    Text("Allow unencrypted plaintext .cxf.json", style = MaterialTheme.typography.bodySmall)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = incPasswords, onClick = { incPasswords = !incPasswords }, label = { Text("Logins") })
                    FilterChip(selected = incPasskeys, onClick = { incPasskeys = !incPasskeys }, label = { Text("Passkeys") })
                    FilterChip(selected = incNotes, onClick = { incNotes = !incNotes }, label = { Text("Notes") })
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = incCards, onClick = { incCards = !incCards }, label = { Text("Cards") })
                    FilterChip(selected = incIdentities, onClick = { incIdentities = !incIdentities }, label = { Text("IDs") })
                }
                NkPrimaryButton(
                    text = if (busy) "Exporting…" else "Export & Save",
                    icon = Icons.Rounded.FileUpload,
                    enabled = !busy && masterPw.isNotEmpty() && (exportPass.length >= 8 || allowPlaintext),
                    onClick = {
                        busy = true
                        val mBytes = masterPw.encodeToByteArray()
                        val eBytes = exportPass.encodeToByteArray()
                        scope.launch {
                            val res = withContext(Dispatchers.Default) {
                                try {
                                    Result.success(
                                        container.engine.cxfExport(
                                            epoch, mBytes.copyOf(), eBytes.copyOf(),
                                            allowPlaintext, incPasswords, incPasskeys, incNotes, incCards, incIdentities,
                                        ),
                                    )
                                } catch (t: Throwable) {
                                    Result.failure(t)
                                } finally {
                                    mBytes.fill(0)
                                    eBytes.fill(0)
                                }
                            }
                            busy = false
                            res.onSuccess { exp ->
                                masterPw = ""
                                exportPass = ""
                                pendingExportBytes = exp.outputBytes
                                saveDocLauncher.launch(exp.suggestedFilename)
                            }.onFailure {
                                statusMsg = it.cleanUserMessage("Export failed.")
                                isError = true
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        // Import Card
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Import CXF / .nkcx", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                NkOutlinedButton(
                    text = if (importFilePath == null) "Pick .nkcx / .cxf.json File" else "Change Selected File",
                    icon = Icons.Rounded.FileDownload,
                    enabled = !busy,
                    onClick = {
                        container.acquireSuppressAutoLock().use {
                            openDocLauncher.launch(arrayOf("*/*"))
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                if (importFilePath != null) {
                    SecurePasswordField(
                        value = importPass,
                        onValueChange = { importPass = it },
                        label = "Passphrase (leave blank if plaintext JSON)",
                        imeAction = ImeAction.Done,
                    )
                    NkOutlinedButton(
                        text = if (busy) "Analyzing…" else "Preview Import",
                        enabled = !busy,
                        onClick = {
                            val path = importFilePath ?: return@NkOutlinedButton
                            val pBytes = importPass.encodeToByteArray()
                            busy = true
                            scope.launch {
                                val res = withContext(Dispatchers.Default) {
                                    try {
                                        Result.success(container.engine.cxfPreviewImport(epoch, path, pBytes.copyOf()))
                                    } catch (t: Throwable) {
                                        Result.failure(t)
                                    } finally {
                                        pBytes.fill(0)
                                    }
                                }
                                busy = false
                                res.onSuccess { prev ->
                                    importPreview = prev
                                    statusMsg = "Preview ready (${if (prev.wasEncrypted) "Encrypted NKCX1" else "Plaintext CXF"})."
                                    isError = false
                                }.onFailure {
                                    statusMsg = it.cleanUserMessage("Preview failed.")
                                    isError = true
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                importPreview?.let { prev ->
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Exporter: ${prev.exporter.ifBlank { "External CXF" }}", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "Logins: ${prev.passwordCount} · Passkeys: ${prev.passkeyCount} · Notes: ${prev.noteCount} · Cards: ${prev.cardCount} · IDs: ${prev.identityCount}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Text("Conflicts detected: ${prev.conflictCount}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("skip" to "Skip", "rename" to "Rename", "overwrite" to "Overwrite").forEach { (k, lbl) ->
                            FilterChip(
                                selected = conflictPolicy == k,
                                onClick = { conflictPolicy = k },
                                label = { Text(lbl) },
                            )
                        }
                    }
                    NkPrimaryButton(
                        text = if (busy) "Importing…" else "Commit Import",
                        enabled = !busy,
                        onClick = {
                            val path = importFilePath ?: return@NkPrimaryButton
                            val pBytes = importPass.encodeToByteArray()
                            busy = true
                            scope.launch {
                                val res = withContext(Dispatchers.Default) {
                                    try {
                                        Result.success(
                                            container.engine.cxfCommitImport(epoch, path, pBytes.copyOf(), conflictPolicy),
                                        )
                                    } catch (t: Throwable) {
                                        Result.failure(t)
                                    } finally {
                                        pBytes.fill(0)
                                        runCatching { File(path).delete() }
                                    }
                                }
                                busy = false
                                importPass = ""
                                importFilePath = null
                                importPreview = null
                                res.onSuccess { c ->
                                    statusMsg = "Imported ${c.importedPasswords} logins, ${c.importedPasskeys} passkeys, ${c.importedNotes} notes, ${c.importedCards} cards, ${c.importedIdentities} IDs (${c.skippedCount} skipped)."
                                    isError = false
                                }.onFailure {
                                    statusMsg = it.cleanUserMessage("Import failed.")
                                    isError = true
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
        Spacer(modifier = Modifier.height(20.dp))
    }
}
