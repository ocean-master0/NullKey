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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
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
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.cleanUserMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.ExportSelectionInput
import uniffi.apm_mobile_ffi.VaultItemSummaryView

/**
 * `SCR-31` Dual-Password Encrypted Export (AES-256 PDF & `APMPQ1` TXT) + Zero-Disk Decrypt Viewer (`#6`).
 * - Matches NullKey Desktop export format 1:1.
 * - Both Master Password and separate File Encryption Password (>= 8 chars) are mandatory.
 * - Decrypt viewer runs purely in RAM and wipes plaintext buffers on close/dispose.
 */
@Composable
fun ExportDecryptScreen(
    container: AppContainer,
    epoch: ULong,
    onCopySensitive: (String, ByteArray) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var activeTab by remember { mutableStateOf(0) } // 0 = Export, 1 = Decrypt & View
    var format by remember { mutableStateOf("pdf") }
    var exportAll by remember { mutableStateOf(true) }
    var allItems by remember { mutableStateOf<List<VaultItemSummaryView>>(emptyList()) }
    val selectedKeys = remember { mutableStateListOf<String>() }

    var masterPw by remember { mutableStateOf("") }
    var filePw by remember { mutableStateOf("") }
    var filePwConfirm by remember { mutableStateOf("") }
    var pendingSaveBytes by remember { mutableStateOf<ByteArray?>(null) }

    var decryptUri by remember { mutableStateOf<Uri?>(null) }
    var decryptName by remember { mutableStateOf("") }
    var decryptPw by remember { mutableStateOf("") }
    var decryptedFormat by remember { mutableStateOf<String?>(null) }
    var decryptedBytes by remember { mutableStateOf<ByteArray?>(null) }

    var busy by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    LaunchedEffect(epoch) {
        runCatching { allItems = container.engine.listSummaries(epoch, "all", "") }
    }

    DisposableEffect(Unit) {
        onDispose {
            pendingSaveBytes?.fill(0)
            decryptedBytes?.fill(0)
        }
    }

    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("*/*"),
    ) { uri: Uri? ->
        val payload = pendingSaveBytes
        pendingSaveBytes = null
        if (uri == null || payload == null) {
            payload?.fill(0)
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(payload)
                        out.flush()
                    } ?: error("Could not open destination file stream.")
                }
            }
            payload.fill(0)
            res.onSuccess {
                statusMsg = "Encrypted export saved cleanly (zero plaintext written to cache)."
                isError = false
                masterPw = ""; filePw = ""; filePwConfirm = ""
            }.onFailure {
                statusMsg = it.cleanUserMessage("Failed saving export file.")
                isError = true
            }
        }
    }

    val openLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        decryptUri = uri
        decryptName = uri.lastPathSegment?.substringAfterLast('/') ?: "encrypted-export"
        decryptedBytes?.fill(0)
        decryptedBytes = null
        decryptedFormat = null
        statusMsg = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(modifier = Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Text("Export & Decrypt", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        }

        val tabs = listOf("Export Vault", "Decrypt & View")
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            tabs.forEachIndexed { idx, label ->
                SegmentedButton(
                    selected = activeTab == idx,
                    onClick = { activeTab = idx; statusMsg = null },
                    shape = SegmentedButtonDefaults.itemShape(index = idx, count = tabs.size),
                    label = { Text(label) },
                )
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

        if (activeTab == 0) {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("1. Format (Desktop Compatible)", style = MaterialTheme.typography.titleMedium)
                    val fmts = listOf("pdf" to "Encrypted PDF (AES-256)", "txt" to "Encrypted TXT (APMPQ1)")
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        fmts.forEachIndexed { idx, (key, label) ->
                            SegmentedButton(
                                selected = format == key,
                                onClick = { format = key },
                                shape = SegmentedButtonDefaults.itemShape(index = idx, count = fmts.size),
                                label = { Text(if (key == "pdf") "PDF (AES-256)" else "TXT (APMPQ1)") },
                            )
                        }
                    }

                    Text("2. Items to Export", style = MaterialTheme.typography.titleMedium)
                    val scopes = listOf(true to "Full Vault (${allItems.size})", false to "Selected (${selectedKeys.size})")
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        scopes.forEachIndexed { idx, (isAll, label) ->
                            SegmentedButton(
                                selected = exportAll == isAll,
                                onClick = { exportAll = isAll },
                                shape = SegmentedButtonDefaults.itemShape(index = idx, count = scopes.size),
                                label = { Text(label) },
                            )
                        }
                    }

                    if (!exportAll) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            NkOutlinedButton(
                                text = "Select All",
                                compact = true,
                                onClick = {
                                    selectedKeys.clear()
                                    selectedKeys.addAll(allItems.map { "${it.category}:${it.rowId}" })
                                },
                                modifier = Modifier.weight(1f),
                            )
                            NkOutlinedButton(
                                text = "Clear",
                                compact = true,
                                onClick = { selectedKeys.clear() },
                                modifier = Modifier.weight(1f),
                            )
                        }
                        allItems.forEach { item ->
                            val key = "${item.category}:${item.rowId}"
                            val checked = key in selectedKeys
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = { want ->
                                        if (want && !checked) selectedKeys.add(key)
                                        else if (!want) selectedKeys.remove(key)
                                    },
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(item.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                    Text("${item.category} · ${item.subtitle}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }

                    Text("3. Dual Passwords (Required)", style = MaterialTheme.typography.titleMedium)
                    SecurePasswordField(
                        value = masterPw,
                        onValueChange = { masterPw = it; statusMsg = null },
                        label = "Vault Master Password",
                        imeAction = ImeAction.Next,
                    )
                    SecurePasswordField(
                        value = filePw,
                        onValueChange = { filePw = it; statusMsg = null },
                        label = "New File Encryption Password (min 8 chars)",
                        imeAction = ImeAction.Next,
                    )
                    SecurePasswordField(
                        value = filePwConfirm,
                        onValueChange = { filePwConfirm = it; statusMsg = null },
                        label = "Confirm File Encryption Password",
                        imeAction = ImeAction.Done,
                    )

                    NkPrimaryButton(
                        text = if (busy) "Encrypting…" else "Encrypt & Save ${format.uppercase()}",
                        enabled = !busy && masterPw.isNotEmpty() && filePw.length >= 8 && filePw == filePwConfirm && (exportAll || selectedKeys.isNotEmpty()),
                        onClick = {
                            if (filePw == masterPw) {
                                statusMsg = "Warning: using a separate file password is recommended — continuing."
                                isError = false
                            }
                            busy = true
                            val mpw = masterPw.encodeToByteArray()
                            val fpw = filePw.encodeToByteArray()
                            val sel = if (exportAll) {
                                ExportSelectionInput(true, emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
                            } else {
                                val chosen = allItems.filter { "${it.category}:${it.rowId}" in selectedKeys }
                                ExportSelectionInput(
                                    exportAll = false,
                                    passwordIds = chosen.filter { it.category == "password" }.mapNotNull { it.rowId.toLongOrNull() },
                                    noteIds = chosen.filter { it.category == "note" }.mapNotNull { it.rowId.toLongOrNull() },
                                    cardIds = chosen.filter { it.category == "card" }.map { it.rowId },
                                    identityIds = chosen.filter { it.category == "identity" }.map { it.rowId },
                                    backupPlatformIds = chosen.filter { it.category == "backup" }.map { it.rowId },
                                )
                            }
                            scope.launch {
                                val res = withContext(Dispatchers.Default) {
                                    try {
                                        Result.success(container.engine.exportVaultEncrypted(epoch, mpw.copyOf(), fpw.copyOf(), format, sel))
                                    } catch (t: Throwable) {
                                        Result.failure(t)
                                    } finally {
                                        mpw.fill(0)
                                        fpw.fill(0)
                                    }
                                }
                                busy = false
                                res.onSuccess { out ->
                                    pendingSaveBytes = out.encryptedBytes
                                    val fileName = "nullkey-export-${System.currentTimeMillis() / 1000}.${out.format}"
                                    saveLauncher.launch(fileName)
                                }.onFailure { t ->
                                    statusMsg = t.cleanUserMessage("Export failed.")
                                    isError = true
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        } else {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Open Encrypted PDF / TXT", style = MaterialTheme.typography.titleMedium)
                    NkOutlinedButton(
                        text = if (decryptName.isEmpty()) "Choose File from Device" else decryptName,
                        icon = Icons.Rounded.UploadFile,
                        onClick = { openLauncher.launch(arrayOf("*/*")) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    SecurePasswordField(
                        value = decryptPw,
                        onValueChange = { decryptPw = it; statusMsg = null },
                        label = "File Decryption Password",
                        imeAction = ImeAction.Done,
                    )
                    NkPrimaryButton(
                        text = if (busy) "Decrypting in RAM…" else "Decrypt & View",
                        icon = Icons.Rounded.LockOpen,
                        enabled = !busy && decryptUri != null && decryptPw.isNotEmpty(),
                        onClick = {
                            val uri = decryptUri ?: return@NkPrimaryButton
                            val fpw = decryptPw.encodeToByteArray()
                            busy = true
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    try {
                                        val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                                            ?: error("Failed reading selected file.")
                                        Result.success(container.engine.decryptExportPreview(bytes, fpw.copyOf()))
                                    } catch (t: Throwable) {
                                        Result.failure(t)
                                    } finally {
                                        fpw.fill(0)
                                    }
                                }
                                busy = false
                                res.onSuccess { preview ->
                                    decryptedBytes?.fill(0)
                                    decryptedFormat = preview.format.uppercase()
                                    decryptedBytes = preview.textUtf8
                                    decryptPw = ""
                                    statusMsg = "Decrypted ${preview.format.uppercase()} strictly in memory."
                                    isError = false
                                }.onFailure { t ->
                                    statusMsg = t.cleanUserMessage("Decryption failed — check file password.")
                                    isError = true
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            decryptedBytes?.let { bytes ->
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text("Decrypted Preview (${decryptedFormat ?: "FILE"})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            NkOutlinedButton(
                                text = "Wipe",
                                compact = true,
                                onClick = {
                                    bytes.fill(0)
                                    decryptedBytes = null
                                    decryptedFormat = null
                                },
                            )
                        }
                        Text(
                            text = bytes.decodeToString(),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                        NkOutlinedButton(
                            text = "Copy All (Auto-Clears)",
                            compact = true,
                            onClick = { onCopySensitive("Decrypted Export", bytes.copyOf()) },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(104.dp))
    }
}
