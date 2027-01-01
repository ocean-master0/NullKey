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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.BuildConfig
import com.nullkey.vault.updater.UpdaterBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.CrashReportView
import uniffi.apm_mobile_ffi.OfflinePasswordAdviceView
import uniffi.apm_mobile_ffi.OfflineSecurityAuditView
import java.io.File
import java.util.UUID

/**
 * `SCR-24` Deferred Utilities (`Phase 5D`):
 * Local SQLite Backup, Deterministic Offline Note Polisher / Password Advisor / Audit,
 * Sanitized Crash Reports Viewer, and Flavor-Gated Signed Update Verifier (no-op in `-Pfdroid`).
 */
@Composable
fun UtilitiesScreen(
    container: AppContainer,
    epoch: ULong,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }
    var noteDraft by remember { mutableStateOf("") }
    var noteStyle by remember { mutableStateOf("clean") }
    var candidatePw by remember { mutableStateOf("") }
    var pwAdvice by remember { mutableStateOf<OfflinePasswordAdviceView?>(null) }
    var auditSummary by remember { mutableStateOf<OfflineSecurityAuditView?>(null) }
    var crashes by remember { mutableStateOf<List<CrashReportView>>(emptyList()) }
    var manifestJson by remember { mutableStateOf("") }
    var manifestSig by remember { mutableStateOf("") }

    fun reloadCrashes() {
        runCatching { crashes = container.engine.listCrashReports() }
            .onFailure { statusMsg = it.message; isError = true }
    }

    LaunchedEffect(Unit) { reloadCrashes() }

    val backupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-sqlite3"),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val tmp = File(context.cacheDir, "local_bk_${UUID.randomUUID()}.db")
            try {
                val res = withContext(Dispatchers.IO) {
                    container.engine.createLocalBackup(epoch, tmp.absolutePath)
                }
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        tmp.inputStream().use { inp -> inp.copyTo(out) }
                    } ?: error("Cannot open destination URI.")
                }
                statusMsg = "Local backup saved (v${res.schemaVersion}, ${res.passwords} logins, ${res.notes} notes)."
                isError = false
            } catch (t: Throwable) {
                statusMsg = t.message ?: "Local backup failed."
                isError = true
            } finally {
                runCatching { tmp.delete() }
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
            Text("Utilities & Diagnostics", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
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
                Text("Local SQLite Backup", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Exports an online SQLite snapshot (still requires your matching `pepper.key` to unlock on another device).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(
                    onClick = { backupLauncher.launch("nullkey_passwords_backup.db") },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Create Local Backup") }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Offline Note Formatter (100% Local)", style = MaterialTheme.typography.titleMedium)
                OutlinedTextField(
                    value = noteDraft,
                    onValueChange = { noteDraft = it },
                    label = { Text("Paste note text (never leaves device)") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("clean" to "Clean", "bullet" to "Bullets", "summary" to "Summary").forEach { (id, lbl) ->
                        FilterChip(selected = noteStyle == id, onClick = { noteStyle = id }, label = { Text(lbl) })
                    }
                }
                OutlinedButton(
                    onClick = {
                        val b = noteDraft.encodeToByteArray()
                        runCatching {
                            val out = container.engine.rewriteNoteOffline(b.copyOf(), noteStyle)
                            noteDraft = out.polishedUtf8.decodeToString()
                            out.polishedUtf8.fill(0)
                        }.onFailure { statusMsg = it.message; isError = true }
                            .also { b.fill(0) }
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Format Offline") }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Offline Password Advisor & Audit", style = MaterialTheme.typography.titleMedium)
                OutlinedTextField(
                    value = candidatePw,
                    onValueChange = { candidatePw = it },
                    label = { Text("Analyze password offline") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val b = candidatePw.encodeToByteArray()
                            pwAdvice = container.engine.analyzePasswordOffline(b.copyOf())
                            b.fill(0)
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Analyze") }
                    Button(
                        onClick = {
                            runCatching { auditSummary = container.engine.securityAuditOffline(epoch) }
                                .onFailure { statusMsg = it.message; isError = true }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Run Audit") }
                }
                pwAdvice?.let { a ->
                    Text(
                        "${a.score}/100 (${a.label}) · ${a.crackTime}\n${a.tips.joinToString(" ")}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                auditSummary?.let { rep ->
                    Text(rep.summaryLines.joinToString("\n"), style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Sanitized Crash Reports (${crashes.size})", style = MaterialTheme.typography.titleMedium)
                    TextButton(onClick = {
                        runCatching {
                            val n = container.engine.clearCrashReports()
                            statusMsg = "Cleared $n crash report(s)."
                            isError = false
                            reloadCrashes()
                        }.onFailure { statusMsg = it.message; isError = true }
                    }) { Text("Clear") }
                }
                if (crashes.isEmpty()) {
                    Text("No crashes recorded.", style = MaterialTheme.typography.bodySmall)
                } else {
                    crashes.take(5).forEach { c ->
                        Surface(shape = RoundedCornerShape(14.dp), color = MaterialTheme.colorScheme.surfaceContainerLow, modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text("${c.source} · ${c.location}", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace)
                                Text(c.message, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Signed Release Update Verifier", style = MaterialTheme.typography.titleMedium)
                if (!UpdaterBridge.SUPPORTS_UPDATE_CHECK) {
                    Text(
                        "F-Droid flavor: self-update verifier is intentionally omitted to comply with F-Droid policies.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    OutlinedTextField(
                        value = manifestJson,
                        onValueChange = { manifestJson = it },
                        label = { Text("Release Manifest JSON") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = manifestSig,
                        onValueChange = { manifestSig = it },
                        label = { Text("Ed25519 Signature (Base64)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                val res = UpdaterBridge.verifySignedManifest(
                                    engine = container.engine,
                                    manifestJson = manifestJson,
                                    signatureB64 = manifestSig,
                                    currentVersionCode = BuildConfig.VERSION_CODE.toULong(),
                                    minVersionCode = BuildConfig.VERSION_CODE.toULong(),
                                )
                                statusMsg = if (res.updateAvailable) {
                                    "Verified update v${res.versionName} (${res.apkSha256.take(12)}…)."
                                } else {
                                    "Already on latest version (v${res.versionName})."
                                }
                                isError = false
                            }.onFailure { statusMsg = it.message; isError = true }
                        },
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Verify Manifest Signature") }
                }
            }
        }
        Spacer(modifier = Modifier.height(24.dp))
    }
}
