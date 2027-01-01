package com.nullkey.vault.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.TotpCountdownRing
import kotlinx.coroutines.delay
import uniffi.apm_mobile_ffi.LiveTotpView
import uniffi.apm_mobile_ffi.TotpEntryView

/**
 * `SCR-07` Site Authenticator (TOTP):
 * - Grouped TOTP cards with tabular mono 6/8-digit codes.
 * - Live countdown ring (`ACCESSIBILITY_LIVE_REGION_NONE` — TalkBack-safe).
 * - Automatic "Next code" preview & copy when `< 3s` remain.
 * - Pure-Rust QR scanner button + manual Base32 dialog.
 */
@Composable
fun TotpScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    listState: LazyListState = rememberLazyListState(),
    search: String = "",
    onSearchChange: (String) -> Unit = {},
    onCopySensitive: (String, ByteArray) -> Unit,
    onOpenQrScanner: () -> Unit,
) {
    var entries by remember { mutableStateOf<List<TotpEntryView>>(emptyList()) }
    var liveMap by remember { mutableStateOf<Map<Long, LiveTotpView>>(emptyMap()) }
    var tick by remember { mutableLongStateOf(0L) }
    var showAddDialog by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        runCatching { container.engine.listTotpEntries(epoch) }
            .onSuccess { entries = it }
            .onFailure { errorMsg = it.message }
    }

    LaunchedEffect(epoch) { reload() }
    LaunchedEffect(entries, tick) {
        val nextMap = mutableMapOf<Long, LiveTotpView>()
        entries.forEach { e ->
            runCatching { container.engine.getLiveTotp(epoch, e.passwordId) }
                .onSuccess { nextMap[e.passwordId] = it }
        }
        liveMap = nextMap
        delay(1_000L)
        tick += 1L
    }

    val filtered = entries.filter {
        val q = search.trim().lowercase()
        q.isEmpty() || it.label.lowercase().contains(q) || it.account.lowercase().contains(q)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
    ) {
        Spacer(modifier = Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "Authenticator",
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
            )
            Row {
                IconButton(onClick = onOpenQrScanner) {
                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = "Scan TOTP QR")
                }
                FloatingActionButton(
                    onClick = { showAddDialog = true },
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = "Add TOTP manually")
                }
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedTextField(
            value = search,
            onValueChange = onSearchChange,
            placeholder = { Text("Search authenticator codes...") },
            singleLine = true,
            shape = RoundedCornerShape(28.dp),
            modifier = Modifier.fillMaxWidth(),
        )
        if (errorMsg != null) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(errorMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(modifier = Modifier.height(12.dp))

        if (filtered.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(20.dp)) {
                    Text("No authenticator codes yet", style = MaterialTheme.typography.titleMedium)
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        "Scan an `otpauth://totp/` QR code offline or add a Base32 secret manually.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            LazyColumn(
                state = listState,
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.weight(1f),
            ) {
                items(filtered, key = { it.passwordId }) { item ->
                    val live = liveMap[item.passwordId]
                    Surface(
                        onClick = {
                            live?.let {
                                val bytes = if (it.remainingSeconds <= 3uL) {
                                    it.nextCodeUtf8.copyOf()
                                } else {
                                    it.codeUtf8.copyOf()
                                }
                                onCopySensitive("${item.label} TOTP", bytes)
                            }
                        },
                        shape = RoundedCornerShape(24.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(16.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(item.label, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                if (item.account.isNotBlank()) {
                                    Text(
                                        item.account,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Spacer(modifier = Modifier.height(6.dp))
                                if (live != null) {
                                    val formatted = live.codeUtf8.decodeToString().chunked(3).joinToString(" ")
                                    Text(
                                        text = formatted,
                                        style = MaterialTheme.typography.headlineSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.primary,
                                    )
                                    if (live.remainingSeconds <= 3uL) {
                                        Text(
                                            text = "Next: ${live.nextCodeUtf8.decodeToString().chunked(3).joinToString(" ")}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                            if (live != null) {
                                TotpCountdownRing(
                                    remainingSeconds = live.remainingSeconds.toLong(),
                                    periodSeconds = live.periodSeconds.toLong(),
                                )
                            }
                            IconButton(
                                onClick = {
                                    live?.let {
                                        onCopySensitive("${item.label} TOTP", it.codeUtf8.copyOf())
                                    }
                                },
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy TOTP")
                            }
                        }
                    }
                }
                item { Spacer(modifier = Modifier.height(96.dp)) }
            }
        }
    }

    if (showAddDialog) {
        var label by remember { mutableStateOf("") }
        var account by remember { mutableStateOf("") }
        var secret by remember { mutableStateOf("") }
        var dialogErr by remember { mutableStateOf<String?>(null) }

        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = { showAddDialog = false },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Add Authenticator Key", style = MaterialTheme.typography.titleLarge)
                OutlinedTextField(value = label, onValueChange = { label = it }, label = { Text("Issuer / Service") }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = account, onValueChange = { account = it }, label = { Text("Account (optional)") }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = secret, onValueChange = { secret = it }, label = { Text("Base32 secret or otpauth:// URI") }, modifier = Modifier.fillMaxWidth())
                if (dialogErr != null) {
                    Text(dialogErr!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = { showAddDialog = false }, modifier = Modifier.weight(1f)) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            val bytes = secret.encodeToByteArray()
                            try {
                                container.engine.addTotpFromUri(epoch, label.trim(), account.trim(), bytes.copyOf(), false)
                                showAddDialog = false
                                reload()
                            } catch (t: Throwable) {
                                dialogErr = t.message ?: "Invalid TOTP input"
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) {
                        Text("Save")
                    }
                }
            }
        }
    }
}
