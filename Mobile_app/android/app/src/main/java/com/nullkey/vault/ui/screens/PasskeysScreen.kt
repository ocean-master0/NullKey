package com.nullkey.vault.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import uniffi.apm_mobile_ffi.PasskeySummaryView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * `Phase 6D` Passkeys Management Screen (Google Password Manager–inspired UX):
 * - Search by site/RP or account name.
 * - Shows algorithm badge (`ES256` / `EdDSA`), monotonic sign count, created & last-used dates.
 * - Delete confirmation dialog & one-tap Android Credential Provider setup link.
 */
@Composable
fun PasskeysScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onCopyText: (String, ByteArray) -> Unit,
    onOpenCxf: () -> Unit = {},
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var passkeys by remember { mutableStateOf<List<PasskeySummaryView>>(emptyList()) }
    var search by remember { mutableStateOf("") }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }
    var pendingDelete by remember { mutableStateOf<PasskeySummaryView?>(null) }

    fun reload() {
        scope.launch {
            val res = withContext(Dispatchers.Default) {
                runCatching { container.engine.passkeyList(epoch) }
            }
            res.onSuccess { passkeys = it }
                .onFailure {
                    statusMsg = it.cleanUserMessage("Could not load passkeys.")
                    isError = true
                }
        }
    }

    LaunchedEffect(epoch) { reload() }

    val filtered = remember(passkeys, search) {
        val q = search.trim().lowercase(Locale.ROOT)
        if (q.isEmpty()) passkeys
        else passkeys.filter {
            it.rpId.lowercase(Locale.ROOT).contains(q) ||
                it.rpName.lowercase(Locale.ROOT).contains(q) ||
                it.userName.lowercase(Locale.ROOT).contains(q) ||
                it.userDisplayName.lowercase(Locale.ROOT).contains(q)
        }
    }

    val dateFmt = remember { SimpleDateFormat("yyyy-MM-dd", Locale.US) }

    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Spacer(modifier = Modifier.width(4.dp))
            Text("Passkeys (WebAuthn)", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        "${passkeys.size} passkey${if (passkeys.size == 1) "" else "s"} · ES256 & EdDSA",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Text(
                    "Encrypted inside your NullKey vault with XChaCha20-Poly1305. Verified against Chrome/Brave/Edge/Firefox signing certificates.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                NkOutlinedButton(
                    text = "Set as Passkey & Autofill Provider",
                    icon = Icons.Rounded.Settings,
                    compact = true,
                    onClick = {
                        runCatching {
                            val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                data = Uri.parse("package:${context.packageName}")
                            }
                            context.startActivity(intent)
                        }.onFailure {
                            runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                NkOutlinedButton(
                    text = "Export / Import Passkeys (CXF)",
                    compact = true,
                    onClick = onOpenCxf,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
            placeholder = { Text("Search site or account…") },
            singleLine = true,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth(),
        )

        statusMsg?.let { msg ->
            Spacer(modifier = Modifier.height(8.dp))
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = if (isError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(msg, modifier = Modifier.padding(10.dp), style = MaterialTheme.typography.bodySmall)
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        if (filtered.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        if (passkeys.isEmpty()) "No passkeys yet" else "No matching passkeys",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        "Enable NullKey as your Android Credential Provider above, then visit a site like GitHub or Google in Chrome 135+ and choose \"Create a passkey\".",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(filtered, key = { it.credentialIdB64 }) { pk ->
                    Surface(
                        shape = RoundedCornerShape(22.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        tonalElevation = 1.dp,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        pk.rpName.ifBlank { pk.rpId },
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        pk.rpId,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Text(
                                        pk.userName.ifBlank { pk.userDisplayName }.ifBlank { "(default account)" },
                                        style = MaterialTheme.typography.bodyMedium,
                                    )
                                }
                                IconButton(
                                    onClick = { onCopyText(pk.rpId, pk.rpId.encodeToByteArray()) },
                                ) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy site", modifier = Modifier.size(20.dp))
                                }
                                IconButton(onClick = { pendingDelete = pk }) {
                                    Icon(
                                        Icons.Rounded.DeleteOutline,
                                        contentDescription = "Delete passkey",
                                        tint = MaterialTheme.colorScheme.error,
                                        modifier = Modifier.size(20.dp),
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                PasskeyChip(pk.algorithmName)
                                PasskeyChip("Used ${pk.signCount}×")
                                if (pk.lastUsedAtUnix > 0L) {
                                    PasskeyChip("Last ${dateFmt.format(Date(pk.lastUsedAtUnix * 1000L))}")
                                }
                            }
                        }
                    }
                }
                item { Spacer(modifier = Modifier.height(16.dp)) }
            }
        }
    }

    pendingDelete?.let { target ->
        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = { pendingDelete = null },
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Delete Passkey?", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text(
                    "Remove the passkey for ${target.rpId} (${target.userName.ifBlank { target.userDisplayName }})? Make sure you have another sign-in method on that site first.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NkOutlinedButton(
                        text = "Cancel",
                        onClick = { pendingDelete = null },
                        modifier = Modifier.weight(1f),
                    )
                    NkPrimaryButton(
                        text = "Delete",
                        onClick = {
                            val id = target.credentialIdB64
                            pendingDelete = null
                            scope.launch {
                                val res = withContext(Dispatchers.Default) {
                                    runCatching { container.engine.passkeyDelete(epoch, id) }
                                }
                                res.onSuccess {
                                    statusMsg = "Passkey removed."
                                    isError = false
                                    reload()
                                }.onFailure {
                                    statusMsg = it.cleanUserMessage("Delete failed.")
                                    isError = true
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

@Composable
private fun PasskeyChip(label: String) {
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHighest,
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
