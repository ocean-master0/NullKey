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
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.security.DeviceSecurityChecks
import uniffi.apm_mobile_ffi.TrashEntryView

/**
 * `SCR-10` Settings (`Tab 4`): Pixel grouped tonal cards for Appearance, Clipboard/Lock,
 * Device Diagnostics (`SCR-20`), Trash (`SCR-27`), and Lock Vault.
 */
@Composable
fun SettingsScreen(
    container: AppContainer,
    epoch: ULong,
    onOpenRotation: () -> Unit,
    onOpenTwofa: () -> Unit,
    onOpenShamir: () -> Unit,
    onOpenDuress: () -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenPepperExport: () -> Unit,
    onOpenAutofillSetup: () -> Unit,
    onOpenSync: () -> Unit,
    onOpenQuantumSafe: () -> Unit,
    onOpenShareAdmin: () -> Unit,
    onOpenUtilities: () -> Unit,
    onOpenDeviceWarnings: () -> Unit,
    onOpenTrash: () -> Unit,
    onLockNow: () -> Unit,
) {
    val settings by container.settings.collectAsState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(modifier = Modifier.height(12.dp))
        Text("Settings", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Appearance", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("system" to "System", "light" to "Light", "dark" to "Dark").forEach { (mode, label) ->
                        FilterChip(
                            selected = settings.themeMode == mode,
                            onClick = {
                                runCatching {
                                    container.engine.setTheme(epoch, mode, settings.oledDark, settings.useDynamicColor)
                                    container.refreshSettings()
                                }
                            },
                            label = { Text(label) },
                        )
                    }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("OLED Pure Black (#000000)")
                    Switch(
                        checked = settings.oledDark,
                        onCheckedChange = {
                            runCatching {
                                container.engine.setTheme(epoch, settings.themeMode, it, settings.useDynamicColor)
                                container.refreshSettings()
                            }
                        },
                    )
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Dynamic Color (Monet)")
                    Switch(
                        checked = settings.useDynamicColor,
                        onCheckedChange = {
                            runCatching {
                                container.engine.setTheme(epoch, settings.themeMode, settings.oledDark, it)
                                container.refreshSettings()
                            }
                        },
                    )
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Lock & Clipboard Shield", style = MaterialTheme.typography.titleMedium)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Lock immediately on screen off")
                    Switch(
                        checked = settings.lockOnScreenOff,
                        onCheckedChange = {
                            runCatching {
                                container.engine.setLockOnScreenOff(epoch, it)
                                container.refreshSettings()
                            }
                        },
                    )
                }
                Text("Clipboard auto-clear timer", style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(15uL to "15s", 30uL to "30s", 60uL to "60s", 0uL to "Never").forEach { (secs, label) ->
                        FilterChip(
                            selected = settings.clipboardClearSecs == secs,
                            onClick = {
                                runCatching {
                                    container.engine.setClipboardClearSecs(epoch, secs)
                                    container.refreshSettings()
                                }
                            },
                            label = { Text(label) },
                        )
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Security & Recovery", style = MaterialTheme.typography.titleMedium)
                OutlinedButton(onClick = onOpenRotation, modifier = Modifier.fillMaxWidth()) {
                    Text("Rotate Master Password (Quick / Full)")
                }
                OutlinedButton(onClick = onOpenTwofa, modifier = Modifier.fillMaxWidth()) {
                    Text("Login 2FA & Emergency Recovery Codes")
                }
                OutlinedButton(onClick = onOpenShamir, modifier = Modifier.fillMaxWidth()) {
                    Text("Shamir Recovery Kit (M-of-N)")
                }
                OutlinedButton(onClick = onOpenDuress, modifier = Modifier.fillMaxWidth()) {
                    Text("Duress Decoy Vault")
                }
                OutlinedButton(onClick = onOpenProfiles, modifier = Modifier.fillMaxWidth()) {
                    Text("Profiles Manager")
                }
                OutlinedButton(onClick = onOpenPepperExport, modifier = Modifier.fillMaxWidth()) {
                    Text("Export pepper.key Backup")
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("System & Diagnostics", style = MaterialTheme.typography.titleMedium)
                OutlinedButton(onClick = onOpenSync, modifier = Modifier.fillMaxWidth()) {
                    Text("Desktop Sync & Paired Devices")
                }
                OutlinedButton(onClick = onOpenQuantumSafe, modifier = Modifier.fillMaxWidth()) {
                    Text("Quantum Safe (.nksafe)")
                }
                OutlinedButton(onClick = onOpenShareAdmin, modifier = Modifier.fillMaxWidth()) {
                    Text("Global Secure Share (Relay)")
                }
                OutlinedButton(onClick = onOpenUtilities, modifier = Modifier.fillMaxWidth()) {
                    Text("Utilities, Offline Tools & Crashes")
                }
                OutlinedButton(onClick = onOpenAutofillSetup, modifier = Modifier.fillMaxWidth()) {
                    Text("Autofill & Chrome 135+ Setup")
                }
                OutlinedButton(onClick = onOpenTrash, modifier = Modifier.fillMaxWidth()) {
                    Text("Recently Deleted (30-Day Trash)")
                }
                OutlinedButton(onClick = onOpenDeviceWarnings, modifier = Modifier.fillMaxWidth()) {
                    Text("OEM Battery & Android 16 Warnings")
                }
            }
        }

        Button(onClick = onLockNow, modifier = Modifier.fillMaxWidth()) {
            Text("Lock Vault Now & Clear Clipboard")
        }
        Spacer(modifier = Modifier.height(104.dp))
    }
}

/**
 * `SCR-20` OEM Battery & Android 16 Warnings.
 */
@Composable
fun DeviceWarningsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val notice = remember(context) { DeviceSecurityChecks.inspect(context) }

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
            Text("Device Security Notices", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("OEM Background Guidance (${notice.manufacturer})", style = MaterialTheme.typography.titleMedium)
                Text(notice.oemBatteryHint, style = MaterialTheme.typography.bodyMedium)
            }
        }
        if (notice.clipboardPlaintextWarning) {
            Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.errorContainer, modifier = Modifier.fillMaxWidth()) {
                Text(
                    "Android 10–12 detected: the OS does not support EXTRA_IS_SENSITIVE. Third-party keyboard clipboard history may retain copied secrets until cleared.",
                    modifier = Modifier.padding(16.dp),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Android 16 Advanced Protection", style = MaterialTheme.typography.titleMedium)
                Text(
                    when (notice.advancedProtectionEnabled) {
                        true -> "Active — note OS sideloading restrictions when installing GitHub APKs."
                        false -> "Not enabled on this device."
                        null -> "Android 15 or earlier (not applicable)."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                )
                if (notice.privateSpaceAvailable) {
                    Text(
                        "Android 15+ Private Space detected: avoid mixing personal & work profiles across Private Space boundaries without exporting `.pqbak` + `pepper.key`.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/**
 * `SCR-27` Recently Deleted (30-Day Trash).
 */
@Composable
fun TrashScreen(
    container: AppContainer,
    epoch: ULong,
    onBack: () -> Unit,
) {
    var items by remember { mutableStateOf<List<TrashEntryView>>(emptyList()) }
    var msg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        runCatching { container.engine.listTrashedEntries(epoch) }
            .onSuccess { items = it }
            .onFailure { msg = it.message }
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
            Text("Recently Deleted", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Text(
            "Items stay here for 30 days before becoming sync tombstones (GC'd at 180 days).",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        msg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

        if (items.isEmpty()) {
            Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                Text("Trash is empty.", modifier = Modifier.padding(20.dp), style = MaterialTheme.typography.bodyMedium)
            }
        } else {
            items.forEach { t ->
                Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("${t.category.uppercase()} · #${t.rowId}", style = MaterialTheme.typography.titleSmall)
                        Text("UUID: ${t.syncUuid.take(12)}…", style = MaterialTheme.typography.bodySmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    runCatching { container.engine.restoreTrashedEntry(epoch, t.category, t.syncUuid); reload() }
                                        .onFailure { msg = it.message }
                                },
                            ) { Text("Restore") }
                            OutlinedButton(
                                onClick = {
                                    runCatching { container.engine.purgeTrashedEntry(epoch, t.category, t.syncUuid); reload() }
                                        .onFailure { msg = it.message }
                                },
                            ) { Text("Purge Now") }
                        }
                    }
                }
            }
        }
    }
}
