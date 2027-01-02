package com.nullkey.vault.ui.screens

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.Image
import androidx.compose.foundation.ScrollState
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.BatterySaver
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.EnhancedEncryption
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.PhonelinkLock
import androidx.compose.material.icons.rounded.Screenshot
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.nullkey.vault.AppContainer
import com.nullkey.vault.BuildConfig
import com.nullkey.vault.R
import com.nullkey.vault.security.BiometricKeystore
import com.nullkey.vault.security.DeviceSecurityChecks
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.PreferenceSwitchRow
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.SensitiveActionAuthSheet
import com.nullkey.vault.ui.components.SettingsDivider
import com.nullkey.vault.ui.components.SettingsNavRow
import com.nullkey.vault.ui.components.SettingsSection
import com.nullkey.vault.ui.components.cleanUserMessage
import com.nullkey.vault.ui.theme.StatusAmber
import com.nullkey.vault.updater.UpdaterBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.BehaviorStatusView
import uniffi.apm_mobile_ffi.RemoteUpdateCheckView
import uniffi.apm_mobile_ffi.TrashEntryView
import java.io.File

private enum class BioEnrollMode { LOGIN, IN_APP }

/**
 * `SCR-10` Settings (`Tab 4`): Pixel M3 Expressive grouped tonal cards (`#2`),
 * non-overlapping `PreferenceSwitchRow` (`#1`), Screenshot (`FLAG_SECURE`) toggle (`#4`),
 * and Class-3 Biometric Login + Tier-1 In-App Re-Auth enrollment (`#8`).
 */
@Composable
fun SettingsScreen(
    container: AppContainer,
    epoch: ULong,
    scrollState: ScrollState = rememberScrollState(),
    onOpenRotation: () -> Unit,
    onOpenTwofa: () -> Unit,
    onOpenShamir: () -> Unit,
    onOpenDuress: () -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenExportDecrypt: () -> Unit,
    onOpenPepperExport: () -> Unit,
    onOpenAutofillSetup: () -> Unit,
    onOpenPasskeys: () -> Unit,
    onOpenTags: () -> Unit,
    onOpenCxf: () -> Unit,
    onOpenHardwareKeys: () -> Unit,
    onOpenSync: () -> Unit,
    onOpenQuantumSafe: () -> Unit,
    onOpenFileLocker: () -> Unit,
    onOpenBulkImport: () -> Unit,
    onOpenShareAdmin: () -> Unit,
    onOpenUtilities: () -> Unit,
    onOpenDeviceWarnings: () -> Unit,
    onOpenTrash: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val settings by container.settings.collectAsState()

    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }
    var pairedCount by remember { mutableStateOf(0u) }
    var twofaEnabled by remember { mutableStateOf(false) }
    var trashCount by remember { mutableStateOf(0) }
    var bioLoginEnrolled by remember { mutableStateOf(false) }
    var bioLoginBypassTotp by remember { mutableStateOf(false) }
    var bioReauthEnrolled by remember { mutableStateOf(false) }
    var showDisableCaptureAuth by remember { mutableStateOf(false) }
    var bioEnrollDialog by remember { mutableStateOf<BioEnrollMode?>(null) }
    var bioRevokeDialog by remember { mutableStateOf<BioEnrollMode?>(null) }
    var behaviorStatus by remember { mutableStateOf<BehaviorStatusView?>(null) }
    var pendingBehaviorMode by remember { mutableStateOf<String?>(null) }
    var showBehaviorResetAuth by remember { mutableStateOf(false) }
    var updateBusy by remember { mutableStateOf(false) }
    var updateCheckResult by remember { mutableStateOf<RemoteUpdateCheckView?>(null) }
    var downloadedApkFile by remember { mutableStateOf<File?>(null) }
    var updateStatusMsg by remember { mutableStateOf<String?>(null) }

    val bioUnavailableReason = remember(context) {
        BiometricKeystore.biometricUnavailableReason(context)
    }
    val canBiometric = bioUnavailableReason == null
    val supportsMonet = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

    fun reloadStatus() {
        runCatching {
            pairedCount = container.engine.getSyncOverview(epoch).pairedCount
            twofaEnabled = container.engine.twofaStatus(epoch).enabled
            trashCount = container.engine.listTrashedEntries(epoch).size
            val slots = container.engine.listBiometricSlots(epoch)
            bioLoginEnrolled = container.biometricKeystore.hasEnrolledAlias() && slots.isNotEmpty()
            bioLoginBypassTotp = slots.firstOrNull()?.bypassTotp == true
            bioReauthEnrolled = container.biometricKeystore.hasReauthAlias() &&
                container.engine.hasInAppBioReauth(epoch)
            behaviorStatus = container.engine.behaviorStatus(epoch)
        }
    }

    LaunchedEffect(epoch) { reloadStatus() }

    val activeProfileEntry = remember(epoch) {
        runCatching { container.engine.listProfiles().firstOrNull { it.isActive } }.getOrNull()
    }
    val activeProfile = activeProfileEntry?.name ?: "Personal"
    val activeProfileId = activeProfileEntry?.profileId ?: "default"
    val authStatus = remember(epoch) {
        runCatching { container.engine.authStatus() }.getOrNull()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Spacer(modifier = Modifier.height(8.dp))
        Text("Settings", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)

        // Hero Identity & Security Status Card
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_nullkey_logo),
                        contentDescription = "NullKey logo",
                        modifier = Modifier.size(48.dp),
                    )
                    Spacer(modifier = Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "NullKey Mobile",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = "Profile: $activeProfile · v${BuildConfig.VERSION_NAME}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusPill(text = "Schema v${authStatus?.schemaVersion ?: 3u}")
                    StatusPill(
                        text = if (settings.strictOfflineMode) "Strict Offline" else "Online OK",
                    )
                    if (!settings.captureProtection) {
                        StatusPill(
                            text = "Screenshots ON",
                            container = StatusAmber.copy(alpha = 0.22f),
                            content = StatusAmber,
                        )
                    }
                }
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

        // Appearance Section
        SettingsSection(title = "Appearance") {
            Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Theme", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                val themeModes = listOf("system" to "System", "light" to "Light", "dark" to "Dark")
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    themeModes.forEachIndexed { index, (mode, label) ->
                        SegmentedButton(
                            selected = settings.themeMode == mode,
                            onClick = {
                                runCatching {
                                    container.engine.setTheme(epoch, mode, settings.oledDark, settings.useDynamicColor)
                                    container.refreshSettings()
                                }
                            },
                            shape = SegmentedButtonDefaults.itemShape(index = index, count = themeModes.size),
                            label = { Text(label) },
                        )
                    }
                }
            }
            SettingsDivider(startInset = 16.dp)
            PreferenceSwitchRow(
                icon = Icons.Rounded.DarkMode,
                title = "OLED Pure Black",
                subtitle = "Uses #000000 surfaces in dark theme to save battery.",
                checked = settings.oledDark,
                onCheckedChange = {
                    runCatching {
                        container.engine.setTheme(epoch, settings.themeMode, it, settings.useDynamicColor)
                        container.refreshSettings()
                    }
                },
            )
            SettingsDivider()
            PreferenceSwitchRow(
                icon = Icons.Rounded.Palette,
                title = "Dynamic Color (Monet)",
                subtitle = if (supportsMonet) "Matches your Pixel wallpaper palette." else "Requires Android 12 or newer.",
                checked = supportsMonet && settings.useDynamicColor,
                enabled = supportsMonet,
                onCheckedChange = {
                    runCatching {
                        container.engine.setTheme(epoch, settings.themeMode, settings.oledDark, it)
                        container.refreshSettings()
                    }
                },
            )
        }

        // Privacy & Shield Section (`#1`, `#4`, `#8`)
        SettingsSection(title = "Privacy & Shield") {
            PreferenceSwitchRow(
                icon = Icons.Rounded.Screenshot,
                iconTint = if (settings.captureProtection) MaterialTheme.colorScheme.primary else StatusAmber,
                iconContainerColor = if (settings.captureProtection) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    StatusAmber.copy(alpha = 0.2f)
                },
                title = "Block Screenshots & Recording",
                subtitle = if (settings.captureProtection) {
                    "FLAG_SECURE active across vault, TOTP, and popups."
                } else {
                    "WARNING: Screenshots and Recents thumbnails are allowed."
                },
                checked = settings.captureProtection,
                onCheckedChange = { wantBlocked ->
                    if (wantBlocked) {
                        runCatching {
                            container.engine.setCaptureProtection(epoch, ByteArray(0), true)
                            container.refreshSettings()
                            statusMsg = "Screenshot protection enabled."
                            isError = false
                        }.onFailure { statusMsg = it.message; isError = true }
                    } else {
                        showDisableCaptureAuth = true
                    }
                },
            )
            SettingsDivider()
            PreferenceSwitchRow(
                icon = Icons.Rounded.PhonelinkLock,
                title = "Lock on Screen Off",
                subtitle = "Immediately locks vault and clears clipboard when display sleeps.",
                checked = settings.lockOnScreenOff,
                onCheckedChange = {
                    runCatching {
                        container.engine.setLockOnScreenOff(epoch, it)
                        container.refreshSettings()
                    }
                },
            )
            SettingsDivider()
            Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Clipboard auto-clear timer", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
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
            SettingsDivider(startInset = 16.dp)
            PreferenceSwitchRow(
                icon = Icons.Rounded.Fingerprint,
                title = "Biometric Login Unlock",
                subtitle = when {
                    !canBiometric -> bioUnavailableReason ?: "Class-3 biometric unavailable."
                    bioLoginEnrolled && twofaEnabled && !bioLoginBypassTotp ->
                        "Active (${if (container.biometricKeystore.usedStrongBox()) "StrongBox" else "TEE"}) · 2FA ON: asks for 6-digit code after scan."
                    bioLoginEnrolled && twofaEnabled && bioLoginBypassTotp ->
                        "Active (${if (container.biometricKeystore.usedStrongBox()) "StrongBox" else "TEE"}) · Skips 2FA Step-2."
                    bioLoginEnrolled ->
                        "Active (${if (container.biometricKeystore.usedStrongBox()) "StrongBox" else "TEE"}) · 2FA OFF: unlocks directly."
                    twofaEnabled ->
                        "Requires Class-3 biometric + Master Password (2FA state respected)."
                    else ->
                        "Requires Class-3 biometric + Master Password (unlocks directly while 2FA is OFF)."
                },
                checked = bioLoginEnrolled,
                enabled = canBiometric,
                onCheckedChange = { want ->
                    if (want) bioEnrollDialog = BioEnrollMode.LOGIN else bioRevokeDialog = BioEnrollMode.LOGIN
                },
            )
            SettingsDivider()
            PreferenceSwitchRow(
                icon = Icons.Rounded.Shield,
                title = "Biometric In-App Actions",
                subtitle = if (!canBiometric) {
                    bioUnavailableReason ?: "Class-3 biometric unavailable."
                } else if (bioReauthEnrolled) {
                    "Tier 1 actions use biometrics. Rotation & 2FA stay Master-Password-only."
                } else {
                    "Skip re-typing password for exports, screenshot toggle, & revokes."
                },
                checked = bioReauthEnrolled,
                enabled = canBiometric,
                onCheckedChange = { want ->
                    if (want) bioEnrollDialog = BioEnrollMode.IN_APP else bioRevokeDialog = BioEnrollMode.IN_APP
                },
            )
            SettingsDivider(startInset = 16.dp)
            Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Touch Behavioral Guard", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                val bStatus = behaviorStatus
                Text(
                    text = if (bStatus != null) {
                        "${bStatus.statusLabel} · Trust ${bStatus.trustScore.toInt()}% (timing only — zero keystrokes)"
                    } else {
                        "Passive touch cadence monitor (timing only — zero keystrokes)"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val bModes = listOf("off" to "Off", "balanced" to "Balanced", "strict" to "Strict")
                val curMode = bStatus?.mode ?: "balanced"
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    bModes.forEachIndexed { idx, (key, label) ->
                        SegmentedButton(
                            selected = curMode == key,
                            onClick = {
                                if (key == curMode) return@SegmentedButton
                                val rank = mapOf("off" to 0, "balanced" to 1, "strict" to 2)
                                if ((rank[key] ?: 1) < (rank[curMode] ?: 1)) {
                                    pendingBehaviorMode = key
                                } else {
                                    runCatching {
                                        behaviorStatus = container.engine.behaviorSetMode(epoch, key, ByteArray(0))
                                    }.onFailure { statusMsg = it.cleanUserMessage(); isError = true }
                                }
                            },
                            shape = SegmentedButtonDefaults.itemShape(index = idx, count = bModes.size),
                            label = { Text(label) },
                        )
                    }
                }
                NkOutlinedButton(
                    text = "Reset Baseline",
                    compact = true,
                    onClick = { showBehaviorResetAuth = true },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        // Vault & Security Section
        SettingsSection(title = "Vault & Security") {
            SettingsNavRow(
                icon = Icons.Rounded.Password,
                title = "Rotate Master Password",
                subtitle = "QuickRewrap or FullKeyRotation (always requires password).",
                onClick = onOpenRotation,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.Key,
                title = "Login 2FA & Recovery Codes",
                subtitle = "TOTP step-2 protection & single-use emergency codes.",
                badge = if (twofaEnabled) "ON" else "OFF",
                badgeContainerColor = if (twofaEnabled) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHighest,
                badgeContentColor = if (twofaEnabled) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant,
                onClick = onOpenTwofa,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.VpnKey,
                title = "Shamir Recovery Kit",
                subtitle = "Split vault recovery across M-of-N offline shares.",
                onClick = onOpenShamir,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.Shield,
                title = "Duress Decoy Vault",
                subtitle = "Opens a separate decoy vault if forced to unlock.",
                onClick = onOpenDuress,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.Group,
                title = "Profiles Manager",
                subtitle = "Active: $activeProfile",
                onClick = onOpenProfiles,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.FileDownload,
                title = "Export & Decrypt (PDF / TXT)",
                subtitle = "Dual-password encrypted export & zero-disk decrypt viewer.",
                onClick = onOpenExportDecrypt,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.EnhancedEncryption,
                title = "Export pepper.key Backup",
                subtitle = "Store separately from passwords.db / .pqbak snapshots.",
                onClick = onOpenPepperExport,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.DeleteOutline,
                title = "Recently Deleted",
                subtitle = "30-day trash before sync tombstone cleanup.",
                badge = if (trashCount > 0) trashCount.toString() else null,
                onClick = onOpenTrash,
            )
        }

        // Sync & Ecosystem Section
        SettingsSection(title = "Sync & Ecosystem") {
            SettingsNavRow(
                icon = Icons.Rounded.Sync,
                title = "Desktop Sync & Paired Devices",
                subtitle = "Zero-cloud LAN P2P QR sync, .pqbak, & Syncthing.",
                badge = if (pairedCount > 0u) "$pairedCount peer${if (pairedCount > 1u) "s" else ""}" else null,
                onClick = onOpenSync,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.Devices,
                title = "Autofill & Chrome 135+ Setup",
                subtitle = "System autofill, exclusions, & custom trusted browsers.",
                onClick = onOpenAutofillSetup,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.VpnKey,
                title = "Passkeys (WebAuthn)",
                subtitle = "ES256 & EdDSA passkeys for Chrome 135+ and Android apps.",
                onClick = onOpenPasskeys,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.Shield,
                title = "Hardware Keys (USB-C / NFC)",
                subtitle = "CTAP2 hmac-secret unlock (YubiKey, SoloKeys, Nitrokey).",
                onClick = onOpenHardwareKeys,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.EnhancedEncryption,
                title = "Tags & Folders (CRDT)",
                subtitle = "Color-coded tags & sub-folders (Desktop v2.3.5 safe).",
                onClick = onOpenTags,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.FileDownload,
                title = "Credential Exchange (CXF / CXP)",
                subtitle = "Export/import passkeys & vault via CXF v1.0 or .nkcx.",
                onClick = onOpenCxf,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.Lock,
                title = "Quantum Safe (.nksafe)",
                subtitle = "Zero-disk encrypted videos, PDFs, images & USB-C OTG.",
                onClick = onOpenQuantumSafe,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.EnhancedEncryption,
                title = "Encrypted File Locker",
                subtitle = "Store SSH keys, PDFs & recovery files (<= 50 MiB, NKFILE1).",
                onClick = onOpenFileLocker,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.FileDownload,
                title = "Bulk Import (CSV / JSON / Auth QR)",
                subtitle = "Chrome CSV, Bitwarden JSON, KeePass XML & Google Auth QR.",
                onClick = onOpenBulkImport,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.Share,
                title = "Global Secure Share",
                subtitle = "Quick Global Link (no server) & Self-Hosted Relay.",
                onClick = onOpenShareAdmin,
            )
        }

        // System & Diagnostics Section
        SettingsSection(title = "System & Diagnostics") {
            if (UpdaterBridge.SUPPORTS_UPDATE_CHECK) {
                Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Icon(Icons.Rounded.SystemUpdate, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Column(modifier = Modifier.weight(1f)) {
                            Text("App Updates (GitHub)", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                            Text("Installed: v${BuildConfig.VERSION_NAME} (Ed25519 + SHA-256 verified)", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    updateStatusMsg?.let {
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                    }
                    val upd = updateCheckResult
                    if (upd != null && upd.updateAvailable) {
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("Update Available: ${upd.tagName} (Verified ✓)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                if (upd.releaseNotes.isNotBlank()) {
                                    Text(upd.releaseNotes.take(280), style = MaterialTheme.typography.bodySmall)
                                }
                                val apk = downloadedApkFile
                                if (apk == null) {
                                    NkPrimaryButton(
                                        text = if (updateBusy) "Downloading & Verifying…" else "Download Verified APK",
                                        icon = Icons.Rounded.Download,
                                        enabled = !updateBusy,
                                        compact = true,
                                        onClick = {
                                            updateBusy = true
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching { UpdaterBridge.downloadVerifiedApk(context, container.engine, upd) }
                                                }
                                                updateBusy = false
                                                res.onSuccess {
                                                    downloadedApkFile = it
                                                    updateStatusMsg = "APK SHA-256 verified — ready to install."
                                                }.onFailure {
                                                    updateStatusMsg = it.cleanUserMessage("Download failed.")
                                                }
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                } else {
                                    NkPrimaryButton(
                                        text = if (UpdaterBridge.canRequestInstall(context)) "Install Update" else "Allow Install & Update",
                                        enabled = !updateBusy,
                                        compact = true,
                                        onClick = {
                                            if (UpdaterBridge.canRequestInstall(context)) {
                                                UpdaterBridge.launchApkInstaller(context, apk)
                                            } else {
                                                UpdaterBridge.openInstallPermissionSettings(context)
                                                updateStatusMsg = "Enable 'Install unknown apps' for NullKey, then tap Install Update again."
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }
                    }
                    NkOutlinedButton(
                        text = if (updateBusy) "Checking…" else "Check for Updates",
                        enabled = !updateBusy,
                        compact = true,
                        onClick = {
                            updateBusy = true
                            downloadedApkFile = null
                            updateStatusMsg = null
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching {
                                        UpdaterBridge.checkLatestMobileRelease(
                                            container.engine,
                                            BuildConfig.VERSION_CODE.toULong(),
                                        )
                                    }
                                }
                                updateBusy = false
                                res.onSuccess {
                                    updateCheckResult = it
                                    updateStatusMsg = if (it.updateAvailable) {
                                        "New signed release ${it.tagName} found."
                                    } else {
                                        "You are up to date (${it.tagName})."
                                    }
                                }.onFailure {
                                    updateStatusMsg = it.cleanUserMessage("Update check failed.")
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                SettingsDivider()
            }
            SettingsNavRow(
                icon = Icons.Rounded.Build,
                title = "Utilities, Offline Tools & Crashes",
                subtitle = "Local backup, note formatter, audit, & update verifier.",
                onClick = onOpenUtilities,
            )
            SettingsDivider()
            SettingsNavRow(
                icon = Icons.Rounded.BatterySaver,
                title = "OEM Battery & Android 16 Warnings",
                subtitle = "Background kill guidance & Private Space notices.",
                onClick = onOpenDeviceWarnings,
            )
        }

        Spacer(modifier = Modifier.height(104.dp))
    }

    pendingBehaviorMode?.let { targetMode ->
        SensitiveActionAuthSheet(
            container = container,
            epoch = epoch,
            captureProtection = settings.captureProtection,
            title = "Lower Behavioral Protection?",
            description = "Switching Touch Behavioral Guard to '${targetMode.uppercase()}' reduces anomaly sensitivity.",
            confirmLabel = "Confirm",
            onDismiss = { pendingBehaviorMode = null },
            onAuthenticated = { pwBytes, _ ->
                pendingBehaviorMode = null
                runCatching {
                    behaviorStatus = container.engine.behaviorSetMode(epoch, targetMode, pwBytes.copyOf())
                    statusMsg = "Behavioral Guard set to ${targetMode.uppercase()}."
                    isError = false
                }.onFailure {
                    statusMsg = it.cleanUserMessage("Failed updating behavioral mode.")
                    isError = true
                }
                pwBytes.fill(0)
            },
        )
    }

    if (showBehaviorResetAuth) {
        SensitiveActionAuthSheet(
            container = container,
            epoch = epoch,
            captureProtection = settings.captureProtection,
            title = "Reset Behavioral Baseline?",
            description = "Clears your learned touch cadence profile and restarts calibration.",
            confirmLabel = "Reset",
            onDismiss = { showBehaviorResetAuth = false },
            onAuthenticated = { pwBytes, _ ->
                showBehaviorResetAuth = false
                runCatching {
                    behaviorStatus = container.engine.behaviorResetProfile(epoch, pwBytes.copyOf())
                    statusMsg = "Behavioral baseline reset."
                    isError = false
                }.onFailure {
                    statusMsg = it.cleanUserMessage("Failed resetting baseline.")
                    isError = true
                }
                pwBytes.fill(0)
            },
        )
    }

    if (showDisableCaptureAuth) {
        SensitiveActionAuthSheet(
            container = container,
            epoch = epoch,
            captureProtection = settings.captureProtection,
            title = "Allow Screenshots?",
            description = "Disabling FLAG_SECURE allows screenshots, screen recording, and Recents thumbnails to capture vault contents. This change is logged in the audit trail.",
            confirmLabel = "Disable Shield",
            onDismiss = { showDisableCaptureAuth = false },
            onAuthenticated = { pwBytes, _ ->
                showDisableCaptureAuth = false
                scope.launch {
                    try {
                        container.engine.setCaptureProtection(epoch, pwBytes.copyOf(), false)
                        container.refreshSettings()
                        statusMsg = "Screenshots temporarily allowed (logged in Audit)."
                        isError = false
                    } catch (t: Throwable) {
                        statusMsg = t.message ?: "Failed updating screenshot shield."
                        isError = true
                    } finally {
                        pwBytes.fill(0)
                    }
                }
            },
        )
    }

    bioEnrollDialog?.let { mode ->
        var pw by remember { mutableStateOf("") }
        var skipTwofaOnBio by remember { mutableStateOf(false) }
        var err by remember { mutableStateOf<String?>(null) }
        var enrollBusy by remember { mutableStateOf(false) }
        SecureModalDialog(captureProtection = settings.captureProtection, onDismissRequest = { if (!enrollBusy) bioEnrollDialog = null }) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    if (mode == BioEnrollMode.LOGIN) "Enroll Biometric Login" else "Enroll In-App Biometrics",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    if (mode == BioEnrollMode.LOGIN) {
                        if (twofaEnabled) {
                            "Confirm your Master Password, then scan a Class-3 fingerprint/face. Login 2FA is ON — by default you'll still enter your 6-digit code after biometric scan."
                        } else {
                            "Confirm your Master Password, then scan a Class-3 fingerprint/face. Login 2FA is OFF, so biometrics will unlock your vault directly."
                        }
                    } else {
                        "Confirm your Master Password, then scan a Class-3 fingerprint/face for Tier 1 in-app confirmations (rotation & 2FA stay Master-Password-only)."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (mode == BioEnrollMode.LOGIN && twofaEnabled) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = skipTwofaOnBio,
                            onCheckedChange = { skipTwofaOnBio = it },
                        )
                        Text(
                            "Skip 2FA Step-2 after Class-3 biometric scan",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                SecurePasswordField(value = pw, onValueChange = { pw = it; err = null }, label = "Master Password")
                err?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    NkOutlinedButton(
                        text = "Cancel",
                        enabled = !enrollBusy,
                        onClick = { bioEnrollDialog = null },
                        modifier = Modifier.weight(1f),
                    )
                    NkPrimaryButton(
                        text = if (enrollBusy) "Saving…" else "Continue",
                        enabled = pw.isNotEmpty() && !enrollBusy,
                        onClick = {
                            val activity = context as? FragmentActivity ?: run {
                                err = "Biometric prompt unavailable."
                                return@NkPrimaryButton
                            }
                            val pwCopy = pw.encodeToByteArray()
                            val (cipher, sb) = runCatching {
                                if (mode == BioEnrollMode.LOGIN) {
                                    container.biometricKeystore.prepareEnrollCipher()
                                } else {
                                    container.biometricKeystore.prepareReauthEnrollCipher()
                                }
                            }.getOrElse {
                                pwCopy.fill(0)
                                err = it.cleanUserMessage("Hardware keystore unavailable.")
                                return@NkPrimaryButton
                            }
                            val guard = container.acquireSuppressAutoLock()
                            val prompt = BiometricPrompt(
                                activity,
                                ContextCompat.getMainExecutor(context),
                                object : BiometricPrompt.AuthenticationCallback() {
                                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                        guard.close()
                                        val authedCipher = result.cryptoObject?.cipher ?: run {
                                            pwCopy.fill(0)
                                            err = "Hardware cipher missing after biometric prompt."
                                            return
                                        }
                                        enrollBusy = true
                                        val rawSecret = runCatching {
                                            if (mode == BioEnrollMode.LOGIN) {
                                                container.biometricKeystore.finishEnroll(authedCipher, activeProfileId, sb).first
                                            } else {
                                                container.biometricKeystore.finishReauthEnroll(authedCipher, sb)
                                            }
                                        }.getOrElse {
                                            pwCopy.fill(0)
                                            enrollBusy = false
                                            err = it.cleanUserMessage("Failed sealing biometric key.")
                                            return
                                        }
                                        scope.launch {
                                            val saveRes = withContext(Dispatchers.Default) {
                                                try {
                                                    if (mode == BioEnrollMode.LOGIN) {
                                                        val slotId = container.engine.enrollBiometricSlot(
                                                            epoch,
                                                            pwCopy.copyOf(),
                                                            rawSecret.copyOf(),
                                                            "Android Biometric",
                                                            skipTwofaOnBio,
                                                        )
                                                        container.biometricKeystore.bindSlotId(slotId)
                                                    } else {
                                                        container.engine.enrollInAppBioReauth(
                                                            epoch,
                                                            pwCopy.copyOf(),
                                                            rawSecret.copyOf(),
                                                        )
                                                    }
                                                    Result.success(Unit)
                                                } catch (t: Throwable) {
                                                    if (mode == BioEnrollMode.LOGIN) container.biometricKeystore.clearAll()
                                                    else container.biometricKeystore.clearReauth()
                                                    Result.failure(t)
                                                } finally {
                                                    rawSecret.fill(0)
                                                    pwCopy.fill(0)
                                                }
                                            }
                                            enrollBusy = false
                                            saveRes.onSuccess {
                                                statusMsg = if (mode == BioEnrollMode.LOGIN) {
                                                    "Biometric Login enrolled (${if (sb) "StrongBox" else "TEE"})."
                                                } else {
                                                    "Biometric In-App Actions enrolled (${if (sb) "StrongBox" else "TEE"})."
                                                }
                                                isError = false
                                                bioEnrollDialog = null
                                                reloadStatus()
                                            }.onFailure { t ->
                                                err = t.cleanUserMessage("Enrollment failed — check your Master Password.")
                                            }
                                        }
                                    }

                                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                                        guard.close()
                                        pwCopy.fill(0)
                                        if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                                            errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                                            errorCode != BiometricPrompt.ERROR_CANCELED
                                        ) {
                                            err = errString.toString()
                                        }
                                    }

                                    override fun onAuthenticationFailed() {
                                        err = "Biometric not recognized."
                                    }
                                },
                            )
                            val info = BiometricPrompt.PromptInfo.Builder()
                                .setTitle("Confirm Biometric Enrollment")
                                .setSubtitle(if (sb) "Hardware StrongBox" else "Hardware TEE")
                                .setNegativeButtonText("Cancel")
                                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                                .build()
                            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }

    bioRevokeDialog?.let { mode ->
        var pw by remember { mutableStateOf("") }
        var err by remember { mutableStateOf<String?>(null) }
        SecureModalDialog(captureProtection = settings.captureProtection, onDismissRequest = { bioRevokeDialog = null }) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    if (mode == BioEnrollMode.LOGIN) "Disable Biometric Login?" else "Disable In-App Biometrics?",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                )
                SecurePasswordField(value = pw, onValueChange = { pw = it; err = null }, label = "Master Password")
                err?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = { bioRevokeDialog = null }, modifier = Modifier.weight(1f)) { Text("Cancel") }
                    Button(
                        enabled = pw.isNotEmpty(),
                        onClick = {
                            val bytes = pw.encodeToByteArray()
                            try {
                                if (mode == BioEnrollMode.LOGIN) {
                                    val slotId = container.biometricKeystore.activeSlotId()
                                    if (slotId != null) {
                                        container.engine.revokeBiometricSlot(epoch, bytes.copyOf(), slotId)
                                    }
                                    container.biometricKeystore.clearAll()
                                    statusMsg = "Biometric Login disabled."
                                } else {
                                    container.engine.revokeInAppBioReauth(epoch, bytes.copyOf())
                                    container.biometricKeystore.clearReauth()
                                    statusMsg = "Biometric In-App Actions disabled."
                                }
                                isError = false
                                bioRevokeDialog = null
                                reloadStatus()
                            } catch (t: Throwable) {
                                err = t.message ?: "Failed disabling biometrics."
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Disable") }
                }
            }
        }
    }
}

@Composable
private fun StatusPill(
    text: String,
    container: androidx.compose.ui.graphics.Color = MaterialTheme.colorScheme.surfaceContainerLowest.copy(alpha = 0.78f),
    content: androidx.compose.ui.graphics.Color = MaterialTheme.colorScheme.onSurface,
) {
    Surface(shape = RoundedCornerShape(12.dp), color = container) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = content,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
        )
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
