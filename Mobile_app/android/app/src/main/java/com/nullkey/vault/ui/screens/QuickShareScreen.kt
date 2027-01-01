package com.nullkey.vault.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.StopCircle
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.material3.TextButton
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.nullkey.vault.AppContainer
import com.nullkey.vault.share.QuickShareTunnelService
import com.nullkey.vault.ui.components.NkButtonHeight
import com.nullkey.vault.ui.components.NkButtonShape
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.PreferenceSwitchRow
import com.nullkey.vault.ui.components.SecretRevealRow
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.bringIntoViewOnFocus
import com.nullkey.vault.ui.components.cleanUserMessage
import com.nullkey.vault.ui.theme.EmeraldFilled
import com.nullkey.vault.ui.theme.StatusAmber
import com.nullkey.vault.ui.theme.StatusCoral
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.QrMatrixView
import uniffi.apm_mobile_ffi.QuickShareConfigInput
import uniffi.apm_mobile_ffi.QuickShareStatusView
import uniffi.apm_mobile_ffi.ShareItemRef
import uniffi.apm_mobile_ffi.TunnelLogEntryView
import uniffi.apm_mobile_ffi.VaultItemSummaryView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class QuickShareTab(val label: String) {
    COMPOSE("Create"),
    ACTIVE("Active"),
    LOGS("Logs"),
}

private const val MAX_LINK_TTL_SECS = 21_580L // 6h - 20s Android 15/16 dataSync buffer

/**
 * Mode A — Dedicated Pure-Rust Cloudflare Quick Tunnel UI:
 * - Pre-start `Custom Select` / `Entire Vault` (Tier-3 password) item picker + manual secret.
 * - Custom Link Expiry (`1..=359` min, max `6h`) & independent OTP Expiry (`30s..=link_ttl`).
 * - Active dashboard with inline Link QR + Link + 6-digit OTP + `Share Link + OTP` (WhatsApp/SMS/Gmail)
 *   plus separate `Share Link Only` / `Share OTP Only` buttons, live OTP ring & rotation, and Stop & Wipe.
 * - Encrypted zero-secret activity log viewer (`500` rows inside `session.db`) with SAF export.
 */
@Composable
fun QuickShareScreen(
    container: AppContainer,
    epoch: ULong,
    strictOfflineMode: Boolean,
    onCopySensitive: (String, ByteArray) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var activeTab by remember {
        val st = runCatching { container.engine.quickShareStatus().state }.getOrDefault("idle")
        mutableStateOf(
            if (st == "live" || st == "connecting" || st == "stopping") QuickShareTab.ACTIVE else QuickShareTab.COMPOSE,
        )
    }

    // Compose state
    var allItems by remember { mutableStateOf<List<VaultItemSummaryView>>(emptyList()) }
    var itemQuery by remember { mutableStateOf("") }
    var shareAllVault by remember { mutableStateOf(false) }
    var selectedKeys by remember { mutableStateOf<Set<String>>(emptySet()) }
    var confirmAllChecked by remember { mutableStateOf(false) }
    var masterPassword by remember { mutableStateOf("") }
    var manualTitle by remember { mutableStateOf("") }
    var manualSecret by remember { mutableStateOf("") }
    var linkMinutes by remember { mutableIntStateOf(60) }
    var customLinkMinText by remember { mutableStateOf("") }
    var useCustomLinkMin by remember { mutableStateOf(false) }
    var otpSecs by remember { mutableLongStateOf(300L) }
    var customOtpSecsText by remember { mutableStateOf("") }
    var useCustomOtp by remember { mutableStateOf(false) }
    var maxViews by remember { mutableIntStateOf(1) }
    var keepAliveOnLock by remember { mutableStateOf(true) }

    // Active tunnel transient state (never written to disk!)
    var status by remember { mutableStateOf(runCatching { container.engine.quickShareStatus() }.getOrNull()) }
    var shareUrlBytes by remember { mutableStateOf<ByteArray?>(null) }
    var otpBytes by remember { mutableStateOf<ByteArray?>(null) }
    var qrMatrix by remember { mutableStateOf<QrMatrixView?>(null) }
    var edgeLocation by remember { mutableStateOf("") }
    var totalOtpWindowSecs by remember { mutableLongStateOf(300L) }
    var totalLinkWindowSecs by remember { mutableLongStateOf(3600L) }
    var nowSecs by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }

    // Logs state
    var logFilter by remember { mutableStateOf("all") }
    var logs by remember { mutableStateOf<List<TunnelLogEntryView>>(emptyList()) }

    var busy by remember { mutableStateOf(false) }
    var feedbackMsg by remember { mutableStateOf<String?>(null) }
    var feedbackIsError by remember { mutableStateOf(false) }

    val effectiveLinkTtlSecs: Long = if (linkMinutes >= 360) MAX_LINK_TTL_SECS else (linkMinutes.coerceIn(1, 359) * 60L)
    val effectiveOtpTtlSecs: Long = otpSecs.coerceIn(30L, effectiveLinkTtlSecs)

    val notifPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        // Tunnel proceeds even if notifications are denied, though persistent controls need permission.
    }

    val exportLogsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                val json = buildSanitizedLogsJson(logs)
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { it.write(json.toByteArray()) }
                }
            }.onSuccess {
                feedbackMsg = "Sanitized logs exported."
                feedbackIsError = false
            }.onFailure {
                feedbackMsg = it.cleanUserMessage("Failed exporting logs.")
                feedbackIsError = true
            }
        }
    }

    fun reloadLogs() {
        runCatching { logs = container.engine.quickShareListLogs(epoch, logFilter) }
            .onFailure {
                feedbackMsg = it.cleanUserMessage("Failed loading logs.")
                feedbackIsError = true
            }
    }

    DisposableEffect(Unit) {
        onDispose {
            shareUrlBytes?.fill(0)
            otpBytes?.fill(0)
        }
    }

    LaunchedEffect(epoch) {
        runCatching { allItems = container.engine.listSummaries(epoch, "all", "") }
        reloadLogs()
    }

    LaunchedEffect(logFilter, activeTab) {
        if (activeTab == QuickShareTab.LOGS) reloadLogs()
    }

    LaunchedEffect(Unit) {
        while (true) {
            nowSecs = System.currentTimeMillis() / 1000L
            val next = runCatching { container.engine.quickShareStatus() }.getOrNull()
            if (next != null) {
                status = next
                if (next.state == "ended" || next.state == "expired" || next.state == "revoked") {
                    shareUrlBytes?.fill(0)
                    otpBytes?.fill(0)
                    shareUrlBytes = null
                    otpBytes = null
                    qrMatrix = null
                }
            }
            delay(1_000L)
        }
    }

    fun launchShareSheet(text: String, subject: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, subject)
            putExtra(Intent.EXTRA_TEXT, text)
        }
        runCatching {
            context.startActivity(Intent.createChooser(intent, subject))
        }.onFailure {
            feedbackMsg = "No app available to share."
            feedbackIsError = true
        }
    }

    fun startTunnel() {
        if (strictOfflineMode) {
            feedbackMsg = "Disable Strict Offline Mode in Security Hub first."
            feedbackIsError = true
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        val refs = if (shareAllVault) {
            emptyList()
        } else {
            selectedKeys.mapNotNull { key ->
                val parts = key.split(":", limit = 2)
                if (parts.size == 2) ShareItemRef(parts[0], parts[1]) else null
            }
        }
        if (!shareAllVault && refs.isEmpty() && manualSecret.isEmpty()) {
            feedbackMsg = "Select at least one vault item or enter a custom secret."
            feedbackIsError = true
            return
        }
        if (shareAllVault && (!confirmAllChecked || masterPassword.isEmpty())) {
            feedbackMsg = "Enter your Master Password and confirm the checkbox to share entire vault."
            feedbackIsError = true
            return
        }

        busy = true
        feedbackMsg = null
        val pwBytes = masterPassword.encodeToByteArray()
        val secretBytes = manualSecret.encodeToByteArray()
        val reqCfg = QuickShareConfigInput(
            itemRefs = refs,
            shareAllVault = shareAllVault,
            masterPasswordUtf8 = pwBytes.copyOf(),
            manualTitle = manualTitle,
            manualSecretUtf8 = secretBytes.copyOf(),
            linkTtlSecs = effectiveLinkTtlSecs.toULong(),
            otpTtlSecs = effectiveOtpTtlSecs.toULong(),
            maxViews = maxViews.toUInt(),
            stopOnVaultLock = !keepAliveOnLock,
        )

        scope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    val started = container.engine.quickShareStart(epoch, reqCfg)
                    val qr = runCatching {
                        container.engine.encodeShareQrMatrix(started.shareUrlUtf8.copyOf())
                    }.getOrNull()
                    Result.success(started to qr)
                } catch (t: Throwable) {
                    Result.failure(t)
                } finally {
                    pwBytes.fill(0)
                    secretBytes.fill(0)
                }
            }
            busy = false
            masterPassword = ""
            manualSecret = ""
            res.onSuccess { (started, qr) ->
                shareUrlBytes?.fill(0)
                otpBytes?.fill(0)
                shareUrlBytes = started.shareUrlUtf8
                otpBytes = started.otpCodeUtf8
                qrMatrix = qr
                edgeLocation = started.edgeLocation
                totalLinkWindowSecs = effectiveLinkTtlSecs
                totalOtpWindowSecs = effectiveOtpTtlSecs
                status = runCatching { container.engine.quickShareStatus() }.getOrNull()
                QuickShareTunnelService.start(context)
                activeTab = QuickShareTab.ACTIVE
                feedbackMsg = "Quick tunnel is live (${started.itemCount} item(s) encrypted)."
                feedbackIsError = false
                reloadLogs()
            }.onFailure { err ->
                feedbackMsg = err.cleanUserMessage("Failed starting Quick Tunnel.")
                feedbackIsError = true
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
        Spacer(modifier = Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Column(modifier = Modifier.weight(1f)) {
                Text("Quick Global Link", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text(
                    "Pure-Rust QUIC · trycloudflare.com · Max 6h",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            QuickShareTab.entries.forEachIndexed { idx, tab ->
                SegmentedButton(
                    selected = activeTab == tab,
                    onClick = { activeTab = tab },
                    shape = SegmentedButtonDefaults.itemShape(idx, QuickShareTab.entries.size),
                    label = { Text(tab.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                )
            }
        }

        feedbackMsg?.let { msg ->
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = if (feedbackIsError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(msg, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
        }

        when (activeTab) {
            QuickShareTab.COMPOSE -> {
                ComposeQuickShareSection(
                    allItems = allItems,
                    itemQuery = itemQuery,
                    onItemQueryChange = { itemQuery = it },
                    shareAllVault = shareAllVault,
                    onShareAllChange = {
                        shareAllVault = it
                        confirmAllChecked = false
                    },
                    selectedKeys = selectedKeys,
                    onToggleKey = { k ->
                        selectedKeys = if (k in selectedKeys) selectedKeys - k else selectedKeys + k
                    },
                    confirmAllChecked = confirmAllChecked,
                    onConfirmAllChange = { confirmAllChecked = it },
                    masterPassword = masterPassword,
                    onMasterPasswordChange = { masterPassword = it },
                    manualTitle = manualTitle,
                    onManualTitleChange = { manualTitle = it },
                    manualSecret = manualSecret,
                    onManualSecretChange = { manualSecret = it },
                    linkMinutes = linkMinutes,
                    useCustomLinkMin = useCustomLinkMin,
                    customLinkMinText = customLinkMinText,
                    onSelectLinkPreset = { mins ->
                        useCustomLinkMin = false
                        linkMinutes = mins
                        if (otpSecs > (if (mins >= 360) MAX_LINK_TTL_SECS else mins * 60L)) {
                            otpSecs = if (mins >= 360) MAX_LINK_TTL_SECS else mins * 60L
                        }
                    },
                    onEnableCustomLink = {
                        useCustomLinkMin = true
                        customLinkMinText = linkMinutes.toString()
                    },
                    onCustomLinkTextChange = { raw ->
                        val digits = raw.filter { it.isDigit() }.take(3)
                        customLinkMinText = digits
                        digits.toIntOrNull()?.let { v ->
                            linkMinutes = v.coerceIn(1, 360)
                            val cap = if (linkMinutes >= 360) MAX_LINK_TTL_SECS else linkMinutes * 60L
                            if (otpSecs > cap) otpSecs = cap
                        }
                    },
                    otpSecs = otpSecs,
                    effectiveLinkTtlSecs = effectiveLinkTtlSecs,
                    useCustomOtp = useCustomOtp,
                    customOtpSecsText = customOtpSecsText,
                    onSelectOtpPreset = { s ->
                        useCustomOtp = false
                        otpSecs = s.coerceIn(30L, effectiveLinkTtlSecs)
                    },
                    onEnableCustomOtp = {
                        useCustomOtp = true
                        customOtpSecsText = otpSecs.toString()
                    },
                    onCustomOtpTextChange = { raw ->
                        val digits = raw.filter { it.isDigit() }.take(5)
                        customOtpSecsText = digits
                        digits.toLongOrNull()?.let { v ->
                            otpSecs = v.coerceIn(30L, effectiveLinkTtlSecs)
                        }
                    },
                    maxViews = maxViews,
                    onMaxViewsChange = { maxViews = it },
                    keepAliveOnLock = keepAliveOnLock,
                    onKeepAliveChange = { keepAliveOnLock = it },
                    busy = busy,
                    strictOfflineMode = strictOfflineMode,
                    onStart = ::startTunnel,
                )
            }

            QuickShareTab.ACTIVE -> {
                ActiveTunnelSection(
                    status = status,
                    edgeLocation = edgeLocation,
                    shareUrlBytes = shareUrlBytes,
                    otpBytes = otpBytes,
                    qrMatrix = qrMatrix,
                    totalLinkWindowSecs = totalLinkWindowSecs,
                    totalOtpWindowSecs = totalOtpWindowSecs,
                    nowSecs = nowSecs,
                    busy = busy,
                    onCopySensitive = onCopySensitive,
                    onShareCombined = {
                        val url = shareUrlBytes?.decodeToString().orEmpty()
                        val otp = otpBytes?.decodeToString().orEmpty()
                        if (url.isNotEmpty() && otp.isNotEmpty()) {
                            val rem = ((status?.linkExpiresAtUnix ?: nowSecs) - nowSecs).coerceAtLeast(0L)
                            val body = "NullKey Encrypted Share\n\nLink: $url\nOTP: $otp\nExpires in: ${formatDur(rem)}\n\nOpen the link in any browser and enter the 6-digit OTP to decrypt locally."
                            launchShareSheet(body, "NullKey Secure Share")
                        }
                    },
                    onShareLinkOnly = {
                        val url = shareUrlBytes?.decodeToString().orEmpty()
                        if (url.isNotEmpty()) {
                            launchShareSheet(url, "NullKey Share Link")
                        }
                    },
                    onShareOtpOnly = {
                        val otp = otpBytes?.decodeToString().orEmpty()
                        if (otp.isNotEmpty()) {
                            launchShareSheet("NullKey 6-digit OTP: $otp", "NullKey Share OTP")
                        }
                    },
                    onRotateOtp = {
                        busy = true
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                runCatching { container.engine.quickShareRotateOtp(epoch) }
                            }
                            busy = false
                            res.onSuccess { rotated ->
                                otpBytes?.fill(0)
                                otpBytes = rotated.otpCodeUtf8
                                status = runCatching { container.engine.quickShareStatus() }.getOrNull()
                                feedbackMsg = "New OTP generated — recipient ring resets automatically."
                                feedbackIsError = false
                            }.onFailure {
                                feedbackMsg = it.cleanUserMessage("Failed rotating OTP.")
                                feedbackIsError = true
                            }
                        }
                    },
                    onStopTunnel = {
                        busy = true
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                runCatching { container.engine.quickShareStop("user_manual") }
                            }
                            busy = false
                            QuickShareTunnelService.stop(context)
                            shareUrlBytes?.fill(0)
                            otpBytes?.fill(0)
                            shareUrlBytes = null
                            otpBytes = null
                            qrMatrix = null
                            status = runCatching { container.engine.quickShareStatus() }.getOrNull()
                            res.onSuccess {
                                feedbackMsg = "Tunnel stopped — open browser pages will wipe & refresh automatically."
                                feedbackIsError = false
                                reloadLogs()
                            }.onFailure {
                                feedbackMsg = it.cleanUserMessage("Failed stopping tunnel.")
                                feedbackIsError = true
                            }
                        }
                    },
                    onGoCompose = { activeTab = QuickShareTab.COMPOSE },
                )
            }

            QuickShareTab.LOGS -> {
                LogsSection(
                    filter = logFilter,
                    onFilterChange = { logFilter = it },
                    logs = logs,
                    onRefresh = ::reloadLogs,
                    onExport = { exportLogsLauncher.launch("nullkey-quick-share-logs.json") },
                    onClear = {
                        runCatching { container.engine.quickShareClearLogs(epoch) }
                            .onSuccess { count ->
                                logs = emptyList()
                                feedbackMsg = "Cleared $count log entry(ies)."
                                feedbackIsError = false
                            }.onFailure {
                                feedbackMsg = it.cleanUserMessage("Failed clearing logs.")
                                feedbackIsError = true
                            }
                    },
                )
            }
        }

        Spacer(modifier = Modifier.height(28.dp))
    }
}

@Composable
private fun ComposeQuickShareSection(
    allItems: List<VaultItemSummaryView>,
    itemQuery: String,
    onItemQueryChange: (String) -> Unit,
    shareAllVault: Boolean,
    onShareAllChange: (Boolean) -> Unit,
    selectedKeys: Set<String>,
    onToggleKey: (String) -> Unit,
    confirmAllChecked: Boolean,
    onConfirmAllChange: (Boolean) -> Unit,
    masterPassword: String,
    onMasterPasswordChange: (String) -> Unit,
    manualTitle: String,
    onManualTitleChange: (String) -> Unit,
    manualSecret: String,
    onManualSecretChange: (String) -> Unit,
    linkMinutes: Int,
    useCustomLinkMin: Boolean,
    customLinkMinText: String,
    onSelectLinkPreset: (Int) -> Unit,
    onEnableCustomLink: () -> Unit,
    onCustomLinkTextChange: (String) -> Unit,
    otpSecs: Long,
    effectiveLinkTtlSecs: Long,
    useCustomOtp: Boolean,
    customOtpSecsText: String,
    onSelectOtpPreset: (Long) -> Unit,
    onEnableCustomOtp: () -> Unit,
    onCustomOtpTextChange: (String) -> Unit,
    maxViews: Int,
    onMaxViewsChange: (Int) -> Unit,
    keepAliveOnLock: Boolean,
    onKeepAliveChange: (Boolean) -> Unit,
    busy: Boolean,
    strictOfflineMode: Boolean,
    onStart: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("What to Share", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = !shareAllVault,
                    onClick = { onShareAllChange(false) },
                    shape = SegmentedButtonDefaults.itemShape(0, 2),
                    label = { Text("Custom (${selectedKeys.size})", maxLines = 1) },
                )
                SegmentedButton(
                    selected = shareAllVault,
                    onClick = { onShareAllChange(true) },
                    shape = SegmentedButtonDefaults.itemShape(1, 2),
                    label = { Text("Entire Vault (${allItems.size})", maxLines = 1) },
                )
            }

            if (shareAllVault) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "Full-vault share includes all ${allItems.size} decrypted entries (Logins, Cards, Notes, IDs, Backup Codes). Raw passwords.db, pepper.key, vault_keys, Shamir & biometric slots are NEVER exported.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                        SecurePasswordField(
                            value = masterPassword,
                            onValueChange = onMasterPasswordChange,
                            label = "Confirm Master Password",
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = confirmAllChecked, onCheckedChange = onConfirmAllChange)
                            Text(
                                "Anyone with BOTH link and OTP can view my vault items.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                        }
                    }
                }
            } else {
                OutlinedTextField(
                    value = itemQuery,
                    onValueChange = onItemQueryChange,
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    placeholder = { Text("Filter vault items…") },
                    singleLine = true,
                    shape = RoundedCornerShape(18.dp),
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
                val q = itemQuery.trim().lowercase()
                val shown = allItems.filter {
                    q.isEmpty() || it.title.lowercase().contains(q) || it.subtitle.lowercase().contains(q)
                }.take(40)
                if (shown.isEmpty()) {
                    Text(
                        "No matching vault items.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        shown.forEach { item ->
                            val key = "${item.category}:${item.rowId}"
                            val checked = key in selectedKeys
                            Surface(
                                onClick = { onToggleKey(key) },
                                shape = RoundedCornerShape(14.dp),
                                color = if (checked) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.6f) else MaterialTheme.colorScheme.surfaceContainerLow,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Checkbox(checked = checked, onCheckedChange = { onToggleKey(key) })
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            item.title,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            "${item.category.uppercase()} · ${item.subtitle}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            OutlinedTextField(
                value = manualTitle,
                onValueChange = onManualTitleChange,
                label = { Text("Optional custom secret title") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
            )
            SecurePasswordField(
                value = manualSecret,
                onValueChange = onManualSecretChange,
                label = "Optional custom secret / text",
            )
        }
    }

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Expiry & Views", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "Link expiry: ${formatDur(effectiveLinkTtlSecs)} (max 6h Android limit)",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf(5 to "5m", 15 to "15m", 30 to "30m", 60 to "1h", 180 to "3h", 360 to "6h").forEach { (m, lbl) ->
                    FilterChip(
                        selected = !useCustomLinkMin && linkMinutes == m,
                        onClick = { onSelectLinkPreset(m) },
                        label = { Text(lbl) },
                    )
                }
                FilterChip(
                    selected = useCustomLinkMin,
                    onClick = onEnableCustomLink,
                    label = { Text("Custom") },
                )
            }
            if (useCustomLinkMin) {
                OutlinedTextField(
                    value = customLinkMinText,
                    onValueChange = onCustomLinkTextChange,
                    label = { Text("Custom link minutes (1–360)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
            }

            Text(
                "OTP expiry: ${formatDur(otpSecs.coerceIn(30L, effectiveLinkTtlSecs))} (independent)",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf(60L to "1m", 120L to "2m", 300L to "5m", 600L to "10m", effectiveLinkTtlSecs to "Same").forEach { (s, lbl) ->
                    FilterChip(
                        selected = !useCustomOtp && otpSecs == s.coerceIn(30L, effectiveLinkTtlSecs),
                        onClick = { onSelectOtpPreset(s) },
                        label = { Text(lbl) },
                    )
                }
                FilterChip(
                    selected = useCustomOtp,
                    onClick = onEnableCustomOtp,
                    label = { Text("Custom") },
                )
            }
            if (useCustomOtp) {
                OutlinedTextField(
                    value = customOtpSecsText,
                    onValueChange = onCustomOtpTextChange,
                    label = { Text("Custom OTP seconds (30–$effectiveLinkTtlSecs)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
            }

            Text("Max views", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(1, 2, 3, 5, 10).forEach { v ->
                    FilterChip(selected = maxViews == v, onClick = { onMaxViewsChange(v) }, label = { Text("$v") })
                }
            }

            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                PreferenceSwitchRow(
                    title = "Keep link active when vault locks",
                    subtitle = "Master DEK is wiped on lock; only the encrypted blob stays live until expiry or Stop.",
                    checked = keepAliveOnLock,
                    onCheckedChange = onKeepAliveChange,
                )
            }

            Button(
                onClick = onStart,
                enabled = !busy && !strictOfflineMode,
                shape = NkButtonShape,
                modifier = Modifier.fillMaxWidth().height(NkButtonHeight),
            ) {
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                } else {
                    Text("Start Quick Tunnel & Generate Link", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

@Composable
private fun ActiveTunnelSection(
    status: QuickShareStatusView?,
    edgeLocation: String,
    shareUrlBytes: ByteArray?,
    otpBytes: ByteArray?,
    qrMatrix: QrMatrixView?,
    totalLinkWindowSecs: Long,
    totalOtpWindowSecs: Long,
    nowSecs: Long,
    busy: Boolean,
    onCopySensitive: (String, ByteArray) -> Unit,
    onShareCombined: () -> Unit,
    onShareLinkOnly: () -> Unit,
    onShareOtpOnly: () -> Unit,
    onRotateOtp: () -> Unit,
    onStopTunnel: () -> Unit,
    onGoCompose: () -> Unit,
) {
    val isLive = status?.state == "live" || status?.state == "connecting" || status?.state == "stopping"
    if (!isLive) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("No active tunnel", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    if (status?.lastError?.isNotBlank() == true) {
                        status.lastError
                    } else {
                        "Create a temporary encrypted link to start sharing."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                NkPrimaryButton(text = "Create Quick Link", onClick = onGoCompose, modifier = Modifier.fillMaxWidth())
            }
        }
        return
    }

    val linkRem = ((status.linkExpiresAtUnix - nowSecs).coerceAtLeast(0L))
    val otpRem = if (status.otpExpiresAtUnix > 0L) (status.otpExpiresAtUnix - nowSecs).coerceAtLeast(0L) else 0L
    val linkFrac = (linkRem.toFloat() / totalLinkWindowSecs.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
    val otpFrac = (otpRem.toFloat() / totalOtpWindowSecs.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (edgeLocation.isNotBlank()) "LIVE · QUIC ($edgeLocation)" else "LIVE · QUIC",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = EmeraldFilled,
                )
                Text(
                    text = "${status.viewsRemaining}/${status.maxViews} views · ${status.itemCount} item(s)",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            LinearProgressIndicator(
                progress = { linkFrac },
                color = if (linkFrac < 0.15f) StatusCoral else if (linkFrac < 0.35f) StatusAmber else EmeraldFilled,
                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                text = "Link closes automatically in ${formatDur(linkRem)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (status.otpExpiresAtUnix > 0L) {
                OtpCountdownCircle(remainingSecs = otpRem, fraction = otpFrac)
            }
            NkOutlinedButton(
                text = "Generate New OTP",
                icon = Icons.Rounded.Key,
                compact = true,
                enabled = !busy && status.viewsRemaining > 0u,
                onClick = onRotateOtp,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (qrMatrix != null) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Scan Link QR Code", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Box(
                    modifier = Modifier
                        .size(216.dp)
                        .background(Color.White, RoundedCornerShape(16.dp))
                        .padding(10.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    QrMatrixCanvas(matrix = qrMatrix, modifier = Modifier.fillMaxSize())
                }
            }
        }
    }

    if (shareUrlBytes != null && otpBytes != null) {
        SecretRevealRow(label = "Share Link", secretBytes = shareUrlBytes, onCopy = onCopySensitive)
        SecretRevealRow(label = "6-Digit OTP", secretBytes = otpBytes, onCopy = onCopySensitive)

        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                NkPrimaryButton(
                    text = "Share Link + OTP",
                    icon = Icons.Rounded.Share,
                    onClick = onShareCombined,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    "Tip: For strongest 2-channel security, send Link and OTP via separate apps.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NkOutlinedButton(
                        text = "Link Only",
                        icon = Icons.Rounded.Link,
                        compact = true,
                        onClick = onShareLinkOnly,
                        modifier = Modifier.weight(1f),
                    )
                    NkOutlinedButton(
                        text = "OTP Only",
                        icon = Icons.Rounded.Key,
                        compact = true,
                        onClick = onShareOtpOnly,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }

    Button(
        onClick = onStopTunnel,
        enabled = !busy,
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
        ),
        shape = NkButtonShape,
        modifier = Modifier.fillMaxWidth().height(NkButtonHeight),
    ) {
        Icon(Icons.Rounded.StopCircle, contentDescription = null, modifier = Modifier.size(18.dp))
        Spacer(modifier = Modifier.width(8.dp))
        Text("Stop Tunnel & Wipe Browser Now", fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun OtpCountdownCircle(remainingSecs: Long, fraction: Float) {
    val animFrac by animateFloatAsState(targetValue = fraction, label = "quick_otp_ring")
    val ringColor = when {
        fraction <= 0.2f -> StatusCoral
        fraction <= 0.5f -> StatusAmber
        else -> EmeraldFilled
    }
    val trackColor = MaterialTheme.colorScheme.surfaceContainerHighest
    Box(modifier = Modifier.size(112.dp), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(112.dp)) {
            val stroke = Stroke(width = 8.dp.toPx(), cap = StrokeCap.Round)
            drawArc(trackColor, startAngle = -90f, sweepAngle = 360f, useCenter = false, style = stroke)
            drawArc(ringColor, startAngle = -90f, sweepAngle = animFrac * 360f, useCenter = false, style = stroke)
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = formatDur(remainingSecs),
                style = MaterialTheme.typography.titleMedium,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = ringColor,
            )
            Text(
                text = if (remainingSecs == 0L) "EXPIRED" else "OTP TTL",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun QrMatrixCanvas(matrix: QrMatrixView, modifier: Modifier = Modifier) {
    val w = matrix.width.toInt().coerceAtLeast(1)
    Canvas(modifier = modifier) {
        val cell = minOf(size.width, size.height) / w.toFloat()
        val ox = (size.width - cell * w) * 0.5f
        val oy = (size.height - cell * w) * 0.5f
        val mods = matrix.modules
        for (y in 0 until w) {
            val rowOff = y * w
            for (x in 0 until w) {
                val idx = rowOff + x
                if (idx < mods.size && mods[idx]) {
                    drawRect(
                        color = Color.Black,
                        topLeft = Offset(ox + x * cell, oy + y * cell),
                        size = Size(cell + 0.3f, cell + 0.3f),
                    )
                }
            }
        }
    }
}

@Composable
private fun LogsSection(
    filter: String,
    onFilterChange: (String) -> Unit,
    logs: List<TunnelLogEntryView>,
    onRefresh: () -> Unit,
    onExport: () -> Unit,
    onClear: () -> Unit,
) {
    val fmt = remember { SimpleDateFormat("MMM dd HH:mm:ss", Locale.getDefault()) }

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Activity Logs (${logs.size}/500)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                TextButton(onClick = onRefresh) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Refresh")
                }
            }
            Text(
                "Zero-secret encrypted logs stored inside session.db (no passwords, OTPs, URLs, or raw visitor IPs).",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf("all" to "All", "connections" to "Views", "otp" to "OTP", "errors" to "Errors", "lifecycle" to "Lifecycle").forEach { (k, lbl) ->
                    FilterChip(selected = filter == k, onClick = { onFilterChange(k) }, label = { Text(lbl) })
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                NkOutlinedButton(
                    text = "Export JSON",
                    icon = Icons.Rounded.Download,
                    compact = true,
                    enabled = logs.isNotEmpty(),
                    onClick = onExport,
                    modifier = Modifier.weight(1f),
                )
                NkOutlinedButton(
                    text = "Clear Logs",
                    icon = Icons.Rounded.DeleteOutline,
                    compact = true,
                    enabled = logs.isNotEmpty(),
                    onClick = onClear,
                    modifier = Modifier.weight(1f),
                )
            }
            if (logs.isEmpty()) {
                Text("No tunnel activity recorded.", style = MaterialTheme.typography.bodySmall)
            } else {
                logs.forEach { entry ->
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(entry.eventType.uppercase(), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                                Text(
                                    fmt.format(Date(entry.tsUnix * 1000L)),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Text(
                                buildString {
                                    append("sid=${entry.sessionIdShort}")
                                    append(" · items=${entry.itemCount}")
                                    if (entry.statusCode > 0u) append(" · http=${entry.statusCode}")
                                    if (entry.ipHashShort.isNotBlank()) append(" · ip#=${entry.ipHashShort}")
                                    if (entry.detailCode.isNotBlank()) append(" · ${entry.detailCode}")
                                },
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun formatDur(secs: Long): String {
    val safe = secs.coerceAtLeast(0L)
    val h = safe / 3600L
    val m = (safe % 3600L) / 60L
    val s = safe % 60L
    return if (h > 0L) "%d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
}

private fun jsonEsc(s: String): String =
    s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", " ")

private fun buildSanitizedLogsJson(logs: List<TunnelLogEntryView>): String {
    val sb = StringBuilder("[\n")
    logs.forEachIndexed { idx, e ->
        sb.append(
            "  {\"ts_unix\":${e.tsUnix},\"sid\":\"${jsonEsc(e.sessionIdShort)}\",\"event\":\"${jsonEsc(e.eventType)}\",\"items\":${e.itemCount},\"ttl_secs\":${e.ttlSecs},\"otp_ttl_secs\":${e.otpTtlSecs},\"http\":${e.statusCode},\"ip_hash\":\"${jsonEsc(e.ipHashShort)}\",\"detail\":\"${jsonEsc(e.detailCode)}\"}",
        )
        if (idx < logs.lastIndex) sb.append(',')
        sb.append('\n')
    }
    sb.append(']')
    return sb.toString()
}
