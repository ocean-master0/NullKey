package com.nullkey.vault

import android.os.Bundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.nullkey.vault.qr.QrScannerScreen
import com.nullkey.vault.security.FlagSecureHelper
import com.nullkey.vault.security.TouchBehaviorAccumulator
import com.nullkey.vault.security.observeTouchBehavior
import com.nullkey.vault.updater.UpdaterBridge
import com.nullkey.vault.ui.components.AdaptiveNavRail
import com.nullkey.vault.ui.components.FloatingPillBottomBar
import com.nullkey.vault.ui.components.MainTab
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.SensitiveActionAuthSheet
import com.nullkey.vault.ui.components.cleanUserMessage
import com.nullkey.vault.sync.LanSyncCoordinator
import com.nullkey.vault.sync.SyncOpResult
import com.nullkey.vault.ui.screens.AutofillSetupScreen
import com.nullkey.vault.ui.screens.BootstrapCommitDialog
import com.nullkey.vault.ui.screens.CreateEditItemScreen
import com.nullkey.vault.ui.screens.DesktopSyncScreen
import com.nullkey.vault.ui.screens.DeviceWarningsScreen
import com.nullkey.vault.ui.screens.DuressSetupScreen
import com.nullkey.vault.ui.screens.ExportDecryptScreen
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.text.font.FontWeight
import kotlinx.coroutines.delay
import kotlin.math.hypot
import com.nullkey.vault.ui.screens.BulkImportScreen
import com.nullkey.vault.ui.screens.CxfExchangeScreen
import com.nullkey.vault.ui.screens.FileLockerScreen
import com.nullkey.vault.ui.screens.HardwareUnlockScreen
import com.nullkey.vault.ui.screens.PasskeysScreen
import com.nullkey.vault.ui.screens.TagsAndFoldersScreen
import com.nullkey.vault.ui.screens.IncomingRotationWizardDialog
import com.nullkey.vault.ui.screens.ItemDetailScreen
import com.nullkey.vault.ui.screens.LockedShamirRecoveryScreen
import com.nullkey.vault.ui.screens.OnboardingScreen
import com.nullkey.vault.ui.screens.PasswordRotationScreen
import com.nullkey.vault.ui.screens.PepperExportScreen
import com.nullkey.vault.ui.screens.ProfilesScreen
import com.nullkey.vault.ui.screens.QuantumSafeHomeScreen
import com.nullkey.vault.ui.screens.QuantumSafePreviewScreen
import com.nullkey.vault.ui.screens.QuickShareScreen
import com.nullkey.vault.ui.screens.SecurityHubScreen
import com.nullkey.vault.ui.screens.SettingsScreen
import com.nullkey.vault.ui.screens.ShamirKitScreen
import com.nullkey.vault.ui.screens.ShareAdminScreen
import com.nullkey.vault.ui.screens.ShareHubScreen
import com.nullkey.vault.ui.screens.Step2ChallengeScreen
import com.nullkey.vault.ui.screens.TotpScreen
import com.nullkey.vault.ui.screens.TrashScreen
import com.nullkey.vault.ui.screens.TwofaAndRecoveryScreen
import com.nullkey.vault.ui.screens.TwofaDowngradeConfirmDialog
import com.nullkey.vault.ui.screens.UnlockScreen
import com.nullkey.vault.ui.screens.UtilitiesScreen
import com.nullkey.vault.ui.screens.VaultHomeScreen
import com.nullkey.vault.ui.theme.NullKeyTheme
import kotlinx.coroutines.launch
import uniffi.apm_mobile_ffi.BootstrapResultView
import uniffi.apm_mobile_ffi.QsafeEntryView
import uniffi.apm_mobile_ffi.VaultItemSummaryView

private sealed interface OverlayRoute {
    data class Detail(val summary: VaultItemSummaryView) : OverlayRoute
    data class Edit(val category: String, val existing: VaultItemSummaryView?) : OverlayRoute
    data class QrScan(val purpose: String) : OverlayRoute
    data object DeviceWarnings : OverlayRoute
    data object Trash : OverlayRoute
    data object Rotation : OverlayRoute
    data object Twofa : OverlayRoute
    data object Shamir : OverlayRoute
    data object LockedShamir : OverlayRoute
    data object Duress : OverlayRoute
    data object Profiles : OverlayRoute
    data object ExportDecrypt : OverlayRoute
    data object PepperExport : OverlayRoute
    data object AutofillSetup : OverlayRoute
    data object Sync : OverlayRoute
    data object QuantumSafe : OverlayRoute
    data class QuantumSafePreview(val safeId: String, val entry: QsafeEntryView) : OverlayRoute
    data object FileLocker : OverlayRoute
    data object Passkeys : OverlayRoute
    data object Tags : OverlayRoute
    data object Cxf : OverlayRoute
    data object HardwareKeys : OverlayRoute
    data class BulkImport(val initialMigrationUri: String? = null) : OverlayRoute
    data object ShareHub : OverlayRoute
    data object QuickShare : OverlayRoute
    data object ShareAdmin : OverlayRoute
    data object Utilities : OverlayRoute
}

/**
 * Single-Activity host extending [FragmentActivity] (required for `BiometricPrompt` Class 3):
 * - Enforces `FLAG_SECURE` + `setRecentsScreenshotEnabled(false)` (API 33+).
 * - Forced edge-to-edge + Predictive Back (`BackHandler`).
 * - Adaptive `WindowSizeClass`-style chrome (`FloatingPillBottomBar` on phones, `AdaptiveNavRail` >= 600dp).
 */
class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val container = (application as NullKeyApp).container
        UpdaterBridge.cleanupOldUpdates(this)
        enableEdgeToEdge()
        FlagSecureHelper.applyToActivity(this, true)

        setContent {
            val isUnlocked by container.isUnlocked.collectAsState()
            val epoch by container.sessionEpoch.collectAsState()
            val settings by container.settings.collectAsState()
            val snackbarHostState = remember { SnackbarHostState() }
            val scope = rememberCoroutineScope()

            LaunchedEffect(settings.captureProtection) {
                FlagSecureHelper.applyToActivity(this@MainActivity, settings.captureProtection)
            }

            val authStatus = remember(isUnlocked, epoch) {
                runCatching { container.engine.authStatus() }.getOrNull()
            }

            var selectedTab by remember { mutableStateOf(MainTab.VAULT) }
            var overlay by remember { mutableStateOf<OverlayRoute?>(null) }
            // Hoisted in-memory only (keyed by lock/profile epoch) so switching tabs or
            // backing out of overlays/ItemDetail preserves exact scroll position without
            // persisting vault search terms into Android SavedState Bundle.
            val vaultListState = remember(isUnlocked, epoch) { LazyListState() }
            val totpListState = remember(isUnlocked, epoch) { LazyListState() }
            val securityScrollState = remember(isUnlocked, epoch) { ScrollState(0) }
            val settingsScrollState = remember(isUnlocked, epoch) { ScrollState(0) }
            var vaultCategory by remember(isUnlocked, epoch) { mutableStateOf("all") }
            var vaultQuery by remember(isUnlocked, epoch) { mutableStateOf("") }
            var totpSearch by remember(isUnlocked, epoch) { mutableStateOf("") }
            var pendingStep2Epoch by remember { mutableStateOf<ULong?>(null) }
            var pendingBootstrap by remember { mutableStateOf<BootstrapResultView?>(null) }
            var showTwofaDowngradeModal by remember { mutableStateOf(false) }
            var globalRotationConflict by remember { mutableStateOf<String?>(null) }
            var pendingWrongModePairQr by remember { mutableStateOf<String?>(null) }
            var behaviorStepUpReason by remember { mutableStateOf<String?>(null) }
            val behaviorAccumulator = remember { TouchBehaviorAccumulator() }
            val syncCoordinator = remember(container) { LanSyncCoordinator(container) }
            val config = LocalConfiguration.current
            val density = LocalDensity.current
            val screenDiagPx = with(density) {
                hypot(config.screenWidthDp.dp.toPx(), config.screenHeightDp.dp.toPx())
            }
            val envSig = "${config.orientation}:${config.screenWidthDp / 100}"

            LaunchedEffect(isUnlocked, epoch) {
                if (!isUnlocked) {
                    behaviorStepUpReason = null
                    return@LaunchedEffect
                }
                while (true) {
                    delay(30_000L)
                    val win = behaviorAccumulator.flushIfDue(envSig) ?: continue
                    val dec = runCatching { container.engine.behaviorRecordWindow(epoch, win) }.getOrNull() ?: continue
                    when (dec.action) {
                        "step_up" -> behaviorStepUpReason = dec.reason
                        "lock" -> {
                            overlay = null
                            behaviorStepUpReason = null
                            container.lockVault()
                            snackbarHostState.showSnackbar("Vault auto-locked by Behavioral Guard.")
                        }
                    }
                }
            }

            LaunchedEffect(isUnlocked, epoch) {
                if (isUnlocked) {
                    val ov = runCatching { container.engine.getSyncOverview(epoch) }.getOrNull()
                    if (ov?.pendingTwofaDowngrade == true) {
                        showTwofaDowngradeModal = true
                    }
                }
            }

            var pendingShortcut by remember { mutableStateOf(intent?.getStringExtra("nullkey_shortcut")) }

            LaunchedEffect(isUnlocked, pendingShortcut) {
                if (!isUnlocked) return@LaunchedEffect
                when (pendingShortcut) {
                    "scan_totp" -> {
                        overlay = OverlayRoute.QrScan("totp")
                        pendingShortcut = null
                    }
                    "new_login" -> {
                        overlay = OverlayRoute.Edit("password", null)
                        pendingShortcut = null
                    }
                    "search" -> {
                        selectedTab = MainTab.VAULT
                        pendingShortcut = null
                    }
                }
            }

            BackHandler(enabled = overlay != null) {
                overlay = when (overlay) {
                    is OverlayRoute.QuickShare, is OverlayRoute.ShareAdmin -> OverlayRoute.ShareHub
                    else -> null
                }
            }

            fun copySensitive(label: String, secretBytes: ByteArray) {
                val clearSecs = settings.clipboardClearSecs.toLong()
                if (isUnlocked) {
                    runCatching {
                        container.engine.behaviorRecordSecretAccess(epoch, label.hashCode().toLong())
                    }
                }
                container.clipboardShield.copySensitive(label, secretBytes, clearSecs)
                scope.launch {
                    val msg = if (clearSecs > 0L) {
                        "Copied $label — Clears in ${clearSecs}s"
                    } else {
                        "Copied $label"
                    }
                    val res = snackbarHostState.showSnackbar(
                        message = msg,
                        actionLabel = "Clear",
                        duration = SnackbarDuration.Short,
                    )
                    if (res == SnackbarResult.ActionPerformed) {
                        container.clipboardShield.clearNow()
                    }
                }
            }

            NullKeyTheme(
                themeMode = settings.themeMode,
                oledDark = settings.oledDark,
                useDynamicColor = settings.useDynamicColor,
            ) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Scaffold(
                        modifier = Modifier.fillMaxSize(),
                        contentWindowInsets = WindowInsets.safeDrawing,
                        snackbarHost = {
                            SnackbarHost(snackbarHostState, modifier = Modifier.imePadding())
                        },
                    ) { innerPadding ->
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(innerPadding)
                                .consumeWindowInsets(innerPadding)
                                .imePadding()
                                .observeTouchBehavior(behaviorAccumulator, screenDiagPx),
                        ) {
                            when {
                                !isUnlocked && overlay is OverlayRoute.QrScan -> {
                                    QrScannerScreen(
                                        container = container,
                                        title = "Scan Desktop Pair QR",
                                        helperHint = "Zero-cloud `nk-lan-p2p v2` pairing (`ML-KEM-1024 + X25519`).",
                                        onDecoded = { qrJson ->
                                            overlay = null
                                            scope.launch {
                                                when (val res = syncCoordinator.bootstrapFromQr(qrJson, "Desktop Peer", "Desktop Vault")) {
                                                    is SyncOpResult.Success -> {
                                                        pendingBootstrap = res.value
                                                    }
                                                    is SyncOpResult.RotationConflict -> {
                                                        globalRotationConflict = res.message
                                                    }
                                                    is SyncOpResult.ProfileMismatch -> {
                                                        snackbarHostState.showSnackbar(res.message)
                                                    }
                                                    is SyncOpResult.Cancelled -> {
                                                        snackbarHostState.showSnackbar("Pairing cancelled.")
                                                    }
                                                    is SyncOpResult.WrongMode -> {
                                                        snackbarHostState.showSnackbar("Switch Desktop to 'Pair New Phone' QR mode and scan again.")
                                                    }
                                                    is SyncOpResult.Failure -> {
                                                        snackbarHostState.showSnackbar(res.message)
                                                    }
                                                }
                                            }
                                        },
                                        onBack = { overlay = null },
                                    )
                                }
                                !isUnlocked && authStatus?.hasVault != true -> {
                                    OnboardingScreen(
                                        container = container,
                                        onUnlocked = { container.onVaultUnlocked(it) },
                                        onOpenQrPair = { overlay = OverlayRoute.QrScan("pair") },
                                    )
                                }
                                !isUnlocked && pendingStep2Epoch != null -> {
                                    Step2ChallengeScreen(
                                        container = container,
                                        pendingEpoch = pendingStep2Epoch!!,
                                        cooldownRemainingSecs = authStatus?.step2CooldownRemainingSecs ?: 0uL,
                                        onVerified = {
                                            pendingStep2Epoch = null
                                            container.onVaultUnlocked(it)
                                        },
                                        onCancel = {
                                            pendingStep2Epoch = null
                                            container.lockVault()
                                        },
                                    )
                                }
                                !isUnlocked && overlay is OverlayRoute.LockedShamir -> {
                                    LockedShamirRecoveryScreen(
                                        container = container,
                                        onUnlocked = {
                                            overlay = null
                                            container.onVaultUnlocked(it)
                                        },
                                        onBack = { overlay = null },
                                    )
                                }
                                !isUnlocked -> {
                                    UnlockScreen(
                                        container = container,
                                        cooldownRemainingSecs = authStatus?.step2CooldownRemainingSecs ?: 0uL,
                                        onUnlocked = { container.onVaultUnlocked(it) },
                                        onStep2Required = { pendingStep2Epoch = it },
                                        onOpenShamirRecovery = { overlay = OverlayRoute.LockedShamir },
                                    )
                                }
                                overlay is OverlayRoute.Detail -> {
                                    val detail = overlay as OverlayRoute.Detail
                                    ItemDetailScreen(
                                        container = container,
                                        epoch = epoch,
                                        summary = detail.summary,
                                        onCopySensitive = ::copySensitive,
                                        onEdit = { overlay = OverlayRoute.Edit(it.category, it) },
                                        onDeleted = { overlay = null },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.Edit -> {
                                    val edit = overlay as OverlayRoute.Edit
                                    CreateEditItemScreen(
                                        container = container,
                                        epoch = epoch,
                                        category = edit.category,
                                        existing = edit.existing,
                                        onSaved = { overlay = null },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.QrScan -> {
                                    val qrRoute = overlay as OverlayRoute.QrScan
                                    if (qrRoute.purpose == "sync") {
                                        QrScannerScreen(
                                            container = container,
                                            title = "Scan Desktop Sync QR",
                                            helperHint = "Point at the temporary LAN sync QR on NullKey Desktop.",
                                            onDecoded = { qrJson ->
                                                overlay = OverlayRoute.Sync
                                                scope.launch {
                                                    when (val res = syncCoordinator.syncWithQr(epoch, qrJson)) {
                                                        is SyncOpResult.Success -> {
                                                            val s = res.value
                                                            if (s.twofaDowngradePending) {
                                                                showTwofaDowngradeModal = true
                                                            }
                                                            snackbarHostState.showSnackbar(
                                                                "Synced with ${s.peerDeviceId} (sent ${s.itemsSent}, recv ${s.itemsReceived})",
                                                            )
                                                        }
                                                        is SyncOpResult.WrongMode -> {
                                                            pendingWrongModePairQr = res.qrJson
                                                        }
                                                        is SyncOpResult.RotationConflict -> {
                                                            globalRotationConflict = res.message
                                                        }
                                                        is SyncOpResult.ProfileMismatch -> {
                                                            snackbarHostState.showSnackbar(res.message)
                                                        }
                                                        is SyncOpResult.Cancelled -> {
                                                            snackbarHostState.showSnackbar("Sync cancelled.")
                                                        }
                                                        is SyncOpResult.Failure -> {
                                                            snackbarHostState.showSnackbar(res.message)
                                                        }
                                                    }
                                                }
                                            },
                                            onBack = { overlay = OverlayRoute.Sync },
                                        )
                                    } else {
                                        val isMigrationScan = qrRoute.purpose == "migration"
                                        QrScannerScreen(
                                            container = container,
                                            title = if (isMigrationScan) "Scan Google Auth Export QR" else "Scan Authenticator QR",
                                            helperHint = "Point at an otpauth://totp/ or otpauth-migration:// QR (100% offline).",
                                            onDecoded = { raw ->
                                                if (raw.trim().startsWith("otpauth-migration://", ignoreCase = true)) {
                                                    overlay = OverlayRoute.BulkImport(initialMigrationUri = raw.trim())
                                                } else if (isMigrationScan) {
                                                    scope.launch {
                                                        snackbarHostState.showSnackbar("Expected an otpauth-migration:// export QR code.")
                                                    }
                                                    overlay = OverlayRoute.BulkImport()
                                                } else {
                                                    val rawBytes = raw.encodeToByteArray()
                                                    try {
                                                        val label = raw.substringAfter("totp/", "Authenticator")
                                                            .substringBefore("?")
                                                            .ifBlank { "Authenticator" }
                                                        container.engine.addTotpFromUri(epoch, label, "", rawBytes.copyOf(), false)
                                                        overlay = null
                                                        selectedTab = MainTab.TOTP
                                                    } catch (t: Throwable) {
                                                        scope.launch {
                                                            snackbarHostState.showSnackbar(t.message ?: "Invalid TOTP QR")
                                                        }
                                                        overlay = null
                                                    } finally {
                                                        rawBytes.fill(0)
                                                    }
                                                }
                                            },
                                            onBack = {
                                                overlay = if (isMigrationScan) OverlayRoute.BulkImport() else null
                                            },
                                        )
                                    }
                                }
                                overlay is OverlayRoute.DeviceWarnings -> {
                                    DeviceWarningsScreen(onBack = { overlay = null })
                                }
                                overlay is OverlayRoute.Trash -> {
                                    TrashScreen(container = container, epoch = epoch, onBack = { overlay = null })
                                }
                                overlay is OverlayRoute.Rotation -> {
                                    PasswordRotationScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.Twofa -> {
                                    TwofaAndRecoveryScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.Shamir -> {
                                    ShamirKitScreen(container = container, epoch = epoch, onBack = { overlay = null })
                                }
                                overlay is OverlayRoute.Duress -> {
                                    DuressSetupScreen(container = container, epoch = epoch, onBack = { overlay = null })
                                }
                                overlay is OverlayRoute.Profiles -> {
                                    ProfilesScreen(
                                        container = container,
                                        epoch = epoch,
                                        onSwitchedProfile = { overlay = null },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.ExportDecrypt -> {
                                    ExportDecryptScreen(
                                        container = container,
                                        epoch = epoch,
                                        onCopySensitive = ::copySensitive,
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.PepperExport -> {
                                    PepperExportScreen(container = container, epoch = epoch, onBack = { overlay = null })
                                }
                                overlay is OverlayRoute.AutofillSetup -> {
                                    AutofillSetupScreen(container = container, epoch = epoch, onBack = { overlay = null })
                                }
                                overlay is OverlayRoute.Sync -> {
                                    DesktopSyncScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onOpenQrSync = { overlay = OverlayRoute.QrScan("sync") },
                                        onOpenPepperExport = { overlay = OverlayRoute.PepperExport },
                                        onTwofaDowngradeDetected = { showTwofaDowngradeModal = true },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.QuantumSafe -> {
                                    QuantumSafeHomeScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onOpenPreview = { sid, entry ->
                                            overlay = OverlayRoute.QuantumSafePreview(sid, entry)
                                        },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.QuantumSafePreview -> {
                                    val prev = overlay as OverlayRoute.QuantumSafePreview
                                    QuantumSafePreviewScreen(
                                        container = container,
                                        epoch = epoch,
                                        safeId = prev.safeId,
                                        entry = prev.entry,
                                        onBack = { overlay = OverlayRoute.QuantumSafe },
                                    )
                                }
                                overlay is OverlayRoute.ShareHub -> {
                                    ShareHubScreen(
                                        container = container,
                                        epoch = epoch,
                                        strictOfflineMode = settings.strictOfflineMode,
                                        onOpenQuickShare = { overlay = OverlayRoute.QuickShare },
                                        onOpenSelfHosted = { overlay = OverlayRoute.ShareAdmin },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.QuickShare -> {
                                    QuickShareScreen(
                                        container = container,
                                        epoch = epoch,
                                        strictOfflineMode = settings.strictOfflineMode,
                                        onCopySensitive = ::copySensitive,
                                        onBack = { overlay = OverlayRoute.ShareHub },
                                    )
                                }
                                overlay is OverlayRoute.ShareAdmin -> {
                                    ShareAdminScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onCopySensitive = ::copySensitive,
                                        onBack = { overlay = OverlayRoute.ShareHub },
                                    )
                                }
                                overlay is OverlayRoute.FileLocker -> {
                                    FileLockerScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.Passkeys -> {
                                    PasskeysScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onCopyText = ::copySensitive,
                                        onOpenCxf = { overlay = OverlayRoute.Cxf },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.Tags -> {
                                    TagsAndFoldersScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.Cxf -> {
                                    CxfExchangeScreen(
                                        container = container,
                                        epoch = epoch,
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.HardwareKeys -> {
                                    HardwareUnlockScreen(
                                        container = container,
                                        epoch = epoch,
                                        captureProtection = settings.captureProtection,
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.BulkImport -> {
                                    val imp = overlay as OverlayRoute.BulkImport
                                    BulkImportScreen(
                                        container = container,
                                        epoch = epoch,
                                        initialMigrationUri = imp.initialMigrationUri,
                                        onScanMigrationQr = { overlay = OverlayRoute.QrScan("migration") },
                                        onBack = { overlay = null },
                                    )
                                }
                                overlay is OverlayRoute.Utilities -> {
                                    UtilitiesScreen(
                                        container = container,
                                        epoch = epoch,
                                        onBack = { overlay = null },
                                    )
                                }
                                else -> {
                                    val performLockNow = {
                                        overlay = null
                                        pendingStep2Epoch = null
                                        container.lockVault()
                                    }
                                    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
                                        val isWide = maxWidth >= 600.dp
                                        Row(modifier = Modifier.fillMaxSize()) {
                                            if (isWide) {
                                                AdaptiveNavRail(
                                                    selected = selectedTab,
                                                    onSelect = { selectedTab = it },
                                                    onLockNow = performLockNow,
                                                )
                                            }
                                            Box(modifier = Modifier.weight(1f).fillMaxSize()) {
                                                when (selectedTab) {
                                                    MainTab.VAULT -> VaultHomeScreen(
                                                        container = container,
                                                        epoch = epoch,
                                                        strictOffline = settings.strictOfflineMode,
                                                        captureProtection = settings.captureProtection,
                                                        listState = vaultListState,
                                                        selectedCategory = vaultCategory,
                                                        onSelectedCategoryChange = { vaultCategory = it },
                                                        query = vaultQuery,
                                                        onQueryChange = { vaultQuery = it },
                                                        onOpenDetail = { overlay = OverlayRoute.Detail(it) },
                                                        onOpenCreate = { overlay = OverlayRoute.Edit(it, null) },
                                                        onOpenTrash = { overlay = OverlayRoute.Trash },
                                                    )
                                                    MainTab.TOTP -> TotpScreen(
                                                        container = container,
                                                        epoch = epoch,
                                                        captureProtection = settings.captureProtection,
                                                        listState = totpListState,
                                                        search = totpSearch,
                                                        onSearchChange = { totpSearch = it },
                                                        onCopySensitive = ::copySensitive,
                                                        onOpenQrScanner = { overlay = OverlayRoute.QrScan("totp") },
                                                    )
                                                    MainTab.SECURITY -> SecurityHubScreen(
                                                        container = container,
                                                        epoch = epoch,
                                                        scrollState = securityScrollState,
                                                    )
                                                    MainTab.SETTINGS -> SettingsScreen(
                                                        container = container,
                                                        epoch = epoch,
                                                        scrollState = settingsScrollState,
                                                        onOpenRotation = { overlay = OverlayRoute.Rotation },
                                                        onOpenTwofa = { overlay = OverlayRoute.Twofa },
                                                        onOpenShamir = { overlay = OverlayRoute.Shamir },
                                                        onOpenDuress = { overlay = OverlayRoute.Duress },
                                                        onOpenProfiles = { overlay = OverlayRoute.Profiles },
                                                        onOpenExportDecrypt = { overlay = OverlayRoute.ExportDecrypt },
                                                        onOpenPepperExport = { overlay = OverlayRoute.PepperExport },
                                                        onOpenAutofillSetup = { overlay = OverlayRoute.AutofillSetup },
                                                        onOpenPasskeys = { overlay = OverlayRoute.Passkeys },
                                                        onOpenTags = { overlay = OverlayRoute.Tags },
                                                        onOpenCxf = { overlay = OverlayRoute.Cxf },
                                                        onOpenHardwareKeys = { overlay = OverlayRoute.HardwareKeys },
                                                        onOpenSync = { overlay = OverlayRoute.Sync },
                                                        onOpenQuantumSafe = { overlay = OverlayRoute.QuantumSafe },
                                                        onOpenFileLocker = { overlay = OverlayRoute.FileLocker },
                                                        onOpenBulkImport = { overlay = OverlayRoute.BulkImport() },
                                                        onOpenShareAdmin = { overlay = OverlayRoute.ShareHub },
                                                        onOpenUtilities = { overlay = OverlayRoute.Utilities },
                                                        onOpenDeviceWarnings = { overlay = OverlayRoute.DeviceWarnings },
                                                        onOpenTrash = { overlay = OverlayRoute.Trash },
                                                    )
                                                }
                                                if (!isWide) {
                                                    FloatingPillBottomBar(
                                                        selected = selectedTab,
                                                        onSelect = { selectedTab = it },
                                                        onLockNow = performLockNow,
                                                        modifier = Modifier.align(Alignment.BottomCenter),
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        pendingBootstrap?.let { staged ->
                            BootstrapCommitDialog(
                                captureProtection = settings.captureProtection,
                                staged = staged,
                                onCommit = { pwBytes ->
                                    scope.launch {
                                        when (val res = syncCoordinator.commitBootstrap(staged.stagingId, pwBytes)) {
                                            is SyncOpResult.Success -> {
                                                pendingBootstrap = null
                                                container.onVaultUnlocked(res.value.sessionEpoch)
                                                snackbarHostState.showSnackbar("Paired & unlocked '${staged.profileName}'.")
                                            }
                                            is SyncOpResult.Failure -> {
                                                snackbarHostState.showSnackbar(res.message)
                                            }
                                            else -> {
                                                snackbarHostState.showSnackbar("Pairing verification cancelled.")
                                            }
                                        }
                                    }
                                },
                                onDiscard = {
                                    pendingBootstrap = null
                                    scope.launch { syncCoordinator.discardBootstrap(staged.stagingId) }
                                },
                            )
                        }

                        if (isUnlocked && showTwofaDowngradeModal) {
                            TwofaDowngradeConfirmDialog(
                                container = container,
                                epoch = epoch,
                                captureProtection = settings.captureProtection,
                                onResolved = { msg ->
                                    showTwofaDowngradeModal = false
                                    scope.launch { snackbarHostState.showSnackbar(msg) }
                                },
                                onDismiss = { showTwofaDowngradeModal = false },
                            )
                        }

                        globalRotationConflict?.let { msg ->
                            IncomingRotationWizardDialog(
                                captureProtection = settings.captureProtection,
                                conflictMessage = msg,
                                onStartRepair = {
                                    globalRotationConflict = null
                                    overlay = OverlayRoute.QrScan(if (isUnlocked) "sync" else "pair")
                                },
                                onDismiss = { globalRotationConflict = null },
                            )
                        }

                        pendingWrongModePairQr?.let { qrJson ->
                            SecureModalDialog(
                                captureProtection = settings.captureProtection,
                                onDismissRequest = { pendingWrongModePairQr = null },
                            ) {
                                Column(
                                    modifier = Modifier.padding(20.dp),
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Text(
                                        "Desktop QR is in 'Pair' Mode",
                                        style = MaterialTheme.typography.titleLarge,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        "Your Desktop is showing a 'Pair New Phone' QR, which imports a full vault snapshot as a profile.\n\n• To merge changes with your current unlocked vault, click 'Sync Paired Phone' on Desktop and scan again.\n• Or import this Desktop vault right now as a separate paired profile.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    NkPrimaryButton(
                                        text = "Import as Paired Profile",
                                        onClick = {
                                            pendingWrongModePairQr = null
                                            scope.launch {
                                                when (val res = syncCoordinator.bootstrapFromQr(qrJson, "Desktop Peer", "Desktop Vault")) {
                                                    is SyncOpResult.Success -> pendingBootstrap = res.value
                                                    is SyncOpResult.Failure -> snackbarHostState.showSnackbar(res.message)
                                                    is SyncOpResult.RotationConflict -> globalRotationConflict = res.message
                                                    is SyncOpResult.ProfileMismatch -> snackbarHostState.showSnackbar(res.message)
                                                    is SyncOpResult.WrongMode -> snackbarHostState.showSnackbar("Unexpected QR mode.")
                                                    is SyncOpResult.Cancelled -> snackbarHostState.showSnackbar("Pairing cancelled.")
                                                }
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    NkOutlinedButton(
                                        text = "Close & Use Sync Mode",
                                        onClick = { pendingWrongModePairQr = null },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }

                        behaviorStepUpReason?.let { reason ->
                            SensitiveActionAuthSheet(
                                container = container,
                                epoch = epoch,
                                captureProtection = settings.captureProtection,
                                title = "Verify It's You",
                                description = reason,
                                confirmLabel = "Verify",
                                onDismiss = {
                                    behaviorStepUpReason = null
                                    container.lockVault()
                                },
                                onAuthenticated = { pwBytes, _ ->
                                    runCatching {
                                        container.engine.behaviorResolveStepup(epoch, pwBytes.copyOf())
                                        behaviorStepUpReason = null
                                    }.onFailure {
                                        scope.launch {
                                            snackbarHostState.showSnackbar(it.cleanUserMessage("Verification failed."))
                                        }
                                    }
                                    pwBytes.fill(0)
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}
