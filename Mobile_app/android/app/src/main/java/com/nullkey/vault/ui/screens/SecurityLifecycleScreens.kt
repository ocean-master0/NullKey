package com.nullkey.vault.ui.screens

import android.graphics.BitmapFactory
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
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.SensitiveActionAuthSheet
import com.nullkey.vault.ui.components.cleanUserMessage
import uniffi.apm_mobile_ffi.GeneratedRecoveryCodesBytes
import uniffi.apm_mobile_ffi.GeneratedShamirKitBytes
import uniffi.apm_mobile_ffi.ProfileSummaryView
import uniffi.apm_mobile_ffi.RecoveryCodeStatusView
import uniffi.apm_mobile_ffi.ShamirStatusView
import uniffi.apm_mobile_ffi.TwofaEnrollmentBytes
import uniffi.apm_mobile_ffi.TwofaStatusView
import java.io.File

/**
 * `SCR-03` Login Step-2 Challenge: 6-digit TOTP OR toggle Emergency Recovery Code (`XXXX-XXXX-XXXX`).
 */
@Composable
fun Step2ChallengeScreen(
    container: AppContainer,
    pendingEpoch: ULong,
    cooldownRemainingSecs: ULong,
    onVerified: (ULong) -> Unit,
    onCancel: () -> Unit,
) {
    var useRecoveryCode by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Text("Two-Factor Verification", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            if (useRecoveryCode) {
                "Enter one unused Emergency Recovery Code (XXXX-XXXX-XXXX). It bypasses Step-2 TOTP only."
            } else {
                "Enter the 6-digit code from your authenticator app."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (cooldownRemainingSecs > 0uL) {
            Spacer(modifier = Modifier.height(8.dp))
            Text("Cooldown active: ${cooldownRemainingSecs}s", color = MaterialTheme.colorScheme.error)
        }
        Spacer(modifier = Modifier.height(16.dp))
        OutlinedTextField(
            value = code,
            onValueChange = { code = it; errorMsg = null },
            label = { Text(if (useRecoveryCode) "Recovery Code" else "6-Digit Code") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        errorMsg?.let {
            Spacer(modifier = Modifier.height(8.dp))
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(modifier = Modifier.height(16.dp))
        Button(
            onClick = {
                val bytes = code.trim().encodeToByteArray()
                try {
                    val outcome = if (useRecoveryCode) {
                        container.engine.twofaRecoveryVerifyLogin(pendingEpoch, bytes.copyOf())
                    } else {
                        container.engine.verifyLoginTotp(pendingEpoch, bytes.copyOf())
                    }
                    code = ""
                    onVerified(outcome.sessionEpoch)
                } catch (t: Throwable) {
                    errorMsg = t.cleanUserMessage("Verification failed")
                } finally {
                    bytes.fill(0)
                }
            },
            modifier = Modifier.fillMaxWidth().height(48.dp),
         shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Verify & Unlock") }
        Spacer(modifier = Modifier.height(8.dp))
        TextButton(onClick = { useRecoveryCode = !useRecoveryCode; code = ""; errorMsg = null }) {
            Text(if (useRecoveryCode) "Use 6-Digit Authenticator Code" else "Lost phone? Use Emergency Recovery Code")
        }
        TextButton(onClick = onCancel) { Text("Cancel & Lock") }
    }
}

/**
 * `SCR-12` Dual-Epoch Password Rotation (`QuickRewrap` vs `FullKeyRotation`).
 */
@Composable
fun PasswordRotationScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onBack: () -> Unit,
) {
    var mode by remember { mutableStateOf("quick_rewrap") }
    var currentPw by remember { mutableStateOf("") }
    var newPw by remember { mutableStateOf("") }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var showLeaveConfirm by remember { mutableStateOf(false) }

    BackHandler(enabled = currentPw.isNotEmpty() || newPw.isNotEmpty()) {
        showLeaveConfirm = true
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        LifecycleHeader("Rotate Master Password") {
            if (currentPw.isNotEmpty() || newPw.isNotEmpty()) showLeaveConfirm = true else onBack()
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = mode == "quick_rewrap",
                onClick = { mode = "quick_rewrap" },
                label = { Text("QuickRewrap") },
            )
            FilterChip(
                selected = mode == "full_key_rotation",
                onClick = { mode = "full_key_rotation" },
                label = { Text("FullKeyRotation") },
            )
        }
        Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Text(
                if (mode == "quick_rewrap") {
                    "QuickRewrap increments pwd_wrap_epoch and keeps VaultDEK unchanged so offline phones keep syncing seamlessly. Warning: stolen old DB/.pqbak files are NOT revoked."
                } else {
                    "FullKeyRotation revokes biometric slots, Shamir Recovery Kit, and Emergency 2FA codes immediately. Full atomic VaultDEK/PQ re-keying finalizes before M4 live rotation sync."
                },
                modifier = Modifier.padding(14.dp),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        SecurePasswordField(
            value = currentPw,
            onValueChange = { currentPw = it },
            label = "Current Master Password",
            imeAction = ImeAction.Next,
        )
        SecurePasswordField(
            value = newPw,
            onValueChange = { newPw = it },
            label = "New Master Password",
            imeAction = ImeAction.Done,
        )
        statusMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
        Button(
            onClick = {
                val cur = currentPw.encodeToByteArray()
                val next = newPw.encodeToByteArray()
                try {
                    val res = container.engine.rotateMasterPassword(epoch, cur.copyOf(), next.copyOf(), mode)
                    currentPw = ""
                    newPw = ""
                    statusMsg = "Rotated (${res.mode}): pwd_wrap_epoch=${res.pwdWrapEpoch}, dek_epoch=${res.dekEpoch}"
                } catch (t: Throwable) {
                    statusMsg = t.message ?: "Rotation failed"
                } finally {
                    cur.fill(0)
                    next.fill(0)
                }
            },
            modifier = Modifier.fillMaxWidth().height(48.dp),
         shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Rotate Password") }
    }

    if (showLeaveConfirm) {
        SecureModalDialog(captureProtection = captureProtection, onDismissRequest = { showLeaveConfirm = false }) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Discard unsaved rotation?", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { showLeaveConfirm = false }, modifier = Modifier.weight(1f)) { Text("Stay") }
                    Button(onClick = { showLeaveConfirm = false; onBack() }, modifier = Modifier.weight(1f)) { Text("Discard") }
                }
            }
        }
    }
}

/**
 * `SCR-13` Synced Login 2FA & Single-Use Emergency Recovery Codes.
 */
@Composable
fun TwofaAndRecoveryScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onBack: () -> Unit,
) {
    var status by remember { mutableStateOf<TwofaStatusView?>(null) }
    var recStatus by remember { mutableStateOf<RecoveryCodeStatusView?>(null) }
    var enroll by remember { mutableStateOf<TwofaEnrollmentBytes?>(null) }
    var generatedCodes by remember { mutableStateOf<GeneratedRecoveryCodesBytes?>(null) }
    var pw by remember { mutableStateOf("") }
    var verifyCode by remember { mutableStateOf("") }
    var msg by remember { mutableStateOf<String?>(null) }
    var confirmExitCodes by remember { mutableStateOf(false) }

    fun reload() {
        runCatching {
            status = container.engine.twofaStatus(epoch)
            recStatus = container.engine.twofaRecoveryStatus(epoch)
        }.onFailure { msg = it.message }
    }

    LaunchedEffect(epoch) { reload() }

    BackHandler(enabled = generatedCodes != null) {
        confirmExitCodes = true
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(
                onClick = {
                    if (generatedCodes != null) {
                        confirmExitCodes = true
                    } else {
                        container.engine.twofaCancelEnroll()
                        onBack()
                    }
                },
            ) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back") }
            Text("Login 2FA & Emergency Codes", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }

        SecurePasswordField(
            value = pw,
            onValueChange = { pw = it },
            label = "Master Password (for changes)",
            imeAction = ImeAction.Done,
        )

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Login TOTP: ${if (status?.enabled == true) "ENABLED" else "OFF"}", style = MaterialTheme.typography.titleMedium)
                if (status?.enabled == true) {
                    OutlinedButton(
                        onClick = {
                            val bytes = pw.encodeToByteArray()
                            try {
                                container.engine.twofaDisable(epoch, bytes.copyOf())
                                reload()
                                msg = "Login 2FA disabled."
                            } catch (t: Throwable) {
                                msg = t.message
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Disable Login 2FA") }
                } else if (enroll == null) {
                    Button(
                        onClick = {
                            val bytes = pw.encodeToByteArray()
                            try {
                                enroll = container.engine.twofaBeginEnroll(epoch, bytes.copyOf(), "nullkey-vault")
                            } catch (t: Throwable) {
                                msg = t.message
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Enable Login 2FA") }
                } else {
                    val bmp = remember(enroll!!.qrPng) {
                        BitmapFactory.decodeByteArray(enroll!!.qrPng, 0, enroll!!.qrPng.size)
                    }
                    bmp?.let {
                        Image(
                            bitmap = it.asImageBitmap(),
                            contentDescription = "Login 2FA QR",
                            modifier = Modifier.size(180.dp).align(Alignment.CenterHorizontally),
                        )
                    }
                    Text(
                        "Secret: ${enroll!!.secretBase32Utf8.decodeToString()}",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedTextField(
                        value = verifyCode,
                        onValueChange = { verifyCode = it },
                        label = { Text("Enter 6-digit code to confirm") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { container.engine.twofaCancelEnroll(); enroll = null },
                            modifier = Modifier.weight(1f).height(48.dp),
                         shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Cancel") }
                        Button(
                            onClick = {
                                val bytes = verifyCode.trim().encodeToByteArray()
                                try {
                                    val ok = container.engine.twofaVerifyEnable(epoch, bytes.copyOf())
                                    if (ok) {
                                        enroll = null
                                        verifyCode = ""
                                        reload()
                                        msg = "Login 2FA enabled!"
                                    } else {
                                        msg = "Invalid 6-digit code."
                                    }
                                } catch (t: Throwable) {
                                    msg = t.message
                                } finally {
                                    bytes.fill(0)
                                }
                            },
                            modifier = Modifier.weight(1f).height(48.dp),
                         shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Verify & Enable") }
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Emergency 2FA Codes (${recStatus?.remaining ?: 0}/${recStatus?.total ?: 0} unused)",
                    style = MaterialTheme.typography.titleMedium,
                )
                Text(
                    "Bypasses Step-2 TOTP only (never Master Password). Shown once — avoid Cloud Print spoolers!",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            val bytes = pw.encodeToByteArray()
                            try {
                                generatedCodes = container.engine.twofaRecoveryGenerate(epoch, bytes.copyOf(), 10u)
                                reload()
                            } catch (t: Throwable) {
                                msg = t.message
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Generate 10") }
                    OutlinedButton(
                        onClick = {
                            val bytes = pw.encodeToByteArray()
                            try {
                                container.engine.twofaRecoveryRevoke(epoch, bytes.copyOf())
                                generatedCodes = null
                                reload()
                                msg = "All emergency codes revoked."
                            } catch (t: Throwable) {
                                msg = t.message
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.weight(1f).height(48.dp),
                     shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Revoke All") }
                }
                generatedCodes?.let { batch ->
                    Surface(shape = RoundedCornerShape(16.dp), color = MaterialTheme.colorScheme.surfaceContainerHigh, modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Save these NOW (one-time view):", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                            batch.codesUtf8.forEach { c ->
                                Text(c.decodeToString(), fontFamily = FontFamily.Monospace)
                            }
                            TextButton(onClick = { generatedCodes = null }) { Text("I've Saved Them Safely") }
                        }
                    }
                }
            }
        }
        msg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
    }

    if (confirmExitCodes) {
        SecureModalDialog(captureProtection = captureProtection, onDismissRequest = { confirmExitCodes = false }) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Leave before saving codes?", style = MaterialTheme.typography.titleMedium)
                Text("You will not be able to view these emergency codes again.", style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { confirmExitCodes = false }, modifier = Modifier.weight(1f)) { Text("Stay") }
                    Button(onClick = { confirmExitCodes = false; generatedCodes = null; onBack() }, modifier = Modifier.weight(1f)) { Text("Leave") }
                }
            }
        }
    }
}

/**
 * `SCR-14` Shamir Recovery Kit Generator & Revoker (`2 <= M <= N <= 16`).
 */
@Composable
fun ShamirKitScreen(
    container: AppContainer,
    epoch: ULong,
    onBack: () -> Unit,
) {
    var status by remember { mutableStateOf<ShamirStatusView?>(null) }
    var kit by remember { mutableStateOf<GeneratedShamirKitBytes?>(null) }
    var pw by remember { mutableStateOf("") }
    var threshold by remember { mutableIntStateOf(2) }
    var total by remember { mutableIntStateOf(3) }
    var msg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        runCatching { status = container.engine.recoveryStatus(epoch) }.onFailure { msg = it.message }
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
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back") }
            Text("Shamir Recovery Kit", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.errorContainer, modifier = Modifier.fillMaxWidth()) {
            Text(
                "Print Warning: Cloud Print / Mopria / OEM print spoolers may cache plaintext pages. Prefer writing shares offline or direct USB printing.",
                modifier = Modifier.padding(14.dp),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Text(
            if (status?.configured == true) {
                "Active Kit: ${status!!.threshold}-of-${status!!.totalShares} (Set ${status!!.setIdHex})"
            } else {
                "No Shamir Recovery Kit configured."
            },
            style = MaterialTheme.typography.titleMedium,
        )
        SecurePasswordField(
            value = pw,
            onValueChange = { pw = it },
            label = "Current Master Password",
            imeAction = ImeAction.Done,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { threshold = (threshold - 1).coerceAtLeast(2) }) { Text("M-") }
            Text("M=$threshold of N=$total", modifier = Modifier.align(Alignment.CenterVertically))
            OutlinedButton(onClick = { threshold = (threshold + 1).coerceAtMost(total) }) { Text("M+") }
            OutlinedButton(onClick = { total = (total - 1).coerceAtLeast(threshold) }) { Text("N-") }
            OutlinedButton(onClick = { total = (total + 1).coerceAtMost(16) }) { Text("N+") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = {
                    val bytes = pw.encodeToByteArray()
                    try {
                        kit = container.engine.recoveryGenerateKit(epoch, bytes.copyOf(), threshold.toUByte(), total.toUByte())
                        reload()
                    } catch (t: Throwable) {
                        msg = t.message
                    } finally {
                        bytes.fill(0)
                    }
                },
                modifier = Modifier.weight(1f).height(48.dp),
             shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Generate Kit") }
            OutlinedButton(
                onClick = {
                    val bytes = pw.encodeToByteArray()
                    try {
                        container.engine.recoveryRevokeKit(epoch, bytes.copyOf())
                        kit = null
                        reload()
                        msg = "Shamir kit revoked."
                    } catch (t: Throwable) {
                        msg = t.message
                    } finally {
                        bytes.fill(0)
                    }
                },
                modifier = Modifier.weight(1f).height(48.dp),
             shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Revoke Kit") }
        }
        kit?.let { g ->
            Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Set ${g.setIdHex} (${g.threshold}-of-${g.totalShares})", fontWeight = FontWeight.Bold)
                    g.sharesUtf8.forEachIndexed { idx, s ->
                        Text("Share #${idx + 1}: ${s.decodeToString()}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        msg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
    }
}

/**
 * `SCR-14b` Locked Shamir Multi-Share Recovery (`optional_new_pw` supported!).
 */
@Composable
fun LockedShamirRecoveryScreen(
    container: AppContainer,
    onUnlocked: (ULong) -> Unit,
    onBack: () -> Unit,
) {
    val shares = remember { mutableStateListOf<String>() }
    var draft by remember { mutableStateOf("") }
    var resetPassword by remember { mutableStateOf(false) }
    var newPw by remember { mutableStateOf("") }
    var msg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back") }
            Text("Recover with Shamir Shares", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        OutlinedTextField(
            value = draft,
            onValueChange = { draft = it },
            label = { Text("Paste NKSH1:... share") },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedButton(
            onClick = {
                val trimmed = draft.trim()
                if (trimmed.isNotEmpty() && !shares.contains(trimmed)) {
                    shares.add(trimmed)
                    draft = ""
                }
            },
        ) { Text("Add Share (${shares.size} added)") }
        shares.forEachIndexed { i, s ->
            Text("Share ${i + 1}: ${s.take(20)}… ✓", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = resetPassword, onCheckedChange = { resetPassword = it })
            Text("Also reset Master Password (optional)")
        }
        if (resetPassword) {
            SecurePasswordField(
                value = newPw,
                onValueChange = { newPw = it },
                label = "New Master Password",
                imeAction = ImeAction.Done,
            )
        }
        msg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        Button(
            onClick = {
                val shareBytes = shares.map { it.encodeToByteArray() }
                val optPw = if (resetPassword && newPw.isNotEmpty()) newPw.encodeToByteArray() else null
                try {
                    val outcome = container.engine.unlockWithShamir(shareBytes, optPw)
                    onUnlocked(outcome.sessionEpoch)
                } catch (t: Throwable) {
                    msg = t.message ?: "Recovery failed"
                } finally {
                    shareBytes.forEach { it.fill(0) }
                    optPw?.fill(0)
                }
            },
            enabled = shares.size >= 2,
            modifier = Modifier.fillMaxWidth().height(48.dp),
         shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Recover & Unlock") }
    }
}

/**
 * `SCR-15` Duress Password Setup (always displays "Not Configured" inside duress session!).
 */
@Composable
fun DuressSetupScreen(
    container: AppContainer,
    epoch: ULong,
    onBack: () -> Unit,
) {
    var configured by remember { mutableStateOf(false) }
    var curPw by remember { mutableStateOf("") }
    var duressPw by remember { mutableStateOf("") }
    var seedRealistic by remember { mutableStateOf(true) }
    var msg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        runCatching { configured = container.engine.duressStatus(epoch) }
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
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back") }
            Text("Duress Decoy Vault", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Text(
                "Honest scope: protects against casual or coercive shoulder-glance unlocking only — NOT offline disk forensics.",
                modifier = Modifier.padding(14.dp),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Text("Status: ${if (configured) "Configured" else "Not Configured"}", style = MaterialTheme.typography.titleMedium)
        SecurePasswordField(
            value = curPw,
            onValueChange = { curPw = it },
            label = "Current Master Password",
            imeAction = ImeAction.Next,
        )
        SecurePasswordField(
            value = duressPw,
            onValueChange = { duressPw = it },
            label = "Secondary Duress Password",
            imeAction = ImeAction.Done,
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = seedRealistic, onCheckedChange = { seedRealistic = it })
            Text("Seed realistic decoy entries")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = {
                    val c = curPw.encodeToByteArray()
                    val d = duressPw.encodeToByteArray()
                    try {
                        container.engine.configureDuress(epoch, c.copyOf(), d.copyOf(), seedRealistic)
                        curPw = ""; duressPw = ""; reload(); msg = "Duress decoy vault configured."
                    } catch (t: Throwable) {
                        msg = t.message
                    } finally { c.fill(0); d.fill(0) }
                },
                modifier = Modifier.weight(1f).height(48.dp),
             shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Configure") }
            if (configured) {
                OutlinedButton(
                    onClick = {
                        val c = curPw.encodeToByteArray()
                        try {
                            container.engine.disableDuress(epoch, c.copyOf())
                            curPw = ""; reload(); msg = "Duress vault removed."
                        } catch (t: Throwable) {
                            msg = t.message
                        } finally { c.fill(0) }
                    },
                    modifier = Modifier.weight(1f).height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Disable") }
            }
        }
        msg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
    }
}

/**
 * `SCR-19` Multi-Profile Manager (hides siblings inside duress!).
 */
@Composable
fun ProfilesScreen(
    container: AppContainer,
    epoch: ULong,
    onSwitchedProfile: () -> Unit,
    onBack: () -> Unit,
) {
    var profiles by remember { mutableStateOf<List<ProfileSummaryView>>(emptyList()) }
    var newName by remember { mutableStateOf("") }
    var msg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        profiles = container.engine.listProfiles()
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
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back") }
            Text("Profiles", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        profiles.forEach { p ->
            Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                Row(modifier = Modifier.padding(14.dp).fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column {
                        Text(p.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(if (p.isActive) "Active profile" else p.profileId, style = MaterialTheme.typography.bodySmall)
                    }
                    if (!p.isActive) {
                        OutlinedButton(
                            onClick = {
                                runCatching { container.engine.switchProfile(p.profileId) }
                                    .onSuccess { container.lockVault(); onSwitchedProfile() }
                                    .onFailure { msg = it.message }
                            },
                        ) { Text("Switch") }
                    }
                }
            }
        }
        OutlinedTextField(value = newName, onValueChange = { newName = it }, label = { Text("New profile name (e.g. Work)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Button(
            onClick = {
                runCatching { container.engine.createProfile(newName.trim(), "#047857") }
                    .onSuccess { newName = ""; reload(); msg = "Profile created." }
                    .onFailure { msg = it.message }
            },
            modifier = Modifier.fillMaxWidth().height(48.dp),
         shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Create Profile") }
        msg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
    }
}

/**
 * `SCR-26` `pepper.key` Recovery Export Sheet (re-auth + SAF save + offline warning!).
 */
@Composable
fun PepperExportScreen(
    container: AppContainer,
    epoch: ULong,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val settings by container.settings.collectAsState()
    var pendingAuthBytes by remember { mutableStateOf<ByteArray?>(null) }
    var showExportAuth by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf<String?>(null) }

    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val pwBytes = pendingAuthBytes
        pendingAuthBytes = null
        if (uri == null || pwBytes == null) {
            pwBytes?.fill(0)
            return@rememberLauncherForActivityResult
        }
        val tmp = File(context.cacheDir, "pepper_export_${System.nanoTime()}.key")
        try {
            container.engine.exportPepperKey(epoch, pwBytes.copyOf(), tmp.absolutePath)
            context.contentResolver.openOutputStream(uri)?.use { out ->
                tmp.inputStream().use { inp -> inp.copyTo(out) }
            }
            msg = "pepper.key exported safely! Store separately from passwords.db / .pqbak."
        } catch (t: Throwable) {
            msg = t.message ?: "Export failed"
        } finally {
            pwBytes.fill(0)
            tmp.delete()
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
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back") }
            Text("Export pepper.key", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.errorContainer, modifier = Modifier.fillMaxWidth()) {
            Text(
                "Keep pepper.key SEPARATE from passwords.db and .pqbak backups! Without pepper.key, cold restore fails even with your Master Password.",
                modifier = Modifier.padding(14.dp),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Button(
            onClick = { showExportAuth = true },
            modifier = Modifier.fillMaxWidth().height(48.dp),
         shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Verify & Export pepper.key") }
        msg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
    }

    if (showExportAuth) {
        SensitiveActionAuthSheet(
            container = container,
            epoch = epoch,
            captureProtection = settings.captureProtection,
            title = "Export pepper.key",
            description = "Verify with biometrics or Master Password before exporting your device pepper key.",
            confirmLabel = "Choose Destination",
            onDismiss = { showExportAuth = false },
            onAuthenticated = { bytes, _ ->
                showExportAuth = false
                pendingAuthBytes = bytes
                saveLauncher.launch("nullkey-pepper.key")
            },
        )
    }
}

@Composable
private fun LifecycleHeader(title: String, onBack: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
        IconButton(onClick = onBack) {
            Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
        }
        Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    }
}
