package com.nullkey.vault.ui.screens

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.nullkey.vault.AppContainer
import com.nullkey.vault.R
import com.nullkey.vault.ui.components.AnimatedNullKeyLogo
import com.nullkey.vault.ui.components.LogoState
import com.nullkey.vault.ui.components.SecurePasswordField
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.MobileException

/**
 * `SCR-01` Welcome / Onboarding: Create New Vault (with zero-backdoor acknowledgment,
 * `allowBackup="false"`, and GitHub ↔ F-Droid signing-key note) or jump to Desktop QR Pair.
 */
@Composable
fun OnboardingScreen(
    container: AppContainer,
    onUnlocked: (ULong) -> Unit,
    onOpenQrPair: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var acknowledgedNoBackdoor by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current

    val strength = remember(password) {
        if (password.isEmpty()) null
        else runCatching { container.engine.scorePassword(password.encodeToByteArray()) }.getOrNull()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(modifier = Modifier.height(16.dp))
        Image(
            painter = painterResource(id = R.drawable.ic_nullkey_logo),
            contentDescription = "NullKey logo",
            modifier = Modifier.size(56.dp),
        )
        Text(
            text = "Welcome to NullKey",
            style = MaterialTheme.typography.headlineLarge,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = "Post-quantum encrypted vault (`ML-KEM-1024 + X25519`, `XChaCha20-Poly1305`, `Argon2id 32 MiB`). Zero cloud accounts, zero telemetry.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                SecurePasswordField(
                    value = password,
                    onValueChange = { password = it; errorMsg = null },
                    label = "Master Password (min 12 chars recommended)",
                    imeAction = ImeAction.Next,
                    keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                )
                if (strength != null) {
                    Text(
                        text = "Strength: ${strength.score}/100 (${strength.label}) · Est. crack: ${strength.crackTime}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                SecurePasswordField(
                    value = confirm,
                    onValueChange = { confirm = it; errorMsg = null },
                    label = "Confirm Master Password",
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { focusManager.clearFocus() }),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = acknowledgedNoBackdoor,
                        onCheckedChange = { acknowledgedNoBackdoor = it },
                    )
                    Text(
                        text = "I understand NullKey has zero backdoor: if I forget my Master Password without a Shamir kit, my data cannot be recovered.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (errorMsg != null) {
                    Text(
                        text = errorMsg!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Button(
                    onClick = {
                        if (password != confirm) {
                            errorMsg = "Passwords do not match."
                            return@Button
                        }
                        if (!acknowledgedNoBackdoor) {
                            errorMsg = "Please confirm the zero-backdoor notice."
                            return@Button
                        }
                        busy = true
                        val pwBytes = password.encodeToByteArray()
                        scope.launch {
                            val result = withContext(Dispatchers.Default) {
                                try {
                                    Result.success(container.engine.createVault(pwBytes.copyOf()))
                                } catch (t: Throwable) {
                                    Result.failure(t)
                                } finally {
                                    pwBytes.fill(0)
                                }
                            }
                            busy = false
                            password = ""
                            confirm = ""
                            result.onSuccess { onUnlocked(it.sessionEpoch) }
                                .onFailure { errorMsg = it.message ?: "Failed creating vault" }
                        }
                    },
                    enabled = !busy,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    if (busy) {
                        CircularProgressIndicator(modifier = Modifier.height(18.dp).width(18.dp))
                    } else {
                        Text("Create New Vault")
                    }
                }
            }
        }

        OutlinedButton(
            onClick = onOpenQrPair,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) {
            Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
            Spacer(modifier = Modifier.width(8.dp))
            Text("Pair with Desktop QR (LAN P2P)")
        }

        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
        ) {
            Text(
                text = "Important: Android Cloud Backup is disabled (`allowBackup=false`) for your security. GitHub and F-Droid builds use different signing keys — always export `.pqbak` + `pepper.key` before switching flavors.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(14.dp),
            )
        }
    }
}

/**
 * `SCR-02` Unlock Screen: Master Password (`ByteArray` wiped in `finally`),
 * optional Class-3 StrongBox/TEE biometric button with honest hardware badge.
 */
@Composable
fun UnlockScreen(
    container: AppContainer,
    cooldownRemainingSecs: ULong,
    onUnlocked: (ULong) -> Unit,
    onStep2Required: (ULong) -> Unit,
    onOpenShamirRecovery: () -> Unit,
) {
    val context = LocalContext.current
    val logoSize = if (LocalConfiguration.current.screenWidthDp < 360) 104.dp else 120.dp
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var logoState by remember { mutableStateOf(LogoState.Idle) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var kdfWarning by remember { mutableStateOf<UInt?>(null) }
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current

    val slotId = remember { container.biometricKeystore.activeSlotId() }
    val usedStrongBox = remember { container.biometricKeystore.usedStrongBox() }
    val canBiometric = remember(slotId) {
        slotId != null &&
            BiometricManager.from(context)
                .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        AnimatedNullKeyLogo(
            size = logoSize,
            state = logoState,
            onErrorAnimationEnd = {
                if (logoState == LogoState.Error) logoState = LogoState.Idle
            },
        )
        Spacer(modifier = Modifier.height(20.dp))
        Text(
            text = "Unlock NullKey",
            style = MaterialTheme.typography.headlineLarge,
            fontWeight = FontWeight.Bold,
        )
        if (cooldownRemainingSecs > 0uL) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Step-2 cooldown active: ${cooldownRemainingSecs}s remaining",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        Spacer(modifier = Modifier.height(24.dp))

        SecurePasswordField(
            value = password,
            onValueChange = { password = it; errorMsg = null },
            label = "Master Password",
            imeAction = ImeAction.Done,
            keyboardActions = KeyboardActions(onDone = { focusManager.clearFocus() }),
        )
        if (errorMsg != null) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = errorMsg!!,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (kdfWarning != null) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Vault KDF uses ${kdfWarning!! / 1024u} MiB RAM (above recommended 64 MiB mobile target).",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Spacer(modifier = Modifier.height(16.dp))
        Button(
            onClick = {
                busy = true
                val pwBytes = password.encodeToByteArray()
                scope.launch {
                    val res = withContext(Dispatchers.Default) {
                        try {
                            Result.success(container.engine.unlockVault(pwBytes.copyOf()))
                        } catch (t: Throwable) {
                            Result.failure(t)
                        } finally {
                            pwBytes.fill(0)
                        }
                    }
                    password = ""
                    res.onSuccess {
                        kdfWarning = it.kdfMemoryWarningKib
                        if (it.requiresTotpStep2) {
                            busy = false
                            onStep2Required(it.sessionEpoch)
                        } else {
                            logoState = LogoState.Unlocking
                            delay(1200L)
                            busy = false
                            onUnlocked(it.sessionEpoch)
                        }
                    }.onFailure { err ->
                        busy = false
                        logoState = LogoState.Error
                        errorMsg = when (err) {
                            is MobileException.KdfMemoryTooHigh -> err.message
                            else -> "Incorrect password or vault key error."
                        }
                    }
                }
            },
            enabled = !busy && password.isNotEmpty(),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) {
            if (busy) {
                CircularProgressIndicator(modifier = Modifier.height(18.dp).width(18.dp))
            } else {
                Text("Unlock Vault")
            }
        }

        if (canBiometric && slotId != null) {
            Spacer(modifier = Modifier.height(12.dp))
            OutlinedButton(
                onClick = {
                    val activity = context as? FragmentActivity ?: run {
                        errorMsg = "Biometric prompt unavailable on this host."
                        return@OutlinedButton
                    }
                    val profileId = container.biometricKeystore.activeProfileId()
                    val cipher = container.biometricKeystore.prepareUnlockCipher()
                    if (cipher == null) {
                        logoState = LogoState.Error
                        errorMsg = "Biometric key invalidated (new fingerprint added). Unlock with password and re-enroll."
                        return@OutlinedButton
                    }
                    val guard = container.acquireSuppressAutoLock()
                    val prompt = BiometricPrompt(
                        activity,
                        ContextCompat.getMainExecutor(context),
                        object : BiometricPrompt.AuthenticationCallback() {
                            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                guard.close()
                                val authedCipher = result.cryptoObject?.cipher ?: return
                                val rawSecret = container.biometricKeystore.finishUnlock(authedCipher, profileId) ?: run {
                                    logoState = LogoState.Error
                                    errorMsg = "Failed decrypting biometric slot. Unlock with password and re-enroll."
                                    return
                                }
                                busy = true
                                scope.launch {
                                    val res = withContext(Dispatchers.Default) {
                                        try {
                                            Result.success(
                                                container.engine.unlockWithBiometricSecret(slotId, rawSecret.copyOf()),
                                            )
                                        } catch (t: Throwable) {
                                            Result.failure(t)
                                        } finally {
                                            rawSecret.fill(0)
                                        }
                                    }
                                    res.onSuccess {
                                        if (it.requiresTotpStep2) {
                                            busy = false
                                            onStep2Required(it.sessionEpoch)
                                        } else {
                                            logoState = LogoState.Unlocking
                                            delay(1200L)
                                            busy = false
                                            onUnlocked(it.sessionEpoch)
                                        }
                                    }.onFailure { err ->
                                        busy = false
                                        logoState = LogoState.Error
                                        errorMsg = err.message?.removePrefix("msg=") ?: "Biometric unlock rejected."
                                    }
                                }
                            }

                            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                                guard.close()
                                if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                                    errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                                    errorCode != BiometricPrompt.ERROR_CANCELED
                                ) {
                                    logoState = LogoState.Error
                                    errorMsg = errString.toString()
                                }
                            }

                            override fun onAuthenticationFailed() {
                                logoState = LogoState.Error
                                errorMsg = "Biometric not recognized."
                            }
                        },
                    )
                    val info = BiometricPrompt.PromptInfo.Builder()
                        .setTitle("Unlock NullKey")
                        .setSubtitle(if (usedStrongBox) "Class 3 StrongBox" else "Class 3 TEE")
                        .setNegativeButtonText("Use Password")
                        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                        .build()
                    prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                },
                enabled = !busy,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                Icon(Icons.Rounded.Fingerprint, contentDescription = null)
                Spacer(modifier = Modifier.width(8.dp))
                Text(if (usedStrongBox) "Unlock with Biometrics (StrongBox)" else "Unlock with Biometrics (TEE)")
            }
        }

        val fido2Params = remember {
            runCatching { container.engine.fido2ListLockedParams() }.getOrDefault(emptyList())
        }
        if (fido2Params.isNotEmpty()) {
            val firstKey = fido2Params.first()
            Spacer(modifier = Modifier.height(12.dp))
            OutlinedButton(
                onClick = {
                    val act = context as? FragmentActivity ?: return@OutlinedButton
                    val nfc = android.nfc.NfcAdapter.getDefaultAdapter(act)
                    val usb = context.getSystemService(android.content.Context.USB_SERVICE) as android.hardware.usb.UsbManager
                    val runUnlock: ((ByteArray) -> ByteArray) -> Unit = { sendCtap ->
                        busy = true
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                try {
                                    val credId = android.util.Base64.decode(firstKey.credentialIdB64, android.util.Base64.DEFAULT)
                                    val salt = android.util.Base64.decode(firstKey.saltB64, android.util.Base64.DEFAULT)
                                    val kaResp = sendCtap(container.engine.fido2BuildGetKeyAgreementCmd())
                                    val (kx, ky) = com.nullkey.vault.fido.Fido2Transport.parseKeyAgreementXY(kaResp)
                                    val assertReq = container.engine.fido2BuildGetAssertionCmd(credId, salt, kx, ky)
                                    val assertResp = sendCtap(assertReq.ctap2Command)
                                    val encHmac = com.nullkey.vault.fido.Fido2Transport.parseHmacSecretFromAssertion(assertResp)
                                    val rawSecret = container.engine.fido2DecryptHmacSecret(assertReq.aesKey, encHmac)
                                    try {
                                        Result.success(container.engine.fido2UnlockWithSecret(firstKey.slotId, rawSecret.copyOf()))
                                    } finally {
                                        rawSecret.fill(0)
                                    }
                                } catch (t: Throwable) {
                                    Result.failure(t)
                                }
                            }
                            runCatching { nfc?.disableReaderMode(act) }
                            res.onSuccess { out ->
                                if (out.requiresTotpStep2) {
                                    busy = false
                                    onStep2Required(out.sessionEpoch)
                                } else {
                                    logoState = LogoState.Unlocking
                                    delay(1200L)
                                    busy = false
                                    onUnlocked(out.sessionEpoch)
                                }
                            }.onFailure { err ->
                                busy = false
                                logoState = LogoState.Error
                                errorMsg = err.message?.removePrefix("msg=") ?: "Security key unlock failed."
                            }
                        }
                    }
                    val usbDev = com.nullkey.vault.fido.Fido2Transport.findFidoUsbDevices(usb).firstOrNull()
                    if (usbDev != null && usb.hasPermission(usbDev)) {
                        runUnlock { cmd -> com.nullkey.vault.fido.Fido2Transport.transceiveUsb(usb, usbDev, cmd) }
                    } else if (nfc != null && nfc.isEnabled) {
                        errorMsg = "Tap '${firstKey.label}' on the back of your phone…"
                        nfc.enableReaderMode(
                            act,
                            { tag -> runUnlock { cmd -> com.nullkey.vault.fido.Fido2Transport.transceiveNfc(tag, cmd) } },
                            android.nfc.NfcAdapter.FLAG_READER_NFC_A or android.nfc.NfcAdapter.FLAG_READER_NFC_B or android.nfc.NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                            null,
                        )
                    } else {
                        errorMsg = "Enable NFC or connect your USB-C security key first."
                    }
                },
                enabled = !busy,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                Icon(Icons.Rounded.Key, contentDescription = null)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Unlock with Security Key")
            }
        }

        if (remember { runCatching { container.engine.recoveryHasSlot() }.getOrDefault(false) }) {
            Spacer(modifier = Modifier.height(12.dp))
            OutlinedButton(
                onClick = onOpenShamirRecovery,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                Text("Recover with Shamir Kit")
            }
        }
    }
}
