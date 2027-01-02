package com.nullkey.vault.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import com.nullkey.vault.NullKeyApp
import com.nullkey.vault.security.FlagSecureHelper
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.cleanUserMessage
import com.nullkey.vault.ui.theme.NullKeyTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.PasskeyCreatePreviewView
import uniffi.apm_mobile_ffi.PasskeyGetMatchRequest
import uniffi.apm_mobile_ffi.PasskeySummaryView

/**
 * `Phase 6D` translucent `FLAG_SECURE` WebAuthn Passkey Activity (Google Password Manager UX):
 * - Handles both `CreatePublicKeyCredentialRequest` and `GetPublicKeyCredentialOption`.
 * - Resolves browser origin strictly via Rust-supplied `privilegedBrowsersAllowlistJson()`.
 * - Supports Class-3 `BiometricPrompt` (StrongBox/TEE) for both locked unlock & unlocked UV.
 * - Never bypasses Step-2 2FA when vault is locked (`requiresTotpStep2 == true` refuses cleanly).
 */
class PasskeyTrampolineActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        FlagSecureHelper.applyToActivity(this, true)

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            cancelAndFinish()
            return
        }

        val app = application as NullKeyApp
        val container = app.container
        val allowlistJson = runCatching { app.engine.privilegedBrowsersAllowlistJson() }.getOrDefault("{}")

        val createReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val createPub = createReq?.callingRequest as? CreatePublicKeyCredentialRequest
        val getReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val getPub = getReq?.credentialOptions?.filterIsInstance<GetPublicKeyCredentialOption>()?.firstOrNull()

        val isCreate = createPub != null
        if (!isCreate && getPub == null) {
            cancelAndFinish()
            return
        }

        val callerPkg = if (isCreate) {
            createReq!!.callingAppInfo.packageName
        } else {
            getReq!!.callingAppInfo.packageName
        }.ifBlank { intent.getStringExtra(EXTRA_CALLER_PKG).orEmpty() }

        val callerCert = BrowserCertAllowlist.getCallerCertSha256(this, callerPkg)
            .ifBlank { intent.getStringExtra(EXTRA_CALLER_CERT).orEmpty() }

        val verifiedOrigin = runCatching {
            if (isCreate) createReq!!.callingAppInfo.getOrigin(allowlistJson)
            else getReq!!.callingAppInfo.getOrigin(allowlistJson)
        }.getOrNull() ?: intent.getStringExtra(EXTRA_VERIFIED_ORIGIN)

        val requestJson = if (isCreate) createPub!!.requestJson else getPub!!.requestJson
        val clientDataHash = if (isCreate) createPub!!.clientDataHash else getPub!!.clientDataHash
        val preselectedCredId = intent.getStringExtra(EXTRA_CREDENTIAL_ID_B64)?.takeIf { it.isNotBlank() }

        setContent {
            val isUnlocked by container.isUnlocked.collectAsState()
            val epoch by container.sessionEpoch.collectAsState()
            val settings by container.settings.collectAsState()
            val scope = rememberCoroutineScope()

            var masterPw by remember { mutableStateOf("") }
            var busy by remember { mutableStateOf(false) }
            var errorMsg by remember { mutableStateOf<String?>(null) }
            var preview by remember { mutableStateOf<PasskeyCreatePreviewView?>(null) }
            var getMatches by remember { mutableStateOf<List<PasskeySummaryView>>(emptyList()) }
            var autoBioFired by remember { mutableStateOf(false) }
            var unlockedHere by remember { mutableStateOf(false) }

            val hasLoginBio = remember {
                container.biometricKeystore.activeSlotId() != null &&
                    container.biometricKeystore.hasEnrolledAlias()
            }
            val hasReauthBio = remember(isUnlocked, epoch) {
                isUnlocked && container.biometricKeystore.hasReauthAlias() &&
                    runCatching { container.engine.hasInAppBioReauth(epoch) }.getOrDefault(false)
            }
            val requireExtraUv = !unlockedHere && (hasReauthBio || hasLoginBio)

            fun executeCreate(activeEpoch: ULong) {
                busy = true
                errorMsg = null
                scope.launch {
                    val res = withContext(Dispatchers.Default) {
                        runCatching {
                            app.engine.passkeyCreate(
                                activeEpoch,
                                requestJson,
                                clientDataHash,
                                callerPkg,
                                callerCert,
                                verifiedOrigin,
                            )
                        }
                    }
                    busy = false
                    res.onSuccess { created ->
                        val reply = Intent()
                        PendingIntentHandler.setCreateCredentialResponse(
                            reply,
                            CreatePublicKeyCredentialResponse(created.registrationResponseJson),
                        )
                        setResult(Activity.RESULT_OK, reply)
                        finish()
                    }.onFailure { err ->
                        val msg = err.cleanUserMessage("Passkey creation failed.")
                        errorMsg = msg
                        returnCreateErrorAndFinish(msg)
                    }
                }
            }

            fun executeAssert(activeEpoch: ULong, credIdB64: String) {
                busy = true
                errorMsg = null
                scope.launch {
                    val res = withContext(Dispatchers.Default) {
                        runCatching {
                            app.engine.passkeyAssert(
                                activeEpoch,
                                credIdB64,
                                requestJson,
                                clientDataHash,
                                callerPkg,
                                callerCert,
                                verifiedOrigin,
                            )
                        }
                    }
                    busy = false
                    res.onSuccess { asserted ->
                        val reply = Intent()
                        PendingIntentHandler.setGetCredentialResponse(
                            reply,
                            GetCredentialResponse(PublicKeyCredential(asserted.assertionResponseJson)),
                        )
                        setResult(Activity.RESULT_OK, reply)
                        finish()
                    }.onFailure { err ->
                        val msg = err.cleanUserMessage("Passkey sign-in failed.")
                        errorMsg = msg
                        returnGetErrorAndFinish(msg)
                    }
                }
            }

            fun promptUnlockedUvThen(title: String, subtitle: String, onVerified: () -> Unit) {
                val cipher = if (hasReauthBio) {
                    container.biometricKeystore.prepareReauthUnlockCipher()
                } else {
                    container.biometricKeystore.prepareUnlockCipher()
                }
                if (cipher == null) {
                    onVerified()
                    return
                }
                val guard = container.acquireSuppressAutoLock()
                val prompt = BiometricPrompt(
                    this@PasskeyTrampolineActivity,
                    ContextCompat.getMainExecutor(this@PasskeyTrampolineActivity),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            guard.close()
                            val authed = result.cryptoObject?.cipher ?: run {
                                errorMsg = "Biometric verification failed."
                                return
                            }
                            val secret = if (hasReauthBio) {
                                container.biometricKeystore.finishReauthUnlock(authed)
                            } else {
                                container.biometricKeystore.finishUnlock(authed)
                            }
                            if (secret == null) {
                                errorMsg = "Could not verify hardware biometric key."
                                return
                            }
                            secret.fill(0)
                            onVerified()
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            guard.close()
                            if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                                errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                                errorCode != BiometricPrompt.ERROR_CANCELED
                            ) {
                                errorMsg = errString.toString()
                            }
                        }
                    },
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setNegativeButtonText("Cancel")
                    .build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }

            fun unlockWithBiometric() {
                val slotId = container.biometricKeystore.activeSlotId() ?: return
                val profileId = container.biometricKeystore.activeProfileId()
                val cipher = container.biometricKeystore.prepareUnlockCipher() ?: run {
                    errorMsg = "Biometric key invalidated. Unlock with Master Password."
                    return
                }
                val guard = container.acquireSuppressAutoLock()
                val prompt = BiometricPrompt(
                    this@PasskeyTrampolineActivity,
                    ContextCompat.getMainExecutor(this@PasskeyTrampolineActivity),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            guard.close()
                            val authed = result.cryptoObject?.cipher ?: return
                            val raw = container.biometricKeystore.finishUnlock(authed, profileId) ?: run {
                                errorMsg = "Failed decrypting biometric slot."
                                return
                            }
                            busy = true
                            scope.launch {
                                val res = withContext(Dispatchers.Default) {
                                    try {
                                        Result.success(
                                            app.engine.unlockWithBiometricSecret(slotId, raw.copyOf()),
                                        )
                                    } catch (t: Throwable) {
                                        Result.failure(t)
                                    } finally {
                                        raw.fill(0)
                                    }
                                }
                                busy = false
                                res.onSuccess { out ->
                                    if (out.requiresTotpStep2) {
                                        errorMsg = "2FA Step-2 enabled — unlock NullKey app first."
                                    } else {
                                        unlockedHere = true
                                        autoBioFired = true
                                        container.onVaultUnlocked(out.sessionEpoch)
                                        if (!isCreate && preselectedCredId != null) {
                                            executeAssert(out.sessionEpoch, preselectedCredId)
                                        }
                                    }
                                }.onFailure { err ->
                                    errorMsg = err.cleanUserMessage("Biometric unlock rejected.")
                                }
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            guard.close()
                            if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                                errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                                errorCode != BiometricPrompt.ERROR_CANCELED
                            ) {
                                errorMsg = errString.toString()
                            }
                        }
                    },
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(if (isCreate) "Create Passkey" else "Sign in with Passkey")
                    .setSubtitle("Unlock NullKey with Class-3 Biometric")
                    .setNegativeButtonText("Use Password")
                    .build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }

            LaunchedEffect(isUnlocked, epoch) {
                if (!isUnlocked) return@LaunchedEffect
                if (isCreate) {
                    val prev = withContext(Dispatchers.Default) {
                        runCatching {
                            app.engine.passkeyPreviewCreate(
                                epoch,
                                requestJson,
                                callerPkg,
                                callerCert,
                                verifiedOrigin,
                            )
                        }
                    }
                    prev.onSuccess { preview = it }
                        .onFailure { errorMsg = it.cleanUserMessage("Invalid passkey request.") }
                } else {
                    val list = withContext(Dispatchers.Default) {
                        runCatching {
                            app.engine.passkeyMatchForGet(
                                epoch,
                                PasskeyGetMatchRequest(
                                    requestJson = requestJson,
                                    callerPackage = callerPkg,
                                    callerCertSha256 = callerCert,
                                    verifiedOrigin = verifiedOrigin,
                                ),
                            )
                        }
                    }
                    list.onSuccess { getMatches = it }
                        .onFailure { errorMsg = it.cleanUserMessage("No matching passkey found.") }

                    if (preselectedCredId != null && !autoBioFired && !unlockedHere && !busy) {
                        autoBioFired = true
                        if (requireExtraUv) {
                            promptUnlockedUvThen(
                                title = "Sign in with Passkey",
                                subtitle = verifiedOrigin ?: callerPkg,
                            ) { executeAssert(epoch, preselectedCredId) }
                        }
                    }
                }
            }

            NullKeyTheme(
                themeMode = settings.themeMode,
                oledDark = settings.oledDark,
                useDynamicColor = settings.useDynamicColor,
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color.Black.copy(alpha = 0.48f))
                        .imePadding()
                        .padding(18.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Surface(
                        shape = RoundedCornerShape(28.dp),
                        tonalElevation = 8.dp,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(20.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    Icons.Rounded.Key,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(26.dp),
                                )
                                Spacer(modifier = Modifier.width(10.dp))
                                Text(
                                    text = if (isCreate) "Create Passkey" else "Use Passkey",
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold,
                                )
                            }

                            if (!isUnlocked) {
                                Text(
                                    text = "Unlock NullKey to continue${verifiedOrigin?.let { " for $it" } ?: ""}.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                SecurePasswordField(
                                    value = masterPw,
                                    onValueChange = { masterPw = it; errorMsg = null },
                                    label = "Master Password",
                                    imeAction = ImeAction.Done,
                                )
                                errorMsg?.let {
                                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                }
                                if (hasLoginBio) {
                                    NkOutlinedButton(
                                        text = "Unlock with Biometric",
                                        icon = Icons.Rounded.Fingerprint,
                                        enabled = !busy,
                                        onClick = { unlockWithBiometric() },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    NkOutlinedButton(
                                        text = "Cancel",
                                        enabled = !busy,
                                        onClick = { cancelAndFinish() },
                                        modifier = Modifier.weight(1f),
                                    )
                                    NkPrimaryButton(
                                        text = if (busy) "Unlocking…" else "Unlock",
                                        enabled = !busy && masterPw.isNotEmpty(),
                                        onClick = {
                                            val bytes = masterPw.encodeToByteArray()
                                            busy = true
                                            scope.launch {
                                                val res = withContext(Dispatchers.Default) {
                                                    try {
                                                        Result.success(app.engine.unlockVault(bytes.copyOf()))
                                                    } catch (t: Throwable) {
                                                        Result.failure(t)
                                                    } finally {
                                                        bytes.fill(0)
                                                    }
                                                }
                                                busy = false
                                                masterPw = ""
                                                res.onSuccess { out ->
                                                    if (out.requiresTotpStep2) {
                                                        errorMsg = "2FA Step-2 enabled — unlock NullKey app first."
                                                    } else {
                                                        unlockedHere = true
                                                        autoBioFired = true
                                                        container.onVaultUnlocked(out.sessionEpoch)
                                                        if (!isCreate && preselectedCredId != null) {
                                                            executeAssert(out.sessionEpoch, preselectedCredId)
                                                        }
                                                    }
                                                }.onFailure { err ->
                                                    errorMsg = err.cleanUserMessage("Incorrect password.")
                                                }
                                            }
                                        },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            } else if (isCreate) {
                                val p = preview
                                if (p != null) {
                                    Surface(
                                        shape = RoundedCornerShape(18.dp),
                                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(14.dp),
                                            verticalArrangement = Arrangement.spacedBy(6.dp),
                                        ) {
                                            Text(p.rpName.ifBlank { p.rpId }, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                            Text(p.rpId, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            Text(
                                                "Account: ${p.userDisplayName.ifBlank { p.userName }.ifBlank { "(default)" }}",
                                                style = MaterialTheme.typography.bodyMedium,
                                            )
                                            Row(
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                            ) {
                                                Surface(
                                                    shape = RoundedCornerShape(999.dp),
                                                    color = MaterialTheme.colorScheme.primaryContainer,
                                                ) {
                                                    Text(
                                                        p.selectedAlgorithm,
                                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                                        style = MaterialTheme.typography.labelSmall,
                                                        fontWeight = FontWeight.SemiBold,
                                                    )
                                                }
                                                if (p.isBrowserVerified) {
                                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                                        Icon(
                                                            Icons.Rounded.VerifiedUser,
                                                            contentDescription = null,
                                                            tint = MaterialTheme.colorScheme.primary,
                                                            modifier = Modifier.size(16.dp),
                                                        )
                                                        Spacer(modifier = Modifier.width(4.dp))
                                                        Text("Verified browser", style = MaterialTheme.typography.labelSmall)
                                                    }
                                                } else {
                                                    Text(
                                                        p.callerPackage,
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                    Text(
                                        "Private key stays encrypted inside your NullKey vault.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                errorMsg?.let {
                                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    NkOutlinedButton(
                                        text = "Cancel",
                                        enabled = !busy,
                                        onClick = { cancelAndFinish() },
                                        modifier = Modifier.weight(1f),
                                    )
                                    NkPrimaryButton(
                                        text = if (busy) "Creating…" else if (requireExtraUv) "Confirm" else "Create Passkey",
                                        icon = if (requireExtraUv) Icons.Rounded.Fingerprint else Icons.Rounded.Key,
                                        enabled = !busy && p != null,
                                        onClick = {
                                            if (requireExtraUv) {
                                                promptUnlockedUvThen(
                                                    title = "Create Passkey",
                                                    subtitle = p?.rpId.orEmpty(),
                                                ) { executeCreate(epoch) }
                                            } else {
                                                executeCreate(epoch)
                                            }
                                        },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            } else {
                                val chosen = preselectedCredId?.let { id ->
                                    getMatches.firstOrNull { it.credentialIdB64 == id }
                                }
                                errorMsg?.let {
                                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                }
                                if (chosen != null) {
                                    Surface(
                                        shape = RoundedCornerShape(18.dp),
                                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(14.dp),
                                            verticalArrangement = Arrangement.spacedBy(4.dp),
                                        ) {
                                            Text(chosen.rpName.ifBlank { chosen.rpId }, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                            Text(chosen.userName.ifBlank { chosen.userDisplayName }, style = MaterialTheme.typography.bodyMedium)
                                            Text(chosen.algorithmName, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                                        }
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        NkOutlinedButton(
                                            text = "Cancel",
                                            enabled = !busy,
                                            onClick = { cancelAndFinish() },
                                            modifier = Modifier.weight(1f),
                                        )
                                        NkPrimaryButton(
                                            text = if (busy) "Signing in…" else "Sign In",
                                            icon = if (requireExtraUv) Icons.Rounded.Fingerprint else Icons.Rounded.Key,
                                            enabled = !busy,
                                            onClick = {
                                                if (requireExtraUv) {
                                                    promptUnlockedUvThen(
                                                        title = "Sign in with Passkey",
                                                        subtitle = chosen.rpId,
                                                    ) { executeAssert(epoch, chosen.credentialIdB64) }
                                                } else {
                                                    executeAssert(epoch, chosen.credentialIdB64)
                                                }
                                            },
                                            modifier = Modifier.weight(1f),
                                        )
                                    }
                                } else if (getMatches.isNotEmpty()) {
                                    Text("Choose a passkey:", style = MaterialTheme.typography.titleSmall)
                                    getMatches.forEach { m ->
                                        NkPrimaryButton(
                                            text = "${m.rpId} — ${m.userName.ifBlank { m.userDisplayName }}",
                                            enabled = !busy,
                                            onClick = {
                                                if (requireExtraUv) {
                                                    promptUnlockedUvThen(
                                                        title = "Sign in with Passkey",
                                                        subtitle = m.rpId,
                                                    ) { executeAssert(epoch, m.credentialIdB64) }
                                                } else {
                                                    executeAssert(epoch, m.credentialIdB64)
                                                }
                                            },
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                    }
                                    NkOutlinedButton(
                                        text = "Cancel",
                                        onClick = { cancelAndFinish() },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                } else {
                                    Text(
                                        "No matching passkey found for this site or app.",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    NkOutlinedButton(
                                        text = "Close",
                                        onClick = { cancelAndFinish() },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun returnCreateErrorAndFinish(message: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val reply = Intent()
            PendingIntentHandler.setCreateCredentialException(
                reply,
                CreateCredentialUnknownException(message),
            )
            setResult(Activity.RESULT_OK, reply)
        } else {
            setResult(Activity.RESULT_CANCELED)
        }
        finish()
    }

    private fun returnGetErrorAndFinish(message: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val reply = Intent()
            PendingIntentHandler.setGetCredentialException(
                reply,
                GetCredentialUnknownException(message),
            )
            setResult(Activity.RESULT_OK, reply)
        } else {
            setResult(Activity.RESULT_CANCELED)
        }
        finish()
    }

    private fun cancelAndFinish() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    companion object {
        const val EXTRA_FLOW = "nk_pk_flow"
        const val FLOW_CREATE = "create"
        const val FLOW_GET = "get"
        const val EXTRA_CREDENTIAL_ID_B64 = "nk_pk_cred_id"
        const val EXTRA_CALLER_PKG = "nk_pk_caller_pkg"
        const val EXTRA_CALLER_CERT = "nk_pk_caller_cert"
        const val EXTRA_VERIFIED_ORIGIN = "nk_pk_verified_origin"
    }
}
