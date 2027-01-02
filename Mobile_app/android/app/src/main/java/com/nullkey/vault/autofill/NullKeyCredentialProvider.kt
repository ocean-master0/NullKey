package com.nullkey.vault.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.nullkey.vault.NullKeyApp
import uniffi.apm_mobile_ffi.AutofillTargetRequest
import uniffi.apm_mobile_ffi.PasskeyGetMatchRequest
import java.time.Instant

/**
 * Android 14+ (API 34+) `CredentialProviderService` serving BOTH:
 * - `PasswordCredential` (`AutofillTrampolineActivity`), and
 * - WebAuthn L2/L3 Passkeys (`TYPE_PUBLIC_KEY_CREDENTIAL` via `PasskeyTrampolineActivity`).
 *
 * Uses `FLAG_MUTABLE | FLAG_UPDATE_CURRENT` (never `FLAG_ONE_SHOT`).
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class NullKeyCredentialProvider : CredentialProviderService() {

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val pwdOption = request.beginGetCredentialOptions
            .filterIsInstance<BeginGetPasswordOption>()
            .firstOrNull()
        val passkeyOption = request.beginGetCredentialOptions
            .filterIsInstance<BeginGetPublicKeyCredentialOption>()
            .firstOrNull()

        if (pwdOption == null && passkeyOption == null) {
            callback.onError(NoCredentialException("Unsupported credential type"))
            return
        }

        val app = application as NullKeyApp
        val callerPkg = request.callingAppInfo?.packageName.orEmpty()
        val callerCert = BrowserCertAllowlist.getCallerCertSha256(this, callerPkg)
        val allowlistJson = runCatching { app.engine.privilegedBrowsersAllowlistJson() }.getOrDefault("{}")
        val verifiedOrigin = runCatching { request.callingAppInfo?.getOrigin(allowlistJson) }.getOrNull()
        val builder = BeginGetCredentialResponse.Builder()

        if (!app.container.isUnlocked.value) {
            if (passkeyOption != null) {
                val pkPi = PendingIntent.getActivity(
                    this,
                    2301,
                    Intent(this, PasskeyTrampolineActivity::class.java).apply {
                        putExtra(PasskeyTrampolineActivity.EXTRA_FLOW, PasskeyTrampolineActivity.FLOW_GET)
                        putExtra(PasskeyTrampolineActivity.EXTRA_CALLER_PKG, callerPkg)
                        putExtra(PasskeyTrampolineActivity.EXTRA_CALLER_CERT, callerCert)
                        verifiedOrigin?.let { putExtra(PasskeyTrampolineActivity.EXTRA_VERIFIED_ORIGIN, it) }
                    },
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val lockedPk = PublicKeyCredentialEntry.Builder(
                    context = this,
                    username = "Unlock NullKey",
                    pendingIntent = pkPi,
                    beginGetPublicKeyCredentialOption = passkeyOption,
                ).setDisplayName("NullKey Passkeys (Locked)").build()
                builder.addCredentialEntry(lockedPk)
            }
            if (pwdOption != null) {
                val piIntent = Intent(this, AutofillTrampolineActivity::class.java).apply {
                    putExtra(AutofillTrampolineActivity.EXTRA_CALLER_PKG, callerPkg)
                    putExtra(AutofillTrampolineActivity.EXTRA_CALLER_CERT, callerCert)
                }
                val pi = PendingIntent.getActivity(
                    this,
                    2001,
                    piIntent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val lockedEntry = PasswordCredentialEntry.Builder(
                    context = this,
                    username = "Unlock NullKey",
                    pendingIntent = pi,
                    beginGetPasswordOption = pwdOption,
                ).setDisplayName("NullKey Vault (Locked)").build()
                builder.addCredentialEntry(lockedEntry)
            }
            callback.onResult(builder.build())
            return
        }

        val epoch = app.container.sessionEpoch.value

        if (passkeyOption != null) {
            val matches = runCatching {
                app.engine.passkeyMatchForGet(
                    epoch,
                    PasskeyGetMatchRequest(
                        requestJson = passkeyOption.requestJson,
                        callerPackage = callerPkg,
                        callerCertSha256 = callerCert,
                        verifiedOrigin = verifiedOrigin,
                    ),
                )
            }.getOrDefault(emptyList())

            matches.forEachIndexed { idx, m ->
                val pkIntent = Intent(this, PasskeyTrampolineActivity::class.java).apply {
                    putExtra(PasskeyTrampolineActivity.EXTRA_FLOW, PasskeyTrampolineActivity.FLOW_GET)
                    putExtra(PasskeyTrampolineActivity.EXTRA_CREDENTIAL_ID_B64, m.credentialIdB64)
                    putExtra(PasskeyTrampolineActivity.EXTRA_CALLER_PKG, callerPkg)
                    putExtra(PasskeyTrampolineActivity.EXTRA_CALLER_CERT, callerCert)
                    verifiedOrigin?.let { putExtra(PasskeyTrampolineActivity.EXTRA_VERIFIED_ORIGIN, it) }
                }
                val pkPi = PendingIntent.getActivity(
                    this,
                    2400 + idx,
                    pkIntent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val pkEntry = PublicKeyCredentialEntry.Builder(
                    context = this,
                    username = m.userName.ifBlank { m.rpId },
                    pendingIntent = pkPi,
                    beginGetPublicKeyCredentialOption = passkeyOption,
                )
                    .setDisplayName(m.userDisplayName.ifBlank { m.rpName.ifBlank { m.rpId } })
                    .setLastUsedTime(
                        if (m.lastUsedAtUnix > 0L) Instant.ofEpochSecond(m.lastUsedAtUnix) else null,
                    )
                    .setAutoSelectAllowed(matches.size == 1)
                    .build()
                builder.addCredentialEntry(pkEntry)
            }
        }

        if (pwdOption != null) {
            val res = runCatching {
                app.engine.matchAutofillTarget(
                    epoch,
                    AutofillTargetRequest(
                        callerPackage = callerPkg,
                        callerCertSha256 = callerCert,
                        webDomain = verifiedOrigin,
                        isHttps = verifiedOrigin?.startsWith("https://", ignoreCase = true) ?: true,
                    ),
                )
            }.getOrNull()

            if (res != null && !res.excluded) {
                res.matches.forEachIndexed { idx, m ->
                    val entryIntent = Intent(this, AutofillTrampolineActivity::class.java).apply {
                        putExtra(AutofillTrampolineActivity.EXTRA_PASSWORD_ROW_ID, m.passwordId)
                    }
                    val entryPi = PendingIntent.getActivity(
                        this,
                        2100 + idx,
                        entryIntent,
                        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    )
                    val entry = PasswordCredentialEntry.Builder(
                        context = this,
                        username = m.username.ifBlank { m.website },
                        pendingIntent = entryPi,
                        beginGetPasswordOption = pwdOption,
                    ).setDisplayName(m.website).build()
                    builder.addCredentialEntry(entry)
                }
            }
        }

        callback.onResult(builder.build())
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val app = application as NullKeyApp
        when (request) {
            is BeginCreatePublicKeyCredentialRequest -> {
                val callerPkg = request.callingAppInfo?.packageName.orEmpty()
                val callerCert = BrowserCertAllowlist.getCallerCertSha256(this, callerPkg)
                val allowlistJson = runCatching { app.engine.privilegedBrowsersAllowlistJson() }.getOrDefault("{}")
                val verifiedOrigin = runCatching { request.callingAppInfo?.getOrigin(allowlistJson) }.getOrNull()
                val pi = PendingIntent.getActivity(
                    this,
                    2500,
                    Intent(this, PasskeyTrampolineActivity::class.java).apply {
                        putExtra(PasskeyTrampolineActivity.EXTRA_FLOW, PasskeyTrampolineActivity.FLOW_CREATE)
                        putExtra(PasskeyTrampolineActivity.EXTRA_CALLER_PKG, callerPkg)
                        putExtra(PasskeyTrampolineActivity.EXTRA_CALLER_CERT, callerCert)
                        verifiedOrigin?.let { putExtra(PasskeyTrampolineActivity.EXTRA_VERIFIED_ORIGIN, it) }
                    },
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val entryBuilder = CreateEntry.Builder(
                    accountName = "NullKey Vault",
                    pendingIntent = pi,
                ).setDescription("Save passkey (ES256 / EdDSA, encrypted)")
                if (app.container.isUnlocked.value) {
                    val count = runCatching {
                        app.engine.passkeyList(app.container.sessionEpoch.value).size
                    }.getOrNull()
                    if (count != null && count >= 0) {
                        entryBuilder.setPublicKeyCredentialCount(count)
                    }
                }
                callback.onResult(
                    BeginCreateCredentialResponse.Builder()
                        .addCreateEntry(entryBuilder.build())
                        .build(),
                )
            }

            is BeginCreatePasswordCredentialRequest -> {
                val pi = PendingIntent.getActivity(
                    this,
                    2200,
                    Intent(this, AutofillTrampolineActivity::class.java),
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val entry = CreateEntry.Builder(
                    accountName = "NullKey Vault",
                    pendingIntent = pi,
                ).build()
                callback.onResult(
                    BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build(),
                )
            }

            else -> callback.onResult(BeginCreateCredentialResponse.Builder().build())
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }
}
