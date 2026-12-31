package com.nullkey.vault.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.exceptions.ClearCredentialException
import com.nullkey.vault.NullKeyApp
import uniffi.apm_mobile_ffi.AutofillTargetRequest

/**
 * Android 14+ (API 34+) `CredentialProviderService` serving **`PasswordCredential` ONLY** in `v1.0`
 * (Passkeys arrive in `Phase 6`). Uses `FLAG_MUTABLE | FLAG_UPDATE_CURRENT` (never `FLAG_ONE_SHOT`).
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
            .firstOrNull() ?: run {
            callback.onError(NoCredentialException("NullKey v1.0 serves PasswordCredential only"))
            return
        }

        val app = application as NullKeyApp
        val callerPkg = request.callingAppInfo?.packageName.orEmpty()
        val callerCert = BrowserCertAllowlist.getCallerCertSha256(this, callerPkg)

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

        if (!app.container.isUnlocked.value) {
            val lockedEntry = PasswordCredentialEntry.Builder(
                context = this,
                username = "Unlock NullKey",
                pendingIntent = pi,
                beginGetPasswordOption = pwdOption,
            ).setDisplayName("NullKey Vault (Locked)").build()
            callback.onResult(
                BeginGetCredentialResponse.Builder()
                    .addCredentialEntry(lockedEntry)
                    .build(),
            )
            return
        }

        val epoch = app.container.sessionEpoch.value
        val res = runCatching {
            app.engine.matchAutofillTarget(
                epoch,
                AutofillTargetRequest(
                    callerPackage = callerPkg,
                    callerCertSha256 = callerCert,
                    webDomain = null,
                    isHttps = true,
                ),
            )
        }.getOrNull()

        if (res == null || res.excluded || res.matches.isEmpty()) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }

        val builder = BeginGetCredentialResponse.Builder()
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
        callback.onResult(builder.build())
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request !is BeginCreatePasswordCredentialRequest) {
            callback.onResult(BeginCreateCredentialResponse.Builder().build())
            return
        }
        val pi = PendingIntent.getActivity(
            this,
            2200,
            Intent(this, AutofillTrampolineActivity::class.java),
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val entry = CreateEntry.Builder(accountName = "NullKey Vault", pendingIntent = pi).build()
        callback.onResult(
            BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build(),
        )
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }
}
