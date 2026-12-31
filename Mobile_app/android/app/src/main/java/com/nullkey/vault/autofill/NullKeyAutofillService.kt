package com.nullkey.vault.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.nullkey.vault.NullKeyApp
import com.nullkey.vault.R
import uniffi.apm_mobile_ffi.AutofillTargetRequest
import uniffi.apm_mobile_ffi.PasswordInputBytes

private data class ParsedAutofillFields(
    var packageName: String = "",
    var webDomain: String? = null,
    var isHttps: Boolean = true,
    var usernameId: AutofillId? = null,
    var passwordId: AutofillId? = null,
    var capturedUsername: String? = null,
    var capturedPassword: String? = null,
)

/**
 * Cold-wake fast (`< 150 ms` p95) NullKey Android `AutofillService`:
 * - Zero Argon2id and zero `tokio` startup on binder thread!
 * - Delegates ALL browser-trust verification to Rust (`matchAutofillTarget`).
 * - Always uses `FLAG_MUTABLE | FLAG_UPDATE_CURRENT` on auth `PendingIntent`s.
 * - Supports multi-step save via `FLAG_DELAY_SAVE | FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE`.
 */
class NullKeyAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        if (cancellationSignal.isCanceled) return
        val latest = request.fillContexts.lastOrNull()?.structure ?: run {
            callback.onSuccess(null)
            return
        }
        val fields = parseStructure(latest)
        if (fields.usernameId == null && fields.passwordId == null) {
            callback.onSuccess(null)
            return
        }

        val app = application as NullKeyApp
        val container = app.container
        val engine = app.engine
        val callerPkg = latest.activityComponent?.packageName.orEmpty().ifBlank { fields.packageName }
        val callerCert = BrowserCertAllowlist.getCallerCertSha256(this, callerPkg)

        val saveIds = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
        val saveInfo = if (saveIds.isNotEmpty()) {
            SaveInfo.Builder(
                SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                saveIds,
            )
                .setFlags(SaveInfo.FLAG_DELAY_SAVE or SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
                .build()
        } else {
            null
        }

        val responseBuilder = FillResponse.Builder()
        if (saveInfo != null) {
            responseBuilder.setSaveInfo(saveInfo)
        }

        val trampolineIntent = Intent(this, AutofillTrampolineActivity::class.java).apply {
            putExtra(AutofillTrampolineActivity.EXTRA_CALLER_PKG, callerPkg)
            putExtra(AutofillTrampolineActivity.EXTRA_CALLER_CERT, callerCert)
            putExtra(AutofillTrampolineActivity.EXTRA_WEB_DOMAIN, fields.webDomain)
            putExtra(AutofillTrampolineActivity.EXTRA_IS_HTTPS, fields.isHttps)
            putExtra(AutofillTrampolineActivity.EXTRA_USERNAME_ID, fields.usernameId)
            putExtra(AutofillTrampolineActivity.EXTRA_PASSWORD_ID, fields.passwordId)
        }
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            request.id,
            trampolineIntent,
            piFlags,
        )

        if (!container.isUnlocked.value) {
            val view = buildSimplePresentation("Unlock NullKey to fill")
            val dataset = buildLockedAuthDataset(fields, view, pendingIntent.intentSender)
            responseBuilder.addDataset(dataset)
            callback.onSuccess(responseBuilder.build())
            return
        }

        val epoch = container.sessionEpoch.value
        val matchRes = runCatching {
            engine.matchAutofillTarget(
                epoch,
                AutofillTargetRequest(
                    callerPackage = callerPkg,
                    callerCertSha256 = callerCert,
                    webDomain = fields.webDomain,
                    isHttps = fields.isHttps,
                ),
            )
        }.getOrNull()

        if (matchRes == null || matchRes.excluded) {
            callback.onSuccess(null)
            return
        }

        if (matchRes.matches.isEmpty()) {
            val suggestView = buildSimplePresentation("Generate & save in NullKey")
            responseBuilder.addDataset(buildLockedAuthDataset(fields, suggestView, pendingIntent.intentSender))
            callback.onSuccess(responseBuilder.build())
            return
        }

        // Single or multiple matches: reveal minimal row on fill or open chooser trampoline.
        if (matchRes.matches.size == 1) {
            val item = matchRes.matches.first()
            val reveal = runCatching { engine.autofillRevealLogin(epoch, item.passwordId) }.getOrNull()
            if (reveal != null) {
                val badge = if (item.isLanHttpMatch) " (LAN/HTTP)" else ""
                val dsView = buildSimplePresentation("${item.username.ifBlank { item.website }}$badge")
                val ds = Dataset.Builder()
                fields.usernameId?.let { id ->
                    ds.setValue(id, AutofillValue.forText(reveal.usernameUtf8.decodeToString()), dsView)
                }
                fields.passwordId?.let { id ->
                    ds.setValue(id, AutofillValue.forText(reveal.passwordUtf8.decodeToString()), dsView)
                }
                reveal.usernameUtf8.fill(0)
                reveal.passwordUtf8.fill(0)
                responseBuilder.addDataset(ds.build())
            }
        } else {
            val chooserView = buildSimplePresentation("${matchRes.matches.size} logins — Choose in NullKey")
            responseBuilder.addDataset(buildLockedAuthDataset(fields, chooserView, pendingIntent.intentSender))
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val latest = request.fillContexts.lastOrNull()?.structure ?: run {
            callback.onFailure("No structure available to save")
            return
        }
        val fields = parseStructure(latest)
        val app = application as NullKeyApp
        if (!app.container.isUnlocked.value) {
            callback.onFailure("Unlock NullKey first to save login")
            return
        }
        val callerPkg = latest.activityComponent?.packageName.orEmpty().ifBlank { fields.packageName }
        val callerCert = BrowserCertAllowlist.getCallerCertSha256(this, callerPkg)
        val epoch = app.container.sessionEpoch.value
        val matchRes = runCatching {
            app.engine.matchAutofillTarget(
                epoch,
                AutofillTargetRequest(
                    callerPackage = callerPkg,
                    callerCertSha256 = callerCert,
                    webDomain = fields.webDomain,
                    isHttps = fields.isHttps,
                ),
            )
        }.getOrNull() ?: run {
            callback.onFailure("Failed validating target domain")
            return
        }

        val targetSite = matchRes.effectiveTarget.ifBlank { callerPkg }
        val user = fields.capturedUsername.orEmpty()
        val pwBytes = (fields.capturedPassword ?: "").encodeToByteArray()
        try {
            if (pwBytes.isEmpty()) {
                callback.onFailure("No password field captured")
                return
            }
            app.engine.savePassword(
                epoch,
                PasswordInputBytes(
                    id = null,
                    website = targetSite,
                    username = user,
                    passwordUtf8 = pwBytes.copyOf(),
                    notesUtf8 = ByteArray(0),
                    totpInputUtf8 = null,
                    overwrite = true,
                ),
            )
            callback.onSuccess()
        } catch (t: Throwable) {
            callback.onFailure(t.message ?: "Save failed")
        } finally {
            pwBytes.fill(0)
        }
    }

    private fun buildSimplePresentation(label: String): RemoteViews {
        return RemoteViews(packageName, R.layout.autofill_suggestion_item).apply {
            setTextViewText(R.id.autofill_label, label)
        }
    }

    private fun buildLockedAuthDataset(
        fields: ParsedAutofillFields,
        presentation: RemoteViews,
        sender: android.content.IntentSender,
    ): Dataset {
        val b = Dataset.Builder().setAuthentication(sender)
        fields.usernameId?.let { b.setValue(it, null, presentation) }
        fields.passwordId?.let { b.setValue(it, null, presentation) }
        return b.build()
    }

    private fun parseStructure(structure: AssistStructure): ParsedAutofillFields {
        val out = ParsedAutofillFields()
        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
            visitNode(root, out)
        }
        return out
    }

    private fun visitNode(node: AssistStructure.ViewNode, out: ParsedAutofillFields) {
        if (out.packageName.isEmpty()) {
            node.idPackage?.let { out.packageName = it }
        }
        if (out.webDomain == null && !node.webDomain.isNullOrBlank()) {
            out.webDomain = node.webDomain
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                out.isHttps = !node.webScheme.equals("http", ignoreCase = true)
            }
        }
        val hints = node.autofillHints.orEmpty()
        val id = node.autofillId
        if (id != null) {
            val isPasswordHint = hints.any { it.equals(View.AUTOFILL_HINT_PASSWORD, ignoreCase = true) }
            val isUserHint = hints.any {
                it.equals(View.AUTOFILL_HINT_USERNAME, ignoreCase = true) ||
                    it.equals(View.AUTOFILL_HINT_EMAIL_ADDRESS, ignoreCase = true)
            }
            val variation = node.inputType and InputType.TYPE_MASK_VARIATION
            val isPasswordInput = variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            val isEmailInput = variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS

            if (isPasswordHint || isPasswordInput) {
                if (out.passwordId == null) out.passwordId = id
                node.autofillValue?.takeIf { it.isText }?.textValue?.toString()?.let {
                    out.capturedPassword = it
                }
            } else if (isUserHint || isEmailInput) {
                if (out.usernameId == null) out.usernameId = id
                node.autofillValue?.takeIf { it.isText }?.textValue?.toString()?.let {
                    out.capturedUsername = it
                }
            }
        }
        for (c in 0 until node.childCount) {
            visitNode(node.getChildAt(c), out)
        }
    }
}
