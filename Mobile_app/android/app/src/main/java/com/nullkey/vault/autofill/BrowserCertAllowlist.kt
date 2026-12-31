package com.nullkey.vault.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * Helper to extract the caller's actual signing certificate SHA-256 hex digest for Rust-side
 * verification (`BrowserCertAllowlist`). NEVER computes a trust decision in Kotlin!
 */
object BrowserCertAllowlist {
    private const val PREFS_NAME = "nullkey_autofill_prefs"
    private const val KEY_IME_INLINE = "ime_inline_enabled"

    fun isImeInlineEnabled(context: Context): Boolean {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_IME_INLINE, true)
    }

    fun setImeInlineEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_IME_INLINE, enabled)
            .apply()
    }

    /**
     * Return lowercase 64-char SHA-256 hex of the caller's single signing cert.
     * Fails closed (returns `""`) on unknown package or ambiguous multi-signer APKs so Rust
     * ignores `web_domain` and falls back to strict `packageName` matching.
     */
    @Suppress("DEPRECATION")
    fun getCallerCertSha256(context: Context, packageName: String): String {
        if (packageName.isBlank()) return ""
        return runCatching {
            val pm = context.packageManager
            val certBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo ?: return ""
                if (signingInfo.hasMultipleSigners()) return ""
                val hist = signingInfo.apkContentsSigners
                if (hist.size != 1) return ""
                hist[0].toByteArray()
            } else {
                val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                val sigs = info.signatures ?: return ""
                if (sigs.size != 1) return ""
                sigs[0].toByteArray()
            }
            val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
            digest.joinToString("") { "%02x".format(it) }
        }.getOrDefault("")
    }
}
