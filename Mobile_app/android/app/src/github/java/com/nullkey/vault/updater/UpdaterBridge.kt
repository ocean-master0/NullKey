package com.nullkey.vault.updater

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.core.content.FileProvider
import uniffi.apm_mobile_ffi.MobileVaultEngine
import uniffi.apm_mobile_ffi.RemoteUpdateCheckView
import uniffi.apm_mobile_ffi.UpdateVerifyResult
import java.io.File

/**
 * GitHub distribution flavor Ed25519 signed update verifier & installer (`#10`).
 * Never included in `-Pfdroid` builds.
 */
object UpdaterBridge {
    const val SUPPORTS_UPDATE_CHECK: Boolean = true
    const val PINNED_RELEASE_ED25519_PUBKEY_B64: String = "gaVXrqth9lW5JflXvlJbITrmA7VXDNf187CsOCydSDc="

    fun verifySignedManifest(
        engine: MobileVaultEngine,
        manifestJson: String,
        signatureB64: String,
        currentVersionCode: ULong,
        minVersionCode: ULong,
        overridePubkeyB64: String? = null,
    ): UpdateVerifyResult {
        val key = overridePubkeyB64?.trim()?.takeIf { it.isNotEmpty() }
            ?: PINNED_RELEASE_ED25519_PUBKEY_B64.takeIf { it.isNotEmpty() }
            ?: error("Release Ed25519 public key pin is not configured yet.")
        return engine.verifyReleaseUpdate(
            manifestJson = manifestJson,
            sigB64 = signatureB64,
            pinnedEd25519PkB64 = key,
            currentVersionCode = currentVersionCode,
            minVersionCode = minVersionCode,
        )
    }

    fun checkLatestMobileRelease(
        engine: MobileVaultEngine,
        currentVersionCode: ULong,
    ): RemoteUpdateCheckView = engine.checkGithubMobileUpdate(
        currentVersionCode = currentVersionCode,
        pinnedEd25519PkB64 = PINNED_RELEASE_ED25519_PUBKEY_B64,
    )

    fun downloadVerifiedApk(
        context: Context,
        engine: MobileVaultEngine,
        update: RemoteUpdateCheckView,
    ): File {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        val safeName = "nullkey-${update.versionName.replace(Regex("[^a-zA-Z0-9._-]"), "_")}.apk"
        val dest = File(dir, safeName)
        engine.downloadAndVerifyUpdateApk(
            downloadUrl = update.downloadUrl,
            expectedSha256 = update.apkSha256,
            destPath = dest.absolutePath,
        )
        return dest
    }

    fun canRequestInstall(context: Context): Boolean =
        context.packageManager.canRequestPackageInstalls()

    fun openInstallPermissionSettings(context: Context) {
        val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
            data = Uri.parse("package:${context.packageName}")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }

    fun launchApkInstaller(context: Context, apkFile: File) {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.updates",
            apkFile,
        )
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }

    fun cleanupOldUpdates(context: Context) {
        runCatching {
            val dir = File(context.cacheDir, "updates")
            if (dir.isDirectory) {
                dir.listFiles()?.forEach { it.delete() }
            }
        }
    }
}
