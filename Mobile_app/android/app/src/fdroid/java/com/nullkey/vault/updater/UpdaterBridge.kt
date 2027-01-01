package com.nullkey.vault.updater

import android.content.Context
import uniffi.apm_mobile_ffi.MobileVaultEngine
import uniffi.apm_mobile_ffi.RemoteUpdateCheckView
import uniffi.apm_mobile_ffi.UpdateVerifyResult
import java.io.File

/**
 * F-Droid distribution flavor stub — intentionally contains no self-update code or permissions.
 */
object UpdaterBridge {
    const val SUPPORTS_UPDATE_CHECK: Boolean = false

    fun verifySignedManifest(
        engine: MobileVaultEngine,
        manifestJson: String,
        signatureB64: String,
        currentVersionCode: ULong,
        minVersionCode: ULong,
        overridePubkeyB64: String? = null,
    ): UpdateVerifyResult {
        throw UnsupportedOperationException(
            "Signed release update verification is disabled in the F-Droid flavor.",
        )
    }

    fun checkLatestMobileRelease(
        engine: MobileVaultEngine,
        currentVersionCode: ULong,
    ): RemoteUpdateCheckView {
        throw UnsupportedOperationException("Self-updater is disabled in the F-Droid flavor.")
    }

    fun downloadVerifiedApk(
        context: Context,
        engine: MobileVaultEngine,
        update: RemoteUpdateCheckView,
    ): File {
        throw UnsupportedOperationException("Self-updater is disabled in the F-Droid flavor.")
    }

    fun canRequestInstall(context: Context): Boolean = false
    fun openInstallPermissionSettings(context: Context) = Unit
    fun launchApkInstaller(context: Context, apkFile: File) = Unit
    fun cleanupOldUpdates(context: Context) = Unit
}
