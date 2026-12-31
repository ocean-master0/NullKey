package com.nullkey.vault.updater

import uniffi.apm_mobile_ffi.MobileVaultEngine
import uniffi.apm_mobile_ffi.UpdateVerifyResult

/**
 * F-Droid distribution flavor stub — intentionally contains no self-update code.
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
}
