package com.nullkey.vault.updater

import uniffi.apm_mobile_ffi.MobileVaultEngine
import uniffi.apm_mobile_ffi.UpdateVerifyResult

/**
 * GitHub distribution flavor Ed25519 signed update verifier (`Phase 5D`).
 *
 * Replace [PINNED_RELEASE_ED25519_PUBKEY_B64] with the real base64-encoded 32-byte offline
 * Ed25519 release public key before publishing `mobile-v1.0.0` (never auto-updates in `-Pfdroid`).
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
}
