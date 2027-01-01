package com.nullkey.vault.sync

import com.nullkey.vault.AppContainer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.BootstrapResultView
import uniffi.apm_mobile_ffi.MobileException
import uniffi.apm_mobile_ffi.MobileUnlockOutcome
import uniffi.apm_mobile_ffi.PqbakMergeResult
import uniffi.apm_mobile_ffi.SyncSummary

/**
 * Outcome wrapper mapping typed Rust `MobileError` variants to clean UI states.
 */
sealed interface SyncOpResult<out T> {
    data class Success<T>(val value: T) : SyncOpResult<T>
    data class RotationConflict(val message: String) : SyncOpResult<Nothing>
    data class ProfileMismatch(val message: String) : SyncOpResult<Nothing>
    data class WrongMode(val qrJson: String, val detectedMode: String) : SyncOpResult<Nothing>
    data object Cancelled : SyncOpResult<Nothing>
    data class Failure(val message: String) : SyncOpResult<Nothing>
}

/**
 * Executes blocking `nk-lan-p2p v2` sync & `.pqbak` operations safely off the Main thread:
 * - Holds [AppContainer.acquireSuppressAutoLock] (hard 2-min cap) during LAN transfer.
 * - Forwards [cancelActiveSync] straight to Rust's `AtomicBool` cooperative cancel flag.
 */
class LanSyncCoordinator(private val container: AppContainer) {

    fun cancelActiveSync() {
        container.engine.cancelActiveSync()
    }

    suspend fun bootstrapFromQr(
        qrJson: String,
        deviceLabel: String,
        profileName: String,
    ): SyncOpResult<BootstrapResultView> = runGuarded {
        container.engine.bootstrapProfileFromLanQr(qrJson, deviceLabel, profileName)
    }

    suspend fun commitBootstrap(
        stagingId: String,
        masterPasswordBytes: ByteArray,
    ): SyncOpResult<MobileUnlockOutcome> = runGuarded {
        try {
            container.engine.commitBootstrap(stagingId, masterPasswordBytes.copyOf())
        } finally {
            masterPasswordBytes.fill(0)
        }
    }

    suspend fun discardBootstrap(stagingId: String) {
        withContext(Dispatchers.IO) {
            runCatching { container.engine.discardBootstrap(stagingId) }
        }
    }

    suspend fun syncWithQr(
        epoch: ULong,
        qrJson: String,
    ): SyncOpResult<SyncSummary> {
        val detectedMode = runCatching {
            org.json.JSONObject(qrJson).optString("mode", "").lowercase()
        }.getOrDefault("")
        if (detectedMode == "pair") {
            return SyncOpResult.WrongMode(qrJson = qrJson, detectedMode = "pair")
        }
        return runGuarded {
            container.engine.syncLanP2p(epoch, qrJson)
        }
    }

    suspend fun syncPaired(
        epoch: ULong,
        peerDeviceId: String,
        host: String,
        port: UShort,
    ): SyncOpResult<SyncSummary> = runGuarded {
        container.engine.syncLanP2pPaired(epoch, peerDeviceId, host, port)
    }

    suspend fun exportPqbak(
        epoch: ULong,
        masterPasswordBytes: ByteArray,
        destPath: String,
    ): SyncOpResult<ULong> = runGuarded {
        try {
            container.engine.exportPqbakFile(epoch, masterPasswordBytes.copyOf(), destPath)
        } finally {
            masterPasswordBytes.fill(0)
        }
    }

    suspend fun importPqbak(
        epoch: ULong,
        masterPasswordBytes: ByteArray,
        srcPath: String,
    ): SyncOpResult<PqbakMergeResult> = runGuarded {
        try {
            container.engine.importPqbakFile(epoch, masterPasswordBytes.copyOf(), srcPath)
        } finally {
            masterPasswordBytes.fill(0)
        }
    }

    private fun clean(msg: String?, fallback: String): String {
        val raw = msg?.trim().orEmpty()
        return if (raw.isEmpty()) fallback else raw.removePrefix("msg=").trim().ifEmpty { fallback }
    }

    private suspend fun <T> runGuarded(block: () -> T): SyncOpResult<T> =
        withContext(Dispatchers.IO) {
            container.acquireSuppressAutoLock(120_000L).use {
                try {
                    SyncOpResult.Success(block())
                } catch (e: MobileException.RotationConflict) {
                    SyncOpResult.RotationConflict(clean(e.message, "Peer rotated vault keys."))
                } catch (e: MobileException.ProfileMismatch) {
                    SyncOpResult.ProfileMismatch(clean(e.message, "QR profile does not match active profile."))
                } catch (_: MobileException.Cancelled) {
                    SyncOpResult.Cancelled
                } catch (t: Throwable) {
                    SyncOpResult.Failure(clean(t.message, "LAN sync failed."))
                }
            }
        }
}
