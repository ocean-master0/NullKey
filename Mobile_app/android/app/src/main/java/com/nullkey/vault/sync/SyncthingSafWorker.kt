package com.nullkey.vault.sync

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.nullkey.vault.NullKeyApp
import java.io.File
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Periodic WorkManager worker implementing write-once Syncthing sync (`Phase 5C` / `AC-20.1`):
 * - Uses immutable `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` filenames (never overwrites!).
 * - Writes `<name>.tmp` first (with `*.tmp` in `.stignore`), then calls `renameDocument` once.
 * - Silently skips when the vault is locked (NEVER stores Master Password on disk!).
 * - Supports both local app-managed folder path sync and SAF `content://` tree export.
 */
class SyncthingSafWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? NullKeyApp ?: return Result.success()
        val container = app.container
        if (!container.isUnlocked.value) {
            return Result.success()
        }
        val epoch = container.sessionEpoch.value
        val treeUriStr = inputData.getString(KEY_TREE_URI).orEmpty()

        return try {
            val res = container.engine.syncSyncthingSyncNow(epoch)
            if (treeUriStr.isNotBlank()) {
                val treeUri = Uri.parse(treeUriStr)
                val status = container.engine.syncSyncthingStatus(epoch)
                if (status.dirPath.isNotBlank()) {
                    val srcFile = File(status.dirPath, res.exportedFile)
                    if (srcFile.isFile) {
                        mirrorWriteOnceToSafTree(treeUri, srcFile, res.exportedFile)
                    }
                }
                val profileId = container.engine.getSyncOverview(epoch).profileId
                importPeerFilesFromSafTree(
                    treeUri = treeUri,
                    profileId = profileId,
                    localDeviceId = status.localDeviceId,
                    epoch = epoch,
                    container = container,
                )
            }
            Result.success()
        } catch (_: Throwable) {
            Result.retry()
        }
    }

    /**
     * SAF-only inbound reader: discovers peer `nk_<profile_id>_<peer_dev>_<hlc_hex>.pqbak`
     * documents directly from the user-granted SAF tree without broad storage permissions,
     * stages each into private cache, runs CRDT merge via Rust, and wipes the temp copy.
     */
    private fun importPeerFilesFromSafTree(
        treeUri: Uri,
        profileId: String,
        localDeviceId: String,
        epoch: ULong,
        container: com.nullkey.vault.AppContainer,
    ) {
        val resolver = applicationContext.contentResolver
        val treeDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, treeDocId)
        val prefix = "nk_${profileId}_"
        val ownPrefix = "nk_${profileId}_${localDeviceId}_"
        val maxBytes = 64L * 1024L * 1024L

        resolver.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_SIZE,
            ),
            null,
            null,
            null,
        )?.use { cursor ->
            while (cursor.moveToNext()) {
                val docId = cursor.getString(0) ?: continue
                val name = cursor.getString(1) ?: continue
                val size = if (cursor.isNull(2)) -1L else cursor.getLong(2)
                if (!name.startsWith(prefix) || !name.endsWith(".pqbak")) continue
                if (name.startsWith(ownPrefix) || name.contains("sync-conflict")) continue
                if (name.contains('/') || name.contains('\\') || name.contains("..")) continue
                if (size > maxBytes) continue

                val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                // Preserve exact `nk_<profile>_<device>_<hlc_hex>.pqbak` filename inside a unique temp dir.
                val tmpDir = File(applicationContext.cacheDir, "saf_peer_${UUID.randomUUID()}").apply { mkdirs() }
                val tmp = File(tmpDir, name)
                try {
                    resolver.openInputStream(docUri)?.use { inp ->
                        tmp.outputStream().use { out ->
                            val buf = ByteArray(64 * 1024)
                            var copied = 0L
                            while (true) {
                                val n = inp.read(buf)
                                if (n <= 0) break
                                copied += n
                                if (copied > maxBytes) error("peer .pqbak exceeds 64 MiB cap")
                                out.write(buf, 0, n)
                            }
                        }
                    } ?: continue
                    runCatching {
                        container.engine.syncMergePeerPqbakPath(epoch, profileId, tmp.absolutePath)
                    }
                } finally {
                    wipeAndDelete(tmp)
                    runCatching { tmpDir.delete() }
                }
            }
        }
    }

    private fun wipeAndDelete(file: File) {
        if (!file.exists()) return
        runCatching {
            val len = file.length().coerceAtMost(1024L * 1024L).toInt()
            if (len > 0) {
                file.outputStream().use { it.write(ByteArray(len)) }
            }
        }
        runCatching { file.delete() }
    }

    private fun mirrorWriteOnceToSafTree(treeUri: Uri, srcFile: File, finalName: String) {
        val resolver = applicationContext.contentResolver
        val treeDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, treeDocId)
        val tmpName = "$finalName.${UUID.randomUUID()}.tmp"
        val tmpUri = DocumentsContract.createDocument(
            resolver,
            parentDocUri,
            "application/octet-stream",
            tmpName,
        ) ?: return
        try {
            resolver.openOutputStream(tmpUri)?.use { out ->
                srcFile.inputStream().use { inp -> inp.copyTo(out) }
            } ?: error("SAF output stream unavailable")
            DocumentsContract.renameDocument(resolver, tmpUri, finalName)
        } catch (_: Throwable) {
            runCatching { DocumentsContract.deleteDocument(resolver, tmpUri) }
        }
    }

    companion object {
        private const val UNIQUE_WORK_NAME = "nullkey_syncthing_write_once"
        const val KEY_TREE_URI = "saf_tree_uri"

        fun schedule(context: Context, intervalMinutes: Long, safTreeUri: String?) {
            val clamped = intervalMinutes.coerceAtLeast(15L)
            val request = PeriodicWorkRequestBuilder<SyncthingSafWorker>(clamped, TimeUnit.MINUTES)
                .setInputData(workDataOf(KEY_TREE_URI to (safTreeUri ?: "")))
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request,
            )
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(UNIQUE_WORK_NAME)
        }
    }
}
