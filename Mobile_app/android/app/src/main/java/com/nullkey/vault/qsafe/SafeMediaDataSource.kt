package com.nullkey.vault.qsafe

import android.net.Uri
import androidx.annotation.OptIn
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import uniffi.apm_mobile_ffi.MobileVaultEngine
import java.io.IOException

/**
 * Custom Media3 `DataSource` streaming `nksafe://` encrypted media directly from RAM
 * ([SafeChunkRingCache]) with zero plaintext temp files written to flash.
 */
@OptIn(UnstableApi::class)
class SafeMediaDataSource(
    private val engine: MobileVaultEngine,
    private val epoch: ULong,
    private val safeId: String,
    private val entryId: String,
    private val plainSize: Long,
    private val cache: SafeChunkRingCache,
) : BaseDataSource(/* isNetwork = */ false) {

    private var currentUri: Uri? = null
    private var position = 0L
    private var bytesRemaining = 0L
    private var opened = false

    override fun open(dataSpec: DataSpec): Long {
        transferInitializing(dataSpec)
        currentUri = dataSpec.uri
        position = dataSpec.position
        if (position > plainSize) {
            throw IOException("Seek offset past end of encrypted media.")
        }
        bytesRemaining = if (dataSpec.length != C.LENGTH_UNSET.toLong()) {
            minOf(dataSpec.length, plainSize - position)
        } else {
            plainSize - position
        }
        opened = true
        transferStarted(dataSpec)
        return bytesRemaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (bytesRemaining == 0L) return C.RESULT_END_OF_INPUT
        val want = minOf(length.toLong(), bytesRemaining).toInt()
        val data = try {
            cache.readBytes(engine, epoch, safeId, entryId, plainSize, position, want)
        } catch (t: Throwable) {
            throw IOException("Failed decrypting Quantum Safe media chunk", t)
        }
        if (data.isEmpty()) return C.RESULT_END_OF_INPUT
        try {
            System.arraycopy(data, 0, buffer, offset, data.size)
        } finally {
            data.fill(0)
        }
        position += data.size
        bytesRemaining -= data.size
        bytesTransferred(data.size)
        return data.size
    }

    override fun getUri(): Uri? = currentUri

    override fun close() {
        currentUri = null
        if (opened) {
            opened = false
            transferEnded()
        }
    }

    class Factory(
        private val engine: MobileVaultEngine,
        private val epoch: ULong,
        private val safeId: String,
        private val entryId: String,
        private val plainSize: Long,
        private val cache: SafeChunkRingCache,
    ) : DataSource.Factory {
        override fun createDataSource(): DataSource =
            SafeMediaDataSource(engine, epoch, safeId, entryId, plainSize, cache)
    }
}
