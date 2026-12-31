package com.nullkey.vault.qsafe

import android.content.Context
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.system.ErrnoException
import android.system.OsConstants
import uniffi.apm_mobile_ffi.MobileVaultEngine
import java.io.Closeable

/**
 * Seekable random-access FD adapter for Android `PdfRenderer` backed by
 * `StorageManager.openProxyFileDescriptor()` + [SafeChunkRingCache].
 *
 * NEVER uses `ParcelFileDescriptor.createPipe()` (pipes crash `PdfRenderer` with `ESPIPE`!).
 */
class SafePdfProxyHandle private constructor(
    val pfd: ParcelFileDescriptor,
    private val thread: HandlerThread,
    private val cache: SafeChunkRingCache,
) : Closeable {

    override fun close() {
        runCatching { pfd.close() }
        cache.clear()
        thread.quitSafely()
    }

    companion object {
        fun open(
            context: Context,
            engine: MobileVaultEngine,
            epoch: ULong,
            safeId: String,
            entryId: String,
            plainSize: Long,
        ): SafePdfProxyHandle {
            val storageManager = context.getSystemService(Context.STORAGE_SERVICE) as StorageManager
            val thread = HandlerThread("NullKeyPdfProxy").apply { start() }
            val handler = Handler(thread.looper)
            val cache = SafeChunkRingCache(maxBytes = 4 * 1024 * 1024, chunkSize = 256 * 1024)

            val callback = object : ProxyFileDescriptorCallback() {
                override fun onGetSize(): Long = plainSize

                override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
                    if (offset >= plainSize) return 0
                    val bytes = try {
                        cache.readBytes(engine, epoch, safeId, entryId, plainSize, offset, size)
                    } catch (_: Throwable) {
                        throw ErrnoException("onRead", OsConstants.EIO)
                    }
                    return try {
                        System.arraycopy(bytes, 0, data, 0, bytes.size)
                        bytes.size
                    } finally {
                        bytes.fill(0)
                    }
                }

                override fun onRelease() {
                    cache.clear()
                }
            }

            val pfd = storageManager.openProxyFileDescriptor(
                ParcelFileDescriptor.MODE_READ_ONLY,
                callback,
                handler,
            )
            return SafePdfProxyHandle(pfd, thread, cache)
        }
    }
}
