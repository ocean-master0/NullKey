package com.nullkey.vault.qsafe

import uniffi.apm_mobile_ffi.MobileVaultEngine

/**
 * Bounded zero-disk in-memory LRU chunk cache backing Media3, `openProxyFileDescriptor` PDF,
 * and Coil 3 previews. Zero-overwrites evicted buffers (`fill(0)`) and wipes immediately on lock
 * or USB-C detach.
 */
class SafeChunkRingCache(
    private val maxBytes: Int = 8 * 1024 * 1024,
    private val chunkSize: Int = 256 * 1024,
) {
    private data class Key(val safeId: String, val entryId: String, val chunkIndex: Long)

    private val lock = Any()
    private val map = object : LinkedHashMap<Key, ByteArray>(32, 0.75f, true) {}
    private var totalBytes = 0

    fun readBytes(
        engine: MobileVaultEngine,
        epoch: ULong,
        safeId: String,
        entryId: String,
        plainSize: Long,
        offset: Long,
        length: Int,
    ): ByteArray {
        if (plainSize <= 0L || offset >= plainSize || length <= 0) return ByteArray(0)
        val cappedLen = minOf(length.toLong(), plainSize - offset).toInt()
        val out = ByteArray(cappedLen)
        var written = 0
        while (written < cappedLen) {
            val pos = offset + written
            val chunkIdx = pos / chunkSize
            val chunkStart = chunkIdx * chunkSize
            val chunkEnd = minOf(chunkStart + chunkSize - 1, plainSize - 1)
            val chunk = getOrLoadChunk(engine, epoch, safeId, entryId, chunkIdx, chunkStart, chunkEnd)
            val inChunkOff = (pos - chunkStart).toInt()
            val copyLen = minOf(cappedLen - written, chunk.size - inChunkOff)
            if (copyLen <= 0) break
            System.arraycopy(chunk, inChunkOff, out, written, copyLen)
            written += copyLen
        }
        return if (written == out.size) out else out.copyOf(written)
    }

    private fun getOrLoadChunk(
        engine: MobileVaultEngine,
        epoch: ULong,
        safeId: String,
        entryId: String,
        chunkIdx: Long,
        start: Long,
        endInclusive: Long,
    ): ByteArray {
        val key = Key(safeId, entryId, chunkIdx)
        synchronized(lock) {
            map[key]?.let { return it }
        }
        val loaded = engine.qsafeReadRange(epoch, safeId, entryId, start.toULong(), endInclusive.toULong())
        synchronized(lock) {
            map.put(key, loaded)?.let { prev ->
                totalBytes -= prev.size
                prev.fill(0)
            }
            totalBytes += loaded.size
            val iter = map.entries.iterator()
            while (totalBytes > maxBytes && iter.hasNext()) {
                val eldest = iter.next()
                totalBytes -= eldest.value.size
                eldest.value.fill(0)
                iter.remove()
            }
        }
        return loaded
    }

    fun clear() {
        synchronized(lock) {
            map.values.forEach { it.fill(0) }
            map.clear()
            totalBytes = 0
        }
    }
}
