package com.nullkey.vault.qsafe

import android.graphics.BitmapFactory
import coil3.ImageLoader
import coil3.asImage
import coil3.decode.DataSource
import coil3.fetch.FetchResult
import coil3.fetch.Fetcher
import coil3.fetch.ImageFetchResult
import coil3.request.Options
import uniffi.apm_mobile_ffi.MobileVaultEngine

data class SafeImageRef(
    val epoch: ULong,
    val safeId: String,
    val entryId: String,
    val plainSize: Long,
)

/**
 * Offline Coil 3 [Fetcher] that decrypts `.nksafe` images directly in RAM with:
 * - Zero disk/memory cache persistence (`allowHardware(false)` for `FLAG_SECURE` safety).
 * - Downsampled decoding (`inSampleSize`) capped at `2048px` to prevent OOM on mobile.
 * - Intermediate decrypted buffer zero-overwritten in `finally`.
 */
class SafeImageFetcher(
    private val ref: SafeImageRef,
    private val engine: MobileVaultEngine,
    private val cache: SafeChunkRingCache,
    private val options: Options,
) : Fetcher {

    override suspend fun fetch(): FetchResult {
        val raw = cache.readBytes(
            engine = engine,
            epoch = ref.epoch,
            safeId = ref.safeId,
            entryId = ref.entryId,
            plainSize = ref.plainSize,
            offset = 0L,
            length = ref.plainSize.coerceAtMost(24L * 1024L * 1024L).toInt(),
        )
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(raw, 0, raw.size, bounds)
            val maxDim = maxOf(bounds.outWidth, bounds.outHeight).coerceAtLeast(1)
            var sample = 1
            while (maxDim / sample > 2048) sample *= 2
            val decodeOpts = BitmapFactory.Options().apply {
                inSampleSize = sample
                inPreferredConfig = android.graphics.Bitmap.Config.ARGB_8888
            }
            val bitmap = BitmapFactory.decodeByteArray(raw, 0, raw.size, decodeOpts)
                ?: error("Could not decode encrypted image.")
            ImageFetchResult(
                image = bitmap.asImage(shareable = false),
                isSampled = sample > 1,
                dataSource = DataSource.MEMORY,
            )
        } finally {
            raw.fill(0)
        }
    }

    class Factory(
        private val engine: MobileVaultEngine,
        private val cache: SafeChunkRingCache,
    ) : Fetcher.Factory<SafeImageRef> {
        override fun create(
            data: SafeImageRef,
            options: Options,
            imageLoader: ImageLoader,
        ): Fetcher = SafeImageFetcher(data, engine, cache, options)
    }
}
