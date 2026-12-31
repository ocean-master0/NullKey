package com.nullkey.vault.qsafe

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.system.Os
import java.io.Closeable
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

/**
 * USB-C OTG / SD card SAF random-access adapter backed by seekable `ParcelFileDescriptor` +
 * `Os.pread` (mirrors Rust `FdSafeStorage` without copying full encrypted blobs into RAM or
 * calling `createPipe()`). Always call [close] when the Safe locks or USB detaches.
 */
class SafSafeStorageBridge(
    private val context: Context,
    private val treeUri: Uri,
) : Closeable {

    private val openFds = ConcurrentHashMap<String, ParcelFileDescriptor>()
    private val childUriCache = ConcurrentHashMap<String, Uri>()

    /** Index direct files under `<tree>` and `<tree>/blobs` once on Safe open. */
    fun indexSafeTree() {
        val resolver = context.contentResolver
        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val rootChildrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, rootDocId)
        resolver.query(
            rootChildrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            ),
            null,
            null,
            null,
        )?.use { c ->
            while (c.moveToNext()) {
                val docId = c.getString(0) ?: continue
                val name = c.getString(1) ?: continue
                val mime = c.getString(2).orEmpty()
                val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                if (mime == DocumentsContract.Document.MIME_TYPE_DIR && name == "blobs") {
                    indexChildDir("blobs", docId)
                } else {
                    childUriCache[name] = docUri
                }
            }
        }
    }

    private fun indexChildDir(prefix: String, dirDocId: String) {
        val resolver = context.contentResolver
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, dirDocId)
        resolver.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            ),
            null,
            null,
            null,
        )?.use { c ->
            while (c.moveToNext()) {
                val docId = c.getString(0) ?: continue
                val name = c.getString(1) ?: continue
                val safeKey = normalizeRelPath("$prefix/$name")
                childUriCache[safeKey] = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
            }
        }
    }

    fun exists(relPath: String): Boolean = childUriCache.containsKey(normalizeRelPath(relPath))

    /** Return all indexed relative Safe paths (`safe.header.json`, `manifest.nkidx`, `blobs/<id>`). */
    fun listIndexedRelPaths(): List<String> = childUriCache.keys.sorted()

    /** Read `[offset, offset + length)` directly via POSIX `pread` on the SAF FD. */
    @Throws(IOException::class)
    fun readExactAt(relPath: String, offset: Long, length: Int): ByteArray {
        require(offset >= 0 && length >= 0 && length <= MAX_SINGLE_READ_BYTES) {
            "invalid SAF read bounds"
        }
        val key = normalizeRelPath(relPath)
        val pfd = openFds.computeIfAbsent(key) {
            val uri = childUriCache[key] ?: throw IOException("SAF entry missing: $key")
            context.contentResolver.openFileDescriptor(uri, "r")
                ?: throw IOException("cannot open seekable FD for $key")
        }
        val out = ByteArray(length)
        var done = 0
        while (done < length) {
            val n = Os.pread(pfd.fileDescriptor, out, done, length - done, offset + done)
            if (n <= 0) {
                throw IOException("unexpected EOF reading $key at offset ${offset + done}")
            }
            done += n
        }
        return out
    }

    /** Detach a read-only seekable raw FD for native Rust `FdSafeStorage` consumption. */
    @Throws(IOException::class)
    fun detachReadOnlyFd(relPath: String): Int {
        val key = normalizeRelPath(relPath)
        val uri = childUriCache[key] ?: throw IOException("SAF entry missing: $key")
        val pfd = context.contentResolver.openFileDescriptor(uri, "r")
            ?: throw IOException("cannot open seekable FD for $key")
        return pfd.detachFd()
    }

    override fun close() {
        openFds.values.forEach { pfd -> runCatching { pfd.close() } }
        openFds.clear()
        childUriCache.clear()
    }

    private fun normalizeRelPath(raw: String): String {
        val cleaned = raw.trim().replace('\\', '/').trimStart('/')
        require(cleaned.isNotEmpty() && !cleaned.contains("..") && !cleaned.contains('\u0000')) {
            "blocked unsafe SAF relative path"
        }
        return cleaned
    }

    companion object {
        const val MAX_SINGLE_READ_BYTES = 4 * 1024 * 1024 // Matches Rust 4 MiB RPC cap
    }
}
