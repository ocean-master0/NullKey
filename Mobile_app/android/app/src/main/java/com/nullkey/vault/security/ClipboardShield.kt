package com.nullkey.vault.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Clipboard Shield:
 * - Marks sensitive clips with `EXTRA_IS_SENSITIVE` on API 33+ (hides keyboard/preview overlay).
 * - Exposes explicit API 29-32 warning helper (`supportsSensitiveFlag`).
 * - Schedules configurable auto-clear (`0 = Never`, else `15/30/60/120s`) in a process-level
 *   scope so closing a screen/noHistory Activity does NOT abort cleanup!
 * - `clearNow()` wipes clipboard immediately on vault lock.
 */
class ClipboardShield(context: Context) {
    private val appContext = context.applicationContext
    private val manager = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var clearJob: Job? = null

    val supportsSensitiveFlag: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU

    fun copySensitive(label: String, textBytes: ByteArray, clearAfterSecs: Long) {
        val text = textBytes.decodeToString()
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
            clip.description.extras = extras
        }
        manager.setPrimaryClip(clip)
        textBytes.fill(0)

        clearJob?.cancel()
        if (clearAfterSecs > 0L) {
            clearJob = scope.launch {
                delay(clearAfterSecs * 1_000L)
                clearNow()
            }
        }
    }

    fun clearNow() {
        clearJob?.cancel()
        clearJob = null
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                manager.clearPrimaryClip()
            } else {
                manager.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }
}
