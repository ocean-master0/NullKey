package com.nullkey.vault.security

import android.app.Activity
import android.os.Build
import android.view.Window
import android.view.WindowManager

/**
 * Applies `FLAG_SECURE` consistently to every Activity, Dialog, ModalBottomSheet, and PopupWindow,
 * plus `setRecentsScreenshotEnabled(false)` on Android 13+ (API 33+).
 */
object FlagSecureHelper {
    fun applyToActivity(activity: Activity, enabled: Boolean) {
        applyToWindow(activity.window, enabled)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activity.setRecentsScreenshotEnabled(!enabled)
        }
    }

    fun applyToWindow(window: Window?, enabled: Boolean) {
        if (window == null) return
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
