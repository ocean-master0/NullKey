package com.nullkey.vault.tiles

import android.app.Activity
import android.os.Bundle
import com.nullkey.vault.NullKeyApp

/**
 * Zero-UI trampoline for the static "Lock Now" app-icon shortcut (`excludeFromRecents="true"`,
 * `taskAffinity=""`). Wipes memory + clipboard and exits immediately.
 */
class LockShortcutActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        (application as NullKeyApp).container.lockVault()
        finishAndRemoveTask()
    }
}
