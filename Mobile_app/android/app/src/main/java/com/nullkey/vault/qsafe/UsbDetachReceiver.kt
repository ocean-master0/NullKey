package com.nullkey.vault.qsafe

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbManager

/**
 * Locks all unlocked Quantum Safes and wipes the in-memory chunk ring cache immediately when
 * a USB-C OTG drive or SD media is detached/unmounted (`AC-18.2`).
 */
class UsbDetachReceiver(
    private val onDetach: () -> Unit,
) : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        when (intent?.action) {
            UsbManager.ACTION_USB_DEVICE_DETACHED,
            Intent.ACTION_MEDIA_UNMOUNTED,
            Intent.ACTION_MEDIA_REMOVED,
            Intent.ACTION_MEDIA_EJECT,
            -> onDetach()
        }
    }
}
