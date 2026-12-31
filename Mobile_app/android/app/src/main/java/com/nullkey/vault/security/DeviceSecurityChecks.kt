package com.nullkey.vault.security

import android.content.Context
import android.os.Build

data class DeviceSecurityNotice(
    val manufacturer: String,
    val oemBatteryHint: String,
    val clipboardPlaintextWarning: Boolean,
    val advancedProtectionEnabled: Boolean?,
    val privateSpaceAvailable: Boolean,
)

/**
 * Honest device-level notices for `SCR-20` (OEM battery killers, API 29-32 clipboard history,
 * Android 15 Private Space note, and Android 16 Advanced Protection Mode safe reflection check).
 */
object DeviceSecurityChecks {
    fun inspect(context: Context): DeviceSecurityNotice {
        val mfr = Build.MANUFACTURER.orEmpty()
        val hint = when {
            mfr.equals("samsung", ignoreCase = true) ->
                "OneUI: Settings → Apps → NullKey → Battery → Unrestricted (prevents Autofill kills)."
            mfr.equals("xiaomi", ignoreCase = true) || mfr.equals("redmi", ignoreCase = true) || mfr.equals("poco", ignoreCase = true) ->
                "HyperOS/MIUI: Enable Autostart and set Battery Saver to 'No restrictions' for NullKey."
            mfr.equals("oneplus", ignoreCase = true) || mfr.equals("oppo", ignoreCase = true) || mfr.equals("realme", ignoreCase = true) ->
                "ColorOS/OxygenOS: Disable 'Pause app activity if unused' and allow background activity."
            mfr.equals("vivo", ignoreCase = true) || mfr.equals("iqoo", ignoreCase = true) ->
                "FuntouchOS: Allow High Background Power Usage for NullKey to keep Autofill responsive."
            else ->
                "Pixel / AOSP: NullKey runs cleanly with default battery settings (no background daemon needed)."
        }
        val advProt = detectAdvancedProtection(context)
        return DeviceSecurityNotice(
            manufacturer = mfr.ifBlank { "Android" },
            oemBatteryHint = hint,
            clipboardPlaintextWarning = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU,
            advancedProtectionEnabled = advProt,
            privateSpaceAvailable = Build.VERSION.SDK_INT >= 35,
        )
    }

    private fun detectAdvancedProtection(context: Context): Boolean? {
        if (Build.VERSION.SDK_INT < 36) return null
        return runCatching {
            val cls = Class.forName("android.security.advancedprotection.AdvancedProtectionManager")
            val mgr = context.getSystemService(cls) ?: return null
            val method = cls.getMethod("isAdvancedProtectionEnabled")
            method.invoke(mgr) as? Boolean
        }.getOrNull()
    }
}
