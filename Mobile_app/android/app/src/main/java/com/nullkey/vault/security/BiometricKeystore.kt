package com.nullkey.vault.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

data class SealedBiometricPayload(
    val slotId: String,
    val usedStrongBox: Boolean,
    val rawHwSecret: ByteArray,
)

/**
 * Android Keystore Class-3 Biometric Vault Wrapper (`AUTH_BIOMETRIC_STRONG`):
 * - Kotlin generates a random 32-byte `raw_hw_secret`, encrypts it under a hardware-backed
 *   AES-256-GCM key (`setInvalidatedByBiometricEnrollment(true)`), and stores only
 *   `(slotId, profileId, iv, ciphertext)` in private `SharedPreferences`.
 * - IMPORTANT: `updateAAD(...)` is called strictly *after* `BiometricPrompt` unlocks the
 *   `CryptoObject` cipher (inside `finish*`). Calling `updateAAD` before auth fails with
 *   `UserNotAuthenticatedException` on per-operation auth-bound keys!
 * - Falls back cleanly from StrongBox to TEE with a visible badge flag (`usedStrongBox = false`).
 * - Catches `KeyPermanentlyInvalidatedException` *before* `Cipher.init()` succeeds and deletes
 *   stale aliases cleanly!
 */
class BiometricKeystore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun activeSlotId(): String? = prefs.getString(KEY_SLOT_ID, null)
    fun activeProfileId(): String = prefs.getString(KEY_PROFILE_ID, null) ?: "default"
    fun usedStrongBox(): Boolean = prefs.getBoolean(KEY_STRONGBOX, false)

    fun hasEnrolledAlias(): Boolean {
        if (activeSlotId() == null) return false
        return runCatching { keyStore.containsAlias(aliasFor(PENDING_ALIAS_SUFFIX)) }.getOrDefault(false)
    }

    fun prepareEnrollCipher(): Pair<Cipher, Boolean> {
        val tempAlias = aliasFor(PENDING_ALIAS_SUFFIX)
        deleteAlias(tempAlias)
        val hasStrongBox = appContext.packageManager
            .hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val (secretKey, strongBoxUsed) = generateKey(tempAlias, preferStrongBox = hasStrongBox)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        return cipher to strongBoxUsed
    }

    fun finishEnroll(cipher: Cipher, profileId: String, strongBoxUsed: Boolean): Pair<ByteArray, String> {
        cipher.updateAAD(profileId.encodeToByteArray())
        val rawSecret = ByteArray(32)
        SecureRandom().nextBytes(rawSecret)
        val ct = cipher.doFinal(rawSecret)
        val iv = cipher.iv
        prefs.edit()
            .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(KEY_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
            .putString(KEY_PROFILE_ID, profileId)
            .putBoolean(KEY_STRONGBOX, strongBoxUsed)
            .apply()
        return rawSecret to aliasFor(PENDING_ALIAS_SUFFIX)
    }

    fun bindSlotId(slotId: String) {
        prefs.edit().putString(KEY_SLOT_ID, slotId).apply()
    }

    /**
     * Returns null (and cleans stale alias!) if biometric enrollment changed (`KeyPermanentlyInvalidatedException`).
     */
    fun prepareUnlockCipher(): Cipher? {
        val ivB64 = prefs.getString(KEY_IV, null) ?: return null
        val alias = aliasFor(PENDING_ALIAS_SUFFIX)
        if (!keyStore.containsAlias(alias)) return null
        return try {
            val key = keyStore.getKey(alias, null) as SecretKey
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearAll()
            null
        } catch (_: Exception) {
            null
        }
    }

    fun finishUnlock(cipher: Cipher, profileId: String = activeProfileId()): ByteArray? {
        val ctB64 = prefs.getString(KEY_CT, null) ?: return null
        val ct = Base64.decode(ctB64, Base64.NO_WRAP)
        return runCatching {
            cipher.updateAAD(profileId.encodeToByteArray())
            cipher.doFinal(ct)
        }.getOrNull()
    }

    fun clearAll() {
        deleteAlias(aliasFor(PENDING_ALIAS_SUFFIX))
        activeSlotId()?.let { deleteAlias(aliasFor(it)) }
        prefs.edit()
            .remove(KEY_SLOT_ID)
            .remove(KEY_PROFILE_ID)
            .remove(KEY_IV)
            .remove(KEY_CT)
            .remove(KEY_STRONGBOX)
            .apply()
    }

    // ==================== IN-APP TIER 1 BIOMETRIC RE-AUTH KEY (`#8`) ====================

    fun hasReauthAlias(): Boolean {
        if (prefs.getString(KEY_REAUTH_CT, null) == null) return false
        return runCatching { keyStore.containsAlias(REAUTH_ALIAS) }.getOrDefault(false)
    }

    fun reauthUsedStrongBox(): Boolean = prefs.getBoolean(KEY_REAUTH_STRONGBOX, false)

    fun prepareReauthEnrollCipher(): Pair<Cipher, Boolean> {
        deleteAlias(REAUTH_ALIAS)
        val hasStrongBox = appContext.packageManager
            .hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val (secretKey, strongBoxUsed) = generateKey(REAUTH_ALIAS, preferStrongBox = hasStrongBox)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        return cipher to strongBoxUsed
    }

    fun finishReauthEnroll(cipher: Cipher, strongBoxUsed: Boolean): ByteArray {
        cipher.updateAAD(REAUTH_AAD)
        val rawSecret = ByteArray(32)
        SecureRandom().nextBytes(rawSecret)
        val ct = cipher.doFinal(rawSecret)
        val iv = cipher.iv
        prefs.edit()
            .putString(KEY_REAUTH_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(KEY_REAUTH_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
            .putBoolean(KEY_REAUTH_STRONGBOX, strongBoxUsed)
            .apply()
        return rawSecret
    }

    fun prepareReauthUnlockCipher(): Cipher? {
        val ivB64 = prefs.getString(KEY_REAUTH_IV, null) ?: return null
        if (!keyStore.containsAlias(REAUTH_ALIAS)) return null
        return try {
            val key = keyStore.getKey(REAUTH_ALIAS, null) as SecretKey
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearReauth()
            null
        } catch (_: Exception) {
            null
        }
    }

    fun finishReauthUnlock(cipher: Cipher): ByteArray? {
        val ctB64 = prefs.getString(KEY_REAUTH_CT, null) ?: return null
        val ct = Base64.decode(ctB64, Base64.NO_WRAP)
        return runCatching {
            cipher.updateAAD(REAUTH_AAD)
            cipher.doFinal(ct)
        }.getOrNull()
    }

    fun clearReauth() {
        deleteAlias(REAUTH_ALIAS)
        prefs.edit()
            .remove(KEY_REAUTH_IV)
            .remove(KEY_REAUTH_CT)
            .remove(KEY_REAUTH_STRONGBOX)
            .apply()
    }

    private fun deleteAlias(alias: String) {
        runCatching {
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        }
    }

    private fun aliasFor(id: String): String = "nullkey_bio_v1_$id"

    private fun generateKey(alias: String, preferStrongBox: Boolean): Pair<SecretKey, Boolean> {
        fun tryBuild(useStrongBox: Boolean, requireUnlocked: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .setUnlockedDeviceRequired(requireUnlocked)
                .apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    }
                    if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        setIsStrongBoxBacked(true)
                    }
                }
                .build()
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            gen.init(spec)
            return gen.generateKey()
        }

        // Fallback chain: StrongBox+unlocked -> TEE+unlocked -> TEE (OEMs where setUnlockedDeviceRequired throws).
        if (preferStrongBox) {
            runCatching { return tryBuild(useStrongBox = true, requireUnlocked = true) to true }
        }
        return runCatching {
            val key = tryBuild(useStrongBox = false, requireUnlocked = true)
            key to isHardwareStrongBox(key)
        }.getOrElse {
            val key = tryBuild(useStrongBox = false, requireUnlocked = false)
            key to isHardwareStrongBox(key)
        }
    }

    private fun isHardwareStrongBox(key: SecretKey): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching {
                val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            }.getOrDefault(false)
        } else {
            false
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "nullkey_bio_meta"
        private const val KEY_SLOT_ID = "slot_id"
        private const val KEY_PROFILE_ID = "profile_id"
        private const val KEY_IV = "iv_b64"
        private const val KEY_CT = "ct_b64"
        private const val KEY_STRONGBOX = "strongbox"
        private const val PENDING_ALIAS_SUFFIX = "primary"
        private const val REAUTH_ALIAS = "nullkey_bio_reauth_v1"
        private const val KEY_REAUTH_IV = "reauth_iv_b64"
        private const val KEY_REAUTH_CT = "reauth_ct_b64"
        private const val KEY_REAUTH_STRONGBOX = "reauth_strongbox"
        private val REAUTH_AAD = "nullkey-bio-reauth-v1".encodeToByteArray()

        fun biometricUnavailableReason(context: Context): String? {
            return when (
                BiometricManager.from(context)
                    .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            ) {
                BiometricManager.BIOMETRIC_SUCCESS -> null
                BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                    "No Class-3 fingerprint/face enrolled in Android Settings."
                BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
                    "This device has no Class-3 biometric sensor."
                BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                    "Biometric sensor is temporarily unavailable."
                BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                    "System security update required for Class-3 biometrics."
                else -> "Class-3 biometric authentication is not supported on this device."
            }
        }
    }
}
