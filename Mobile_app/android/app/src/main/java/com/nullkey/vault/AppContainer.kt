package com.nullkey.vault

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbManager
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.nullkey.vault.qsafe.SafeChunkRingCache
import com.nullkey.vault.qsafe.UsbDetachReceiver
import com.nullkey.vault.security.BiometricKeystore
import com.nullkey.vault.security.ClipboardShield
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import uniffi.apm_mobile_ffi.MobileVaultEngine
import uniffi.apm_mobile_ffi.SettingsOverviewView
import java.io.Closeable
import java.util.concurrent.atomic.AtomicInteger

/**
 * Process-scoped state container enforcing lifecycle-safe auto-lock:
 * - Observes [ProcessLifecycleOwner] (NOT bare Activity.onStop, which kills CameraX / Biometrics!).
 * - Scoped [SuppressAutoLockGuard] with a hard 2-minute safety cap.
 * - Optional instant lock on `ACTION_SCREEN_OFF`.
 * - Wipes clipboard immediately on [lockVault].
 */
class AppContainer(
    private val appContext: Context,
    val engine: MobileVaultEngine,
) {
    val clipboardShield = ClipboardShield(appContext)
    val biometricKeystore = BiometricKeystore(appContext)
    val safeChunkCache = SafeChunkRingCache()

    private val _sessionEpoch = MutableStateFlow(engine.currentSessionEpoch())
    val sessionEpoch: StateFlow<ULong> = _sessionEpoch.asStateFlow()

    private val _isUnlocked = MutableStateFlow(engine.isUnlocked())
    val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

    private val _settings = MutableStateFlow(
        SettingsOverviewView(
            themeMode = "system",
            oledDark = false,
            useDynamicColor = true,
            autoLockSecs = 300uL,
            lockOnScreenOff = true,
            captureProtection = true,
            clipboardClearSecs = 30uL,
            totpManualOffsetSecs = 0L,
            strictOfflineMode = true,
        )
    )
    val settings: StateFlow<SettingsOverviewView> = _settings.asStateFlow()

    private val suppressDepth = AtomicInteger(0)
    private var suppressUntilElapsedMs: Long = 0L
    private var backgroundedAtElapsedMs: Long = 0L

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF && _settings.value.lockOnScreenOff) {
                lockVault()
            }
        }
    }

    private val usbDetachReceiver = UsbDetachReceiver {
        engine.qsafeLockAll()
        safeChunkCache.clear()
    }

    init {
        ContextCompat.registerReceiver(
            appContext,
            screenOffReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        ContextCompat.registerReceiver(
            appContext,
            usbDetachReceiver,
            IntentFilter().apply {
                addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
                addAction(Intent.ACTION_MEDIA_UNMOUNTED)
                addAction(Intent.ACTION_MEDIA_REMOVED)
                addAction(Intent.ACTION_MEDIA_EJECT)
            },
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        ProcessLifecycleOwner.get().lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                override fun onStop(owner: LifecycleOwner) {
                    if (isAutoLockSuppressed()) return
                    backgroundedAtElapsedMs = SystemClock.elapsedRealtime()
                    if (_settings.value.autoLockSecs == 0uL) return
                    if (_settings.value.autoLockSecs <= 5uL) {
                        lockVault()
                    }
                }

                override fun onStart(owner: LifecycleOwner) {
                    val timeoutSecs = _settings.value.autoLockSecs.toLong()
                    if (backgroundedAtElapsedMs > 0L && timeoutSecs > 0L && _isUnlocked.value) {
                        val awayMs = SystemClock.elapsedRealtime() - backgroundedAtElapsedMs
                        if (awayMs >= timeoutSecs * 1_000L) {
                            lockVault()
                        }
                    }
                    backgroundedAtElapsedMs = 0L
                }
            },
        )
    }

    fun acquireSuppressAutoLock(maxDurationMs: Long = 120_000L): Closeable {
        val capped = maxDurationMs.coerceIn(5_000L, 120_000L)
        suppressDepth.incrementAndGet()
        suppressUntilElapsedMs = maxOf(suppressUntilElapsedMs, SystemClock.elapsedRealtime() + capped)
        return Closeable {
            if (suppressDepth.decrementAndGet() <= 0) {
                suppressDepth.set(0)
                suppressUntilElapsedMs = 0L
            }
        }
    }

    private fun isAutoLockSuppressed(): Boolean {
        return suppressDepth.get() > 0 && SystemClock.elapsedRealtime() < suppressUntilElapsedMs
    }

    fun onVaultUnlocked(epoch: ULong) {
        _sessionEpoch.value = epoch
        _isUnlocked.value = true
        refreshSettings()
    }

    fun refreshSettings() {
        val epoch = _sessionEpoch.value
        runCatching { engine.getSettingsOverview(epoch) }
            .onSuccess { _settings.value = it }
    }

    fun lockVault() {
        safeChunkCache.clear()
        engine.lockVault()
        clipboardShield.clearNow()
        _isUnlocked.value = false
        _sessionEpoch.value = engine.currentSessionEpoch()
    }
}
