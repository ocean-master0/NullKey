package com.nullkey.vault.share

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.nullkey.vault.MainActivity
import com.nullkey.vault.NullKeyApp
import com.nullkey.vault.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Android Foreground Service (`dataSync`, hard-capped <= 6h on Android 15/16) that keeps an
 * active pure-Rust Quick Global Share tunnel alive when the user switches apps or locks the screen.
 *
 * Security invariants:
 * - Never launched from `BOOT_COMPLETED` (strictly user-initiated tap).
 * - Notification uses `VISIBILITY_PRIVATE` — NEVER displays URL, `#fragment`, OTP, or item titles.
 * - Mandatory [onTimeout] immediately triggers `quickShareStop("android_fgs_timeout")` + `stopSelf()`.
 */
class QuickShareTunnelService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var monitorJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP_AND_WIPE) {
            stopTunnelAndFinish("notification_stop")
            return START_NOT_STICKY
        }

        val notif = buildNotification("Tunnel running · encrypted end-to-end")
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIF_ID,
                    notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
                )
            } else {
                startForeground(NOTIF_ID, notif)
            }
        }.onFailure {
            stopSelf()
            return START_NOT_STICKY
        }

        startMonitoring()
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        stopTunnelAndFinish("android_fgs_timeout")
    }

    override fun onDestroy() {
        monitorJob?.cancel()
        scope.cancel()
        super.onDestroy()
    }

    private fun startMonitoring() {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            val engine = (application as NullKeyApp).engine
            val nm = getSystemService(NotificationManager::class.java)
            while (isActive) {
                val st = runCatching { engine.quickShareStatus() }.getOrNull()
                if (st == null || (st.state != "live" && st.state != "connecting" && st.state != "stopping")) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    break
                }
                val nowSecs = System.currentTimeMillis() / 1000L
                val remSecs = (st.linkExpiresAtUnix - nowSecs).coerceAtLeast(0L)
                val body = when (st.state) {
                    "stopping" -> "Stopping tunnel & wiping browser sessions…"
                    else -> "${st.viewsRemaining} view(s) left · closes in ${formatDuration(remSecs)}"
                }
                nm?.notify(NOTIF_ID, buildNotification(body))
                delay(2_000L)
            }
        }
    }

    private fun stopTunnelAndFinish(reason: String) {
        runCatching {
            (application as NullKeyApp).engine.quickShareStop(reason)
        }
        monitorJob?.cancel()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.share_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = Intent(this, QuickShareTunnelService::class.java).apply {
            action = ACTION_STOP_AND_WIPE
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_nullkey_logo)
            .setContentTitle(getString(R.string.share_notif_title))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(openPi)
            .addAction(0, "Stop & Wipe", stopPi)
            .build()
    }

    private fun formatDuration(secs: Long): String {
        val h = secs / 3600L
        val m = (secs % 3600L) / 60L
        val s = secs % 60L
        return if (h > 0L) "%d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
    }

    companion object {
        private const val CHANNEL_ID = "nullkey_quick_share_tunnel"
        private const val NOTIF_ID = 4201
        private const val ACTION_STOP_AND_WIPE = "com.nullkey.vault.action.STOP_QUICK_SHARE"

        fun start(context: Context) {
            val intent = Intent(context, QuickShareTunnelService::class.java)
            runCatching { ContextCompat.startForegroundService(context, intent) }
        }

        fun stop(context: Context) {
            val intent = Intent(context, QuickShareTunnelService::class.java).apply {
                action = ACTION_STOP_AND_WIPE
            }
            runCatching { context.startService(intent) }
        }
    }
}
