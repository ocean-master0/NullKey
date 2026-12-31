package com.nullkey.vault.widget

import android.content.Context
import android.content.Intent
import androidx.compose.ui.unit.dp
import androidx.glance.Button
import androidx.glance.GlanceId
import androidx.glance.GlanceModifier
import androidx.glance.GlanceTheme
import androidx.glance.action.actionStartActivity
import androidx.glance.appwidget.GlanceAppWidget
import androidx.glance.appwidget.GlanceAppWidgetReceiver
import androidx.glance.appwidget.action.actionStartActivity
import androidx.glance.appwidget.provideContent
import androidx.glance.background
import androidx.glance.layout.Alignment
import androidx.glance.layout.Row
import androidx.glance.layout.Spacer
import androidx.glance.layout.fillMaxSize
import androidx.glance.layout.padding
import androidx.glance.layout.width
import com.nullkey.vault.GeneratorQuickActivity
import com.nullkey.vault.MainActivity

/**
 * Zero-secret Home Widget (`Phase 5D`):
 * Intentionally stores NO vault entries, NO usernames, and NO TOTP codes in `RemoteViews`
 * (launcher caches persist across LMK kills and Doze makes 30s TOTP stale!).
 * Provides only instant Search & Password Generator shortcuts.
 */
class NullKeyQuickWidget : GlanceAppWidget() {
    override suspend fun provideGlance(context: Context, id: GlanceId) {
        provideContent {
            GlanceTheme {
                Row(
                    modifier = GlanceModifier
                        .fillMaxSize()
                        .background(GlanceTheme.colors.surface)
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    val searchIntent = Intent(context, MainActivity::class.java).apply {
                        putExtra("nullkey_shortcut", "search")
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                    }
                    Button(
                        text = "Search",
                        onClick = actionStartActivity(searchIntent),
                    )
                    Spacer(modifier = GlanceModifier.width(8.dp))
                    Button(
                        text = "Generator",
                        onClick = actionStartActivity<GeneratorQuickActivity>(),
                    )
                }
            }
        }
    }
}

class NullKeyQuickWidgetReceiver : GlanceAppWidgetReceiver() {
    override val glanceAppWidget: GlanceAppWidget = NullKeyQuickWidget()
}
