package com.nullkey.vault.ui.components

import android.view.View
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import com.nullkey.vault.security.FlagSecureHelper
import com.nullkey.vault.ui.theme.EmeraldFilled
import com.nullkey.vault.ui.theme.StatusAmber
import com.nullkey.vault.ui.theme.StatusCoral
import kotlinx.coroutines.delay

enum class MainTab(val label: String, val icon: ImageVector) {
    VAULT("Vault", Icons.Rounded.Lock),
    TOTP("TOTP", Icons.Rounded.Key),
    SECURITY("Security", Icons.Rounded.Security),
    SETTINGS("Settings", Icons.Rounded.Settings),
}

/**
 * Dialog wrapper that enforces `FLAG_SECURE` directly on the popup `Window`
 * (Activity-level `FLAG_SECURE` alone does NOT shield Android Dialog/BottomSheet windows!).
 */
@Composable
fun SecureModalDialog(
    captureProtection: Boolean,
    onDismissRequest: () -> Unit,
    content: @Composable () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismissRequest,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        val windowProvider = LocalView.current.parent as? DialogWindowProvider
        DisposableEffect(windowProvider, captureProtection) {
            FlagSecureHelper.applyToWindow(windowProvider?.window, captureProtection)
            onDispose { }
        }
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            tonalElevation = 6.dp,
        ) {
            content()
        }
    }
}

/**
 * Floating 4-tab Pixel pill bottom bar for compact phones.
 */
@Composable
fun FloatingPillBottomBar(
    selected: MainTab,
    onSelect: (MainTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier
            .padding(horizontal = 16.dp, vertical = 12.dp)
            .fillMaxWidth(),
        shape = RoundedCornerShape(32.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        tonalElevation = 6.dp,
        shadowElevation = 6.dp,
    ) {
        Row(
            modifier = Modifier
                .padding(horizontal = 8.dp, vertical = 8.dp)
                .fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            MainTab.entries.forEach { tab ->
                val isSelected = tab == selected
                Surface(
                    onClick = { onSelect(tab) },
                    shape = RoundedCornerShape(24.dp),
                    color = if (isSelected) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerHigh
                    },
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(
                            imageVector = tab.icon,
                            contentDescription = tab.label,
                            tint = if (isSelected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = tab.label,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                            color = if (isSelected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    }
                }
            }
        }
    }
}

/**
 * Navigation rail for medium/expanded foldable & tablet screens (`WindowSizeClass` adaptive).
 */
@Composable
fun AdaptiveNavRail(
    selected: MainTab,
    onSelect: (MainTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    NavigationRail(
        modifier = modifier,
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Spacer(modifier = Modifier.height(16.dp))
        MainTab.entries.forEach { tab ->
            NavigationRailItem(
                selected = tab == selected,
                onClick = { onSelect(tab) },
                icon = { Icon(tab.icon, contentDescription = tab.label) },
                label = { Text(tab.label) },
            )
        }
    }
}

/**
 * Circular TOTP countdown ring shifting Emerald → Amber → Coral in final 5 seconds.
 * Explicitly sets `ACCESSIBILITY_LIVE_REGION_NONE` so TalkBack is NEVER spammed every second!
 */
@Composable
fun TotpCountdownRing(
    remainingSeconds: Long,
    periodSeconds: Long,
    size: Dp = 44.dp,
    modifier: Modifier = Modifier,
) {
    val safePeriod = periodSeconds.coerceAtLeast(1L).toFloat()
    val progress by animateFloatAsState(
        targetValue = (remainingSeconds.toFloat() / safePeriod).coerceIn(0f, 1f),
        label = "totp_arc",
    )
    val color = when {
        remainingSeconds <= 5L -> StatusCoral
        remainingSeconds <= 10L -> StatusAmber
        else -> EmeraldFilled
    }
    val trackColor = MaterialTheme.colorScheme.surfaceContainerHighest
    val view = LocalView.current
    DisposableEffect(view) {
        view.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_NONE
        onDispose { }
    }

    Box(
        modifier = modifier
            .size(size)
            .semantics {
                liveRegion = LiveRegionMode.Polite
                contentDescription = "$remainingSeconds seconds remaining"
            },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(size)) {
            val stroke = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round)
            drawArc(
                color = trackColor,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                style = stroke,
            )
            drawArc(
                color = color,
                startAngle = -90f,
                sweepAngle = progress * 360f,
                useCenter = false,
                style = stroke,
            )
        }
        Text(
            text = remainingSeconds.toString(),
            style = MaterialTheme.typography.labelMedium,
            fontFamily = FontFamily.Monospace,
            color = color,
        )
    }
}

/**
 * Expressive 0-100 Vault Health arc gauge.
 */
@Composable
fun ExpressiveHealthGauge(
    score: Int,
    modifier: Modifier = Modifier,
) {
    val clamped = score.coerceIn(0, 100)
    val sweep by animateFloatAsState(targetValue = clamped / 100f * 270f, label = "health_arc")
    val color = when {
        clamped >= 80 -> EmeraldFilled
        clamped >= 50 -> StatusAmber
        else -> StatusCoral
    }
    val track = MaterialTheme.colorScheme.surfaceContainerHighest

    Box(modifier = modifier.size(168.dp), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(168.dp)) {
            val stroke = Stroke(width = 14.dp.toPx(), cap = StrokeCap.Round)
            drawArc(track, startAngle = 135f, sweepAngle = 270f, useCenter = false, style = stroke)
            drawArc(color, startAngle = 135f, sweepAngle = sweep, useCenter = false, style = stroke)
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$clamped",
                style = MaterialTheme.typography.displayMedium,
                fontWeight = FontWeight.Bold,
                color = color,
            )
            Text(
                text = "/ 100",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/**
 * Masked secret field that auto-re-masks after 30 seconds and never speaks plaintext to TalkBack
 * when masked. Secrets are passed as `ByteArray` and copied without creating persistent logs.
 */
@Composable
fun SecretRevealRow(
    label: String,
    secretBytes: ByteArray,
    onCopy: (String, ByteArray) -> Unit,
    modifier: Modifier = Modifier,
) {
    var revealed by remember(secretBytes) { mutableStateOf(false) }

    LaunchedEffect(revealed) {
        if (revealed) {
            delay(30_000L)
            revealed = false
        }
    }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Row(
            modifier = Modifier
                .padding(horizontal = 16.dp, vertical = 12.dp)
                .fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = if (revealed) secretBytes.decodeToString() else "••••••••••••",
                    style = MaterialTheme.typography.bodyLarge,
                    fontFamily = FontFamily.Monospace,
                    modifier = if (!revealed) {
                        Modifier.semantics { password() }
                    } else {
                        Modifier
                    },
                )
            }
            IconButton(onClick = { revealed = !revealed }) {
                Icon(
                    imageVector = if (revealed) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (revealed) "Hide $label" else "Reveal $label",
                )
            }
            Spacer(modifier = Modifier.width(4.dp))
            IconButton(
                modifier = Modifier
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primaryContainer),
                onClick = { onCopy(label, secretBytes.copyOf()) },
            ) {
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "Copy $label",
                    tint = MaterialTheme.colorScheme.primary,
                )
            }
        }
    }
}
