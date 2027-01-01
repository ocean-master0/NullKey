package com.nullkey.vault.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.theme.EmeraldFilled
import kotlinx.coroutines.delay

/**
 * Dual-Mode entry hub for Global Secure Share:
 * - **Mode A — Quick Global Link:** Phone-hosted pure-Rust QUIC tunnel (`trycloudflare.com`, max 6h).
 * - **Mode B — Self-Hosted Relay:** Always-on user-operated HTTPS `apm-share-relay` (max 24h).
 */
@Composable
fun ShareHubScreen(
    container: AppContainer,
    epoch: ULong,
    strictOfflineMode: Boolean,
    onOpenQuickShare: () -> Unit,
    onOpenSelfHosted: () -> Unit,
    onBack: () -> Unit,
) {
    var quickState by remember { mutableStateOf("idle") }

    LaunchedEffect(epoch) {
        while (true) {
            quickState = runCatching { container.engine.quickShareStatus().state }.getOrDefault("idle")
            delay(2_500L)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Spacer(modifier = Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Spacer(modifier = Modifier.width(4.dp))
            Text(
                text = "Global Secure Share",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )
        }

        Text(
            text = "Choose how to share selected items or custom secrets with end-to-end zero-knowledge encryption.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp),
        )

        if (strictOfflineMode) {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.errorContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = "Strict Offline Mode is ON. Disable it in Security Hub (requires Master Password) before creating global share links.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(14.dp),
                )
            }
        }

        ShareModeCard(
            icon = Icons.Rounded.Bolt,
            title = "Quick Global Link",
            badge = if (quickState == "live" || quickState == "connecting") "LIVE NOW" else "No Server · Max 6h",
            badgeBg = if (quickState == "live" || quickState == "connecting") {
                EmeraldFilled.copy(alpha = 0.22f)
            } else {
                MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)
            },
            badgeFg = if (quickState == "live" || quickState == "connecting") {
                EmeraldFilled
            } else {
                MaterialTheme.colorScheme.primary
            },
            description = "Instant trycloudflare.com link hosted right from your phone via pure-Rust QUIC. Includes inline QR code, Link + OTP share, custom expiry timers, and encrypted activity logs.",
            containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
            onClick = onOpenQuickShare,
        )

        ShareModeCard(
            icon = Icons.Rounded.Dns,
            title = "Self-Hosted Relay",
            badge = "Always-On · Max 24h",
            badgeBg = MaterialTheme.colorScheme.surfaceContainerHighest,
            badgeFg = MaterialTheme.colorScheme.onSurfaceVariant,
            description = "Uses your own HTTPS apm-share-relay server. Stays reachable even if your phone turns off or your Wi-Fi blocks UDP 7844.",
            containerColor = MaterialTheme.colorScheme.surfaceContainer,
            onClick = onOpenSelfHosted,
        )

        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Icon(
                    Icons.Rounded.Lock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = "Raw passwords.db, pepper.key, vault_keys, Shamir shares, biometric slots, and .nksafe keys are never exported. Selected data is encrypted on-device with HKDF-SHA256 + AES-256-GCM; the #fragment key never leaves your browser or phone.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Spacer(modifier = Modifier.height(24.dp))
    }
}

@Composable
private fun ShareModeCard(
    icon: ImageVector,
    title: String,
    badge: String,
    badgeBg: Color,
    badgeFg: Color,
    description: String,
    containerColor: Color,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(28.dp),
        color = containerColor,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.7f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(22.dp),
                    )
                }
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = badgeBg,
                    ) {
                        Text(
                            text = badge,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = badgeFg,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        )
                    }
                }
                Icon(
                    Icons.Rounded.ChevronRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
