package com.nullkey.vault.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.ExpressiveHealthGauge
import com.nullkey.vault.ui.components.SecureModalDialog
import uniffi.apm_mobile_ffi.AuditListView
import uniffi.apm_mobile_ffi.NetworkActivityView
import uniffi.apm_mobile_ffi.PhishingReportView
import uniffi.apm_mobile_ffi.VaultHealthView

/**
 * `SCR-09` Security Hub (`Tab 3`):
 * - Expressive Health Gauge + 2x2 metric tiles (`Weak`, `Reused`, `Stale`, `Cards/Backups`).
 * - Offline Phishing / IDN homograph URL checker.
 * - Strict Offline Mode kill-switch (requires Master Password to disable!).
 * - Tamper-Evident Audit Log (`MAX_AUDIT_ROWS = 2_000`) + sealed alert acknowledgment.
 * - Metadata-only Network Transparency Log (`MAX_NET_LOG_ROWS = 1_000`, bucketed RX bytes).
 */
@Composable
fun SecurityHubScreen(
    container: AppContainer,
    epoch: ULong,
) {
    val settings by container.settings.collectAsState()
    var health by remember { mutableStateOf<VaultHealthView?>(null) }
    var audit by remember { mutableStateOf<AuditListView?>(null) }
    var netLogs by remember { mutableStateOf<List<NetworkActivityView>>(emptyList()) }
    var phishingUrl by remember { mutableStateOf("") }
    var phishingReport by remember { mutableStateOf<PhishingReportView?>(null) }
    var pwPromptPurpose by remember { mutableStateOf<String?>(null) }
    var statusMsg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        runCatching {
            health = container.engine.runHealthAudit(epoch)
            audit = container.engine.listAuditEvents(epoch, false, 30u)
            netLogs = container.engine.listNetworkActivity(epoch, 20u)
        }.onFailure { statusMsg = it.message }
    }

    LaunchedEffect(epoch) { reload() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(modifier = Modifier.height(12.dp))
        Text("Security Hub", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)

        health?.let { h ->
            Surface(shape = RoundedCornerShape(28.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    ExpressiveHealthGauge(score = h.score.toInt())
                    Spacer(modifier = Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        MetricTile("Weak", h.weakCount.toString(), Modifier.weight(1f))
                        MetricTile("Reused", h.reusedGroupsCount.toString(), Modifier.weight(1f))
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        MetricTile("Stale", h.staleCount.toString(), Modifier.weight(1f))
                        MetricTile("Exp. Cards / Low 2FA", "${h.expiringCardsCount}/${h.lowBackupPlatformsCount}", Modifier.weight(1f))
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.padding(16.dp).fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Strict Offline Mode", style = MaterialTheme.typography.titleMedium)
                    Text("Blocks HIBP and all non-LAN outbound calls in Rust.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(
                    checked = settings.strictOfflineMode,
                    onCheckedChange = { wantEnabled ->
                        if (wantEnabled) {
                            runCatching { container.engine.setStrictOfflineMode(epoch, true, null) }
                                .onSuccess { container.refreshSettings() }
                        } else {
                            pwPromptPurpose = "disable_offline"
                        }
                    },
                )
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Offline Phishing / IDN Checker", style = MaterialTheme.typography.titleMedium)
                OutlinedTextField(
                    value = phishingUrl,
                    onValueChange = { phishingUrl = it },
                    placeholder = { Text("https://example.com") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        runCatching { container.engine.checkUrlPhishing(phishingUrl) }
                            .onSuccess { phishingReport = it }
                            .onFailure { statusMsg = it.message }
                    },
                ) { Text("Analyze URL") }
                phishingReport?.let { r ->
                    Text(
                        text = "Risk: ${r.overallSeverity.uppercase()} · Host: ${r.normalizedHost}",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    r.findings.forEach { f ->
                        Text("• ${f.message}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        audit?.let { a ->
            Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Audit Log (${a.totalEvents})", style = MaterialTheme.typography.titleMedium)
                        if (a.unseenAlertCount > 0u) {
                            OutlinedButton(onClick = { pwPromptPurpose = "ack_audit" }) {
                                Text("Ack Alerts (${a.unseenAlertCount})")
                            }
                        }
                    }
                    if (a.tamperDetected) {
                        Text("TAMPER DETECTED at seq #${a.brokenAtSeq}!", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.Bold)
                    }
                    a.events.take(8).forEach { ev ->
                        Text("${ev.eventType} · ${ev.detail}", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Network Log (${netLogs.size})", style = MaterialTheme.typography.titleMedium)
                    OutlinedButton(onClick = { runCatching { container.engine.clearNetworkActivity(epoch); reload() } }) {
                        Text("Clear")
                    }
                }
                if (netLogs.isEmpty()) {
                    Text("No outbound calls logged.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    netLogs.take(10).forEach { n ->
                        Text(
                            "${if (n.blockedOffline) "[BLOCKED] " else ""}${n.feature} → ${n.host} (rx≤${n.bytesRxBucket}B)",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }

        statusMsg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        Spacer(modifier = Modifier.height(104.dp))
    }

    if (pwPromptPurpose != null) {
        var pw by remember { mutableStateOf("") }
        var err by remember { mutableStateOf<String?>(null) }
        SecureModalDialog(
            captureProtection = settings.captureProtection,
            onDismissRequest = { pwPromptPurpose = null },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Confirm Master Password", style = MaterialTheme.typography.titleLarge)
                OutlinedTextField(
                    value = pw,
                    onValueChange = { pw = it; err = null },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                err?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = { pwPromptPurpose = null }, modifier = Modifier.weight(1f)) { Text("Cancel") }
                    Button(
                        onClick = {
                            val bytes = pw.encodeToByteArray()
                            try {
                                when (pwPromptPurpose) {
                                    "disable_offline" -> container.engine.setStrictOfflineMode(epoch, false, bytes.copyOf())
                                    "ack_audit" -> container.engine.acknowledgeAuditAlerts(epoch, bytes.copyOf(), audit?.lastSeq ?: 0L)
                                }
                                container.refreshSettings()
                                reload()
                                pwPromptPurpose = null
                            } catch (t: Throwable) {
                                err = t.message ?: "Incorrect password"
                            } finally {
                                bytes.fill(0)
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text("Confirm") }
                }
            }
        }
    }
}

@Composable
private fun MetricTile(label: String, value: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
    ) {
        Column(modifier = Modifier.padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
