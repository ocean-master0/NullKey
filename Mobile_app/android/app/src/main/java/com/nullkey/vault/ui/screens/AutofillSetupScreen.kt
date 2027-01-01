package com.nullkey.vault.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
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
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.autofill.BrowserCertAllowlist
import com.nullkey.vault.ui.components.PreferenceSwitchRow
import com.nullkey.vault.ui.components.SensitiveActionAuthSheet
import com.nullkey.vault.ui.components.bringIntoViewOnFocus
import uniffi.apm_mobile_ffi.CustomTrustedBrowserView

/**
 * `SCR-16` Chrome 135+ Autofill Setup Guide:
 * - Uses `PreferenceSwitchRow` (`#1`), `bringIntoViewOnFocus` + `ImeAction` (`#3`),
 *   and Tier-1 `SensitiveActionAuthSheet` (`#8` biometric or Master Password!).
 */
@Composable
fun AutofillSetupScreen(
    container: AppContainer,
    epoch: ULong,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val focusManager = LocalFocusManager.current
    val settings by container.settings.collectAsState()
    val autofillMgr = remember(context) { context.getSystemService(AutofillManager::class.java) }
    val enabledSystem = remember(autofillMgr) { autofillMgr?.hasEnabledAutofillServices() == true }
    var imeInline by remember { mutableStateOf(BrowserCertAllowlist.isImeInlineEnabled(context)) }
    var exclusions by remember { mutableStateOf<List<String>>(emptyList()) }
    var newExclusion by remember { mutableStateOf("") }
    var customBrowsers by remember { mutableStateOf<List<CustomTrustedBrowserView>>(emptyList()) }
    var customPkg by remember { mutableStateOf("") }
    var customCert by remember { mutableStateOf("") }
    var showTrustAuth by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        runCatching {
            exclusions = container.engine.listAutofillExclusions(epoch)
            customBrowsers = container.engine.listCustomTrustedBrowsers(epoch)
        }.onFailure { msg = it.message }
    }

    LaunchedEffect(epoch) { reload() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Text("Autofill & Chrome 135+", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Step 1 — System Preferred Service", style = MaterialTheme.typography.titleMedium)
                Text(
                    if (enabledSystem) "Enabled ✓" else "Not yet selected as system autofill service.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
                Button(
                    onClick = {
                        val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                            data = Uri.parse("package:${context.packageName}")
                        }
                        runCatching { context.startActivity(intent) }
                            .onFailure { msg = "Open Android Settings → Passwords & Accounts → Autofill." }
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Set NullKey as Autofill Service") }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Step 2 — Chrome 135+ Dual-Config", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Open Chrome → Settings → Autofill services → choose \"Autofill using another service\" → restart Chrome. Without this step Chrome blocks third-party password managers.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            PreferenceSwitchRow(
                icon = Icons.Rounded.Keyboard,
                title = "Inline Keyboard Suggestions",
                subtitle = "Turn OFF for IME privacy (falls back to dropdown popup).",
                checked = imeInline,
                onCheckedChange = {
                    imeInline = it
                    BrowserCertAllowlist.setImeInlineEnabled(context, it)
                },
            )
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Autofill Exclusions (${exclusions.size})", style = MaterialTheme.typography.titleMedium)
                exclusions.forEach { ex ->
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(ex, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                        OutlinedButton(onClick = { runCatching { container.engine.setAutofillExclusion(epoch, ex, false); reload() } }) {
                            Text("Remove")
                        }
                    }
                }
                OutlinedTextField(
                    value = newExclusion,
                    onValueChange = { newExclusion = it },
                    label = { Text("pkg:com.example.bank or dom:bank.com") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { focusManager.clearFocus() }),
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
                Button(
                    onClick = {
                        runCatching { container.engine.setAutofillExclusion(epoch, newExclusion.trim(), true); newExclusion = ""; reload() }
                            .onFailure { msg = it.message }
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Add Exclusion") }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Trust Custom Browser (Cromite / IronFox)", style = MaterialTheme.typography.titleMedium)
                Text(
                    "9 release browsers are pre-verified from Google's privileged apps list. Add extra browsers only after verifying their APK SHA-256 signing cert.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                customBrowsers.forEach { b ->
                    Text("${b.packageName} (${b.certSha256.take(12)}…)", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                }
                OutlinedTextField(
                    value = customPkg,
                    onValueChange = { customPkg = it },
                    label = { Text("Package name (e.g. org.cromite.cromite)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                    keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
                OutlinedTextField(
                    value = customCert,
                    onValueChange = { customCert = it },
                    label = { Text("64-hex SHA-256 cert fingerprint") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { focusManager.clearFocus() }),
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
                Button(
                    onClick = {
                        if (customPkg.isBlank() || customCert.isBlank()) {
                            msg = "Enter package name and 64-hex cert fingerprint."
                        } else {
                            focusManager.clearFocus()
                            showTrustAuth = true
                        }
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                 shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),) { Text("Trust Custom Browser") }
            }
        }

        msg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
        Spacer(modifier = Modifier.height(120.dp))
    }

    if (showTrustAuth) {
        SensitiveActionAuthSheet(
            container = container,
            epoch = epoch,
            captureProtection = settings.captureProtection,
            title = "Trust Custom Browser",
            description = "Confirm trusting '${customPkg.trim()}' with fingerprint ${customCert.trim().take(12)}…",
            confirmLabel = "Trust",
            onDismiss = { showTrustAuth = false },
            onAuthenticated = { pwBytes, _ ->
                showTrustAuth = false
                try {
                    container.engine.addCustomTrustedBrowser(epoch, pwBytes.copyOf(), customPkg.trim(), customCert.trim())
                    customPkg = ""
                    customCert = ""
                    reload()
                    msg = "Custom browser trusted & audited."
                } catch (t: Throwable) {
                    msg = t.message
                } finally {
                    pwBytes.fill(0)
                }
            },
        )
    }
}
