package com.nullkey.vault.ui.screens

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbManager
import android.nfc.NfcAdapter
import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.fido.Fido2Transport
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.cleanUserMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.Fido2SlotSummaryView
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * `Phase 6E` USB-C & NFC FIDO2 Hardware Key (`CTAP2 hmac-secret`) Enrollment & Management Screen.
 */
@Composable
fun HardwareUnlockScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val activity = context as? Activity
    val scope = rememberCoroutineScope()
    val usbManager = remember { context.getSystemService(Context.USB_SERVICE) as UsbManager }
    val nfcEnabled = remember { activity != null && Fido2Transport.isNfcAvailable(activity) }

    var slots by remember { mutableStateOf<List<Fido2SlotSummaryView>>(emptyList()) }
    var label by remember { mutableStateOf("YubiKey 5") }
    var masterPw by remember { mutableStateOf("") }
    var bypassTotp by remember { mutableStateOf(false) }
    var waitingMode by remember { mutableStateOf<String?>(null) }
    var revokeTarget by remember { mutableStateOf<Fido2SlotSummaryView?>(null) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    fun reload() {
        runCatching { container.engine.fido2ListSlots(epoch) }
            .onSuccess { slots = it }
            .onFailure { statusMsg = it.cleanUserMessage("Could not load hardware keys."); isError = true }
    }

    LaunchedEffect(epoch) { reload() }

    fun enrollOverTransceiver(sendCtap: (ByteArray) -> ByteArray) {
        val pwBytes = masterPw.encodeToByteArray()
        val keyLabel = label.trim().ifBlank { "Security Key" }
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    val cdHash = MessageDigest.getInstance("SHA-256")
                        .digest("nullkey-fido2-enroll-v1".encodeToByteArray())
                    val mcCmd = container.engine.fido2BuildMakeCredentialCmd(keyLabel, cdHash)
                    val mcResp = sendCtap(mcCmd)
                    val credId = Fido2Transport.parseCredentialIdFromMakeCredential(mcResp)

                    val kaCmd = container.engine.fido2BuildGetKeyAgreementCmd()
                    val kaResp = sendCtap(kaCmd)
                    val (kx, ky) = Fido2Transport.parseKeyAgreementXY(kaResp)

                    val salt = ByteArray(32).also { SecureRandom().nextBytes(it) }
                    val assertReq = container.engine.fido2BuildGetAssertionCmd(credId, salt, kx, ky)
                    val assertResp = sendCtap(assertReq.ctap2Command)
                    val encHmac = Fido2Transport.parseHmacSecretFromAssertion(assertResp)
                    val rawSecret = container.engine.fido2DecryptHmacSecret(assertReq.aesKey, encHmac)
                    try {
                        Result.success(
                            container.engine.fido2EnrollSlot(
                                epoch, pwBytes.copyOf(), keyLabel, credId, salt, rawSecret.copyOf(), bypassTotp,
                            ),
                        )
                    } finally {
                        rawSecret.fill(0)
                    }
                } catch (t: Throwable) {
                    Result.failure(t)
                } finally {
                    pwBytes.fill(0)
                }
            }
            waitingMode = null
            if (activity != null) {
                runCatching { NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity) }
            }
            res.onSuccess {
                masterPw = ""
                statusMsg = "Enrolled '$keyLabel' (CTAP2 hmac-secret). Survives password rotations!"
                isError = false
                reload()
            }.onFailure {
                statusMsg = it.cleanUserMessage("Hardware key enrollment failed.")
                isError = true
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            if (activity != null) {
                runCatching { NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity) }
            }
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Spacer(modifier = Modifier.width(4.dp))
            Text("Hardware Keys (FIDO2)", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        statusMsg?.let { msg ->
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = if (isError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(msg, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
            Spacer(modifier = Modifier.height(8.dp))
        }

        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Enroll USB-C or NFC Key", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    "Uses CTAP2 hmac-secret (pinUvAuthProtocol v2). Requires a FIDO2 key supporting hmac-secret (e.g., YubiKey 5, SoloKeys, Nitrokey).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Key Label") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                SecurePasswordField(
                    value = masterPw,
                    onValueChange = { masterPw = it },
                    label = "Master Password (required to enroll)",
                    imeAction = ImeAction.Done,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = bypassTotp, onCheckedChange = { bypassTotp = it })
                    Text("Allow this key to satisfy 2FA Step-2", style = MaterialTheme.typography.bodySmall)
                }
                if (waitingMode != null) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.primaryContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(waitingMode!!, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NkPrimaryButton(
                        text = "Tap NFC",
                        icon = Icons.Rounded.Nfc,
                        enabled = nfcEnabled && masterPw.isNotEmpty() && waitingMode == null && activity != null,
                        onClick = {
                            val act = activity ?: return@NkPrimaryButton
                            val adapter = NfcAdapter.getDefaultAdapter(act) ?: return@NkPrimaryButton
                            waitingMode = "Hold your NFC security key steady on the back of your phone…"
                            adapter.enableReaderMode(
                                act,
                                { tag -> enrollOverTransceiver { cmd -> Fido2Transport.transceiveNfc(tag, cmd) } },
                                NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                                null,
                            )
                        },
                        modifier = Modifier.weight(1f),
                    )
                    NkOutlinedButton(
                        text = "USB-C Key",
                        icon = Icons.Rounded.Usb,
                        enabled = masterPw.isNotEmpty() && waitingMode == null,
                        onClick = {
                            val dev = Fido2Transport.findFidoUsbDevices(usbManager).firstOrNull()
                            if (dev == null) {
                                statusMsg = "No USB-C FIDO2 HID security key detected."
                                isError = true
                                return@NkOutlinedButton
                            }
                            if (!usbManager.hasPermission(dev)) {
                                val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_IMMUTABLE else 0
                                usbManager.requestPermission(
                                    dev,
                                    PendingIntent.getBroadcast(context, 4401, Intent("com.nullkey.USB_FIDO"), flags),
                                )
                                statusMsg = "Approve USB permission prompt, then tap USB-C Key again."
                                isError = false
                                return@NkOutlinedButton
                            }
                            waitingMode = "Touch your USB-C security key when it blinks…"
                            enrollOverTransceiver { cmd -> Fido2Transport.transceiveUsb(usbManager, dev, cmd) }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))
        Text("Enrolled Keys (${slots.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Spacer(modifier = Modifier.height(6.dp))

        LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(slots, key = { it.id }) { s ->
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Rounded.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(s.label, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            Text(
                                if (s.bypassTotp) "Satisfies 2FA Step-2 · Active" else "Requires 2FA if enabled · Active",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        IconButton(onClick = { revokeTarget = s }) {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = "Revoke", tint = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }

    revokeTarget?.let { target ->
        var confirmPw by remember { mutableStateOf("") }
        SecureModalDialog(captureProtection = captureProtection, onDismissRequest = { revokeTarget = null }) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Revoke '${target.label}'?", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                SecurePasswordField(value = confirmPw, onValueChange = { confirmPw = it }, label = "Master Password", imeAction = ImeAction.Done)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NkOutlinedButton(text = "Cancel", onClick = { revokeTarget = null }, modifier = Modifier.weight(1f))
                    NkPrimaryButton(
                        text = "Revoke",
                        enabled = confirmPw.isNotEmpty(),
                        onClick = {
                            val bytes = confirmPw.encodeToByteArray()
                            val res = runCatching { container.engine.fido2RevokeSlot(epoch, bytes.copyOf(), target.id) }
                            bytes.fill(0)
                            revokeTarget = null
                            res.onSuccess { reload(); statusMsg = "Hardware key revoked."; isError = false }
                                .onFailure { statusMsg = it.cleanUserMessage("Revoke failed."); isError = true }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}
