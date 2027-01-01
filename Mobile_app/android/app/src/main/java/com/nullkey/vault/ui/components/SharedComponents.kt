package com.nullkey.vault.ui.components

import android.view.View
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Remove
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.nullkey.vault.AppContainer
import com.nullkey.vault.security.FlagSecureHelper
import com.nullkey.vault.ui.theme.EmeraldFilled
import com.nullkey.vault.ui.theme.StatusAmber
import com.nullkey.vault.ui.theme.StatusCoral
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

val NkButtonHeight: Dp = 48.dp
val NkButtonHeightCompact: Dp = 40.dp
val NkButtonShape = RoundedCornerShape(16.dp)

/**
 * Strips UniFFI's generated `msg=` prefix so errors read cleanly in snackbars & dialogs.
 */
fun Throwable.cleanUserMessage(fallback: String = "Something went wrong."): String {
    val raw = message?.trim().orEmpty()
    if (raw.isEmpty()) return fallback
    return raw.removePrefix("msg=").trim().ifEmpty { fallback }
}

/**
 * Uniform primary CTA button (`48.dp`, `16.dp` radius, single-line ellipsis).
 */
@Composable
fun NkPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    compact: Boolean = false,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = NkButtonShape,
        modifier = modifier.height(if (compact) NkButtonHeightCompact else NkButtonHeight),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(8.dp))
        }
        Text(text, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/**
 * Uniform outlined secondary button (`48.dp`, `16.dp` radius, single-line ellipsis).
 */
@Composable
fun NkOutlinedButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    compact: Boolean = false,
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = NkButtonShape,
        modifier = modifier.height(if (compact) NkButtonHeightCompact else NkButtonHeight),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(8.dp))
        }
        Text(text, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

enum class MainTab(val label: String, val icon: ImageVector) {
    VAULT("Vault", Icons.Rounded.Inventory2),
    TOTP("TOTP", Icons.Rounded.Key),
    SECURITY("Security", Icons.Rounded.Security),
    SETTINGS("Settings", Icons.Rounded.Settings),
}

/**
 * Scrolls focused inputs cleanly above the soft keyboard under edge-to-edge (`#3`).
 */
fun Modifier.bringIntoViewOnFocus(): Modifier = composed {
    val requester = remember { BringIntoViewRequester() }
    val scope = rememberCoroutineScope()
    this
        .bringIntoViewRequester(requester)
        .onFocusChanged { state ->
            if (state.isFocused) {
                scope.launch {
                    delay(220L)
                    runCatching { requester.bringIntoView() }
                }
            }
        }
}

/**
 * Dialog wrapper enforcing `FLAG_SECURE` directly on the popup `Window` + IME padding (`#3`).
 */
@Composable
fun SecureModalDialog(
    captureProtection: Boolean,
    onDismissRequest: () -> Unit,
    content: @Composable () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismissRequest,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        val windowProvider = LocalView.current.parent as? DialogWindowProvider
        DisposableEffect(windowProvider, captureProtection) {
            FlagSecureHelper.applyToWindow(windowProvider?.window, captureProtection)
            onDispose { }
        }
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .padding(horizontal = 20.dp, vertical = 16.dp),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            tonalElevation = 6.dp,
        ) {
            content()
        }
    }
}

/**
 * Non-overlapping, accessible Pixel M3 Expressive switch row (`#1`).
 * Whole row is the single TalkBack focus node (`Role.Switch`); inner `Switch` uses `null`.
 */
@Composable
fun PreferenceSwitchRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    iconTint: Color = MaterialTheme.colorScheme.primary,
    iconContainerColor: Color = MaterialTheme.colorScheme.primaryContainer,
    enabled: Boolean = true,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(iconContainerColor),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(20.dp),
                )
            }
            Spacer(modifier = Modifier.width(14.dp))
        }
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 16.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurface.copy(alpha = 0.5f)
                },
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Switch(
            checked = checked,
            onCheckedChange = null,
            enabled = enabled,
        )
    }
}

/**
 * Grouped Pixel M3 Expressive tonal settings card (`#2`).
 */
@Composable
fun SettingsSection(
    title: String,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 12.dp, top = 4.dp),
        )
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.fillMaxWidth(), content = content)
        }
    }
}

/**
 * Rich Settings navigation row with circular icon badge, subtitle, optional status pill & chevron (`#2`).
 */
@Composable
fun SettingsNavRow(
    icon: ImageVector,
    title: String,
    subtitle: String? = null,
    badge: String? = null,
    badgeContainerColor: Color = MaterialTheme.colorScheme.primaryContainer,
    badgeContentColor: Color = MaterialTheme.colorScheme.onPrimaryContainer,
    iconTint: Color = MaterialTheme.colorScheme.primary,
    iconContainerColor: Color = MaterialTheme.colorScheme.primaryContainer,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(iconContainerColor),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = iconTint,
                modifier = Modifier.size(20.dp),
            )
        }
        Spacer(modifier = Modifier.width(14.dp))
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 10.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (!badge.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = badgeContainerColor,
                modifier = Modifier.padding(end = 6.dp),
            ) {
                Text(
                    text = badge,
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = badgeContentColor,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                )
            }
        }
        Icon(
            imageVector = Icons.Rounded.ChevronRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
fun SettingsDivider(startInset: Dp = 70.dp) {
    HorizontalDivider(
        modifier = Modifier.padding(start = startInset, end = 16.dp),
        thickness = 0.5.dp,
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.65f),
    )
}

/**
 * Reusable password field with eye reveal toggle, 10-second auto-hide, instant hide on
 * pause/background, keyboard learning disabled, and focus scroll-into-view (`#9` + `#3`).
 */
@Composable
fun SecurePasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    autoHideMillis: Long = 10_000L,
    isError: Boolean = false,
    supportingText: @Composable (() -> Unit)? = null,
    imeAction: ImeAction = ImeAction.Done,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    enabled: Boolean = true,
) {
    var visible by remember { mutableStateOf(false) }
    val lifecycleOwner = LocalLifecycleOwner.current

    LaunchedEffect(visible) {
        if (visible && autoHideMillis > 0L) {
            delay(autoHideMillis)
            visible = false
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) {
                visible = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        enabled = enabled,
        isError = isError,
        supportingText = supportingText,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Password,
            autoCorrectEnabled = false,
            imeAction = imeAction,
        ),
        keyboardActions = keyboardActions,
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(
                    imageVector = if (visible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (visible) "Hide password" else "Show password",
                )
            }
        },
        modifier = modifier
            .fillMaxWidth()
            .bringIntoViewOnFocus()
            .semantics { if (!visible) password() },
    )
}

private enum class GenPreset(
    val label: String,
    val length: Int,
    val upper: Boolean,
    val lower: Boolean,
    val digits: Boolean,
    val special: Boolean,
) {
    NUMBERS("Numbers", 8, false, false, true, false),
    LETTERS("Letters", 16, true, true, false, false),
    SYMBOLS("Symbols", 14, false, false, false, true),
    MIX("Mix", 20, true, true, true, true),
    ULTRA("Ultra-Hard", 32, true, true, true, true),
}

/**
 * Customizable Password Generator dialog shared by Vault Add/Edit and Quick Generator (`#5`).
 */
@Composable
fun PasswordGeneratorSheet(
    container: AppContainer,
    captureProtection: Boolean,
    initialLength: Int = 20,
    onUsePassword: (ByteArray) -> Unit,
    onDismiss: () -> Unit,
) {
    var length by remember { mutableIntStateOf(initialLength.coerceIn(4, 128)) }
    var upper by remember { mutableStateOf(true) }
    var lower by remember { mutableStateOf(true) }
    var digits by remember { mutableStateOf(true) }
    var special by remember { mutableStateOf(true) }
    var excludeAmbiguous by remember { mutableStateOf(false) }
    var activePreset by remember { mutableStateOf<GenPreset?>(GenPreset.MIX) }
    var hintMsg by remember { mutableStateOf<String?>(null) }

    var generated by remember {
        mutableStateOf(
            runCatching {
                container.engine.generatePasswordCustom(
                    length.toUInt(),
                    upper,
                    lower,
                    digits,
                    special,
                    excludeAmbiguous,
                )
            }.getOrDefault(ByteArray(0)),
        )
    }

    fun regenerate(
        len: Int = length,
        u: Boolean = upper,
        l: Boolean = lower,
        d: Boolean = digits,
        s: Boolean = special,
        excl: Boolean = excludeAmbiguous,
    ) {
        if (!u && !l && !d && !s) {
            hintMsg = "At least one character type must remain enabled."
            return
        }
        hintMsg = null
        runCatching {
            container.engine.generatePasswordCustom(len.toUInt(), u, l, d, s, excl)
        }.onSuccess { next ->
            generated.fill(0)
            generated = next
        }.onFailure {
            hintMsg = it.message ?: "Failed generating password."
        }
    }

    DisposableEffect(Unit) {
        onDispose { generated.fill(0) }
    }

    val previewText = remember(generated) { generated.decodeToString() }
    val strength = remember(generated) {
        if (generated.isEmpty()) null else runCatching { container.engine.scorePassword(generated.copyOf()) }.getOrNull()
    }
    val digitColor = MaterialTheme.colorScheme.primary
    val symbolColor = StatusAmber
    val letterColor = MaterialTheme.colorScheme.onSurface
    val coloredPreview = remember(previewText, digitColor, symbolColor, letterColor) {
        buildAnnotatedString {
            previewText.forEach { ch ->
                val c = when {
                    ch.isDigit() -> digitColor
                    !ch.isLetter() -> symbolColor
                    else -> letterColor
                }
                withStyle(SpanStyle(color = c)) { append(ch) }
            }
        }
    }

    SecureModalDialog(
        captureProtection = captureProtection,
        onDismissRequest = {
            generated.fill(0)
            onDismiss()
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Password Generator", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)

            Surface(
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = coloredPreview,
                        style = MaterialTheme.typography.titleMedium,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                    )
                    strength?.let { st ->
                        val frac = (st.score.toFloat() / 100f).coerceIn(0f, 1f)
                        val barColor = when {
                            st.score >= 80u -> EmeraldFilled
                            st.score >= 50u -> StatusAmber
                            else -> StatusCoral
                        }
                        LinearProgressIndicator(
                            progress = { frac },
                            color = barColor,
                            trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Text(
                            text = "${st.label} (${st.score}/100) · ${"%.0f".format(st.entropyBits)} bits",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (length < 12) {
                        Text(
                            text = "Short (< 12 chars): recommended only for PINs or temporary codes.",
                            style = MaterialTheme.typography.labelSmall,
                            color = StatusAmber,
                        )
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                GenPreset.entries.forEach { preset ->
                    FilterChip(
                        selected = activePreset == preset,
                        onClick = {
                            activePreset = preset
                            length = preset.length
                            upper = preset.upper
                            lower = preset.lower
                            digits = preset.digits
                            special = preset.special
                            regenerate(preset.length, preset.upper, preset.lower, preset.digits, preset.special, excludeAmbiguous)
                        },
                        label = { Text(preset.label) },
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text("Length: $length", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = {
                            val next = (length - 1).coerceAtLeast(4)
                            length = next
                            activePreset = null
                            regenerate(len = next)
                        },
                    ) { Icon(Icons.Rounded.Remove, contentDescription = "Decrease length") }
                    IconButton(
                        onClick = {
                            val next = (length + 1).coerceAtMost(128)
                            length = next
                            activePreset = null
                            regenerate(len = next)
                        },
                    ) { Icon(Icons.Rounded.Add, contentDescription = "Increase length") }
                }
            }
            Slider(
                value = length.coerceIn(4, 64).toFloat(),
                onValueChange = { v ->
                    val next = v.toInt().coerceIn(4, 64)
                    if (next != length) {
                        length = next
                        activePreset = null
                        regenerate(len = next)
                    }
                },
                valueRange = 4f..64f,
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                FilterChip(
                    selected = upper,
                    onClick = {
                        val next = !upper
                        if (next || lower || digits || special) {
                            upper = next; activePreset = null; regenerate(u = next)
                        } else {
                            hintMsg = "Keep at least one character type enabled."
                        }
                    },
                    label = { Text("A–Z") },
                )
                FilterChip(
                    selected = lower,
                    onClick = {
                        val next = !lower
                        if (upper || next || digits || special) {
                            lower = next; activePreset = null; regenerate(l = next)
                        } else {
                            hintMsg = "Keep at least one character type enabled."
                        }
                    },
                    label = { Text("a–z") },
                )
                FilterChip(
                    selected = digits,
                    onClick = {
                        val next = !digits
                        if (upper || lower || next || special) {
                            digits = next; activePreset = null; regenerate(d = next)
                        } else {
                            hintMsg = "Keep at least one character type enabled."
                        }
                    },
                    label = { Text("0–9") },
                )
                FilterChip(
                    selected = special,
                    onClick = {
                        val next = !special
                        if (upper || lower || digits || next) {
                            special = next; activePreset = null; regenerate(s = next)
                        } else {
                            hintMsg = "Keep at least one character type enabled."
                        }
                    },
                    label = { Text("!@#") },
                )
            }

            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                PreferenceSwitchRow(
                    title = "Exclude ambiguous",
                    subtitle = "Skips O, 0, I, l, 1, |",
                    checked = excludeAmbiguous,
                    onCheckedChange = {
                        excludeAmbiguous = it
                        regenerate(excl = it)
                    },
                )
            }

            hintMsg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { regenerate() },
                    shape = NkButtonShape,
                    modifier = Modifier.weight(1f).height(NkButtonHeight),
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("New", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Button(
                    onClick = {
                        val copy = generated.copyOf()
                        generated.fill(0)
                        onUsePassword(copy)
                    },
                    enabled = generated.isNotEmpty(),
                    shape = NkButtonShape,
                    modifier = Modifier.weight(1f).height(NkButtonHeight),
                ) { Text("Use Password", maxLines = 1, overflow = TextOverflow.Ellipsis) }
            }
            TextButton(
                onClick = {
                    generated.fill(0)
                    onDismiss()
                },
                modifier = Modifier.align(Alignment.End),
            ) { Text("Cancel") }
        }
    }
}

/**
 * Tier 1 sensitive-action auth modal: Biometric-first (Class 3 StrongBox/TEE) with instant
 * Master Password fallback (`SecurePasswordField`). Never used for Tier 3 critical actions (`#8`).
 */
@Composable
fun SensitiveActionAuthSheet(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    title: String,
    description: String,
    confirmLabel: String,
    onAuthenticated: (passwordBytes: ByteArray, usedBiometric: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    var pw by remember { mutableStateOf("") }
    var err by remember { mutableStateOf<String?>(null) }

    val bioReady = remember(epoch) {
        container.biometricKeystore.hasReauthAlias() &&
            runCatching { container.engine.hasInAppBioReauth(epoch) }.getOrDefault(false) &&
            BiometricManager.from(context)
                .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }
    val usedStrongBox = remember { container.biometricKeystore.reauthUsedStrongBox() }

    fun launchBiometric() {
        val activity = context as? FragmentActivity ?: run {
            err = "Biometric prompt unavailable here — use Master Password."
            return
        }
        val cipher = container.biometricKeystore.prepareReauthUnlockCipher()
        if (cipher == null) {
            err = "Biometric key invalidated (new fingerprint added). Use Master Password and re-enroll in Settings."
            return
        }
        val guard = container.acquireSuppressAutoLock()
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(context),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    guard.close()
                    val authedCipher = result.cryptoObject?.cipher ?: return
                    val secret = container.biometricKeystore.finishReauthUnlock(authedCipher) ?: run {
                        err = "Failed decrypting biometric action key."
                        return
                    }
                    try {
                        val ok = container.engine.grantInAppBioPermit(epoch, secret.copyOf())
                        if (ok) {
                            onAuthenticated(ByteArray(0), true)
                        } else {
                            err = "Biometric verification rejected — use Master Password."
                        }
                    } catch (t: Throwable) {
                        err = t.message ?: "Biometric check failed."
                    } finally {
                        secret.fill(0)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    guard.close()
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                        errorCode != BiometricPrompt.ERROR_CANCELED
                    ) {
                        err = errString.toString()
                    }
                }

                override fun onAuthenticationFailed() {
                    err = "Biometric not recognized."
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(if (usedStrongBox) "Verify with Class 3 StrongBox" else "Verify with Class 3 Biometrics")
            .setNegativeButtonText("Use Password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    SecureModalDialog(captureProtection = captureProtection, onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

            if (bioReady) {
                Button(
                    onClick = { launchBiometric() },
                    shape = NkButtonShape,
                    modifier = Modifier.fillMaxWidth().height(NkButtonHeight),
                ) {
                    Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        if (usedStrongBox) "Verify with Biometrics (StrongBox)" else "Verify with Biometrics",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text(
                    "Or enter your Master Password:",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            SecurePasswordField(
                value = pw,
                onValueChange = { pw = it; err = null },
                label = "Master Password",
                imeAction = ImeAction.Done,
                keyboardActions = KeyboardActions(
                    onDone = {
                        if (pw.isNotEmpty()) {
                            val bytes = pw.encodeToByteArray()
                            pw = ""
                            onAuthenticated(bytes, false)
                        }
                    },
                ),
            )
            err?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                NkOutlinedButton(text = "Cancel", onClick = onDismiss, modifier = Modifier.weight(1f))
                NkPrimaryButton(
                    text = confirmLabel,
                    enabled = pw.isNotEmpty(),
                    onClick = {
                        val bytes = pw.encodeToByteArray()
                        pw = ""
                        onAuthenticated(bytes, false)
                    },
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

/**
 * Floating 4-tab + instant Lock & Clear Clipboard Pixel pill bottom bar.
 * Uses equal `weight(1f)` slots so all 5 items never overlap even on compact 360dp phones.
 */
@Composable
fun FloatingPillBottomBar(
    selected: MainTab,
    onSelect: (MainTab) -> Unit,
    onLockNow: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier
            .padding(horizontal = 12.dp, vertical = 12.dp)
            .fillMaxWidth(),
        shape = RoundedCornerShape(32.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        tonalElevation = 6.dp,
        shadowElevation = 6.dp,
    ) {
        Row(
            modifier = Modifier
                .padding(horizontal = 6.dp, vertical = 6.dp)
                .fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            MainTab.entries.forEach { tab ->
                val isSelected = tab == selected
                Surface(
                    onClick = { onSelect(tab) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(24.dp),
                    color = if (isSelected) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        Color.Transparent
                    },
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 2.dp, vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(
                            imageVector = tab.icon,
                            contentDescription = tab.label,
                            modifier = Modifier.size(22.dp),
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
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            color = if (isSelected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    }
                }
            }
            Box(
                modifier = Modifier
                    .width(1.dp)
                    .height(28.dp)
                    .background(MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)),
            )
            Surface(
                onClick = onLockNow,
                modifier = Modifier
                    .weight(1f)
                    .semantics { contentDescription = "Lock Vault Now and Clear Clipboard" },
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.45f),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 2.dp, vertical = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Lock,
                        contentDescription = null,
                        modifier = Modifier.size(22.dp),
                        tint = MaterialTheme.colorScheme.error,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "Lock",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.error,
                    )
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
    onLockNow: () -> Unit,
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
        Spacer(modifier = Modifier.weight(1f))
        HorizontalDivider(
            modifier = Modifier
                .padding(horizontal = 12.dp, vertical = 8.dp)
                .width(36.dp),
            thickness = 0.5.dp,
            color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
        )
        NavigationRailItem(
            selected = false,
            onClick = onLockNow,
            icon = {
                Icon(
                    Icons.Rounded.Lock,
                    contentDescription = "Lock Vault Now and Clear Clipboard",
                    tint = MaterialTheme.colorScheme.error,
                )
            },
            label = {
                Text(
                    "Lock",
                    color = MaterialTheme.colorScheme.error,
                    fontWeight = FontWeight.SemiBold,
                )
            },
        )
        Spacer(modifier = Modifier.height(12.dp))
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
