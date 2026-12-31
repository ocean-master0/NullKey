package com.nullkey.vault

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.nullkey.vault.security.FlagSecureHelper
import com.nullkey.vault.ui.components.PasswordGeneratorSheet
import com.nullkey.vault.ui.theme.NullKeyTheme

/**
 * `SCR-18`: Stateless locked-safe Password Generator Quick Sheet (`noHistory="true"`,
 * `excludeFromRecents="true"`). Reuses [PasswordGeneratorSheet] (`#5`) and honors live
 * `captureProtection` (`#4`) + process-scoped [ClipboardShield].
 */
class GeneratorQuickActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val container = (application as NullKeyApp).container
        FlagSecureHelper.applyToActivity(this, container.settings.value.captureProtection)

        setContent {
            val settings by container.settings.collectAsState()
            LaunchedEffect(settings.captureProtection) {
                FlagSecureHelper.applyToActivity(this@GeneratorQuickActivity, settings.captureProtection)
            }
            NullKeyTheme(
                themeMode = settings.themeMode,
                oledDark = settings.oledDark,
                useDynamicColor = settings.useDynamicColor,
            ) {
                PasswordGeneratorSheet(
                    container = container,
                    captureProtection = settings.captureProtection,
                    initialLength = 24,
                    onUsePassword = { generatedBytes ->
                        container.clipboardShield.copySensitive(
                            "Generated password",
                            generatedBytes.copyOf(),
                            settings.clipboardClearSecs.toLong().coerceAtLeast(30L),
                        )
                        generatedBytes.fill(0)
                        finish()
                    },
                    onDismiss = { finish() },
                )
            }
        }
    }
}
