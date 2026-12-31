package com.nullkey.vault.ui.theme

import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

// Signature NullKey Emerald palette:
// - Dark/filled accents use #10B981 (high contrast on dark surfaces).
// - Light-mode text/icons/primary strictly use #047857 (WCAG AA >= 5.4:1 contrast on #FFFFFF!).
val EmeraldFilled = Color(0xFF10B981)
val EmeraldLightPrimary = Color(0xFF047857)
val EmeraldDarkPrimary = Color(0xFF34D399)
val EmeraldContainerLight = Color(0xFFD1FAE5)
val EmeraldContainerDark = Color(0xFF064E3B)

val StatusAmber = Color(0xFFD97706)
val StatusCoral = Color(0xFFDC2626)
val StatusCoralDark = Color(0xFFF87171)

private val NullKeyLightScheme: ColorScheme = lightColorScheme(
    primary = EmeraldLightPrimary,
    onPrimary = Color.White,
    primaryContainer = EmeraldContainerLight,
    onPrimaryContainer = Color(0xFF022C22),
    secondary = Color(0xFF0F766E),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFCCFBF1),
    onSecondaryContainer = Color(0xFF134E4A),
    background = Color(0xFFF8FAF9),
    onBackground = Color(0xFF111816),
    surface = Color(0xFFF8FAF9),
    onSurface = Color(0xFF111816),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF1F5F3),
    surfaceContainer = Color(0xFFEBF0ED),
    surfaceContainerHigh = Color(0xFFE2E8E4),
    surfaceContainerHighest = Color(0xFFD8E0DB),
    error = StatusCoral,
    onError = Color.White,
)

private val NullKeyDarkScheme: ColorScheme = darkColorScheme(
    primary = EmeraldDarkPrimary,
    onPrimary = Color(0xFF022C22),
    primaryContainer = EmeraldContainerDark,
    onPrimaryContainer = Color(0xFFA7F3D0),
    secondary = Color(0xFF5EEAD4),
    onSecondary = Color(0xFF042F2E),
    secondaryContainer = Color(0xFF115E59),
    onSecondaryContainer = Color(0xFFCCFBF1),
    background = Color(0xFF0E1311),
    onBackground = Color(0xFFE6EFEA),
    surface = Color(0xFF0E1311),
    onSurface = Color(0xFFE6EFEA),
    surfaceContainerLowest = Color(0xFF090D0B),
    surfaceContainerLow = Color(0xFF141A18),
    surfaceContainer = Color(0xFF19201D),
    surfaceContainerHigh = Color(0xFF212926),
    surfaceContainerHighest = Color(0xFF2A3330),
    error = StatusCoralDark,
    onError = Color(0xFF450A0A),
)

private fun ColorScheme.asOledPureBlack(): ColorScheme = copy(
    background = Color.Black,
    surface = Color.Black,
    surfaceContainerLowest = Color.Black,
    surfaceContainerLow = Color(0xFF0A0D0C),
    surfaceContainer = Color(0xFF111514),
    surfaceContainerHigh = Color(0xFF181E1C),
    surfaceContainerHighest = Color(0xFF212826),
)

@Composable
fun isReducedMotionEnabled(): Boolean {
    val context = LocalContext.current
    return remember(context) {
        runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            ) == 0f
        }.getOrDefault(false)
    }
}

@Composable
fun NullKeyTheme(
    themeMode: String = "system",
    oledDark: Boolean = false,
    useDynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val systemDark = isSystemInDarkTheme()
    val useDark = when (themeMode.lowercase()) {
        "dark" -> true
        "light" -> false
        else -> systemDark
    }
    val context = LocalContext.current
    val baseScheme = when {
        useDynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (useDark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        useDark -> NullKeyDarkScheme
        else -> NullKeyLightScheme
    }
    val finalScheme = if (useDark && oledDark) baseScheme.asOledPureBlack() else baseScheme
    val reducedMotion = isReducedMotionEnabled()

    MaterialExpressiveTheme(
        colorScheme = finalScheme,
        motionScheme = if (reducedMotion) MotionScheme.standard() else MotionScheme.expressive(),
        content = content,
    )
}
