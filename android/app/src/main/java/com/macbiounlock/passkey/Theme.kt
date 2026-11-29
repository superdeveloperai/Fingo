package com.macbiounlock.passkey

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import android.app.Activity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

private val LightScheme = lightColorScheme(
    primary = AppleLight.blue, onPrimary = Color.White,
    secondary = AppleLight.indigo, tertiary = AppleLight.green,
    background = AppleLight.groupedBackground, onBackground = AppleLight.label,
    surface = AppleLight.groupedCard, onSurface = AppleLight.label,
    surfaceVariant = Color(0xFFE5E5EA), onSurfaceVariant = AppleLight.secondaryLabel,
    primaryContainer = Color(0xFFD6E8FF), onPrimaryContainer = Color(0xFF00418F),
    error = AppleLight.red, outline = AppleLight.separator, outlineVariant = AppleLight.separator
)

private val DarkScheme = darkColorScheme(
    primary = Apple.blue, onPrimary = Color.White,
    secondary = Apple.indigo, tertiary = Apple.green,
    background = Color.Black, onBackground = Apple.label,
    surface = Apple.gray6, onSurface = Apple.label,
    surfaceVariant = Apple.gray5, onSurfaceVariant = Apple.secondaryLabel,
    primaryContainer = Color(0xFF0B2F63), onPrimaryContainer = Color(0xFFD6E6FF),
    error = Apple.red, outline = Apple.separator, outlineVariant = Apple.gray4
)

/** Follows the phone's light/dark setting, like any native iOS app: plain grouped backgrounds, inset cards, system blue. */
@Composable
fun MacBioTheme(dark: Boolean = isSystemInDarkTheme(), look: MacLook? = null, content: @Composable () -> Unit) {
    // Dark status/navigation bar icons on the light appearance, light icons on dark.
    val view = LocalView.current
    SideEffect {
        (view.context as? Activity)?.window?.let { w ->
            WindowCompat.getInsetsController(w, view).apply {
                isAppearanceLightStatusBars = !dark
                isAppearanceLightNavigationBars = !dark
            }
        }
    }
    MaterialTheme(
        colorScheme = run {
            val base = if (dark) DarkScheme else LightScheme
            if (look == null) base else {
                // Subtle: the accent follows the Mac's finish; cards pick up a whisper of it.
                val pal = MacPalettes.forColor(look.color)
                base.copy(
                    primary = pal.accent, onPrimary = pal.onAccent,
                    primaryContainer = androidx.compose.ui.graphics.lerp(base.surface, pal.accent, if (dark) 0.30f else 0.22f),
                    surface = androidx.compose.ui.graphics.lerp(base.surface, pal.accent, 0.05f)
                )
            }
        },
        typography = AppleTypography,
        shapes = Shapes(
            small = RoundedCornerShape(14.dp),
            medium = RoundedCornerShape(20.dp),
            large = RoundedCornerShape(CardRadius)
        ),
        content = content
    )
}
