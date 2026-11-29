package com.macbiounlock.passkey

import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Outline
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.material3.Typography
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Apple system colours (dark appearance), exactly as published in the Human Interface Guidelines. */
object Apple {
    val blue = Color(0xFF0A84FF)
    val green = Color(0xFF30D158)
    val indigo = Color(0xFF5E5CE6)
    val orange = Color(0xFFFF9F0A)
    val pink = Color(0xFFFF375F)
    val purple = Color(0xFFBF5AF2)
    val red = Color(0xFFFF453A)
    val teal = Color(0xFF6AC4DC)
    val yellow = Color(0xFFFFD60A)
    val gray = Color(0xFF8E8E93)
    val gray2 = Color(0xFF636366)
    val gray3 = Color(0xFF48484A)
    val gray4 = Color(0xFF3A3A3C)
    val gray5 = Color(0xFF2C2C2E)
    val gray6 = Color(0xFF1C1C1E)
    val label = Color.White
    val secondaryLabel = Color(0x99EBEBF5)   // 60 %
    val tertiaryLabel = Color(0x4DEBEBF5)    // 30 %
    val separator = Color(0xA6545458)        // 65 %
}

/** Apple system colours, light appearance. */
object AppleLight {
    val blue = Color(0xFF007AFF)
    val green = Color(0xFF34C759)
    val red = Color(0xFFFF3B30)
    val orange = Color(0xFFFF9500)
    val indigo = Color(0xFF5856D6)
    val label = Color(0xFF000000)
    val secondaryLabel = Color(0x993C3C43)   // 60 %
    val separator = Color(0x4A3C3C43)        // 29 %
    val groupedBackground = Color(0xFFF2F2F7)
    val groupedCard = Color.White
    val fill = Color(0x14787880)             // 8 %
}

/** iOS Dynamic Type "Large" scale (size/line height in sp). Android has no SF font; weights and sizes match. */
val AppleTypography = Typography(
    displayLarge = TextStyle(fontSize = 34.sp, lineHeight = 41.sp, fontWeight = FontWeight.Bold),           // Large Title
    headlineLarge = TextStyle(fontSize = 28.sp, lineHeight = 34.sp, fontWeight = FontWeight.Bold),          // Title 1
    headlineMedium = TextStyle(fontSize = 28.sp, lineHeight = 34.sp, fontWeight = FontWeight.SemiBold),
    headlineSmall = TextStyle(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.SemiBold),      // Title 2
    titleLarge = TextStyle(fontSize = 20.sp, lineHeight = 25.sp, fontWeight = FontWeight.SemiBold),         // Title 3
    titleMedium = TextStyle(fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold),        // Headline
    titleSmall = TextStyle(fontSize = 15.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.Normal),            // Body
    bodyMedium = TextStyle(fontSize = 15.sp, lineHeight = 20.sp, fontWeight = FontWeight.Normal),           // Subheadline
    bodySmall = TextStyle(fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.Normal),            // Footnote
    labelLarge = TextStyle(fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold),
    labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Normal),          // Caption 1
    labelSmall = TextStyle(fontSize = 11.sp, lineHeight = 13.sp, fontWeight = FontWeight.Normal)            // Caption 2
)

/**
 * Apple "continuous" (squircle) corners: the curve starts earlier on each edge and eases into the arc,
 * so the rounding has no visible seam. [radius] is the equivalent circular radius.
 */
fun continuousShape(radius: Dp): Shape = ContinuousShape(radius)

private class ContinuousShape(private val radius: Dp) : Shape {
    override fun createOutline(size: Size, layoutDirection: LayoutDirection, density: Density): Outline {
        val w = size.width
        val h = size.height
        val r = minOf(with(density) { radius.toPx() }, minOf(w, h) / 2f / 1.25f)
        val k = r * 1.25f          // where the curve begins on each edge
        val c = k * 0.45f          // handle length
        val path = Path().apply {
            moveTo(k, 0f)
            lineTo(w - k, 0f)
            cubicTo(w - c, 0f, w, c, w, k)
            lineTo(w, h - k)
            cubicTo(w, h - c, w - c, h, w - k, h)
            lineTo(k, h)
            cubicTo(c, h, 0f, h - c, 0f, h - k)
            lineTo(0f, k)
            cubicTo(0f, c, c, 0f, k, 0f)
            close()
        }
        return Outline.Generic(path)
    }
}

/** Concentric rule: inner radius = outer radius − padding (never below 8 dp). */
fun concentric(outer: Dp, padding: Dp): Dp = (outer - padding).coerceAtLeast(8.dp)

val CardRadius = 26.dp   // iOS 26 grouped containers
val SheetRadius = 34.dp
val ButtonHeight = 50.dp
