package com.macbiounlock.passkey

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.Spacer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics

/** Accent colours that follow the paired Mac's finish. `onAccent` is chosen for readable contrast. */
data class MacPalette(val accent: Color, val onAccent: Color, val body: Color)

object MacPalettes {
    private val white = Color.White
    private val ink = Color(0xFF1C1C1E)

    fun forColor(name: String?): MacPalette = when (name) {
        "space-black" -> MacPalette(Color(0xFF3A3A3F), white, Color(0xFF2E2E30))
        "space-gray" -> MacPalette(Color(0xFF55565B), white, Color(0xFF7D7E80))
        "silver" -> MacPalette(Color(0xFFC9CACE), ink, Color(0xFFE3E4E5))
        "midnight" -> MacPalette(Color(0xFF2F3B57), white, Color(0xFF2E3A52))
        "starlight" -> MacPalette(Color(0xFFE9DCC8), Color(0xFF3A3326), Color(0xFFF0E4D0))
        "sky-blue" -> MacPalette(Color(0xFF8DB4D6), Color(0xFF10283F), Color(0xFF8DB4D6))
        "gold" -> MacPalette(Color(0xFFE3C9A8), Color(0xFF3A2D18), Color(0xFFE3C9A8))
        "blue" -> MacPalette(Color(0xFF3B6FE0), white, Color(0xFF3B6FE0))
        "green" -> MacPalette(Color(0xFF26805A), white, Color(0xFF4CB782))
        "pink" -> MacPalette(Color(0xFFE58BA3), ink, Color(0xFFE58BA3))
        "purple" -> MacPalette(Color(0xFF7452C8), white, Color(0xFF8E6BD8))
        "yellow" -> MacPalette(Color(0xFFF4C430), ink, Color(0xFFF4C430))
        "orange" -> MacPalette(Color(0xFFF28C28), Color(0xFF2B1700), Color(0xFFF28C28))
        else -> MacPalette(Apple.blue, Color.White, Color(0xFF8E8E93))
    }

    fun displayName(color: String?): String = when (color) {
        null, "", "unknown" -> ""
        else -> color.split('-').joinToString(" ") { it.replaceFirstChar { c -> c.uppercase() } }
    }
}

/** Switches the launcher icon to match the Mac's finish (activity-alias per colour). */
object LauncherIcon {
    private val aliases = mapOf(
        "space-black" to "AliasSpaceBlack", "space-gray" to "AliasSpaceGray", "silver" to "AliasSilver",
        "midnight" to "AliasMidnight", "starlight" to "AliasStarlight", "sky-blue" to "AliasSkyBlue",
        "gold" to "AliasGold", "blue" to "AliasBlue", "green" to "AliasGreen", "pink" to "AliasPink",
        "purple" to "AliasPurple", "yellow" to "AliasYellow", "orange" to "AliasOrange"
    )
    private const val DEFAULT = "AliasDefault"

    fun apply(context: Context, color: String?) {
        val target = aliases[color] ?: DEFAULT
        val pm = context.packageManager
        val pkg = context.packageName
        val all = aliases.values + DEFAULT
        // Enable the wanted alias first so the app is never left without a launcher entry.
        runCatching {
            val wanted = ComponentName(pkg, "$pkg.$target")
            if (pm.getComponentEnabledSetting(wanted) != PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
                pm.setComponentEnabledSetting(wanted, PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP)
            }
            all.filter { it != target }.forEach { name ->
                val cn = ComponentName(pkg, "$pkg.$name")
                if (pm.getComponentEnabledSetting(cn) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
                    pm.setComponentEnabledSetting(cn, PackageManager.COMPONENT_ENABLED_STATE_DISABLED, PackageManager.DONT_KILL_APP)
                }
            }
        }
    }
}

private fun parseHex(hex: String?, fallback: Color): Color = runCatching {
    val h = (hex ?: "").removePrefix("#")
    Color(("FF$h").toLong(16).toInt())
}.getOrDefault(fallback)

private fun lighter(c: Color, f: Float) = lerp(c, Color.White, f)
private fun darker(c: Color, f: Float) = lerp(c, Color.Black, f)
private val Ink = Color(0xFF070709)

private fun DrawScope.glass(u: Float, x: Float, y: Float, w: Float, h: Float) {
    drawRoundRect(
        Brush.linearGradient(listOf(Color(0xFF3B5BDB), Color(0xFF7A4DE0), Color(0xFFD9559A)),
            Offset(x * u, y * u), Offset((x + w) * u, (y + h) * u)),
        Offset(x * u, y * u), Size(w * u, h * u), CornerRadius(1.2f * u)
    )
    drawRect(Color.White.copy(alpha = 0.16f), Offset(x * u, y * u), Size(w * u, 2.0f * u))          // menu bar
    drawRoundRect(Color.White.copy(alpha = 0.28f), Offset((x + w * 0.30f) * u, (y + h - 4.6f) * u), Size(w * 0.40f * u, 3.2f * u), CornerRadius(1.4f * u)) // dock
}

private fun DrawScope.floorShadow(u: Float, cx: Float, y: Float, w: Float) {
    drawOval(
        Brush.radialGradient(listOf(Color.Black.copy(alpha = 0.28f), Color.Transparent), Offset(cx * u, y * u), w * u / 2f),
        Offset((cx - w / 2) * u, (y - 2.2f) * u), Size(w * u, 4.4f * u)
    )
}

/** Clean, front-on, centred fallbacks (used only until the real picture of the Mac has arrived). */
private fun DrawScope.frontLaptop(u: Float, body: Color) {
    floorShadow(u, 50f, 59f, 78f)
    drawRoundRect(Brush.verticalGradient(listOf(lighter(body, 0.15f), darker(body, 0.25f)), 3f * u, 47f * u),
        Offset(14f * u, 3f * u), Size(72f * u, 44f * u), CornerRadius(2.6f * u))
    drawRoundRect(Ink, Offset(15f * u, 4f * u), Size(70f * u, 42f * u), CornerRadius(2f * u))
    glass(u, 17f, 6f, 66f, 38f)
    drawRoundRect(Ink, Offset(45.6f * u, 4f * u), Size(8.8f * u, 2.2f * u), CornerRadius(1f * u))
    val base = Path().apply { moveTo(8f * u, 47.6f * u); lineTo(92f * u, 47.6f * u); lineTo(95f * u, 52.2f * u); lineTo(5f * u, 52.2f * u); close() }
    drawPath(base, Brush.verticalGradient(listOf(lighter(body, 0.35f), body, darker(body, 0.22f)), 47.6f * u, 52.2f * u))
    drawRoundRect(darker(body, 0.3f), Offset(43f * u, 47.6f * u), Size(14f * u, 1.3f * u), CornerRadius(0.7f * u))
}

private fun DrawScope.frontIMac(u: Float, body: Color) {
    floorShadow(u, 50f, 60f, 52f)
    drawRect(Brush.horizontalGradient(listOf(darker(body, 0.3f), lighter(body, 0.25f), darker(body, 0.3f)), 43f * u, 57f * u), Offset(44f * u, 44f * u), Size(12f * u, 14f * u))
    drawRoundRect(Brush.verticalGradient(listOf(lighter(body, 0.2f), darker(body, 0.3f)), 57f * u, 60.4f * u), Offset(32f * u, 57f * u), Size(36f * u, 3.4f * u), CornerRadius(1.7f * u))
    drawRoundRect(Brush.verticalGradient(listOf(lighter(body, 0.12f), body, darker(body, 0.15f)), 3f * u, 47f * u),
        Offset(8f * u, 3f * u), Size(84f * u, 44f * u), CornerRadius(3f * u))
    drawRoundRect(Ink, Offset(9.2f * u, 4.2f * u), Size(81.6f * u, 32f * u), CornerRadius(1.6f * u))
    glass(u, 11f, 6f, 78f, 28.4f)
}

private fun DrawScope.frontBox(u: Float, body: Color, tall: Boolean) {
    val top = if (tall) 14f else 26f
    val h = if (tall) 36f else 22f
    floorShadow(u, 50f, top + h + 4f, 72f)
    drawRoundRect(Brush.verticalGradient(listOf(lighter(body, 0.30f), body, darker(body, 0.24f)), top * u, (top + h) * u),
        Offset(16f * u, top * u), Size(68f * u, h * u), CornerRadius(4f * u))
    drawCircle(Color.White.copy(alpha = 0.75f), 0.8f * u, Offset(24f * u, (top + h - 5f) * u))
    for (i in 0 until if (tall) 3 else 2) drawRoundRect(Ink.copy(alpha = 0.7f), Offset((60f + i * 7f) * u, (top + h - 6f) * u), Size(4.6f * u, 2.2f * u), CornerRadius(1.1f * u))
}

/** The real picture of this Mac (sent once by your Mac), or a clean front-on drawing until it arrives. */
@Composable
fun MacIllustration(look: MacLook?, picture: ImageBitmap? = null, modifier: Modifier = Modifier) {
    val pal = MacPalettes.forColor(look?.color)
    val body = parseHex(look?.colorHex, pal.body)
    val desc = if (look == null) "Your Mac" else "${look.name}, ${MacPalettes.displayName(look.color)}".trimEnd(',', ' ')
    if (picture != null) {
        Image(bitmap = picture, contentDescription = desc, contentScale = ContentScale.Fit, modifier = modifier.aspectRatio(1f))
        return
    }
    val family = look?.family ?: "macbook-pro"
    Canvas(modifier.aspectRatio(100f / 64f).semantics { contentDescription = desc }) {
        val u = size.width / 100f
        when (family) {
            "imac" -> frontIMac(u, body)
            "mac-mini" -> frontBox(u, body, tall = false)
            "mac-studio", "mac-pro" -> frontBox(u, body, tall = true)
            else -> frontLaptop(u, body)
        }
    }
}

/** Find My–style pin: the Mac inside a soft round bubble with a small tail and dot beneath it. */
@Composable
fun MacBubble(look: MacLook?, picture: ImageBitmap?, modifier: Modifier = Modifier) {
    val fill = androidx.compose.material3.MaterialTheme.colorScheme.surfaceVariant
    androidx.compose.foundation.layout.Column(modifier, horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally) {
        androidx.compose.foundation.layout.Box(
            Modifier.size(150.dp), contentAlignment = androidx.compose.ui.Alignment.Center
        ) {
            Canvas(Modifier.fillMaxSize()) { drawCircle(fill) }
            MacIllustration(look, picture, Modifier.width(if (picture != null) 108.dp else 112.dp))
        }
        Canvas(Modifier.width(30.dp).height(18.dp).offset(y = (-3).dp)) {
            val p = Path().apply { moveTo(0f, 0f); lineTo(size.width, 0f); lineTo(size.width / 2f, size.height); close() }
            drawPath(p, fill)
        }
        Spacer(Modifier.height(0.dp))
        Canvas(Modifier.size(10.dp)) { drawCircle(fill) }
    }
}
