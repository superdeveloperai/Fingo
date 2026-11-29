package com.macbiounlock.passkey

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke

/**
 * Touch ID–style fingerprint: nested ridge arcs with uneven tails, drawn in a 100×100 grid.
 * Keep in sync with res/drawable/ic_launcher_foreground.xml (same geometry).
 */
@Composable
fun FingerprintGlyph(modifier: Modifier, color: Color) {
    Canvas(modifier) {
        val u = size.minDimension / 100f
        val cx = 50f
        val cy = 47f
        // radius, left tail y, right tail y
        val ridges = listOf(
            Triple(8f, 62f, 62f),
            Triple(16f, 72f, 68f),
            Triple(24f, 80f, 72f),
            Triple(32f, 76f, 66f)
        )
        val stroke = Stroke(width = 4.5f * u, cap = StrokeCap.Round, join = StrokeJoin.Round)
        ridges.forEach { (r, yl, yr) ->
            val path = Path().apply {
                moveTo((cx - r) * u, yl * u)
                lineTo((cx - r) * u, cy * u)
                arcTo(Rect((cx - r) * u, (cy - r) * u, (cx + r) * u, (cy + r) * u), 180f, 180f, false)
                lineTo((cx + r) * u, yr * u)
            }
            drawPath(path, color, style = stroke)
        }
    }
}
