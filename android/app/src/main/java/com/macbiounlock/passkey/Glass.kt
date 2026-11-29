package com.macbiounlock.passkey

import androidx.compose.foundation.background
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Shape

/** Inset grouped card: the iOS "secondary grouped background" fill on a plain grouped background. No borders or gradients. */
@Composable
fun Modifier.card(shape: Shape, selected: Boolean = false): Modifier =
    this.clip(shape).background(
        if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface
    )
