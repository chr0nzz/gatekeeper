package dev.xyzlab.gatekeeper.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.text.selection.LocalTextSelectionColors
import androidx.compose.foundation.text.selection.TextSelectionColors
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import dev.xyzlab.gatekeeper.R

@Immutable
class Palette(
    val dark: Boolean,
    val bg0: Color, val bg1: Color, val bg2: Color, val bg3: Color, val elev: Color, val glow: Color,
    val line: Color, val line1: Color,
    val text: Color, val soft: Color, val muted: Color,
    val accent: Color, val onAccent: Color,
    val slot: Color, val slotLine: Color, val off: Color,
    val danger: Color, val dangerBg: Color, val onDanger: Color,
    val warn: Color, val okBg: Color, val qr: Color, val scrim: Color,
)

val lightPalette = Palette(
    false,
    Color(0xFFF3F8F6), Color(0xFFFFFFFF), Color(0xFFEAF3F0), Color(0xFFDCEBE6), Color(0xFFFFFFFF), Color(0xFFD5F0E6),
    Color(0xFFD3E2DD), Color(0xFFB4CCC5),
    Color(0xFF0A1F1C), Color(0xFF2F4A45), Color(0xFF52706A),
    Color(0xFF0B7F66), Color(0xFFFFFFFF),
    Color(0xFFDFF3EC), Color(0xFF6FB8A4), Color(0xFFC9DAD5),
    Color(0xFFC0392F), Color(0xFFFDE6E3), Color(0xFFFFFFFF),
    Color(0xFF8A5A00), Color(0xFFDFF3EC), Color(0xFFD5F0E6), Color(0x730A1F1C),
)

val darkPalette = Palette(
    true,
    Color(0xFF0A1A1C), Color(0xFF10282A), Color(0xFF132F31), Color(0xFF1B4143), Color(0xFF163537), Color(0xFF0F3231),
    Color(0xFF1F4244), Color(0xFF33565A),
    Color(0xFFEAFAF6), Color(0xFFC4DCD7), Color(0xFF93B3AF),
    Color(0xFF5EE6C4), Color(0xFF04201A),
    Color(0xFF15383A), Color(0xFF3A8577), Color(0xFF274447),
    Color(0xFFFF7D73), Color(0xFF3A1D20), Color(0xFF2A0705),
    Color(0xFFFFD166), Color(0xFF15383A), Color(0xFF5EE6C4), Color(0xB3020A0B),
)

val LocalPalette = staticCompositionLocalOf { darkPalette }

@OptIn(ExperimentalTextApi::class)
val grotesk = FontFamily(
    listOf(400, 500, 600, 700, 800).map {
        Font(R.font.schibsted_grotesk, FontWeight(it), variationSettings = FontVariation.Settings(FontVariation.weight(it)))
    },
)

@Composable
fun isDark(theme: String): Boolean = when (theme) {
    "dark" -> true
    "light" -> false
    else -> isSystemInDarkTheme()
}

@Composable
fun GateTheme(dark: Boolean, content: @Composable () -> Unit) {
    val palette = if (dark) darkPalette else lightPalette
    CompositionLocalProvider(
        LocalPalette provides palette,
        LocalTextSelectionColors provides TextSelectionColors(palette.accent, palette.accent.copy(alpha = 0.35f)),
        content = content,
    )
}
