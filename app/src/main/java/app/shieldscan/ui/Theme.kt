package app.shieldscan.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.shieldscan.R
import app.shieldscan.scan.Verdict

private val Light = lightColorScheme(
    primary = Color(0xFF0B6B53), onPrimary = Color.White, primaryContainer = Color(0xFFCFEBDF), onPrimaryContainer = Color(0xFF00382A),
    secondaryContainer = Color(0xFFDCE9E2), onSecondaryContainer = Color(0xFF1B3A30),
    background = Color(0xFFF6F8F6), onBackground = Color(0xFF17201C), surface = Color(0xFFF6F8F6), onSurface = Color(0xFF17201C),
    surfaceContainer = Color(0xFFEAEFEB), surfaceContainerLow = Color.White, surfaceContainerHigh = Color(0xFFE2E8E4), surfaceContainerHighest = Color(0xFFDAE2DD),
    onSurfaceVariant = Color(0xFF52605A), outlineVariant = Color(0xFFD3DCD7), error = Color(0xFFB3261E))
private val Dark = darkColorScheme(
    primary = Color(0xFF7AD3B4), onPrimary = Color(0xFF00382A), primaryContainer = Color(0xFF0B513F), onPrimaryContainer = Color(0xFFCFEBDF),
    secondaryContainer = Color(0xFF263B33), onSecondaryContainer = Color(0xFFD5E6DE),
    background = Color(0xFF0F1614), onBackground = Color(0xFFE0E7E3), surface = Color(0xFF0F1614), onSurface = Color(0xFFE0E7E3),
    surfaceContainer = Color(0xFF18211E), surfaceContainerLow = Color(0xFF161F1C), surfaceContainerHigh = Color(0xFF202B27), surfaceContainerHighest = Color(0xFF2A3631),
    onSurfaceVariant = Color(0xFF9FAFA8), outlineVariant = Color(0xFF2C3833), error = Color(0xFFFFB4AB))

@OptIn(ExperimentalTextApi::class)
private val Manrope = FontFamily(listOf(400, 500, 600, 700, 800).map {
    Font(R.font.manrope, FontWeight(it), variationSettings = FontVariation.Settings(FontVariation.weight(it)))
})
private val Type = Typography().run {
    fun TextStyle.m(w: Int) = copy(fontFamily = Manrope, fontWeight = FontWeight(w))
    copy(headlineMedium = headlineMedium.m(800), headlineSmall = headlineSmall.m(700), titleLarge = titleLarge.m(700),
        titleMedium = titleMedium.m(700), titleSmall = titleSmall.m(600), bodyLarge = bodyLarge.m(600), bodyMedium = bodyMedium.m(500),
        bodySmall = bodySmall.m(500), labelLarge = labelLarge.m(700), labelMedium = labelMedium.m(600), labelSmall = labelSmall.m(600))
}

@Composable fun ShieldTheme(content: @Composable () -> Unit) =
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, typography = Type,
        shapes = Shapes(small = RoundedCornerShape(12.dp), medium = RoundedCornerShape(16.dp), large = RoundedCornerShape(24.dp)), content = content)

@Composable fun Verdict.color(): Color = when (this) {
    Verdict.CLEAN -> MaterialTheme.colorScheme.primary
    Verdict.REVIEW -> if (isSystemInDarkTheme()) Color(0xFFE5C46B) else Color(0xFF7A5A00)
    Verdict.SUSPICIOUS -> if (isSystemInDarkTheme()) Color(0xFFFFB27A) else Color(0xFFA84300)
    Verdict.MALICIOUS -> MaterialTheme.colorScheme.error
}
