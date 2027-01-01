package app.shieldscan.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle

/** The privacy policy, from the same file that is published (legal/PRIVACY.md), so that it can be read offline. */
@Composable internal fun PrivacyScreen(back: () -> Unit) = Surface(color = MaterialTheme.colorScheme.background) {
    BackHandler(onBack = back)
    val c = LocalContext.current
    val parts = remember { c.assets.open("PRIVACY.md").bufferedReader().readText().split("\n## ") }
    Page(Mood.IDLE) {
        item { Hero(Mood.IDLE, "Privacy policy", parts[0].substringAfter('\n').trim(), 96, onBack = back) }
        items(parts.size - 1) { i -> Panel {
            Title(parts[i + 1].substringBefore('\n'))
            parts[i + 1].substringAfter('\n').lines().filter { it.isNotBlank() }.forEach { l ->
                Text(buildAnnotatedString {
                    if (l.startsWith("- ")) append("\u2022 ")
                    l.removePrefix("- ").split("**").forEachIndexed { k, s -> if (k % 2 == 1) withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(s) } else append(s) }
                }, style = MaterialTheme.typography.bodyMedium)
            }
        } }
        item { Spacer(Modifier.navigationBarsPadding()) }
    }
}
