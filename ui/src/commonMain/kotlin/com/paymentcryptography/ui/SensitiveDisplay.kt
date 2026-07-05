package com.paymentcryptography.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.SensitiveValue
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class SensitiveDisplayState(
    val revealAll: Boolean = false,
    val maskGeneration: Int = 0,
)

class SensitiveDisplayController {
    private val mutableState = MutableStateFlow(SensitiveDisplayState())
    val state: StateFlow<SensitiveDisplayState> = mutableState.asStateFlow()

    fun revealAll() {
        mutableState.value = mutableState.value.copy(revealAll = true)
    }

    fun maskAll() {
        mutableState.value = SensitiveDisplayState(maskGeneration = mutableState.value.maskGeneration + 1)
    }
}

fun displayedSensitiveValue(value: SensitiveValue, revealed: Boolean): String =
    if (revealed) value.rawValue else value.maskedValue

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SensitiveText(
    value: SensitiveValue,
    globallyRevealed: Boolean,
    maskGeneration: Int,
    rawAvailable: Boolean,
    onRevealData: () -> Unit,
) {
    var locallyRevealed by remember(value.label) { mutableStateOf(false) }
    LaunchedEffect(maskGeneration) { locallyRevealed = false }
    val revealed = globallyRevealed || locallyRevealed
    val displayValue = displayedSensitiveValue(value, revealed && rawAvailable)
    @Suppress("DEPRECATION")
    val clipboard = LocalClipboardManager.current

    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            // Label sits on its own line so it never gets squeezed into character wrapping;
            // the badge and actions flow onto additional lines when the panel is narrow.
            Text(value.label, Modifier.fillMaxWidth(), fontWeight = FontWeight.SemiBold)
            FlowRow(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                SensitivityBadge(value.sensitivity)
                OutlinedButton(
                    onClick = {
                        if (!rawAvailable) onRevealData()
                        locallyRevealed = !locallyRevealed
                    },
                    enabled = !globallyRevealed,
                ) {
                    Text(
                        when {
                            globallyRevealed -> "Global reveal"
                            revealed -> "Mask"
                            else -> "Reveal"
                        }
                    )
                }
                OutlinedButton(onClick = { clipboard.setText(AnnotatedString(displayValue)) }) { Text("Copy") }
            }
            Text(
                displayValue,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
            )
            Text(value.productionExplanation, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
fun SensitivityBadge(sensitivity: Sensitivity) {
    Surface(shape = MaterialTheme.shapes.small, color = MaterialTheme.colorScheme.tertiaryContainer) {
        Text(
            sensitivity.name.replace('_', ' ').lowercase(),
            Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelSmall,
        )
    }
}
