package com.paymentcryptography.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.paymentcryptography.shared.ImportClearKeyRequest
import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.model.KeyModesOfUse
import com.paymentcryptography.shared.model.KeyUsage

private val ALGORITHMS = listOf("AES_128", "AES_192", "AES_256", "TDES_2KEY", "TDES_3KEY")
private val USAGES = listOf(
    "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", "TR31_P0_PIN_ENCRYPTION_KEY",
    "TR31_M6_ISO_9797_5_CMAC_KEY", "TR31_M7_HMAC_KEY", "TR31_M1_ISO_9797_1_MAC_KEY",
    "TR31_M3_ISO_9797_3_MAC_KEY", "TR31_K0_KEY_ENCRYPTION_KEY", "TR31_K1_KEY_BLOCK_PROTECTION_KEY",
    "TR31_C0_CARD_VERIFICATION_KEY", "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
    "TR31_V2_VISA_PIN_VERIFICATION_KEY", "TR31_B0_BASE_DERIVATION_KEY",
)
private val MODES = listOf("Encrypt", "Decrypt", "Wrap", "Unwrap", "Generate", "Verify", "Sign", "DeriveKey", "NoRestrictions")

private fun expectedBytes(algorithm: String) = when (algorithm) {
    "AES_128", "TDES_2KEY" -> 16
    "AES_192", "TDES_3KEY" -> 24
    "AES_256" -> 32
    else -> 0
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NewKeyDialog(
    createError: String?,
    onGenerate: (CreateKeyForm) -> Unit,
    onImport: (ImportClearKeyRequest) -> Unit,
    onDismiss: () -> Unit,
) {
    var importMode by remember { mutableStateOf(false) }
    var algorithm by remember { mutableStateOf("AES_128") }
    var usage by remember { mutableStateOf("TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY") }
    var modes by remember { mutableStateOf(setOf("Encrypt", "Decrypt")) }
    var exportable by remember { mutableStateOf(true) }
    var enabled by remember { mutableStateOf(true) }
    var clearHex by remember { mutableStateOf("") }
    var alias by remember { mutableStateOf("") }

    val cli = if (importMode) {
        "POST /_emulator/keys/import-clear  (emulator-only; AWS has no clear-key import)"
    } else {
        "aws payment-cryptography create-key --exportable=$exportable \\\n" +
            "  --key-attributes KeyAlgorithm=$algorithm,KeyClass=SYMMETRIC_KEY,KeyUsage=$usage,\\\n" +
            "  KeyModesOfUse={${modes.joinToString(",") { "$it=true" }}}"
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (importMode) "Import clear key (emulator-only)" else "Create key") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(!importMode, { importMode = false }, { Text("Generate (AWS)") })
                    FilterChip(importMode, { importMode = true }, { Text("Import clear (emulator)") })
                }
                Dropdown("Algorithm", algorithm, ALGORITHMS) { algorithm = it }
                Dropdown("Key usage", usage, USAGES) { usage = it }
                Text("Modes of use", style = MaterialTheme.typography.labelMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    MODES.forEach { mode ->
                        FilterChip(mode in modes, { modes = if (mode in modes) modes - mode else modes + mode }, { Text(mode) })
                    }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(exportable, { exportable = !exportable }, { Text("Exportable") })
                    FilterChip(enabled, { enabled = !enabled }, { Text("Enabled") })
                }
                if (importMode) {
                    OutlinedTextField(
                        clearHex, { clearHex = it.trim() },
                        label = { Text("Clear key (hex, ${expectedBytes(algorithm)} bytes)") },
                        singleLine = true, modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        alias, { alias = it.trim() },
                        label = { Text("Alias (optional, alias/...)") },
                        singleLine = true, modifier = Modifier.fillMaxWidth(),
                    )
                }
                Text("Wire equivalent", style = MaterialTheme.typography.labelMedium)
                Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.small) {
                    Text(cli, Modifier.fillMaxWidth().padding(10.dp), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                }
                createError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {
            Button(
                enabled = modes.isNotEmpty() && (!importMode || clearHex.isNotEmpty()),
                onClick = {
                    if (importMode) {
                        onImport(
                            ImportClearKeyRequest(
                                ClearKeyHex = clearHex,
                                KeyAlgorithm = KeyAlgorithm.valueOf(algorithm),
                                KeyUsage = KeyUsage.valueOf(usage),
                                KeyModesOfUse = modesOfUse(modes),
                                Exportable = exportable,
                                Enabled = enabled,
                                Alias = alias.ifBlank { null },
                            ),
                        )
                    } else {
                        onGenerate(CreateKeyForm(algorithm, usage, modes, exportable, enabled))
                    }
                },
            ) { Text(if (importMode) "Import" else "Create") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

private fun modesOfUse(modes: Set<String>) = KeyModesOfUse(
    Encrypt = "Encrypt" in modes, Decrypt = "Decrypt" in modes, Wrap = "Wrap" in modes, Unwrap = "Unwrap" in modes,
    Generate = "Generate" in modes, Sign = "Sign" in modes, Verify = "Verify" in modes,
    DeriveKey = "DeriveKey" in modes, NoRestrictions = "NoRestrictions" in modes,
)

@Composable
private fun Dropdown(label: String, selected: String, options: List<String>, onSelect: (String) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium)
        Box {
            OutlinedButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) {
                Text(selected, Modifier.fillMaxWidth(), fontFamily = FontFamily.Monospace)
            }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                options.forEach { option ->
                    DropdownMenuItem(text = { Text(option, fontFamily = FontFamily.Monospace) }, onClick = { onSelect(option); expanded = false })
                }
            }
        }
    }
}
