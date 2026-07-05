package com.paymentcryptography.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.SensitiveValue

private val DATA_MODES = listOf("ECB", "CBC", "CFB", "OFB")
private val MAC_ALGORITHMS = listOf("CMAC", "ISO9797_ALGORITHM1", "ISO9797_ALGORITHM3", "HMAC_SHA256", "HMAC_SHA512")

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OperationsLabScreen(
    state: OperationsUiState,
    sensitiveDisplay: SensitiveDisplayState,
    onSetOperation: (LabOperation) -> Unit,
    onRun: (OperationInputs) -> Unit,
    onOpenRequest: (String) -> Unit,
    onRevealTrace: () -> Unit,
) {
    var inputs by remember { mutableStateOf(OperationInputs(keyArn = "")) }
    val operation = state.operation
    val isData = operation in listOf(LabOperation.ENCRYPT, LabOperation.DECRYPT, LabOperation.REENCRYPT)
    val isMac = operation in listOf(LabOperation.GENERATE_MAC, LabOperation.VERIFY_MAC)

    val compatibleKeys = state.keys.filter { KeyCompatibility.check(operation, it).compatible }
    val outgoingKeys = state.keys.filter { KeyCompatibility.check(LabOperation.ENCRYPT, it).compatible }
    // Keep the selected key valid for the current operation.
    if (inputs.keyArn.isNotEmpty() && compatibleKeys.none { it.keyArn == inputs.keyArn }) {
        inputs = inputs.copy(keyArn = "")
    }
    val hex = HexInspector.inspect(inputs.data)
    val canRun = inputs.keyArn.isNotEmpty() && hex.valid &&
        (operation != LabOperation.REENCRYPT || inputs.outgoingKeyArn.isNotEmpty()) &&
        (operation != LabOperation.VERIFY_MAC || inputs.mac.isNotBlank())

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Operations Lab", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "Run AWS data-plane operations through localhost HTTP and inspect the exact request and response. " +
                    "Only keys whose usage and modes permit the operation are offered.",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                LabOperation.entries.forEach { op ->
                    FilterChip(op == operation, { onSetOperation(op) }, { Text(op.display) })
                }
            }
        }
        item {
            if (compatibleKeys.isEmpty()) {
                Surface(color = MaterialTheme.colorScheme.errorContainer, shape = MaterialTheme.shapes.medium) {
                    Text("No enabled key is compatible with ${operation.display}. Create a suitable key first.", Modifier.fillMaxWidth().padding(12.dp))
                }
            } else {
                Dropdown("Key", inputs.keyArn.substringAfterLast('/'), compatibleKeys.map { it.keyArn }) { arn -> inputs = inputs.copy(keyArn = arn) }
            }
        }
        if (isData) {
            item { Dropdown("Mode", inputs.mode, DATA_MODES) { inputs = inputs.copy(mode = it) } }
            item {
                OutlinedTextField(inputs.iv, { inputs = inputs.copy(iv = it.trim()) }, label = { Text("Initialization vector (hex, optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            }
        }
        if (operation == LabOperation.REENCRYPT) {
            item {
                Dropdown("Outgoing key", inputs.outgoingKeyArn.substringAfterLast('/'), outgoingKeys.map { it.keyArn }) { inputs = inputs.copy(outgoingKeyArn = it) }
            }
            item { Dropdown("Outgoing mode", inputs.outgoingMode, DATA_MODES) { inputs = inputs.copy(outgoingMode = it) } }
        }
        item {
            OutlinedTextField(
                inputs.data, { inputs = inputs.copy(data = it.trim()) },
                label = { Text(if (operation == LabOperation.DECRYPT || operation == LabOperation.REENCRYPT) "Cipher text (hex)" else if (isMac) "Message data (hex)" else "Plain text (hex)") },
                singleLine = true, modifier = Modifier.fillMaxWidth(),
            )
            HexHint(hex)
        }
        if (isMac) {
            item { Dropdown("MAC algorithm", inputs.macAlgorithm, MAC_ALGORITHMS) { inputs = inputs.copy(macAlgorithm = it) } }
            if (operation == LabOperation.GENERATE_MAC) {
                item {
                    OutlinedTextField(inputs.macLength, { inputs = inputs.copy(macLength = it.filter(Char::isDigit)) }, label = { Text("MAC length in bytes (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                }
            } else {
                item {
                    OutlinedTextField(inputs.mac, { inputs = inputs.copy(mac = it.trim()) }, label = { Text("MAC to verify (hex)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                }
            }
        }
        item {
            Button(onClick = { onRun(inputs) }, enabled = canRun && !state.running) {
                Text(if (state.running) "Running…" else "Run ${operation.awsName}")
            }
        }
        state.errorMessage?.let { message ->
            item { Surface(color = MaterialTheme.colorScheme.errorContainer, shape = MaterialTheme.shapes.medium) { Text(message, Modifier.fillMaxWidth().padding(12.dp)) } }
        }
        state.result?.let { result ->
            item { ResultPanel(operation, result, sensitiveDisplay, onOpenRequest) }
        }
        state.trace?.let { trace ->
            item { TracePanel(trace, onRevealTrace) }
        }
    }
}

@Composable
private fun TracePanel(trace: com.paymentcryptography.shared.CryptoTrace, onRevealTrace: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Crypto trace", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            if (!trace.revealed) {
                OutlinedButton(onClick = onRevealTrace) { Text("Reveal secrets") }
            }
        }
        Text(
            "Step-by-step view of what happened inside the HSM. In production these clear values never leave the security boundary.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        trace.steps.forEach { step -> TraceStepCard(step) }
    }
}

@Composable
private fun TraceStepCard(step: com.paymentcryptography.shared.CryptoTraceStep) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("${step.sequence}. ${step.title}", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            if (step.explanation.isNotBlank()) Text(step.explanation, style = MaterialTheme.typography.bodySmall)
            step.inputs.forEach { TraceValueRow("in", it) }
            step.outputs.forEach { TraceValueRow("out", it) }
            if (step.algorithmReference.isNotBlank()) {
                Text("Reference: ${step.algorithmReference}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun TraceValueRow(direction: String, value: com.paymentcryptography.shared.SensitiveValue) {
    val shown = if (value.rawValue.isNotEmpty()) value.rawValue else value.maskedValue
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("$direction ${value.label}:", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
        Text(shown, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun HexHint(hex: HexInspection) {
    val text = when {
        hex.error != null -> hex.error
        else -> "${hex.byteLength} bytes • ASCII: ${hex.asciiPreview.take(48)}" +
            (if (hex.alignedToAesBlock) " • AES-aligned" else if (hex.alignedToTdesBlock) " • TDES-aligned" else " • not block-aligned")
    }
    Text(text, style = MaterialTheme.typography.labelSmall, color = if (hex.error != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun ResultPanel(operation: LabOperation, result: OperationResult, sensitiveDisplay: SensitiveDisplayState, onOpenRequest: (String) -> Unit) {
    val succeeded = result.httpStatus in 200..299
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Surface(shape = MaterialTheme.shapes.small, color = if (succeeded) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer) {
                Text("HTTP ${result.httpStatus}${result.errorType?.let { " • $it" } ?: ""}", Modifier.padding(horizontal = 8.dp, vertical = 4.dp), style = MaterialTheme.typography.labelMedium)
            }
            result.requestId?.let { id ->
                OutlinedButton(onClick = { onOpenRequest(id) }) { Text("Open in Request Log") }
            }
        }
        if (operation == LabOperation.VERIFY_MAC && succeeded) {
            Text("Verification succeeded — the MAC matches the message under this key.", color = MaterialTheme.colorScheme.primary)
        }
        if (result.primaryValue.isNotEmpty()) {
            SensitiveText(
                value = SensitiveValue(
                    label = result.primaryLabel,
                    rawValue = result.primaryValue,
                    maskedValue = "<masked: ${result.primaryValue.length / 2} bytes>",
                    sensitivity = if (operation == LabOperation.DECRYPT) Sensitivity.CARDHOLDER_DATA else Sensitivity.PROTECTED_CRYPTOGRAM,
                    byteLength = result.primaryValue.length / 2,
                    fingerprint = "",
                    productionExplanation = "The operation result. Production callers receive this over the wire; clear inputs stay inside the HSM.",
                ),
                globallyRevealed = sensitiveDisplay.revealAll,
                maskGeneration = sensitiveDisplay.maskGeneration,
                rawAvailable = true,
                onRevealData = {},
            )
        }
        JsonBlock("Request", result.requestJson)
        JsonBlock("Response", result.responseJson)
    }
}

@Composable
private fun JsonBlock(title: String, json: String) {
    Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.small) {
        Text(json, Modifier.fillMaxWidth().padding(12.dp), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
    }
}
