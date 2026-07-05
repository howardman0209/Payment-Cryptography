package com.paymentcryptography.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@Composable
fun KeysScreen(
    state: KeysUiState,
    compact: Boolean,
    sensitiveDisplay: SensitiveDisplayState,
    onRefresh: () -> Unit,
    onSelect: (String) -> Unit,
    onCloseDetail: () -> Unit,
    onRevealMaterial: () -> Unit,
    onLifecycle: (String) -> Unit,
    onNewKey: () -> Unit,
    onAddAlias: (String) -> Unit,
    onRemoveAlias: (String) -> Unit,
    onAddTag: (String, String) -> Unit,
    onRemoveTag: (String) -> Unit,
) {
    val detailActions = KeyDetailActions(onRevealMaterial, onLifecycle, onAddAlias, onRemoveAlias, onAddTag, onRemoveTag)
    if (compact && state.detail != null) {
        KeyDetailPanel(state, sensitiveDisplay, onBack = onCloseDetail, actions = detailActions)
        return
    }
    if (compact) {
        KeyInventory(state, onRefresh, onSelect, onNewKey)
    } else {
        Row(Modifier.fillMaxSize()) {
            KeyInventory(state, onRefresh, onSelect, onNewKey, Modifier.weight(0.42f))
            VerticalDivider(Modifier.fillMaxHeight())
            if (state.detail == null) {
                EmptyDetail(Modifier.weight(0.58f))
            } else {
                KeyDetailPanel(state, sensitiveDisplay, onBack = null, actions = detailActions, modifier = Modifier.weight(0.58f))
            }
        }
    }
}

private class KeyDetailActions(
    val onRevealMaterial: () -> Unit,
    val onLifecycle: (String) -> Unit,
    val onAddAlias: (String) -> Unit,
    val onRemoveAlias: (String) -> Unit,
    val onAddTag: (String, String) -> Unit,
    val onRemoveTag: (String) -> Unit,
)

private enum class AlgorithmFamily(val label: String, val prefixes: List<String>) {
    AES("AES", listOf("AES")),
    TDES("TDES", listOf("TDES")),
    RSA("RSA", listOf("RSA")),
    ECC("ECC", listOf("ECC")),
}

@Composable
private fun KeyInventory(
    state: KeysUiState,
    onRefresh: () -> Unit,
    onSelect: (String) -> Unit,
    onNewKey: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by remember { mutableStateOf("") }
    var family by remember { mutableStateOf<AlgorithmFamily?>(null) }
    var exportableOnly by remember { mutableStateOf(false) }
    var pendingDeleteOnly by remember { mutableStateOf(false) }

    val visible = state.keys.filter { key ->
        (query.isBlank() || key.keyArn.contains(query, true) || key.usage.contains(query, true) ||
            key.algorithm.contains(query, true)) &&
            (family == null || family!!.prefixes.any { key.algorithm.startsWith(it) }) &&
            (!exportableOnly || key.exportable) &&
            (!pendingDeleteOnly || key.state == "DELETE_PENDING")
    }

    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Keys", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "Inventory of keys in this emulator. Attributes are immutable AWS key metadata; " +
                    "clear material is emulator-only and masked by default.",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        if (state.loading && state.keys.isEmpty()) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        state.errorMessage?.let { message ->
            item {
                Surface(color = MaterialTheme.colorScheme.errorContainer, shape = MaterialTheme.shapes.medium) {
                    Text(message, Modifier.fillMaxWidth().padding(12.dp))
                }
            }
        }
        item {
            OutlinedTextField(query, { query = it }, label = { Text("Search ARN, usage, or algorithm") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        }
        item {
            KeyFilters(family, { family = it }, exportableOnly, { exportableOnly = it }, pendingDeleteOnly, { pendingDeleteOnly = it })
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.Button(onClick = onNewKey) { Text("New key") }
                OutlinedButton(onClick = onRefresh) { Text("Refresh") }
                Text("${visible.size} of ${state.keys.size} keys", style = MaterialTheme.typography.labelMedium)
            }
        }
        if (visible.isEmpty() && !state.loading) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                    Text(
                        if (state.keys.isEmpty()) "No keys yet. Create one with CreateKey (AWS) or import a clear key (emulator-only)."
                        else "No key matches the current filters.",
                        Modifier.fillMaxWidth().padding(16.dp),
                    )
                }
            }
        }
        items(visible, key = KeyRow::keyArn) { key ->
            KeyInventoryRow(key, selected = key.keyArn == state.selectedArn, onClick = { onSelect(key.keyArn) })
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun KeyFilters(
    family: AlgorithmFamily?, onFamily: (AlgorithmFamily?) -> Unit,
    exportableOnly: Boolean, onExportable: (Boolean) -> Unit,
    pendingDeleteOnly: Boolean, onPendingDelete: (Boolean) -> Unit,
) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        AlgorithmFamily.entries.forEach { candidate ->
            FilterChip(family == candidate, { onFamily(if (family == candidate) null else candidate) }, { Text(candidate.label) })
        }
        FilterChip(exportableOnly, { onExportable(!exportableOnly) }, { Text("Exportable") })
        FilterChip(pendingDeleteOnly, { onPendingDelete(!pendingDeleteOnly) }, { Text("Pending delete") })
    }
}

@Composable
private fun KeyInventoryRow(key: KeyRow, selected: Boolean, onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        border = BorderStroke(1.dp, if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(key.shortArn, Modifier.weight(1f), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
                if (!key.enabled) LabelChip("disabled", MaterialTheme.colorScheme.errorContainer)
                if (key.state == "DELETE_PENDING") LabelChip("delete pending", MaterialTheme.colorScheme.errorContainer)
            }
            Text("${key.algorithm} • ${key.usage}", style = MaterialTheme.typography.bodySmall)
            Text("KCV ${key.keyCheckValue} • ${key.modes.joinToString(", ").ifEmpty { "no modes" }}", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace)
        }
    }
}

@Composable
private fun LabelChip(text: String, color: androidx.compose.ui.graphics.Color) {
    Surface(shape = MaterialTheme.shapes.small, color = color) {
        Text(text, Modifier.padding(horizontal = 8.dp, vertical = 4.dp), style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun KeyDetailPanel(
    state: KeysUiState,
    sensitiveDisplay: SensitiveDisplayState,
    onBack: (() -> Unit)?,
    actions: KeyDetailActions,
    modifier: Modifier = Modifier,
) {
    val detail = state.detail ?: return
    val key = detail.key
    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            if (onBack != null) TextButton(onClick = onBack) { Text("Back to keys") }
            Text(key.shortArn, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
            Text(key.keyArn, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        }
        item {
            DetailCard("Immutable cryptographic attributes") {
                Field("Algorithm", key.algorithm)
                Field("Key class", key.keyClass)
                Field("Key usage", key.usage)
                Field("Modes of use", key.modes.joinToString(", ").ifEmpty { "none" })
            }
        }
        item {
            DetailCard("Lifecycle and origin") {
                Field("State", key.state)
                Field("Enabled", key.enabled.toString())
                Field("Exportable", key.exportable.toString())
                Field("Origin", key.origin.ifEmpty { "—" })
                LifecycleActions(key, enabled = !state.loading, onLifecycle = actions.onLifecycle)
            }
        }
        item { AliasesCard(state.aliases, actions.onAddAlias, actions.onRemoveAlias) }
        item { TagsCard(state.tags, actions.onAddTag, actions.onRemoveTag) }
        item {
            DetailCard("Key check value") {
                Field("KCV", key.keyCheckValue, mono = true)
                Text(
                    "The KCV is a non-secret fingerprint: for TDES, DES-encrypt eight zero bytes; for AES, AES-CMAC over " +
                        "16 zero bytes; keep the first 3 bytes. Two parties can confirm they hold the same key without revealing it.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        state.materialNote?.let { note ->
            item {
                Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.medium) {
                    Text(note, Modifier.fillMaxWidth().padding(14.dp), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        state.material?.let { material ->
            item {
                Text("Clear material (emulator-only)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                SensitiveText(
                    value = material.clearKey,
                    globallyRevealed = sensitiveDisplay.revealAll,
                    maskGeneration = sensitiveDisplay.maskGeneration,
                    rawAvailable = material.revealed,
                    onRevealData = actions.onRevealMaterial,
                )
            }
            item {
                SensitiveText(
                    value = material.wrappedKey,
                    globallyRevealed = sensitiveDisplay.revealAll,
                    maskGeneration = sensitiveDisplay.maskGeneration,
                    rawAvailable = material.revealed,
                    onRevealData = actions.onRevealMaterial,
                )
            }
        }
        item {
            Text("AWS GetKey response", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium) {
                Text(detail.awsJson, Modifier.fillMaxWidth().padding(14.dp), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LifecycleActions(key: KeyRow, enabled: Boolean, onLifecycle: (String) -> Unit) {
    val pendingDelete = key.state == "DELETE_PENDING"
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (key.enabled) {
            OutlinedButton(onClick = { onLifecycle("StopKeyUsage") }, enabled = enabled) { Text("Stop usage") }
        } else {
            OutlinedButton(onClick = { onLifecycle("StartKeyUsage") }, enabled = enabled) { Text("Start usage") }
        }
        if (pendingDelete) {
            OutlinedButton(onClick = { onLifecycle("RestoreKey") }, enabled = enabled) { Text("Restore") }
        } else {
            OutlinedButton(onClick = { onLifecycle("DeleteKey") }, enabled = enabled) { Text("Schedule delete") }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AliasesCard(aliases: List<String>, onAdd: (String) -> Unit, onRemove: (String) -> Unit) {
    var newAlias by remember { mutableStateOf("alias/") }
    DetailCard("Aliases") {
        if (aliases.isEmpty()) Text("No aliases.", style = MaterialTheme.typography.bodySmall)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            aliases.forEach { alias ->
                Surface(shape = MaterialTheme.shapes.small, color = MaterialTheme.colorScheme.secondaryContainer) {
                    Row(Modifier.padding(start = 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(alias, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelMedium)
                        TextButton(onClick = { onRemove(alias) }) { Text("×") }
                    }
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(newAlias, { newAlias = it.trim() }, label = { Text("alias/name") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedButton(onClick = { if (newAlias.length > "alias/".length) { onAdd(newAlias); newAlias = "alias/" } }) { Text("Add") }
        }
    }
}

@Composable
private fun TagsCard(tags: Map<String, String>, onAdd: (String, String) -> Unit, onRemove: (String) -> Unit) {
    var tagKey by remember { mutableStateOf("") }
    var tagValue by remember { mutableStateOf("") }
    DetailCard("Tags") {
        if (tags.isEmpty()) Text("No tags.", style = MaterialTheme.typography.bodySmall)
        tags.forEach { (key, value) ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("$key = $value", Modifier.weight(1f), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                TextButton(onClick = { onRemove(key) }) { Text("Remove") }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(tagKey, { tagKey = it }, label = { Text("Key") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(tagValue, { tagValue = it }, label = { Text("Value") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedButton(onClick = { if (tagKey.isNotBlank()) { onAdd(tagKey, tagValue); tagKey = ""; tagValue = "" } }) { Text("Add") }
        }
    }
}

@Composable
private fun DetailCard(title: String, content: @Composable () -> Unit) {
    Card(border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}

@Composable
private fun Field(label: String, value: String, mono: Boolean = false) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("$label:", Modifier.weight(0.4f), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
        Text(
            value,
            Modifier.weight(0.6f),
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
        )
    }
}

@Composable
private fun EmptyDetail(modifier: Modifier) {
    Column(modifier.fillMaxSize().padding(32.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
        Text("Select a key to inspect its attributes, KCV, and (emulator-only) clear material.")
    }
}
