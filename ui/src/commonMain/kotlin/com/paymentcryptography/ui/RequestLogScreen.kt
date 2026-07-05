package com.paymentcryptography.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import com.paymentcryptography.shared.RequestClientType
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary
import com.paymentcryptography.shared.RequestPlane
import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.SensitiveValue

@Composable
fun RequestLogScreen(
    state: RequestLogUiState,
    compact: Boolean,
    sensitiveDisplay: SensitiveDisplayState,
    onRefresh: () -> Unit,
    onSelect: (String) -> Unit,
    onCloseDetail: () -> Unit,
    onRevealData: () -> Unit,
    onClear: () -> Unit,
    onOpenOperations: () -> Unit,
) {
    if (compact && state.selected != null) {
        RequestDetail(
            detail = state.selected,
            maskedDetail = state.maskedSelected,
            sensitiveDisplay = sensitiveDisplay,
            onBack = onCloseDetail,
            onRevealData = onRevealData,
            onOpenOperations = onOpenOperations,
        )
        return
    }

    if (compact) {
        RequestList(state, onRefresh, onSelect, onClear)
    } else {
        Row(Modifier.fillMaxSize()) {
            RequestList(
                state = state,
                onRefresh = onRefresh,
                onSelect = onSelect,
                onClear = onClear,
                modifier = Modifier.weight(0.42f),
            )
            VerticalDivider(Modifier.fillMaxHeight())
            if (state.selected == null) {
                EmptyRequestDetail(Modifier.weight(0.58f))
            } else {
                RequestDetail(
                    detail = state.selected,
                    maskedDetail = state.maskedSelected,
                    sensitiveDisplay = sensitiveDisplay,
                    onBack = null,
                    onRevealData = onRevealData,
                    onOpenOperations = onOpenOperations,
                    modifier = Modifier.weight(0.58f),
                )
            }
        }
    }
}

@Composable
private fun RequestList(
    state: RequestLogUiState,
    onRefresh: () -> Unit,
    onSelect: (String) -> Unit,
    onClear: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by remember { mutableStateOf("") }
    var plane by remember { mutableStateOf<RequestPlane?>(null) }
    var clientType by remember { mutableStateOf<RequestClientType?>(null) }
    var errorsOnly by remember { mutableStateOf(false) }
    var showClearConfirmation by remember { mutableStateOf(false) }
    val visibleRequests = state.requests.filter { request ->
        (query.isBlank() || request.operation.contains(query, ignoreCase = true) ||
            request.path.contains(query, ignoreCase = true) || request.requestId.contains(query, ignoreCase = true)) &&
            (plane == null || request.plane == plane) &&
            (clientType == null || request.clientType == clientType) &&
            (!errorsOnly || request.statusCode >= 400)
    }

    if (showClearConfirmation) {
        AlertDialog(
            onDismissRequest = { showClearConfirmation = false },
            title = { Text("Clear request log?") },
            text = { Text("This removes all encrypted request and response records from this emulator.") },
            confirmButton = {
                Button(onClick = {
                    showClearConfirmation = false
                    onClear()
                }) { Text("Clear records") }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirmation = false }) { Text("Cancel") }
            },
        )
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Text("Request Log", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "Inspect AWS-shaped traffic without recursively recording emulator admin polling.",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        // Only on the initial load; the list polls every 2s, and showing the
        // indeterminate bar on every silent refresh made the panel flash.
        if (state.loading && state.requests.isEmpty()) {
            item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        }
        state.errorMessage?.let { message ->
            item {
                Surface(color = MaterialTheme.colorScheme.errorContainer, shape = MaterialTheme.shapes.medium) {
                    Text(message, Modifier.fillMaxWidth().padding(12.dp))
                }
            }
        }
        item {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Search operation, path, or request ID") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(plane == RequestPlane.CONTROL, { plane = toggle(plane, RequestPlane.CONTROL) }, { Text("Control") })
                    FilterChip(plane == RequestPlane.DATA, { plane = toggle(plane, RequestPlane.DATA) }, { Text("Data") })
                    FilterChip(errorsOnly, { errorsOnly = !errorsOnly }, { Text("Errors") })
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(clientType == RequestClientType.UI, { clientType = toggle(clientType, RequestClientType.UI) }, { Text("UI") })
                    FilterChip(
                        clientType == RequestClientType.EXTERNAL,
                        { clientType = toggle(clientType, RequestClientType.EXTERNAL) },
                        { Text("External") },
                    )
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onRefresh) { Text("Refresh") }
                OutlinedButton(
                    onClick = { showClearConfirmation = true },
                    enabled = state.requests.isNotEmpty(),
                ) { Text("Clear all") }
            }
        }
        if (visibleRequests.isEmpty() && !state.loading) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                    Text(
                        if (state.requests.isEmpty()) {
                            "No requests yet. Use AWS CLI, curl, or a UI workflow to create the first record."
                        } else {
                            "No request matches the current filters."
                        },
                        Modifier.fillMaxWidth().padding(16.dp),
                    )
                }
            }
        }
        items(visibleRequests, key = RequestLogSummary::requestId) { request ->
            RequestRow(request, onClick = { onSelect(request.requestId) })
        }
    }
}

@Composable
private fun RequestRow(request: RequestLogSummary, onClick: () -> Unit) {
    val succeeded = request.statusCode in 200..399
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(request.method, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                Text(request.operation, Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = if (succeeded) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
                ) {
                    Text(
                        "${if (succeeded) "Success" else "Error"} ${request.statusCode}",
                        Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
            }
            Text(request.path, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            Text(
                "${request.plane.name.lowercase()} • ${request.clientType.name.lowercase()} • ${request.durationMillis} ms",
                style = MaterialTheme.typography.labelMedium,
            )
        }
    }
}

@Composable
private fun RequestDetail(
    detail: RequestLogDetail,
    maskedDetail: RequestLogDetail?,
    sensitiveDisplay: SensitiveDisplayState,
    onBack: (() -> Unit)?,
    onRevealData: () -> Unit,
    onOpenOperations: () -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            if (onBack != null) TextButton(onClick = onBack) { Text("Back to requests") }
            Text(detail.summary.operation, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
            Text(detail.summary.requestId, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        }
        item {
            Card(border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("HTTP transaction", fontWeight = FontWeight.SemiBold)
                    Text("${detail.summary.method} ${detail.summary.path}", fontFamily = FontFamily.Monospace)
                    Text("Status ${detail.summary.statusCode} • ${detail.summary.durationMillis} ms")
                    detail.summary.amzTarget?.let { Text("X-Amz-Target: $it", fontFamily = FontFamily.Monospace) }
                    detail.summary.errorType?.let { Text("Error type: $it") }
                    Text("Captured at ${detail.summary.timestampMillis} (Unix milliseconds)")
                }
            }
        }
        item { ProductionBoundaryNotice() }
        if (detail.requestHeaders.isNotEmpty()) {
            item {
                Text("Request headers", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    detail.requestHeaders.entries.joinToString("\n") { "${it.key}: ${it.value}" },
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        sensitiveBody(
            label = "Request body",
            body = detail.requestBody,
            maskedBody = maskedDetail?.requestBody,
            detail = detail,
            sensitiveDisplay = sensitiveDisplay,
            onRevealData = onRevealData,
        )
        sensitiveBody(
            label = "Response body",
            body = detail.responseBody,
            maskedBody = maskedDetail?.responseBody,
            detail = detail,
            sensitiveDisplay = sensitiveDisplay,
            onRevealData = onRevealData,
        )
        item {
            OutlinedButton(onClick = onOpenOperations) { Text("Open in Operations Lab") }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.sensitiveBody(
    label: String,
    body: String?,
    maskedBody: String?,
    detail: RequestLogDetail,
    sensitiveDisplay: SensitiveDisplayState,
    onRevealData: () -> Unit,
) {
    if (body == null && maskedBody == null) return
    item {
        SensitiveText(
            value = SensitiveValue(
                label = label,
                rawValue = if (detail.revealed) body.orEmpty() else "",
                maskedValue = maskedBody ?: body.orEmpty(),
                sensitivity = Sensitivity.AUTHENTICATION_DATA,
                byteLength = if (detail.revealed) body.orEmpty().encodeToByteArray().size else 0,
                fingerprint = "",
                productionExplanation = "Production systems restrict access to raw payment cryptographic payloads. " +
                    "This teaching emulator stores them encrypted and reveals them only on request.",
            ),
            globallyRevealed = sensitiveDisplay.revealAll,
            maskGeneration = sensitiveDisplay.maskGeneration,
            rawAvailable = detail.revealed,
            onRevealData = onRevealData,
        )
    }
}

@Composable
private fun ProductionBoundaryNotice() {
    Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.medium) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Emulator visibility", fontWeight = FontWeight.SemiBold)
            Text(
                "Raw request and response values are available here for comparison and learning. " +
                    "AWS Payment Cryptography and production HSM workflows deliberately limit this visibility.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun EmptyRequestDetail(modifier: Modifier) {
    Column(
        modifier = modifier.fillMaxSize().padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("Select a request to inspect its HTTP exchange and sensitive-value boundary.")
    }
}

private fun <T> toggle(current: T?, selected: T): T? = if (current == selected) null else selected
