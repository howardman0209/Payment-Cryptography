package com.paymentcryptography.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.paymentcryptography.shared.CapabilitySupport
import com.paymentcryptography.shared.EmulatorCapability
import kotlinx.coroutines.launch

@Composable
fun PaymentCryptographyApp(
    environment: AppEnvironment,
    gateway: HsmGateway,
    serverControl: ServerControl,
) {
    val overviewController = remember(gateway) { OverviewController(gateway) }
    val overviewState by overviewController.state.collectAsState()
    val serverRunning by serverControl.isRunning.collectAsState()
    val scope = rememberCoroutineScope()
    var destination by remember { mutableStateOf(AppDestination.OVERVIEW) }

    LaunchedEffect(serverRunning) {
        if (serverRunning) overviewController.refresh() else overviewController.markServerStopped()
    }
    DisposableEffect(gateway) {
        onDispose(gateway::close)
    }

    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column {
                AppHeader(serverRunning)
                HorizontalDivider()
                BoxWithConstraints(Modifier.fillMaxSize()) {
                    if (maxWidth >= 760.dp) {
                        Row(Modifier.fillMaxSize()) {
                            DestinationRail(destination, onSelect = { destination = it })
                            VerticalDivider(Modifier.fillMaxHeight())
                            DestinationContent(
                                destination = destination,
                                environment = environment,
                                serverRunning = serverRunning,
                                serverControl = serverControl,
                                overviewState = overviewState,
                                onRefresh = { scope.launch { overviewController.refresh() } },
                                onNavigate = { destination = it },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    } else {
                        Column(Modifier.fillMaxSize()) {
                            CompactDestinationBar(destination, onSelect = { destination = it })
                            HorizontalDivider()
                            DestinationContent(
                                destination = destination,
                                environment = environment,
                                serverRunning = serverRunning,
                                serverControl = serverControl,
                                overviewState = overviewState,
                                onRefresh = { scope.launch { overviewController.refresh() } },
                                onNavigate = { destination = it },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppHeader(serverRunning: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(Modifier.weight(1f)) {
            Text("Payment Cryptography", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            Text("AWS-compatible emulator and learning workbench", style = MaterialTheme.typography.bodySmall)
        }
        StatusBadge(if (serverRunning) "Server running" else "Server stopped", serverRunning)
        Surface(
            shape = MaterialTheme.shapes.small,
            color = MaterialTheme.colorScheme.surfaceVariant,
        ) {
            Text("Sensitive data masked", Modifier.padding(horizontal = 10.dp, vertical = 6.dp))
        }
    }
}

@Composable
private fun DestinationRail(selected: AppDestination, onSelect: (AppDestination) -> Unit) {
    NavigationRail(Modifier.width(116.dp)) {
        Spacer(Modifier.height(12.dp))
        AppDestination.entries.forEach { destination ->
            NavigationRailItem(
                selected = destination == selected,
                onClick = { onSelect(destination) },
                icon = { Text(destination.shortLabel, fontWeight = FontWeight.Bold) },
                label = { Text(destination.title) },
                alwaysShowLabel = false,
            )
        }
    }
}

@Composable
private fun CompactDestinationBar(selected: AppDestination, onSelect: (AppDestination) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(8.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        AppDestination.entries.forEach { destination ->
            if (destination == selected) {
                Button(onClick = { onSelect(destination) }) { Text(destination.title) }
            } else {
                TextButton(onClick = { onSelect(destination) }) { Text(destination.title) }
            }
        }
    }
}

@Composable
private fun DestinationContent(
    destination: AppDestination,
    environment: AppEnvironment,
    serverRunning: Boolean,
    serverControl: ServerControl,
    overviewState: OverviewUiState,
    onRefresh: () -> Unit,
    onNavigate: (AppDestination) -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(modifier) {
        when (destination) {
            AppDestination.OVERVIEW -> OverviewScreen(
                environment = environment,
                serverRunning = serverRunning,
                serverControl = serverControl,
                state = overviewState,
                onRefresh = onRefresh,
                onNavigate = onNavigate,
            )
            else -> PlaceholderScreen(destination)
        }
    }
}

@Composable
private fun OverviewScreen(
    environment: AppEnvironment,
    serverRunning: Boolean,
    serverControl: ServerControl,
    state: OverviewUiState,
    onRefresh: () -> Unit,
    onNavigate: (AppDestination) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text("Overview", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "See what the emulator supports, verify its crypto bootstrap, and start a guided workflow.",
                style = MaterialTheme.typography.bodyLarge,
            )
        }
        if (state.loading) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        item {
            ServerCard(environment, serverRunning, serverControl, state, onRefresh)
        }
        state.errorMessage?.let { message ->
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                ) {
                    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Connection status", fontWeight = FontWeight.SemiBold)
                        Text(message)
                        if (serverRunning) OutlinedButton(onClick = onRefresh) { Text("Retry") }
                    }
                }
            }
        }
        if (state.status != null) {
            item {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    MetricCard("Keys", state.keyCount.toString(), "Managed through AWS ListKeys", Modifier.weight(1f))
                    MetricCard("Provider", state.status.securityProvider, "Crypto implementation", Modifier.weight(1f))
                    MetricCard("AES KCV", state.status.aesZeroKeyKcv, "Zero-key self-test", Modifier.weight(1f))
                }
            }
        }
        item {
            Text("Capabilities", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        }
        items(state.capabilities, key = EmulatorCapability::id) { capability ->
            CapabilityCard(capability)
        }
        item {
            QuickStarts(onNavigate)
        }
        item {
            LearningNotice()
        }
    }
}

@Composable
private fun ServerCard(
    environment: AppEnvironment,
    serverRunning: Boolean,
    serverControl: ServerControl,
    state: OverviewUiState,
    onRefresh: () -> Unit,
) {
    ElevatedCard {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Local emulator", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(environment.baseUrl)
                }
                StatusBadge(if (serverRunning) "Running" else "Stopped", serverRunning)
            }
            Text("Platform: ${state.status?.platform ?: environment.platformLabel}")
            Text("Data directory: ${environment.dataDirectory}", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (serverRunning) {
                    OutlinedButton(onClick = serverControl.stop) { Text("Stop server") }
                    OutlinedButton(onClick = onRefresh, enabled = !state.loading) { Text("Refresh") }
                } else {
                    Button(onClick = serverControl.start) { Text("Start server") }
                }
            }
        }
    }
}

@Composable
private fun MetricCard(title: String, value: String, explanation: String, modifier: Modifier = Modifier) {
    Card(modifier, border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.labelLarge)
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(explanation, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun CapabilityCard(capability: EmulatorCapability) {
    ElevatedCard {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(capability.title, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                CapabilityBadge(capability.support)
            }
            Text(capability.area, style = MaterialTheme.typography.labelMedium)
            Text(capability.summary)
            Text(capability.operations.joinToString("  •  "), style = MaterialTheme.typography.bodySmall)
            capability.limitations.forEach { Text("Limitation: $it", style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@Composable
private fun CapabilityBadge(support: CapabilitySupport) {
    val label = when (support) {
        CapabilitySupport.SUPPORTED -> "Supported"
        CapabilitySupport.PARTIAL -> "Partial"
        CapabilitySupport.PLANNED -> "Planned"
    }
    Surface(
        shape = MaterialTheme.shapes.small,
        color = when (support) {
            CapabilitySupport.SUPPORTED -> MaterialTheme.colorScheme.primaryContainer
            CapabilitySupport.PARTIAL -> MaterialTheme.colorScheme.tertiaryContainer
            CapabilitySupport.PLANNED -> MaterialTheme.colorScheme.surfaceVariant
        },
    ) {
        Text(label, Modifier.padding(horizontal = 10.dp, vertical = 5.dp), style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
private fun StatusBadge(label: String, positive: Boolean) {
    Surface(
        shape = MaterialTheme.shapes.small,
        color = if (positive) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
    ) {
        Text(label, Modifier.padding(horizontal = 10.dp, vertical = 6.dp), style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
private fun QuickStarts(onNavigate: (AppDestination) -> Unit) {
    ElevatedCard {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Quick starts", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            Text("The workflow destinations are scaffolded now and become interactive in later M8 slices.")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { onNavigate(AppDestination.KEYS) }) { Text("Create an AES key") }
                OutlinedButton(onClick = { onNavigate(AppDestination.OPERATIONS) }) { Text("Encrypt sample data") }
                OutlinedButton(onClick = { onNavigate(AppDestination.KEY_EXCHANGE) }) { Text("Inspect TR-31") }
            }
        }
    }
}

@Composable
private fun LearningNotice() {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Learning boundary", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "This software emulator can reveal values that a production payment HSM deliberately keeps hidden. " +
                    "Every later lab labels AWS behavior, ANSI concepts, emulator behavior, and sensitive data explicitly."
            )
        }
    }
}

@Composable
private fun PlaceholderScreen(destination: AppDestination) {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(destination.title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
        Text("Planned for ${destination.milestone}")
        Text(
            "This destination is part of the shared application shell. Its workflow will be implemented in its own " +
                "independently verified M8 slice."
        )
    }
}
