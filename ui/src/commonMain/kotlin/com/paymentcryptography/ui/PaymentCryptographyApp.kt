package com.paymentcryptography.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.paymentcryptography.shared.CapabilitySupport
import com.paymentcryptography.shared.EmulatorCapability
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun PaymentCryptographyApp(
    environment: AppEnvironment,
    gateway: HsmGateway,
    serverControl: ServerControl,
) {
    val overviewController = remember(gateway) { OverviewController(gateway) }
    val overviewState by overviewController.state.collectAsState()
    val requestLogController = remember(gateway) { RequestLogController(gateway) }
    val requestLogState by requestLogController.state.collectAsState()
    val keysController = remember(gateway) { KeysController(gateway) }
    val keysState by keysController.state.collectAsState()
    val operationsController = remember(gateway) { OperationsController(gateway) }
    val operationsState by operationsController.state.collectAsState()
    val sensitiveDisplayController = remember { SensitiveDisplayController() }
    val sensitiveDisplay by sensitiveDisplayController.state.collectAsState()
    val serverRunning by serverControl.isRunning.collectAsState()
    val scope = rememberCoroutineScope()
    var destination by remember { mutableStateOf(AppDestination.OVERVIEW) }
    var showRevealConfirmation by remember { mutableStateOf(false) }
    var revealConfirmed by remember { mutableStateOf(false) }
    var showNewKeyDialog by remember { mutableStateOf(false) }

    LaunchedEffect(serverRunning) {
        if (serverRunning) overviewController.refresh() else overviewController.markServerStopped()
    }
    // Poll convention: one foreground load only when there is nothing to show yet
    // (initial entry), then silent polls forever. Silent refreshes never toggle
    // loading and keep the last good data on failure, so neither steady-state
    // polling nor a repeatedly-failing server can flicker the screen.
    LaunchedEffect(destination, serverRunning) {
        if (destination != AppDestination.REQUEST_LOG || !serverRunning) return@LaunchedEffect
        requestLogController.refresh(silent = requestLogState.requests.isNotEmpty())
        while (true) {
            delay(2_000)
            requestLogController.refresh(silent = true)
        }
    }
    LaunchedEffect(destination, serverRunning) {
        if (destination != AppDestination.KEYS || !serverRunning) return@LaunchedEffect
        keysController.refresh(silent = keysState.keys.isNotEmpty())
        while (true) {
            delay(3_000)
            keysController.refresh(silent = true)
        }
    }
    LaunchedEffect(destination, serverRunning) {
        if (destination != AppDestination.OPERATIONS || !serverRunning) return@LaunchedEffect
        operationsController.refreshKeys(silent = operationsState.keys.isNotEmpty())
        while (true) {
            delay(5_000)
            operationsController.refreshKeys(silent = true)
        }
    }
    LaunchedEffect(sensitiveDisplay.revealAll) {
        requestLogController.setSelectedReveal(sensitiveDisplay.revealAll)
        keysController.setMaterialReveal(sensitiveDisplay.revealAll)
    }
    DisposableEffect(gateway) {
        onDispose(gateway::close)
    }

    MaterialTheme {
        if (showNewKeyDialog) {
            NewKeyDialog(
                createError = keysState.createError,
                onGenerate = { form -> scope.launch { if (keysController.createKey(form)) { showNewKeyDialog = false; destination = AppDestination.KEYS } } },
                onImport = { request -> scope.launch { if (keysController.importClearKey(request)) { showNewKeyDialog = false; destination = AppDestination.KEYS } } },
                onDismiss = { showNewKeyDialog = false; keysController.clearCreateError() },
            )
        }
        if (showRevealConfirmation) {
            AlertDialog(
                onDismissRequest = { showRevealConfirmation = false },
                title = { Text("Reveal sensitive values?") },
                text = {
                    Text(
                        "This teaching emulator can reveal request bodies, protected cryptograms, and key-related " +
                            "values. Production payment cryptography systems deliberately restrict this visibility."
                    )
                },
                confirmButton = {
                    Button(onClick = {
                        showRevealConfirmation = false
                        revealConfirmed = true
                        sensitiveDisplayController.revealAll()
                    }) { Text("Reveal this session") }
                },
                dismissButton = {
                    TextButton(onClick = { showRevealConfirmation = false }) { Text("Keep masked") }
                },
            )
        }
        Surface(Modifier.fillMaxSize().safeDrawingPadding()) {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val compact = maxWidth < 760.dp
                Column {
                    AppHeader(
                        serverRunning = serverRunning,
                        compact = compact,
                        sensitiveDisplay = sensitiveDisplay,
                        onSensitiveAction = {
                            if (sensitiveDisplay.revealAll) {
                                sensitiveDisplayController.maskAll()
                            } else if (revealConfirmed) {
                                sensitiveDisplayController.revealAll()
                            } else {
                                showRevealConfirmation = true
                            }
                        },
                    )
                    HorizontalDivider()
                    if (!compact) {
                        Row(Modifier.fillMaxSize()) {
                            DestinationRail(destination, onSelect = { destination = it })
                            VerticalDivider(Modifier.fillMaxHeight())
                            DestinationContent(
                                destination = destination,
                                environment = environment,
                                serverRunning = serverRunning,
                                serverControl = serverControl,
                                overviewState = overviewState,
                                requestLogState = requestLogState,
                                keysState = keysState,
                                operationsState = operationsState,
                                sensitiveDisplay = sensitiveDisplay,
                                onRefresh = { scope.launch { overviewController.refresh() } },
                                onRefreshRequests = { scope.launch { requestLogController.refresh() } },
                                onSelectRequest = { requestId ->
                                    scope.launch { requestLogController.select(requestId, sensitiveDisplay.revealAll) }
                                },
                                onCloseRequest = requestLogController::closeDetail,
                                onRevealRequest = { scope.launch { requestLogController.setSelectedReveal(true) } },
                                onClearRequests = { scope.launch { requestLogController.clear() } },
                                onRefreshKeys = { scope.launch { keysController.refresh() } },
                                onSelectKey = { arn -> scope.launch { keysController.select(arn, sensitiveDisplay.revealAll) } },
                                onCloseKey = keysController::closeDetail,
                                onRevealKeyMaterial = { scope.launch { keysController.setMaterialReveal(true) } },
                                onKeyLifecycle = { operation -> scope.launch { keysController.lifecycle(operation) } },
                                onNewKey = { showNewKeyDialog = true },
                                onAddAlias = { alias -> scope.launch { keysController.addAlias(alias) } },
                                onRemoveAlias = { alias -> scope.launch { keysController.removeAlias(alias) } },
                                onAddTag = { k, v -> scope.launch { keysController.addTag(k, v) } },
                                onRemoveTag = { k -> scope.launch { keysController.removeTag(k) } },
                                onSetOperation = operationsController::setOperation,
                                onRunOperation = { inputs -> scope.launch { operationsController.run(inputs) } },
                                onOpenLabRequest = { id ->
                                    destination = AppDestination.REQUEST_LOG
                                    scope.launch { requestLogController.select(id, sensitiveDisplay.revealAll) }
                                },
                                onRevealTrace = { scope.launch { operationsController.revealTrace() } },
                                onNavigate = { destination = it },
                                compact = false,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    } else {
                        Column(Modifier.fillMaxSize()) {
                            DestinationContent(
                                destination = destination,
                                environment = environment,
                                serverRunning = serverRunning,
                                serverControl = serverControl,
                                overviewState = overviewState,
                                requestLogState = requestLogState,
                                keysState = keysState,
                                operationsState = operationsState,
                                sensitiveDisplay = sensitiveDisplay,
                                onRefresh = { scope.launch { overviewController.refresh() } },
                                onRefreshRequests = { scope.launch { requestLogController.refresh() } },
                                onSelectRequest = { requestId ->
                                    scope.launch { requestLogController.select(requestId, sensitiveDisplay.revealAll) }
                                },
                                onCloseRequest = requestLogController::closeDetail,
                                onRevealRequest = { scope.launch { requestLogController.setSelectedReveal(true) } },
                                onClearRequests = { scope.launch { requestLogController.clear() } },
                                onRefreshKeys = { scope.launch { keysController.refresh() } },
                                onSelectKey = { arn -> scope.launch { keysController.select(arn, sensitiveDisplay.revealAll) } },
                                onCloseKey = keysController::closeDetail,
                                onRevealKeyMaterial = { scope.launch { keysController.setMaterialReveal(true) } },
                                onKeyLifecycle = { operation -> scope.launch { keysController.lifecycle(operation) } },
                                onNewKey = { showNewKeyDialog = true },
                                onAddAlias = { alias -> scope.launch { keysController.addAlias(alias) } },
                                onRemoveAlias = { alias -> scope.launch { keysController.removeAlias(alias) } },
                                onAddTag = { k, v -> scope.launch { keysController.addTag(k, v) } },
                                onRemoveTag = { k -> scope.launch { keysController.removeTag(k) } },
                                onSetOperation = operationsController::setOperation,
                                onRunOperation = { inputs -> scope.launch { operationsController.run(inputs) } },
                                onOpenLabRequest = { id ->
                                    destination = AppDestination.REQUEST_LOG
                                    scope.launch { requestLogController.select(id, sensitiveDisplay.revealAll) }
                                },
                                onRevealTrace = { scope.launch { operationsController.revealTrace() } },
                                onNavigate = { destination = it },
                                compact = true,
                                modifier = Modifier.weight(1f),
                            )
                            HorizontalDivider()
                            CompactDestinationBar(destination, onSelect = { destination = it })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppHeader(
    serverRunning: Boolean,
    compact: Boolean,
    sensitiveDisplay: SensitiveDisplayState,
    onSensitiveAction: () -> Unit,
) {
    if (compact) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Payment Cryptography",
                    modifier = Modifier.weight(1f),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                StatusBadge(if (serverRunning) "Running" else "Stopped", serverRunning)
            }
            Text("AWS-compatible emulator and learning workbench", style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = onSensitiveAction) {
                Text(if (sensitiveDisplay.revealAll) "Mask all sensitive data" else "Reveal sensitive data")
            }
        }
    } else {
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
            OutlinedButton(onClick = onSensitiveAction) {
                Text(if (sensitiveDisplay.revealAll) "Mask all" else "Reveal sensitive data")
            }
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
    val primaryDestinations = listOf(
        AppDestination.OVERVIEW,
        AppDestination.KEYS,
        AppDestination.OPERATIONS,
        AppDestination.REQUEST_LOG,
    )
    val secondaryDestinations = listOf(
        AppDestination.KEY_EXCHANGE,
        AppDestination.LEARN,
        AppDestination.SETTINGS,
    )
    var menuExpanded by remember { mutableStateOf(false) }

    NavigationBar {
        primaryDestinations.forEach { destination ->
            NavigationBarItem(
                selected = destination == selected,
                onClick = { onSelect(destination) },
                icon = { Text(destination.shortLabel, fontWeight = FontWeight.Bold) },
                label = { Text(destination.compactLabel) },
            )
        }
        Box(Modifier.weight(1f)) {
            Column(
                modifier = Modifier.fillMaxWidth().clickable { menuExpanded = true }.padding(vertical = 12.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Surface(
                    shape = MaterialTheme.shapes.extraLarge,
                    color = if (selected in secondaryDestinations) {
                        MaterialTheme.colorScheme.secondaryContainer
                    } else {
                        Color.Transparent
                    },
                ) {
                    Text("•••", Modifier.padding(horizontal = 16.dp, vertical = 4.dp), fontWeight = FontWeight.Bold)
                }
                Text("More", style = MaterialTheme.typography.labelMedium)
            }
            DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                secondaryDestinations.forEach { destination ->
                    DropdownMenuItem(
                        text = { Text(destination.title) },
                        onClick = {
                            menuExpanded = false
                            onSelect(destination)
                        },
                    )
                }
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
    requestLogState: RequestLogUiState,
    keysState: KeysUiState,
    operationsState: OperationsUiState,
    sensitiveDisplay: SensitiveDisplayState,
    onRefresh: () -> Unit,
    onRefreshRequests: () -> Unit,
    onSelectRequest: (String) -> Unit,
    onCloseRequest: () -> Unit,
    onRevealRequest: () -> Unit,
    onClearRequests: () -> Unit,
    onRefreshKeys: () -> Unit,
    onSelectKey: (String) -> Unit,
    onCloseKey: () -> Unit,
    onRevealKeyMaterial: () -> Unit,
    onKeyLifecycle: (String) -> Unit,
    onNewKey: () -> Unit,
    onAddAlias: (String) -> Unit,
    onRemoveAlias: (String) -> Unit,
    onAddTag: (String, String) -> Unit,
    onRemoveTag: (String) -> Unit,
    onSetOperation: (LabOperation) -> Unit,
    onRunOperation: (OperationInputs) -> Unit,
    onOpenLabRequest: (String) -> Unit,
    onRevealTrace: () -> Unit,
    onNavigate: (AppDestination) -> Unit,
    compact: Boolean,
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
                compact = compact,
            )
            AppDestination.REQUEST_LOG -> RequestLogScreen(
                state = requestLogState,
                compact = compact,
                sensitiveDisplay = sensitiveDisplay,
                onRefresh = onRefreshRequests,
                onSelect = onSelectRequest,
                onCloseDetail = onCloseRequest,
                onRevealData = onRevealRequest,
                onClear = onClearRequests,
                onOpenOperations = { onNavigate(AppDestination.OPERATIONS) },
            )
            AppDestination.KEYS -> KeysScreen(
                state = keysState,
                compact = compact,
                sensitiveDisplay = sensitiveDisplay,
                onRefresh = onRefreshKeys,
                onSelect = onSelectKey,
                onCloseDetail = onCloseKey,
                onRevealMaterial = onRevealKeyMaterial,
                onLifecycle = onKeyLifecycle,
                onNewKey = onNewKey,
                onAddAlias = onAddAlias,
                onRemoveAlias = onRemoveAlias,
                onAddTag = onAddTag,
                onRemoveTag = onRemoveTag,
            )
            AppDestination.OPERATIONS -> OperationsLabScreen(
                state = operationsState,
                sensitiveDisplay = sensitiveDisplay,
                onSetOperation = onSetOperation,
                onRun = onRunOperation,
                onOpenRequest = onOpenLabRequest,
                onRevealTrace = onRevealTrace,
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
    compact: Boolean,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(if (compact) 16.dp else 24.dp),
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
                Metrics(state, compact)
            }
        }
        item {
            Text("Capabilities", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        }
        items(state.capabilities, key = EmulatorCapability::id) { capability ->
            CapabilityCard(capability)
        }
        item {
            QuickStarts(onNavigate, compact)
        }
        item {
            LearningNotice()
        }
    }
}

@Composable
private fun Metrics(state: OverviewUiState, compact: Boolean) {
    if (compact) {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricCard("Keys", state.keyCount.toString(), "Managed through AWS ListKeys", Modifier.fillMaxWidth())
            MetricCard("Provider", state.status?.securityProvider.orEmpty(), "Crypto implementation", Modifier.fillMaxWidth())
            MetricCard("AES KCV", state.status?.aesZeroKeyKcv.orEmpty(), "Zero-key self-test", Modifier.fillMaxWidth())
        }
    } else {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            MetricCard("Keys", state.keyCount.toString(), "Managed through AWS ListKeys", Modifier.weight(1f))
            MetricCard("Provider", state.status?.securityProvider.orEmpty(), "Crypto implementation", Modifier.weight(1f))
            MetricCard("AES KCV", state.status?.aesZeroKeyKcv.orEmpty(), "Zero-key self-test", Modifier.weight(1f))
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
private fun QuickStarts(onNavigate: (AppDestination) -> Unit, compact: Boolean) {
    ElevatedCard {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Quick starts", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            Text("The workflow destinations are scaffolded now and become interactive in later M8 slices.")
            if (compact) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { onNavigate(AppDestination.KEYS) },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Create an AES key") }
                    OutlinedButton(
                        onClick = { onNavigate(AppDestination.OPERATIONS) },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Encrypt sample data") }
                    OutlinedButton(
                        onClick = { onNavigate(AppDestination.KEY_EXCHANGE) },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Inspect TR-31") }
                }
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onNavigate(AppDestination.KEYS) }) { Text("Create an AES key") }
                    OutlinedButton(onClick = { onNavigate(AppDestination.OPERATIONS) }) { Text("Encrypt sample data") }
                    OutlinedButton(onClick = { onNavigate(AppDestination.KEY_EXCHANGE) }) { Text("Inspect TR-31") }
                }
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
