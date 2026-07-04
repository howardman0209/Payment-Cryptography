package com.paymentcryptography.ui

import kotlinx.coroutines.flow.StateFlow

data class AppEnvironment(
    val baseUrl: String,
    val platformLabel: String,
    val dataDirectory: String,
)

data class ServerControl(
    val isRunning: StateFlow<Boolean>,
    val start: () -> Unit,
    val stop: () -> Unit,
)
