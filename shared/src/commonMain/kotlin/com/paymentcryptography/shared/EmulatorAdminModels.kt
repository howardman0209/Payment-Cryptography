package com.paymentcryptography.shared

import kotlinx.serialization.Serializable

@Serializable
data class EmulatorStatus(
    val running: Boolean,
    val serviceName: String,
    val platform: String,
    val port: Int,
    val securityProvider: String,
    val aesZeroKeyKcv: String,
)

@Serializable
enum class CapabilitySupport {
    SUPPORTED,
    PARTIAL,
    PLANNED,
}

@Serializable
data class EmulatorCapability(
    val id: String,
    val title: String,
    val area: String,
    val support: CapabilitySupport,
    val summary: String,
    val operations: List<String>,
    val limitations: List<String> = emptyList(),
)

@Serializable
data class EmulatorCapabilities(
    val capabilities: List<EmulatorCapability>,
)

@Serializable
data class EmulatorAdminError(val message: String)
