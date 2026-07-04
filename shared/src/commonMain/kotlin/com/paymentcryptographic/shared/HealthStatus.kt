package com.paymentcryptographic.shared

import kotlinx.serialization.Serializable

@Serializable
data class HealthStatus(
    val status: String,
    val platform: String,
    val securityProvider: String,
    val aesZeroKeyKcv: String,
)
