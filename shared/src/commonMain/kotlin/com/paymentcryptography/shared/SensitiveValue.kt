package com.paymentcryptography.shared

import kotlinx.serialization.Serializable

@Serializable
enum class Sensitivity {
    SECRET_KEY_MATERIAL,
    AUTHENTICATION_DATA,
    CARDHOLDER_DATA,
    PROTECTED_CRYPTOGRAM,
    CERTIFICATE_MATERIAL,
    NON_SECRET_METADATA,
}

@Serializable
data class SensitiveValue(
    val label: String,
    val rawValue: String,
    val maskedValue: String,
    val sensitivity: Sensitivity,
    val byteLength: Int,
    val fingerprint: String,
    val productionExplanation: String,
)
