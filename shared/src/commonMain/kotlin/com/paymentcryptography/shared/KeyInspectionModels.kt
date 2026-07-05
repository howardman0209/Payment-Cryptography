package com.paymentcryptography.shared

import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.model.KeyModesOfUse
import com.paymentcryptography.shared.model.KeyUsage
import kotlinx.serialization.Serializable

/**
 * Emulator-only clear-key inspection. AWS Payment Cryptography never exposes
 * clear symmetric key material; this teaching endpoint reveals it (masked by
 * default) so learners can relate KCVs, envelope-encryption, and derivations.
 */
@Serializable
data class ClearKeyMaterial(
    val keyArn: String,
    val keyAlgorithm: String,
    val keyClass: String,
    val keyUsage: String,
    val keyCheckValue: String,
    val keyCheckValueAlgorithm: String,
    val exportable: Boolean,
    val origin: String,
    val clearKey: SensitiveValue,
    val wrappedKey: SensitiveValue,
    val revealed: Boolean,
)

/** Emulator-only clear-key import (AWS has no clear-key import operation). */
@Serializable
data class ImportClearKeyRequest(
    val ClearKeyHex: String,
    val KeyAlgorithm: KeyAlgorithm,
    val KeyUsage: KeyUsage,
    val KeyModesOfUse: KeyModesOfUse,
    val Exportable: Boolean = true,
    val Enabled: Boolean = true,
    val Alias: String? = null,
)

@Serializable
data class ImportClearKeyResponse(
    val keyArn: String,
    val keyAlgorithm: String,
    val keyUsage: String,
    val keyCheckValue: String,
    val keyCheckValueAlgorithm: String,
    val exportable: Boolean,
    /** For TDES keys, whether every byte already carried odd parity (informational). */
    val oddParity: Boolean,
)
