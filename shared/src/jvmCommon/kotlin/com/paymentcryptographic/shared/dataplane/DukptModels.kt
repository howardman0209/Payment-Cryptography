package com.paymentcryptographic.shared.dataplane

import kotlinx.serialization.Serializable

/** DUKPT attributes for EncryptData / DecryptData (Symmetric union member). */
@Serializable
data class DukptEncryptionAttributes(
    val KeySerialNumber: String,
    val Mode: String? = null,
    val DukptKeyDerivationType: String? = null,
    val DukptKeyVariant: String? = null,
    val InitializationVector: String? = null,
)

/** DUKPT attributes for GenerateMac / VerifyMac (MacAttributes union members). */
@Serializable
data class MacAlgorithmDukpt(
    val KeySerialNumber: String,
    val DukptKeyVariant: String,
    val DukptDerivationType: String? = null,
)

/** DUKPT attributes for VerifyPinData. */
@Serializable
data class DukptAttributes(
    val KeySerialNumber: String,
    val DukptDerivationType: String,
)

/** DUKPT attributes for TranslatePinData incoming/outgoing keys. */
@Serializable
data class DukptDerivationAttributes(
    val KeySerialNumber: String,
    val DukptKeyDerivationType: String? = null,
    val DukptKeyVariant: String? = null,
)
