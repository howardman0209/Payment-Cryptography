package com.paymentcryptographic.shared.dataplane

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

@Serializable
data class SymmetricEncryptionAttributes(
    val Mode: String,
    val InitializationVector: String? = null,
    val PaddingType: String? = null,
)

/**
 * Union type: exactly one member should be set. Unsupported members are
 * parsed as raw JSON so we can reject them with a clear error.
 */
@Serializable
data class EncryptionDecryptionAttributes(
    val Symmetric: SymmetricEncryptionAttributes? = null,
    val Asymmetric: JsonObject? = null,
    val Dukpt: DukptEncryptionAttributes? = null,
    val Emv: JsonObject? = null,
)

/** Union type: plain Algorithm and DUKPT variants are supported; EMV is not yet. */
@Serializable
data class MacAttributes(
    val Algorithm: String? = null,
    val EmvMac: JsonObject? = null,
    val DukptIso9797Algorithm1: MacAlgorithmDukpt? = null,
    val DukptIso9797Algorithm3: MacAlgorithmDukpt? = null,
    val DukptCmac: MacAlgorithmDukpt? = null,
)

@Serializable
data class EncryptDataRequest(
    val PlainText: String,
    val EncryptionAttributes: EncryptionDecryptionAttributes,
    val WrappedKey: JsonObject? = null,
)

@Serializable
data class EncryptDataResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
    val CipherText: String,
)

@Serializable
data class DecryptDataRequest(
    val CipherText: String,
    val DecryptionAttributes: EncryptionDecryptionAttributes,
    val WrappedKey: JsonObject? = null,
)

@Serializable
data class DecryptDataResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
    val PlainText: String,
)

@Serializable
data class ReEncryptDataRequest(
    val OutgoingKeyIdentifier: String,
    val CipherText: String,
    val IncomingEncryptionAttributes: EncryptionDecryptionAttributes,
    val OutgoingEncryptionAttributes: EncryptionDecryptionAttributes,
)

@Serializable
data class ReEncryptDataResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
    val CipherText: String,
)

@Serializable
data class GenerateMacRequest(
    val KeyIdentifier: String,
    val MessageData: String,
    val GenerationAttributes: MacAttributes,
    val MacLength: Int? = null,
)

@Serializable
data class GenerateMacResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
    val Mac: String,
)

@Serializable
data class VerifyMacRequest(
    val KeyIdentifier: String,
    val MessageData: String,
    val Mac: String,
    val VerificationAttributes: MacAttributes,
    val MacLength: Int? = null,
)

@Serializable
data class VerifyMacResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
)
