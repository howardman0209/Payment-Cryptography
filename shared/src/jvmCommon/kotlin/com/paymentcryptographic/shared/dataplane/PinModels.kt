package com.paymentcryptographic.shared.dataplane

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

// --- IBM 3624 / Visa attribute objects ---

@Serializable
data class Ibm3624NaturalPin(
    val DecimalizationTable: String,
    val PinValidationData: String,
    val PinValidationDataPadCharacter: String,
)

@Serializable
data class Ibm3624RandomPin(
    val DecimalizationTable: String,
    val PinValidationData: String,
    val PinValidationDataPadCharacter: String,
)

@Serializable
data class Ibm3624PinOffset(
    val EncryptedPinBlock: String,
    val DecimalizationTable: String,
    val PinValidationData: String,
    val PinValidationDataPadCharacter: String,
)

@Serializable
data class Ibm3624PinFromOffset(
    val DecimalizationTable: String,
    val PinValidationData: String,
    val PinValidationDataPadCharacter: String,
    val PinOffset: String,
)

@Serializable
data class Ibm3624PinVerification(
    val DecimalizationTable: String,
    val PinValidationData: String,
    val PinValidationDataPadCharacter: String,
    val PinOffset: String,
)

@Serializable
data class VisaPinVerificationValue(
    val EncryptedPinBlock: String,
    val PinVerificationKeyIndex: Int,
)

@Serializable
data class VisaPinVerification(
    val VerificationValue: String,
    val PinVerificationKeyIndex: Int,
)

// --- Union attributes ---

@Serializable
data class PinGenerationAttributes(
    val Ibm3624NaturalPin: Ibm3624NaturalPin? = null,
    val Ibm3624RandomPin: Ibm3624RandomPin? = null,
    val Ibm3624PinOffset: Ibm3624PinOffset? = null,
    val Ibm3624PinFromOffset: Ibm3624PinFromOffset? = null,
    val VisaPinVerificationValue: VisaPinVerificationValue? = null,
)

@Serializable
data class PinVerificationAttributes(
    val Ibm3624Pin: Ibm3624PinVerification? = null,
    val VisaPin: VisaPinVerification? = null,
)

@Serializable
data class TranslationIsoFormats(
    val IsoFormat0: TranslationIsoFormat034? = null,
    val IsoFormat1: JsonObject? = null,
    val IsoFormat3: TranslationIsoFormat034? = null,
    val IsoFormat4: TranslationIsoFormat034? = null,
)

@Serializable
data class TranslationIsoFormat034(val PrimaryAccountNumber: String)

@Serializable
data class PinData(
    val PinOffset: String? = null,
    val VerificationValue: String? = null,
)

// --- Requests / responses ---

@Serializable
data class GeneratePinDataRequest(
    val GenerationKeyIdentifier: String,
    val EncryptionKeyIdentifier: String,
    val GenerationAttributes: PinGenerationAttributes,
    val PinBlockFormat: String,
    val PinDataLength: Int? = null,
    val PrimaryAccountNumber: String? = null,
)

@Serializable
data class GeneratePinDataResponse(
    val GenerationKeyArn: String,
    val GenerationKeyCheckValue: String,
    val EncryptionKeyArn: String,
    val EncryptionKeyCheckValue: String,
    val EncryptedPinBlock: String,
    val PinData: PinData,
)

@Serializable
data class VerifyPinDataRequest(
    val VerificationKeyIdentifier: String,
    val EncryptionKeyIdentifier: String,
    val EncryptedPinBlock: String,
    val VerificationAttributes: PinVerificationAttributes,
    val PinBlockFormat: String,
    val PinDataLength: Int? = null,
    val PrimaryAccountNumber: String? = null,
    val DukptAttributes: DukptAttributes? = null,
)

@Serializable
data class VerifyPinDataResponse(
    val VerificationKeyArn: String,
    val VerificationKeyCheckValue: String,
    val EncryptionKeyArn: String,
    val EncryptionKeyCheckValue: String,
)

@Serializable
data class TranslatePinDataRequest(
    val IncomingKeyIdentifier: String,
    val OutgoingKeyIdentifier: String,
    val EncryptedPinBlock: String,
    val IncomingTranslationAttributes: TranslationIsoFormats,
    val OutgoingTranslationAttributes: TranslationIsoFormats,
    val IncomingDukptAttributes: DukptDerivationAttributes? = null,
    val OutgoingDukptAttributes: DukptDerivationAttributes? = null,
)

@Serializable
data class TranslatePinDataResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
    val PinBlock: String,
)
