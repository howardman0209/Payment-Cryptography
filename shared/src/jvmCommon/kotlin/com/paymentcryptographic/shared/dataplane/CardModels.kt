package com.paymentcryptographic.shared.dataplane

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

@Serializable
data class CardVerificationValue1(
    val CardExpiryDate: String,
    val ServiceCode: String,
)

@Serializable
data class CardVerificationValue2(
    val CardExpiryDate: String,
)

@Serializable
data class CardGenerationAttributes(
    val CardVerificationValue1: CardVerificationValue1? = null,
    val CardVerificationValue2: CardVerificationValue2? = null,
    val AmexCardSecurityCodeVersion1: JsonObject? = null,
    val AmexCardSecurityCodeVersion2: JsonObject? = null,
    val CardHolderVerificationValue: JsonObject? = null,
    val DynamicCardVerificationCode: JsonObject? = null,
    val DynamicCardVerificationValue: JsonObject? = null,
)

@Serializable
data class CardVerificationAttributes(
    val CardVerificationValue1: CardVerificationValue1? = null,
    val CardVerificationValue2: CardVerificationValue2? = null,
    val AmexCardSecurityCodeVersion1: JsonObject? = null,
    val AmexCardSecurityCodeVersion2: JsonObject? = null,
    val CardHolderVerificationValue: JsonObject? = null,
    val DynamicCardVerificationCode: JsonObject? = null,
    val DynamicCardVerificationValue: JsonObject? = null,
)

@Serializable
data class GenerateCardValidationDataRequest(
    val KeyIdentifier: String,
    val PrimaryAccountNumber: String,
    val GenerationAttributes: CardGenerationAttributes,
    val ValidationDataLength: Int? = null,
)

@Serializable
data class GenerateCardValidationDataResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
    val ValidationData: String,
)

@Serializable
data class VerifyCardValidationDataRequest(
    val KeyIdentifier: String,
    val PrimaryAccountNumber: String,
    val ValidationData: String,
    val VerificationAttributes: CardVerificationAttributes,
)

@Serializable
data class VerifyCardValidationDataResponse(
    val KeyArn: String,
    val KeyCheckValue: String,
)
