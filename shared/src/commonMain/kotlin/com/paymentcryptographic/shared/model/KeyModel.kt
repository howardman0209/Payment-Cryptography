package com.paymentcryptographic.shared.model

import kotlinx.serialization.Serializable

@Serializable
enum class KeyAlgorithm {
    TDES_2KEY, TDES_3KEY,
    AES_128, AES_192, AES_256,
    RSA_2048, RSA_3072, RSA_4096,
    ECC_NIST_P256, ECC_NIST_P384, ECC_NIST_P521;

    val isSymmetric: Boolean
        get() = this in listOf(TDES_2KEY, TDES_3KEY, AES_128, AES_192, AES_256)

    val isTdes: Boolean
        get() = this == TDES_2KEY || this == TDES_3KEY

    val isAes: Boolean
        get() = this in listOf(AES_128, AES_192, AES_256)

    val isEcc: Boolean
        get() = this in listOf(ECC_NIST_P256, ECC_NIST_P384, ECC_NIST_P521)
}

@Serializable
enum class KeyClass { SYMMETRIC_KEY, ASYMMETRIC_KEY_PAIR, PRIVATE_KEY, PUBLIC_KEY }

@Serializable
enum class KeyUsage {
    TR31_B0_BASE_DERIVATION_KEY,
    TR31_C0_CARD_VERIFICATION_KEY,
    TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY,
    TR31_D1_ASYMMETRIC_KEY_FOR_DATA_ENCRYPTION,
    TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS,
    TR31_E1_EMV_MKEY_CONFIDENTIALITY,
    TR31_E2_EMV_MKEY_INTEGRITY,
    TR31_E4_EMV_MKEY_DYNAMIC_NUMBERS,
    TR31_E5_EMV_MKEY_CARD_PERSONALIZATION,
    TR31_E6_EMV_MKEY_OTHER,
    TR31_K0_KEY_ENCRYPTION_KEY,
    TR31_K1_KEY_BLOCK_PROTECTION_KEY,
    TR31_K2_TR34_ASYMMETRIC_KEY,
    TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT,
    TR31_M1_ISO_9797_1_MAC_KEY,
    TR31_M3_ISO_9797_3_MAC_KEY,
    TR31_M6_ISO_9797_5_CMAC_KEY,
    TR31_M7_HMAC_KEY,
    TR31_P0_PIN_ENCRYPTION_KEY,
    TR31_P1_PIN_GENERATION_KEY,
    TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE,
    TR31_V1_IBM3624_PIN_VERIFICATION_KEY,
    TR31_V2_VISA_PIN_VERIFICATION_KEY,
}

@Serializable
data class KeyModesOfUse(
    val Encrypt: Boolean = false,
    val Decrypt: Boolean = false,
    val Wrap: Boolean = false,
    val Unwrap: Boolean = false,
    val Generate: Boolean = false,
    val Sign: Boolean = false,
    val Verify: Boolean = false,
    val DeriveKey: Boolean = false,
    val NoRestrictions: Boolean = false,
)

@Serializable
data class KeyAttributes(
    val KeyAlgorithm: KeyAlgorithm,
    val KeyClass: KeyClass,
    val KeyUsage: KeyUsage,
    val KeyModesOfUse: KeyModesOfUse,
)

@Serializable
enum class KeyCheckValueAlgorithm { CMAC, ANSI_X9_24 }

@Serializable
enum class KeyState { CREATE_IN_PROGRESS, CREATE_COMPLETE, DELETE_PENDING, DELETE_COMPLETE }

@Serializable
enum class KeyOrigin { AWS_PAYMENT_CRYPTOGRAPHY, EXTERNAL }
