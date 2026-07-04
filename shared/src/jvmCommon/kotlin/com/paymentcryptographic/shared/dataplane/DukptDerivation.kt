package com.paymentcryptographic.shared.dataplane

import com.paymentcryptographic.shared.crypto.dukpt.AesDukpt
import com.paymentcryptographic.shared.crypto.dukpt.DukptVariant
import com.paymentcryptographic.shared.crypto.dukpt.TdesDukpt
import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.model.KeyAlgorithm

/**
 * Dispatches DUKPT working-key derivation by BDK type: X9.24-1 (TDES, 10-byte
 * KSN) or X9.24-3 (AES, 12-byte KSN = 8-byte Initial Key ID + 4-byte counter).
 * The purpose (data/MAC/PIN) and AWS variant select the working key usage.
 */
object DukptDerivation {

    class Derived(val material: ByteArray, val algorithm: KeyAlgorithm)

    fun forData(bdk: ByteArray, bdkAlgorithm: KeyAlgorithm, ksn: String, derivationType: String?, variant: String?): Derived =
        if (bdkAlgorithm.isTdes) {
            tdes(bdk, ksn, DukptSupport.dataVariant(variant))
        } else {
            aes(bdk, bdkAlgorithm, ksn, derivationType, dataUsage(variant))
        }

    fun forMac(bdk: ByteArray, bdkAlgorithm: KeyAlgorithm, ksn: String, derivationType: String?, variant: String?): Derived =
        if (bdkAlgorithm.isTdes) {
            tdes(bdk, ksn, DukptSupport.macVariant(variant))
        } else {
            aes(bdk, bdkAlgorithm, ksn, derivationType, macUsage(variant))
        }

    fun forPin(bdk: ByteArray, bdkAlgorithm: KeyAlgorithm, ksn: String, derivationType: String?): Derived =
        if (bdkAlgorithm.isTdes) {
            tdes(bdk, ksn, DukptVariant.PIN)
        } else {
            aes(bdk, bdkAlgorithm, ksn, derivationType, AesDukpt.USAGE_PIN_ENCRYPTION)
        }

    private fun tdes(bdk: ByteArray, ksn: String, variant: DukptVariant): Derived =
        Derived(TdesDukpt.deriveVariantKey(bdk, DukptSupport.ksnBytes(ksn), variant), KeyAlgorithm.TDES_2KEY)

    private fun aes(bdk: ByteArray, bdkAlgorithm: KeyAlgorithm, ksn: String, derivationType: String?, usage: Int): Derived {
        val ksnBytes = ksn.hexToBytes()
        require(ksnBytes.size == 12) { "AES DUKPT requires a 12-byte KSN (24 hex digits); got ${ksnBytes.size} bytes" }
        val initialKeyId = ksnBytes.copyOf(8)
        val counter = ksnBytes.copyOfRange(8, 12).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }
        val deriveType = aesType(bdkAlgorithm)
        val workingType = derivationType?.let { parseType(it) } ?: deriveType
        val material = AesDukpt.deriveWorkingKey(bdk, deriveType, usage, workingType, initialKeyId, counter)
        return Derived(material, workingType.toKeyAlgorithm())
    }

    private fun dataUsage(variant: String?): Int = when (variant?.uppercase()) {
        "REQUEST" -> AesDukpt.USAGE_DATA_ENCRYPT
        "RESPONSE" -> AesDukpt.USAGE_DATA_DECRYPT
        null, "BIDIRECTIONAL" -> AesDukpt.USAGE_DATA_BOTH
        else -> throw IllegalArgumentException("Unknown DukptKeyVariant: $variant")
    }

    private fun macUsage(variant: String?): Int = when (variant?.uppercase()) {
        "REQUEST" -> AesDukpt.USAGE_MAC_GENERATION
        "RESPONSE" -> AesDukpt.USAGE_MAC_VERIFICATION
        null, "BIDIRECTIONAL" -> AesDukpt.USAGE_MAC_BOTH
        else -> throw IllegalArgumentException("Unknown DukptKeyVariant: $variant")
    }

    private fun aesType(bdkAlgorithm: KeyAlgorithm): AesDukpt.DeriveKeyType = when (bdkAlgorithm) {
        KeyAlgorithm.AES_128 -> AesDukpt.DeriveKeyType.AES_128
        KeyAlgorithm.AES_192 -> AesDukpt.DeriveKeyType.AES_192
        KeyAlgorithm.AES_256 -> AesDukpt.DeriveKeyType.AES_256
        else -> throw IllegalArgumentException("BDK algorithm $bdkAlgorithm is not an AES DUKPT base key")
    }

    private fun parseType(derivationType: String): AesDukpt.DeriveKeyType = when (derivationType) {
        "AES_128" -> AesDukpt.DeriveKeyType.AES_128
        "AES_192" -> AesDukpt.DeriveKeyType.AES_192
        "AES_256" -> AesDukpt.DeriveKeyType.AES_256
        "TDES_2KEY" -> AesDukpt.DeriveKeyType.TDES_2KEY
        "TDES_3KEY" -> AesDukpt.DeriveKeyType.TDES_3KEY
        else -> throw IllegalArgumentException("Unknown DukptKeyDerivationType: $derivationType")
    }

    private fun AesDukpt.DeriveKeyType.toKeyAlgorithm(): KeyAlgorithm = when (this) {
        AesDukpt.DeriveKeyType.AES_128 -> KeyAlgorithm.AES_128
        AesDukpt.DeriveKeyType.AES_192 -> KeyAlgorithm.AES_192
        AesDukpt.DeriveKeyType.AES_256 -> KeyAlgorithm.AES_256
        AesDukpt.DeriveKeyType.TDES_2KEY -> KeyAlgorithm.TDES_2KEY
        AesDukpt.DeriveKeyType.TDES_3KEY -> KeyAlgorithm.TDES_3KEY
    }
}
