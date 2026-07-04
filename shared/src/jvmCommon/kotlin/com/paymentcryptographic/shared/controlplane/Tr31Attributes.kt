package com.paymentcryptographic.shared.controlplane

import com.paymentcryptographic.shared.crypto.keyblock.KeyBlockHeader
import com.paymentcryptographic.shared.model.KeyAlgorithm
import com.paymentcryptographic.shared.model.KeyAttributes
import com.paymentcryptographic.shared.model.KeyClass
import com.paymentcryptographic.shared.model.KeyModesOfUse
import com.paymentcryptographic.shared.model.KeyUsage

/** Maps AWS key attributes to/from X9.143 / TR-31 key block header fields. */
object Tr31Attributes {

    fun header(attributes: KeyAttributes): KeyBlockHeader = KeyBlockHeader(
        versionId = 'D',
        keyUsage = tr31Usage(attributes.KeyUsage),
        algorithm = algorithmChar(attributes.KeyAlgorithm),
        modeOfUse = modeChar(attributes.KeyModesOfUse),
        keyVersionNumber = "00",
        exportability = 'E',
    )

    fun attributes(header: KeyBlockHeader, keyBytes: Int): KeyAttributes = KeyAttributes(
        KeyAlgorithm = algorithmOf(header.algorithm, keyBytes),
        KeyClass = KeyClass.SYMMETRIC_KEY,
        KeyUsage = keyUsageOf(header.keyUsage),
        KeyModesOfUse = modesOf(header.modeOfUse),
    )

    // The 2-char TR-31 usage code is embedded in the AWS enum name (TR31_<code>_...).
    private fun tr31Usage(usage: KeyUsage): String = usage.name.substring(5, 7)

    private fun keyUsageOf(code: String): KeyUsage =
        KeyUsage.entries.firstOrNull { it.name.substring(5, 7) == code }
            ?: throw IllegalArgumentException("Unsupported TR-31 key usage: $code")

    private fun algorithmChar(algorithm: KeyAlgorithm): Char = when {
        algorithm.isAes -> 'A'
        algorithm.isTdes -> 'T'
        else -> throw IllegalArgumentException("Algorithm $algorithm cannot be carried in a TR-31 key block")
    }

    private fun algorithmOf(char: Char, keyBytes: Int): KeyAlgorithm = when (char) {
        'A' -> when (keyBytes) {
            16 -> KeyAlgorithm.AES_128
            24 -> KeyAlgorithm.AES_192
            32 -> KeyAlgorithm.AES_256
            else -> throw IllegalArgumentException("Invalid AES key length $keyBytes")
        }
        'T' -> when (keyBytes) {
            16 -> KeyAlgorithm.TDES_2KEY
            24 -> KeyAlgorithm.TDES_3KEY
            else -> throw IllegalArgumentException("Invalid TDES key length $keyBytes")
        }
        else -> throw IllegalArgumentException("Unsupported TR-31 algorithm '$char'")
    }

    private fun modeChar(modes: KeyModesOfUse): Char = when {
        modes.NoRestrictions -> 'N'
        modes.Encrypt && modes.Decrypt -> 'B'
        modes.Wrap && modes.Unwrap -> 'B'
        modes.Encrypt || modes.Wrap -> 'E'
        modes.Decrypt || modes.Unwrap -> 'D'
        modes.Generate && modes.Verify -> 'C'
        modes.Generate -> 'G'
        modes.Verify -> 'V'
        modes.DeriveKey -> 'X'
        modes.Sign -> 'S'
        else -> 'N'
    }

    private fun modesOf(char: Char): KeyModesOfUse = when (char) {
        'B' -> KeyModesOfUse(Encrypt = true, Decrypt = true, Wrap = true, Unwrap = true)
        'E' -> KeyModesOfUse(Encrypt = true, Wrap = true)
        'D' -> KeyModesOfUse(Decrypt = true, Unwrap = true)
        'C' -> KeyModesOfUse(Generate = true, Verify = true)
        'G' -> KeyModesOfUse(Generate = true)
        'V' -> KeyModesOfUse(Verify = true)
        'X' -> KeyModesOfUse(DeriveKey = true)
        'S' -> KeyModesOfUse(Sign = true)
        'N' -> KeyModesOfUse(NoRestrictions = true)
        else -> throw IllegalArgumentException("Unsupported TR-31 mode of use '$char'")
    }
}
