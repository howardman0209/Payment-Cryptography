package com.paymentcryptographic.shared.crypto.pin

import com.paymentcryptographic.shared.crypto.SymmetricCipher
import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import com.paymentcryptographic.shared.model.KeyAlgorithm

/**
 * IBM 3624 PIN algorithm: derives a "natural" PIN from card validation data
 * encrypted under the PIN verification key, plus PIN offset arithmetic.
 */
object Ibm3624 {

    /**
     * Encrypt the validation data (padded to 16 hex digits) under the PVK,
     * decimalize the result, and take the leftmost [pinLength] digits.
     */
    fun naturalPin(
        pvk: ByteArray,
        pvkAlgorithm: KeyAlgorithm,
        validationData: String,
        padCharacter: Char,
        decimalizationTable: String,
        pinLength: Int,
    ): String {
        require(decimalizationTable.length == 16 && decimalizationTable.all { it.isDigit() }) {
            "DecimalizationTable must be 16 decimal digits"
        }
        require(validationData.length <= 16 && validationData.all { it.isHex() }) {
            "PinValidationData must be up to 16 hex digits"
        }
        val padded = validationData.padEnd(16, padCharacter)
        val encrypted = SymmetricCipher.encrypt(pvkAlgorithm, pvk, "ECB", null, padded.hexToBytes())
        return encrypted.toHexUpper()
            .take(pinLength)
            .map { decimalizationTable[it.digitToInt(16)] }
            .joinToString("")
    }

    /** Offset = (customer PIN − natural PIN) mod 10, per digit. */
    fun offset(naturalPin: String, customerPin: String): String {
        require(naturalPin.length == customerPin.length) { "PIN and natural PIN length mismatch" }
        return customerPin.indices.joinToString("") {
            ((customerPin[it].digitToInt() - naturalPin[it].digitToInt() + 10) % 10).toString()
        }
    }

    /** PIN = (natural PIN + offset) mod 10, per digit. */
    fun pinFromOffset(naturalPin: String, offset: String): String {
        require(naturalPin.length == offset.length) { "Offset and natural PIN length mismatch" }
        return naturalPin.indices.joinToString("") {
            ((naturalPin[it].digitToInt() + offset[it].digitToInt()) % 10).toString()
        }
    }

    private fun Char.isHex() = this in '0'..'9' || this in 'A'..'F' || this in 'a'..'f'
}
