package com.paymentcryptographic.shared.crypto.pin

import com.paymentcryptographic.shared.crypto.SymmetricCipher
import com.paymentcryptographic.shared.crypto.VisaDecimalization
import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import com.paymentcryptographic.shared.model.KeyAlgorithm

/**
 * Visa PIN Verification Value (PVV). The Transformed Security Parameter is the
 * 11 rightmost PAN digits (excluding the check digit), the PIN verification key
 * index, and the leftmost 4 PIN digits; encrypted under the PVK and decimalized.
 */
object VisaPvv {

    fun generate(
        pvk: ByteArray,
        pvkAlgorithm: KeyAlgorithm,
        pan: String,
        pinVerificationKeyIndex: Int,
        pin: String,
    ): String {
        require(pin.length >= 4) { "Visa PVV requires at least a 4-digit PIN" }
        require(pinVerificationKeyIndex in 0..6) { "PinVerificationKeyIndex must be 0-6" }
        val pan11 = pan.dropLast(1).takeLast(11).padStart(11, '0')
        val tsp = pan11 + pinVerificationKeyIndex.toString() + pin.take(4)
        val encrypted = SymmetricCipher.encrypt(pvkAlgorithm, pvk, "ECB", null, tsp.hexToBytes())
        return VisaDecimalization.decimalize(encrypted.toHexUpper(), 4)
    }
}
