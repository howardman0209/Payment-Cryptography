package com.hsmemulator.shared.crypto.pin

import com.hsmemulator.shared.crypto.SymmetricCipher
import com.hsmemulator.shared.crypto.hexToBytes
import com.hsmemulator.shared.crypto.toHexUpper
import com.hsmemulator.shared.model.KeyAlgorithm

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
        return decimalize(encrypted.toHexUpper())
    }

    /**
     * Visa decimalization: scan for decimal digits left to right; if fewer than
     * four are found, scan again taking hex digits A-F as 0-5.
     */
    private fun decimalize(hex: String): String {
        val result = StringBuilder()
        for (c in hex) {
            if (result.length == 4) break
            if (c in '0'..'9') result.append(c)
        }
        var i = 0
        while (result.length < 4 && i < hex.length) {
            val c = hex[i++]
            if (c in 'A'..'F') result.append(c.digitToInt(16) - 10)
        }
        return result.toString()
    }
}
