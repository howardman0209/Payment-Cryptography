package com.paymentcryptographic.shared.crypto.pin

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import java.security.SecureRandom

/**
 * ISO 9564 PIN block encoding/decoding for the clear (unencrypted) block.
 * Formats 0, 1, 3 produce an 8-byte block; format 4 produces a 16-byte block.
 * Encryption under the PEK (and the format-4 PAN diffusion) lives in
 * [PinBlockCipher].
 */
object PinBlock {

    private val random = SecureRandom()

    fun encodeClear(format: Int, pin: String, pan: String?, rnd: SecureRandom = random): ByteArray {
        require(pin.length in 4..12 && pin.all { it.isDigit() }) { "PIN must be 4-12 digits" }
        return when (format) {
            0 -> xor(pinField(pin, padNibble = 'F'), panField(pan))
            3 -> xor(pinField(pin) { (10 + rnd.nextInt(6)) }, panField(pan))
            1 -> format1Field(pin, rnd)
            4 -> encodeClearFormat4(pin, rnd)
            else -> throw IllegalArgumentException("Unsupported PIN block format $format")
        }
    }

    fun decodeClear(format: Int, block: ByteArray, pan: String?): String {
        val nibbles = when (format) {
            0, 3 -> xor(block, panField(pan)).toHexUpper()
            1, 4 -> block.toHexUpper()
            else -> throw IllegalArgumentException("Unsupported PIN block format $format")
        }
        val control = nibbles[0]
        val expected = when (format) { 4 -> '4'; 1 -> '1'; else -> '0' }
        require(control == expected) { "Malformed PIN block: control nibble ${control} != $expected" }
        val length = nibbles[1].digitToInt(16)
        require(length in 4..12) { "Invalid PIN length $length in block" }
        val pin = nibbles.substring(2, 2 + length)
        require(pin.all { it.isDigit() }) { "PIN block contains non-decimal digits" }
        return pin
    }

    /** ISO 4 PAN block: length indicator + 12 rightmost PAN digits, zero padded. */
    internal fun panBlockFormat4(pan: String): ByteArray {
        val digits = pan12(pan)
        return ("0$digits").padEnd(32, '0').hexToBytes()
    }

    // --- field builders ---

    private inline fun pinField(pin: String, pad: () -> Int): ByteArray {
        val sb = StringBuilder().append('0').append(pin.length.toString(16)).append(pin)
        while (sb.length < 16) sb.append(pad().toString(16))
        return sb.toString().hexToBytes()
    }

    private fun pinField(pin: String, padNibble: Char): ByteArray {
        val sb = StringBuilder().append('0').append(pin.length.toString(16)).append(pin)
        while (sb.length < 16) sb.append(padNibble)
        return sb.toString().hexToBytes()
    }

    private fun format1Field(pin: String, rnd: SecureRandom): ByteArray {
        val sb = StringBuilder().append('1').append(pin.length.toString(16)).append(pin)
        while (sb.length < 16) sb.append(rnd.nextInt(16).toString(16))
        return sb.toString().hexToBytes()
    }

    private fun encodeClearFormat4(pin: String, rnd: SecureRandom): ByteArray {
        val sb = StringBuilder().append('4').append(pin.length.toString(16)).append(pin)
        while (sb.length < 16) sb.append('A')
        repeat(16) { sb.append(rnd.nextInt(16).toString(16)) }
        return sb.toString().hexToBytes()
    }

    /** ISO 0/3 PAN field: 0000 followed by 12 rightmost PAN digits (excl. check digit). */
    private fun panField(pan: String?): ByteArray {
        requireNotNull(pan) { "PrimaryAccountNumber is required for this PIN block format" }
        return ("0000" + pan12(pan)).hexToBytes()
    }

    private fun pan12(pan: String): String {
        require(pan.length in 12..19 && pan.all { it.isDigit() }) { "PAN must be 12-19 digits" }
        return pan.dropLast(1).takeLast(12).padStart(12, '0')
    }

    private fun xor(a: ByteArray, b: ByteArray): ByteArray =
        ByteArray(a.size) { (a[it].toInt() xor b[it].toInt()).toByte() }
}
