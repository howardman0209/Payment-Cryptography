package com.paymentcryptographic.shared.crypto.pin

import com.paymentcryptographic.shared.crypto.SymmetricCipher
import com.paymentcryptographic.shared.crypto.toHexUpper
import com.paymentcryptographic.shared.model.KeyAlgorithm

/**
 * Encrypts/decrypts a PIN block under a PIN encryption key (PEK).
 * Formats 0/1/3 use TDES ECB on the 8-byte block; format 4 uses the ISO 9564-4
 * two-pass AES scheme with PAN diffusion.
 */
object PinBlockCipher {

    fun encrypt(
        format: Int,
        pin: String,
        pan: String?,
        pek: ByteArray,
        pekAlgorithm: KeyAlgorithm,
    ): String {
        val clear = PinBlock.encodeClear(format, pin, pan)
        val encrypted = if (format == 4) {
            requirePan(pan, format).let { encryptFormat4(clear, it, pek, pekAlgorithm) }
        } else {
            requireTdes(pekAlgorithm, format)
            SymmetricCipher.encrypt(pekAlgorithm, pek, "ECB", null, clear)
        }
        return encrypted.toHexUpper()
    }

    fun decrypt(
        format: Int,
        encryptedPinBlock: ByteArray,
        pan: String?,
        pek: ByteArray,
        pekAlgorithm: KeyAlgorithm,
    ): String {
        val clear = if (format == 4) {
            decryptFormat4(encryptedPinBlock, requirePan(pan, format), pek, pekAlgorithm)
        } else {
            requireTdes(pekAlgorithm, format)
            SymmetricCipher.decrypt(pekAlgorithm, pek, "ECB", null, encryptedPinBlock)
        }
        return PinBlock.decodeClear(format, clear, pan)
    }

    // ISO 9564-4: enc(enc(pinBlock) XOR panBlock)
    private fun encryptFormat4(clear: ByteArray, pan: String, pek: ByteArray, alg: KeyAlgorithm): ByteArray {
        requireAes(alg)
        val a = SymmetricCipher.encrypt(alg, pek, "ECB", null, clear)
        val b = xor(a, PinBlock.panBlockFormat4(pan))
        return SymmetricCipher.encrypt(alg, pek, "ECB", null, b)
    }

    private fun decryptFormat4(encrypted: ByteArray, pan: String, pek: ByteArray, alg: KeyAlgorithm): ByteArray {
        requireAes(alg)
        val b = SymmetricCipher.decrypt(alg, pek, "ECB", null, encrypted)
        val a = xor(b, PinBlock.panBlockFormat4(pan))
        return SymmetricCipher.decrypt(alg, pek, "ECB", null, a)
    }

    private fun requirePan(pan: String?, format: Int): String =
        requireNotNull(pan) { "PrimaryAccountNumber is required for ISO format $format" }

    private fun requireTdes(alg: KeyAlgorithm, format: Int) =
        require(alg.isTdes) { "ISO format $format requires a TDES PIN encryption key, got $alg" }

    private fun requireAes(alg: KeyAlgorithm) =
        require(alg.isAes) { "ISO format 4 requires an AES PIN encryption key, got $alg" }

    private fun xor(a: ByteArray, b: ByteArray): ByteArray =
        ByteArray(a.size) { (a[it].toInt() xor b[it].toInt()).toByte() }
}
