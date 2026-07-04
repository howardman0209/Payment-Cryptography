package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import java.security.SecureRandom

object KeyMaterial {

    private val random = SecureRandom()

    fun generate(algorithm: KeyAlgorithm): ByteArray = when (algorithm) {
        KeyAlgorithm.TDES_2KEY -> randomBytes(16).also { fixDesParity(it) }
        KeyAlgorithm.TDES_3KEY -> randomBytes(24).also { fixDesParity(it) }
        KeyAlgorithm.AES_128 -> randomBytes(16)
        KeyAlgorithm.AES_192 -> randomBytes(24)
        KeyAlgorithm.AES_256 -> randomBytes(32)
        else -> throw IllegalArgumentException("Cannot generate symmetric material for $algorithm")
    }

    private fun randomBytes(count: Int) = ByteArray(count).also { random.nextBytes(it) }

    /** DES keys use odd parity: the LSB of each byte makes the bit count odd. */
    private fun fixDesParity(key: ByteArray) {
        for (i in key.indices) {
            val topBits = key[i].toInt() and 0xFE
            val lsb = if (Integer.bitCount(topBits) % 2 == 0) 1 else 0
            key[i] = (topBits or lsb).toByte()
        }
    }
}
