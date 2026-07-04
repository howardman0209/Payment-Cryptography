package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails

class SymmetricCipherTest {

    @Test
    fun `aes-128 cbc matches NIST SP800-38A vector`() {
        val cipherText = SymmetricCipher.encrypt(
            algorithm = KeyAlgorithm.AES_128,
            key = "2B7E151628AED2A6ABF7158809CF4F3C".hexToBytes(),
            mode = "CBC",
            iv = "000102030405060708090A0B0C0D0E0F".hexToBytes(),
            data = "6BC1BEE22E409F96E93D7E117393172A".hexToBytes(),
        )
        assertEquals("7649ABAC8119B246CEE98E9B12E9197D", cipherText.toHexUpper())
    }

    @Test
    fun `tdes ecb roundtrip with default zero iv cbc`() {
        val key = KeyMaterial.generate(KeyAlgorithm.TDES_2KEY)
        val plainText = ByteArray(16) { it.toByte() }

        val ecb = SymmetricCipher.encrypt(KeyAlgorithm.TDES_2KEY, key, "ECB", null, plainText)
        assertContentEquals(plainText, SymmetricCipher.decrypt(KeyAlgorithm.TDES_2KEY, key, "ECB", null, ecb))

        val cbc = SymmetricCipher.encrypt(KeyAlgorithm.TDES_2KEY, key, "CBC", null, plainText)
        assertContentEquals(plainText, SymmetricCipher.decrypt(KeyAlgorithm.TDES_2KEY, key, "CBC", null, cbc))
    }

    @Test
    fun `block modes reject non block-aligned data`() {
        val key = KeyMaterial.generate(KeyAlgorithm.AES_128)
        assertFails { SymmetricCipher.encrypt(KeyAlgorithm.AES_128, key, "CBC", null, ByteArray(15)) }
        assertFails { SymmetricCipher.encrypt(KeyAlgorithm.AES_128, key, "ECB", null, ByteArray(0)) }
    }
}
