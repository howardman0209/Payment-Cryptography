package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class KcvTest {

    @Test
    fun `tdes kcv matches classic DES zero-key vector`() {
        // DES with an all-zero key encrypting an all-zero block yields
        // 8CA64DE9C1B123A7; TDES with all-zero halves degenerates to DES.
        assertEquals("8CA64D", Kcv.compute(KeyAlgorithm.TDES_3KEY, ByteArray(24)))
        assertEquals("8CA64D", Kcv.compute(KeyAlgorithm.TDES_2KEY, ByteArray(16)))
    }

    @Test
    fun `aes cmac kcv is deterministic and key-dependent`() {
        val key = ByteArray(16) { it.toByte() }
        val kcv = Kcv.compute(KeyAlgorithm.AES_128, key)
        assertEquals(6, kcv.length)
        assertEquals(kcv, Kcv.compute(KeyAlgorithm.AES_128, key))
        assertNotEquals(kcv, Kcv.compute(KeyAlgorithm.AES_128, ByteArray(16)))
    }

    @Test
    fun `two-key tdes expands as K1 K2 K1`() {
        val key = ByteArray(16) { it.toByte() }
        val expanded = Kcv.expandTdesKey(key)
        assertEquals(24, expanded.size)
        assertEquals(key.toList(), expanded.copyOf(16).toList())
        assertEquals(key.copyOf(8).toList(), expanded.copyOfRange(16, 24).toList())
    }
}
