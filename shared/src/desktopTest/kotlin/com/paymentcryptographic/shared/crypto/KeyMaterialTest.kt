package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class KeyMaterialTest {

    @Test
    fun `generated key lengths match algorithms`() {
        assertEquals(16, KeyMaterial.generate(KeyAlgorithm.TDES_2KEY).size)
        assertEquals(24, KeyMaterial.generate(KeyAlgorithm.TDES_3KEY).size)
        assertEquals(16, KeyMaterial.generate(KeyAlgorithm.AES_128).size)
        assertEquals(24, KeyMaterial.generate(KeyAlgorithm.AES_192).size)
        assertEquals(32, KeyMaterial.generate(KeyAlgorithm.AES_256).size)
    }

    @Test
    fun `tdes keys have odd parity in every byte`() {
        repeat(20) {
            val key = KeyMaterial.generate(KeyAlgorithm.TDES_3KEY)
            key.forEach { byte ->
                assertTrue(
                    Integer.bitCount(byte.toInt() and 0xFF) % 2 == 1,
                    "Byte %02X does not have odd parity".format(byte),
                )
            }
        }
    }
}
