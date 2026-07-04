package com.paymentcryptographic.shared.crypto.pin

import com.paymentcryptographic.shared.crypto.KeyMaterial
import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import com.paymentcryptographic.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PinCryptoTest {

    @Test
    fun `iso format 0 clear block matches hand-computed vector`() {
        // PIN 1234, PAN 1122334455667788 (rightmost 12 excl. check = 233445566778)
        // pinField 041234FFFFFFFFFF xor panField 0000233445566778
        val block = PinBlock.encodeClear(0, "1234", "1122334455667788")
        assertEquals("041217CBBAA99887", block.toHexUpper())
        assertEquals("1234", PinBlock.decodeClear(0, block, "1122334455667788"))
    }

    @Test
    fun `pin block cipher round trips for all formats`() {
        val tdes = KeyMaterial.generate(KeyAlgorithm.TDES_2KEY)
        val aes = KeyMaterial.generate(KeyAlgorithm.AES_128)
        val pan = "43219876543210987"

        for (format in listOf(0, 1, 3)) {
            val enc = PinBlockCipher.encrypt(format, "142536", pan, tdes, KeyAlgorithm.TDES_2KEY)
            val pin = PinBlockCipher.decrypt(format, enc.hexToBytes(), pan, tdes, KeyAlgorithm.TDES_2KEY)
            assertEquals("142536", pin, "format $format round trip")
        }
        val enc4 = PinBlockCipher.encrypt(4, "142536", pan, aes, KeyAlgorithm.AES_128)
        assertEquals("142536", PinBlockCipher.decrypt(4, enc4.hexToBytes(), pan, aes, KeyAlgorithm.AES_128))
    }

    @Test
    fun `format 3 uses random fill so ciphertext varies`() {
        val tdes = KeyMaterial.generate(KeyAlgorithm.TDES_2KEY)
        val pan = "43219876543210987"
        val a = PinBlockCipher.encrypt(3, "1234", pan, tdes, KeyAlgorithm.TDES_2KEY)
        val b = PinBlockCipher.encrypt(3, "1234", pan, tdes, KeyAlgorithm.TDES_2KEY)
        assertTrue(a != b, "format 3 random fill should differ between calls")
    }

    @Test
    fun `ibm 3624 offset round trips`() {
        val pvk = KeyMaterial.generate(KeyAlgorithm.TDES_2KEY)
        val table = "0123456789012345"
        val natural = Ibm3624.naturalPin(pvk, KeyAlgorithm.TDES_2KEY, "112233445566", 'F', table, 4)
        assertEquals(4, natural.length)
        assertTrue(natural.all { it.isDigit() })

        val customerPin = "9012"
        val offset = Ibm3624.offset(natural, customerPin)
        assertEquals(customerPin, Ibm3624.pinFromOffset(natural, offset))
    }

    @Test
    fun `visa pvv is 4 digits and deterministic`() {
        val pvk = KeyMaterial.generate(KeyAlgorithm.TDES_2KEY)
        val pvv1 = VisaPvv.generate(pvk, KeyAlgorithm.TDES_2KEY, "43219876543210987", 1, "1234")
        val pvv2 = VisaPvv.generate(pvk, KeyAlgorithm.TDES_2KEY, "43219876543210987", 1, "1234")
        assertEquals(4, pvv1.length)
        assertTrue(pvv1.all { it.isDigit() })
        assertEquals(pvv1, pvv2)
    }
}
