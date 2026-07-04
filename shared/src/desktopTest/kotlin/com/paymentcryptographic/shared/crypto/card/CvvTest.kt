package com.paymentcryptographic.shared.crypto.card

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class CvvTest {

    private val cvk = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()
    private val pan = "4012345678909"
    private val expiry = "2412"

    @Test
    fun `cvv is length decimal digits and deterministic`() {
        val cvv = Cvv.generate(cvk, KeyAlgorithm.TDES_2KEY, pan, expiry, "101", 3)
        assertEquals(3, cvv.length)
        assertTrue(cvv.all { it.isDigit() })
        assertEquals(cvv, Cvv.generate(cvk, KeyAlgorithm.TDES_2KEY, pan, expiry, "101", 3))
    }

    @Test
    fun `service code changes the cvv (cvv1 vs cvv2)`() {
        val cvv1 = Cvv.generate(cvk, KeyAlgorithm.TDES_2KEY, pan, expiry, "101", 3)
        val cvv2 = Cvv.generate(cvk, KeyAlgorithm.TDES_2KEY, pan, expiry, "000", 3)
        assertNotEquals(cvv1, cvv2)
    }

    @Test
    fun `validation data length is honored`() {
        assertEquals(5, Cvv.generate(cvk, KeyAlgorithm.TDES_2KEY, pan, expiry, "000", 5).length)
    }
}
