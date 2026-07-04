package com.paymentcryptographic.shared.crypto.dukpt

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class TdesDukptTest {

    // Canonical ANSI X9.24-1 DUKPT test vector.
    private val bdk = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()

    @Test
    fun `ipek matches X9_24-1 known answer`() {
        val ipek = TdesDukpt.deriveIpek(bdk, "FFFF9876543210E00000".hexToBytes())
        assertEquals("6AC292FAA1315B4D858AB3A3D7D5933A", ipek.toHexUpper())
    }

    @Test
    fun `transaction key advances with counter`() {
        val k1 = TdesDukpt.deriveTransactionKey(bdk, "FFFF9876543210E00001".hexToBytes())
        val k2 = TdesDukpt.deriveTransactionKey(bdk, "FFFF9876543210E00002".hexToBytes())
        assertEquals(16, k1.size)
        assertNotEquals(k1.toHexUpper(), k2.toHexUpper())
    }

    @Test
    fun `variant keys differ by purpose`() {
        val ksn = "FFFF9876543210E00001".hexToBytes()
        val pin = TdesDukpt.deriveVariantKey(bdk, ksn, DukptVariant.PIN).toHexUpper()
        val mac = TdesDukpt.deriveVariantKey(bdk, ksn, DukptVariant.MAC_REQUEST).toHexUpper()
        val data = TdesDukpt.deriveVariantKey(bdk, ksn, DukptVariant.DATA_REQUEST).toHexUpper()
        assertNotEquals(pin, mac)
        assertNotEquals(pin, data)
        assertNotEquals(mac, data)
    }
}
