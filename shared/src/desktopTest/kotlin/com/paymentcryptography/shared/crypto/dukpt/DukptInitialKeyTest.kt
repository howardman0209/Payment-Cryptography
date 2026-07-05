package com.paymentcryptography.shared.crypto.dukpt

import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.crypto.toHexUpper
import com.paymentcryptography.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class DukptInitialKeyTest {

    @Test
    fun `TDES IPEK matches the X9_24-1 known answer`() {
        val derived = DukptInitialKey.derive(
            "0123456789ABCDEFFEDCBA9876543210".hexToBytes(),
            KeyAlgorithm.TDES_2KEY,
            "FFFF9876543210E00000",
        )

        assertEquals(KeyAlgorithm.TDES_2KEY, derived.algorithm)
        assertEquals("6AC292FAA1315B4D858AB3A3D7D5933A", derived.material.toHexUpper())
        derived.material.fill(0)
    }

    @Test
    fun `AES initial keys match X9_24-3 known answers`() {
        val cases = listOf(
            Triple(
                KeyAlgorithm.AES_128,
                "FEDCBA9876543210F1F1F1F1F1F1F1F1",
                "1273671EA26AC29AFA4D1084127652A1",
            ),
            Triple(
                KeyAlgorithm.AES_256,
                "FEDCBA9876543210F1F1F1F1F1F1F1F1FEDCBA9876543210F1F1F1F1F1F1F1F1",
                "CE9CE0C101D1138F97FB6CAD4DF045A7083D4EAE2D35A31789D01CCF0949550F",
            ),
        )

        cases.forEach { (algorithm, bdk, expected) ->
            val derived = DukptInitialKey.derive(
                bdk.hexToBytes(),
                algorithm,
                "123456789012345600000000",
            )
            assertEquals(algorithm, derived.algorithm)
            assertEquals(expected, derived.material.toHexUpper())
            derived.material.fill(0)
        }
    }

    @Test
    fun `initial key derivation rejects invalid BDK and KSN combinations`() {
        assertFailsWith<IllegalArgumentException> {
            DukptInitialKey.derive(ByteArray(24), KeyAlgorithm.TDES_3KEY, "FFFF9876543210E00000")
        }
        assertFailsWith<IllegalArgumentException> {
            DukptInitialKey.derive(ByteArray(16), KeyAlgorithm.AES_128, "FFFF9876543210E00000")
        }
    }
}
