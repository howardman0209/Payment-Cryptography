package com.paymentcryptographic.shared.crypto.keyblock

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Known-answer tests from the ANSI X9.143-2022 version B worked example (section 8.3.2.2). */
class TdesKeyBlockTest {

    private val kbpk = "DD7515F2BFC17F85CE48F3CA25CB21F6".hexToBytes()
    private val pinKey = "3F419E1CB7079442AA37474C2EFBF8B8".hexToBytes()

    // The example's key-length obfuscation padding (8 bytes) + cipher block padding (6 bytes).
    private val padding = "7CB920D261E9F3AA1C2965473CE2".hexToBytes()

    private val header = KeyBlockHeader(
        versionId = 'B', keyUsage = "P0", algorithm = 'T', modeOfUse = 'E',
        keyVersionNumber = "00", exportability = 'E',
    )

    @Test
    fun `KBEK and KBAK derivation match the standard`() {
        val keys = KeyBlockKdf.deriveTdes(kbpk)
        assertEquals("698832F8778A7CFCBC79559DAB07B88A", keys.encryptionKey.toHexUpper())
        assertEquals("DD6CEEC1782D8453671BF8358AF9DB47", keys.authenticationKey.toHexUpper())
    }

    @Test
    fun `wrap reproduces the worked-example key block`() {
        val keyBlock = TdesKeyBlock.wrap(kbpk, header, pinKey, padding)
        assertEquals(
            "B0096P0TE00E0000" +
                "D7ED9E189BC6F715125B265B149DF8FE218A396785608923D6197378386A3759" +
                "308FC49A2AA891BA",
            keyBlock,
        )
    }

    @Test
    fun `unwrap recovers the key and header`() {
        val keyBlock = TdesKeyBlock.wrap(kbpk, header, pinKey, padding)
        val unwrapped = TdesKeyBlock.unwrap(kbpk, keyBlock)
        assertEquals(pinKey.toHexUpper(), unwrapped.key.toHexUpper())
        assertEquals("P0", unwrapped.header.keyUsage)
        assertEquals('E', unwrapped.header.modeOfUse)
    }

    @Test
    fun `round trip with random padding for double-length key`() {
        val key = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()
        val block = TdesKeyBlock.wrap(kbpk, header.copy(keyUsage = "B0", modeOfUse = 'X'), key)
        assertEquals(key.toHexUpper(), TdesKeyBlock.unwrap(kbpk, block).key.toHexUpper())
    }

    @Test
    fun `tampered mac is rejected`() {
        val block = TdesKeyBlock.wrap(kbpk, header, pinKey, padding)
        val tampered = block.dropLast(1) + if (block.last() == '0') '1' else '0'
        assertFailsWith<IllegalArgumentException> { TdesKeyBlock.unwrap(kbpk, tampered) }
    }
}
