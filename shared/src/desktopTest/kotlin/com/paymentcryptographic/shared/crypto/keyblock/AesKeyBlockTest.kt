package com.paymentcryptographic.shared.crypto.keyblock

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Known-answer tests from the ANSI X9.143-2022 version D worked example (section 8.1.2). */
class AesKeyBlockTest {

    private val kbpk = "88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6".hexToBytes()
    private val pinKey = "3F419E1CB7079442AA37474C2EFBF8B8".hexToBytes()

    // The example's fixed obfuscation + cipher padding (30 bytes after the 2-byte length + 16-byte key).
    private val padding = "1A87BBFA2CFE78D383E5F4C6AA83473C1C2965473CE206BB855B01533782".hexToBytes()

    private val header = KeyBlockHeader(
        versionId = 'D', keyUsage = "P0", algorithm = 'A', modeOfUse = 'E',
        keyVersionNumber = "00", exportability = 'E',
    )

    @Test
    fun `KBEK and KBAK derivation match the standard`() {
        val keys = KeyBlockKdf.deriveAes(kbpk)
        assertEquals(
            "396C9382A6E2E66A088774E1D6E46541F5EAD67D7204F8DD0D7AE8FDA334D3AC",
            keys.encryptionKey.toHexUpper(),
        )
        assertEquals(
            "4EF24317696213840451890756757E573E0673483888F9B7F9B7517827F95022",
            keys.authenticationKey.toHexUpper(),
        )
    }

    @Test
    fun `wrap reproduces the worked-example key block`() {
        val keyBlock = AesKeyBlock.wrap(kbpk, header, pinKey, padding)
        assertEquals(
            "D0144P0AE00E0000" +
                "2C77FA3F4A553BED6E88AE5C172A4166E3D4ACA8E2AC71C158A476FAC12C13C3829DE55D3AB54C48F4C4FEF7AC75E90F" +
                "C47F1B77E7B19A73ED46E64410082557",
            keyBlock,
        )
    }

    @Test
    fun `unwrap recovers the key and header`() {
        val keyBlock = AesKeyBlock.wrap(kbpk, header, pinKey, padding)
        val unwrapped = AesKeyBlock.unwrap(kbpk, keyBlock)
        assertEquals(pinKey.toHexUpper(), unwrapped.key.toHexUpper())
        assertEquals("P0", unwrapped.header.keyUsage)
        assertEquals('E', unwrapped.header.modeOfUse)
    }

    @Test
    fun `round trip with random padding for AES-256 key`() {
        val key = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F".hexToBytes()
        val block = AesKeyBlock.wrap(kbpk, header.copy(keyUsage = "D0", algorithm = 'A', modeOfUse = 'B'), key)
        assertEquals(key.toHexUpper(), AesKeyBlock.unwrap(kbpk, block).key.toHexUpper())
    }

    @Test
    fun `tampered mac is rejected`() {
        val block = AesKeyBlock.wrap(kbpk, header, pinKey, padding)
        val tampered = block.dropLast(1) + if (block.last() == '0') '1' else '0'
        assertFailsWith<IllegalArgumentException> { AesKeyBlock.unwrap(kbpk, tampered) }
    }
}
