package com.paymentcryptographic.shared.crypto.keyblock

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Known-answer tests from the ANSI X9.143-2022 version D optional-block example (section 8.2.1). */
class OptionalBlockTest {

    private val kbpk =
        "E38331FBACE33F0B8694ABA5DC611CA20831949FEB8988102147291578F704E1".hexToBytes()
    private val cvk =
        "8C326037F8910BBFDBC267E5101DFBF9480433028D5E67B34673440F8ACEC972".hexToBytes()

    // The example's 14-byte cipher-block padding after the 2-byte length + 32-byte key.
    private val padding = "1A87BBFA2CFE78D383E5F4C6AA83".hexToBytes()

    private val header = KeyBlockHeader(
        versionId = 'D', keyUsage = "C0", algorithm = 'A', modeOfUse = 'V',
        keyVersionNumber = "A1", exportability = 'N',
        optionalBlocks = listOf(
            OptionalBlock("KS", "VM9A"),
            OptionalBlock("TS", "2018-06-18T20:42:39.22"),
            // The PB padding block is added automatically by render().
        ),
    )

    @Test
    fun `header renders optional blocks and auto padding block`() {
        val rendered = header.render(blockSize = 16, payloadChars = 96, macChars = 32)
        assertEquals("D0192C0AVA1N0300KS08VM9ATS1A2018-06-18T20:42:39.22PB0E0000000000", rendered)
    }

    @Test
    fun `wrap reproduces the worked-example key block with optional blocks`() {
        val keyBlock = AesKeyBlock.wrap(kbpk, header, cvk, padding)
        assertEquals(
            "D0192C0AVA1N0300KS08VM9ATS1A2018-06-18T20:42:39.22PB0E0000000000" +
                "5FDAFA00A1E84F599C2EB51A1F7A767D5E42314F0E84A3FC1A7B84C1DE81114659E6306AD544208F68F15602BD3E12DA" +
                "0C7F9FC551F1C8E6385FAFC1F7B499F5",
            keyBlock,
        )
    }

    @Test
    fun `unwrap recovers the key and parses optional blocks`() {
        val keyBlock = AesKeyBlock.wrap(kbpk, header, cvk, padding)
        val unwrapped = AesKeyBlock.unwrap(kbpk, keyBlock)
        assertEquals(cvk.toHexUpper(), unwrapped.key.toHexUpper())
        val blocks = unwrapped.header.optionalBlocks
        assertEquals(3, blocks.size)
        assertEquals("KS" to "VM9A", blocks[0].id to blocks[0].data)
        assertEquals("TS" to "2018-06-18T20:42:39.22", blocks[1].id to blocks[1].data)
        assertEquals("PB", blocks[2].id)
    }

    @Test
    fun `TDES version B round trips with an optional block`() {
        val tdesKbpk = "DD7515F2BFC17F85CE48F3CA25CB21F6".hexToBytes()
        val bdk = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()
        val h = KeyBlockHeader(
            versionId = 'B', keyUsage = "B0", algorithm = 'T', modeOfUse = 'X',
            keyVersionNumber = "00", exportability = 'E',
            optionalBlocks = listOf(OptionalBlock("KS", "FFFF9876543210E00000")),
        )
        val block = TdesKeyBlock.wrap(tdesKbpk, h, bdk)
        val unwrapped = TdesKeyBlock.unwrap(tdesKbpk, block)
        assertEquals(bdk.toHexUpper(), unwrapped.key.toHexUpper())
        assertEquals("KS", unwrapped.header.optionalBlocks[0].id)
        assertEquals("FFFF9876543210E00000", unwrapped.header.optionalBlocks[0].data)
        // Header must be a multiple of the 8-byte TDES block size.
        assertEquals(0, unwrapped.header.headerCharLength % 8)
    }

    @Test
    fun `tampering with an optional block breaks the MAC`() {
        val keyBlock = AesKeyBlock.wrap(kbpk, header, cvk, padding)
        val tampered = keyBlock.replace("VM9A", "VM9B")
        assertFailsWith<IllegalArgumentException> { AesKeyBlock.unwrap(kbpk, tampered) }
    }
}
