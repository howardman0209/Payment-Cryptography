package com.paymentcryptographic.shared.crypto.asym

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import com.paymentcryptographic.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class EccKeyExchangeTest {

    @Test
    fun `X963 KDF matches the NIST CAVP known-answer vector`() {
        // NIST CAVP ANS X9.63-2001, SHA-256, no shared info, 128-bit output.
        val z = "96C05619D56C328AB95FE84B18264B08725B85E33FD34F08".hexToBytes()
        val derived = EccKeyExchange.deriveKey(z, ByteArray(0), "ANSI_X963", "SHA_256", 16)
        assertEquals("443024C3DAE66B95E6F5670601558F71", derived.toHexUpper())
    }

    @Test
    fun `X963 and SP800 KDF match independently computed vectors`() {
        val z = "00112233445566778899AABBCCDDEEFF".hexToBytes()
        val info = "A1B2C3D4".hexToBytes()
        assertEquals(
            "29E79425A1609FB4B36D4C2799888A01",
            EccKeyExchange.deriveKey(z, info, "ANSI_X963", "SHA_256", 16).toHexUpper(),
        )
        assertEquals(
            "29E79425A1609FB4B36D4C2799888A011D3AEF0E7F4293BD6A54F42E5747F9A9",
            EccKeyExchange.deriveKey(z, info, "ANSI_X963", "SHA_256", 32).toHexUpper(),
        )
        assertEquals(
            "D90B7DC0A38F37DC0F308716A8830FA4",
            EccKeyExchange.deriveKey(z, info, "NIST_SP800", "SHA_256", 16).toHexUpper(),
        )
        assertEquals(
            "B0BF87493F70908E6BEB4CFB94E6132D038EAD6BBFDE147C",
            EccKeyExchange.deriveKey(z, info, "NIST_SP800", "SHA_384", 24).toHexUpper(),
        )
    }

    @Test
    fun `both parties derive the same key from an ECDH exchange`() {
        val emulator = EccKeyExchange.generateKeyPair(KeyAlgorithm.ECC_NIST_P256)
        val sender = EccKeyExchange.generateKeyPair(KeyAlgorithm.ECC_NIST_P256)

        val zEmulator = EccKeyExchange.sharedSecret(emulator.private, sender.public)
        val zSender = EccKeyExchange.sharedSecret(sender.private, emulator.public)
        assertContentEquals(zEmulator, zSender)

        val info = "0102030405060708".hexToBytes()
        val k1 = EccKeyExchange.deriveKey(zEmulator, info, "ANSI_X963", "SHA_256", 32)
        val k2 = EccKeyExchange.deriveKey(zSender, info, "ANSI_X963", "SHA_256", 32)
        assertEquals(k1.toHexUpper(), k2.toHexUpper())
    }
}
