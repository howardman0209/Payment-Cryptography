package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals

class MacCalculatorTest {

    // RFC 4493 test key
    private val aesKey = "2B7E151628AED2A6ABF7158809CF4F3C".hexToBytes()

    @Test
    fun `aes cmac matches RFC 4493 vectors`() {
        assertEquals(
            "BB1D6929E95937287FA37D129B756746",
            MacCalculator.calculate("CMAC", KeyAlgorithm.AES_128, aesKey, ByteArray(0)).toHexUpper(),
        )
        assertEquals(
            "070A16B46B4D4144F79BDD9DD04A287C",
            MacCalculator.calculate(
                "CMAC",
                KeyAlgorithm.AES_128,
                aesKey,
                "6BC1BEE22E409F96E93D7E117393172A".hexToBytes(),
            ).toHexUpper(),
        )
    }

    @Test
    fun `retail mac matches ANSI X9 19 vector`() {
        val key = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()
        val message = "Now is the time for all ".encodeToByteArray()
        assertEquals(
            "A1C72E74EA3FA9B6",
            MacCalculator.calculate("ISO9797_ALGORITHM3", KeyAlgorithm.TDES_2KEY, key, message)
                .toHexUpper(),
        )
    }

    @Test
    fun `hmac sha256 is deterministic and key-dependent`() {
        val message = "test message".encodeToByteArray()
        val mac1 = MacCalculator.calculate("HMAC_SHA256", KeyAlgorithm.AES_256, ByteArray(32) { 1 }, message)
        val mac2 = MacCalculator.calculate("HMAC_SHA256", KeyAlgorithm.AES_256, ByteArray(32) { 1 }, message)
        val mac3 = MacCalculator.calculate("HMAC_SHA256", KeyAlgorithm.AES_256, ByteArray(32) { 2 }, message)
        assertEquals(32, mac1.size)
        assertEquals(mac1.toHexUpper(), mac2.toHexUpper())
        kotlin.test.assertNotEquals(mac1.toHexUpper(), mac3.toHexUpper())
    }
}
