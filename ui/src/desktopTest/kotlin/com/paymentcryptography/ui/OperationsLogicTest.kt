package com.paymentcryptography.ui

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class OperationsLogicTest {

    private fun key(usage: String, modes: List<String>, enabled: Boolean = true, state: String = "CREATE_COMPLETE", cls: String = "SYMMETRIC_KEY") =
        KeyRow("arn/x", "AES_128", cls, usage, modes, state, enabled, true, "AWS_PAYMENT_CRYPTOGRAPHY", "ABC")

    @Test
    fun `data key compatibility for encrypt and decrypt`() {
        val dek = key("TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", listOf("Encrypt", "Decrypt"))
        assertTrue(KeyCompatibility.check(LabOperation.ENCRYPT, dek).compatible)
        assertTrue(KeyCompatibility.check(LabOperation.DECRYPT, dek).compatible)
        assertFalse(KeyCompatibility.check(LabOperation.GENERATE_MAC, dek).compatible)
    }

    @Test
    fun `encrypt needs the Encrypt mode`() {
        val decryptOnly = key("TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", listOf("Decrypt"))
        val result = KeyCompatibility.check(LabOperation.ENCRYPT, decryptOnly)
        assertFalse(result.compatible)
        assertNotNull(result.reason)
    }

    @Test
    fun `BDK is compatible with data and MAC via DUKPT`() {
        val bdk = key("TR31_B0_BASE_DERIVATION_KEY", listOf("DeriveKey"))
        assertTrue(KeyCompatibility.check(LabOperation.ENCRYPT, bdk).compatible)
        assertTrue(KeyCompatibility.check(LabOperation.GENERATE_MAC, bdk).compatible)
    }

    @Test
    fun `MAC keys match their algorithm family`() {
        val cmac = key("TR31_M6_ISO_9797_5_CMAC_KEY", listOf("Generate", "Verify"))
        assertTrue(KeyCompatibility.check(LabOperation.GENERATE_MAC, cmac).compatible)
        assertTrue(KeyCompatibility.check(LabOperation.VERIFY_MAC, cmac).compatible)
        assertFalse(KeyCompatibility.check(LabOperation.ENCRYPT, cmac).compatible)
    }

    @Test
    fun `disabled or asymmetric or pending keys are incompatible`() {
        val disabled = key("TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", listOf("Encrypt"), enabled = false)
        assertFalse(KeyCompatibility.check(LabOperation.ENCRYPT, disabled).compatible)
        val pending = key("TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", listOf("Encrypt"), state = "DELETE_PENDING")
        assertFalse(KeyCompatibility.check(LabOperation.ENCRYPT, pending).compatible)
        val ecc = key("TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT", listOf("DeriveKey"), cls = "ASYMMETRIC_KEY_PAIR")
        assertFalse(KeyCompatibility.check(LabOperation.ENCRYPT, ecc).compatible)
    }

    @Test
    fun `hex inspector validates and describes input`() {
        val good = HexInspector.inspect("00112233445566778899AABBCCDDEEFF")
        assertTrue(good.valid)
        assertEquals(16, good.byteLength)
        assertTrue(good.alignedToAesBlock)
        assertTrue(good.alignedToTdesBlock)

        val odd = HexInspector.inspect("ABC")
        assertFalse(odd.valid)
        assertNotNull(odd.error)

        val nonHex = HexInspector.inspect("GGGG")
        assertFalse(nonHex.valid)

        val eightBytes = HexInspector.inspect("0011223344556677")
        assertTrue(eightBytes.alignedToTdesBlock)
        assertFalse(eightBytes.alignedToAesBlock)

        assertEquals("A.", HexInspector.inspect("4100").asciiPreview)
    }
}
