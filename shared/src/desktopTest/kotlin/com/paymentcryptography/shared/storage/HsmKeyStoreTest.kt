package com.paymentcryptography.shared.storage

import com.paymentcryptography.shared.crypto.Kcv
import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.model.KeyAttributes
import com.paymentcryptography.shared.model.KeyClass
import com.paymentcryptography.shared.model.KeyModesOfUse
import com.paymentcryptography.shared.model.KeyUsage
import com.paymentcryptography.shared.vault.Pkcs12KeyVault
import kotlinx.coroutines.runBlocking
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HsmKeyStoreTest {

    private fun newKeyStore(): HsmKeyStore {
        val dir = createTempDirectory("hsm-test")
        val database = createHsmDatabase(dir.resolve("hsm.db").toFile())
        val vault = Pkcs12KeyVault(dir.resolve("kek.p12").toFile(), "test".toCharArray())
        return HsmKeyStore(database, vault)
    }

    private val pekAttributes = KeyAttributes(
        KeyAlgorithm = KeyAlgorithm.AES_128,
        KeyClass = KeyClass.SYMMETRIC_KEY,
        KeyUsage = KeyUsage.TR31_P0_PIN_ENCRYPTION_KEY,
        KeyModesOfUse = KeyModesOfUse(Encrypt = true, Decrypt = true, Wrap = true, Unwrap = true),
    )

    @Test
    fun `create key persists metadata and recoverable material`() = runBlocking {
        val keyStore = newKeyStore()
        val created = keyStore.createSymmetricKey(pekAttributes)

        assertTrue(created.keyArn.startsWith("arn:aws:payment-cryptography:"))
        assertEquals("CREATE_COMPLETE", created.keyState)
        assertEquals("CMAC", created.keyCheckValueAlgorithm)

        // Unwrapped material must reproduce the stored KCV.
        val material = keyStore.keyMaterial(created.keyArn)
        assertEquals(16, material.size)
        assertEquals(created.keyCheckValue, Kcv.compute(KeyAlgorithm.AES_128, material))

        val loaded = keyStore.getKey(created.keyArn)
        assertEquals(created, loaded)
    }

    @Test
    fun `tdes key uses ansi x9 24 kcv`() = runBlocking {
        val keyStore = newKeyStore()
        val created = keyStore.createSymmetricKey(
            pekAttributes.copy(KeyAlgorithm = KeyAlgorithm.TDES_3KEY)
        )
        assertEquals("ANSI_X9_24", created.keyCheckValueAlgorithm)
        val material = keyStore.keyMaterial(created.keyArn)
        assertEquals(created.keyCheckValue, Kcv.compute(KeyAlgorithm.TDES_3KEY, material))
    }

    @Test
    fun `list and delete round trip`() = runBlocking {
        val keyStore = newKeyStore()
        val first = keyStore.createSymmetricKey(pekAttributes)
        val second = keyStore.createSymmetricKey(pekAttributes)
        assertEquals(listOf(first.keyArn, second.keyArn), keyStore.listKeys().map { it.keyArn })

        keyStore.deleteKey(first.keyArn)
        assertNull(keyStore.getKey(first.keyArn))
        assertEquals(listOf(second.keyArn), keyStore.listKeys().map { it.keyArn })
    }
}
