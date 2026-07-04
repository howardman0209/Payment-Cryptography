package com.paymentcryptographic.shared.vault

import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse

class Pkcs12KeyVaultTest {

    private val password = "test-password".toCharArray()

    @Test
    fun `wrap then unwrap returns original material`() {
        val vault = newVault()
        val key = ByteArray(32) { it.toByte() }
        val wrapped = vault.wrap(key)
        assertFalse(wrapped.contentEquals(key))
        assertContentEquals(key, vault.unwrap(wrapped))
    }

    @Test
    fun `kek persists across vault instances`() {
        val file = createTempDirectory("vault").resolve("kek.p12").toFile()
        val key = ByteArray(24) { (it * 3).toByte() }
        val wrapped = Pkcs12KeyVault(file, password).wrap(key)
        // A fresh instance must load the same KEK from disk.
        assertContentEquals(key, Pkcs12KeyVault(file, password).unwrap(wrapped))
    }

    @Test
    fun `tampered ciphertext fails authentication`() {
        val vault = newVault()
        val wrapped = vault.wrap(ByteArray(16))
        wrapped[wrapped.size - 1] = (wrapped.last().toInt() xor 0x01).toByte()
        assertFails { vault.unwrap(wrapped) }
    }

    private fun newVault(): Pkcs12KeyVault =
        Pkcs12KeyVault(createTempDirectory("vault").resolve("kek.p12").toFile(), password)
}
