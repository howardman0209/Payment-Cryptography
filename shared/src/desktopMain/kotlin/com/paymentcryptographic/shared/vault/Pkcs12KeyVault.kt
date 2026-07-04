package com.paymentcryptographic.shared.vault

import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Master KEK held in a password-protected PKCS12 file. Desktop has no TEE;
 * this is a pragmatic protection level for a development/testing tool.
 */
class Pkcs12KeyVault(
    private val file: File,
    private val password: CharArray,
    private val keyAlias: String = DEFAULT_ALIAS,
) : AesGcmKeyVault() {

    private val masterKey: SecretKey by lazy { loadOrCreate() }

    override fun kek(): SecretKey = masterKey

    private fun loadOrCreate(): SecretKey {
        val keyStore = KeyStore.getInstance("PKCS12")
        if (file.exists()) {
            file.inputStream().use { keyStore.load(it, password) }
            (keyStore.getKey(keyAlias, password) as? SecretKey)?.let { return it }
        } else {
            keyStore.load(null, null)
        }

        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        keyStore.setEntry(
            keyAlias,
            KeyStore.SecretKeyEntry(key),
            KeyStore.PasswordProtection(password),
        )
        file.parentFile?.mkdirs()
        file.outputStream().use { keyStore.store(it, password) }
        return key
    }

    private companion object {
        const val DEFAULT_ALIAS = "payment-cryptographic-master-kek"
    }
}
