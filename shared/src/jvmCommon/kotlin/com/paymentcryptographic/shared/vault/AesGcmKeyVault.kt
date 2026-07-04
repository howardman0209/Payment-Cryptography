package com.paymentcryptographic.shared.vault

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AES-GCM wrap/unwrap shared by all platform vaults; only how the master
 * KEK is obtained differs per platform. Wire format: 12-byte IV || ciphertext.
 */
abstract class AesGcmKeyVault : KeyVault {

    protected abstract fun kek(): SecretKey

    final override fun wrap(plainKey: ByteArray): ByteArray {
        val iv = ByteArray(IV_LENGTH).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, kek(), GCMParameterSpec(TAG_BITS, iv))
        return iv + cipher.doFinal(plainKey)
    }

    final override fun unwrap(wrappedKey: ByteArray): ByteArray {
        require(wrappedKey.size > IV_LENGTH) { "Wrapped key too short" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val iv = wrappedKey.copyOf(IV_LENGTH)
        cipher.init(Cipher.DECRYPT_MODE, kek(), GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(wrappedKey, IV_LENGTH, wrappedKey.size - IV_LENGTH)
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LENGTH = 12
        const val TAG_BITS = 128
    }
}
