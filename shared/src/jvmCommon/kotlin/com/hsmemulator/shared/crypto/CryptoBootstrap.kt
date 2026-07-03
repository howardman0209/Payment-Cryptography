package com.hsmemulator.shared.crypto

import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

object CryptoBootstrap {

    /**
     * Registers the full BouncyCastle provider. Android ships a stripped-down
     * provider under the same "BC" name, which must be removed first.
     * Returns a human-readable description of the installed provider.
     */
    fun install(): String {
        val existing = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
        if (existing != null && existing !is BouncyCastleProvider) {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        }
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
        return Security.getProvider(BouncyCastleProvider.PROVIDER_NAME).toString()
    }

    /**
     * KCV of the all-zero AES-128 key. Known answer: 66E94B.
     * Used as a smoke test that the full BC provider actually handles crypto.
     */
    fun aesZeroKeyKcv(): String {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(16), "AES"))
        return cipher.doFinal(ByteArray(16)).copyOf(3).joinToString("") { "%02X".format(it) }
    }
}
