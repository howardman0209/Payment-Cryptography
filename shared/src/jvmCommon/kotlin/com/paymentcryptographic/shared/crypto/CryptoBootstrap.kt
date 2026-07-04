package com.paymentcryptographic.shared.crypto

import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

object CryptoBootstrap {

    /**
     * Registers the full BouncyCastle provider. Android ships a stripped-down
     * provider under the same "BC" name, which must be removed first.
     *
     * BC is appended (not inserted at position 1): our crypto code requests
     * "BC" explicitly, and letting BC shadow the default providers breaks
     * both the JDK PKCS12 keystore (no SecretKey support in BC's PKCS12)
     * and Android Keystore cipher dispatch.
     *
     * Returns a human-readable description of the installed provider.
     */
    fun install(): String {
        val existing = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
        if (existing != null && existing !is BouncyCastleProvider) {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        }
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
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
