package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import com.paymentcryptographic.shared.model.KeyCheckValueAlgorithm
import org.bouncycastle.jce.provider.BouncyCastleProvider
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Key check values per the AWS Payment Cryptography definition:
 * - TDES (ANSI_X9_24): encrypt 8 zero bytes, keep the 3 highest-order bytes.
 * - AES (CMAC): CMAC over 16 zero bytes, keep the 3 highest-order bytes.
 */
object Kcv {

    fun algorithmFor(algorithm: KeyAlgorithm): KeyCheckValueAlgorithm = when {
        algorithm.isTdes -> KeyCheckValueAlgorithm.ANSI_X9_24
        else -> KeyCheckValueAlgorithm.CMAC
    }

    fun compute(algorithm: KeyAlgorithm, keyMaterial: ByteArray): String {
        CryptoBootstrap.install()
        return when {
            algorithm.isTdes -> tdes(keyMaterial)
            algorithm.isAes -> aesCmac(keyMaterial)
            else -> throw IllegalArgumentException("KCV not supported for $algorithm")
        }
    }

    private fun tdes(keyMaterial: ByteArray): String {
        val cipher = Cipher.getInstance("DESede/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(expandTdesKey(keyMaterial), "DESede"))
        return cipher.doFinal(ByteArray(8)).toKcvHex()
    }

    private fun aesCmac(keyMaterial: ByteArray): String {
        val mac = Mac.getInstance("AESCMAC", BouncyCastleProvider.PROVIDER_NAME)
        mac.init(SecretKeySpec(keyMaterial, "AES"))
        return mac.doFinal(ByteArray(16)).toKcvHex()
    }

    /** JCE DESede always wants 24 bytes; a 2-key TDES key is K1 K2 K1. */
    fun expandTdesKey(keyMaterial: ByteArray): ByteArray = when (keyMaterial.size) {
        16 -> keyMaterial + keyMaterial.copyOf(8)
        24 -> keyMaterial
        else -> throw IllegalArgumentException("Invalid TDES key length ${keyMaterial.size}")
    }

    private fun ByteArray.toKcvHex(): String =
        copyOf(3).joinToString("") { "%02X".format(it) }
}
