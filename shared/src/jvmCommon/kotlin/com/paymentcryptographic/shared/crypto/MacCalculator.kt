package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.macs.CMac
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.jce.provider.BouncyCastleProvider
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object MacCalculator {

    fun calculate(
        algorithm: String,
        keyAlgorithm: KeyAlgorithm,
        key: ByteArray,
        message: ByteArray,
    ): ByteArray {
        CryptoBootstrap.install()
        return when (algorithm) {
            "ISO9797_ALGORITHM1" -> iso9797Algorithm1(key, message)
            "ISO9797_ALGORITHM3" -> iso9797Algorithm3(key, message)
            "CMAC" -> cmac(keyAlgorithm, key, message)
            "HMAC", "HMAC_SHA256" -> hmac("HmacSHA256", key, message)
            "HMAC_SHA224" -> hmac("HmacSHA224", key, message)
            "HMAC_SHA384" -> hmac("HmacSHA384", key, message)
            "HMAC_SHA512" -> hmac("HmacSHA512", key, message)
            else -> throw IllegalArgumentException("Unsupported MAC algorithm: $algorithm")
        }
    }

    /** ISO 9797-1 MAC algorithm 1: TDES CBC-MAC, zero IV, padding method 1. */
    private fun iso9797Algorithm1(key: ByteArray, message: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(Kcv.expandTdesKey(key), "DESede"),
            IvParameterSpec(ByteArray(8)),
        )
        val chained = cipher.doFinal(zeroPad(message, 8))
        return chained.copyOfRange(chained.size - 8, chained.size)
    }

    /**
     * ISO 9797-1 MAC algorithm 3 (retail MAC, ANSI X9.19): single-DES CBC-MAC
     * with the left key half, final block decrypted with the right half and
     * re-encrypted with the left half. Requires a 2-key TDES key.
     */
    private fun iso9797Algorithm3(key: ByteArray, message: ByteArray): ByteArray {
        require(key.size == 16) { "ISO9797_ALGORITHM3 requires a double-length (16-byte) key" }
        val left = SecretKeySpec(key.copyOfRange(0, 8), "DES")
        val right = SecretKeySpec(key.copyOfRange(8, 16), "DES")

        val cbc = Cipher.getInstance("DES/CBC/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cbc.init(Cipher.ENCRYPT_MODE, left, IvParameterSpec(ByteArray(8)))
        val chained = cbc.doFinal(zeroPad(message, 8))
        val intermediate = chained.copyOfRange(chained.size - 8, chained.size)

        val ecb = Cipher.getInstance("DES/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        ecb.init(Cipher.DECRYPT_MODE, right)
        val decrypted = ecb.doFinal(intermediate)
        ecb.init(Cipher.ENCRYPT_MODE, left)
        return ecb.doFinal(decrypted)
    }

    private fun cmac(keyAlgorithm: KeyAlgorithm, key: ByteArray, message: ByteArray): ByteArray {
        val engine = if (keyAlgorithm.isTdes) DESedeEngine() else AESEngine.newInstance()
        val mac = CMac(engine)
        mac.init(KeyParameter(if (keyAlgorithm.isTdes) Kcv.expandTdesKey(key) else key))
        mac.update(message, 0, message.size)
        return ByteArray(mac.macSize).also { mac.doFinal(it, 0) }
    }

    private fun hmac(algorithm: String, key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(key, algorithm))
        return mac.doFinal(message)
    }

    private fun zeroPad(message: ByteArray, blockSize: Int): ByteArray {
        if (message.isEmpty()) return ByteArray(blockSize)
        val remainder = message.size % blockSize
        return if (remainder == 0) message else message + ByteArray(blockSize - remainder)
    }
}
