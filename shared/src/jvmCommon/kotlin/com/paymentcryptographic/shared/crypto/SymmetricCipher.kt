package com.paymentcryptographic.shared.crypto

import com.paymentcryptographic.shared.model.KeyAlgorithm
import org.bouncycastle.jce.provider.BouncyCastleProvider
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object SymmetricCipher {

    private val supportedModes =
        setOf("ECB", "CBC", "CFB", "CFB1", "CFB8", "CFB64", "CFB128", "OFB")

    fun encrypt(algorithm: KeyAlgorithm, key: ByteArray, mode: String, iv: ByteArray?, data: ByteArray): ByteArray =
        process(Cipher.ENCRYPT_MODE, algorithm, key, mode, iv, data)

    fun decrypt(algorithm: KeyAlgorithm, key: ByteArray, mode: String, iv: ByteArray?, data: ByteArray): ByteArray =
        process(Cipher.DECRYPT_MODE, algorithm, key, mode, iv, data)

    private fun process(
        opMode: Int,
        algorithm: KeyAlgorithm,
        key: ByteArray,
        mode: String,
        iv: ByteArray?,
        data: ByteArray,
    ): ByteArray {
        CryptoBootstrap.install()
        require(mode in supportedModes) { "Unsupported encryption mode: $mode" }

        val cipherName = if (algorithm.isTdes) "DESede" else "AES"
        val blockSize = if (algorithm.isTdes) 8 else 16
        if (mode == "ECB" || mode == "CBC") {
            require(data.isNotEmpty() && data.size % blockSize == 0) {
                "Data length must be a non-zero multiple of $blockSize bytes for $cipherName $mode"
            }
        }

        val keySpec = SecretKeySpec(
            if (algorithm.isTdes) Kcv.expandTdesKey(key) else key,
            cipherName,
        )
        val cipher = Cipher.getInstance("$cipherName/$mode/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        if (mode == "ECB") {
            cipher.init(opMode, keySpec)
        } else {
            val ivBytes = iv ?: ByteArray(blockSize)
            require(ivBytes.size == blockSize) {
                "InitializationVector must be $blockSize bytes for $cipherName"
            }
            cipher.init(opMode, keySpec, IvParameterSpec(ivBytes))
        }
        return cipher.doFinal(data)
    }
}
