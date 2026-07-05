package com.paymentcryptography.shared.crypto

import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.model.KeyAlgorithm
import org.bouncycastle.jce.provider.BouncyCastleProvider
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object SymmetricCipher {

    private val supportedModes =
        setOf("ECB", "CBC", "CFB", "CFB1", "CFB8", "CFB64", "CFB128", "OFB")

    fun encrypt(
        algorithm: KeyAlgorithm,
        key: ByteArray,
        mode: String,
        iv: ByteArray?,
        data: ByteArray,
        trace: CryptoTraceCollector = NoOpCryptoTrace,
    ): ByteArray = process(Cipher.ENCRYPT_MODE, algorithm, key, mode, iv, data, trace)

    fun decrypt(
        algorithm: KeyAlgorithm,
        key: ByteArray,
        mode: String,
        iv: ByteArray?,
        data: ByteArray,
        trace: CryptoTraceCollector = NoOpCryptoTrace,
    ): ByteArray = process(Cipher.DECRYPT_MODE, algorithm, key, mode, iv, data, trace)

    private fun process(
        opMode: Int,
        algorithm: KeyAlgorithm,
        key: ByteArray,
        mode: String,
        iv: ByteArray?,
        data: ByteArray,
        trace: CryptoTraceCollector,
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

        val ivBytes = if (mode == "ECB") null else (iv ?: ByteArray(blockSize)).also {
            require(it.size == blockSize) { "InitializationVector must be $blockSize bytes for $cipherName" }
        }
        val keySpec = SecretKeySpec(
            if (algorithm.isTdes) Kcv.expandTdesKey(key) else key,
            cipherName,
        )
        val cipher = Cipher.getInstance("$cipherName/$mode/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        if (ivBytes == null) cipher.init(opMode, keySpec) else cipher.init(opMode, keySpec, IvParameterSpec(ivBytes))
        val result = cipher.doFinal(data)

        if (trace.enabled) {
            val encrypting = opMode == Cipher.ENCRYPT_MODE
            trace.step {
                title = "${if (encrypting) "Encrypt" else "Decrypt"} with $cipherName-${key.size * 8} $mode"
                explanation = "The clear key is loaded into the cipher and the ${data.size / blockSize} " +
                    "$blockSize-byte block(s) are transformed with NoPadding; the caller supplies aligned data."
                algorithmReference = if (algorithm.isTdes) "ANSI X9.52 / NIST SP 800-67 (TDEA)" else "NIST FIPS 197 (AES)"
                productionVisibility = "The clear key never leaves the HSM; only the ${if (encrypting) "cipher text" else "plain text"} is returned."
                input("Clear key", key, Sensitivity.SECRET_KEY_MATERIAL, "The raw symmetric key used for this operation.")
                note("Algorithm / mode", "$cipherName-${key.size * 8} / $mode")
                ivBytes?.let { input("Initialization vector", it, Sensitivity.NON_SECRET_METADATA, "Chaining IV; zero when the caller omits it.") }
                input(if (encrypting) "Input plain text" else "Input cipher text", data, if (encrypting) Sensitivity.CARDHOLDER_DATA else Sensitivity.PROTECTED_CRYPTOGRAM, "Input blocks fed to the cipher.")
                output(if (encrypting) "Output cipher text" else "Output plain text", result, if (encrypting) Sensitivity.PROTECTED_CRYPTOGRAM else Sensitivity.CARDHOLDER_DATA, "Result blocks produced by the cipher.")
            }
        }
        return result
    }
}
