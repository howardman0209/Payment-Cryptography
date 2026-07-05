package com.paymentcryptography.shared.crypto

import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.model.KeyAlgorithm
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
        trace: CryptoTraceCollector = NoOpCryptoTrace,
    ): ByteArray {
        CryptoBootstrap.install()
        val mac = when (algorithm) {
            "ISO9797_ALGORITHM1" -> iso9797Algorithm1(key, message)
            "ISO9797_ALGORITHM3" -> iso9797Algorithm3(key, message)
            "CMAC" -> cmac(keyAlgorithm, key, message)
            "HMAC", "HMAC_SHA256" -> hmac("HmacSHA256", key, message)
            "HMAC_SHA224" -> hmac("HmacSHA224", key, message)
            "HMAC_SHA384" -> hmac("HmacSHA384", key, message)
            "HMAC_SHA512" -> hmac("HmacSHA512", key, message)
            else -> throw IllegalArgumentException("Unsupported MAC algorithm: $algorithm")
        }
        if (trace.enabled) recordTrace(trace, algorithm, keyAlgorithm, key, message, mac)
        return mac
    }

    private fun recordTrace(
        trace: CryptoTraceCollector,
        algorithm: String,
        keyAlgorithm: KeyAlgorithm,
        key: ByteArray,
        message: ByteArray,
        mac: ByteArray,
    ) {
        val cbcMac = algorithm == "ISO9797_ALGORITHM1" || algorithm == "ISO9797_ALGORITHM3"
        trace.step {
            title = "Compute $algorithm"
            explanation = when {
                algorithm == "CMAC" -> "L = E_K(0), then subkeys K1/K2 are derived; the message is CBC-chained and the last block XORed with a subkey."
                cbcMac -> "The message is zero-padded to an 8-byte multiple and CBC-MAC chained under the key."
                else -> "The key and message feed a keyed hash (HMAC)."
            }
            algorithmReference = when {
                algorithm == "CMAC" -> "NIST SP 800-38B (CMAC)"
                cbcMac -> "ISO/IEC 9797-1"
                else -> "FIPS 198-1 (HMAC)"
            }
            productionVisibility = "The MAC key stays inside the HSM; callers receive only the MAC."
            input("Clear MAC key", key, Sensitivity.SECRET_KEY_MATERIAL, "The raw key used to authenticate the message.")
            note("Algorithm", algorithm)
            input("Message", message, Sensitivity.CARDHOLDER_DATA, "The exact bytes authenticated.")
            if (cbcMac) {
                input("Zero-padded message", zeroPad(message, 8), Sensitivity.CARDHOLDER_DATA, "Padding method 1: append zero bytes to an 8-byte multiple.")
            }
            if (algorithm == "CMAC") {
                val (k1, k2) = cmacSubkeys(keyAlgorithm, key)
                input("Subkey K1", k1, Sensitivity.SECRET_KEY_MATERIAL, "Applied when the final block is complete.")
                input("Subkey K2", k2, Sensitivity.SECRET_KEY_MATERIAL, "Applied when the final block is padded.")
            }
            output("MAC", mac, Sensitivity.PROTECTED_CRYPTOGRAM, "The final message authentication code.")
        }
    }

    /** Derive the CMAC subkeys K1/K2 (NIST SP 800-38B) for the trace only. */
    private fun cmacSubkeys(keyAlgorithm: KeyAlgorithm, key: ByteArray): Pair<ByteArray, ByteArray> {
        val blockSize = if (keyAlgorithm.isTdes) 8 else 16
        val rb = if (keyAlgorithm.isTdes) 0x1B else 0x87
        val cipherName = if (keyAlgorithm.isTdes) "DESede" else "AES"
        val cipher = Cipher.getInstance("$cipherName/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(if (keyAlgorithm.isTdes) Kcv.expandTdesKey(key) else key, cipherName),
        )
        val l = cipher.doFinal(ByteArray(blockSize))
        val k1 = shiftLeftXor(l, rb)
        val k2 = shiftLeftXor(k1, rb)
        return k1 to k2
    }

    private fun shiftLeftXor(input: ByteArray, rb: Int): ByteArray {
        val out = ByteArray(input.size)
        var carry = 0
        for (i in input.indices.reversed()) {
            val b = input[i].toInt() and 0xFF
            out[i] = ((b shl 1) or carry).toByte()
            carry = (b ushr 7) and 1
        }
        if ((input[0].toInt() and 0x80) != 0) out[out.size - 1] = (out[out.size - 1].toInt() xor rb).toByte()
        return out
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
