package com.paymentcryptographic.shared.crypto.dukpt

import com.paymentcryptographic.shared.crypto.CryptoBootstrap
import org.bouncycastle.jce.provider.BouncyCastleProvider
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * ANSI X9.24-3 AES DUKPT. Working keys are derived from the initial key (itself
 * derived from the BDK and the 8-byte Initial Key ID) by walking the set bits of
 * the 32-bit transaction counter, each step AES-ECB-encrypting a 16-byte
 * derivation-data block (NIST SP800-108 counter mode with AES-ECB per the spec).
 */
object AesDukpt {

    enum class DeriveKeyType(val algorithm: Int, val bits: Int) {
        TDES_2KEY(0x0000, 128),
        TDES_3KEY(0x0001, 192),
        AES_128(0x0002, 128),
        AES_192(0x0003, 192),
        AES_256(0x0004, 256);

        val bytes get() = bits / 8
        val blocks get() = (bytes + 15) / 16
    }

    // Key usage indicators (derivation-data bytes 2-3).
    const val USAGE_KEY_ENCRYPTION = 0x0002
    const val USAGE_PIN_ENCRYPTION = 0x1000
    const val USAGE_MAC_GENERATION = 0x2000
    const val USAGE_MAC_VERIFICATION = 0x2001
    const val USAGE_MAC_BOTH = 0x2002
    const val USAGE_DATA_ENCRYPT = 0x3000
    const val USAGE_DATA_DECRYPT = 0x3001
    const val USAGE_DATA_BOTH = 0x3002
    private const val USAGE_KEY_DERIVATION = 0x8000
    private const val USAGE_INITIAL_KEY = 0x8001

    fun deriveInitialKey(bdk: ByteArray, deriveKeyType: DeriveKeyType, initialKeyId: ByteArray): ByteArray {
        require(initialKeyId.size == 8) { "AES DUKPT Initial Key ID must be 8 bytes" }
        CryptoBootstrap.install()
        val data = createDerivationData(USAGE_INITIAL_KEY, deriveKeyType, initialKeyId, 0, initial = true)
        return deriveKey(bdk, deriveKeyType, data)
    }

    fun deriveWorkingKey(
        bdk: ByteArray,
        deriveKeyType: DeriveKeyType,
        workingKeyUsage: Int,
        workingKeyType: DeriveKeyType,
        initialKeyId: ByteArray,
        counter: Long,
    ): ByteArray {
        var derivationKey = deriveInitialKey(bdk, deriveKeyType, initialKeyId)
        var workingCounter = 0L
        var mask = 0x80000000L
        while (mask > 0) {
            if (counter and mask != 0L) {
                workingCounter = workingCounter or mask
                val data = createDerivationData(USAGE_KEY_DERIVATION, deriveKeyType, initialKeyId, workingCounter, false)
                derivationKey = deriveKey(derivationKey, deriveKeyType, data)
            }
            mask = mask shr 1
        }
        val data = createDerivationData(workingKeyUsage, workingKeyType, initialKeyId, counter, false)
        return deriveKey(derivationKey, workingKeyType, data)
    }

    private fun createDerivationData(
        keyUsage: Int,
        keyType: DeriveKeyType,
        initialKeyId: ByteArray,
        counter: Long,
        initial: Boolean,
    ): ByteArray {
        val data = ByteArray(16)
        data[0] = 0x01 // version
        data[1] = 0x01 // block counter; overwritten per block in deriveKey
        data[2] = (keyUsage ushr 8).toByte()
        data[3] = keyUsage.toByte()
        data[4] = (keyType.algorithm ushr 8).toByte()
        data[5] = keyType.algorithm.toByte()
        data[6] = (keyType.bits ushr 8).toByte()
        data[7] = keyType.bits.toByte()
        if (initial) {
            initialKeyId.copyInto(data, 8)
        } else {
            initialKeyId.copyInto(data, 8, 4, 8) // right half of the Initial Key ID
            data[12] = (counter ushr 24).toByte()
            data[13] = (counter ushr 16).toByte()
            data[14] = (counter ushr 8).toByte()
            data[15] = counter.toByte()
        }
        return data
    }

    private fun deriveKey(derivationKey: ByteArray, keyType: DeriveKeyType, derivationData: ByteArray): ByteArray {
        val output = ByteArray(keyType.blocks * 16)
        for (block in 1..keyType.blocks) {
            val data = derivationData.copyOf()
            data[1] = block.toByte()
            aesEcb(derivationKey, data).copyInto(output, (block - 1) * 16)
        }
        return output.copyOf(keyType.bytes)
    }

    private fun aesEcb(key: ByteArray, block: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(block)
    }
}
