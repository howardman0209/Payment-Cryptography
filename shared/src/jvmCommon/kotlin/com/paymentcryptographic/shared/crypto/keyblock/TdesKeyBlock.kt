package com.paymentcryptographic.shared.crypto.keyblock

import com.paymentcryptographic.shared.crypto.CryptoBootstrap
import com.paymentcryptographic.shared.crypto.Kcv
import com.paymentcryptographic.shared.crypto.toHexUpper
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * X9.143 / TR-31 version B (TDEA) key block wrap/unwrap. The confidential key
 * data is TDEA-CBC encrypted under the KBEK using the CMAC as the IV, and the
 * whole header + key data is authenticated by an 8-byte TDEA-CMAC under the KBAK.
 */
object TdesKeyBlock {

    const val VERSION_ID = 'B'
    private const val BLOCK_SIZE = 8
    private const val MAC_SIZE = 8
    private val random = SecureRandom()

    fun wrap(kbpk: ByteArray, header: KeyBlockHeader, key: ByteArray): String =
        wrap(kbpk, header, key, padding(key.size))

    /** [padding] is appended after the key length + key; exposed for known-answer testing. */
    fun wrap(kbpk: ByteArray, header: KeyBlockHeader, key: ByteArray, padding: ByteArray): String {
        CryptoBootstrap.install()
        val keys = KeyBlockKdf.deriveTdes(kbpk)
        val binaryKeyData = buildBinaryKeyData(key, padding)
        require(binaryKeyData.size % BLOCK_SIZE == 0) { "Key data must be a multiple of $BLOCK_SIZE bytes" }

        val headerAscii = header.copy(versionId = VERSION_ID)
            .render(BLOCK_SIZE, binaryKeyData.size * 2, MAC_SIZE * 2)

        val mac = KeyBlockKdf.tdesCmac(keys.authenticationKey, headerAscii.encodeToByteArray() + binaryKeyData)
        val cipherText = tdesCbc(Cipher.ENCRYPT_MODE, keys.encryptionKey, mac, binaryKeyData)
        return headerAscii + cipherText.toHexUpper() + mac.toHexUpper()
    }

    class Unwrapped(val header: KeyBlockHeader, val key: ByteArray)

    fun unwrap(kbpk: ByteArray, keyBlock: String): Unwrapped {
        CryptoBootstrap.install()
        val header = KeyBlockHeader.parse(keyBlock)
        require(header.versionId == VERSION_ID) { "Not a version B key block" }
        require(keyBlock.length == header.keyBlockLength) { "Key block length mismatch" }

        val keys = KeyBlockKdf.deriveTdes(kbpk)
        val headerLength = header.headerCharLength
        val headerAscii = keyBlock.substring(0, headerLength)
        val macHex = keyBlock.substring(keyBlock.length - MAC_SIZE * 2)
        val cipherHex = keyBlock.substring(headerLength, keyBlock.length - MAC_SIZE * 2)
        val mac = macHex.hex()
        val binaryKeyData = tdesCbc(Cipher.DECRYPT_MODE, keys.encryptionKey, mac, cipherHex.hex())

        val expectedMac = KeyBlockKdf.tdesCmac(keys.authenticationKey, headerAscii.encodeToByteArray() + binaryKeyData)
        if (!MessageDigest.isEqual(expectedMac, mac)) {
            throw IllegalArgumentException("Key block MAC verification failed")
        }

        val keyBits = ((binaryKeyData[0].toInt() and 0xFF) shl 8) or (binaryKeyData[1].toInt() and 0xFF)
        val keyBytes = keyBits / 8
        require(keyBytes in 1..(binaryKeyData.size - 2)) { "Invalid key length in key block" }
        return Unwrapped(header, binaryKeyData.copyOfRange(2, 2 + keyBytes))
    }

    private fun buildBinaryKeyData(key: ByteArray, padding: ByteArray): ByteArray {
        val keyBits = key.size * 8
        return byteArrayOf((keyBits ushr 8).toByte(), keyBits.toByte()) + key + padding
    }

    /** Random padding sized so key length + key + padding is block-aligned. */
    private fun padding(keySize: Int): ByteArray {
        val used = 2 + keySize
        val padded = ((used + BLOCK_SIZE - 1) / BLOCK_SIZE) * BLOCK_SIZE
        return ByteArray(padded - used).also { random.nextBytes(it) }
    }

    private fun tdesCbc(mode: Int, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(mode, SecretKeySpec(Kcv.expandTdesKey(key), "DESede"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    private fun String.hex(): ByteArray =
        ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
