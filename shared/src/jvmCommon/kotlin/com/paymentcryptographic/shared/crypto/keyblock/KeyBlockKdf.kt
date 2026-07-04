package com.paymentcryptographic.shared.crypto.keyblock

import com.paymentcryptographic.shared.crypto.CryptoBootstrap
import com.paymentcryptographic.shared.crypto.Kcv
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.macs.CMac
import org.bouncycastle.crypto.params.KeyParameter

/**
 * X9.143 / TR-31 version D key derivation: the Key Block Encryption Key (KBEK)
 * and Key Block Authentication Key (KBAK) are derived from the Key Block
 * Protection Key (KBPK) using AES-CMAC as a pseudo-random function over an
 * 8-byte Key Derivation Input Data block per output 128-bit block.
 */
object KeyBlockKdf {

    private const val USAGE_ENCRYPTION = 0x0000
    private const val USAGE_AUTHENTICATION = 0x0001

    class DerivedKeys(val encryptionKey: ByteArray, val authenticationKey: ByteArray)

    fun deriveAes(kbpk: ByteArray): DerivedKeys {
        CryptoBootstrap.install()
        val (algorithm, lengthBits) = when (kbpk.size) {
            16 -> 0x0002 to 0x0080
            24 -> 0x0003 to 0x00C0
            32 -> 0x0004 to 0x0100
            else -> throw IllegalArgumentException("AES KBPK must be 16, 24, or 32 bytes")
        }
        return DerivedKeys(
            encryptionKey = derive(kbpk, USAGE_ENCRYPTION, algorithm, lengthBits),
            authenticationKey = derive(kbpk, USAGE_AUTHENTICATION, algorithm, lengthBits),
        )
    }

    /**
     * X9.143 / TR-31 version B key derivation: the KBEK and KBAK are derived
     * from a TDEA KBPK using TDEA-CMAC as the pseudo-random function. Output
     * blocks are 8 bytes, so a double-length key takes two iterations.
     */
    fun deriveTdes(kbpk: ByteArray): DerivedKeys {
        CryptoBootstrap.install()
        val lengthBits = when (kbpk.size) {
            16 -> 0x0080
            24 -> 0x00C0
            else -> throw IllegalArgumentException("TDES KBPK must be 16 or 24 bytes")
        }
        return DerivedKeys(
            encryptionKey = derive(kbpk, USAGE_ENCRYPTION, ALGORITHM_TDES, lengthBits, ::tdesCmac, blockSize = 8),
            authenticationKey = derive(kbpk, USAGE_AUTHENTICATION, ALGORITHM_TDES, lengthBits, ::tdesCmac, blockSize = 8),
        )
    }

    private fun derive(
        kbpk: ByteArray,
        usage: Int,
        algorithm: Int,
        lengthBits: Int,
        prf: (ByteArray, ByteArray) -> ByteArray = ::aesCmac,
        blockSize: Int = 16,
    ): ByteArray {
        val bytes = lengthBits / 8
        val blocks = (bytes + blockSize - 1) / blockSize
        val output = ByteArray(blocks * blockSize)
        for (counter in 1..blocks) {
            val input = byteArrayOf(
                counter.toByte(),
                (usage ushr 8).toByte(), usage.toByte(),
                0x00,
                (algorithm ushr 8).toByte(), algorithm.toByte(),
                (lengthBits ushr 8).toByte(), lengthBits.toByte(),
            )
            prf(kbpk, input).copyInto(output, (counter - 1) * blockSize)
        }
        return output.copyOf(bytes)
    }

    fun aesCmac(key: ByteArray, data: ByteArray): ByteArray = cmac(AESEngine.newInstance(), key, data)

    fun tdesCmac(key: ByteArray, data: ByteArray): ByteArray =
        cmac(DESedeEngine(), Kcv.expandTdesKey(key), data)

    private fun cmac(engine: org.bouncycastle.crypto.BlockCipher, key: ByteArray, data: ByteArray): ByteArray {
        val mac = CMac(engine)
        mac.init(KeyParameter(key))
        mac.update(data, 0, data.size)
        return ByteArray(mac.macSize).also { mac.doFinal(it, 0) }
    }

    private const val ALGORITHM_TDES = 0x0000
}
