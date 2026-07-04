package com.hsmemulator.shared.crypto.keyblock

import com.hsmemulator.shared.crypto.CryptoBootstrap
import org.bouncycastle.crypto.engines.AESEngine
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

    private fun derive(kbpk: ByteArray, usage: Int, algorithm: Int, lengthBits: Int): ByteArray {
        val bytes = lengthBits / 8
        val blocks = (bytes + 15) / 16
        val output = ByteArray(blocks * 16)
        for (counter in 1..blocks) {
            val input = byteArrayOf(
                counter.toByte(),
                (usage ushr 8).toByte(), usage.toByte(),
                0x00,
                (algorithm ushr 8).toByte(), algorithm.toByte(),
                (lengthBits ushr 8).toByte(), lengthBits.toByte(),
            )
            aesCmac(kbpk, input).copyInto(output, (counter - 1) * 16)
        }
        return output.copyOf(bytes)
    }

    fun aesCmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = CMac(AESEngine.newInstance())
        mac.init(KeyParameter(key))
        mac.update(data, 0, data.size)
        return ByteArray(mac.macSize).also { mac.doFinal(it, 0) }
    }
}
