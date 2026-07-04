package com.paymentcryptographic.shared.crypto.dukpt

import com.paymentcryptographic.shared.crypto.CryptoBootstrap
import com.paymentcryptographic.shared.crypto.Kcv
import com.paymentcryptographic.shared.crypto.hexToBytes
import org.bouncycastle.jce.provider.BouncyCastleProvider
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

enum class DukptVariant { PIN, MAC_REQUEST, MAC_RESPONSE, DATA_REQUEST, DATA_RESPONSE }

/**
 * ANSI X9.24-1 TDES DUKPT: derives the initial PIN encryption key (IPEK),
 * the per-transaction key for a KSN counter, and the PIN / MAC / data variant
 * keys. The KSN is 10 bytes with a 21-bit transaction counter in the low bits.
 */
object TdesDukpt {

    private val KEY_MASK = "C0C0C0C000000000C0C0C0C000000000".hexToBytes()
    private val PIN_MASK = "00000000000000FF00000000000000FF".hexToBytes()
    private val MAC_REQUEST_MASK = "000000000000FF00000000000000FF00".hexToBytes()
    private val MAC_RESPONSE_MASK = "00000000FF00000000000000FF000000".hexToBytes()
    private val DATA_REQUEST_MASK = "0000000000FF00000000000000FF0000".hexToBytes()
    private val DATA_RESPONSE_MASK = "000000FF00000000000000FF00000000".hexToBytes()
    private const val COUNTER_MASK = 0x1FFFFFL

    fun deriveIpek(bdk: ByteArray, ksn: ByteArray): ByteArray {
        require(bdk.size == 16) { "TDES DUKPT BDK must be a 16-byte double-length key" }
        require(ksn.size == 10) { "TDES DUKPT KSN must be 10 bytes (20 hex digits)" }
        CryptoBootstrap.install()
        val base = ksn.copyOf(8)
        base[7] = (base[7].toInt() and 0xE0).toByte() // clear the top counter bits
        val left = tdes(base, bdk)
        val right = tdes(base, xor(bdk, KEY_MASK))
        return left + right
    }

    fun deriveTransactionKey(bdk: ByteArray, ksn: ByteArray): ByteArray {
        var curKey = deriveIpek(bdk, ksn)
        val counter = ksn.copyOfRange(2, 10).toLong() and COUNTER_MASK
        var register = ksn.copyOfRange(2, 10).toLong() and COUNTER_MASK.inv()
        var bit = 1L shl 20
        while (bit > 0) {
            if (counter and bit != 0L) {
                register = register or bit
                curKey = generateKey(curKey, register.to8Bytes())
            }
            bit = bit shr 1
        }
        return curKey
    }

    fun deriveVariantKey(bdk: ByteArray, ksn: ByteArray, variant: DukptVariant): ByteArray {
        val txn = deriveTransactionKey(bdk, ksn)
        return when (variant) {
            DukptVariant.PIN -> xor(txn, PIN_MASK)
            DukptVariant.MAC_REQUEST -> xor(txn, MAC_REQUEST_MASK)
            DukptVariant.MAC_RESPONSE -> xor(txn, MAC_RESPONSE_MASK)
            DukptVariant.DATA_REQUEST -> dataKey(xor(txn, DATA_REQUEST_MASK))
            DukptVariant.DATA_RESPONSE -> dataKey(xor(txn, DATA_RESPONSE_MASK))
        }
    }

    // X9.24-1 non-reversible key generation, applied to each half.
    private fun generateKey(key: ByteArray, ksnRegister: ByteArray): ByteArray =
        nonReversible(key, ksnRegister) + nonReversible(xor(key, KEY_MASK), ksnRegister)

    private fun nonReversible(key16: ByteArray, data8: ByteArray): ByteArray {
        val keyLeft = key16.copyOf(8)
        val keyRight = key16.copyOfRange(8, 16)
        val reg = des(xor(data8, keyRight), keyLeft)
        return xor(reg, keyRight)
    }

    // Data-encryption variant: each half is TDES-encrypted under the full variant key.
    private fun dataKey(variant: ByteArray): ByteArray =
        tdes(variant.copyOf(8), variant) + tdes(variant.copyOfRange(8, 16), variant)

    private fun tdes(block: ByteArray, key16: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(Kcv.expandTdesKey(key16), "DESede"))
        return cipher.doFinal(block)
    }

    private fun des(block: ByteArray, key8: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DES/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key8, "DES"))
        return cipher.doFinal(block)
    }

    private fun xor(a: ByteArray, b: ByteArray): ByteArray =
        ByteArray(a.size) { (a[it].toInt() xor b[it].toInt()).toByte() }

    private fun ByteArray.toLong(): Long {
        var r = 0L
        for (b in this) r = (r shl 8) or (b.toLong() and 0xFF)
        return r
    }

    private fun Long.to8Bytes(): ByteArray =
        ByteArray(8) { ((this ushr (8 * (7 - it))) and 0xFF).toByte() }
}
