package com.paymentcryptography.shared.crypto.card

import com.paymentcryptography.shared.crypto.CryptoBootstrap
import com.paymentcryptography.shared.crypto.SymmetricCipher
import com.paymentcryptography.shared.crypto.VisaDecimalization
import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.crypto.toHexUpper
import com.paymentcryptography.shared.model.KeyAlgorithm
import org.bouncycastle.jce.provider.BouncyCastleProvider
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Visa Card Verification Value (CVV/CVV2/CVC/iCVV) algorithm. The card
 * verification key (CVK) is a double-length TDES key CVKA||CVKB. CVV2 uses the
 * same algorithm with a service code of "000"; iCVV uses "999".
 */
object Cvv {

    fun generate(
        cvk: ByteArray,
        cvkAlgorithm: KeyAlgorithm,
        pan: String,
        expiryDate: String,
        serviceCode: String,
        length: Int = 3,
    ): String {
        require(cvkAlgorithm.isTdes) { "CVV requires a TDES card verification key, got $cvkAlgorithm" }
        require(length in 3..5) { "ValidationDataLength must be 3-5" }
        CryptoBootstrap.install()

        val data = (pan + expiryDate + serviceCode).padEnd(32, '0')
        require(data.length == 32) { "PAN + expiry + service code exceeds 32 hex digits" }
        val blockA = data.substring(0, 16).hexToBytes()
        val blockB = data.substring(16, 32).hexToBytes()

        // Single-DES encrypt block A with CVKA, XOR block B, then 3DES(CVKA-CVKB-CVKA).
        val encA = desEncrypt(blockA, cvk.copyOfRange(0, 8))
        val xored = xor(encA, blockB)
        val result = SymmetricCipher.encrypt(cvkAlgorithm, cvk, "ECB", null, xored)
        return VisaDecimalization.decimalize(result.toHexUpper(), length)
    }

    private fun desEncrypt(block: ByteArray, key8: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DES/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key8, "DES"))
        return cipher.doFinal(block)
    }

    private fun xor(a: ByteArray, b: ByteArray): ByteArray =
        ByteArray(a.size) { (a[it].toInt() xor b[it].toInt()).toByte() }
}
