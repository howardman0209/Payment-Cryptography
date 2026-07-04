package com.paymentcryptographic.shared.crypto.asym

import com.paymentcryptographic.shared.crypto.CryptoBootstrap
import com.paymentcryptographic.shared.model.KeyAlgorithm
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

/**
 * Elliptic-curve key exchange for the ECDH import flow: EC key pair generation,
 * ECDH shared-secret agreement, and the ANSI X9.63 / NIST SP800-56A concatenation
 * key derivation function used to turn the shared secret into a wrapping key.
 */
object EccKeyExchange {

    fun curveFor(algorithm: KeyAlgorithm): String = when (algorithm) {
        KeyAlgorithm.ECC_NIST_P256 -> "secp256r1"
        KeyAlgorithm.ECC_NIST_P384 -> "secp384r1"
        KeyAlgorithm.ECC_NIST_P521 -> "secp521r1"
        else -> throw IllegalArgumentException("Not an ECC algorithm: $algorithm")
    }

    fun generateKeyPair(algorithm: KeyAlgorithm): KeyPair {
        CryptoBootstrap.install()
        val generator = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
        generator.initialize(ECGenParameterSpec(curveFor(algorithm)), SecureRandom())
        return generator.generateKeyPair()
    }

    fun privateKeyFromPkcs8(encoded: ByteArray): PrivateKey {
        CryptoBootstrap.install()
        return KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
            .generatePrivate(PKCS8EncodedKeySpec(encoded))
    }

    fun publicKeyFromSpki(encoded: ByteArray): PublicKey {
        CryptoBootstrap.install()
        return KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
            .generatePublic(X509EncodedKeySpec(encoded))
    }

    fun selfSignedCertificate(keyPair: KeyPair, commonName: String): X509Certificate =
        CertificateBuilder.selfSigned(keyPair, commonName, "SHA256withECDSA")

    fun publicKeyFromCertificatePem(pem: String): PublicKey = RsaKeyExchange.certificateFromPem(pem).publicKey

    /** Raw ECDH shared secret (the agreed x-coordinate). */
    fun sharedSecret(privateKey: PrivateKey, publicKey: PublicKey): ByteArray {
        CryptoBootstrap.install()
        val agreement = KeyAgreement.getInstance("ECDH", BouncyCastleProvider.PROVIDER_NAME)
        agreement.init(privateKey)
        agreement.doPhase(publicKey, true)
        return agreement.generateSecret()
    }

    /**
     * Concatenation KDF. ANSI X9.63 hashes `Z || counter || info`; NIST SP800-56A
     * hashes `counter || Z || info`. The counter is a 4-byte big-endian value
     * starting at 1.
     */
    fun deriveKey(
        sharedSecret: ByteArray,
        sharedInfo: ByteArray,
        keyDerivationFunction: String,
        hashAlgorithm: String,
        lengthBytes: Int,
    ): ByteArray {
        CryptoBootstrap.install()
        val digest = MessageDigest.getInstance(hashName(hashAlgorithm))
        val output = ByteArrayOutputStream()
        var counter = 1
        while (output.size() < lengthBytes) {
            digest.reset()
            when (keyDerivationFunction) {
                "ANSI_X963" -> {
                    digest.update(sharedSecret)
                    digest.update(counterBytes(counter))
                    digest.update(sharedInfo)
                }
                "NIST_SP800" -> {
                    digest.update(counterBytes(counter))
                    digest.update(sharedSecret)
                    digest.update(sharedInfo)
                }
                else -> throw IllegalArgumentException("Unsupported key derivation function: $keyDerivationFunction")
            }
            output.write(digest.digest())
            counter++
        }
        return output.toByteArray().copyOf(lengthBytes)
    }

    fun deriveKeyLength(deriveKeyAlgorithm: String): Int = when (deriveKeyAlgorithm) {
        "TDES_2KEY", "AES_128" -> 16
        "TDES_3KEY", "AES_192" -> 24
        "AES_256" -> 32
        else -> throw IllegalArgumentException("Unsupported ECDH derive key algorithm: $deriveKeyAlgorithm")
    }

    private fun hashName(hashAlgorithm: String): String = when (hashAlgorithm) {
        "SHA_256" -> "SHA-256"
        "SHA_384" -> "SHA-384"
        "SHA_512" -> "SHA-512"
        else -> throw IllegalArgumentException("Unsupported hash: $hashAlgorithm")
    }

    private fun counterBytes(counter: Int): ByteArray = byteArrayOf(
        (counter ushr 24).toByte(), (counter ushr 16).toByte(),
        (counter ushr 8).toByte(), counter.toByte(),
    )
}
