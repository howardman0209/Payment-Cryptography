package com.hsmemulator.shared.crypto.asym

import com.hsmemulator.shared.crypto.CryptoBootstrap
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.util.io.pem.PemObject
import org.bouncycastle.util.io.pem.PemWriter
import java.io.StringWriter
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * RSA asymmetric key exchange primitives for the KeyCryptogram (RSA wrap/unwrap)
 * import/export flow: RSA key pair and X.509 certificate generation, and
 * RSA-OAEP wrapping of key material.
 */
object RsaKeyExchange {

    fun bitsFor(algorithm: String): Int = when (algorithm) {
        "RSA_2048" -> 2048
        "RSA_3072" -> 3072
        "RSA_4096" -> 4096
        else -> throw IllegalArgumentException("Unsupported RSA wrapping algorithm: $algorithm")
    }

    fun generateKeyPair(bits: Int): KeyPair {
        CryptoBootstrap.install()
        val generator = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME)
        generator.initialize(bits, SecureRandom())
        return generator.generateKeyPair()
    }

    /** A self-signed certificate, used for the emulator's root CA. */
    fun selfSignedCertificate(keyPair: KeyPair, commonName: String): X509Certificate =
        buildCertificate(keyPair.public, "CN=$commonName", keyPair.private, "CN=$commonName")

    /** A leaf certificate for [subjectPublicKey] signed by the issuer key. */
    fun signedCertificate(
        subjectPublicKey: PublicKey,
        subjectCommonName: String,
        issuerKeyPair: KeyPair,
        issuerCommonName: String,
    ): X509Certificate =
        buildCertificate(subjectPublicKey, "CN=$subjectCommonName", issuerKeyPair.private, "CN=$issuerCommonName")

    private fun buildCertificate(
        subjectPublicKey: PublicKey,
        subjectDn: String,
        issuerPrivateKey: PrivateKey,
        issuerDn: String,
    ): X509Certificate {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            org.bouncycastle.asn1.x500.X500Name(issuerDn),
            BigInteger.valueOf(now),
            Date(now - 60_000),
            Date(now + 30L * 24 * 60 * 60 * 1000),
            org.bouncycastle.asn1.x500.X500Name(subjectDn),
            subjectPublicKey,
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(issuerPrivateKey)
        return JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(builder.build(signer))
    }

    fun toPem(certificate: X509Certificate): String {
        val writer = StringWriter()
        PemWriter(writer).use { it.writeObject(PemObject("CERTIFICATE", certificate.encoded)) }
        return writer.toString()
    }

    fun certificateFromPem(pem: String): X509Certificate {
        CryptoBootstrap.install()
        val factory = CertificateFactory.getInstance("X.509", BouncyCastleProvider.PROVIDER_NAME)
        return pem.byteInputStream().use { factory.generateCertificate(it) as X509Certificate }
    }

    fun publicKeyFromCertificatePem(pem: String): PublicKey = certificateFromPem(pem).publicKey

    fun privateKeyFromPkcs8(encoded: ByteArray): PrivateKey {
        CryptoBootstrap.install()
        return KeyFactory.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME)
            .generatePrivate(PKCS8EncodedKeySpec(encoded))
    }

    fun wrap(publicKey: PublicKey, data: ByteArray, wrappingSpec: String): ByteArray =
        rsaOaep(Cipher.ENCRYPT_MODE, publicKey, wrappingSpec).doFinal(data)

    fun unwrap(privateKey: PrivateKey, wrapped: ByteArray, wrappingSpec: String): ByteArray =
        rsaOaep(Cipher.DECRYPT_MODE, privateKey, wrappingSpec).doFinal(wrapped)

    private fun rsaOaep(mode: Int, key: java.security.Key, wrappingSpec: String): Cipher {
        CryptoBootstrap.install()
        val digest = when (wrappingSpec) {
            "RSA_OAEP_SHA_256" -> "SHA-256"
            "RSA_OAEP_SHA_512" -> "SHA-512"
            else -> throw IllegalArgumentException("Unsupported wrapping spec: $wrappingSpec")
        }
        val cipher = Cipher.getInstance("RSA/NONE/OAEPPadding", BouncyCastleProvider.PROVIDER_NAME)
        cipher.init(
            mode,
            key,
            OAEPParameterSpec(digest, "MGF1", MGF1ParameterSpec(digest), PSource.PSpecified.DEFAULT),
        )
        return cipher
    }
}
