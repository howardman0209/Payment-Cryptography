package com.paymentcryptographic.shared.crypto.asym

import com.paymentcryptographic.shared.crypto.CryptoBootstrap
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.util.Date

/** Builds short-lived X.509 certificates for the emulator's key-exchange keys. */
object CertificateBuilder {

    fun selfSigned(keyPair: KeyPair, commonName: String, signatureAlgorithm: String): java.security.cert.X509Certificate =
        build(keyPair.public, "CN=$commonName", keyPair.private, "CN=$commonName", signatureAlgorithm)

    fun signed(
        subjectPublicKey: PublicKey,
        subjectCommonName: String,
        issuerKeyPair: KeyPair,
        issuerCommonName: String,
        signatureAlgorithm: String,
    ): java.security.cert.X509Certificate =
        build(subjectPublicKey, "CN=$subjectCommonName", issuerKeyPair.private, "CN=$issuerCommonName", signatureAlgorithm)

    private fun build(
        subjectPublicKey: PublicKey,
        subjectDn: String,
        issuerPrivateKey: PrivateKey,
        issuerDn: String,
        signatureAlgorithm: String,
    ): java.security.cert.X509Certificate {
        CryptoBootstrap.install()
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name(issuerDn),
            BigInteger.valueOf(now),
            Date(now - 60_000),
            Date(now + 90L * 24 * 60 * 60 * 1000),
            X500Name(subjectDn),
            subjectPublicKey,
        )
        val signer = JcaContentSignerBuilder(signatureAlgorithm)
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(issuerPrivateKey)
        return JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(builder.build(signer))
    }
}
