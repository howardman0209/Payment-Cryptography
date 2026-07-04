package com.paymentcryptographic.shared.crypto.asym

import com.paymentcryptographic.shared.crypto.CryptoBootstrap
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.cms.Attribute
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.CMSEnvelopedData
import org.bouncycastle.cms.CMSEnvelopedDataGenerator
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.CMSTypedData
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.X509Certificate

/**
 * ANSI X9 TR-34 two-pass key token (import side). The token is a CMS SignedData
 * (signed by the KDH) whose content is a CMS EnvelopedData: an ephemeral key,
 * RSA-wrapped under the KRD wrapping certificate, encrypts a "clear key block"
 * carrying the transported key and its X9.143 header. See TR-34 Annex B.
 */
object Tr34KeyToken {

    /** OID pkcs-9-at-randomNonce carried as a signed attribute in the 2-pass token. */
    private val RANDOM_NONCE = ASN1ObjectIdentifier("1.2.840.113549.1.9.25.3")
    private val DATA = ASN1ObjectIdentifier("1.2.840.113549.1.7.1")

    class Imported(val key: ByteArray, val keyBlockHeader: String)

    fun unwrap(
        token: ByteArray,
        wrappingPrivateKey: PrivateKey,
        signingCertificate: X509Certificate,
        expectedNonce: ByteArray,
    ): Imported {
        CryptoBootstrap.install()
        val signedData = CMSSignedData(token)

        // 1. Verify the KDH signature over the signed attributes.
        val signerInfo = signedData.signerInfos.signers.firstOrNull()
            ?: throw IllegalArgumentException("TR-34 token has no signer")
        val verifier = JcaSimpleSignerInfoVerifierBuilder()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(signingCertificate)
        if (!signerInfo.verify(verifier)) {
            throw IllegalArgumentException("TR-34 token signature is invalid")
        }

        // 2. Check the authenticated random nonce.
        val nonceAttr = signerInfo.signedAttributes?.get(RANDOM_NONCE)
            ?: throw IllegalArgumentException("TR-34 token is missing the random nonce")
        val nonce = (nonceAttr.attributeValues[0] as ASN1OctetString).octets
        if (!MessageDigest.isEqual(nonce, expectedNonce)) {
            throw IllegalArgumentException("TR-34 token nonce does not match the import token")
        }

        // 3. Recover the enveloped clear key block with the KRD wrapping private key.
        val envelopedBytes = signedData.signedContent.content as ByteArray
        val enveloped = CMSEnvelopedData(envelopedBytes)
        val recipient = enveloped.recipientInfos.recipients.firstOrNull()
            ?: throw IllegalArgumentException("TR-34 EnvelopedData has no recipient")
        val clearKeyBlock = recipient.getContent(
            JceKeyTransEnvelopedRecipient(wrappingPrivateKey).setProvider(BouncyCastleProvider.PROVIDER_NAME)
        )

        // 4. Parse the clear key block SEQUENCE.
        val seq = ASN1Sequence.getInstance(clearKeyBlock)
        val key = (seq.getObjectAt(2) as ASN1OctetString).octets
        val headerAttr = Attribute.getInstance(seq.getObjectAt(3))
        val header = String((headerAttr.attributeValues[0] as ASN1OctetString).octets)
        return Imported(key, header)
    }

    /** Builds a TR-34 two-pass token (KDH side); used to exercise [unwrap] in tests. */
    fun wrap(
        clearKey: ByteArray,
        keyBlockHeader: String,
        krdWrappingCertificate: X509Certificate,
        kdhSigningKey: PrivateKey,
        kdhSigningCertificate: X509Certificate,
        nonce: ByteArray,
        contentEncryption: ASN1ObjectIdentifier = CMSAlgorithm.AES256_CBC,
    ): ByteArray {
        CryptoBootstrap.install()
        val clearKeyBlock = buildClearKeyBlock(clearKey, keyBlockHeader, kdhSigningCertificate)

        val envelopedGenerator = CMSEnvelopedDataGenerator()
        envelopedGenerator.addRecipientInfoGenerator(
            JceKeyTransRecipientInfoGenerator(krdWrappingCertificate)
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
        )
        val enveloped = envelopedGenerator.generate(
            CMSProcessableByteArray(clearKeyBlock),
            JceCMSContentEncryptorBuilder(contentEncryption)
                .setProvider(BouncyCastleProvider.PROVIDER_NAME).build(),
        )
        val envelopedBytes = enveloped.encoded

        val signedGenerator = CMSSignedDataGeneratorWithNonce.build(
            kdhSigningKey, kdhSigningCertificate, nonce, keyBlockHeader,
        )
        val signed = signedGenerator.generate(CMSProcessableByteArray(envelopedBytes), true)
        return signed.encoded
    }

    private fun buildClearKeyBlock(
        clearKey: ByteArray,
        keyBlockHeader: String,
        kdhCertificate: X509Certificate,
    ): ByteArray {
        val certHolder = JcaX509CertificateHolder(kdhCertificate)
        val issuerAndSerial = IssuerAndSerialNumber(certHolder.issuer, certHolder.serialNumber)
        val headerAttribute = Attribute(DATA, DERSet(DEROctetString(keyBlockHeader.encodeToByteArray())))
        val vector = ASN1EncodableVector().apply {
            add(org.bouncycastle.asn1.ASN1Integer(1))
            add(issuerAndSerial)
            add(DEROctetString(clearKey))
            add(headerAttribute)
        }
        return DERSequence(vector).encoded
    }

    private object CMSSignedDataGeneratorWithNonce {
        fun build(
            signingKey: PrivateKey,
            signingCertificate: X509Certificate,
            nonce: ByteArray,
            keyBlockHeader: String,
        ): org.bouncycastle.cms.CMSSignedDataGenerator {
            val signer = JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(signingKey)
            val digestProvider = JcaDigestCalculatorProviderBuilder()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME).build()
            val signedAttributes = org.bouncycastle.asn1.cms.AttributeTable(
                ASN1EncodableVector().apply {
                    add(Attribute(RANDOM_NONCE, DERSet(DEROctetString(nonce))))
                    add(Attribute(DATA, DERSet(DEROctetString(keyBlockHeader.encodeToByteArray()))))
                }
            )
            val infoGenerator = JcaSignerInfoGeneratorBuilder(digestProvider)
                .setSignedAttributeGenerator(
                    org.bouncycastle.cms.DefaultSignedAttributeTableGenerator(signedAttributes)
                )
                .build(signer, signingCertificate)
            return org.bouncycastle.cms.CMSSignedDataGenerator().apply {
                addSignerInfoGenerator(infoGenerator)
            }
        }
    }
}
