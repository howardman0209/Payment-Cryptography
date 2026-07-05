package com.paymentcryptography.shared.crypto.asym

import com.paymentcryptography.shared.crypto.CryptoBootstrap
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DLSequence
import org.bouncycastle.asn1.DLSet
import org.bouncycastle.asn1.DLTaggedObject
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/** ANSI X9 TR-34.2012 two-pass non-CMS key token. */
object Tr34KeyToken {

    private val SHA256 = ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1")
    private val MGF1 = ASN1ObjectIdentifier("1.2.840.113549.1.1.8")
    private val RSAES_OAEP = ASN1ObjectIdentifier("1.2.840.113549.1.1.7")
    private val P_SPECIFIED = ASN1ObjectIdentifier("1.2.840.113549.1.1.9")
    private val RSA_ENCRYPTION = ASN1ObjectIdentifier("1.2.840.113549.1.1.1")
    private val DATA = ASN1ObjectIdentifier("1.2.840.113549.1.7.1")
    private val SIGNED_DATA = ASN1ObjectIdentifier("1.2.840.113549.1.7.2")
    private val ENVELOPED_DATA = ASN1ObjectIdentifier("1.2.840.113549.1.7.3")
    private val CONTENT_TYPE = ASN1ObjectIdentifier("1.2.840.113549.1.9.3")
    private val MESSAGE_DIGEST = ASN1ObjectIdentifier("1.2.840.113549.1.9.4")
    private val RANDOM_NONCE = ASN1ObjectIdentifier("1.2.840.113549.1.9.25.3")
    private val DES_EDE3_CBC = ASN1ObjectIdentifier("1.2.840.113549.3.7")
    private val AES128_CBC = ASN1ObjectIdentifier("2.16.840.1.101.3.4.1.2")
    private val random = SecureRandom()

    class Imported(val key: ByteArray, val keyBlockHeader: String)

    fun unwrap(
        token: ByteArray,
        wrappingPrivateKey: PrivateKey,
        signingCertificate: X509Certificate,
        expectedNonce: ByteArray,
    ): Imported {
        CryptoBootstrap.install()
        val contentInfo = ASN1Sequence.getInstance(token)
        require(ASN1ObjectIdentifier.getInstance(contentInfo.getObjectAt(0)) == SIGNED_DATA) {
            "TR-34 token is not SignedData"
        }
        val signedData = ASN1Sequence.getInstance(
            ASN1TaggedObject.getInstance(contentInfo.getObjectAt(1)).explicitBaseObject
        )
        require(ASN1Integer.getInstance(signedData.getObjectAt(0)).value.toInt() == 1) {
            "Unsupported TR-34 SignedData version"
        }

        val encapsulated = ASN1Sequence.getInstance(signedData.getObjectAt(2))
        require(ASN1ObjectIdentifier.getInstance(encapsulated.getObjectAt(0)) == ENVELOPED_DATA) {
            "TR-34 token does not contain EnvelopedData"
        }
        val envelope = ASN1OctetString.getInstance(
            ASN1TaggedObject.getInstance(encapsulated.getObjectAt(1)).explicitBaseObject
        ).octets

        val signerInfo = ASN1Sequence.getInstance(ASN1Set.getInstance(signedData.getObjectAt(3)).getObjectAt(0))
        require(ASN1Integer.getInstance(signerInfo.getObjectAt(0)).value.toInt() == 1) {
            "Unsupported TR-34 SignerInfo version"
        }
        val expectedSigner = issuerAndSerial(signingCertificate)
        val actualSigner = IssuerAndSerialNumber.getInstance(signerInfo.getObjectAt(1))
        require(MessageDigest.isEqual(actualSigner.encoded, expectedSigner.encoded)) {
            "TR-34 signer does not match SigningKeyCertificate"
        }

        val signedAttributes = ASN1Set.getInstance(
            ASN1TaggedObject.getInstance(signerInfo.getObjectAt(3)),
            false,
        )
        val signatureBytes = ASN1OctetString.getInstance(signerInfo.getObjectAt(5)).octets
        val verifier = Signature.getInstance("SHA256withRSA", BouncyCastleProvider.PROVIDER_NAME)
        verifier.initVerify(signingCertificate.publicKey)
        verifier.update(DLSet(signedAttributes.toArray()).encoded)
        require(verifier.verify(signatureBytes)) { "TR-34 token signature is invalid" }

        require(attributeOid(signedAttributes, CONTENT_TYPE) == ENVELOPED_DATA) {
            "TR-34 content type is not EnvelopedData"
        }
        val nonce = attributeOctets(signedAttributes, RANDOM_NONCE)
        require(MessageDigest.isEqual(nonce, expectedNonce)) {
            "TR-34 token nonce does not match the expected nonce"
        }
        val authenticatedHeader = String(attributeOctets(signedAttributes, DATA))
        val expectedDigest = attributeOctets(signedAttributes, MESSAGE_DIGEST)
        require(MessageDigest.isEqual(expectedDigest, MessageDigest.getInstance("SHA-256").digest(envelope))) {
            "TR-34 envelope digest is invalid"
        }

        val envelopeObjects = parseObjects(envelope)
        require(envelopeObjects.size == 3) { "Malformed TR-34 key block envelope" }
        val recipientSet = ASN1Set.getInstance(envelopeObjects[1])
        val recipientInfo = ASN1Sequence.getInstance(recipientSet.getObjectAt(0))
        val encryptedEphemeralKey = ASN1OctetString.getInstance(recipientInfo.getObjectAt(3)).octets
        val ephemeralKey = rsaOaep(Cipher.DECRYPT_MODE, wrappingPrivateKey, encryptedEphemeralKey)

        val encryptedContentInfo = ASN1Sequence.getInstance(envelopeObjects[2])
        require(ASN1ObjectIdentifier.getInstance(encryptedContentInfo.getObjectAt(0)) == DATA) {
            "TR-34 encrypted content type is not data"
        }
        val contentEncryption = ASN1Sequence.getInstance(encryptedContentInfo.getObjectAt(1))
        val contentEncryptionOid = ASN1ObjectIdentifier.getInstance(contentEncryption.getObjectAt(0))
        val iv = ASN1OctetString.getInstance(contentEncryption.getObjectAt(1)).octets
        val encryptedKeyBlock = ASN1OctetString.getInstance(
            ASN1TaggedObject.getInstance(contentEncryption.getObjectAt(2)),
            false,
        ).octets
        val clearKeyBlock = try {
            decryptKeyBlock(contentEncryptionOid, ephemeralKey, iv, encryptedKeyBlock)
        } finally {
            ephemeralKey.fill(0)
        }

        val clearSequence = ASN1Sequence.getInstance(clearKeyBlock)
        require(ASN1Integer.getInstance(clearSequence.getObjectAt(0)).value.toInt() == 1) {
            "Unsupported TR-34 clear key block version"
        }
        val innerSigner = IssuerAndSerialNumber.getInstance(clearSequence.getObjectAt(1))
        require(MessageDigest.isEqual(innerSigner.encoded, expectedSigner.encoded)) {
            "TR-34 clear key block signer does not match SigningKeyCertificate"
        }
        val key = ASN1OctetString.getInstance(clearSequence.getObjectAt(2)).octets
        val clearHeader = attributeOctets(ASN1Sequence.getInstance(clearSequence.getObjectAt(3)), DATA)
            .decodeToString()
        require(clearHeader == authenticatedHeader) { "TR-34 key block header is not authenticated" }
        clearKeyBlock.fill(0)
        return Imported(key, clearHeader)
    }

    fun wrap(
        clearKey: ByteArray,
        keyBlockHeader: String,
        krdWrappingCertificate: X509Certificate,
        kdhSigningKey: PrivateKey,
        kdhSigningCertificate: X509Certificate,
        nonce: ByteArray,
    ): ByteArray {
        CryptoBootstrap.install()
        val kdhIdentifier = issuerAndSerial(kdhSigningCertificate)
        val krdIdentifier = issuerAndSerial(krdWrappingCertificate)
        val headerAttribute = attribute(DATA, DEROctetString(keyBlockHeader.encodeToByteArray()))
        val clearKeyBlock = DERSequence(
            arrayOf(
                ASN1Integer(1),
                kdhIdentifier,
                DEROctetString(clearKey),
                headerAttribute,
            )
        ).encoded

        val useAes = keyBlockHeader.getOrNull(7) == 'A'
        val contentEncryptionOid = if (useAes) AES128_CBC else DES_EDE3_CBC
        val ephemeralKey = ByteArray(if (useAes) 16 else 24).also(random::nextBytes)
        val iv = ByteArray(if (useAes) 16 else 8).also(random::nextBytes)
        val encryptedKeyBlock = try {
            encryptKeyBlock(contentEncryptionOid, ephemeralKey, iv, clearKeyBlock)
        } finally {
            clearKeyBlock.fill(0)
        }
        val encryptedEphemeralKey = try {
            rsaOaep(Cipher.ENCRYPT_MODE, krdWrappingCertificate.publicKey, ephemeralKey)
        } finally {
            ephemeralKey.fill(0)
        }

        val recipientInfo = DERSequence(
            arrayOf(
                ASN1Integer(0),
                krdIdentifier,
                rsaOaepAlgorithm(),
                DEROctetString(encryptedEphemeralKey),
            )
        )
        val encryptedContentInfo = DLSequence(
            arrayOf(
                DATA,
                DLSequence(
                    arrayOf(
                        contentEncryptionOid,
                        DEROctetString(iv),
                        DLTaggedObject(false, 0, DEROctetString(encryptedKeyBlock)),
                    )
                ),
            )
        )
        val envelope = encodeObjects(
            ASN1Integer(0),
            DLSet(recipientInfo),
            encryptedContentInfo,
        )

        val signedAttributes = DLSet(
            arrayOf(
                attribute(CONTENT_TYPE, ENVELOPED_DATA),
                attribute(RANDOM_NONCE, DEROctetString(nonce)),
                headerAttribute,
                attribute(MESSAGE_DIGEST, DEROctetString(MessageDigest.getInstance("SHA-256").digest(envelope))),
            )
        )
        val signer = Signature.getInstance("SHA256withRSA", BouncyCastleProvider.PROVIDER_NAME)
        signer.initSign(kdhSigningKey)
        signer.update(signedAttributes.encoded)
        val signerInfo = DLSequence(
            arrayOf(
                ASN1Integer(1),
                kdhIdentifier,
                digestAlgorithm(),
                DLTaggedObject(false, 0, signedAttributes),
                DERSequence(arrayOf(RSA_ENCRYPTION, DERNull.INSTANCE)),
                DEROctetString(signer.sign()),
            )
        )
        val encapsulated = DLSequence(
            arrayOf(
                ENVELOPED_DATA,
                DLTaggedObject(true, 0, DEROctetString(envelope)),
            )
        )
        val signedData = DLSequence(
            arrayOf(
                ASN1Integer(1),
                DLSet(digestAlgorithm()),
                encapsulated,
                DLSet(signerInfo),
            )
        )
        return DLSequence(
            arrayOf(
                SIGNED_DATA,
                DLTaggedObject(true, 0, signedData),
            )
        ).encoded
    }

    private fun attribute(oid: ASN1ObjectIdentifier, value: ASN1Encodable): ASN1Sequence =
        DERSequence(arrayOf(oid, DLSet(value)))

    private fun attributeOctets(attributes: ASN1Set, oid: ASN1ObjectIdentifier): ByteArray =
        ASN1OctetString.getInstance(attributeValue(attributes, oid)).octets

    private fun attributeOctets(attribute: ASN1Sequence, oid: ASN1ObjectIdentifier): ByteArray {
        require(ASN1ObjectIdentifier.getInstance(attribute.getObjectAt(0)) == oid) {
            "Unexpected TR-34 key block attribute"
        }
        return ASN1OctetString.getInstance(ASN1Set.getInstance(attribute.getObjectAt(1)).getObjectAt(0)).octets
    }

    private fun attributeOid(attributes: ASN1Set, oid: ASN1ObjectIdentifier): ASN1ObjectIdentifier =
        ASN1ObjectIdentifier.getInstance(attributeValue(attributes, oid))

    private fun attributeValue(attributes: ASN1Set, oid: ASN1ObjectIdentifier): ASN1Encodable {
        val attribute = attributes.firstOrNull {
            val sequence = ASN1Sequence.getInstance(it)
            ASN1ObjectIdentifier.getInstance(sequence.getObjectAt(0)) == oid
        } ?: throw IllegalArgumentException("TR-34 token is missing attribute $oid")
        return ASN1Set.getInstance(ASN1Sequence.getInstance(attribute).getObjectAt(1)).getObjectAt(0)
    }

    private fun issuerAndSerial(certificate: X509Certificate): IssuerAndSerialNumber {
        val holder = JcaX509CertificateHolder(certificate)
        return IssuerAndSerialNumber(holder.issuer, holder.serialNumber)
    }

    private fun digestAlgorithm(): ASN1Sequence = DERSequence(SHA256)

    private fun rsaOaepAlgorithm(): ASN1Sequence = DERSequence(
        arrayOf(
            RSAES_OAEP,
            DERSequence(
                arrayOf(
                    DERSequence(arrayOf(SHA256, DERNull.INSTANCE)),
                    DERSequence(arrayOf(MGF1, DERSequence(SHA256))),
                    DERSequence(arrayOf(P_SPECIFIED, DEROctetString(ByteArray(0)))),
                )
            ),
        )
    )

    private fun rsaOaep(mode: Int, key: java.security.Key, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("RSA/NONE/OAEPPadding", BouncyCastleProvider.PROVIDER_NAME)
        val spec = OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT,
        )
        cipher.init(mode, key, spec)
        return cipher.doFinal(data)
    }

    private fun encryptKeyBlock(
        algorithm: ASN1ObjectIdentifier,
        key: ByteArray,
        iv: ByteArray,
        clear: ByteArray,
    ): ByteArray = keyBlockCipher(Cipher.ENCRYPT_MODE, algorithm, key, iv).doFinal(clear)

    private fun decryptKeyBlock(
        algorithm: ASN1ObjectIdentifier,
        key: ByteArray,
        iv: ByteArray,
        encrypted: ByteArray,
    ): ByteArray = keyBlockCipher(Cipher.DECRYPT_MODE, algorithm, key, iv).doFinal(encrypted)

    private fun keyBlockCipher(
        mode: Int,
        algorithm: ASN1ObjectIdentifier,
        key: ByteArray,
        iv: ByteArray,
    ): Cipher {
        val (transformation, keyAlgorithm) = when (algorithm) {
            AES128_CBC -> "AES/CBC/PKCS5Padding" to "AES"
            DES_EDE3_CBC -> "DESede/CBC/PKCS5Padding" to "DESede"
            else -> throw IllegalArgumentException("Unsupported TR-34 content encryption algorithm: $algorithm")
        }
        return Cipher.getInstance(transformation, BouncyCastleProvider.PROVIDER_NAME).apply {
            init(mode, SecretKeySpec(key, keyAlgorithm), IvParameterSpec(iv))
        }
    }

    private fun encodeObjects(vararg objects: ASN1Encodable): ByteArray =
        ByteArrayOutputStream().use { output ->
            objects.forEach { output.write(it.toASN1Primitive().encoded) }
            output.toByteArray()
        }

    private fun parseObjects(encoded: ByteArray): List<ASN1Encodable> =
        ASN1InputStream(encoded).use { input ->
            buildList {
                while (true) add(input.readObject() ?: break)
            }
        }
}
