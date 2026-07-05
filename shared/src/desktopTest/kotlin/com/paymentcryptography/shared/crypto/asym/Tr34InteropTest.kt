package com.paymentcryptography.shared.crypto.asym

import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.crypto.toHexUpper
import java.util.Base64
import java.util.Properties
import kotlin.test.Test
import kotlin.test.assertEquals

class Tr34InteropTest {

    @Test
    fun `unwraps AWS sample non-CMS TR-34 payload`() {
        val fixture = Properties().apply {
            val stream = requireNotNull(
                Tr34InteropTest::class.java.getResourceAsStream("/tr34/aws-sample-non-cms.properties")
            ) { "Missing AWS TR-34 interoperability fixture" }
            stream.use(::load)
        }
        val wrappingPrivateKey = RsaKeyExchange.privateKeyFromPkcs8(
            Base64.getDecoder().decode(fixture.required("krdPrivateKeyBase64"))
        )
        val signingCertificatePem = String(
            Base64.getDecoder().decode(fixture.required("kdhSigningCertificateBase64"))
        )

        val imported = Tr34KeyToken.unwrap(
            fixture.required("tokenHex").hexToBytes(),
            wrappingPrivateKey,
            RsaKeyExchange.certificateFromPem(signingCertificatePem),
            fixture.required("nonceHex").hexToBytes(),
        )

        assertEquals(fixture.required("clearKeyHex"), imported.key.toHexUpper())
        assertEquals(fixture.required("expectedHeader"), imported.keyBlockHeader)
        imported.key.fill(0)
    }

    @Test
    fun `round trip supports TDES content encryption`() {
        val krd = RsaKeyExchange.generateKeyPair(2048)
        val krdCertificate = RsaKeyExchange.selfSignedCertificate(krd, "TR-34 KRD")
        val kdh = RsaKeyExchange.generateKeyPair(2048)
        val kdhCertificate = RsaKeyExchange.selfSignedCertificate(kdh, "TR-34 KDH")
        val clearKey = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()
        val nonce = "0011223344556677".hexToBytes()
        val header = "D9999K0TB00E0000"

        val token = Tr34KeyToken.wrap(
            clearKey,
            header,
            krdCertificate,
            kdh.private,
            kdhCertificate,
            nonce,
        )
        val imported = Tr34KeyToken.unwrap(token, krd.private, kdhCertificate, nonce)

        assertEquals(clearKey.toHexUpper(), imported.key.toHexUpper())
        assertEquals(header, imported.keyBlockHeader)
        clearKey.fill(0)
        imported.key.fill(0)
    }

    private fun Properties.required(name: String): String =
        requireNotNull(getProperty(name)) { "Missing TR-34 fixture property $name" }
}
