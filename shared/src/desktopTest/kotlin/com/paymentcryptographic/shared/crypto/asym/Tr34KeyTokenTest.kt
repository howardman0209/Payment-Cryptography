package com.paymentcryptographic.shared.crypto.asym

import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** TR-34 two-pass key token round trip: the test plays the KDH, the engine the KRD. */
class Tr34KeyTokenTest {

    private val krd = RsaKeyExchange.generateKeyPair(2048)
    private val krdCert = RsaKeyExchange.selfSignedCertificate(krd, "KRD Wrapping")
    private val kdh = RsaKeyExchange.generateKeyPair(2048)
    private val kdhCert = RsaKeyExchange.selfSignedCertificate(kdh, "KDH Signing")

    // The clear key from the TR-34 Annex B AES sample.
    private val clearKey = "0123456789ABCDEFFEDCBA9876543210".hexToBytes()
    private val header = "D0112K0AB00E0000"
    private val nonce = "167EB0E72781E4940112233445566778".hexToBytes()

    @Test
    fun `wrap then unwrap recovers key header and checks nonce`() {
        val token = Tr34KeyToken.wrap(clearKey, header, krdCert, kdh.private, kdhCert, nonce)
        val imported = Tr34KeyToken.unwrap(token, krd.private, kdhCert, nonce)
        assertEquals(clearKey.toHexUpper(), imported.key.toHexUpper())
        assertEquals(header, imported.keyBlockHeader)
    }

    @Test
    fun `wrong nonce is rejected`() {
        val token = Tr34KeyToken.wrap(clearKey, header, krdCert, kdh.private, kdhCert, nonce)
        assertFailsWith<IllegalArgumentException> {
            Tr34KeyToken.unwrap(token, krd.private, kdhCert, "00000000000000000000000000000000".hexToBytes())
        }
    }

    @Test
    fun `signature verified against a different KDH certificate fails`() {
        val token = Tr34KeyToken.wrap(clearKey, header, krdCert, kdh.private, kdhCert, nonce)
        val stranger = RsaKeyExchange.generateKeyPair(2048)
        val strangerCert = RsaKeyExchange.selfSignedCertificate(stranger, "Impostor")
        assertFailsWith<Exception> {
            Tr34KeyToken.unwrap(token, krd.private, strangerCert, nonce)
        }
    }

    @Test
    fun `wrong KRD private key cannot decrypt the envelope`() {
        val token = Tr34KeyToken.wrap(clearKey, header, krdCert, kdh.private, kdhCert, nonce)
        val strangerKrd = RsaKeyExchange.generateKeyPair(2048)
        assertFailsWith<Exception> {
            Tr34KeyToken.unwrap(token, strangerKrd.private, kdhCert, nonce)
        }
    }
}
