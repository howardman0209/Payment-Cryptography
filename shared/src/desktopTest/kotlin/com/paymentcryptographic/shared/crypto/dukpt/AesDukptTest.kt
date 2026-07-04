package com.paymentcryptographic.shared.crypto.dukpt

import com.paymentcryptographic.shared.crypto.dukpt.AesDukpt.DeriveKeyType
import com.paymentcryptographic.shared.crypto.hexToBytes
import com.paymentcryptographic.shared.crypto.toHexUpper
import kotlin.test.Test
import kotlin.test.assertEquals

/** Known-answer tests from the ASC X9.24-3-2017 test-vector supplement. */
class AesDukptTest {

    private val bdk128 = "FEDCBA9876543210F1F1F1F1F1F1F1F1".hexToBytes()
    private val bdk256 = "FEDCBA9876543210F1F1F1F1F1F1F1F1FEDCBA9876543210F1F1F1F1F1F1F1F1".hexToBytes()
    private val ikid = "1234567890123456".hexToBytes()

    private fun pin(bdk: ByteArray, derive: DeriveKeyType, working: DeriveKeyType, counter: Long) =
        AesDukpt.deriveWorkingKey(bdk, derive, AesDukpt.USAGE_PIN_ENCRYPTION, working, ikid, counter).toHexUpper()

    @Test
    fun `initial key AES128 from AES128 BDK`() {
        assertEquals(
            "1273671EA26AC29AFA4D1084127652A1",
            AesDukpt.deriveInitialKey(bdk128, DeriveKeyType.AES_128, ikid).toHexUpper(),
        )
    }

    @Test
    fun `initial key AES256 from AES256 BDK`() {
        assertEquals(
            "CE9CE0C101D1138F97FB6CAD4DF045A7083D4EAE2D35A31789D01CCF0949550F",
            AesDukpt.deriveInitialKey(bdk256, DeriveKeyType.AES_256, ikid).toHexUpper(),
        )
    }

    @Test
    fun `AES128 PIN keys for counters 1 through 8`() {
        val expected = listOf(
            "AF8CB133A78F8DC2D1359F18527593FB",
            "D30BDC73EC9714B000BEC66BDB7B6D09",
            "7D69F01F3B45449F62C7816ECE723268",
            "91A0588318EC2673214271F70137896E",
            "35A43BC9EFEB09C756204B57E3FB7D4D",
            "02DCC6CD1201A3A2CA7099559C862123",
            "6ECF912F3B18CA11A7A27BB60705FD09",
            "4D9DF3FBEE3448FC3E676D04320A90F5",
        )
        expected.forEachIndexed { i, exp ->
            assertEquals(exp, pin(bdk128, DeriveKeyType.AES_128, DeriveKeyType.AES_128, (i + 1).toLong()))
        }
    }

    @Test
    fun `AES128 MAC and data keys counter 1`() {
        assertEquals(
            "A2DC23DE6FDE0824A2BC321E08E4B8B7",
            AesDukpt.deriveWorkingKey(bdk128, DeriveKeyType.AES_128, AesDukpt.USAGE_MAC_GENERATION, DeriveKeyType.AES_128, ikid, 1).toHexUpper(),
        )
        assertEquals(
            "A35C412EFD41FDB98B69797C02DCD08F",
            AesDukpt.deriveWorkingKey(bdk128, DeriveKeyType.AES_128, AesDukpt.USAGE_DATA_ENCRYPT, DeriveKeyType.AES_128, ikid, 1).toHexUpper(),
        )
    }

    @Test
    fun `AES256 PIN key from AES256 BDK counter 1`() {
        assertEquals(
            "8C1AB7BEE973829E30242E0BBBDD4946D540C98FC1B5BDCF94790001A23FD502",
            pin(bdk256, DeriveKeyType.AES_256, DeriveKeyType.AES_256, 1),
        )
    }

    @Test
    fun `TDEA working keys from AES128 BDK counter 1`() {
        assertEquals(
            "630C706D9546E47D4449313F61C4D4AB",
            pin(bdk128, DeriveKeyType.AES_128, DeriveKeyType.TDES_2KEY, 1),
        )
        assertEquals(
            "EA8B3F37EB9B15831167EF2977FD8762D9B5913F35766F6A",
            pin(bdk128, DeriveKeyType.AES_128, DeriveKeyType.TDES_3KEY, 1),
        )
    }
}
