package com.hsmemulator.shared.dataplane

import com.hsmemulator.shared.api.HsmApiException
import com.hsmemulator.shared.api.HsmApiException.Companion.notFoundData
import com.hsmemulator.shared.api.HsmApiException.Companion.validation
import com.hsmemulator.shared.api.HsmApiException.Companion.verificationFailed
import com.hsmemulator.shared.crypto.MacCalculator
import com.hsmemulator.shared.crypto.SymmetricCipher
import com.hsmemulator.shared.crypto.card.Cvv
import com.hsmemulator.shared.crypto.dukpt.TdesDukpt
import com.hsmemulator.shared.crypto.hexToBytes
import com.hsmemulator.shared.crypto.toHexUpper
import com.hsmemulator.shared.model.KeyAlgorithm
import com.hsmemulator.shared.model.KeyState
import com.hsmemulator.shared.storage.HsmKeyStore
import com.hsmemulator.shared.storage.ModesOfUseColumns
import com.hsmemulator.shared.storage.PaymentKeyEntity
import java.security.MessageDigest

class DataPlaneService(private val keyStore: HsmKeyStore) {

    suspend fun encryptData(keyIdentifier: String, request: EncryptDataRequest): EncryptDataResponse {
        val union = request.EncryptionAttributes
        if (union.Dukpt != null) {
            val (key, cipherText) = dukptDataCrypt(keyIdentifier, union.Dukpt, request.PlainText, encrypt = true)
            return EncryptDataResponse(key.keyArn, key.keyCheckValue, cipherText)
        }
        val key = usableKey(keyIdentifier) { it.encrypt }
        val attributes = symmetricAttributes(union)
        val cipherText = withKeyMaterial(key) { material ->
            SymmetricCipher.encrypt(
                algorithm = key.algorithm(),
                key = material,
                mode = attributes.Mode,
                iv = attributes.InitializationVector?.hexToBytes(),
                data = request.PlainText.hexToBytes(),
            )
        }
        return EncryptDataResponse(key.keyArn, key.keyCheckValue, cipherText.toHexUpper())
    }

    suspend fun decryptData(keyIdentifier: String, request: DecryptDataRequest): DecryptDataResponse {
        val union = request.DecryptionAttributes
        if (union.Dukpt != null) {
            val (key, plainText) = dukptDataCrypt(keyIdentifier, union.Dukpt, request.CipherText, encrypt = false)
            return DecryptDataResponse(key.keyArn, key.keyCheckValue, plainText)
        }
        val key = usableKey(keyIdentifier) { it.decrypt }
        val attributes = symmetricAttributes(union)
        val plainText = withKeyMaterial(key) { material ->
            SymmetricCipher.decrypt(
                algorithm = key.algorithm(),
                key = material,
                mode = attributes.Mode,
                iv = attributes.InitializationVector?.hexToBytes(),
                data = request.CipherText.hexToBytes(),
            )
        }
        return DecryptDataResponse(key.keyArn, key.keyCheckValue, plainText.toHexUpper())
    }

    /** DUKPT data encryption/decryption: derive the data key from the BDK and KSN. */
    private suspend fun dukptDataCrypt(
        keyIdentifier: String,
        dukpt: DukptEncryptionAttributes,
        dataHex: String,
        encrypt: Boolean,
    ): Pair<PaymentKeyEntity, String> {
        val bdk = usableKey(keyIdentifier) { it.deriveKey }
        val ksn = DukptSupport.ksnBytes(dukpt.KeySerialNumber)
        DukptSupport.requireTdesDerivation(dukpt.DukptKeyDerivationType)
        val variant = DukptSupport.dataVariant(dukpt.DukptKeyVariant)
        val mode = (dukpt.Mode ?: "CBC").also {
            if (it != "ECB" && it != "CBC") throw validation("DUKPT Mode must be ECB or CBC")
        }
        val iv = dukpt.InitializationVector?.hexToBytes()
        val result = withKeyMaterial(bdk) { bdkMaterial ->
            val derived = TdesDukpt.deriveVariantKey(bdkMaterial, ksn, variant)
            try {
                val data = dataHex.hexToBytes()
                if (encrypt) SymmetricCipher.encrypt(KeyAlgorithm.TDES_2KEY, derived, mode, iv, data)
                else SymmetricCipher.decrypt(KeyAlgorithm.TDES_2KEY, derived, mode, iv, data)
            } finally {
                derived.fill(0)
            }
        }
        return bdk to result.toHexUpper()
    }

    suspend fun reEncryptData(
        incomingKeyIdentifier: String,
        request: ReEncryptDataRequest,
    ): ReEncryptDataResponse {
        val incoming = decryptData(
            incomingKeyIdentifier,
            DecryptDataRequest(request.CipherText, request.IncomingEncryptionAttributes),
        )
        val outgoing = encryptData(
            request.OutgoingKeyIdentifier,
            EncryptDataRequest(incoming.PlainText, request.OutgoingEncryptionAttributes),
        )
        return ReEncryptDataResponse(outgoing.KeyArn, outgoing.KeyCheckValue, outgoing.CipherText)
    }

    suspend fun generateMac(request: GenerateMacRequest): GenerateMacResponse {
        val dukpt = request.GenerationAttributes.dukptAttributes()
        val key = usableKey(request.KeyIdentifier) { if (dukpt != null) it.deriveKey else it.generate }
        val mac = computeMac(key, request.GenerationAttributes, request.MessageData, request.MacLength)
        return GenerateMacResponse(key.keyArn, key.keyCheckValue, mac.toHexUpper())
    }

    suspend fun verifyMac(request: VerifyMacRequest): VerifyMacResponse {
        val dukpt = request.VerificationAttributes.dukptAttributes()
        val key = usableKey(request.KeyIdentifier) { if (dukpt != null) it.deriveKey else it.verify }
        val provided = request.Mac.hexToBytes()
        val expected = computeMac(
            key,
            request.VerificationAttributes,
            request.MessageData,
            request.MacLength ?: provided.size,
        )
        if (!MessageDigest.isEqual(expected, provided)) {
            throw verificationFailed("Mac verification failed")
        }
        return VerifyMacResponse(key.keyArn, key.keyCheckValue)
    }

    suspend fun generateCardValidationData(request: GenerateCardValidationDataRequest): GenerateCardValidationDataResponse {
        val key = usableKey(request.KeyIdentifier) { it.generate }
        val length = request.ValidationDataLength ?: 3
        val validationData = computeCvv(key, request.GenerationAttributes.toCvvInputs(), request.PrimaryAccountNumber, length)
        return GenerateCardValidationDataResponse(key.keyArn, key.keyCheckValue, validationData)
    }

    suspend fun verifyCardValidationData(request: VerifyCardValidationDataRequest): VerifyCardValidationDataResponse {
        val key = usableKey(request.KeyIdentifier) { it.verify }
        val expected = computeCvv(
            key,
            request.VerificationAttributes.toCvvInputs(),
            request.PrimaryAccountNumber,
            request.ValidationData.length,
        )
        if (!MessageDigest.isEqual(expected.encodeToByteArray(), request.ValidationData.encodeToByteArray())) {
            throw verificationFailed("Card validation data verification failed")
        }
        return VerifyCardValidationDataResponse(key.keyArn, key.keyCheckValue)
    }

    // --- Helpers ---

    /** CVV/CVV2 share one algorithm; CVV2 uses a service code of "000". */
    private data class CvvInputs(val expiryDate: String, val serviceCode: String)

    private fun CardGenerationAttributes.toCvvInputs(): CvvInputs = when {
        CardVerificationValue1 != null -> CvvInputs(CardVerificationValue1.CardExpiryDate, CardVerificationValue1.ServiceCode)
        CardVerificationValue2 != null -> CvvInputs(CardVerificationValue2.CardExpiryDate, "000")
        else -> throw validation("Only CardVerificationValue1/CardVerificationValue2 generation is supported")
    }

    private fun CardVerificationAttributes.toCvvInputs(): CvvInputs = when {
        CardVerificationValue1 != null -> CvvInputs(CardVerificationValue1.CardExpiryDate, CardVerificationValue1.ServiceCode)
        CardVerificationValue2 != null -> CvvInputs(CardVerificationValue2.CardExpiryDate, "000")
        else -> throw validation("Only CardVerificationValue1/CardVerificationValue2 verification is supported")
    }

    private suspend fun computeCvv(
        key: PaymentKeyEntity,
        inputs: CvvInputs,
        pan: String,
        length: Int,
    ): String = withKeyMaterial(key) { material ->
        Cvv.generate(material, key.algorithm(), pan, inputs.expiryDate, inputs.serviceCode, length)
    }

    private suspend fun computeMac(
        key: PaymentKeyEntity,
        attributes: MacAttributes,
        messageDataHex: String,
        macLength: Int?,
    ): ByteArray {
        val message = messageDataHex.hexToBytes()
        val dukpt = attributes.dukptAttributes()
        val fullMac = if (dukpt != null) {
            val algorithm = when {
                attributes.DukptCmac != null -> "CMAC"
                attributes.DukptIso9797Algorithm1 != null -> "ISO9797_ALGORITHM1"
                else -> "ISO9797_ALGORITHM3"
            }
            val ksn = DukptSupport.ksnBytes(dukpt.KeySerialNumber)
            DukptSupport.requireTdesDerivation(dukpt.DukptDerivationType)
            val variant = DukptSupport.macVariant(dukpt.DukptKeyVariant)
            withKeyMaterial(key) { bdk ->
                val derived = TdesDukpt.deriveVariantKey(bdk, ksn, variant)
                try {
                    MacCalculator.calculate(algorithm, KeyAlgorithm.TDES_2KEY, derived, message)
                } finally {
                    derived.fill(0)
                }
            }
        } else {
            val algorithm = attributes.Algorithm
                ?: throw validation("Only plain Algorithm and DUKPT MAC attributes are supported; EMV MACs are not implemented yet")
            withKeyMaterial(key) { material ->
                MacCalculator.calculate(algorithm, key.algorithm(), material, message)
            }
        }
        val length = macLength ?: fullMac.size
        if (length < 4 || length > fullMac.size) {
            throw validation("MacLength must be between 4 and ${fullMac.size}")
        }
        return fullMac.copyOf(length)
    }

    private fun MacAttributes.dukptAttributes(): MacAlgorithmDukpt? =
        DukptCmac ?: DukptIso9797Algorithm1 ?: DukptIso9797Algorithm3

    private suspend fun usableKey(
        identifier: String,
        modePermits: (ModesOfUseColumns) -> Boolean,
    ): PaymentKeyEntity {
        val key = keyStore.resolveKey(identifier) ?: throw notFoundData(identifier)
        if (!key.enabled || key.keyState != KeyState.CREATE_COMPLETE.name) {
            throw validation("Key ${key.keyArn} is not usable (state=${key.keyState}, enabled=${key.enabled})")
        }
        if (!modePermits(key.modesOfUse) && !key.modesOfUse.noRestrictions) {
            throw validation("Key ${key.keyArn} key modes of use do not permit this operation")
        }
        return key
    }

    private fun symmetricAttributes(union: EncryptionDecryptionAttributes): SymmetricEncryptionAttributes =
        union.Symmetric
            ?: throw validation("Only Symmetric encryption attributes are supported; asymmetric, DUKPT and EMV are not implemented yet")

    private suspend fun <T> withKeyMaterial(key: PaymentKeyEntity, block: (ByteArray) -> T): T {
        val material = keyStore.keyMaterial(key.keyArn)
        try {
            return block(material)
        } catch (e: IllegalArgumentException) {
            throw HsmApiException.validation(e.message ?: "Invalid request")
        } finally {
            material.fill(0)
        }
    }

    private fun PaymentKeyEntity.algorithm(): KeyAlgorithm = KeyAlgorithm.valueOf(keyAlgorithm)
}
