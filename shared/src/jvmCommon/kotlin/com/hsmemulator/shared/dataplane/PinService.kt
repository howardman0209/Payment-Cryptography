package com.hsmemulator.shared.dataplane

import com.hsmemulator.shared.api.HsmApiException
import com.hsmemulator.shared.api.HsmApiException.Companion.notFoundData
import com.hsmemulator.shared.api.HsmApiException.Companion.validation
import com.hsmemulator.shared.api.HsmApiException.Companion.verificationFailed
import com.hsmemulator.shared.crypto.dukpt.DukptVariant
import com.hsmemulator.shared.crypto.dukpt.TdesDukpt
import com.hsmemulator.shared.crypto.hexToBytes
import com.hsmemulator.shared.crypto.pin.Ibm3624
import com.hsmemulator.shared.crypto.pin.PinBlockCipher
import com.hsmemulator.shared.crypto.pin.VisaPvv
import com.hsmemulator.shared.model.KeyAlgorithm
import com.hsmemulator.shared.model.KeyState
import com.hsmemulator.shared.storage.HsmKeyStore
import com.hsmemulator.shared.storage.ModesOfUseColumns
import com.hsmemulator.shared.storage.PaymentKeyEntity
import java.security.SecureRandom

class PinService(private val keyStore: HsmKeyStore) {

    private val random = SecureRandom()

    suspend fun generatePinData(request: GeneratePinDataRequest): GeneratePinDataResponse {
        val format = pinBlockFormat(request.PinBlockFormat)
        val pek = usableKey(request.EncryptionKeyIdentifier) { it.encrypt || it.decrypt }
        val generationKey = usableKey(request.GenerationKeyIdentifier) { it.generate }
        val attributes = request.GenerationAttributes

        val result = when {
            attributes.Ibm3624NaturalPin != null -> attributes.Ibm3624NaturalPin.let { a ->
                val pin = ibmNaturalPin(generationKey, a.DecimalizationTable, a.PinValidationData,
                    a.PinValidationDataPadCharacter, request.PinDataLength ?: 4)
                PinResult(pin, PinData(PinOffset = "0".repeat(pin.length)))
            }
            attributes.Ibm3624RandomPin != null -> attributes.Ibm3624RandomPin.let { a ->
                val pinLength = request.PinDataLength ?: 4
                val pin = randomPin(pinLength)
                val natural = ibmNaturalPin(generationKey, a.DecimalizationTable, a.PinValidationData,
                    a.PinValidationDataPadCharacter, pinLength)
                PinResult(pin, PinData(PinOffset = Ibm3624.offset(natural, pin)))
            }
            attributes.Ibm3624PinFromOffset != null -> attributes.Ibm3624PinFromOffset.let { a ->
                val natural = ibmNaturalPin(generationKey, a.DecimalizationTable, a.PinValidationData,
                    a.PinValidationDataPadCharacter, a.PinOffset.length)
                val pin = Ibm3624.pinFromOffset(natural, a.PinOffset)
                PinResult(pin, PinData(PinOffset = a.PinOffset))
            }
            attributes.Ibm3624PinOffset != null -> attributes.Ibm3624PinOffset.let { a ->
                val pin = recoverPin(a.EncryptedPinBlock, format, request.PrimaryAccountNumber, pek)
                val natural = ibmNaturalPin(generationKey, a.DecimalizationTable, a.PinValidationData,
                    a.PinValidationDataPadCharacter, pin.length)
                PinResult(pin, PinData(PinOffset = Ibm3624.offset(natural, pin)))
            }
            attributes.VisaPinVerificationValue != null -> attributes.VisaPinVerificationValue.let { a ->
                val pan = requirePan(request.PrimaryAccountNumber)
                val pin = recoverPin(a.EncryptedPinBlock, format, request.PrimaryAccountNumber, pek)
                val pvv = withMaterial(generationKey) { VisaPvv.generate(it, generationKey.alg(), pan, a.PinVerificationKeyIndex, pin) }
                PinResult(pin, PinData(VerificationValue = pvv))
            }
            else -> throw validation("Unsupported or missing PIN generation attributes")
        }

        val pan = request.PrimaryAccountNumber
        val encryptedPinBlock = withMaterial(pek) {
            PinBlockCipher.encrypt(format, result.pin, pan, it, pek.alg())
        }
        return GeneratePinDataResponse(
            GenerationKeyArn = generationKey.keyArn,
            GenerationKeyCheckValue = generationKey.keyCheckValue,
            EncryptionKeyArn = pek.keyArn,
            EncryptionKeyCheckValue = pek.keyCheckValue,
            EncryptedPinBlock = encryptedPinBlock,
            PinData = result.pinData,
        )
    }

    suspend fun verifyPinData(request: VerifyPinDataRequest): VerifyPinDataResponse {
        val format = pinBlockFormat(request.PinBlockFormat)
        val verificationKey = usableKey(request.VerificationKeyIdentifier) { it.verify }
        val (pek, enteredPin) = withPinKey(
            request.EncryptionKeyIdentifier,
            request.DukptAttributes?.KeySerialNumber,
            request.DukptAttributes?.DukptDerivationType,
        ) { key, material, alg ->
            key to PinBlockCipher.decrypt(format, request.EncryptedPinBlock.hexToBytes(), request.PrimaryAccountNumber, material, alg)
        }
        val attributes = request.VerificationAttributes

        val ok = when {
            attributes.Ibm3624Pin != null -> attributes.Ibm3624Pin.let { a ->
                val natural = ibmNaturalPin(verificationKey, a.DecimalizationTable, a.PinValidationData,
                    a.PinValidationDataPadCharacter, a.PinOffset.length)
                Ibm3624.pinFromOffset(natural, a.PinOffset) == enteredPin
            }
            attributes.VisaPin != null -> attributes.VisaPin.let { a ->
                val pan = requirePan(request.PrimaryAccountNumber)
                val expected = withMaterial(verificationKey) {
                    VisaPvv.generate(it, verificationKey.alg(), pan, a.PinVerificationKeyIndex, enteredPin)
                }
                constantTimeEquals(expected, a.VerificationValue)
            }
            else -> throw validation("Unsupported or missing PIN verification attributes")
        }
        if (!ok) throw verificationFailed("PIN verification failed")

        return VerifyPinDataResponse(
            VerificationKeyArn = verificationKey.keyArn,
            VerificationKeyCheckValue = verificationKey.keyCheckValue,
            EncryptionKeyArn = pek.keyArn,
            EncryptionKeyCheckValue = pek.keyCheckValue,
        )
    }

    suspend fun translatePinData(request: TranslatePinDataRequest): TranslatePinDataResponse {
        val (inFormat, inPan) = translationFormat(request.IncomingTranslationAttributes)
        val (outFormat, outPan) = translationFormat(request.OutgoingTranslationAttributes)

        val pin = withPinKey(
            request.IncomingKeyIdentifier,
            request.IncomingDukptAttributes?.KeySerialNumber,
            request.IncomingDukptAttributes?.DukptKeyDerivationType,
        ) { _, material, alg ->
            PinBlockCipher.decrypt(inFormat, request.EncryptedPinBlock.hexToBytes(), inPan, material, alg)
        }
        val (outgoingKey, outgoingBlock) = withPinKey(
            request.OutgoingKeyIdentifier,
            request.OutgoingDukptAttributes?.KeySerialNumber,
            request.OutgoingDukptAttributes?.DukptKeyDerivationType,
        ) { key, material, alg ->
            key to PinBlockCipher.encrypt(outFormat, pin, outPan, material, alg)
        }
        return TranslatePinDataResponse(outgoingKey.keyArn, outgoingKey.keyCheckValue, outgoingBlock)
    }

    // --- Helpers ---

    private data class PinResult(val pin: String, val pinData: PinData)

    private suspend fun ibmNaturalPin(
        key: PaymentKeyEntity,
        decimalizationTable: String,
        validationData: String,
        padCharacter: String,
        pinLength: Int,
    ): String {
        val padChar = padCharacter.singleOrNull()?.uppercaseChar()
            ?: throw validation("PinValidationDataPadCharacter must be a single hex digit")
        return withMaterial(key) {
            Ibm3624.naturalPin(it, key.alg(), validationData, padChar, decimalizationTable, pinLength)
        }
    }

    private suspend fun recoverPin(
        encryptedPinBlock: String,
        format: Int,
        pan: String?,
        pek: PaymentKeyEntity,
    ): String = withMaterial(pek) {
        PinBlockCipher.decrypt(format, encryptedPinBlock.hexToBytes(), pan, it, pek.alg())
    }

    /**
     * Runs [block] with the PIN encryption key material. When [ksnHex] is set,
     * the identified key is a BDK and the PIN key is DUKPT-derived (TDES);
     * otherwise the key's stored material is used directly.
     */
    private suspend fun <T> withPinKey(
        keyIdentifier: String,
        ksnHex: String?,
        derivationType: String?,
        block: (key: PaymentKeyEntity, material: ByteArray, algorithm: KeyAlgorithm) -> T,
    ): T {
        if (ksnHex != null) {
            val bdk = usableKey(keyIdentifier) { it.deriveKey }
            val ksn = DukptSupport.ksnBytes(ksnHex)
            DukptSupport.requireTdesDerivation(derivationType)
            return withMaterial(bdk) { bdkMaterial ->
                val derived = TdesDukpt.deriveVariantKey(bdkMaterial, ksn, DukptVariant.PIN)
                try {
                    block(bdk, derived, KeyAlgorithm.TDES_2KEY)
                } finally {
                    derived.fill(0)
                }
            }
        }
        val pek = usableKey(keyIdentifier) { it.encrypt || it.decrypt }
        return withMaterial(pek) { material -> block(pek, material, pek.alg()) }
    }

    private fun translationFormat(attributes: TranslationIsoFormats): Pair<Int, String?> = when {
        attributes.IsoFormat0 != null -> 0 to attributes.IsoFormat0.PrimaryAccountNumber
        attributes.IsoFormat1 != null -> 1 to null
        attributes.IsoFormat3 != null -> 3 to attributes.IsoFormat3.PrimaryAccountNumber
        attributes.IsoFormat4 != null -> 4 to attributes.IsoFormat4.PrimaryAccountNumber
        else -> throw validation("Missing translation ISO format attributes")
    }

    private fun pinBlockFormat(value: String): Int = when (value) {
        "ISO_FORMAT_0" -> 0
        "ISO_FORMAT_1" -> 1
        "ISO_FORMAT_3" -> 3
        "ISO_FORMAT_4" -> 4
        else -> throw validation("Unsupported PinBlockFormat: $value")
    }

    private fun randomPin(length: Int): String {
        require(length in 4..12) { "PinDataLength must be 4-12" }
        return buildString { repeat(length) { append(random.nextInt(10)) } }
    }

    private fun requirePan(pan: String?): String =
        pan ?: throw validation("PrimaryAccountNumber is required for this operation")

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

    private suspend fun <T> withMaterial(key: PaymentKeyEntity, block: (ByteArray) -> T): T {
        val material = keyStore.keyMaterial(key.keyArn)
        try {
            return block(material)
        } catch (e: IllegalArgumentException) {
            throw HsmApiException.validation(e.message ?: "Invalid request")
        } finally {
            material.fill(0)
        }
    }

    private fun constantTimeEquals(a: String, b: String): Boolean =
        java.security.MessageDigest.isEqual(a.encodeToByteArray(), b.encodeToByteArray())

    private fun PaymentKeyEntity.alg(): KeyAlgorithm = KeyAlgorithm.valueOf(keyAlgorithm)
}
