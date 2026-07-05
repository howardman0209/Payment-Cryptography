package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.ClearKeyMaterial
import com.paymentcryptography.shared.ImportClearKeyRequest
import com.paymentcryptography.shared.ImportClearKeyResponse
import com.paymentcryptography.shared.Sensitivity
import com.paymentcryptography.shared.SensitiveValue
import com.paymentcryptography.shared.api.HsmApiException
import com.paymentcryptography.shared.crypto.toHexUpper
import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.model.KeyAttributes
import com.paymentcryptography.shared.model.KeyClass
import com.paymentcryptography.shared.storage.AliasEntity
import com.paymentcryptography.shared.storage.HsmDatabase
import com.paymentcryptography.shared.storage.HsmKeyStore
import java.security.MessageDigest

/**
 * Emulator-only key inspection used by the learning UI: reveal clear symmetric
 * key material (masked by default) and import a clear key. These are exposed
 * only under the `/_emulator` admin namespace, never as AWS operations.
 */
class EmulatorAdminService(
    private val keyStore: HsmKeyStore,
    private val database: HsmDatabase,
) {

    suspend fun clearKeyMaterial(identifier: String, reveal: Boolean): ClearKeyMaterial? {
        val entity = keyStore.resolveKey(identifier) ?: return null
        val algorithm = KeyAlgorithm.valueOf(entity.keyAlgorithm)
        if (!algorithm.isSymmetric) {
            throw HsmApiException.validation(
                "Clear material is only exposed for symmetric keys; ${entity.keyArn} is asymmetric and its private key is never revealed",
            )
        }
        val material = keyStore.keyMaterial(entity.keyArn)
        try {
            return ClearKeyMaterial(
                keyArn = entity.keyArn,
                keyAlgorithm = entity.keyAlgorithm,
                keyClass = entity.keyClass,
                keyUsage = entity.keyUsage,
                keyCheckValue = entity.keyCheckValue,
                keyCheckValueAlgorithm = entity.keyCheckValueAlgorithm,
                exportable = entity.exportable,
                origin = entity.keyOrigin,
                clearKey = sensitive(
                    "Clear key material", material.toHexUpper(), reveal,
                    "The raw key. Inside AWS Payment Cryptography and production HSMs this value never leaves the security boundary.",
                ),
                wrappedKey = sensitive(
                    "Wrapped at rest", entity.wrappedKeyMaterial.toHexUpper(), reveal,
                    "The key as stored on disk, envelope-encrypted under the platform master key (Android Keystore or PKCS12 vault).",
                ),
                revealed = reveal,
            )
        } finally {
            material.fill(0)
        }
    }

    suspend fun importClearKey(request: ImportClearKeyRequest): ImportClearKeyResponse {
        if (!request.KeyAlgorithm.isSymmetric) {
            throw HsmApiException.validation("Clear-key import supports symmetric keys only")
        }
        val material = parseKey(request.ClearKeyHex, request.KeyAlgorithm)
        val attributes = KeyAttributes(
            KeyAlgorithm = request.KeyAlgorithm,
            KeyClass = KeyClass.SYMMETRIC_KEY,
            KeyUsage = request.KeyUsage,
            KeyModesOfUse = request.KeyModesOfUse,
        )
        val entity = keyStore.importSymmetricKey(
            attributes = attributes,
            material = material.copyOf(),
            enabled = request.Enabled,
            exportable = request.Exportable,
        )
        request.Alias?.let { alias ->
            if (!Regex("alias/[a-zA-Z0-9/_-]+").matches(alias)) {
                throw HsmApiException.validation("AliasName must match alias/[a-zA-Z0-9/_-]+")
            }
            database.aliasDao().insert(AliasEntity(alias, entity.keyArn))
        }
        val oddParity = request.KeyAlgorithm.isTdes && material.all { (it.toInt() and 0xFF).countOneBits() % 2 == 1 }
        material.fill(0)
        return ImportClearKeyResponse(
            keyArn = entity.keyArn,
            keyAlgorithm = entity.keyAlgorithm,
            keyUsage = entity.keyUsage,
            keyCheckValue = entity.keyCheckValue,
            keyCheckValueAlgorithm = entity.keyCheckValueAlgorithm,
            exportable = entity.exportable,
            oddParity = oddParity,
        )
    }

    private fun parseKey(hex: String, algorithm: KeyAlgorithm): ByteArray {
        if (hex.length % 2 != 0 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            throw HsmApiException.validation("ClearKeyHex must be an even-length hexadecimal string")
        }
        val bytes = ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        val expected = when (algorithm) {
            KeyAlgorithm.TDES_2KEY, KeyAlgorithm.AES_128 -> 16
            KeyAlgorithm.TDES_3KEY, KeyAlgorithm.AES_192 -> 24
            KeyAlgorithm.AES_256 -> 32
            else -> throw HsmApiException.validation("Unsupported clear-key algorithm $algorithm")
        }
        if (bytes.size != expected) {
            throw HsmApiException.validation("$algorithm expects $expected bytes but got ${bytes.size}")
        }
        return bytes
    }

    private fun sensitive(label: String, rawHex: String, reveal: Boolean, explanation: String): SensitiveValue {
        val byteLength = rawHex.length / 2
        val fingerprint = MessageDigest.getInstance("SHA-256")
            .digest(rawHex.encodeToByteArray()).take(6).joinToString("") { "%02X".format(it) }
        return SensitiveValue(
            label = label,
            rawValue = if (reveal) rawHex else "",
            maskedValue = "<masked: $byteLength bytes; sha256 $fingerprint>",
            sensitivity = Sensitivity.SECRET_KEY_MATERIAL,
            byteLength = byteLength,
            fingerprint = fingerprint,
            productionExplanation = explanation,
        )
    }
}
