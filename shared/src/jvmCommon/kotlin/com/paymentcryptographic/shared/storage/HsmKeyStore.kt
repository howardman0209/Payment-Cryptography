package com.paymentcryptographic.shared.storage

import com.paymentcryptographic.shared.crypto.Kcv
import com.paymentcryptographic.shared.crypto.KeyMaterial
import com.paymentcryptographic.shared.crypto.asym.EccKeyExchange
import com.paymentcryptographic.shared.model.KeyAttributes
import com.paymentcryptographic.shared.model.KeyOrigin
import com.paymentcryptographic.shared.model.KeyState
import com.paymentcryptographic.shared.vault.KeyVault
import kotlin.random.Random

/**
 * Key lifecycle facade: generates working keys, computes KCVs, wraps material
 * with the platform vault, and persists everything in the Room database.
 */
class HsmKeyStore(
    private val database: HsmDatabase,
    private val vault: KeyVault,
) {

    private val dao get() = database.paymentKeyDao()

    /** Wrap/unwrap arbitrary secret bytes (e.g. an import token's private key) under the vault. */
    fun protect(data: ByteArray): ByteArray = vault.wrap(data)
    fun reveal(data: ByteArray): ByteArray = vault.unwrap(data)

    suspend fun createSymmetricKey(
        attributes: KeyAttributes,
        enabled: Boolean = true,
        exportable: Boolean = false,
    ): PaymentKeyEntity {
        require(attributes.KeyAlgorithm.isSymmetric) {
            "createSymmetricKey only supports symmetric algorithms, got ${attributes.KeyAlgorithm}"
        }
        val material = KeyMaterial.generate(attributes.KeyAlgorithm)
        return store(attributes, material, KeyOrigin.AWS_PAYMENT_CRYPTOGRAPHY, enabled, exportable)
    }

    /** Generates and stores an ECC key pair (private key vault-wrapped, public key stored). */
    suspend fun createEccKeyPair(
        attributes: KeyAttributes,
        enabled: Boolean = true,
        exportable: Boolean = false,
    ): PaymentKeyEntity {
        require(attributes.KeyAlgorithm.isEcc) {
            "createEccKeyPair only supports ECC algorithms, got ${attributes.KeyAlgorithm}"
        }
        val keyPair = EccKeyExchange.generateKeyPair(attributes.KeyAlgorithm)
        val publicKey = keyPair.public.encoded
        val entity = baseEntity(attributes, KeyOrigin.AWS_PAYMENT_CRYPTOGRAPHY, enabled, exportable).copy(
            keyCheckValue = publicKeyKcv(publicKey),
            keyCheckValueAlgorithm = "SHA_1",
            wrappedKeyMaterial = vault.wrap(keyPair.private.encoded),
            publicKeyMaterial = publicKey,
        )
        dao.insert(entity)
        return entity
    }

    /** Stores externally-supplied key material (e.g. imported via a TR-31 key block). */
    suspend fun importSymmetricKey(
        attributes: KeyAttributes,
        material: ByteArray,
        enabled: Boolean = true,
        exportable: Boolean = false,
    ): PaymentKeyEntity {
        require(attributes.KeyAlgorithm.isSymmetric) {
            "importSymmetricKey only supports symmetric algorithms, got ${attributes.KeyAlgorithm}"
        }
        return store(attributes, material, KeyOrigin.EXTERNAL, enabled, exportable)
    }

    private suspend fun store(
        attributes: KeyAttributes,
        material: ByteArray,
        origin: KeyOrigin,
        enabled: Boolean,
        exportable: Boolean,
    ): PaymentKeyEntity {
        val entity = baseEntity(attributes, origin, enabled, exportable).copy(
            keyCheckValue = Kcv.compute(attributes.KeyAlgorithm, material),
            keyCheckValueAlgorithm = Kcv.algorithmFor(attributes.KeyAlgorithm).name,
            wrappedKeyMaterial = vault.wrap(material),
        )
        material.fill(0)
        dao.insert(entity)
        return entity
    }

    private fun baseEntity(
        attributes: KeyAttributes,
        origin: KeyOrigin,
        enabled: Boolean,
        exportable: Boolean,
    ): PaymentKeyEntity = PaymentKeyEntity(
        keyArn = newKeyArn(),
        keyAlgorithm = attributes.KeyAlgorithm.name,
        keyClass = attributes.KeyClass.name,
        keyUsage = attributes.KeyUsage.name,
        modesOfUse = attributes.KeyModesOfUse.let {
            ModesOfUseColumns(
                encrypt = it.Encrypt,
                decrypt = it.Decrypt,
                wrap = it.Wrap,
                unwrap = it.Unwrap,
                generate = it.Generate,
                sign = it.Sign,
                verify = it.Verify,
                deriveKey = it.DeriveKey,
                noRestrictions = it.NoRestrictions,
            )
        },
        keyCheckValue = "",
        keyCheckValueAlgorithm = "",
        keyOrigin = origin.name,
        keyState = KeyState.CREATE_COMPLETE.name,
        enabled = enabled,
        exportable = exportable,
        createTimestamp = System.currentTimeMillis(),
        deletePendingTimestamp = null,
        wrappedKeyMaterial = ByteArray(0),
        publicKeyMaterial = null,
    )

    /** A public-key KCV: the leftmost 3 bytes of SHA-1 over the SubjectPublicKeyInfo. */
    private fun publicKeyKcv(spki: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-1").digest(spki)
            .copyOf(3).joinToString("") { "%02X".format(it) }

    suspend fun getKey(arn: String): PaymentKeyEntity? = dao.findByArn(arn)

    suspend fun listKeys(): List<PaymentKeyEntity> = dao.listAll()

    suspend fun deleteKey(arn: String) = dao.deleteByArn(arn)

    /**
     * Resolves a key identifier — a key ARN, an alias name (alias/...), or an
     * alias ARN — to the stored key, or null if it cannot be resolved.
     */
    suspend fun resolveKey(identifier: String): PaymentKeyEntity? {
        val aliasName = when {
            identifier.startsWith("alias/") -> identifier
            identifier.contains(":alias/") -> "alias/" + identifier.substringAfter(":alias/")
            else -> null
        }
        val keyArn = if (aliasName != null) {
            database.aliasDao().find(aliasName)?.keyArn ?: return null
        } else {
            identifier
        }
        return dao.findByArn(keyArn)
    }

    /** Unwraps and returns the plain working key for cryptographic operations. */
    suspend fun keyMaterial(arn: String): ByteArray {
        val entity = dao.findByArn(arn)
            ?: throw NoSuchElementException("Key not found: $arn")
        return vault.unwrap(entity.wrappedKeyMaterial)
    }

    private fun newKeyArn(): String {
        val keyId = buildString {
            repeat(16) { append(ARN_ALPHABET[Random.nextInt(ARN_ALPHABET.length)]) }
        }
        return "arn:aws:payment-cryptography:local:000000000000:key/$keyId"
    }

    private companion object {
        const val ARN_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
    }
}
