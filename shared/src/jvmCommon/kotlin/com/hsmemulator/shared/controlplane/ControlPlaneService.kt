package com.hsmemulator.shared.controlplane

import com.hsmemulator.shared.api.HsmApiException.Companion.conflict
import com.hsmemulator.shared.api.HsmApiException.Companion.notFound
import com.hsmemulator.shared.api.HsmApiException.Companion.validation
import com.hsmemulator.shared.crypto.Kcv
import com.hsmemulator.shared.crypto.keyblock.AesKeyBlock
import com.hsmemulator.shared.crypto.keyblock.KeyBlockHeader
import com.hsmemulator.shared.crypto.keyblock.TdesKeyBlock
import com.hsmemulator.shared.model.KeyAlgorithm
import com.hsmemulator.shared.model.KeyClass
import com.hsmemulator.shared.model.KeyState
import com.hsmemulator.shared.storage.AliasEntity
import com.hsmemulator.shared.storage.HsmDatabase
import com.hsmemulator.shared.storage.HsmKeyStore
import com.hsmemulator.shared.storage.PaymentKeyEntity
import com.hsmemulator.shared.storage.TagEntity

/** Version-agnostic unwrapped key block contents. */
private class KeyBlockContents(val header: KeyBlockHeader, val key: ByteArray)

class ControlPlaneService(
    private val database: HsmDatabase,
    private val keyStore: HsmKeyStore,
) {

    private val keyDao get() = database.paymentKeyDao()
    private val aliasDao get() = database.aliasDao()
    private val tagDao get() = database.tagDao()

    // --- Keys ---

    suspend fun createKey(request: CreateKeyRequest): KeyJson {
        val attributes = request.KeyAttributes
        if (!attributes.KeyAlgorithm.isSymmetric || attributes.KeyClass != KeyClass.SYMMETRIC_KEY) {
            throw validation(
                "Only symmetric keys are supported by this emulator; " +
                    "got ${attributes.KeyClass}/${attributes.KeyAlgorithm}"
            )
        }
        request.KeyCheckValueAlgorithm?.let {
            val expected = Kcv.algorithmFor(attributes.KeyAlgorithm).name
            if (it != expected) {
                throw validation("KeyCheckValueAlgorithm $it is not valid for ${attributes.KeyAlgorithm}")
            }
        }
        val entity = keyStore.createSymmetricKey(
            attributes = attributes,
            enabled = request.Enabled ?: true,
            exportable = request.Exportable,
        )
        request.Tags?.forEach { tagDao.upsert(TagEntity(entity.keyArn, it.Key, it.Value)) }
        return entity.toKeyJson()
    }

    suspend fun getKey(request: KeyIdentifierRequest): KeyJson =
        resolveKey(request.KeyIdentifier).toKeyJson()

    suspend fun deleteKey(request: DeleteKeyRequest): KeyJson {
        val entity = resolveKey(request.KeyIdentifier)
        val days = request.DeleteKeyInDays ?: 7
        if (days < 3 || days > 180) throw validation("DeleteKeyInDays must be between 3 and 180")
        val updated = entity.copy(
            keyState = KeyState.DELETE_PENDING.name,
            deletePendingTimestamp = System.currentTimeMillis() + days * 86_400_000L,
        )
        keyDao.update(updated)
        return updated.toKeyJson()
    }

    suspend fun restoreKey(request: KeyIdentifierRequest): KeyJson {
        val entity = resolveKey(request.KeyIdentifier)
        if (entity.keyState != KeyState.DELETE_PENDING.name) {
            throw conflict("Key ${entity.keyArn} is not pending deletion")
        }
        val updated = entity.copy(
            keyState = KeyState.CREATE_COMPLETE.name,
            deletePendingTimestamp = null,
        )
        keyDao.update(updated)
        return updated.toKeyJson()
    }

    suspend fun startKeyUsage(request: KeyIdentifierRequest): KeyJson =
        setEnabled(request.KeyIdentifier, true)

    suspend fun stopKeyUsage(request: KeyIdentifierRequest): KeyJson =
        setEnabled(request.KeyIdentifier, false)

    suspend fun listKeys(request: ListKeysRequest): ListKeysResponse {
        val keys = keyDao.listAll()
            .filter { request.KeyState == null || it.keyState == request.KeyState }
            .map { it.toKeySummaryJson() }
        return ListKeysResponse(Keys = keys)
    }

    // --- Import / Export (TR-31 key blocks) ---

    suspend fun importKey(request: ImportKeyRequest): KeyJson {
        val tr31 = request.KeyMaterial.Tr31KeyBlock
            ?: throw validation("Only Tr31KeyBlock import is supported by this emulator")
        val kek = resolveKek(tr31.WrappingKeyIdentifier)
        val version = tr31.WrappedKeyBlock.firstOrNull()
            ?: throw validation("Empty key block")
        val kekMaterial = keyStore.keyMaterial(kek.keyArn)
        val unwrapped = try {
            when (version) {
                AesKeyBlock.VERSION_ID -> AesKeyBlock.unwrap(kekMaterial, tr31.WrappedKeyBlock)
                    .let { KeyBlockContents(it.header, it.key) }
                TdesKeyBlock.VERSION_ID -> TdesKeyBlock.unwrap(kekMaterial, tr31.WrappedKeyBlock)
                    .let { KeyBlockContents(it.header, it.key) }
                else -> throw validation("Unsupported key block version '$version'; only B and D are supported")
            }
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Key block could not be unwrapped")
        } finally {
            kekMaterial.fill(0)
        }
        val attributes = Tr31Attributes.attributes(unwrapped.header, unwrapped.key.size)
        val entity = keyStore.importSymmetricKey(
            attributes = attributes,
            material = unwrapped.key,
            enabled = request.Enabled ?: true,
            exportable = unwrapped.header.exportability != 'N',
        )
        request.Tags?.forEach { tagDao.upsert(TagEntity(entity.keyArn, it.Key, it.Value)) }
        return entity.toKeyJson()
    }

    suspend fun exportKey(request: ExportKeyRequest): WrappedKeyJson {
        val tr31 = request.KeyMaterial.Tr31KeyBlock
            ?: throw validation("Only Tr31KeyBlock export is supported by this emulator")
        val exportKey = resolveKey(request.ExportKeyIdentifier)
        if (!exportKey.exportable) throw conflict("Key ${exportKey.keyArn} is not exportable")
        val kek = resolveKek(tr31.WrappingKeyIdentifier)
        val kekIsAes = KeyAlgorithm.valueOf(kek.keyAlgorithm).isAes
        val header = Tr31Attributes.header(exportKey.toKeyAttributes())
        val kekMaterial = keyStore.keyMaterial(kek.keyArn)
        val keyMaterial = keyStore.keyMaterial(exportKey.keyArn)
        val keyBlock = try {
            if (kekIsAes) AesKeyBlock.wrap(kekMaterial, header, keyMaterial)
            else TdesKeyBlock.wrap(kekMaterial, header, keyMaterial)
        } finally {
            kekMaterial.fill(0)
            keyMaterial.fill(0)
        }
        return WrappedKeyJson(
            WrappingKeyArn = kek.keyArn,
            WrappedKeyMaterialFormat = "TR31_KEY_BLOCK",
            KeyMaterial = keyBlock,
            KeyCheckValue = exportKey.keyCheckValue,
            KeyCheckValueAlgorithm = exportKey.keyCheckValueAlgorithm,
        )
    }

    /** The wrapping key must be an AES or TDES KEK/KBPK (K0 or K1). */
    private suspend fun resolveKek(identifier: String): PaymentKeyEntity {
        val kek = resolveKey(identifier)
        val usage = kek.keyUsage.substring(5, 7)
        if (usage != "K0" && usage != "K1") {
            throw validation("Wrapping key ${kek.keyArn} must be a key encryption key (K0/K1)")
        }
        val algorithm = KeyAlgorithm.valueOf(kek.keyAlgorithm)
        if (!algorithm.isAes && !algorithm.isTdes) {
            throw validation("The wrapping key must be AES (version D) or TDES (version B)")
        }
        return kek
    }

    // --- Aliases ---

    suspend fun createAlias(request: CreateAliasRequest): AliasResponse {
        validateAliasName(request.AliasName)
        if (aliasDao.find(request.AliasName) != null) {
            throw conflict("Alias ${request.AliasName} already exists")
        }
        request.KeyArn?.let { resolveKey(it) }
        aliasDao.insert(AliasEntity(request.AliasName, request.KeyArn))
        return AliasResponse(AliasJson(request.AliasName, request.KeyArn))
    }

    suspend fun getAlias(request: AliasNameRequest): AliasResponse {
        val alias = aliasDao.find(request.AliasName) ?: throw notFound(request.AliasName)
        return AliasResponse(AliasJson(alias.aliasName, alias.keyArn))
    }

    suspend fun updateAlias(request: UpdateAliasRequest): AliasResponse {
        aliasDao.find(request.AliasName) ?: throw notFound(request.AliasName)
        request.KeyArn?.let { resolveKey(it) }
        aliasDao.update(AliasEntity(request.AliasName, request.KeyArn))
        return AliasResponse(AliasJson(request.AliasName, request.KeyArn))
    }

    suspend fun deleteAlias(request: AliasNameRequest): EmptyResponse {
        aliasDao.find(request.AliasName) ?: throw notFound(request.AliasName)
        aliasDao.delete(request.AliasName)
        return EmptyResponse()
    }

    suspend fun listAliases(@Suppress("UNUSED_PARAMETER") request: ListAliasesRequest): ListAliasesResponse =
        ListAliasesResponse(Aliases = aliasDao.listAll().map { AliasJson(it.aliasName, it.keyArn) })

    // --- Tags ---

    suspend fun tagResource(request: TagResourceRequest): EmptyResponse {
        val entity = resolveKey(request.ResourceArn)
        request.Tags.forEach { tagDao.upsert(TagEntity(entity.keyArn, it.Key, it.Value)) }
        return EmptyResponse()
    }

    suspend fun untagResource(request: UntagResourceRequest): EmptyResponse {
        val entity = resolveKey(request.ResourceArn)
        request.TagKeys.forEach { tagDao.delete(entity.keyArn, it) }
        return EmptyResponse()
    }

    suspend fun listTagsForResource(request: ListTagsForResourceRequest): ListTagsForResourceResponse {
        val entity = resolveKey(request.ResourceArn)
        return ListTagsForResourceResponse(
            Tags = tagDao.listForKey(entity.keyArn).map { TagJson(it.tagKey, it.tagValue) },
        )
    }

    // --- Helpers ---

    private suspend fun resolveKey(identifier: String): PaymentKeyEntity =
        keyStore.resolveKey(identifier) ?: throw notFound(identifier)

    private suspend fun setEnabled(identifier: String, enabled: Boolean): KeyJson {
        val updated = resolveKey(identifier).copy(enabled = enabled)
        keyDao.update(updated)
        return updated.toKeyJson()
    }

    private fun validateAliasName(name: String) {
        if (!Regex("alias/[a-zA-Z0-9/_-]+").matches(name)) {
            throw validation("AliasName must match alias/[a-zA-Z0-9/_-]+")
        }
    }
}
