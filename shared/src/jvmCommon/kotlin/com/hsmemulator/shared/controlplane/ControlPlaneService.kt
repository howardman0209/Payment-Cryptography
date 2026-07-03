package com.hsmemulator.shared.controlplane

import com.hsmemulator.shared.controlplane.HsmApiException.Companion.conflict
import com.hsmemulator.shared.controlplane.HsmApiException.Companion.notFound
import com.hsmemulator.shared.controlplane.HsmApiException.Companion.validation
import com.hsmemulator.shared.crypto.Kcv
import com.hsmemulator.shared.model.KeyClass
import com.hsmemulator.shared.model.KeyState
import com.hsmemulator.shared.storage.AliasEntity
import com.hsmemulator.shared.storage.HsmDatabase
import com.hsmemulator.shared.storage.HsmKeyStore
import com.hsmemulator.shared.storage.PaymentKeyEntity
import com.hsmemulator.shared.storage.TagEntity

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

    /** Accepts a key ARN, an alias name (alias/...), or an alias ARN. */
    suspend fun resolveKey(identifier: String): PaymentKeyEntity {
        val aliasName = when {
            identifier.startsWith("alias/") -> identifier
            identifier.contains(":alias/") -> "alias/" + identifier.substringAfter(":alias/")
            else -> null
        }
        val keyArn = if (aliasName != null) {
            val alias = aliasDao.find(aliasName) ?: throw notFound(identifier)
            alias.keyArn ?: throw notFound("$identifier is not associated with a key")
        } else {
            identifier
        }
        return keyDao.findByArn(keyArn) ?: throw notFound(identifier)
    }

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
