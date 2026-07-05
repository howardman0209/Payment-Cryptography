package com.paymentcryptography.ui

import com.paymentcryptography.shared.ClearKeyMaterial
import com.paymentcryptography.shared.ImportClearKeyRequest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class KeysUiState(
    val loading: Boolean = false,
    val keys: List<KeyRow> = emptyList(),
    val selectedArn: String? = null,
    val detail: KeyDetail? = null,
    val material: ClearKeyMaterial? = null,
    val materialNote: String? = null,
    val aliases: List<String> = emptyList(),
    val tags: Map<String, String> = emptyMap(),
    val errorMessage: String? = null,
    val createError: String? = null,
)

class KeysController(private val gateway: HsmGateway) {

    private val mutableState = MutableStateFlow(KeysUiState())
    val state: StateFlow<KeysUiState> = mutableState.asStateFlow()

    /** Reloads the inventory. Background polling passes [silent] = true (see RequestLogController). */
    suspend fun refresh(silent: Boolean = false) {
        if (!silent) mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        try {
            val keys = gateway.listKeys()
            mutableState.value = mutableState.value.copy(loading = false, keys = keys, errorMessage = null)
        } catch (e: Exception) {
            if (!silent) {
                mutableState.value = mutableState.value.copy(
                    loading = false,
                    errorMessage = e.message ?: "Keys could not be loaded",
                )
            }
        }
    }

    suspend fun select(keyArn: String, reveal: Boolean = false) {
        mutableState.value = mutableState.value.copy(
            loading = true, selectedArn = keyArn, detail = null, material = null, materialNote = null,
            aliases = emptyList(), tags = emptyMap(), errorMessage = null,
        )
        mutableState.value = try {
            val detail = gateway.getKeyDetail(keyArn)
            val material = if (detail.key.isSymmetric) gateway.clearKeyMaterial(keyArn, reveal) else null
            mutableState.value.copy(
                loading = false,
                detail = detail,
                material = material,
                materialNote = if (detail.key.isSymmetric) null
                else "Private key material of an asymmetric key pair is never exposed. Only its public certificate is available.",
                aliases = gateway.keyAliases(keyArn),
                tags = gateway.keyTags(keyArn),
            )
        } catch (e: Exception) {
            mutableState.value.copy(loading = false, errorMessage = e.message ?: "Key detail could not be loaded")
        }
    }

    private suspend fun reloadAliasesAndTags() {
        val arn = mutableState.value.selectedArn ?: return
        try {
            mutableState.value = mutableState.value.copy(aliases = gateway.keyAliases(arn), tags = gateway.keyTags(arn))
        } catch (e: Exception) {
            mutableState.value = mutableState.value.copy(errorMessage = e.message ?: "Aliases and tags could not be refreshed")
        }
    }

    suspend fun addAlias(alias: String) = mutate { gateway.createAlias(alias, it) }
    suspend fun removeAlias(alias: String) = mutate { gateway.deleteAlias(alias) }
    suspend fun addTag(key: String, value: String) = mutate { gateway.tagKey(it, key, value) }
    suspend fun removeTag(key: String) = mutate { gateway.untagKey(it, key) }

    private suspend fun mutate(action: suspend (keyArn: String) -> Unit) {
        val arn = mutableState.value.selectedArn ?: return
        try {
            action(arn)
            reloadAliasesAndTags()
        } catch (e: Exception) {
            mutableState.value = mutableState.value.copy(errorMessage = e.message ?: "The change could not be applied")
        }
    }

    /** Reloads the selected key's clear material with reveal on/off. */
    suspend fun setMaterialReveal(reveal: Boolean) {
        val arn = mutableState.value.selectedArn ?: return
        val detail = mutableState.value.detail ?: return
        if (!detail.key.isSymmetric) return
        mutableState.value = try {
            mutableState.value.copy(material = gateway.clearKeyMaterial(arn, reveal))
        } catch (e: Exception) {
            mutableState.value.copy(errorMessage = e.message ?: "Clear key material could not be loaded")
        }
    }

    /** Runs an AWS lifecycle operation on the selected key and refreshes the view. */
    suspend fun lifecycle(operation: String) {
        val arn = mutableState.value.selectedArn ?: return
        mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        try {
            val detail = gateway.keyLifecycle(operation, arn)
            mutableState.value = mutableState.value.copy(loading = false, detail = detail)
            refresh(silent = true)
        } catch (e: Exception) {
            mutableState.value = mutableState.value.copy(loading = false, errorMessage = e.message ?: "$operation failed")
        }
    }

    /** Creates a key via AWS CreateKey; returns true and opens the new key on success. */
    suspend fun createKey(form: CreateKeyForm): Boolean = runCreate {
        gateway.createKey(form).key.keyArn
    }

    /** Imports a clear key via the emulator-only endpoint; returns true and opens it on success. */
    suspend fun importClearKey(request: ImportClearKeyRequest): Boolean = runCreate {
        gateway.importClearKey(request)
    }

    private suspend fun runCreate(action: suspend () -> String): Boolean {
        mutableState.value = mutableState.value.copy(createError = null)
        return try {
            val keyArn = action()
            refresh(silent = true)
            select(keyArn)
            true
        } catch (e: Exception) {
            mutableState.value = mutableState.value.copy(createError = e.message ?: "The key could not be created")
            false
        }
    }

    fun clearCreateError() {
        mutableState.value = mutableState.value.copy(createError = null)
    }

    fun closeDetail() {
        mutableState.value = mutableState.value.copy(selectedArn = null, detail = null, material = null, materialNote = null)
    }
}
