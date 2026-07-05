package com.paymentcryptography.ui

import com.paymentcryptography.shared.ClearKeyMaterial
import com.paymentcryptography.shared.ImportClearKeyRequest
import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary

interface HsmGateway {
    suspend fun fetchStatus(): EmulatorStatus
    suspend fun fetchCapabilities(): List<EmulatorCapability>
    suspend fun fetchKeyCount(): Int
    suspend fun fetchRequests(): List<RequestLogSummary>
    suspend fun fetchRequest(requestId: String, reveal: Boolean = false): RequestLogDetail
    suspend fun clearRequests()

    // Key management (M8.2). Default bodies keep test fakes that don't exercise
    // keys compiling; KtorHsmApiClient provides the real implementations.
    suspend fun listKeys(): List<KeyRow> = error("listKeys not supported")
    suspend fun getKeyDetail(keyArn: String): KeyDetail = error("getKeyDetail not supported")
    suspend fun clearKeyMaterial(keyIdentifier: String, reveal: Boolean): ClearKeyMaterial =
        error("clearKeyMaterial not supported")

    /** AWS control-plane lifecycle: StartKeyUsage, StopKeyUsage, DeleteKey, RestoreKey. */
    suspend fun keyLifecycle(operation: String, keyArn: String): KeyDetail =
        error("keyLifecycle not supported")

    /** Creates a symmetric key via AWS CreateKey. */
    suspend fun createKey(form: CreateKeyForm): KeyDetail = error("createKey not supported")

    /** Imports a clear symmetric key via the emulator-only admin endpoint; returns the key ARN. */
    suspend fun importClearKey(request: ImportClearKeyRequest): String = error("importClearKey not supported")

    // Aliases and tags (AWS control plane).
    suspend fun keyAliases(keyArn: String): List<String> = error("keyAliases not supported")
    suspend fun createAlias(alias: String, keyArn: String): Unit = error("createAlias not supported")
    suspend fun deleteAlias(alias: String): Unit = error("deleteAlias not supported")
    suspend fun keyTags(keyArn: String): Map<String, String> = error("keyTags not supported")
    suspend fun tagKey(keyArn: String, key: String, value: String): Unit = error("tagKey not supported")
    suspend fun untagKey(keyArn: String, key: String): Unit = error("untagKey not supported")

    // Data / MAC operations (M8.3). [path] is the data-plane path or the AWS
    // JSON 1.0 target operation; [requestJson] is the pre-built request body.
    suspend fun runDataOperation(
        method: DataOperationCall,
        requestJson: String,
        primaryField: String,
        primaryLabel: String,
    ): OperationResult = error("runDataOperation not supported")

    /** Emulator-only crypto trace for a request id; null when none was captured. Masked unless [reveal]. */
    suspend fun fetchCryptoTrace(requestId: String, reveal: Boolean = false): com.paymentcryptography.shared.CryptoTrace? =
        error("fetchCryptoTrace not supported")

    fun close()
}
