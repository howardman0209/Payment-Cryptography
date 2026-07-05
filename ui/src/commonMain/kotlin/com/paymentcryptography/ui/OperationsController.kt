package com.paymentcryptography.ui

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/** Form inputs for a data/MAC operation; the controller turns these into the AWS request. */
data class OperationInputs(
    val keyArn: String,
    val outgoingKeyArn: String = "",
    val mode: String = "CBC",
    val outgoingMode: String = "CBC",
    val iv: String = "",
    val data: String = "",
    val mac: String = "",
    val macAlgorithm: String = "CMAC",
    val macLength: String = "",
)

data class OperationsUiState(
    val loading: Boolean = false,
    val keys: List<KeyRow> = emptyList(),
    val operation: LabOperation = LabOperation.ENCRYPT,
    val running: Boolean = false,
    val result: OperationResult? = null,
    val trace: com.paymentcryptography.shared.CryptoTrace? = null,
    val errorMessage: String? = null,
)

class OperationsController(private val gateway: HsmGateway) {

    private val mutableState = MutableStateFlow(OperationsUiState())
    val state: StateFlow<OperationsUiState> = mutableState.asStateFlow()

    fun setOperation(operation: LabOperation) {
        mutableState.value = mutableState.value.copy(operation = operation, result = null, trace = null)
    }

    suspend fun refreshKeys(silent: Boolean = false) {
        if (!silent) mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        try {
            val keys = gateway.listKeys()
            mutableState.value = mutableState.value.copy(loading = false, keys = keys)
        } catch (e: Exception) {
            if (!silent) mutableState.value = mutableState.value.copy(loading = false, errorMessage = e.message ?: "Keys could not be loaded")
        }
    }

    /** Builds and runs the operation, exposing the request id, raw request/response, and a masked crypto trace. */
    suspend fun run(inputs: OperationInputs) {
        val operation = mutableState.value.operation
        mutableState.value = mutableState.value.copy(running = true, errorMessage = null, trace = null)
        mutableState.value = try {
            val (call, json, primary) = buildRequest(operation, inputs)
            val result = gateway.runDataOperation(call, json, primary.first, primary.second)
            val trace = result.requestId?.let { runCatching { gateway.fetchCryptoTrace(it, reveal = false) }.getOrNull() }
            mutableState.value.copy(running = false, result = result, trace = trace)
        } catch (e: Exception) {
            mutableState.value.copy(running = false, errorMessage = e.message ?: "The operation could not be run")
        }
    }

    /** Re-fetches the current trace with secret values revealed. */
    suspend fun revealTrace() {
        val requestId = mutableState.value.result?.requestId ?: return
        val revealed = runCatching { gateway.fetchCryptoTrace(requestId, reveal = true) }.getOrNull()
        if (revealed != null) mutableState.value = mutableState.value.copy(trace = revealed)
    }

    fun clearResult() {
        mutableState.value = mutableState.value.copy(result = null, trace = null, errorMessage = null)
    }

    private fun buildRequest(
        operation: LabOperation,
        inputs: OperationInputs,
    ): Triple<DataOperationCall, String, Pair<String, String>> = when (operation) {
        LabOperation.ENCRYPT -> Triple(
            DataOperationCall.KeyPath(inputs.keyArn, "encrypt"),
            buildJsonObject {
                put("PlainText", inputs.data)
                putJsonObject("EncryptionAttributes") { putSymmetric(inputs.mode, inputs.iv) }
            }.toString(),
            "CipherText" to "Cipher text",
        )
        LabOperation.DECRYPT -> Triple(
            DataOperationCall.KeyPath(inputs.keyArn, "decrypt"),
            buildJsonObject {
                put("CipherText", inputs.data)
                putJsonObject("DecryptionAttributes") { putSymmetric(inputs.mode, inputs.iv) }
            }.toString(),
            "PlainText" to "Plain text",
        )
        LabOperation.REENCRYPT -> Triple(
            DataOperationCall.KeyPath(inputs.keyArn, "reencrypt"),
            buildJsonObject {
                put("OutgoingKeyIdentifier", inputs.outgoingKeyArn)
                put("CipherText", inputs.data)
                putJsonObject("IncomingEncryptionAttributes") { putSymmetric(inputs.mode, inputs.iv) }
                putJsonObject("OutgoingEncryptionAttributes") { putSymmetric(inputs.outgoingMode, "") }
            }.toString(),
            "CipherText" to "Cipher text",
        )
        LabOperation.GENERATE_MAC -> Triple(
            DataOperationCall.Path("/mac/generate"),
            buildJsonObject {
                put("KeyIdentifier", inputs.keyArn)
                put("MessageData", inputs.data)
                putJsonObject("GenerationAttributes") { put("Algorithm", inputs.macAlgorithm) }
                inputs.macLength.toIntOrNull()?.let { put("MacLength", it) }
            }.toString(),
            "Mac" to "MAC",
        )
        LabOperation.VERIFY_MAC -> Triple(
            DataOperationCall.Path("/mac/verify"),
            buildJsonObject {
                put("KeyIdentifier", inputs.keyArn)
                put("MessageData", inputs.data)
                put("Mac", inputs.mac)
                putJsonObject("VerificationAttributes") { put("Algorithm", inputs.macAlgorithm) }
            }.toString(),
            "" to "Verification",
        )
    }

    private fun kotlinx.serialization.json.JsonObjectBuilder.putSymmetric(mode: String, iv: String) {
        putJsonObject("Symmetric") {
            put("Mode", mode)
            if (iv.isNotBlank()) put("InitializationVector", iv)
        }
    }
}
