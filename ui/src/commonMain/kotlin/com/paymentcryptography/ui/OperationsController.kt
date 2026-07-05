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
    val errorMessage: String? = null,
)

class OperationsController(private val gateway: HsmGateway) {

    private val mutableState = MutableStateFlow(OperationsUiState())
    val state: StateFlow<OperationsUiState> = mutableState.asStateFlow()

    fun setOperation(operation: LabOperation) {
        mutableState.value = mutableState.value.copy(operation = operation, result = null)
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

    /** Builds and runs the operation, exposing the request id and raw request/response. */
    suspend fun run(inputs: OperationInputs) {
        val operation = mutableState.value.operation
        mutableState.value = mutableState.value.copy(running = true, errorMessage = null)
        mutableState.value = try {
            val (call, json, primary) = buildRequest(operation, inputs)
            val result = gateway.runDataOperation(call, json, primary.first, primary.second)
            mutableState.value.copy(running = false, result = result)
        } catch (e: Exception) {
            mutableState.value.copy(running = false, errorMessage = e.message ?: "The operation could not be run")
        }
    }

    fun clearResult() {
        mutableState.value = mutableState.value.copy(result = null, errorMessage = null)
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
