package com.paymentcryptographic.shared.controlplane

import com.paymentcryptographic.shared.api.HsmApiException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString

/**
 * Dispatches AWS JSON 1.0 operations (from the X-Amz-Target header) to the
 * control plane service and handles JSON (de)serialization.
 */
class ControlPlaneRouter(private val service: ControlPlaneService) {

    suspend fun handle(operation: String, requestBody: String): String {
        val body = requestBody.ifBlank { "{}" }
        try {
            return when (operation) {
                "CreateKey" -> respond(KeyResponse(service.createKey(decode(body))))
                "GetKey" -> respond(KeyResponse(service.getKey(decode(body))))
                "DeleteKey" -> respond(KeyResponse(service.deleteKey(decode(body))))
                "RestoreKey" -> respond(KeyResponse(service.restoreKey(decode(body))))
                "StartKeyUsage" -> respond(KeyResponse(service.startKeyUsage(decode(body))))
                "StopKeyUsage" -> respond(KeyResponse(service.stopKeyUsage(decode(body))))
                "ListKeys" -> respond(service.listKeys(decode(body)))
                "GetParametersForImport" -> respond(service.getParametersForImport(decode(body)))
                "GetParametersForExport" -> respond(service.getParametersForExport(decode(body)))
                "GetPublicKeyCertificate" -> respond(service.getPublicKeyCertificate(decode(body)))
                "ImportKey" -> respond(KeyResponse(service.importKey(decode(body))))
                "ExportKey" -> respond(ExportKeyResponse(service.exportKey(decode(body))))
                "CreateAlias" -> respond(service.createAlias(decode(body)))
                "GetAlias" -> respond(service.getAlias(decode(body)))
                "UpdateAlias" -> respond(service.updateAlias(decode(body)))
                "DeleteAlias" -> respond(service.deleteAlias(decode(body)))
                "ListAliases" -> respond(service.listAliases(decode(body)))
                "TagResource" -> respond(service.tagResource(decode(body)))
                "UntagResource" -> respond(service.untagResource(decode(body)))
                "ListTagsForResource" -> respond(service.listTagsForResource(decode(body)))
                else -> throw HsmApiException(
                    "UnknownOperationException",
                    "Unknown control plane operation: $operation",
                )
            }
        } catch (e: SerializationException) {
            throw HsmApiException.validation(e.message ?: "Malformed request body")
        } catch (e: IllegalArgumentException) {
            throw HsmApiException.validation(e.message ?: "Invalid request")
        }
    }

    private inline fun <reified T> decode(body: String): T = AwsJson.decodeFromString(body)

    private inline fun <reified T> respond(response: T): String = AwsJson.encodeToString(response)
}
