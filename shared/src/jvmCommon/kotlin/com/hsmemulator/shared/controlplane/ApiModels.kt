package com.hsmemulator.shared.controlplane

import com.hsmemulator.shared.model.KeyAttributes
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** JSON configuration matching the AWS JSON 1.0 wire behavior. */
val AwsJson = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
    encodeDefaults = true
}

@Serializable
data class AwsErrorJson(
    @SerialName("__type") val type: String,
    val Message: String,
)

@Serializable
data class KeyJson(
    val KeyArn: String,
    val KeyAttributes: KeyAttributes,
    val KeyCheckValue: String,
    val KeyCheckValueAlgorithm: String,
    val Enabled: Boolean,
    val Exportable: Boolean,
    val KeyState: String,
    val KeyOrigin: String,
    val CreateTimestamp: Double,
    val DeletePendingTimestamp: Double? = null,
)

@Serializable
data class KeySummaryJson(
    val KeyArn: String,
    val KeyAttributes: KeyAttributes,
    val KeyCheckValue: String,
    val Enabled: Boolean,
    val Exportable: Boolean,
    val KeyState: String,
)

@Serializable
data class TagJson(val Key: String, val Value: String)

@Serializable
data class AliasJson(val AliasName: String, val KeyArn: String? = null)

// --- Requests ---

@Serializable
data class CreateKeyRequest(
    val KeyAttributes: KeyAttributes,
    val Exportable: Boolean,
    val Enabled: Boolean? = null,
    val KeyCheckValueAlgorithm: String? = null,
    val Tags: List<TagJson>? = null,
)

@Serializable
data class KeyIdentifierRequest(val KeyIdentifier: String)

@Serializable
data class DeleteKeyRequest(
    val KeyIdentifier: String,
    val DeleteKeyInDays: Int? = null,
)

@Serializable
data class ListKeysRequest(
    val KeyState: String? = null,
    val MaxResults: Int? = null,
    val NextToken: String? = null,
)

@Serializable
data class CreateAliasRequest(val AliasName: String, val KeyArn: String? = null)

@Serializable
data class UpdateAliasRequest(val AliasName: String, val KeyArn: String? = null)

@Serializable
data class AliasNameRequest(val AliasName: String)

@Serializable
data class ListAliasesRequest(
    val MaxResults: Int? = null,
    val NextToken: String? = null,
)

@Serializable
data class TagResourceRequest(val ResourceArn: String, val Tags: List<TagJson>)

@Serializable
data class UntagResourceRequest(val ResourceArn: String, val TagKeys: List<String>)

@Serializable
data class ListTagsForResourceRequest(
    val ResourceArn: String,
    val MaxResults: Int? = null,
    val NextToken: String? = null,
)

// --- Responses ---

@Serializable
data class KeyResponse(val Key: KeyJson)

@Serializable
data class ListKeysResponse(val Keys: List<KeySummaryJson>, val NextToken: String? = null)

@Serializable
data class AliasResponse(val Alias: AliasJson)

@Serializable
data class ListAliasesResponse(val Aliases: List<AliasJson>, val NextToken: String? = null)

@Serializable
data class ListTagsForResourceResponse(val Tags: List<TagJson>, val NextToken: String? = null)

@Serializable
class EmptyResponse
