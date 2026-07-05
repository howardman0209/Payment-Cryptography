package com.paymentcryptography.shared.controlplane

import com.paymentcryptography.shared.model.KeyAttributes
import com.paymentcryptography.shared.model.KeyModesOfUse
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

// --- Import / Export (TR-31) ---

@Serializable
data class Tr31KeyBlockImport(
    val WrappingKeyIdentifier: String,
    val WrappedKeyBlock: String,
)

@Serializable
data class KeyCryptogramImport(
    val Exportable: Boolean,
    val ImportToken: String,
    val KeyAttributes: KeyAttributes,
    val WrappedKeyCryptogram: String,
    val WrappingSpec: String? = null,
)

@Serializable
data class Tr34KeyBlockImport(
    val CertificateAuthorityPublicKeyIdentifier: String,
    val ImportToken: String,
    val SigningKeyCertificate: String,
    val WrappedKeyBlock: String,
    val KeyBlockFormat: String? = null,
    val RandomNonce: String? = null,
)

@Serializable
data class DiffieHellmanDerivationData(val SharedInformation: String? = null)

@Serializable
data class DiffieHellmanTr31KeyBlockImport(
    val CertificateAuthorityPublicKeyIdentifier: String,
    val PrivateKeyIdentifier: String,
    val PublicKeyCertificate: String,
    val DeriveKeyAlgorithm: String,
    val KeyDerivationFunction: String,
    val KeyDerivationHashAlgorithm: String,
    val DerivationData: DiffieHellmanDerivationData,
    val WrappedKeyBlock: String,
)

@Serializable
data class ImportKeyMaterial(
    val Tr31KeyBlock: Tr31KeyBlockImport? = null,
    val KeyCryptogram: KeyCryptogramImport? = null,
    val Tr34KeyBlock: Tr34KeyBlockImport? = null,
    val DiffieHellmanTr31KeyBlock: DiffieHellmanTr31KeyBlockImport? = null,
)

@Serializable
data class GetPublicKeyCertificateResponse(
    val KeyCertificate: String,
    val KeyCertificateChain: String,
)

@Serializable
data class GetParametersForImportRequest(
    val KeyMaterialType: String,
    val WrappingKeyAlgorithm: String,
    val ReuseLastGeneratedToken: Boolean? = null,
)

@Serializable
data class GetParametersForImportResponse(
    val ImportToken: String,
    val WrappingKeyAlgorithm: String,
    val WrappingKeyCertificate: String,
    val WrappingKeyCertificateChain: String,
    val ParametersValidUntilTimestamp: Double,
)

@Serializable
data class GetParametersForExportRequest(
    val KeyMaterialType: String,
    val SigningKeyAlgorithm: String,
    val ReuseLastGeneratedToken: Boolean? = null,
)

@Serializable
data class GetParametersForExportResponse(
    val ExportToken: String,
    val SigningKeyAlgorithm: String,
    val SigningKeyCertificate: String,
    val SigningKeyCertificateChain: String,
    val ParametersValidUntilTimestamp: Double,
)

@Serializable
data class ImportKeyRequest(
    val KeyMaterial: ImportKeyMaterial,
    val Enabled: Boolean? = null,
    val KeyCheckValueAlgorithm: String? = null,
    val Tags: List<TagJson>? = null,
)

@Serializable
data class KeyBlockHeaders(
    val KeyExportability: String? = null,
    val KeyModesOfUse: KeyModesOfUse? = null,
    val KeyVersion: String? = null,
    val OptionalBlocks: Map<String, String>? = null,
)

@Serializable
data class Tr31KeyBlockExport(
    val WrappingKeyIdentifier: String,
    val KeyBlockHeaders: KeyBlockHeaders? = null,
)

@Serializable
data class KeyCryptogramExport(
    val CertificateAuthorityPublicKeyIdentifier: String,
    val WrappingKeyCertificate: String,
    val WrappingSpec: String? = null,
)

@Serializable
data class Tr34KeyBlockExport(
    val CertificateAuthorityPublicKeyIdentifier: String,
    val KeyBlockFormat: String,
    val WrappingKeyCertificate: String,
    val ExportToken: String? = null,
    val KeyBlockHeaders: KeyBlockHeaders? = null,
    val RandomNonce: String? = null,
)

@Serializable
data class DiffieHellmanTr31KeyBlockExport(
    val CertificateAuthorityPublicKeyIdentifier: String,
    val PrivateKeyIdentifier: String,
    val PublicKeyCertificate: String,
    val DeriveKeyAlgorithm: String,
    val KeyDerivationFunction: String,
    val KeyDerivationHashAlgorithm: String,
    val DerivationData: DiffieHellmanDerivationData,
    val KeyBlockHeaders: KeyBlockHeaders? = null,
)

@Serializable
data class ExportKeyMaterial(
    val Tr31KeyBlock: Tr31KeyBlockExport? = null,
    val KeyCryptogram: KeyCryptogramExport? = null,
    val Tr34KeyBlock: Tr34KeyBlockExport? = null,
    val DiffieHellmanTr31KeyBlock: DiffieHellmanTr31KeyBlockExport? = null,
)

@Serializable
data class ExportDukptInitialKey(val KeySerialNumber: String)

@Serializable
data class ExportAttributes(
    val ExportDukptInitialKey: ExportDukptInitialKey? = null,
    val KeyCheckValueAlgorithm: String? = null,
)

@Serializable
data class ExportKeyRequest(
    val ExportKeyIdentifier: String,
    val KeyMaterial: ExportKeyMaterial,
    val ExportAttributes: ExportAttributes? = null,
)

@Serializable
data class WrappedKeyJson(
    val WrappingKeyArn: String,
    val WrappedKeyMaterialFormat: String,
    val KeyMaterial: String,
    val KeyCheckValue: String,
    val KeyCheckValueAlgorithm: String,
)

@Serializable
data class ExportKeyResponse(val WrappedKey: WrappedKeyJson)
