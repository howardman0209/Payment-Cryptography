package com.paymentcryptography.shared.controlplane

import com.paymentcryptography.shared.api.HsmApiException
import com.paymentcryptography.shared.api.HsmApiException.Companion.conflict
import com.paymentcryptography.shared.api.HsmApiException.Companion.notFound
import com.paymentcryptography.shared.api.HsmApiException.Companion.validation
import com.paymentcryptography.shared.crypto.Kcv
import com.paymentcryptography.shared.crypto.asym.EccKeyExchange
import com.paymentcryptography.shared.crypto.asym.RsaKeyExchange
import com.paymentcryptography.shared.crypto.asym.Tr34KeyToken
import com.paymentcryptography.shared.crypto.dukpt.DukptInitialKey
import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.crypto.toHexUpper
import com.paymentcryptography.shared.crypto.keyblock.AesKeyBlock
import com.paymentcryptography.shared.crypto.keyblock.KeyBlockHeader
import com.paymentcryptography.shared.crypto.keyblock.TdesKeyBlock
import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.model.KeyClass
import com.paymentcryptography.shared.model.KeyState
import com.paymentcryptography.shared.model.KeyUsage
import com.paymentcryptography.shared.storage.AliasEntity
import com.paymentcryptography.shared.storage.ExportTokenEntity
import com.paymentcryptography.shared.storage.HsmDatabase
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.ImportTokenEntity
import com.paymentcryptography.shared.storage.PaymentKeyEntity
import com.paymentcryptography.shared.storage.TagEntity
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.interfaces.RSAPublicKey
import kotlin.random.Random

/** Version-agnostic unwrapped key block contents. */
private class KeyBlockContents(val header: KeyBlockHeader, val key: ByteArray)

private const val TOKEN_VALIDITY_MILLIS = 30L * 24 * 60 * 60 * 1000
private const val MINIMUM_REUSE_MILLIS = 7L * 24 * 60 * 60 * 1000

class ControlPlaneService(
    private val database: HsmDatabase,
    private val keyStore: HsmKeyStore,
) {

    private val keyDao get() = database.paymentKeyDao()
    private val aliasDao get() = database.aliasDao()
    private val tagDao get() = database.tagDao()
    private val importTokenDao get() = database.importTokenDao()
    private val exportTokenDao get() = database.exportTokenDao()

    // --- Keys ---

    suspend fun createKey(request: CreateKeyRequest): KeyJson {
        val attributes = request.KeyAttributes
        val entity = when {
            attributes.KeyAlgorithm.isSymmetric && attributes.KeyClass == KeyClass.SYMMETRIC_KEY -> {
                request.KeyCheckValueAlgorithm?.let {
                    val expected = Kcv.algorithmFor(attributes.KeyAlgorithm).name
                    if (it != expected) {
                        throw validation("KeyCheckValueAlgorithm $it is not valid for ${attributes.KeyAlgorithm}")
                    }
                }
                keyStore.createSymmetricKey(attributes, request.Enabled ?: true, request.Exportable)
            }
            attributes.KeyAlgorithm.isEcc && attributes.KeyClass == KeyClass.ASYMMETRIC_KEY_PAIR -> {
                if (attributes.KeyUsage != KeyUsage.TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT) {
                    throw validation("ECC key pairs are only supported for K3 key agreement in this emulator")
                }
                keyStore.createEccKeyPair(attributes, request.Enabled ?: true, request.Exportable)
            }
            else -> throw validation(
                "Unsupported key: ${attributes.KeyClass}/${attributes.KeyAlgorithm}; " +
                    "symmetric keys and ECC K3 key pairs are supported"
            )
        }
        request.Tags?.forEach { tagDao.upsert(TagEntity(entity.keyArn, it.Key, it.Value)) }
        return entity.toKeyJson()
    }

    suspend fun getPublicKeyCertificate(request: KeyIdentifierRequest): GetPublicKeyCertificateResponse {
        val entity = resolveKey(request.KeyIdentifier)
        val publicKey = entity.publicKeyMaterial
            ?: throw validation("Key ${entity.keyArn} is not an asymmetric key pair")
        val privateBytes = keyStore.reveal(entity.wrappedKeyMaterial)
        val certificate = try {
            val keyPair = java.security.KeyPair(
                EccKeyExchange.publicKeyFromSpki(publicKey),
                EccKeyExchange.privateKeyFromPkcs8(privateBytes),
            )
            EccKeyExchange.selfSignedCertificate(keyPair, "Payment Cryptography ECC Key")
        } finally {
            privateBytes.fill(0)
        }
        val pem = RsaKeyExchange.toPem(certificate)
        return GetPublicKeyCertificateResponse(
            KeyCertificate = base64(pem),
            KeyCertificateChain = base64(pem),
        )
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

    // --- Asymmetric key exchange parameters ---

    suspend fun getParametersForImport(request: GetParametersForImportRequest): GetParametersForImportResponse {
        if (request.KeyMaterialType != "KEY_CRYPTOGRAM" && request.KeyMaterialType != "TR34_KEY_BLOCK") {
            throw validation("Supported key material types are KEY_CRYPTOGRAM and TR34_KEY_BLOCK")
        }
        if (request.KeyMaterialType == "TR34_KEY_BLOCK" && request.WrappingKeyAlgorithm != "RSA_2048") {
            throw validation("TR-34 key block import requires RSA_2048")
        }
        val bits = try {
            RsaKeyExchange.bitsFor(request.WrappingKeyAlgorithm)
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid wrapping key algorithm")
        }
        val now = System.currentTimeMillis()
        importTokenDao.deleteExpired(now)
        if (request.ReuseLastGeneratedToken == true) {
            importTokenDao.findReusable(
                request.KeyMaterialType,
                request.WrappingKeyAlgorithm,
                now + MINIMUM_REUSE_MILLIS,
            )?.let { return it.toResponse() }
        }

        val parameters = createRsaParameters(
            bits = bits,
            leafCommonName = "Payment Cryptography Wrapping Key",
            caCommonName = "Payment Cryptography Import CA",
        )
        val token = "import-token-" + newIdentifier(24)
        val entity = ImportTokenEntity(
            token = token,
            keyMaterialType = request.KeyMaterialType,
            wrappingKeyAlgorithm = request.WrappingKeyAlgorithm,
            wrappedPrivateKey = parameters.wrappedPrivateKey,
            certificatePem = parameters.certificatePem,
            certificateChainPem = parameters.certificateChainPem,
            validUntil = now + TOKEN_VALIDITY_MILLIS,
        )
        importTokenDao.insert(entity)
        return entity.toResponse()
    }

    suspend fun getParametersForExport(request: GetParametersForExportRequest): GetParametersForExportResponse {
        if (request.KeyMaterialType != "TR34_KEY_BLOCK") {
            throw validation("GetParametersForExport supports TR34_KEY_BLOCK only")
        }
        if (request.SigningKeyAlgorithm != "RSA_2048") {
            throw validation("TR-34 key block export requires RSA_2048")
        }
        val now = System.currentTimeMillis()
        exportTokenDao.deleteExpired(now)
        if (request.ReuseLastGeneratedToken == true) {
            exportTokenDao.findReusable(
                request.KeyMaterialType,
                request.SigningKeyAlgorithm,
                now + MINIMUM_REUSE_MILLIS,
            )?.let { return it.toResponse() }
        }

        val parameters = createRsaParameters(
            bits = 2048,
            leafCommonName = "Payment Cryptography Signing Key",
            caCommonName = "Payment Cryptography Export CA",
        )
        val entity = ExportTokenEntity(
            token = "export-token-" + newIdentifier(24),
            keyMaterialType = request.KeyMaterialType,
            signingKeyAlgorithm = request.SigningKeyAlgorithm,
            wrappedPrivateKey = parameters.wrappedPrivateKey,
            certificatePem = parameters.certificatePem,
            certificateChainPem = parameters.certificateChainPem,
            validUntil = now + TOKEN_VALIDITY_MILLIS,
        )
        exportTokenDao.insert(entity)
        return entity.toResponse()
    }

    // --- Import / Export ---

    suspend fun importKey(request: ImportKeyRequest): KeyJson {
        request.KeyMaterial.KeyCryptogram?.let { return importKeyCryptogram(it, request.Tags) }
        request.KeyMaterial.Tr34KeyBlock?.let { return importTr34KeyBlock(it, request.Tags) }
        request.KeyMaterial.DiffieHellmanTr31KeyBlock?.let { return importDiffieHellman(it, request.Tags) }
        val tr31 = request.KeyMaterial.Tr31KeyBlock
            ?: throw validation("Unsupported import method; Tr31KeyBlock, KeyCryptogram, Tr34KeyBlock and DiffieHellmanTr31KeyBlock are implemented")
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

    private suspend fun importKeyCryptogram(cryptogram: KeyCryptogramImport, tags: List<TagJson>?): KeyJson {
        val attributes = cryptogram.KeyAttributes
        if (!attributes.KeyAlgorithm.isSymmetric || attributes.KeyClass != KeyClass.SYMMETRIC_KEY) {
            throw validation("KeyCryptogram import supports symmetric keys only")
        }
        val tokenEntity = importTokenDao.find(cryptogram.ImportToken)
            ?: throw notFound(cryptogram.ImportToken)
        if (tokenEntity.keyMaterialType != "KEY_CRYPTOGRAM") {
            throw validation("Import token ${cryptogram.ImportToken} was not issued for KEY_CRYPTOGRAM")
        }
        if (tokenEntity.validUntil < System.currentTimeMillis()) {
            throw validation("Import token ${cryptogram.ImportToken} has expired")
        }
        val wrappingSpec = cryptogram.WrappingSpec ?: "RSA_OAEP_SHA_256"
        val privateKeyBytes = keyStore.reveal(tokenEntity.wrappedPrivateKey)
        val material = try {
            val privateKey = RsaKeyExchange.privateKeyFromPkcs8(privateKeyBytes)
            RsaKeyExchange.unwrap(privateKey, cryptogram.WrappedKeyCryptogram.hexToBytes(), wrappingSpec)
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid key cryptogram")
        } catch (e: Exception) {
            throw validation("Key cryptogram could not be unwrapped: ${e.message}")
        } finally {
            privateKeyBytes.fill(0)
        }
        expectKeyLength(attributes.KeyAlgorithm, material.size)
        val entity = keyStore.importSymmetricKey(
            attributes = attributes,
            material = material,
            enabled = true,
            exportable = cryptogram.Exportable,
        )
        material.fill(0)
        tags?.forEach { tagDao.upsert(TagEntity(entity.keyArn, it.Key, it.Value)) }
        return entity.toKeyJson()
    }

    private suspend fun importTr34KeyBlock(tr34: Tr34KeyBlockImport, tags: List<TagJson>?): KeyJson {
        val tokenEntity = importTokenDao.find(tr34.ImportToken)
            ?: throw notFound(tr34.ImportToken)
        if (tokenEntity.keyMaterialType != "TR34_KEY_BLOCK") {
            throw validation("Import token ${tr34.ImportToken} was not issued for TR34_KEY_BLOCK")
        }
        if (tokenEntity.validUntil < System.currentTimeMillis()) {
            throw validation("Import token ${tr34.ImportToken} has expired")
        }
        val nonce = (tr34.RandomNonce ?: throw validation("RandomNonce is required for TR-34 import")).hexToBytes()
        val signingCertificate = RsaKeyExchange.certificateFromPem(decodeBase64(tr34.SigningKeyCertificate))
        val privateKeyBytes = keyStore.reveal(tokenEntity.wrappedPrivateKey)
        val imported = try {
            val privateKey = RsaKeyExchange.privateKeyFromPkcs8(privateKeyBytes)
            Tr34KeyToken.unwrap(tr34.WrappedKeyBlock.hexToBytes(), privateKey, signingCertificate, nonce)
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid TR-34 key block")
        } catch (e: Exception) {
            throw validation("TR-34 key block could not be unwrapped: ${e.message}")
        } finally {
            privateKeyBytes.fill(0)
        }
        val header = KeyBlockHeader.parse(imported.keyBlockHeader)
        val attributes = Tr31Attributes.attributes(header, imported.key.size)
        val entity = keyStore.importSymmetricKey(
            attributes = attributes,
            material = imported.key,
            enabled = true,
            exportable = header.exportability != 'N',
        )
        imported.key.fill(0)
        tags?.forEach { tagDao.upsert(TagEntity(entity.keyArn, it.Key, it.Value)) }
        return entity.toKeyJson()
    }

    private suspend fun importDiffieHellman(dh: DiffieHellmanTr31KeyBlockImport, tags: List<TagJson>?): KeyJson {
        val eccKey = resolveKey(dh.PrivateKeyIdentifier)
        if (!KeyAlgorithm.valueOf(eccKey.keyAlgorithm).isEcc || eccKey.publicKeyMaterial == null) {
            throw validation("PrivateKeyIdentifier ${eccKey.keyArn} is not an ECC key pair")
        }
        val sharedInfo = (dh.DerivationData.SharedInformation
            ?: throw validation("SharedInformation is required")).hexToBytes()
        val senderPublic = EccKeyExchange.publicKeyFromCertificatePem(decodeBase64(dh.PublicKeyCertificate))
        val kbpkLength = EccKeyExchange.deriveKeyLength(dh.DeriveKeyAlgorithm)

        val privateBytes = keyStore.reveal(eccKey.wrappedKeyMaterial)
        val kbpk = try {
            val privateKey = EccKeyExchange.privateKeyFromPkcs8(privateBytes)
            val sharedSecret = EccKeyExchange.sharedSecret(privateKey, senderPublic)
            EccKeyExchange.deriveKey(
                sharedSecret, sharedInfo, dh.KeyDerivationFunction, dh.KeyDerivationHashAlgorithm, kbpkLength,
            )
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid ECDH parameters")
        } catch (e: Exception) {
            throw validation("ECDH key derivation failed: ${e.message}")
        } finally {
            privateBytes.fill(0)
        }

        val version = dh.WrappedKeyBlock.firstOrNull()
            ?: throw validation("Empty key block")
        val unwrapped = try {
            when (version) {
                AesKeyBlock.VERSION_ID -> AesKeyBlock.unwrap(kbpk, dh.WrappedKeyBlock)
                    .let { KeyBlockContents(it.header, it.key) }
                TdesKeyBlock.VERSION_ID -> TdesKeyBlock.unwrap(kbpk, dh.WrappedKeyBlock)
                    .let { KeyBlockContents(it.header, it.key) }
                else -> throw validation("Unsupported key block version '$version'")
            }
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Key block could not be unwrapped")
        } finally {
            kbpk.fill(0)
        }
        val attributes = Tr31Attributes.attributes(unwrapped.header, unwrapped.key.size)
        val entity = keyStore.importSymmetricKey(
            attributes = attributes,
            material = unwrapped.key,
            enabled = true,
            exportable = unwrapped.header.exportability != 'N',
        )
        tags?.forEach { tagDao.upsert(TagEntity(entity.keyArn, it.Key, it.Value)) }
        return entity.toKeyJson()
    }

    suspend fun exportKey(request: ExportKeyRequest): WrappedKeyJson {
        val exportKey = resolveKey(request.ExportKeyIdentifier)
        if (!exportKey.exportable) throw conflict("Key ${exportKey.keyArn} is not exportable")
        val initialKey = request.ExportAttributes?.ExportDukptInitialKey
        if (initialKey != null && request.KeyMaterial.Tr31KeyBlock == null && request.KeyMaterial.Tr34KeyBlock == null) {
            throw validation("DUKPT initial key export currently supports Tr31KeyBlock and Tr34KeyBlock only")
        }
        request.KeyMaterial.Tr31KeyBlock?.let {
            return exportTr31KeyBlock(exportKey, it, request.ExportAttributes)
        }
        request.KeyMaterial.KeyCryptogram?.let { return exportKeyCryptogram(exportKey, it) }
        request.KeyMaterial.Tr34KeyBlock?.let {
            return exportTr34KeyBlock(exportKey, it, request.ExportAttributes)
        }
        request.KeyMaterial.DiffieHellmanTr31KeyBlock?.let { return exportDiffieHellman(exportKey, it) }
        throw validation(
            "Unsupported export method; Tr31KeyBlock, KeyCryptogram, Tr34KeyBlock and " +
                "DiffieHellmanTr31KeyBlock are implemented"
        )
    }

    private suspend fun exportTr31KeyBlock(
        exportKey: PaymentKeyEntity,
        tr31: Tr31KeyBlockExport,
        exportAttributes: ExportAttributes?,
    ): WrappedKeyJson {
        val kek = resolveKek(tr31.WrappingKeyIdentifier)
        val kekIsAes = KeyAlgorithm.valueOf(kek.keyAlgorithm).isAes
        val prepared = prepareExportMaterial(exportKey, exportAttributes)
        val header = exportHeader(exportKey, prepared, tr31.KeyBlockHeaders)
        val keyBlock = try {
            val kekMaterial = keyStore.keyMaterial(kek.keyArn)
            try {
                if (kekIsAes) AesKeyBlock.wrap(kekMaterial, header, prepared.material)
                else TdesKeyBlock.wrap(kekMaterial, header, prepared.material)
            } finally {
                kekMaterial.fill(0)
            }
        } finally {
            prepared.material.fill(0)
        }
        return WrappedKeyJson(
            WrappingKeyArn = kek.keyArn,
            WrappedKeyMaterialFormat = "TR31_KEY_BLOCK",
            KeyMaterial = keyBlock,
            KeyCheckValue = prepared.keyCheckValue,
            KeyCheckValueAlgorithm = prepared.keyCheckValueAlgorithm,
        )
    }

    private suspend fun prepareExportMaterial(
        exportKey: PaymentKeyEntity,
        exportAttributes: ExportAttributes?,
    ): PreparedExportMaterial {
        val initialKey = exportAttributes?.ExportDukptInitialKey
        return if (initialKey == null) {
            PreparedExportMaterial(
                material = keyStore.keyMaterial(exportKey.keyArn),
                algorithm = KeyAlgorithm.valueOf(exportKey.keyAlgorithm),
                keyCheckValue = exportKey.keyCheckValue,
                keyCheckValueAlgorithm = exportKey.keyCheckValueAlgorithm,
                isDukptInitialKey = false,
            )
        } else {
            prepareDukptInitialKey(exportKey, initialKey, exportAttributes.KeyCheckValueAlgorithm)
        }
    }

    private fun exportHeader(
        exportKey: PaymentKeyEntity,
        prepared: PreparedExportMaterial,
        headers: KeyBlockHeaders?,
    ): KeyBlockHeader = if (prepared.isDukptInitialKey) {
        Tr31Attributes.dukptInitialKeyHeader(prepared.algorithm, headers)
    } else {
        Tr31Attributes.header(exportKey.toKeyAttributes(), headers)
    }

    private suspend fun prepareDukptInitialKey(
        bdk: PaymentKeyEntity,
        request: ExportDukptInitialKey,
        requestedKcvAlgorithm: String?,
    ): PreparedExportMaterial {
        if (bdk.keyUsage != KeyUsage.TR31_B0_BASE_DERIVATION_KEY.name || !bdk.modesOfUse.deriveKey) {
            throw validation("ExportDukptInitialKey requires a B0 base derivation key with DeriveKey mode")
        }
        val bdkMaterial = keyStore.keyMaterial(bdk.keyArn)
        val derived = try {
            DukptInitialKey.derive(
                bdkMaterial,
                KeyAlgorithm.valueOf(bdk.keyAlgorithm),
                request.KeySerialNumber,
            )
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "DUKPT initial key derivation failed")
        } finally {
            bdkMaterial.fill(0)
        }
        val kcvAlgorithm = Kcv.algorithmFor(derived.algorithm).name
        if (requestedKcvAlgorithm != null && requestedKcvAlgorithm != kcvAlgorithm) {
            derived.material.fill(0)
            throw validation("KeyCheckValueAlgorithm $requestedKcvAlgorithm is not valid for ${derived.algorithm}")
        }
        return PreparedExportMaterial(
            material = derived.material,
            algorithm = derived.algorithm,
            keyCheckValue = Kcv.compute(derived.algorithm, derived.material),
            keyCheckValueAlgorithm = kcvAlgorithm,
            isDukptInitialKey = true,
        )
    }

    private class PreparedExportMaterial(
        val material: ByteArray,
        val algorithm: KeyAlgorithm,
        val keyCheckValue: String,
        val keyCheckValueAlgorithm: String,
        val isDukptInitialKey: Boolean,
    )

    private suspend fun exportKeyCryptogram(
        exportKey: PaymentKeyEntity,
        cryptogram: KeyCryptogramExport,
    ): WrappedKeyJson {
        val exportAlgorithm = KeyAlgorithm.valueOf(exportKey.keyAlgorithm)
        if (exportAlgorithm !in setOf(KeyAlgorithm.TDES_2KEY, KeyAlgorithm.TDES_3KEY, KeyAlgorithm.AES_128)) {
            throw validation("KeyCryptogram export supports TDES and AES_128 keys only")
        }
        val wrappingSpec = cryptogram.WrappingSpec ?: "RSA_OAEP_SHA_256"
        val wrappingKey = rsaWrappingKey(cryptogram.WrappingKeyCertificate)
        val keyMaterial = keyStore.keyMaterial(exportKey.keyArn)
        val wrapped = try {
            RsaKeyExchange.wrap(wrappingKey, keyMaterial, wrappingSpec).toHexUpper()
        } catch (e: HsmApiException) {
            throw e
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid KeyCryptogram export parameters")
        } catch (e: Exception) {
            throw validation("Key cryptogram could not be wrapped: ${e.message}")
        } finally {
            keyMaterial.fill(0)
        }
        return WrappedKeyJson(
            WrappingKeyArn = cryptogram.CertificateAuthorityPublicKeyIdentifier,
            WrappedKeyMaterialFormat = "KEY_CRYPTOGRAM",
            KeyMaterial = wrapped,
            KeyCheckValue = exportKey.keyCheckValue,
            KeyCheckValueAlgorithm = exportKey.keyCheckValueAlgorithm,
        )
    }

    private fun rsaWrappingKey(encodedCertificate: String): RSAPublicKey {
        val certificate = try {
            RsaKeyExchange.certificateFromPem(decodeBase64(encodedCertificate))
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid WrappingKeyCertificate")
        } catch (e: Exception) {
            throw validation("WrappingKeyCertificate could not be parsed: ${e.message}")
        }
        try {
            certificate.checkValidity()
        } catch (_: CertificateExpiredException) {
            throw validation("WrappingKeyCertificate has expired")
        } catch (_: CertificateNotYetValidException) {
            throw validation("WrappingKeyCertificate is not yet valid")
        }
        val publicKey = certificate.publicKey as? RSAPublicKey
            ?: throw validation("WrappingKeyCertificate must contain an RSA public key")
        val bits = publicKey.modulus.bitLength()
        if (bits !in setOf(2048, 3072, 4096)) {
            throw validation("WrappingKeyCertificate RSA key must be 2048, 3072, or 4096 bits; got $bits")
        }
        return publicKey
    }

    private suspend fun exportTr34KeyBlock(
        exportKey: PaymentKeyEntity,
        tr34: Tr34KeyBlockExport,
        exportAttributes: ExportAttributes?,
    ): WrappedKeyJson {
        if (!KeyAlgorithm.valueOf(exportKey.keyAlgorithm).isSymmetric) {
            throw validation("TR-34 export supports symmetric keys only")
        }
        if (tr34.KeyBlockFormat != "X9_TR34_2012") {
            throw validation("KeyBlockFormat must be X9_TR34_2012")
        }
        val exportToken = tr34.ExportToken ?: throw validation("ExportToken is required for TR-34 export")
        val tokenEntity = exportTokenDao.find(exportToken) ?: throw notFound(exportToken)
        if (tokenEntity.keyMaterialType != "TR34_KEY_BLOCK") {
            throw validation("Export token $exportToken was not issued for TR34_KEY_BLOCK")
        }
        if (tokenEntity.validUntil < System.currentTimeMillis()) {
            throw validation("Export token $exportToken has expired")
        }
        val nonce = (tr34.RandomNonce ?: throw validation("RandomNonce is required for TR-34 export")).hexToBytes()
        if (nonce.size !in 8..16) throw validation("RandomNonce must contain 8 to 16 bytes")

        val prepared = prepareExportMaterial(exportKey, exportAttributes)
        val wrapped = try {
            val privateKeyBytes = keyStore.reveal(tokenEntity.wrappedPrivateKey)
            try {
                val wrappingCertificate = RsaKeyExchange.certificateFromPem(decodeBase64(tr34.WrappingKeyCertificate))
                val signingCertificate = RsaKeyExchange.certificateFromPem(tokenEntity.certificatePem)
                val signingPrivateKey = RsaKeyExchange.privateKeyFromPkcs8(privateKeyBytes)
                val header = exportHeader(exportKey, prepared, tr34.KeyBlockHeaders).render(
                    blockSize = 16,
                    payloadChars = 64,
                    macChars = 32,
                )
                Tr34KeyToken.wrap(
                    prepared.material,
                    header,
                    wrappingCertificate,
                    signingPrivateKey,
                    signingCertificate,
                    nonce,
                ).toHexUpper()
            } finally {
                privateKeyBytes.fill(0)
            }
        } catch (e: HsmApiException) {
            throw e
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid TR-34 export parameters")
        } catch (e: Exception) {
            throw validation("TR-34 key block could not be exported: ${e.message}")
        } finally {
            prepared.material.fill(0)
        }
        return WrappedKeyJson(
            WrappingKeyArn = tr34.CertificateAuthorityPublicKeyIdentifier,
            WrappedKeyMaterialFormat = "TR34_KEY_BLOCK",
            KeyMaterial = wrapped,
            KeyCheckValue = prepared.keyCheckValue,
            KeyCheckValueAlgorithm = prepared.keyCheckValueAlgorithm,
        )
    }

    private suspend fun exportDiffieHellman(
        exportKey: PaymentKeyEntity,
        dh: DiffieHellmanTr31KeyBlockExport,
    ): WrappedKeyJson {
        if (!KeyAlgorithm.valueOf(exportKey.keyAlgorithm).isSymmetric) {
            throw validation("DiffieHellmanTr31KeyBlock export supports symmetric keys only")
        }
        val eccKey = resolveKey(dh.PrivateKeyIdentifier)
        if (!KeyAlgorithm.valueOf(eccKey.keyAlgorithm).isEcc || eccKey.publicKeyMaterial == null) {
            throw validation("PrivateKeyIdentifier ${eccKey.keyArn} is not an ECC key pair")
        }
        val sharedInfo = (dh.DerivationData.SharedInformation
            ?: throw validation("SharedInformation is required")).hexToBytes()
        val recipientPublic = EccKeyExchange.publicKeyFromCertificatePem(decodeBase64(dh.PublicKeyCertificate))
        val deriveKeyAlgorithm = KeyAlgorithm.valueOf(dh.DeriveKeyAlgorithm)
        val kbpkLength = EccKeyExchange.deriveKeyLength(dh.DeriveKeyAlgorithm)

        val privateBytes = keyStore.reveal(eccKey.wrappedKeyMaterial)
        val kbpk = try {
            val privateKey = EccKeyExchange.privateKeyFromPkcs8(privateBytes)
            val sharedSecret = EccKeyExchange.sharedSecret(privateKey, recipientPublic)
            try {
                EccKeyExchange.deriveKey(
                    sharedSecret,
                    sharedInfo,
                    dh.KeyDerivationFunction,
                    dh.KeyDerivationHashAlgorithm,
                    kbpkLength,
                )
            } finally {
                sharedSecret.fill(0)
            }
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Invalid ECDH parameters")
        } catch (e: Exception) {
            throw validation("ECDH key derivation failed: ${e.message}")
        } finally {
            privateBytes.fill(0)
        }

        val keyMaterial = keyStore.keyMaterial(exportKey.keyArn)
        val keyBlock = try {
            val header = Tr31Attributes.header(exportKey.toKeyAttributes(), dh.KeyBlockHeaders)
            when {
                deriveKeyAlgorithm.isAes -> AesKeyBlock.wrap(kbpk, header, keyMaterial)
                deriveKeyAlgorithm.isTdes -> TdesKeyBlock.wrap(kbpk, header, keyMaterial)
                else -> throw validation("Unsupported ECDH derive key algorithm: ${dh.DeriveKeyAlgorithm}")
            }
        } catch (e: IllegalArgumentException) {
            throw validation(e.message ?: "Key block could not be wrapped")
        } finally {
            kbpk.fill(0)
            keyMaterial.fill(0)
        }
        return WrappedKeyJson(
            WrappingKeyArn = eccKey.keyArn,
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

    private fun expectKeyLength(algorithm: KeyAlgorithm, size: Int) {
        val expected = when (algorithm) {
            KeyAlgorithm.TDES_2KEY, KeyAlgorithm.AES_128 -> 16
            KeyAlgorithm.TDES_3KEY, KeyAlgorithm.AES_192 -> 24
            KeyAlgorithm.AES_256 -> 32
            else -> throw validation("Unsupported key algorithm for import: $algorithm")
        }
        if (size != expected) {
            throw validation("Unwrapped key is $size bytes but $algorithm expects $expected")
        }
    }

    private fun newIdentifier(length: Int): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        return buildString { repeat(length) { append(alphabet[Random.nextInt(alphabet.length)]) } }
    }

    private class RsaParameters(
        val wrappedPrivateKey: ByteArray,
        val certificatePem: String,
        val certificateChainPem: String,
    )

    private fun createRsaParameters(
        bits: Int,
        leafCommonName: String,
        caCommonName: String,
    ): RsaParameters {
        val keyPair = RsaKeyExchange.generateKeyPair(bits)
        val caKeyPair = RsaKeyExchange.generateKeyPair(2048)
        val caCertificate = RsaKeyExchange.selfSignedCertificate(caKeyPair, caCommonName)
        val certificate = RsaKeyExchange.signedCertificate(
            subjectPublicKey = keyPair.public,
            subjectCommonName = leafCommonName,
            issuerKeyPair = caKeyPair,
            issuerCommonName = caCommonName,
        )
        val privateKeyBytes = keyPair.private.encoded
        return try {
            RsaParameters(
                wrappedPrivateKey = keyStore.protect(privateKeyBytes),
                certificatePem = RsaKeyExchange.toPem(certificate),
                certificateChainPem = RsaKeyExchange.toPem(caCertificate),
            )
        } finally {
            privateKeyBytes.fill(0)
        }
    }

    private fun ImportTokenEntity.toResponse(): GetParametersForImportResponse =
        GetParametersForImportResponse(
            ImportToken = token,
            WrappingKeyAlgorithm = wrappingKeyAlgorithm,
            WrappingKeyCertificate = base64(certificatePem),
            WrappingKeyCertificateChain = base64(certificateChainPem),
            ParametersValidUntilTimestamp = validUntil / 1000.0,
        )

    private fun ExportTokenEntity.toResponse(): GetParametersForExportResponse =
        GetParametersForExportResponse(
            ExportToken = token,
            SigningKeyAlgorithm = signingKeyAlgorithm,
            SigningKeyCertificate = base64(certificatePem),
            SigningKeyCertificateChain = base64(certificateChainPem),
            ParametersValidUntilTimestamp = validUntil / 1000.0,
        )

    private fun base64(value: String): String =
        java.util.Base64.getEncoder().encodeToString(value.encodeToByteArray())

    private fun decodeBase64(value: String): String =
        String(java.util.Base64.getMimeDecoder().decode(value))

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
