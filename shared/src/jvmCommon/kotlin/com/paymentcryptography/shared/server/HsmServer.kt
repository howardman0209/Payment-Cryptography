package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.CapabilitySupport
import com.paymentcryptography.shared.EmulatorAdminError
import com.paymentcryptography.shared.EmulatorCapabilities
import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.ClearRequestLogResponse
import com.paymentcryptography.shared.ImportClearKeyRequest
import com.paymentcryptography.shared.RequestLogList
import com.paymentcryptography.shared.HealthStatus
import com.paymentcryptography.shared.api.HsmApiException
import com.paymentcryptography.shared.controlplane.AwsErrorJson
import com.paymentcryptography.shared.controlplane.AwsJson
import com.paymentcryptography.shared.controlplane.ControlPlaneRouter
import com.paymentcryptography.shared.crypto.CryptoBootstrap
import com.paymentcryptography.shared.crypto.CryptoTraceCollector
import com.paymentcryptography.shared.crypto.NoOpCryptoTrace
import com.paymentcryptography.shared.crypto.RecordingCryptoTrace
import com.paymentcryptography.shared.projected
import com.paymentcryptography.shared.dataplane.DataPlaneService
import com.paymentcryptography.shared.dataplane.DecryptDataRequest
import com.paymentcryptography.shared.dataplane.EncryptDataRequest
import com.paymentcryptography.shared.dataplane.GenerateCardValidationDataRequest
import com.paymentcryptography.shared.dataplane.GenerateMacRequest
import com.paymentcryptography.shared.dataplane.GeneratePinDataRequest
import com.paymentcryptography.shared.dataplane.PinService
import com.paymentcryptography.shared.dataplane.ReEncryptDataRequest
import com.paymentcryptography.shared.dataplane.TranslatePinDataRequest
import com.paymentcryptography.shared.dataplane.VerifyCardValidationDataRequest
import com.paymentcryptography.shared.dataplane.VerifyMacRequest
import com.paymentcryptography.shared.dataplane.VerifyPinDataRequest
import com.paymentcryptography.shared.platformName
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.request.receiveText
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.delete
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import kotlinx.serialization.SerializationException
import java.net.InetAddress

val AmzJsonContentType = ContentType("application", "x-amz-json-1.0")

fun Application.hsmModule(
    controlPlane: ControlPlaneRouter,
    dataPlane: DataPlaneService,
    pinService: PinService,
    adminToken: String? = null,
    port: Int = HsmServer.DEFAULT_PORT,
    requestLogRepository: RequestLogRepository? = null,
    adminService: EmulatorAdminService? = null,
    cryptoTraceStore: CryptoTraceStore? = null,
) {
    val provider = CryptoBootstrap.install()

    install(ContentNegotiation) { json() }
    install(StatusPages) {
        exception<HsmApiException> { call, cause -> call.respondAwsError(cause) }
        exception<SerializationException> { call, cause ->
            call.respondAwsError(HsmApiException.validation(cause.message ?: "Malformed request body"))
        }
        exception<IllegalArgumentException> { call, cause ->
            call.respondAwsError(HsmApiException.validation(cause.message ?: "Invalid request"))
        }
        exception<Throwable> { call, cause ->
            call.respondAwsError(
                HsmApiException("InternalServerException", cause.message ?: "Internal error", 500)
            )
        }
    }
    if (requestLogRepository != null) installRequestObserver(requestLogRepository)

    routing {
        get("/healthz") {
            call.respond(
                HealthStatus(
                    status = "ok",
                    platform = platformName(),
                    securityProvider = provider,
                    aesZeroKeyKcv = CryptoBootstrap.aesZeroKeyKcv(),
                )
            )
        }

        if (adminToken != null) {
            route("/_emulator") {
                get("/status") {
                    if (!call.authorizeAdmin(adminToken)) return@get
                    call.respond(
                        EmulatorStatus(
                            running = true,
                            serviceName = "Payment Cryptography",
                            platform = platformName(),
                            port = port,
                            securityProvider = provider,
                            aesZeroKeyKcv = CryptoBootstrap.aesZeroKeyKcv(),
                        )
                    )
                }
                get("/capabilities") {
                    if (!call.authorizeAdmin(adminToken)) return@get
                    call.respond(EMULATOR_CAPABILITIES)
                }
                if (requestLogRepository != null) {
                    get("/requests") {
                        if (!call.authorizeAdmin(adminToken)) return@get
                        call.respond(RequestLogList(requestLogRepository.list()))
                    }
                    get("/requests/{requestId}") {
                        if (!call.authorizeAdmin(adminToken)) return@get
                        val requestId = call.parameters["requestId"].orEmpty()
                        val reveal = call.request.queryParameters["reveal"] == "true"
                        val detail = requestLogRepository.detail(requestId, reveal)
                        if (detail == null) {
                            call.respond(HttpStatusCode.NotFound, EmulatorAdminError("Request record not found"))
                        } else {
                            call.respond(detail)
                        }
                    }
                    delete("/requests") {
                        if (!call.authorizeAdmin(adminToken)) return@delete
                        requestLogRepository.clear()
                        call.respond(ClearRequestLogResponse(deleted = true))
                    }
                }
                if (cryptoTraceStore != null) {
                    get("/requests/{requestId}/trace") {
                        if (!call.authorizeAdmin(adminToken)) return@get
                        val requestId = call.parameters["requestId"].orEmpty()
                        val reveal = call.request.queryParameters["reveal"] == "true"
                        val trace = cryptoTraceStore.get(requestId)
                        if (trace == null) {
                            call.respond(HttpStatusCode.NotFound, EmulatorAdminError("No crypto trace was captured for this request"))
                        } else {
                            call.respond(trace.projected(reveal))
                        }
                    }
                }
                if (adminService != null) {
                    get("/keys/{keyIdentifier}/material") {
                        if (!call.authorizeAdmin(adminToken)) return@get
                        val identifier = call.parameters["keyIdentifier"].orEmpty()
                        val reveal = call.request.queryParameters["reveal"] == "true"
                        val material = adminService.clearKeyMaterial(identifier, reveal)
                        if (material == null) {
                            call.respond(HttpStatusCode.NotFound, EmulatorAdminError("Key not found"))
                        } else {
                            call.respond(material)
                        }
                    }
                    post("/keys/import-clear") {
                        if (!call.authorizeAdmin(adminToken)) return@post
                        val request = AwsJson.decodeFromString<ImportClearKeyRequest>(call.receiveText())
                        call.respond(adminService.importClearKey(request))
                    }
                }
            }
        }

        // AWS JSON 1.0 control plane: operation selected by X-Amz-Target.
        post("/") {
            val target = call.request.headers["X-Amz-Target"]
                ?: throw HsmApiException.validation("Missing X-Amz-Target header")
            val operation = target.substringAfterLast('.')
            val responseJson = controlPlane.handle(operation, call.receiveText())
            call.respondText(responseJson, AmzJsonContentType)
        }

        // REST-JSON data plane.
        post("/keys/{keyIdentifier}/encrypt") {
            val request = AwsJson.decodeFromString<EncryptDataRequest>(call.receiveText())
            call.respondJson(call.withTrace(cryptoTraceStore, adminToken, "EncryptData") { trace ->
                dataPlane.encryptData(call.keyIdentifier(), request, trace)
            })
        }
        post("/keys/{keyIdentifier}/decrypt") {
            val request = AwsJson.decodeFromString<DecryptDataRequest>(call.receiveText())
            call.respondJson(call.withTrace(cryptoTraceStore, adminToken, "DecryptData") { trace ->
                dataPlane.decryptData(call.keyIdentifier(), request, trace)
            })
        }
        post("/keys/{keyIdentifier}/reencrypt") {
            val request = AwsJson.decodeFromString<ReEncryptDataRequest>(call.receiveText())
            call.respondJson(call.withTrace(cryptoTraceStore, adminToken, "ReEncryptData") { trace ->
                dataPlane.reEncryptData(call.keyIdentifier(), request, trace)
            })
        }
        post("/mac/generate") {
            val request = AwsJson.decodeFromString<GenerateMacRequest>(call.receiveText())
            call.respondJson(call.withTrace(cryptoTraceStore, adminToken, "GenerateMac") { trace ->
                dataPlane.generateMac(request, trace)
            })
        }
        post("/mac/verify") {
            val request = AwsJson.decodeFromString<VerifyMacRequest>(call.receiveText())
            call.respondJson(call.withTrace(cryptoTraceStore, adminToken, "VerifyMac") { trace ->
                dataPlane.verifyMac(request, trace)
            })
        }
        post("/pindata/generate") {
            val request = AwsJson.decodeFromString<GeneratePinDataRequest>(call.receiveText())
            call.respondJson(pinService.generatePinData(request))
        }
        post("/pindata/verify") {
            val request = AwsJson.decodeFromString<VerifyPinDataRequest>(call.receiveText())
            call.respondJson(pinService.verifyPinData(request))
        }
        post("/pindata/translate") {
            val request = AwsJson.decodeFromString<TranslatePinDataRequest>(call.receiveText())
            call.respondJson(pinService.translatePinData(request))
        }
        post("/cardvalidationdata/generate") {
            val request = AwsJson.decodeFromString<GenerateCardValidationDataRequest>(call.receiveText())
            call.respondJson(dataPlane.generateCardValidationData(request))
        }
        post("/cardvalidationdata/verify") {
            val request = AwsJson.decodeFromString<VerifyCardValidationDataRequest>(call.receiveText())
            call.respondJson(dataPlane.verifyCardValidationData(request))
        }
    }
}

private fun ApplicationCall.keyIdentifier(): String = parameters["keyIdentifier"]!!

private suspend fun ApplicationCall.authorizeAdmin(expectedToken: String): Boolean {
    val remoteHost = request.local.remoteHost
    val loopback = runCatching { InetAddress.getByName(remoteHost).isLoopbackAddress }.getOrDefault(false)
    val authorized = loopback && request.headers["X-Hsm-Admin-Token"] == expectedToken
    if (!authorized) {
        respond(HttpStatusCode.Forbidden, EmulatorAdminError("Emulator admin access requires a loopback request and token"))
    }
    return authorized
}

/**
 * Run a data-plane operation, recording a crypto trace when the caller opts in
 * with `X-Hsm-Trace: true` and is an authorised loopback admin. The trace is
 * stored against this request's id (even if the operation throws, so failed
 * verifications are still explained) and served later from the admin API.
 */
private suspend fun <T> ApplicationCall.withTrace(
    store: CryptoTraceStore?,
    adminToken: String?,
    operation: String,
    run: suspend (CryptoTraceCollector) -> T,
): T {
    val enabled = store != null && request.headers["X-Hsm-Trace"] == "true" && authorizedForTrace(adminToken)
    val collector = if (enabled) RecordingCryptoTrace(operation) else NoOpCryptoTrace
    try {
        return run(collector)
    } finally {
        if (collector is RecordingCryptoTrace) {
            currentRequestId()?.let { store!!.put(collector.toTrace(it)) }
        }
    }
}

/** Loopback + admin-token check for tracing; unlike [authorizeAdmin] it never responds, so external callers are simply not traced. */
private fun ApplicationCall.authorizedForTrace(expectedToken: String?): Boolean {
    if (expectedToken == null) return false
    val loopback = runCatching { InetAddress.getByName(request.local.remoteHost).isLoopbackAddress }.getOrDefault(false)
    return loopback && request.headers["X-Hsm-Admin-Token"] == expectedToken
}

private suspend inline fun <reified T> ApplicationCall.respondJson(response: T) {
    respondText(AwsJson.encodeToString(response), ContentType.Application.Json)
}

private suspend fun ApplicationCall.respondAwsError(error: HsmApiException) {
    respondText(
        AwsJson.encodeToString(AwsErrorJson(error.type, error.message)),
        AmzJsonContentType,
        HttpStatusCode.fromValue(error.httpStatus),
    )
}

class HsmServer(
    private val controlPlane: ControlPlaneRouter,
    private val dataPlane: DataPlaneService,
    private val pinService: PinService,
    private val port: Int = DEFAULT_PORT,
    private val adminToken: String? = null,
    private val requestLogRepository: RequestLogRepository? = null,
    private val adminService: EmulatorAdminService? = null,
    private val cryptoTraceStore: CryptoTraceStore? = null,
) {

    private var server: EmbeddedServer<*, *>? = null

    fun start() {
        if (server != null) return
        server = embeddedServer(CIO, port = port) {
            hsmModule(controlPlane, dataPlane, pinService, adminToken, port, requestLogRepository, adminService, cryptoTraceStore)
        }.also { it.start(wait = false) }
    }

    fun stop() {
        server?.stop(gracePeriodMillis = 500, timeoutMillis = 2000)
        server = null
    }

    companion object {
        const val DEFAULT_PORT = 8080
    }
}

private val EMULATOR_CAPABILITIES = EmulatorCapabilities(
    capabilities = listOf(
        EmulatorCapability(
            id = "control-plane",
            title = "Key management",
            area = "Control plane",
            support = CapabilitySupport.SUPPORTED,
            summary = "Create and manage keys, aliases, tags, lifecycle, and AWS-shaped errors.",
            operations = listOf(
                "CreateKey", "GetKey", "ListKeys", "DeleteKey", "RestoreKey",
                "StartKeyUsage", "StopKeyUsage", "CreateAlias", "UpdateAlias", "TagResource",
            ),
        ),
        EmulatorCapability(
            id = "data-encryption",
            title = "Data encryption",
            area = "Data plane",
            support = CapabilitySupport.SUPPORTED,
            summary = "Encrypt, decrypt, and re-encrypt data with AES and TDES keys.",
            operations = listOf("EncryptData", "DecryptData", "ReEncryptData"),
        ),
        EmulatorCapability(
            id = "mac",
            title = "Message authentication",
            area = "Data plane",
            support = CapabilitySupport.SUPPORTED,
            summary = "Generate and verify ISO 9797, CMAC, and HMAC values.",
            operations = listOf("GenerateMac", "VerifyMac"),
        ),
        EmulatorCapability(
            id = "pin",
            title = "PIN operations",
            area = "Payment data",
            support = CapabilitySupport.SUPPORTED,
            summary = "Generate, verify, and translate ISO PIN blocks using IBM 3624 and Visa PVV.",
            operations = listOf("GeneratePinData", "VerifyPinData", "TranslatePinData"),
        ),
        EmulatorCapability(
            id = "card-validation",
            title = "Card validation data",
            area = "Payment data",
            support = CapabilitySupport.PARTIAL,
            summary = "Generate and verify CVV1 and CVV2 values.",
            operations = listOf("GenerateCardValidationData", "VerifyCardValidationData"),
            limitations = listOf("Dynamic CVV and AMEX CSC variants are not implemented."),
        ),
        EmulatorCapability(
            id = "dukpt",
            title = "DUKPT",
            area = "Key derivation",
            support = CapabilitySupport.SUPPORTED,
            summary = "Derive TDES and AES transaction keys for data, MAC, and PIN operations.",
            operations = listOf("TDES DUKPT", "AES DUKPT"),
        ),
        EmulatorCapability(
            id = "key-exchange",
            title = "Key exchange",
            area = "Control plane",
            support = CapabilitySupport.PARTIAL,
            summary = "Import and export keys with TR-31, RSA KeyCryptogram, TR-34, and ECDH.",
            operations = listOf(
                "ImportKey", "ExportKey", "GetParametersForImport", "GetParametersForExport",
                "GetPublicKeyCertificate",
            ),
            limitations = listOf(
                "Extended-length TR-31 optional blocks are not implemented.",
                "TR-34 certificate chains are not validated against a stored trust anchor.",
            ),
        ),
    )
)
