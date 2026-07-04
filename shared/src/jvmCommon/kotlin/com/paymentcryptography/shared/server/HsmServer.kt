package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.HealthStatus
import com.paymentcryptography.shared.api.HsmApiException
import com.paymentcryptography.shared.controlplane.AwsErrorJson
import com.paymentcryptography.shared.controlplane.AwsJson
import com.paymentcryptography.shared.controlplane.ControlPlaneRouter
import com.paymentcryptography.shared.crypto.CryptoBootstrap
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
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString

val AmzJsonContentType = ContentType("application", "x-amz-json-1.0")

fun Application.hsmModule(
    controlPlane: ControlPlaneRouter,
    dataPlane: DataPlaneService,
    pinService: PinService,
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
            call.respondJson(dataPlane.encryptData(call.keyIdentifier(), request))
        }
        post("/keys/{keyIdentifier}/decrypt") {
            val request = AwsJson.decodeFromString<DecryptDataRequest>(call.receiveText())
            call.respondJson(dataPlane.decryptData(call.keyIdentifier(), request))
        }
        post("/keys/{keyIdentifier}/reencrypt") {
            val request = AwsJson.decodeFromString<ReEncryptDataRequest>(call.receiveText())
            call.respondJson(dataPlane.reEncryptData(call.keyIdentifier(), request))
        }
        post("/mac/generate") {
            val request = AwsJson.decodeFromString<GenerateMacRequest>(call.receiveText())
            call.respondJson(dataPlane.generateMac(request))
        }
        post("/mac/verify") {
            val request = AwsJson.decodeFromString<VerifyMacRequest>(call.receiveText())
            call.respondJson(dataPlane.verifyMac(request))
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
) {

    private var server: EmbeddedServer<*, *>? = null

    fun start() {
        if (server != null) return
        server = embeddedServer(CIO, port = port) {
            hsmModule(controlPlane, dataPlane, pinService)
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
