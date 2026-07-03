package com.hsmemulator.shared.server

import com.hsmemulator.shared.HealthStatus
import com.hsmemulator.shared.controlplane.AwsErrorJson
import com.hsmemulator.shared.controlplane.AwsJson
import com.hsmemulator.shared.controlplane.ControlPlaneRouter
import com.hsmemulator.shared.controlplane.HsmApiException
import com.hsmemulator.shared.crypto.CryptoBootstrap
import com.hsmemulator.shared.platformName
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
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
import kotlinx.serialization.encodeToString

val AmzJsonContentType = ContentType("application", "x-amz-json-1.0")

fun Application.hsmModule(controlPlane: ControlPlaneRouter) {
    val provider = CryptoBootstrap.install()

    install(ContentNegotiation) { json() }
    install(StatusPages) {
        exception<HsmApiException> { call, cause ->
            call.respondText(
                AwsJson.encodeToString(AwsErrorJson(cause.type, cause.message)),
                AmzJsonContentType,
                HttpStatusCode.BadRequest,
            )
        }
        exception<Throwable> { call, cause ->
            call.respondText(
                AwsJson.encodeToString(
                    AwsErrorJson("InternalServerException", cause.message ?: "Internal error")
                ),
                AmzJsonContentType,
                HttpStatusCode.InternalServerError,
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
    }
}

class HsmServer(
    private val controlPlane: ControlPlaneRouter,
    private val port: Int = DEFAULT_PORT,
) {

    private var server: EmbeddedServer<*, *>? = null

    fun start() {
        if (server != null) return
        server = embeddedServer(CIO, port = port) {
            hsmModule(controlPlane)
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
