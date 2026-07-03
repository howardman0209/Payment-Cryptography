package com.hsmemulator.shared.server

import com.hsmemulator.shared.HealthStatus
import com.hsmemulator.shared.crypto.CryptoBootstrap
import com.hsmemulator.shared.platformName
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.routing

class HsmServer(private val port: Int = DEFAULT_PORT) {

    private var server: EmbeddedServer<*, *>? = null

    fun start() {
        if (server != null) return
        val provider = CryptoBootstrap.install()
        server = embeddedServer(CIO, port = port) {
            install(ContentNegotiation) { json() }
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
            }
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
