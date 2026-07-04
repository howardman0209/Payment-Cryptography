package com.paymentcryptography.desktop

import androidx.compose.runtime.remember
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import com.paymentcryptography.shared.server.HsmRuntime
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.createHsmDatabase
import com.paymentcryptography.shared.vault.Pkcs12KeyVault
import com.paymentcryptography.ui.AppEnvironment
import com.paymentcryptography.ui.KtorHsmApiClient
import com.paymentcryptography.ui.PaymentCryptographyApp
import com.paymentcryptography.ui.ServerControl
import java.io.File

fun main() {
    val dataDir = File(System.getProperty("user.home"), ".payment-cryptography")
    val database = createHsmDatabase(File(dataDir, "hsm.db"))
    // Fixed dev password: this vault protects test keys on a developer machine.
    val vault = Pkcs12KeyVault(File(dataDir, "kek.p12"), "payment-cryptography-dev".toCharArray())
    val keyStore = HsmKeyStore(database, vault)
    val runtime = HsmRuntime(database, keyStore).also(HsmRuntime::start)

    try {
        application {
            Window(onCloseRequest = ::exitApplication, title = "Payment Cryptography") {
                val gateway = remember { KtorHsmApiClient(runtime.baseUrl, runtime.adminToken) }
                PaymentCryptographyApp(
                    environment = AppEnvironment(
                        baseUrl = runtime.baseUrl,
                        platformLabel = "Desktop",
                        dataDirectory = dataDir.absolutePath,
                    ),
                    gateway = gateway,
                    serverControl = ServerControl(
                        isRunning = runtime.isRunning,
                        start = runtime::start,
                        stop = runtime::stop,
                    ),
                )
            }
        }
    } finally {
        runtime.close()
    }
}
