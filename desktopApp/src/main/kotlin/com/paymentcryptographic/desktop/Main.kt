package com.paymentcryptographic.desktop

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import com.paymentcryptographic.shared.controlplane.ControlPlaneRouter
import com.paymentcryptographic.shared.controlplane.ControlPlaneService
import com.paymentcryptographic.shared.dataplane.DataPlaneService
import com.paymentcryptographic.shared.dataplane.PinService
import com.paymentcryptographic.shared.server.HsmServer
import com.paymentcryptographic.shared.storage.HsmKeyStore
import com.paymentcryptographic.shared.storage.createHsmDatabase
import com.paymentcryptographic.shared.vault.Pkcs12KeyVault
import java.io.File

fun main() {
    val dataDir = File(System.getProperty("user.home"), ".payment-cryptographic")
    val database = createHsmDatabase(File(dataDir, "hsm.db"))
    // Fixed dev password: this vault protects test keys on a developer machine.
    val vault = Pkcs12KeyVault(File(dataDir, "kek.p12"), "payment-cryptographic-dev".toCharArray())
    val keyStore = HsmKeyStore(database, vault)
    val server = HsmServer(
        ControlPlaneRouter(ControlPlaneService(database, keyStore)),
        DataPlaneService(keyStore),
        PinService(keyStore),
    )
    server.start()

    application {
        Window(onCloseRequest = ::exitApplication, title = "Payment Cryptographic") {
            MaterialTheme {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text("Payment Cryptographic", style = MaterialTheme.typography.headlineMedium)
                    Text("Server running at http://localhost:${HsmServer.DEFAULT_PORT}")
                    Text("Health check: GET /healthz")
                    Text("Data directory: ${dataDir.absolutePath}")
                }
            }
        }
    }
}
