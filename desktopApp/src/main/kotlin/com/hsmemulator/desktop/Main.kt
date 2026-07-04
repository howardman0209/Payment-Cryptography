package com.hsmemulator.desktop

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
import com.hsmemulator.shared.controlplane.ControlPlaneRouter
import com.hsmemulator.shared.controlplane.ControlPlaneService
import com.hsmemulator.shared.dataplane.DataPlaneService
import com.hsmemulator.shared.dataplane.PinService
import com.hsmemulator.shared.server.HsmServer
import com.hsmemulator.shared.storage.HsmKeyStore
import com.hsmemulator.shared.storage.createHsmDatabase
import com.hsmemulator.shared.vault.Pkcs12KeyVault
import java.io.File

fun main() {
    val dataDir = File(System.getProperty("user.home"), ".hsm-emulator")
    val database = createHsmDatabase(File(dataDir, "hsm.db"))
    // Fixed dev password: this vault protects test keys on a developer machine.
    val vault = Pkcs12KeyVault(File(dataDir, "kek.p12"), "hsm-emulator-dev".toCharArray())
    val keyStore = HsmKeyStore(database, vault)
    val server = HsmServer(
        ControlPlaneRouter(ControlPlaneService(database, keyStore)),
        DataPlaneService(keyStore),
        PinService(keyStore),
    )
    server.start()

    application {
        Window(onCloseRequest = ::exitApplication, title = "HSM Emulator") {
            MaterialTheme {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text("HSM Emulator", style = MaterialTheme.typography.headlineMedium)
                    Text("Server running at http://localhost:${HsmServer.DEFAULT_PORT}")
                    Text("Health check: GET /healthz")
                    Text("Data directory: ${dataDir.absolutePath}")
                }
            }
        }
    }
}
