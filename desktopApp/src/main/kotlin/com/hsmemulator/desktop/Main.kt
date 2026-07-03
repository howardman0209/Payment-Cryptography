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
import com.hsmemulator.shared.server.HsmServer

fun main() {
    val server = HsmServer()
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
                }
            }
        }
    }
}
