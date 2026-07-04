package com.paymentcryptographic.android

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.paymentcryptographic.shared.server.HsmServer

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                val running by HsmService.isRunning.collectAsState()
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text("Payment Cryptographic", style = MaterialTheme.typography.headlineMedium)
                    Text(
                        if (running) "Server running on port ${HsmServer.DEFAULT_PORT}"
                        else "Server stopped"
                    )
                    if (running) {
                        Text(
                            "From your computer:\n" +
                                "adb forward tcp:${HsmServer.DEFAULT_PORT} tcp:${HsmServer.DEFAULT_PORT}\n" +
                                "curl http://localhost:${HsmServer.DEFAULT_PORT}/healthz",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Button(onClick = {
                        val intent = Intent(this@MainActivity, HsmService::class.java)
                        if (running) stopService(intent) else startForegroundService(intent)
                    }) {
                        Text(if (running) "Stop server" else "Start server")
                    }
                }
            }
        }
    }
}
