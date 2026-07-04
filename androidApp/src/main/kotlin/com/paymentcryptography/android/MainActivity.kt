package com.paymentcryptography.android

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.remember
import com.paymentcryptography.shared.server.HsmServer
import com.paymentcryptography.ui.AppEnvironment
import com.paymentcryptography.ui.KtorHsmApiClient
import com.paymentcryptography.ui.PaymentCryptographyApp
import com.paymentcryptography.ui.ServerControl

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val baseUrl = "http://localhost:${HsmServer.DEFAULT_PORT}"
            val gateway = remember { KtorHsmApiClient(baseUrl, HsmService.adminToken) }
            PaymentCryptographyApp(
                environment = AppEnvironment(
                    baseUrl = baseUrl,
                    platformLabel = "Android",
                    dataDirectory = filesDir.absolutePath,
                ),
                gateway = gateway,
                serverControl = ServerControl(
                    isRunning = HsmService.isRunning,
                    start = {
                        startForegroundService(Intent(this@MainActivity, HsmService::class.java))
                    },
                    stop = {
                        stopService(Intent(this@MainActivity, HsmService::class.java))
                    },
                ),
            )
        }
    }
}
