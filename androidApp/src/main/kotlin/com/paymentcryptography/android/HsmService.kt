package com.paymentcryptography.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import com.paymentcryptography.shared.server.HsmRuntime
import com.paymentcryptography.shared.server.HsmServer
import com.paymentcryptography.shared.server.createEmulatorAdminToken
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.createHsmDatabase
import com.paymentcryptography.shared.vault.AndroidKeyVault
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

class HsmService : Service() {

    private var runtime: HsmRuntime? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundWithNotification()
        if (runtime == null) {
            val database = createHsmDatabase(this)
            val keyStore = HsmKeyStore(database, AndroidKeyVault())
            runtime = HsmRuntime(database, keyStore, adminToken = adminToken).also(HsmRuntime::start)
            _isRunning.value = true
        }
        return START_STICKY
    }

    override fun onDestroy() {
        _isRunning.value = false
        runtime?.close()
        runtime = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startForegroundWithNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "HSM server", NotificationManager.IMPORTANCE_LOW)
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Payment Cryptography")
            .setContentText("Serving on port ${HsmServer.DEFAULT_PORT}")
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        private const val CHANNEL_ID = "hsm_server"
        private const val NOTIFICATION_ID = 1

        val adminToken: String = createEmulatorAdminToken()
        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning
    }
}
