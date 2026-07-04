package com.paymentcryptographic.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import com.paymentcryptographic.shared.controlplane.ControlPlaneRouter
import com.paymentcryptographic.shared.controlplane.ControlPlaneService
import com.paymentcryptographic.shared.dataplane.DataPlaneService
import com.paymentcryptographic.shared.dataplane.PinService
import com.paymentcryptographic.shared.server.HsmServer
import com.paymentcryptographic.shared.storage.HsmKeyStore
import com.paymentcryptographic.shared.storage.createHsmDatabase
import com.paymentcryptographic.shared.vault.AndroidKeyVault
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

class HsmService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var server: HsmServer? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundWithNotification()
        if (server == null) {
            val database = createHsmDatabase(this)
            val keyStore = HsmKeyStore(database, AndroidKeyVault())
            val s = HsmServer(
                ControlPlaneRouter(ControlPlaneService(database, keyStore)),
                DataPlaneService(keyStore),
                PinService(keyStore),
            )
            server = s
            scope.launch {
                s.start()
                _isRunning.value = true
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        _isRunning.value = false
        val s = server
        server = null
        scope.launch { s?.stop() }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startForegroundWithNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "HSM server", NotificationManager.IMPORTANCE_LOW)
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Payment Cryptographic")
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

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning
    }
}
