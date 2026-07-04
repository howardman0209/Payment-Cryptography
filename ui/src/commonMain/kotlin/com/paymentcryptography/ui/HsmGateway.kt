package com.paymentcryptography.ui

import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus

interface HsmGateway {
    suspend fun fetchStatus(): EmulatorStatus
    suspend fun fetchCapabilities(): List<EmulatorCapability>
    suspend fun fetchKeyCount(): Int
    fun close()
}
