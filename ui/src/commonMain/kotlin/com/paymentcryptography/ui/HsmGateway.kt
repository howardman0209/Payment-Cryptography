package com.paymentcryptography.ui

import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary

interface HsmGateway {
    suspend fun fetchStatus(): EmulatorStatus
    suspend fun fetchCapabilities(): List<EmulatorCapability>
    suspend fun fetchKeyCount(): Int
    suspend fun fetchRequests(): List<RequestLogSummary>
    suspend fun fetchRequest(requestId: String, reveal: Boolean = false): RequestLogDetail
    suspend fun clearRequests()
    fun close()
}
