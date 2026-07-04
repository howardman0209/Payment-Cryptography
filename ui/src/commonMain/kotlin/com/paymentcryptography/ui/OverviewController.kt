package com.paymentcryptography.ui

import com.paymentcryptography.shared.EmulatorCapability
import com.paymentcryptography.shared.EmulatorStatus
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class OverviewUiState(
    val loading: Boolean = false,
    val status: EmulatorStatus? = null,
    val keyCount: Int = 0,
    val capabilities: List<EmulatorCapability> = emptyList(),
    val errorMessage: String? = null,
)

class OverviewController(private val gateway: HsmGateway) {

    private val mutableState = MutableStateFlow(OverviewUiState())
    val state: StateFlow<OverviewUiState> = mutableState.asStateFlow()

    suspend fun refresh() {
        mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        mutableState.value = try {
            coroutineScope {
                val status = async { gateway.fetchStatus() }
                val capabilities = async { gateway.fetchCapabilities() }
                val keyCount = async { gateway.fetchKeyCount() }
                OverviewUiState(
                    status = status.await(),
                    capabilities = capabilities.await(),
                    keyCount = keyCount.await(),
                )
            }
        } catch (e: Exception) {
            OverviewUiState(errorMessage = e.message ?: "The local emulator could not be reached")
        }
    }

    fun markServerStopped() {
        mutableState.value = OverviewUiState(errorMessage = "The local emulator server is stopped")
    }
}
