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

    /**
     * Reloads status, capabilities, and key count. Background polling should
     * pass [silent] = true so it neither toggles the loading flag nor replaces
     * good data with an error on transient failure. See RequestLogController for
     * the shared convention.
     */
    suspend fun refresh(silent: Boolean = false) {
        if (!silent) mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        try {
            val result = coroutineScope {
                val status = async { gateway.fetchStatus() }
                val capabilities = async { gateway.fetchCapabilities() }
                val keyCount = async { gateway.fetchKeyCount() }
                OverviewUiState(
                    status = status.await(),
                    capabilities = capabilities.await(),
                    keyCount = keyCount.await(),
                )
            }
            mutableState.value = result
        } catch (e: Exception) {
            if (!silent) {
                mutableState.value = OverviewUiState(errorMessage = e.message ?: "The local emulator could not be reached")
            }
        }
    }

    fun markServerStopped() {
        mutableState.value = OverviewUiState(errorMessage = "The local emulator server is stopped")
    }
}
