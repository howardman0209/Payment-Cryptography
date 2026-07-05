package com.paymentcryptography.ui

import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class RequestLogUiState(
    val loading: Boolean = false,
    val requests: List<RequestLogSummary> = emptyList(),
    val selected: RequestLogDetail? = null,
    val maskedSelected: RequestLogDetail? = null,
    val errorMessage: String? = null,
)

class RequestLogController(private val gateway: HsmGateway) {

    private val mutableState = MutableStateFlow(RequestLogUiState())
    val state: StateFlow<RequestLogUiState> = mutableState.asStateFlow()

    /**
     * Reloads the request list. Background polling should pass [silent] = true:
     * a silent refresh does not toggle the loading flag and, on failure, keeps
     * the last good data instead of flashing an error, so periodic polling does
     * not make the screen flicker. Foreground/user-triggered refreshes leave
     * [silent] = false to show loading and surface errors.
     */
    suspend fun refresh(silent: Boolean = false) {
        if (!silent) mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        try {
            val requests = gateway.fetchRequests()
            mutableState.value = mutableState.value.copy(loading = false, requests = requests, errorMessage = null)
        } catch (e: Exception) {
            if (!silent) {
                mutableState.value = mutableState.value.copy(
                    loading = false,
                    errorMessage = e.message ?: "Request records could not be loaded",
                )
            }
        }
    }

    suspend fun select(requestId: String, reveal: Boolean = false) {
        mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        mutableState.value = try {
            val masked = if (reveal) gateway.fetchRequest(requestId, reveal = false) else null
            val detail = gateway.fetchRequest(requestId, reveal)
            mutableState.value.copy(
                loading = false,
                selected = detail,
                maskedSelected = masked ?: detail,
            )
        } catch (e: Exception) {
            mutableState.value.copy(loading = false, errorMessage = e.message ?: "Request detail could not be loaded")
        }
    }

    suspend fun setSelectedReveal(reveal: Boolean) {
        if (!reveal) {
            mutableState.value.maskedSelected?.let { masked ->
                mutableState.value = mutableState.value.copy(selected = masked)
            }
            return
        }
        state.value.selected?.summary?.requestId?.let { select(it, reveal = true) }
    }

    fun closeDetail() {
        mutableState.value = mutableState.value.copy(selected = null, maskedSelected = null)
    }

    suspend fun clear() {
        mutableState.value = mutableState.value.copy(loading = true, errorMessage = null)
        mutableState.value = try {
            gateway.clearRequests()
            RequestLogUiState()
        } catch (e: Exception) {
            mutableState.value.copy(loading = false, errorMessage = e.message ?: "Request records could not be cleared")
        }
    }
}
