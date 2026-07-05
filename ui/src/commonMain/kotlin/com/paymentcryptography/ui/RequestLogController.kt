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

    suspend fun refresh() {
        val current = mutableState.value
        mutableState.value = current.copy(loading = true, errorMessage = null)
        mutableState.value = try {
            current.copy(loading = false, requests = gateway.fetchRequests(), errorMessage = null)
        } catch (e: Exception) {
            current.copy(loading = false, errorMessage = e.message ?: "Request records could not be loaded")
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
