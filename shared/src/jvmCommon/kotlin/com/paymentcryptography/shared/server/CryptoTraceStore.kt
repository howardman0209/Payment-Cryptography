package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.CryptoTrace

/**
 * Bounded, in-memory store of crypto traces keyed by request id. Traces hold
 * clear key material, so they are deliberately never persisted to disk and are
 * evicted oldest-first once [capacity] is exceeded. The learning UI reads them
 * back (masked by default) right after running an operation.
 */
class CryptoTraceStore(private val capacity: Int = 200) {

    private val traces = object : LinkedHashMap<String, CryptoTrace>(16, 0.75f, false) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CryptoTrace>): Boolean = size > capacity
    }

    @Synchronized
    fun put(trace: CryptoTrace) {
        traces[trace.requestId] = trace
    }

    @Synchronized
    fun get(requestId: String): CryptoTrace? = traces[requestId]

    @Synchronized
    fun clear() = traces.clear()
}
