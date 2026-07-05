package com.paymentcryptography.shared.crypto

import com.paymentcryptography.shared.CryptoTrace
import com.paymentcryptography.shared.CryptoTraceStep
import com.paymentcryptography.shared.SensitiveValue
import com.paymentcryptography.shared.Sensitivity
import java.security.MessageDigest

/**
 * Sink for crypto trace steps. Threaded through the crypto and data-plane paths
 * as an optional parameter that defaults to [NoOpCryptoTrace], so production
 * paths pay nothing. A [RecordingCryptoTrace] accumulates steps that are stored
 * against the request id and served (masked by default) from the admin API.
 *
 * Callers should guard work behind [enabled] so nothing sensitive is materialised
 * when tracing is off:
 *
 * ```
 * if (trace.enabled) trace.step { title = "…"; input("Clear key", key, SECRET_KEY_MATERIAL, "…") }
 * ```
 */
interface CryptoTraceCollector {
    val enabled: Boolean
    fun step(build: CryptoTraceStepBuilder.() -> Unit)
}

object NoOpCryptoTrace : CryptoTraceCollector {
    override val enabled: Boolean = false
    override fun step(build: CryptoTraceStepBuilder.() -> Unit) = Unit
}

class RecordingCryptoTrace(private val operation: String) : CryptoTraceCollector {
    override val enabled: Boolean = true
    private val steps = mutableListOf<CryptoTraceStep>()

    override fun step(build: CryptoTraceStepBuilder.() -> Unit) {
        val builder = CryptoTraceStepBuilder(steps.size + 1).apply(build)
        steps += builder.toStep()
    }

    /** Package the collected steps against the request that produced them. Raw values are retained; masking happens on read. */
    fun toTrace(requestId: String): CryptoTrace = CryptoTrace(requestId, operation, steps.toList(), revealed = true)
}

class CryptoTraceStepBuilder(private val sequence: Int) {
    var title: String = ""
    var explanation: String = ""
    var algorithmReference: String = ""
    var productionVisibility: String = "Never leaves the HSM in production."
    private val inputs = mutableListOf<SensitiveValue>()
    private val outputs = mutableListOf<SensitiveValue>()

    fun input(label: String, bytes: ByteArray, sensitivity: Sensitivity, explanation: String) {
        inputs += traceValue(label, bytes.toHexUpper(), sensitivity, explanation)
    }

    fun output(label: String, bytes: ByteArray, sensitivity: Sensitivity, explanation: String) {
        outputs += traceValue(label, bytes.toHexUpper(), sensitivity, explanation)
    }

    /** Non-secret annotation (algorithm name, block count, comparison result) that stays visible even when masked. */
    fun note(label: String, value: String, explanation: String = "") {
        inputs += SensitiveValue(
            label = label,
            rawValue = value,
            maskedValue = value,
            sensitivity = Sensitivity.NON_SECRET_METADATA,
            byteLength = 0,
            fingerprint = "",
            productionExplanation = explanation,
        )
    }

    internal fun toStep(): CryptoTraceStep = CryptoTraceStep(
        sequence = sequence,
        title = title,
        explanation = explanation,
        inputs = inputs.toList(),
        outputs = outputs.toList(),
        algorithmReference = algorithmReference,
        productionVisibility = productionVisibility,
    )
}

/** Build a masked-by-default [SensitiveValue] whose raw hex is retained for later reveal. */
internal fun traceValue(label: String, rawHex: String, sensitivity: Sensitivity, explanation: String): SensitiveValue {
    val byteLength = rawHex.length / 2
    val fingerprint = MessageDigest.getInstance("SHA-256")
        .digest(rawHex.encodeToByteArray()).take(6).joinToString("") { "%02X".format(it) }
    return SensitiveValue(
        label = label,
        rawValue = rawHex,
        maskedValue = "<masked: $byteLength bytes; sha256 $fingerprint>",
        sensitivity = sensitivity,
        byteLength = byteLength,
        fingerprint = fingerprint,
        productionExplanation = explanation,
    )
}
