package com.paymentcryptography.shared

import kotlinx.serialization.Serializable

/**
 * An emulator-only, step-by-step record of what happened inside a crypto
 * operation: the clear key, intermediate values, and result. Traces are opt-in
 * (a caller sets `X-Hsm-Trace: true` with the admin token) and are never part of
 * the AWS response. Every value is a [SensitiveValue] so it masks by default.
 */
@Serializable
data class CryptoTrace(
    val requestId: String,
    val operation: String,
    val steps: List<CryptoTraceStep>,
    val revealed: Boolean,
)

@Serializable
data class CryptoTraceStep(
    val sequence: Int,
    val title: String,
    val explanation: String,
    val inputs: List<SensitiveValue>,
    val outputs: List<SensitiveValue>,
    val algorithmReference: String,
    /** How visible this value is to a production caller, e.g. "Never leaves the HSM". */
    val productionVisibility: String,
)

/** Blank the raw value unless it is non-secret metadata (algorithm names, block counts, results). */
fun SensitiveValue.forReveal(reveal: Boolean): SensitiveValue =
    if (reveal || sensitivity == Sensitivity.NON_SECRET_METADATA || rawValue.isEmpty()) this
    else copy(rawValue = "")

/** Project a fully-populated trace to the caller, masking secret values unless [reveal] is set. */
fun CryptoTrace.projected(reveal: Boolean): CryptoTrace = copy(
    revealed = reveal,
    steps = steps.map { step ->
        step.copy(
            inputs = step.inputs.map { it.forReveal(reveal) },
            outputs = step.outputs.map { it.forReveal(reveal) },
        )
    },
)
