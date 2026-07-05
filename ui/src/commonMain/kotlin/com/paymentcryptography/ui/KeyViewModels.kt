package com.paymentcryptography.ui

/** A key as shown in the inventory and detail; parsed from AWS ListKeys/GetKey. */
data class KeyRow(
    val keyArn: String,
    val algorithm: String,
    val keyClass: String,
    val usage: String,
    val modes: List<String>,
    val state: String,
    val enabled: Boolean,
    val exportable: Boolean,
    val origin: String,
    val keyCheckValue: String,
) {
    val isSymmetric: Boolean get() = keyClass == "SYMMETRIC_KEY"
    val shortArn: String get() = keyArn.substringAfterLast('/')
}

/** Full key detail plus the raw AWS GetKey JSON for the wire-representation panel. */
data class KeyDetail(val key: KeyRow, val awsJson: String)

/** Result of a data/MAC operation: the parsed primary value plus the raw AWS request/response. */
data class OperationResult(
    val requestId: String?,
    val primaryLabel: String,
    val primaryValue: String,
    val requestJson: String,
    val responseJson: String,
    val httpStatus: Int,
    val errorType: String?,
)

/** Inputs for creating a symmetric key (AWS CreateKey) or importing a clear one (emulator). */
data class CreateKeyForm(
    val algorithm: String,
    val usage: String,
    val modes: Set<String>,
    val exportable: Boolean,
    val enabled: Boolean,
)
