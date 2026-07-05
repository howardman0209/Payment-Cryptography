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
