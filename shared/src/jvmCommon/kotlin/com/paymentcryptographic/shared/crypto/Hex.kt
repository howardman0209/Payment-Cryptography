package com.paymentcryptographic.shared.crypto

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0 && matches(Regex("[0-9a-fA-F]*"))) { "Value must be hexBinary" }
    return ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

fun ByteArray.toHexUpper(): String = joinToString("") { "%02X".format(it) }
