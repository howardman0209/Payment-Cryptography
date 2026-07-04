package com.paymentcryptographic.shared.crypto

/**
 * Visa decimalization used by both PVV and CVV: scan the hex string for decimal
 * digits left to right; if fewer than [length] are found, scan again taking
 * hex digits A-F as 0-5. Returns the leftmost [length] resulting digits.
 */
object VisaDecimalization {

    fun decimalize(hex: String, length: Int): String {
        val result = StringBuilder()
        for (c in hex) {
            if (result.length == length) break
            if (c in '0'..'9') result.append(c)
        }
        var i = 0
        while (result.length < length && i < hex.length) {
            val c = hex[i++]
            if (c in 'A'..'F') result.append(c.digitToInt(16) - 10)
        }
        return result.toString()
    }
}
