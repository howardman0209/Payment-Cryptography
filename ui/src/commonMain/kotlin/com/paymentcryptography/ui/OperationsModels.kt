package com.paymentcryptography.ui

/** Data / MAC operations exposed by the Operations Lab. */
enum class LabOperation(val display: String, val awsName: String) {
    ENCRYPT("Encrypt data", "EncryptData"),
    DECRYPT("Decrypt data", "DecryptData"),
    REENCRYPT("Re-encrypt data", "ReEncryptData"),
    GENERATE_MAC("Generate MAC", "GenerateMac"),
    VERIFY_MAC("Verify MAC", "VerifyMac"),
}

/** How to reach a data-plane operation over HTTP. */
sealed interface DataOperationCall {
    /** POST /keys/{url-encoded keyArn}/{operation} — encrypt, decrypt, reencrypt. */
    data class KeyPath(val keyArn: String, val operation: String) : DataOperationCall
    /** A fixed path such as /mac/generate or /mac/verify. */
    data class Path(val path: String) : DataOperationCall
}

data class Compatibility(val compatible: Boolean, val reason: String?) {
    companion object {
        val OK = Compatibility(true, null)
        fun no(reason: String) = Compatibility(false, reason)
    }
}

/**
 * Whether a key's usage and modes permit an operation, per the X9.143 usage
 * rules (section 10 of the M8 plan). Returns a structured reason so the UI can
 * explain incompatibilities instead of duplicating the conditions in Composables.
 */
object KeyCompatibility {

    private const val DATA = "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY"
    private const val BDK = "TR31_B0_BASE_DERIVATION_KEY"
    private val MAC_USAGES = setOf(
        "TR31_M1_ISO_9797_1_MAC_KEY", "TR31_M3_ISO_9797_3_MAC_KEY",
        "TR31_M6_ISO_9797_5_CMAC_KEY", "TR31_M7_HMAC_KEY",
    )

    fun check(operation: LabOperation, key: KeyRow): Compatibility {
        if (!key.enabled) return Compatibility.no("Key is disabled")
        if (key.state != "CREATE_COMPLETE") return Compatibility.no("Key state is ${key.state}")
        if (!key.isSymmetric) return Compatibility.no("Operation requires a symmetric key")
        val modes = key.modes.toSet()
        return when (operation) {
            LabOperation.ENCRYPT -> dataOrDukpt(key, modes, "Encrypt", "encryption")
            LabOperation.DECRYPT, LabOperation.REENCRYPT -> dataOrDukpt(key, modes, "Decrypt", "decryption")
            LabOperation.GENERATE_MAC -> macOrDukpt(key, modes, "Generate", "MAC generation")
            LabOperation.VERIFY_MAC -> macOrDukpt(key, modes, "Verify", "MAC verification")
        }
    }

    private fun dataOrDukpt(key: KeyRow, modes: Set<String>, mode: String, purpose: String): Compatibility = when {
        key.usage == DATA && (mode in modes || "NoRestrictions" in modes) -> Compatibility.OK
        key.usage == BDK && "DeriveKey" in modes -> Compatibility.OK
        else -> Compatibility.no("Needs a D0 data key with $mode, or a B0 base derivation key (DUKPT) for $purpose")
    }

    private fun macOrDukpt(key: KeyRow, modes: Set<String>, mode: String, purpose: String): Compatibility = when {
        key.usage in MAC_USAGES && (mode in modes || "NoRestrictions" in modes) -> Compatibility.OK
        key.usage == BDK && "DeriveKey" in modes -> Compatibility.OK
        else -> Compatibility.no("Needs an M1/M3/M6/M7 MAC key with $mode, or a B0 base derivation key (DUKPT) for $purpose")
    }
}

data class HexInspection(
    val valid: Boolean,
    val byteLength: Int,
    val alignedToTdesBlock: Boolean,
    val alignedToAesBlock: Boolean,
    val asciiPreview: String,
    val error: String?,
)

/** Validates and describes a hexadecimal input for the operation forms. */
object HexInspector {

    fun inspect(hex: String): HexInspection {
        val trimmed = hex.trim()
        if (trimmed.isEmpty()) return HexInspection(false, 0, false, false, "", "Enter a hex value")
        if (trimmed.length % 2 != 0) {
            return HexInspection(false, 0, false, false, "", "Hex must have an even number of digits")
        }
        if (!trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            return HexInspection(false, 0, false, false, "", "Contains non-hex characters")
        }
        val bytes = ByteArray(trimmed.length / 2) { trimmed.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        val ascii = bytes.joinToString("") { b ->
            val c = b.toInt() and 0xFF
            if (c in 0x20..0x7E) c.toChar().toString() else "."
        }
        return HexInspection(
            valid = true,
            byteLength = bytes.size,
            alignedToTdesBlock = bytes.size % 8 == 0,
            alignedToAesBlock = bytes.size % 16 == 0,
            asciiPreview = ascii,
            error = null,
        )
    }
}
