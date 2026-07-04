package com.hsmemulator.shared.crypto.keyblock

/**
 * The 16-byte X9.143 / TR-31 key block header (optional blocks not yet
 * supported). All fields are ASCII. [keyBlockLength] is recomputed when the
 * block is assembled, so callers may leave it at 0.
 */
data class KeyBlockHeader(
    val versionId: Char,
    val keyUsage: String,
    val algorithm: Char,
    val modeOfUse: Char,
    val keyVersionNumber: String,
    val exportability: Char,
    val keyBlockLength: Int = 0,
    val numOptionalBlocks: String = "00",
    val reserved: String = "00",
) {
    init {
        require(keyUsage.length == 2) { "Key usage must be 2 characters" }
        require(keyVersionNumber.length == 2) { "Key version number must be 2 characters" }
    }

    fun render(totalLength: Int): String = buildString {
        append(versionId)
        append("%04d".format(totalLength))
        append(keyUsage)
        append(algorithm)
        append(modeOfUse)
        append(keyVersionNumber)
        append(exportability)
        append(numOptionalBlocks)
        append(reserved)
    }

    companion object {
        const val LENGTH = 16

        fun parse(header: String): KeyBlockHeader {
            require(header.length >= LENGTH) { "Key block header too short" }
            require(header.substring(12, 14) == "00") {
                "Optional blocks in key blocks are not supported yet"
            }
            return KeyBlockHeader(
                versionId = header[0],
                keyBlockLength = header.substring(1, 5).toInt(),
                keyUsage = header.substring(5, 7),
                algorithm = header[7],
                modeOfUse = header[8],
                keyVersionNumber = header.substring(9, 11),
                exportability = header[11],
                numOptionalBlocks = header.substring(12, 14),
                reserved = header.substring(14, 16),
            )
        }
    }
}
