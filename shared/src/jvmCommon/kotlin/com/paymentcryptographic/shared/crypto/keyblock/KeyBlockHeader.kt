package com.paymentcryptographic.shared.crypto.keyblock

/** A single X9.143 / TR-31 optional block: 2-char ID + 2-char hex length + data. */
data class OptionalBlock(val id: String, val data: String) {
    init {
        require(id.length == 2) { "Optional block ID must be 2 characters" }
        require(4 + data.length <= 0xFF) { "Extended-length optional blocks are not supported yet" }
    }

    /** Rendered form; length covers the ID, the length field, and the data. */
    fun render(): String = id + "%02X".format(4 + data.length) + data

    val length: Int get() = 4 + data.length
}

/**
 * The X9.143 / TR-31 key block header: the fixed 16-byte structure plus any
 * optional blocks. All fields are ASCII. When optional blocks are present, a
 * trailing padding block ('PB') is added automatically so the whole header is a
 * multiple of the cipher block size.
 */
data class KeyBlockHeader(
    val versionId: Char,
    val keyUsage: String,
    val algorithm: Char,
    val modeOfUse: Char,
    val keyVersionNumber: String,
    val exportability: Char,
    val keyBlockLength: Int = 0,
    val reserved: String = "00",
    val optionalBlocks: List<OptionalBlock> = emptyList(),
) {
    init {
        require(keyUsage.length == 2) { "Key usage must be 2 characters" }
        require(keyVersionNumber.length == 2) { "Key version number must be 2 characters" }
    }

    /** Total header length in characters, including optional blocks (no auto padding). */
    val headerCharLength: Int get() = LENGTH + optionalBlocks.sumOf { it.length }

    /**
     * Renders the full header — base fields, optional blocks, and (if needed) a
     * padding block — given the cipher [blockSize] and the encoded payload/MAC
     * character counts used to compute the total key block length.
     */
    fun render(blockSize: Int, payloadChars: Int, macChars: Int): String {
        val blocks = optionalBlocks.toMutableList()
        val functionalChars = blocks.sumOf { it.length }
        val remainder = (LENGTH + functionalChars) % blockSize
        if (remainder != 0) {
            val space = blockSize - remainder
            val padBlockLength = if (space >= 4) space else space + blockSize
            blocks += OptionalBlock("PB", "0".repeat(padBlockLength - 4))
        }
        val optionalAscii = blocks.joinToString("") { it.render() }
        val totalLength = LENGTH + optionalAscii.length + payloadChars + macChars
        return buildString {
            append(versionId)
            append("%04d".format(totalLength))
            append(keyUsage)
            append(algorithm)
            append(modeOfUse)
            append(keyVersionNumber)
            append(exportability)
            append("%02d".format(blocks.size))
            append(reserved)
            append(optionalAscii)
        }
    }

    companion object {
        const val LENGTH = 16

        fun parse(header: String): KeyBlockHeader {
            require(header.length >= LENGTH) { "Key block header too short" }
            val count = header.substring(12, 14).toInt()

            val blocks = ArrayList<OptionalBlock>(count)
            var pos = LENGTH
            repeat(count) {
                require(header.length >= pos + 4) { "Truncated optional block" }
                val id = header.substring(pos, pos + 2)
                val lengthField = header.substring(pos + 2, pos + 4)
                require(lengthField != "00") { "Extended-length optional blocks are not supported yet" }
                val blockLength = lengthField.toInt(16)
                require(blockLength >= 4 && header.length >= pos + blockLength) { "Malformed optional block" }
                blocks += OptionalBlock(id, header.substring(pos + 4, pos + blockLength))
                pos += blockLength
            }

            return KeyBlockHeader(
                versionId = header[0],
                keyBlockLength = header.substring(1, 5).toInt(),
                keyUsage = header.substring(5, 7),
                algorithm = header[7],
                modeOfUse = header[8],
                keyVersionNumber = header.substring(9, 11),
                exportability = header[11],
                reserved = header.substring(14, 16),
                optionalBlocks = blocks,
            )
        }
    }
}
