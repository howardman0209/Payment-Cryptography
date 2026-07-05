package com.paymentcryptography.shared.crypto.dukpt

import com.paymentcryptography.shared.crypto.hexToBytes
import com.paymentcryptography.shared.model.KeyAlgorithm

/** Derives a transient DUKPT initial key from a BDK and padded KSN for export. */
object DukptInitialKey {

    data class Derived(val material: ByteArray, val algorithm: KeyAlgorithm)

    fun derive(bdk: ByteArray, bdkAlgorithm: KeyAlgorithm, ksn: String): Derived =
        when (bdkAlgorithm) {
            KeyAlgorithm.TDES_2KEY -> Derived(
                material = TdesDukpt.deriveIpek(bdk, ksn.hexToBytes().also {
                    require(it.size == 10) { "TDES DUKPT KSN must be 10 bytes (20 hex digits)" }
                }),
                algorithm = KeyAlgorithm.TDES_2KEY,
            )
            KeyAlgorithm.AES_128, KeyAlgorithm.AES_192, KeyAlgorithm.AES_256 -> {
                val ksnBytes = ksn.hexToBytes()
                require(ksnBytes.size == 12) { "AES DUKPT KSN must be 12 bytes (24 hex digits)" }
                Derived(
                    material = AesDukpt.deriveInitialKey(bdk, bdkAlgorithm.toDeriveKeyType(), ksnBytes.copyOf(8)),
                    algorithm = bdkAlgorithm,
                )
            }
            else -> throw IllegalArgumentException("Unsupported DUKPT BDK algorithm: $bdkAlgorithm")
        }

    private fun KeyAlgorithm.toDeriveKeyType(): AesDukpt.DeriveKeyType = when (this) {
        KeyAlgorithm.AES_128 -> AesDukpt.DeriveKeyType.AES_128
        KeyAlgorithm.AES_192 -> AesDukpt.DeriveKeyType.AES_192
        KeyAlgorithm.AES_256 -> AesDukpt.DeriveKeyType.AES_256
        else -> throw IllegalArgumentException("Unsupported AES DUKPT BDK algorithm: $this")
    }
}
