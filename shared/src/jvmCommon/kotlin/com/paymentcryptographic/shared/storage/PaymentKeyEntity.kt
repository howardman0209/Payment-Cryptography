package com.paymentcryptographic.shared.storage

import androidx.room.Embedded
import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "payment_keys")
data class PaymentKeyEntity(
    @PrimaryKey val keyArn: String,
    val keyAlgorithm: String,
    val keyClass: String,
    val keyUsage: String,
    @Embedded(prefix = "mou_") val modesOfUse: ModesOfUseColumns,
    val keyCheckValue: String,
    val keyCheckValueAlgorithm: String,
    val keyOrigin: String,
    val keyState: String,
    val enabled: Boolean,
    val exportable: Boolean,
    val createTimestamp: Long,
    val deletePendingTimestamp: Long?,
    /** Working key material, wrapped by the platform KeyVault. */
    val wrappedKeyMaterial: ByteArray,
    /** DER-encoded public key for asymmetric keys; null for symmetric keys. */
    val publicKeyMaterial: ByteArray?,
) {
    // Data class equality compares ByteArray by reference; use content equality.
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PaymentKeyEntity) return false
        return keyArn == other.keyArn &&
            keyAlgorithm == other.keyAlgorithm &&
            keyClass == other.keyClass &&
            keyUsage == other.keyUsage &&
            modesOfUse == other.modesOfUse &&
            keyCheckValue == other.keyCheckValue &&
            keyCheckValueAlgorithm == other.keyCheckValueAlgorithm &&
            keyOrigin == other.keyOrigin &&
            keyState == other.keyState &&
            enabled == other.enabled &&
            exportable == other.exportable &&
            createTimestamp == other.createTimestamp &&
            deletePendingTimestamp == other.deletePendingTimestamp &&
            wrappedKeyMaterial.contentEquals(other.wrappedKeyMaterial) &&
            publicKeyMaterial.contentEquals(other.publicKeyMaterial)
    }

    override fun hashCode(): Int = keyArn.hashCode()
}

data class ModesOfUseColumns(
    val encrypt: Boolean,
    val decrypt: Boolean,
    val wrap: Boolean,
    val unwrap: Boolean,
    val generate: Boolean,
    val sign: Boolean,
    val verify: Boolean,
    val deriveKey: Boolean,
    val noRestrictions: Boolean,
)
