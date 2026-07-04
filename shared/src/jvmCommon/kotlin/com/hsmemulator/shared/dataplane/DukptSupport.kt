package com.hsmemulator.shared.dataplane

import com.hsmemulator.shared.api.HsmApiException.Companion.validation
import com.hsmemulator.shared.crypto.dukpt.DukptVariant
import com.hsmemulator.shared.crypto.hexToBytes

/** Shared validation/mapping for the DUKPT attributes across data-plane operations. */
object DukptSupport {

    fun ksnBytes(ksn: String): ByteArray {
        val bytes = ksn.hexToBytes()
        require(bytes.size == 10) {
            "TDES DUKPT requires a 10-byte KSN (20 hex digits); got ${bytes.size} bytes"
        }
        return bytes
    }

    fun requireTdesDerivation(derivationType: String?) {
        if (derivationType != null && derivationType != "TDES_2KEY" && derivationType != "TDES_3KEY") {
            throw validation("Only TDES DUKPT derivation is implemented; got $derivationType")
        }
    }

    fun dataVariant(awsVariant: String?): DukptVariant = when (awsVariant?.uppercase()) {
        null, "BIDIRECTIONAL", "REQUEST" -> DukptVariant.DATA_REQUEST
        "RESPONSE" -> DukptVariant.DATA_RESPONSE
        else -> throw validation("Unknown DukptKeyVariant: $awsVariant")
    }

    fun macVariant(awsVariant: String?): DukptVariant = when (awsVariant?.uppercase()) {
        null, "BIDIRECTIONAL", "REQUEST" -> DukptVariant.MAC_REQUEST
        "RESPONSE" -> DukptVariant.MAC_RESPONSE
        else -> throw validation("Unknown DukptKeyVariant: $awsVariant")
    }
}
