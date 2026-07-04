package com.paymentcryptographic.shared.api

/** Maps to an AWS-style error response: {"__type": ..., "Message": ...}. */
class HsmApiException(
    val type: String,
    override val message: String,
    val httpStatus: Int = 400,
) : RuntimeException(message) {

    companion object {
        fun validation(message: String) = HsmApiException("ValidationException", message)

        /** Control plane returns 400 for missing resources. */
        fun notFound(resource: String) =
            HsmApiException("ResourceNotFoundException", "Resource not found: $resource")

        /** Data plane returns 404 for missing resources. */
        fun notFoundData(resource: String) =
            HsmApiException("ResourceNotFoundException", "Resource not found: $resource", 404)

        fun conflict(message: String) = HsmApiException("ConflictException", message)

        fun verificationFailed(message: String) =
            HsmApiException("VerificationFailedException", message)
    }
}
