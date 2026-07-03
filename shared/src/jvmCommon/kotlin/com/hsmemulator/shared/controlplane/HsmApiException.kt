package com.hsmemulator.shared.controlplane

/** Maps to an AWS-style error response: HTTP 400 with __type + Message. */
class HsmApiException(
    val type: String,
    override val message: String,
) : RuntimeException(message) {

    companion object {
        fun validation(message: String) = HsmApiException("ValidationException", message)
        fun notFound(resource: String) =
            HsmApiException("ResourceNotFoundException", "Resource not found: $resource")
        fun conflict(message: String) = HsmApiException("ConflictException", message)
    }
}
