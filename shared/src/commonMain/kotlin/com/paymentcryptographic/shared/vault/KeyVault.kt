package com.paymentcryptographic.shared.vault

/**
 * Protects working key material at rest (the emulator's equivalent of an
 * HSM's LMK). Implementations hold a master KEK in platform key storage:
 * Android Keystore on Android, a PKCS12 file on desktop.
 */
interface KeyVault {
    fun wrap(plainKey: ByteArray): ByteArray
    fun unwrap(wrappedKey: ByteArray): ByteArray
}
