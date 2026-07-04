package com.paymentcryptography.shared.controlplane

import com.paymentcryptography.shared.model.KeyAlgorithm
import com.paymentcryptography.shared.model.KeyAttributes
import com.paymentcryptography.shared.model.KeyClass
import com.paymentcryptography.shared.model.KeyModesOfUse
import com.paymentcryptography.shared.model.KeyUsage
import com.paymentcryptography.shared.storage.PaymentKeyEntity

fun PaymentKeyEntity.toKeyAttributes(): KeyAttributes = KeyAttributes(
    KeyAlgorithm = KeyAlgorithm.valueOf(keyAlgorithm),
    KeyClass = KeyClass.valueOf(keyClass),
    KeyUsage = KeyUsage.valueOf(keyUsage),
    KeyModesOfUse = KeyModesOfUse(
        Encrypt = modesOfUse.encrypt,
        Decrypt = modesOfUse.decrypt,
        Wrap = modesOfUse.wrap,
        Unwrap = modesOfUse.unwrap,
        Generate = modesOfUse.generate,
        Sign = modesOfUse.sign,
        Verify = modesOfUse.verify,
        DeriveKey = modesOfUse.deriveKey,
        NoRestrictions = modesOfUse.noRestrictions,
    ),
)

fun PaymentKeyEntity.toKeyJson(): KeyJson = KeyJson(
    KeyArn = keyArn,
    KeyAttributes = toKeyAttributes(),
    KeyCheckValue = keyCheckValue,
    KeyCheckValueAlgorithm = keyCheckValueAlgorithm,
    Enabled = enabled,
    Exportable = exportable,
    KeyState = keyState,
    KeyOrigin = keyOrigin,
    CreateTimestamp = createTimestamp / 1000.0,
    DeletePendingTimestamp = deletePendingTimestamp?.let { it / 1000.0 },
)

fun PaymentKeyEntity.toKeySummaryJson(): KeySummaryJson = KeySummaryJson(
    KeyArn = keyArn,
    KeyAttributes = toKeyAttributes(),
    KeyCheckValue = keyCheckValue,
    Enabled = enabled,
    Exportable = exportable,
    KeyState = keyState,
)
