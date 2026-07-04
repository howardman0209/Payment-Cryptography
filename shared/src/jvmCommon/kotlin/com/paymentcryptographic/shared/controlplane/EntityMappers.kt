package com.paymentcryptographic.shared.controlplane

import com.paymentcryptographic.shared.model.KeyAlgorithm
import com.paymentcryptographic.shared.model.KeyAttributes
import com.paymentcryptographic.shared.model.KeyClass
import com.paymentcryptographic.shared.model.KeyModesOfUse
import com.paymentcryptographic.shared.model.KeyUsage
import com.paymentcryptographic.shared.storage.PaymentKeyEntity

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
