package com.paymentcryptographic.shared

import android.os.Build

actual fun platformName(): String =
    "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
