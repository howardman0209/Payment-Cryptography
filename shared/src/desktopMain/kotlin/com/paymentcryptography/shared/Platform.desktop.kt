package com.paymentcryptography.shared

actual fun platformName(): String =
    "JVM ${System.getProperty("java.version")} on ${System.getProperty("os.name")}"
