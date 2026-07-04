package com.paymentcryptographic.shared

actual fun platformName(): String =
    "JVM ${System.getProperty("java.version")} on ${System.getProperty("os.name")}"
