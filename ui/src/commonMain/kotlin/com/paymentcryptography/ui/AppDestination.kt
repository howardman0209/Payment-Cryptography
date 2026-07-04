package com.paymentcryptography.ui

enum class AppDestination(
    val title: String,
    val shortLabel: String,
    val milestone: String,
) {
    OVERVIEW("Overview", "O", "M8.0"),
    KEYS("Keys", "K", "M8.2"),
    OPERATIONS("Operations Lab", "L", "M8.3"),
    KEY_EXCHANGE("Key Exchange", "X", "M8.5"),
    REQUEST_LOG("Request Log", "R", "M8.1"),
    LEARN("Learn", "?", "M8.6"),
    SETTINGS("Settings", "S", "M8.7"),
}
