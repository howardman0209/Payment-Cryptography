package com.paymentcryptography.ui

enum class AppDestination(
    val title: String,
    val shortLabel: String,
    val compactLabel: String,
    val milestone: String,
) {
    OVERVIEW("Overview", "O", "Home", "M8.0"),
    KEYS("Keys", "K", "Keys", "M8.2"),
    OPERATIONS("Operations Lab", "L", "Lab", "M8.3"),
    KEY_EXCHANGE("Key Exchange", "X", "Exchange", "M8.5"),
    REQUEST_LOG("Request Log", "R", "Logs", "M8.1"),
    LEARN("Learn", "?", "Learn", "M8.6"),
    SETTINGS("Settings", "S", "Settings", "M8.7"),
}
