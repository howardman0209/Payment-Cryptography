package com.paymentcryptography.shared.storage

import android.content.Context
import androidx.room.Room

fun createHsmDatabase(context: Context): HsmDatabase =
    Room.databaseBuilder<HsmDatabase>(
        context = context.applicationContext,
        name = context.getDatabasePath("payment-cryptography.db").absolutePath,
    ).buildHsmDatabase()
