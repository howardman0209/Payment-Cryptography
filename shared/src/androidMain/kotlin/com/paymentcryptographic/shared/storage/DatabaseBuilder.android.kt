package com.paymentcryptographic.shared.storage

import android.content.Context
import androidx.room.Room

fun createHsmDatabase(context: Context): HsmDatabase =
    Room.databaseBuilder<HsmDatabase>(
        context = context.applicationContext,
        name = context.getDatabasePath("payment-cryptographic.db").absolutePath,
    ).buildHsmDatabase()
