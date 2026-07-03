package com.hsmemulator.shared.storage

import android.content.Context
import androidx.room.Room

fun createHsmDatabase(context: Context): HsmDatabase =
    Room.databaseBuilder<HsmDatabase>(
        context = context.applicationContext,
        name = context.getDatabasePath("hsm-emulator.db").absolutePath,
    ).buildHsmDatabase()
