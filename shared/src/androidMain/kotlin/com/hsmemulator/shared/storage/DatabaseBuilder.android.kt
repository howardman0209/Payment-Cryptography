package com.hsmemulator.shared.storage

import android.content.Context
import androidx.room.Room
import androidx.room.RoomDatabase

fun hsmDatabaseBuilder(context: Context): RoomDatabase.Builder<HsmDatabase> =
    Room.databaseBuilder<HsmDatabase>(
        context = context.applicationContext,
        name = context.getDatabasePath("hsm-emulator.db").absolutePath,
    )
