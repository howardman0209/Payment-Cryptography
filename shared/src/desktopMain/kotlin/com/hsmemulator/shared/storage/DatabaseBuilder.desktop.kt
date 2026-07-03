package com.hsmemulator.shared.storage

import androidx.room.Room
import androidx.room.RoomDatabase
import java.io.File

fun hsmDatabaseBuilder(dbFile: File): RoomDatabase.Builder<HsmDatabase> =
    Room.databaseBuilder<HsmDatabase>(name = dbFile.absolutePath)
