package com.paymentcryptographic.shared.storage

import androidx.room.Room
import java.io.File

fun createHsmDatabase(dbFile: File): HsmDatabase =
    Room.databaseBuilder<HsmDatabase>(name = dbFile.absolutePath).buildHsmDatabase()
