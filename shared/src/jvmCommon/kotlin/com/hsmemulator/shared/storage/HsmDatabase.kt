package com.hsmemulator.shared.storage

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.sqlite.driver.bundled.BundledSQLiteDriver
import kotlinx.coroutines.Dispatchers

@Database(entities = [PaymentKeyEntity::class], version = 1)
abstract class HsmDatabase : RoomDatabase() {
    abstract fun paymentKeyDao(): PaymentKeyDao
}

/** Shared finishing step for the platform-specific database builders. */
fun RoomDatabase.Builder<HsmDatabase>.buildHsmDatabase(): HsmDatabase =
    setDriver(BundledSQLiteDriver())
        .setQueryCoroutineContext(Dispatchers.IO)
        .build()
