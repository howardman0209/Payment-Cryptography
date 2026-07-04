package com.hsmemulator.shared.storage

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.sqlite.driver.bundled.BundledSQLiteDriver
import kotlinx.coroutines.Dispatchers

@Database(
    entities = [PaymentKeyEntity::class, AliasEntity::class, TagEntity::class, ImportTokenEntity::class],
    version = 2,
)
abstract class HsmDatabase : RoomDatabase() {
    abstract fun paymentKeyDao(): PaymentKeyDao
    abstract fun aliasDao(): AliasDao
    abstract fun tagDao(): TagDao
    abstract fun importTokenDao(): ImportTokenDao
}

/** Shared finishing step for the platform-specific database factories. */
internal fun RoomDatabase.Builder<HsmDatabase>.buildHsmDatabase(): HsmDatabase =
    setDriver(BundledSQLiteDriver())
        .setQueryCoroutineContext(Dispatchers.IO)
        // Emulator/dev tool: recreate on schema change rather than migrate.
        .fallbackToDestructiveMigration(dropAllTables = true)
        .build()
