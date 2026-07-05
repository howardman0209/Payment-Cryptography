package com.paymentcryptography.shared.storage

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.SQLiteConnection
import androidx.sqlite.driver.bundled.BundledSQLiteDriver
import androidx.sqlite.execSQL
import kotlinx.coroutines.Dispatchers

@Database(
    entities = [
        PaymentKeyEntity::class,
        AliasEntity::class,
        TagEntity::class,
        ImportTokenEntity::class,
        ExportTokenEntity::class,
        RequestRecordEntity::class,
    ],
    version = 4,
)
abstract class HsmDatabase : RoomDatabase() {
    abstract fun paymentKeyDao(): PaymentKeyDao
    abstract fun aliasDao(): AliasDao
    abstract fun tagDao(): TagDao
    abstract fun importTokenDao(): ImportTokenDao
    abstract fun exportTokenDao(): ExportTokenDao
    abstract fun requestRecordDao(): RequestRecordDao
}

/** Shared finishing step for the platform-specific database factories. */
internal fun RoomDatabase.Builder<HsmDatabase>.buildHsmDatabase(): HsmDatabase =
    setDriver(BundledSQLiteDriver())
        .setQueryCoroutineContext(Dispatchers.IO)
        .addMigrations(MIGRATION_3_4)
        // Pre-M7 development databases did not ship migrations.
        .fallbackToDestructiveMigration(dropAllTables = true)
        .build()

private val MIGRATION_3_4 = object : Migration(3, 4) {
    override fun migrate(connection: SQLiteConnection) {
        connection.execSQL(
            """
            CREATE TABLE IF NOT EXISTS `request_records` (
                `requestId` TEXT NOT NULL,
                `timestampMillis` INTEGER NOT NULL,
                `plane` TEXT NOT NULL,
                `operation` TEXT NOT NULL,
                `method` TEXT NOT NULL,
                `path` TEXT NOT NULL,
                `amzTarget` TEXT,
                `statusCode` INTEGER NOT NULL,
                `durationMillis` INTEGER NOT NULL,
                `errorType` TEXT,
                `clientType` TEXT NOT NULL,
                `keyIdentifiers` TEXT,
                `wrappedRequestHeaders` BLOB,
                `wrappedRequestBody` BLOB,
                `wrappedResponseBody` BLOB,
                `wrappedTrace` BLOB,
                `requestTruncated` INTEGER NOT NULL,
                `responseTruncated` INTEGER NOT NULL,
                PRIMARY KEY(`requestId`)
            )
            """.trimIndent()
        )
        connection.execSQL(
            "CREATE INDEX IF NOT EXISTS `index_request_records_timestampMillis` " +
                "ON `request_records` (`timestampMillis`)"
        )
    }
}
