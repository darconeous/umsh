package com.voria.umsh.services.regions

import android.content.res.AssetManager
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Where the bundled region database comes from: the database the build
 * staged, and the content stamp staged beside it.
 */
interface RegionDatabaseSource {
    /** The bundled database's content stamp; null when this build carries no database. */
    fun stamp(): String?

    /** The bundled database's bytes. */
    fun open(): InputStream

    companion object {
        const val DATABASE_ASSET = "regions/world.regiondb"
        const val STAMP_ASSET = "regions/world.regiondb.stamp"

        /** The database `StageRegionDb` put in [assets]. */
        fun assets(assets: AssetManager): RegionDatabaseSource = object : RegionDatabaseSource {
            override fun stamp(): String? = try {
                assets.open(STAMP_ASSET).bufferedReader().use { it.readText().trim() }.takeIf { it.isNotEmpty() }
            } catch (_: FileNotFoundException) {
                null
            }

            override fun open(): InputStream = assets.open(DATABASE_ASSET)
        }
    }
}

/**
 * The region database as a file the core can open: SQLite reads a path,
 * not an asset, so the bundled database is copied out into [directory].
 *
 * Copied again only when the bundled stamp differs from the one the copy
 * was made from: a new build need not carry a new database, and a build
 * installed over a newer one may carry an older one. The stamp is removed before a copy and written after the
 * database is in place, each by an atomic rename, so a copy cut off at any
 * point is made again at the next start rather than opened half written.
 */
class RegionDatabaseCopy(private val source: RegionDatabaseSource, directory: () -> File) {
    constructor(source: RegionDatabaseSource, directory: File) : this(source, { directory })

    // Named on first use, which is off the main thread: Android checks for
    // (and makes) an app folder such as `noBackupFilesDir` as it names it.
    private val directory: File by lazy(directory)
    private val database by lazy { File(this.directory, DATABASE) }
    private val stamp by lazy { File(this.directory, STAMP) }

    /** The copy, made or remade as needed; null when this build carries no database. */
    @Throws(IOException::class)
    fun ensure(): File? {
        val bundled = source.stamp() ?: return null
        if (database.isFile && stampOnDisk() == bundled) return database
        if (!directory.isDirectory && !directory.mkdirs()) throw IOException("no directory for the region database")
        if (stamp.exists() && !stamp.delete()) throw IOException("stale region stamp not removed")
        val partial = File(directory, "$DATABASE.partial")
        source.open().use { input -> write(partial) { input.copyTo(it) } }
        move(partial, database)
        val partialStamp = File(directory, "$STAMP.partial")
        write(partialStamp) { it.write(bundled.toByteArray(Charsets.UTF_8)) }
        move(partialStamp, stamp)
        return database
    }

    private fun stampOnDisk(): String? = try {
        stamp.readText(Charsets.UTF_8).trim()
    } catch (_: IOException) {
        null
    }

    private fun write(file: File, body: (FileOutputStream) -> Unit) {
        FileOutputStream(file).use { output ->
            body(output)
            output.fd.sync()
        }
    }

    private fun move(from: File, to: File) {
        Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    companion object {
        const val DATABASE = "world.regiondb"
        const val STAMP = "world.regiondb.stamp"
    }
}
