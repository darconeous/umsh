import com.android.build.api.artifact.SingleArtifact
import groovy.json.JsonSlurper
import java.security.MessageDigest

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

/**
 * The version code: the commit count of HEAD, as `ios-archive` numbers its
 * builds, so the two apps share a number per commit and every build names the
 * commit it came from. `-Pumsh.versionCode` overrides it, for a release cut
 * from a branch whose count Play has already accepted.
 */
val buildNumber: Int = providers.gradleProperty("umsh.versionCode").orNull?.toInt()
    ?: providers.exec {
        commandLine("git", "rev-list", "--count", "HEAD")
        workingDir = rootDir
    }.standardOutput.asText.get().trim().toInt()

android {
    namespace = "com.voria.umsh"
    compileSdk = libs.versions.compileSdk.get().toInt()
    ndkVersion = libs.versions.ndk.get()

    defaultConfig {
        applicationId = "com.voria.umsh"
        minSdk = libs.versions.minSdk.get().toInt()
        targetSdk = libs.versions.targetSdk.get().toInt()
        versionCode = buildNumber
        versionName = "0.1"
        // Installs `TestUmshApplication`, so instrumented tests never touch
        // the app's own files or identity.
        testInstrumentationRunner = "com.voria.umsh.app.UmshTestRunner"
        // Only the ABIs `:core` builds the core for. JNA's AAR carries
        // `libjnidispatch.so` for several more, which would otherwise ship
        // as ABI directories with no core in them.
        ndk { abiFilters += providers.gradleProperty("umsh.androidAbis").get().split(",") }
        buildConfigField("boolean", "SMOKE_BLANK_MAP", "false")
    }

    buildTypes {
        debug {
            // en-XA and ar-XB, for layout checks under long and RTL text.
            isPseudoLocalesEnabled = true
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Local only (`-Pumsh.smokeSign`): the release smoke test's build, signed with
            // the debug key so it installs on an emulator, and drawing the map on the
            // blank style with every tile request refused. Never a distributed build.
            if (providers.gradleProperty("umsh.smokeSign").isPresent) {
                signingConfig = signingConfigs.getByName("debug")
                buildConfigField("boolean", "SMOKE_BLANK_MAP", "true")
            }
        }
    }

    // The version code follows the commit count, so installing from an older
    // checkout is a downgrade. Android allows one, keeping the app's data,
    // only for a debuggable build.
    installation {
        installOptions += "-d"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    androidResources {
        // Per-app language settings list the locales `res/` carries.
        generateLocaleConfig = true
        // The app is English only (P5-D12). Without a filter the libraries'
        // own translations ship, and a phone in another language reads
        // their sheet and dialog labels inside an English app.
        localeFilters += "en"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        // Every visible string is a resource: in XML, and in Compose code
        // through `:lint-rules`. Fatal, so `assembleRelease` (lintVital)
        // fails on one too, not only the `lint` task.
        fatal += listOf("HardcodedText", "ComposeLiteralText", "JoinedWithSeparator", "RawAlertDialog")
        // Localization and right-to-left checks, as errors with no baseline:
        // translations, when they come, must not arrive with these open.
        error += listOf(
            "MissingQuantity",
            "ImpliedQuantity",
            "UnusedQuantity",
            "StringFormatInvalid",
            "StringFormatCount",
            "StringFormatMatches",
            "MissingTranslation",
            "ExtraTranslation",
            "RtlHardcoded",
            "RtlSymmetry",
            "RtlCompat",
            "RtlEnabled",
            "DefaultLocale",
            "PluralsCandidate",
        )
    }
}

kotlin {
    jvmToolchain(17)
}

// The JVM unit tests drive the real core through JNA, from the host build
// `:core` makes, and read the parity stores and avatar goldens from the
// repository. Each is a declared input, so a changed golden or a rebuilt
// core reruns the tests rather than leaving them up to date.
val repoDir: File = rootDir.resolve("../..").canonicalFile
val hostLibraryDir: File = repoDir.resolve("target/android-mobile-core/host/release")
tasks.withType<Test>().configureEach {
    dependsOn(":core:cargoHost")
    systemProperty("jna.library.path", hostLibraryDir.path)
    systemProperty("umsh.repoDir", repoDir.path)
    inputs.file(repoDir.resolve("docs/ux/src/apps/avatar-goldens.tsv"))
        .withPropertyName("avatarGoldens")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.dir(repoDir.resolve("crates/umsh-mobile-core/src/app_core/parity"))
        .withPropertyName("parityStores")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.files(fileTree(hostLibraryDir) { include("libumsh_mobile_core.dylib", "libumsh_mobile_core.so") })
        .withPropertyName("hostCore")
        .withPathSensitivity(PathSensitivity.NAME_ONLY)
}

/**
 * Stages the board list and photos the app shows for a radio's model
 * (`BoardCatalog`): `docs/hardware/boards.json` as an asset, and each
 * board's iOS photo (the 3x PNG of its `board-*.imageset`) as a `nodpi`
 * drawable named after it. Plain copies, generated and never committed,
 * so the two apps and the spec read the same list.
 */
abstract class StageBoards : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val boardsJson: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val imageSets: ConfigurableFileCollection

    @get:OutputDirectory abstract val assets: DirectoryProperty

    @get:OutputDirectory abstract val res: DirectoryProperty

    @TaskAction
    fun stage() {
        val assetsDir = assets.get().asFile.apply { deleteRecursively(); mkdirs() }
        val resDir = res.get().asFile.apply { deleteRecursively() }
        val source = boardsJson.get().asFile
        source.copyTo(assetsDir.resolve("boards.json"))
        val drawables = resDir.resolve("drawable-nodpi").apply { mkdirs() }
        val sets = imageSets.files.associateBy { it.name.removeSuffix(".imageset") }

        @Suppress("UNCHECKED_CAST")
        val boards = (JsonSlurper().parse(source) as Map<String, Any>)["boards"] as List<Map<String, Any>>
        for (board in boards) {
            val photo = board["photo"] as String
            val set = sets[photo] ?: throw GradleException("boards.json names $photo, which has no imageset")
            @Suppress("UNCHECKED_CAST")
            val images = (JsonSlurper().parse(set.resolve("Contents.json")) as Map<String, Any>)["images"]
                as List<Map<String, Any>>
            val file = images.firstOrNull { it["scale"] == "3x" }?.get("filename") as String?
                ?: throw GradleException("$photo has no 3x image")
            set.resolve(file).copyTo(drawables.resolve(photo.replace('-', '_') + ".png"))
        }
        // Looked up by name, so the resource shrinker is told to keep them.
        resDir.resolve("raw").apply { mkdirs() }.resolve("keep_boards.xml").writeText(
            """<?xml version="1.0" encoding="utf-8"?>
            |<resources xmlns:tools="http://schemas.android.com/tools" tools:keep="@drawable/board_*" />
            |""".trimMargin(),
        )
    }
}

/**
 * Stages the host platforms Nearby names and draws (`PlatformCatalog`):
 * `docs/hardware/platforms.json` as an asset. A plain copy, generated and
 * never committed, so the two apps read the same list.
 */
abstract class StagePlatforms : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val platformsJson: RegularFileProperty

    @get:OutputDirectory abstract val assets: DirectoryProperty

    @TaskAction
    fun stage() {
        val assetsDir = assets.get().asFile.apply { deleteRecursively(); mkdirs() }
        platformsJson.get().asFile.copyTo(assetsDir.resolve("platforms.json"))
    }
}

/**
 * Stages the region database `RegionService` opens: the world database
 * `make regions-build` writes, as an asset, with a content stamp beside it
 * (its SHA-256) that decides when an installed copy is replaced. A tree
 * with no world database falls back to the committed Bay Area fixture,
 * with a warning, unless [requireWorld]: a release build refuses, as
 * `ios-archive` does, since one carrying the fixture would answer almost
 * everywhere with nothing. Generated and never committed.
 */
abstract class StageRegionDb : DefaultTask() {
    /** `regions/dist/world.regiondb`, which may not exist; none at all stages the fixture without a warning. */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val world: ConfigurableFileCollection

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val fixture: RegularFileProperty

    @get:Input abstract val requireWorld: Property<Boolean>

    @get:OutputDirectory abstract val assets: DirectoryProperty

    @TaskAction
    fun stage() {
        val regionsDir = assets.get().asFile.apply { deleteRecursively() }.resolve("regions").apply { mkdirs() }
        val source = world.files.firstOrNull { it.isFile } ?: if (requireWorld.get()) {
            throw GradleException(
                "no regions/dist/world.regiondb—a release build must carry the real world database, " +
                    "not the test fixture. Run: make regions-build",
            )
        } else {
            if (!world.isEmpty) {
                logger.warn(
                    "warning: no regions/dist/world.regiondb; bundled the Bay Area test fixture instead. " +
                        "Build the real database with: make regions-build",
                )
            }
            fixture.get().asFile
        }
        val database = regionsDir.resolve("world.regiondb")
        source.copyTo(database)
        val digest = MessageDigest.getInstance("SHA-256")
        database.inputStream().use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        regionsDir.resolve("world.regiondb.stamp")
            .writeText(digest.digest().joinToString("") { "%02x".format(it) } + "\n")
    }
}

/**
 * Holds the release build's permissions to a committed list
 * (`release-permissions.txt`): the merged manifest, libraries' included,
 * so a dependency that adds one fails the build rather than reaching a
 * phone unnoticed. CI runs it with the unit tests.
 */
abstract class CheckPermissions : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val manifest: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val golden: RegularFileProperty

    @get:OutputFile abstract val checked: RegularFileProperty

    @TaskAction
    fun check() {
        val declared = Regex("""<uses-permission(?:-sdk-23)?\b[^>]*?android:name="([^"]+)"""")
            .findAll(manifest.get().asFile.readText()).map { it.groupValues[1] }.toSortedSet()
        val expected = golden.get().asFile.readLines().map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }.toSortedSet()
        if (declared != expected) {
            throw GradleException(
                "the release build's permissions changed.\n" +
                    "  added:   ${declared - expected}\n" +
                    "  removed: ${expected - declared}\n" +
                    "If that is intended, update ${golden.get().asFile.name}.",
            )
        }
        checked.get().asFile.writeText(declared.joinToString("\n", postfix = "\n"))
    }
}

androidComponents {
    onVariants(selector().withBuildType("release")) { variant ->
        tasks.register<CheckPermissions>("checkReleasePermissions") {
            manifest.set(variant.artifacts.get(SingleArtifact.MERGED_MANIFEST))
            golden.set(layout.projectDirectory.file("release-permissions.txt"))
            checked.set(layout.buildDirectory.file("permissions/release.txt"))
        }
    }
    onVariants { variant ->
        val suffix = variant.name.replaceFirstChar { it.uppercase() }
        val boards = tasks.register<StageBoards>("stage${suffix}Boards") {
            boardsJson.set(repoDir.resolve("docs/hardware/boards.json"))
            imageSets.from(
                fileTree(repoDir.resolve("apps/ios/UMSH/Assets.xcassets")) { include("board-*.imageset/**") }
                    .files.map { it.parentFile }.distinct(),
            )
        }
        variant.sources.assets?.addGeneratedSourceDirectory(boards, StageBoards::assets)
        variant.sources.res?.addGeneratedSourceDirectory(boards, StageBoards::res)
        val platforms = tasks.register<StagePlatforms>("stage${suffix}Platforms") {
            platformsJson.set(repoDir.resolve("docs/hardware/platforms.json"))
        }
        variant.sources.assets?.addGeneratedSourceDirectory(platforms, StagePlatforms::assets)
        val regionDb = tasks.register<StageRegionDb>("stage${suffix}RegionDb") {
            world.from(repoDir.resolve("regions/dist/world.regiondb"))
            fixture.set(repoDir.resolve("regions/tests/fixture/fixture.regiondb"))
            requireWorld.set(variant.buildType == "release")
        }
        variant.sources.assets?.addGeneratedSourceDirectory(regionDb, StageRegionDb::assets)
        // Connected tests open the fixture from their own assets, whatever the app carries.
        variant.androidTest?.let { androidTest ->
            val fixtureDb = tasks.register<StageRegionDb>("stage${suffix}AndroidTestRegionDb") {
                fixture.set(repoDir.resolve("regions/tests/fixture/fixture.regiondb"))
                requireWorld.set(false)
            }
            androidTest.sources.assets?.addGeneratedSourceDirectory(fixtureDb, StageRegionDb::assets)
        }
    }
}

dependencies {
    implementation(project(":core"))
    lintChecks(project(":lint-rules"))

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material3.adaptive)
    implementation(libs.androidx.compose.material3.adaptive.navigation.suite)
    implementation(libs.androidx.compose.material3.adaptive.navigation3)
    implementation(libs.androidx.core)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.process)
    implementation(libs.androidx.lifecycle.viewmodel.navigation3)
    implementation(libs.androidx.navigation3.runtime)
    implementation(libs.androidx.navigation3.ui)
    implementation(libs.kotlinx.serialization.core)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.emojipicker) {
        // Only for its `ListenableFuture` recents provider, which the app
        // does not use; Guava's own copy of the interface would clash with
        // the `listenablefuture` CameraX brings.
        exclude(group = "com.google.guava")
        exclude(group = "org.jetbrains.kotlinx", module = "kotlinx-coroutines-guava")
    }
    implementation(libs.zxing.core)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.compose)
    implementation(libs.maplibre)
    implementation(libs.okhttp)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    // The JAR carries the host's `libjnidispatch`.
    testImplementation(libs.jna)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.kotlinx.coroutines.test)
    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.uiautomator)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4.accessibility)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    components {
        withModule<GuavaKeepsListenableFuture>("com.google.guava:guava")
        withModule<TestCoreTakesAppConcurrentFutures>("androidx.test:core")
    }
}

/*
 * Two rules for the test APK's classpath, which must resolve as the app's
 * does (AGP holds every shared module at the app's version, strictly). Neither
 * module is in the app's own graph, so the app is unchanged.
 */

/**
 * Guava (which only the accessibility checks bring, to the test APK) asks for
 * the empty `listenablefuture` 9999.0, which stands in for its own copy of
 * `ListenableFuture`. The test classpath must resolve as the app's does, and
 * the app holds `listenablefuture` 1.0 strictly, so the request cannot be met
 * and the whole test classpath fails. Both copies are the same interface, so
 * Guava's request is dropped and the app's 1.0 stays.
 */
abstract class GuavaKeepsListenableFuture : ComponentMetadataRule {
    override fun execute(context: ComponentMetadataContext) {
        context.details.allVariants {
            withDependencies { removeAll { it.group == "com.google.guava" && it.name == "listenablefuture" } }
        }
    }
}

/**
 * `androidx.test:core` 1.7.0 asks for `concurrent-futures(-ktx)` 1.2.0, newer
 * than the app's 1.1.0 (CameraX's). The app's copy is the one the test process
 * loads, and resolution held the request to it until the accessibility checks
 * joined the graph; with them it fails ("multiple version constraints"). The
 * request is dropped so the app's version is the only one.
 */
abstract class TestCoreTakesAppConcurrentFutures : ComponentMetadataRule {
    override fun execute(context: ComponentMetadataContext) {
        context.details.allVariants { withDependencies { removeAll { it.group == "androidx.concurrent" } } }
    }
}
