package com.voria.umsh.features.remotemanagement

import com.voria.umsh.app.StagedHost
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.UlcpManageCategory
import java.util.concurrent.Executors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Apply and go back is the category's ViewModel's to finish: the page
 * leaves on [ManageCategoryViewModel.leaving], which outlives the page's
 * composition (a rotation while the apply is outstanding).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ManageCategoryViewModelTest {
    @get:Rule val temp = TemporaryFolder()

    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private lateinit var staged: StagedHost

    @Before
    fun setUp() = Dispatchers.setMain(main)

    @After
    fun tearDown() {
        runBlocking { staged.close() }
        Dispatchers.resetMain()
        main.close()
    }

    @Test
    fun applyAndGoBackLeavesOnceTheApplyLands() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val tallac = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
        val viewModel = withContext(main) { ManageCategoryViewModel(runtime, ManageTarget.Peer(tallac), UlcpManageCategory.GNSS) }
        withTimeout(BUDGET_MS) { viewModel.state.first { it is ManagedPageViewModel.Opening.Open } }

        // A plain Apply never leaves.
        withContext(main) { viewModel.apply() }.await()
        delay(SETTLE_MS)
        assertFalse(viewModel.leaving.value)

        // Apply and go back: set once the apply lands, whoever is composed then.
        withContext(main) { viewModel.apply(leaveAfter = true) }.await()
        withTimeout(BUDGET_MS) { viewModel.leaving.first { it } }
        withContext(main) { viewModel.left() }
        assertFalse(viewModel.leaving.value)
        assertTrue(runtime.openManagementLeases.value == 1)
    }

    private companion object {
        const val BUDGET_MS = 30_000L
        const val SETTLE_MS = 300L
    }
}
