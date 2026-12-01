package com.voria.umsh.features.groups

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.services.mobilecore.AppLog
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** The groups Settings › Groups lists, and the ones Join group suggests. */
object GroupLists {
    /** Every group this phone has joined, in the core's order; the radio's own are never here. */
    fun joined(groups: List<GroupSummary>): List<GroupSummary> = groups.filter { it.joinedPhone }

    /** Built-in groups this phone left, offered again only in Join group (`groups.svg` 5). */
    fun suggested(groups: List<GroupSummary>): List<GroupSummary> =
        groups.filter { it.kind == GroupKind.Builtin && !it.joinedPhone }

    /** Joined groups with no conversation yet, for New group chat (`new-group-chat.svg`). */
    fun withoutConversation(groups: List<GroupSummary>): List<GroupSummary> =
        groups.filter { it.joinedPhone && it.conversationAddress == null }
}

/**
 * Settings › Groups (`groups.svg` 1–3): the joined groups, and
 * leaving one from its row. A group's page closing once it is left is
 * the shell's.
 */
class GroupsViewModel(private val runtime: AppRuntime) : ViewModel() {
    /** Null until the store is first read: an unread list never claims to be empty. */
    val groups: StateFlow<List<GroupSummary>?> = runtime.appState
        .map { state -> state?.groups?.let(GroupLists::joined) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), runtime.appState.value?.groups?.let(GroupLists::joined))

    private val _failure = MutableStateFlow<Throwable?>(null)

    /** Why a leave failed, for its dialog. */
    val failure: StateFlow<Throwable?> = _failure.asStateFlow()

    fun leave(id: String) {
        val leaving = runtime.leaveGroup(id)
        viewModelScope.launch {
            try {
                leaving.await()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                AppLog.w(TAG, "group not left: ${error.javaClass.simpleName}")
                _failure.value = error
            }
        }
    }

    fun dismissFailure() {
        _failure.value = null
    }

    private companion object {
        const val TAG = "umsh.groups"
        const val STOP_TIMEOUT_MS = 5_000L
    }
}
