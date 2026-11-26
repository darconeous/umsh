package com.voria.umsh.features.remotemanagement

import com.voria.umsh.R
import com.voria.umsh.core.MobileFieldProblem
import com.voria.umsh.core.MobileManagementProblem
import com.voria.umsh.core.MobilePropertyState
import com.voria.umsh.core.MobileRefusal
import com.voria.umsh.core.MobileRefusalReason
import com.voria.umsh.services.mobilecore.ReasonText
import com.voria.umsh.services.radio.UlcpStatusText

/**
 * What a managed device's problems, refusals and unreadable values say
 * (iOS `ManagementText.swift`). The core sends codes; these are their only
 * words. Each `when` is exhaustive with no `else`, so a variant added to
 * the bindings fails the build here until it has words. A protocol status
 * is named in this app's words ([UlcpStatusText]), as everywhere else.
 */
object ManagementText {
    /** The status strip's sentence for [problem]. */
    fun problem(problem: MobileManagementProblem): ReasonText = when (problem) {
        MobileManagementProblem.NoAnswer -> ReasonText(R.string.reason_no_answer)
        MobileManagementProblem.Unreachable -> ReasonText(R.string.reason_unreachable)
        is MobileManagementProblem.Refused -> refusalGeneral(problem.refusal)
        MobileManagementProblem.Unreadable -> ReasonText(R.string.reason_unreadable)
        MobileManagementProblem.NoRadio -> ReasonText(R.string.manage_problem_no_radio)
        MobileManagementProblem.RadioBusy -> ReasonText(R.string.manage_problem_radio_busy)
        MobileManagementProblem.TableFull -> ReasonText(R.string.manage_problem_table_full)
        MobileManagementProblem.Unsupported -> ReasonText(R.string.manage_problem_unsupported)
        MobileManagementProblem.DfuUnsupported -> ReasonText(R.string.reason_dfu_unsupported)
        is MobileManagementProblem.DfuRefused -> ReasonText(R.string.reason_dfu_refused, listOf(UlcpStatusText.of(problem.status)))
        MobileManagementProblem.DfuUnconfirmed -> ReasonText(R.string.reason_dfu_unconfirmed)
        is MobileManagementProblem.NotAllApplied -> ReasonText(
            if (problem.saving) R.string.manage_problem_not_all_saved else R.string.manage_problem_not_all_applied,
        )
        MobileManagementProblem.NotBuilt -> ReasonText(R.string.manage_problem_not_built)
        MobileManagementProblem.NotRunning,
        MobileManagementProblem.NoOwner,
        -> ReasonText(R.string.reason_not_running)
        MobileManagementProblem.NotThisPhone -> ReasonText(R.string.reason_not_this_phone)
        MobileManagementProblem.NotFound -> ReasonText(R.string.manage_problem_not_found)
        MobileManagementProblem.InvalidRequest -> ReasonText(R.string.reason_invalid_request)
        MobileManagementProblem.SendFailed -> ReasonText(R.string.reason_send_failed)
        MobileManagementProblem.Busy -> ReasonText(R.string.reason_busy)
        MobileManagementProblem.Stopped -> ReasonText(R.string.reason_stopped)
        MobileManagementProblem.Other -> ReasonText(R.string.reason_unknown)
    }

    /** Why the device refused a value, under the row that offered it. */
    fun refusalRow(refusal: MobileRefusal): ReasonText = when (refusal.reason) {
        MobileRefusalReason.NOT_IMPLEMENTED,
        MobileRefusalReason.NO_SUCH_PROPERTY,
        -> ReasonText(R.string.manage_rejected_not_implemented)
        MobileRefusalReason.OUT_OF_RANGE -> ReasonText(R.string.manage_rejected_out_of_range)
        MobileRefusalReason.NOT_NOW -> ReasonText(R.string.manage_rejected_not_now)
        MobileRefusalReason.TOO_LARGE -> ReasonText(R.string.manage_rejected_too_large)
        MobileRefusalReason.BUSY -> ReasonText(R.string.manage_rejected_busy)
        MobileRefusalReason.NOT_PERMITTED -> ReasonText(R.string.manage_rejected_not_permitted)
        MobileRefusalReason.NO_STATUS -> ReasonText(R.string.manage_rejected_no_status)
        MobileRefusalReason.OTHER -> ReasonText(R.string.manage_rejected_other, listOf(status(refusal)))
    }

    /** Why the device refused a request, in the status strip. */
    fun refusalGeneral(refusal: MobileRefusal): ReasonText = when (refusal.reason) {
        MobileRefusalReason.NOT_IMPLEMENTED,
        MobileRefusalReason.NO_SUCH_PROPERTY,
        -> ReasonText(R.string.manage_refused_not_implemented)
        MobileRefusalReason.OUT_OF_RANGE -> ReasonText(R.string.manage_refused_out_of_range)
        MobileRefusalReason.NOT_NOW -> ReasonText(R.string.manage_refused_not_now)
        MobileRefusalReason.TOO_LARGE -> ReasonText(R.string.manage_refused_too_large)
        MobileRefusalReason.BUSY -> ReasonText(R.string.manage_refused_busy)
        MobileRefusalReason.NOT_PERMITTED -> ReasonText(R.string.manage_refused_not_permitted)
        MobileRefusalReason.NO_STATUS -> ReasonText(R.string.manage_refused_no_status)
        MobileRefusalReason.OTHER -> ReasonText(R.string.manage_refused_other, listOf(status(refusal)))
    }

    /** Why an edited value cannot be applied, under its field. */
    fun field(problem: MobileFieldProblem): ReasonText = when (problem) {
        MobileFieldProblem.OUT_OF_RANGE -> ReasonText(R.string.manage_field_out_of_range)
        MobileFieldProblem.HOST_INVALID -> ReasonText(R.string.manage_field_host_invalid)
        MobileFieldProblem.PORT_INVALID -> ReasonText(R.string.manage_field_port_invalid, listOf(1, 65_535))
        MobileFieldProblem.SERVER_KEY_INVALID -> ReasonText(R.string.manage_field_server_key_invalid)
        MobileFieldProblem.GROUP_INVALID -> ReasonText(R.string.manage_field_group_invalid)
        MobileFieldProblem.LIMIT_INVALID -> ReasonText(R.string.manage_field_limit_invalid, listOf(1, 65_535))
        MobileFieldProblem.ADDRESS_INVALID -> ReasonText(R.string.manage_field_address_invalid)
        MobileFieldProblem.PREFIX_INVALID -> ReasonText(R.string.manage_field_prefix_invalid)
        MobileFieldProblem.GATEWAY_INVALID -> ReasonText(R.string.manage_field_gateway_invalid)
        MobileFieldProblem.RESOLVER_INVALID -> ReasonText(R.string.manage_field_resolver_invalid)
    }

    /**
     * Why a read-only row shows no value (iOS `PropertyStateText`); null
     * when it has one to show.
     */
    fun propertyState(state: MobilePropertyState): ReasonText? = when (state) {
        MobilePropertyState.Present -> null
        MobilePropertyState.NotRead -> ReasonText(R.string.manage_value_not_read)
        MobilePropertyState.Empty -> ReasonText(R.string.manage_value_unavailable)
        MobilePropertyState.Invalid -> ReasonText(R.string.manage_value_invalid)
        is MobilePropertyState.Refused -> readFailed(state.refusal.status)
        MobilePropertyState.NoResponse,
        is MobilePropertyState.Failed,
        -> readFailed(null)
    }

    /** "Read failed", naming the device's status when it gave one. */
    fun readFailed(status: UInt?): ReasonText =
        if (status != null) ReasonText(R.string.manage_value_read_failed_status, listOf(UlcpStatusText.of(status))) else ReasonText(R.string.manage_value_read_failed)

    private fun status(refusal: MobileRefusal) = UlcpStatusText.of(refusal.status ?: 0u)
}
