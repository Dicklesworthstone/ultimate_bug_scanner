"""Independent native Kotlin semantic oracle for mj1j.13 / mj1j.14.

The cases pin actual null assertions, cancellation handlers, blocking calls and
job acquisitions. Safe examples preserve Kotlin's value and ownership semantics;
they do not excuse a finding merely because an API or variable has a safe name.
Run UBS_KOTLIN_NATIVE_E2E=1 to include real module/meta-runner JSON/SARIF probes.
Artifacts, including source identities and complete subprocess logs, are retained.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
HELPERS = ROOT / "modules/helpers"
sys.path.insert(0, str(HELPERS))
from ubs_core import kotlin_scan

CANCELLATION = "kotlin.coroutine.swallowed-cancellation"
BLOCKING = "kotlin.coroutine.blocking-call"
JOB = "kotlin.coroutine.unowned-job"
NEGATIVE = "kotlin.narrowing.negative_guard"
POSITIVE = "kotlin.narrowing.positive_guard"
SAFECALL = "kotlin.narrowing.safecall_guard"
CAST = "kotlin.narrowing.smart_cast"
ELVIS = "kotlin.narrowing.elvis_force"
NULLABLE = "kotlin.narrowing.nullable_value"
PREFIXES = ("kotlin.coroutine.", "kotlin.narrowing.")


@dataclass(frozen=True)
class Case:
    name: str
    code: str
    rule: str = ""

    @property
    def source(self):
        return textwrap.dedent(self.code).strip("\n") + "\n"

    @property
    def expected(self):
        # The marker selects the independently identified operation, not text
        # discovered by the analyzer. Cases with no marker must remain clean.
        return sorted((self.rule, number) for number, line in enumerate(self.source.splitlines(), 1)
                      if "// expect-finding" in line)


NULL_CASES = (
    Case("null_guard_fallthrough", '''
        fun f(value: String?) {
            if (value == null) { println("missing") }
            println(value!!.length) // expect-finding
        }''', NEGATIVE),
    Case("null_guard_return", '''
        fun f(value: String?) {
            if (value == null) { return }
            println(value!!.length)
        }'''),
    Case("null_guard_conditional_return", '''
        fun f(value: String?, stop: Boolean) {
            if (value == null) { if (stop) return }
            println(value!!.length) // expect-finding
        }''', NEGATIVE),
    Case("null_guard_nested_function_return_is_not_exit", '''
        fun f(value: String?) {
            if (value == null) { fun stop() { return }; println("missing") }
            println(value!!.length) // expect-finding
        }''', NEGATIVE),
    Case("null_guard_branch_assigns_nonnull_fallback", '''
        fun f(input: String?) {
            var value = input
            if (value == null) { value = "fallback" }
            println(value!!.length)
        }'''),
    Case("null_guard_branch_rethrows_on_all_paths", '''
        fun f(value: String?, stop: Boolean) {
            if (value == null) {
                if (stop) return else throw IllegalArgumentException("missing")
            }
            println(value!!.length)
        }'''),
    Case("positive_guard_returns_nonnull_branch", '''
        fun f(value: String?) {
            if (value != null) { return }
            println(value!!.length) // expect-finding
        }''', POSITIVE),
    Case("positive_guard_dominates_assertion", '''
        fun f(value: String?) {
            if (value != null) { println(value!!.length) }
        }'''),
    Case("positive_guard_alternate_returns", '''
        fun f(value: String?) {
            if (value != null) { println("present") } else { return }
            println(value!!.length)
        }'''),
    Case("safe_call_false_branch_can_be_null", '''
        fun f(value: String?) {
            if (value?.isEmpty() == true) { return }
            println(value!!.length) // expect-finding
        }''', SAFECALL),
    Case("safe_call_true_branch_proves_receiver", '''
        fun f(value: String?) {
            if (value?.isEmpty() == true) { println(value!!.length) }
        }'''),
    Case("safe_cast_nullable_result", '''
        fun f(raw: Any?) {
            val value = raw as? String
            println(value!!.length) // expect-finding
        }''', CAST),
    Case("safe_cast_elvis_return", '''
        fun f(raw: Any?) {
            val value = raw as? String ?: return
            println(value!!.length)
        }'''),
    Case("safe_cast_elvis_literal", '''
        fun f(raw: Any?) {
            val value = raw as? String ?: "fallback"
            println(value!!.length)
        }'''),
    Case("elvis_return_proves_nonnull", '''
        fun f(raw: String?) {
            val value = raw ?: return
            println(value!!.length)
        }'''),
    Case("elvis_literal_proves_nonnull", '''
        fun f(raw: String?) {
            val value = raw ?: "fallback"
            println(value!!.length)
        }'''),
    Case("elvis_unit_is_nonnull", '''
        fun f(raw: String?) {
            val value = raw ?: println("missing")
            println(value!!.hashCode())
        }'''),
    Case("elvis_nullable_alternative", '''
        fun f(raw: String?, backup: String?) {
            val value = raw ?: backup
            println(value!!.length) // expect-finding
        }''', ELVIS),
    Case("guard_in_different_function_does_not_bind", '''
        fun inspect(value: String?) {
            if (value == null) { println("missing") }
        }
        fun display(value: String) {
            println(value!!.length)
        }'''),
    Case("cast_in_different_function_does_not_bind", '''
        fun inspect(raw: Any?) { val value = raw as? String }
        fun display(value: String) { println(value!!.length) }
        '''),
    Case("nested_scope_shadowing_is_independent", '''
        fun f(value: String?) {
            if (value == null) {
                val value = "fallback"
                println(value!!.length)
            }
        }'''),
    Case("lexical_null_decoys", '''
        fun f() {
            val example = "if (value == null) { log() }; println(value!!.length)"
            // val value = raw as? String; println(value!!.length)
            /* if (value == null) { log() }; println(value!!.length) */
            println(example)
        }'''),
    Case("string_interpolation_executes_null_assertion", '''
        fun f(value: String?) {
            if (value == null) { println("missing") }
            println("length = ${value!!.length}") // expect-finding
        }''', NEGATIVE),
    Case("raw_string_interpolation_executes_null_assertion", '''
        fun f(value: String?) {
            if (value == null) { println("missing") }
            println("""length = ${value!!.length}""") // expect-finding
        }''', NEGATIVE),
    Case("interpolated_nested_quotes_are_expressions", '''
        fun f(raw: Any?) {
            val value = raw as? MutableMap<String, String>
            println("level = ${value!!.getValue("level")}") // expect-finding
        }''', CAST),
    Case("explicit_null_literal_origin", '''
        fun f() {
            val value: String? = null
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("nonnull_literal_with_nullable_annotation", '''
        fun f() {
            val value: String? = "fixed"
            println(value!!.length)
        }'''),
    Case("try_mutation_reaches_exception_handler", '''
        fun f() {
            var value: String? = "fixed"
            try { value = null; throw IllegalArgumentException("stop") }
            catch (problem: Exception) {
                println(value!!.length) // expect-finding
            }
        }''', NULLABLE),
    Case("catch_parameter_shadows_nullable_binding", '''
        fun f() {
            val value: String? = null
            try { throw IllegalArgumentException("stop") }
            catch (value: Exception) { println(value!!.message) }
        }'''),
    Case("short_circuit_nonnull_branch_protects_assertion", '''
        fun f(value: String?) {
            println(value != null && value!! == "")
        }'''),
    Case("short_circuit_null_branch_exposes_assertion", '''
        fun f(value: String?) {
            println(value == null && value!! == "") // expect-finding
        }''', NEGATIVE),
)

IF_EXPRESSION_CASES = (
    Case("if_expression_null_guard", '''
        fun pick(flag: Boolean, a: String?, b: String?): Int {
            val value = if (flag) a else b
            if (value == null) return 0
            return value!!.length
        }'''),
    Case("if_expression_nullable_join", '''
        fun pick(flag: Boolean, value: String): Int {
            val result = if (flag) value else null
            return result!!.length // expect-finding
        }''', NULLABLE),
    Case("if_expression_dangling_else", '''
        fun pick(first: Boolean, second: Boolean, value: String): Int {
            val result = if (first) if (second) value else null else value
            return result!!.length // expect-finding
        }''', NULLABLE),
    Case("if_expression_multiline_else", '''
        fun pick(flag: Boolean, a: String?, b: String?): Int {
            val value = if (flag)
                a
            else
                b
            if (value == null) return 0
            return value!!.length
        }'''),
    Case("if_expression_empty_else_keeps_null_branch", '''
        fun pick(flag: Boolean): Int {
            val value = if (flag) null else {}
            return value!!.hashCode() // expect-finding
        }''', NULLABLE),
    Case("if_expression_empty_then_is_unit", '''
        fun pick(flag: Boolean): Int {
            val value = if (flag) {} else null
            if (value == null) return 0
            return value!!.hashCode()
        }'''),
    Case("if_expression_identifier_ending_else", '''
        fun pick(flag: Boolean, name_else: String): Int {
            val value = if (flag) name_else else "safe"
            return value!!.length
        }'''),
    Case("if_expression_function_body_keeps_else", '''
        fun pick(flag: Boolean): Int = if (flag) 0 else run {
            val value: String? = null
            value!!.length // expect-finding
        }
        ''', NULLABLE),
    Case("if_expression_inside_outer_branch", '''
        fun pick(first: Boolean, second: Boolean, input: String?): Int {
            var value: String? = "safe"
            if (first) value = if (second) input else "safe" else value = null
            if (value == null) return 0
            return value!!.length
        }'''),
    Case("assigned_if_guarded_result", '''
        fun pick(flag: Boolean, a: String?, b: String?): Int {
            val value = if (flag) a else b
            if (value == null) return 0
            return value!!.length
        }'''),
    Case("assigned_if_without_null_assertions", '''
        fun pick(flag: Boolean, a: String?, b: String?): String? {
            val value = if (flag) a else b
            return value
        }'''),
    Case("assigned_if_null_branch", '''
        fun f(flag: Boolean) {
            val value = if (flag) "ready" else null
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_nonnull_branches", '''
        fun f(flag: Boolean) {
            val value = if (flag) "ready" else "fallback"
            println(value!!.length)
        }'''),
    Case("assigned_if_multiline_branches", '''
        fun f(flag: Boolean) {
            val value = if (flag)
                "ready"
            else
                null
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_nested_then_branch", '''
        fun f(first: Boolean, second: Boolean) {
            val value = if (first) if (second) "ready" else null else "fallback"
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_nested_else_branch", '''
        fun f(first: Boolean, second: Boolean) {
            val value = if (first) "ready" else if (second) null else "fallback"
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_nested_multiline_branches", '''
        fun f(first: Boolean, second: Boolean) {
            val value = if (first)
                if (second)
                    "ready"
                else
                    null
            else
                "fallback"
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_block_results", '''
        fun f(flag: Boolean) {
            val value = if (flag) {
                println("ready")
                "ready"
            } else {
                println("missing")
                null
            }
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_condition_refines_result", '''
        fun f(input: String?) {
            val value = if (input == null) "fallback" else input
            println(value!!.length)
        }'''),
    Case("assigned_if_branch_return_is_abrupt", '''
        fun f(input: String?) {
            val value = if (input == null) return else input
            println(value!!.length)
        }'''),
    Case("assigned_if_preserves_outer_else", '''
        fun f(first: Boolean, second: Boolean) {
            var value: String? = null
            if (first) value = if (second) "ready" else "fallback"
            else return
            println(value!!.length)
        }'''),
    Case("assigned_if_preserves_unsafe_outer_else", '''
        fun f(first: Boolean, second: Boolean) {
            var value: String? = "initial"
            if (first) value = if (second) "ready" else "fallback" else value = null
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_keyword_suffix_identifiers", '''
        fun _if(): String = "ready"
        fun f(flag: Boolean, _else: String) {
            val value = if (flag) _if() else _else
            println(value!!.length)
        }'''),
    Case("assigned_if_else_elvis_keeps_null_then_branch", '''
        fun f(flag: Boolean, input: String?) {
            val value = if (flag) null else input ?: "fallback"
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_else_elvis_return", '''
        fun f(flag: Boolean, input: String?) {
            val value = if (flag) "ready" else input ?: return
            println(value!!.length)
        }'''),
    Case("parenthesized_if_elvis_guards_both_branches", '''
        fun f(flag: Boolean, input: String?) {
            val value = (if (flag) null else input) ?: "fallback"
            println(value!!.length)
        }'''),
    Case("elvis_rhs_if_keeps_nullable_alternative", '''
        fun f(flag: Boolean, input: String?) {
            val value = input ?: if (flag) null else "fallback"
            println(value!!.length) // expect-finding
        }''', ELVIS),
    Case("assigned_if_else_boolean_keeps_null_then_branch", '''
        fun f(flag: Boolean, ready: Boolean) {
            val value = if (flag) null else ready && true
            println(value!!.hashCode()) // expect-finding
        }''', NULLABLE),
    Case("assigned_if_nested_condition_keeps_nullable_then_branch", '''
        fun f(flag: Boolean) {
            val value: String? = null
            val result = if (if (flag) true else true && value != null) value!!.length else 0 // expect-finding
            println(result)
        }''', NULLABLE),
    Case("assigned_if_nested_condition_refines_selected_branch", '''
        fun f(flag: Boolean, value: String?) {
            val result = if (if (flag) value != null else false) value!!.length else 0
            println(result)
        }'''),
    Case("assigned_if_nested_condition_block_effects", '''
        fun f(flag: Boolean) {
            var value: String? = "initial"
            val result = if (if (flag) { value = null; true } else false) value!!.length else 0 // expect-finding
            println(result)
        }''', NULLABLE),
    Case("assigned_if_increment_branches", '''
        fun f(flag: Boolean) {
            var counter = 0
            val value = if (flag)
                counter++
            else
                counter--
            println(value)
        }'''),
    Case("increment_does_not_consume_following_null_binding", '''
        fun f() {
            var counter = 0
            counter++
            counter--
            val value: String? = null
            println(value!!.length) // expect-finding
        }''', NULLABLE),
    Case("expression_body_if_before_selected_function", '''
        fun pick(flag: Boolean, first: String?, second: String?) = if (flag) first else second
        fun f() {
            val value = "ready"
            println(value!!.length)
        }'''),
    Case("expression_body_if_keeps_else_parameter_scope", '''
        fun length(value: String?) =
            if (value != null) value.length
            else value!!.length // expect-finding
        ''', POSITIVE),
    Case("nested_expression_body_if_declarations", '''
        fun length(value: String?) = if (value != null) {
            fun inspect(item: String?) = if (item != null) item.length else item!!.length // expect-finding
            value.length
        } else 0
        ''', POSITIVE),
)

COROUTINE_CASES = (
    Case("cancellation_explicit_swallowed", '''
        import kotlinx.coroutines.CancellationException
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (cancelled: CancellationException) { println(cancelled.message) } // expect-finding
        }''', CANCELLATION),
    Case("cancellation_import_alias_swallowed", '''
        import kotlinx.coroutines.CancellationException as StopSignal
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (cancelled: StopSignal) { println(cancelled.message) } // expect-finding
        }''', CANCELLATION),
    Case("cancellation_rethrown", '''
        import kotlinx.coroutines.CancellationException
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (cancelled: CancellationException) { throw cancelled }
        }'''),
    Case("cancellation_alias_rethrown", '''
        import kotlinx.coroutines.CancellationException
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (cancelled: CancellationException) { val original = cancelled; throw original }
        }'''),
    Case("cancellation_only_one_path_rethrows", '''
        import kotlinx.coroutines.CancellationException
        import kotlinx.coroutines.delay
        suspend fun poll(stop: Boolean) {
            try { delay(1) }
            catch (cancelled: CancellationException) { if (stop) throw cancelled } // expect-finding
        }''', CANCELLATION),
    Case("cancellation_both_branches_rethrow", '''
        import kotlinx.coroutines.CancellationException
        import kotlinx.coroutines.delay
        suspend fun poll(stop: Boolean) {
            try { delay(1) }
            catch (cancelled: CancellationException) { if (stop) throw cancelled else throw cancelled }
        }'''),
    Case("cancellation_nested_function_throw_is_not_rethrow", '''
        import kotlinx.coroutines.CancellationException
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (cancelled: CancellationException) { // expect-finding
                fun rethrowLater(): Nothing { throw cancelled }
                println("continued")
            }
        }''', CANCELLATION),
    Case("cancellation_replaced_with_unrelated_exception", '''
        import kotlinx.coroutines.CancellationException
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (cancelled: CancellationException) { throw IllegalStateException("failed") } // expect-finding
        }''', CANCELLATION),
    Case("cancellation_unrelated_class", '''
        class CancellationException : Exception()
        suspend fun poll() {
            try { throw CancellationException() }
            catch (cancelled: CancellationException) { println(cancelled.message) }
        }'''),
    Case("cancellation_ordinary_sync_handler", '''
        import kotlinx.coroutines.CancellationException
        fun convert() {
            try { throw CancellationException("cancelled") }
            catch (cancelled: CancellationException) { println(cancelled.message) }
        }'''),
    Case("cancellation_generic_catch_is_not_blanket_alert", '''
        suspend fun convert() {
            try { Integer.parseInt("123") }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("blocking_sleep_in_suspend", '''
        suspend fun poll() {
            Thread.sleep(25) // expect-finding
        }''', BLOCKING),
    Case("blocking_sleep_fully_qualified", '''
        suspend fun poll() {
            java.lang.Thread.sleep(25) // expect-finding
        }''', BLOCKING),
    Case("blocking_sleep_in_structured_launch", '''
        import kotlinx.coroutines.coroutineScope
        import kotlinx.coroutines.launch
        suspend fun poll() = coroutineScope {
            launch {
                Thread.sleep(25) // expect-finding
            }
        }''', BLOCKING),
    Case("blocking_sleep_on_io_dispatcher", '''
        import kotlinx.coroutines.Dispatchers
        import kotlinx.coroutines.withContext
        suspend fun poll() {
            withContext(Dispatchers.IO) { Thread.sleep(25) }
        }'''),
    Case("blocking_sleep_io_import_alias", '''
        import kotlinx.coroutines.Dispatchers as WorkerDispatchers
        import kotlinx.coroutines.withContext as switchContext
        suspend fun poll() {
            switchContext(WorkerDispatchers.IO) { Thread.sleep(25) }
        }'''),
    Case("blocking_sleep_default_dispatcher", '''
        import kotlinx.coroutines.Dispatchers
        import kotlinx.coroutines.withContext
        suspend fun poll() {
            withContext(Dispatchers.Default) { Thread.sleep(25) } // expect-finding
        }''', BLOCKING),
    Case("blocking_sleep_sync_function", '''
        fun poll() { Thread.sleep(25) }
        '''),
    Case("blocking_sleep_shadowed_thread", '''
        object Thread { fun sleep(value: Int) { println(value) } }
        suspend fun poll() { Thread.sleep(25) }
        '''),
    Case("blocking_sleep_shadowed_parameter", '''
        class Worker { fun sleep(value: Int) { println(value) } }
        suspend fun poll(Thread: Worker) { Thread.sleep(25) }
        '''),
    Case("job_global_launch_discarded", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            GlobalScope.launch { println("work") } // expect-finding
        }''', JOB),
    Case("job_global_launch_assigned_but_unobserved", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            val job = GlobalScope.launch { println("work") } // expect-finding
            println("started")
        }''', JOB),
    Case("job_global_launch_to_string_does_not_observe", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            GlobalScope.launch { println("work") }.toString() // expect-finding
        }''', JOB),
    Case("job_println_does_not_take_ownership", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            val job = GlobalScope.launch { println("work") } // expect-finding
            println(job)
        }''', JOB),
    Case("job_direct_println_argument_is_not_transferred", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            println(GlobalScope.launch { println("work") }) // expect-finding
        }''', JOB),
    Case("job_builtin_null_checks_do_not_take_ownership", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            val checked = GlobalScope.launch { println("work") } // expect-finding
            checkNotNull(checked)
            val required = GlobalScope.launch { println("work") } // expect-finding
            requireNotNull(required)
        }''', JOB),
    Case("job_explicit_handoff_transfers_ownership", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.Job
        import kotlinx.coroutines.launch
        private var owned: Job? = null
        fun handoff(job: Job) { owned = job }
        fun start() {
            val job = GlobalScope.launch { println("work") }
            handoff(job)
        }'''),
    Case("job_local_println_owner_shadows_builtin", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.Job
        import kotlinx.coroutines.launch
        private var owned: Job? = null
        fun println(job: Job) { owned = job }
        fun start() {
            val job = GlobalScope.launch { }
            println(job)
        }'''),
    Case("job_parenthesized_alias_discarded", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            val job = GlobalScope.launch { println("work") } // expect-finding
            val alias = (job)
            println("started")
        }''', JOB),
    Case("job_parenthesized_alias_joined", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        suspend fun start() {
            val job = GlobalScope.launch { println("work") }
            val alias = (job)
            alias.join()
        }'''),
    Case("job_null_check_alias_discarded", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() {
            val job = GlobalScope.launch { println("work") } // expect-finding
            val checked = checkNotNull(job)
            println("started")
        }''', JOB),
    Case("job_null_check_alias_joined", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        suspend fun start() {
            val job = GlobalScope.launch { println("work") }
            val checked = requireNotNull(job)
            checked.join()
        }'''),
    Case("job_null_check_result_returned", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.Job
        import kotlinx.coroutines.launch
        fun start(): Job {
            val job = GlobalScope.launch { println("work") }
            return checkNotNull(job)
        }'''),
    Case("job_null_check_result_stored_with_owner", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.Job
        import kotlinx.coroutines.launch
        object Owner { var job: Job? = null }
        fun start() {
            val job = GlobalScope.launch { println("work") }
            Owner.job = requireNotNull(job)
        }'''),
    Case("job_global_launch_returned", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.Job
        import kotlinx.coroutines.launch
        fun start(): Job { return GlobalScope.launch { println("work") } }
        '''),
    Case("job_global_launch_expression_return", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        fun start() = GlobalScope.launch { println("work") }
        '''),
    Case("job_global_launch_joined", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        suspend fun start() {
            val job = GlobalScope.launch { println("work") }
            job.join()
        }'''),
    Case("job_global_launch_alias_joined", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        suspend fun start() {
            val job = GlobalScope.launch { println("work") }
            val owned = job
            owned.join()
        }'''),
    Case("job_global_launch_cancelled_and_joined", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.cancelAndJoin
        import kotlinx.coroutines.launch
        suspend fun start() {
            val job = GlobalScope.launch { println("work") }
            job.cancelAndJoin()
        }'''),
    Case("job_other_handle_join_does_not_discharge", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.Job
        import kotlinx.coroutines.launch
        suspend fun start(other: Job) {
            val job = GlobalScope.launch { println("work") } // expect-finding
            other.join()
        }''', JOB),
    Case("job_join_on_only_one_path", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        suspend fun start(wait: Boolean) {
            val job = GlobalScope.launch { println("work") } // expect-finding
            if (wait) { job.join() }
        }''', JOB),
    Case("job_join_on_both_paths", '''
        import kotlinx.coroutines.GlobalScope
        import kotlinx.coroutines.launch
        suspend fun start(wait: Boolean) {
            val job = GlobalScope.launch { println("work") }
            if (wait) { job.join() } else { job.cancel(); job.join() }
        }'''),
    Case("job_selected_parent_scope_owns_launch", '''
        import kotlinx.coroutines.CoroutineScope
        import kotlinx.coroutines.launch
        fun start(scope: CoroutineScope) { scope.launch { println("work") } }
        '''),
    Case("job_structured_scope_owns_launch", '''
        import kotlinx.coroutines.coroutineScope
        import kotlinx.coroutines.launch
        suspend fun start() = coroutineScope { launch { println("work") } }
        '''),
    Case("job_shadowed_globalscope", '''
        object GlobalScope { fun launch(block: () -> Unit) { block() } }
        fun start() { GlobalScope.launch { println("work") } }
        '''),
    Case("coroutine_lexical_decoys", '''
        val example = "suspend fun f() { Thread.sleep(1) }"
        // import kotlinx.coroutines.GlobalScope
        // GlobalScope.launch { Thread.sleep(1) }
        /* suspend fun f() { catch (e: CancellationException) { println(e) } } */
        '''),
)
BUILDER_CASES = (
    Case("job_aliased_global_scope", '''
        import kotlinx.coroutines.*
        fun start() {
            val background = GlobalScope
            background.launch { println(42) } // expect-finding
        }''', JOB),
    Case("job_typed_snapshot_chain", '''
        import kotlinx.coroutines.CoroutineScope as Scope
        import kotlinx.coroutines.GlobalScope as Detached
        import kotlinx.coroutines.async as submit
        fun start() {
            val original: Scope = Detached
            val background = (original)
            val result = background.submit { 42 } // expect-finding
            println(result)
        }''', JOB),
    Case("job_alias_same_name_snapshot", '''
        import kotlinx.coroutines.*
        fun start() {
            val GlobalScope = GlobalScope
            GlobalScope.launch { println(42) } // expect-finding
        }''', JOB),
    Case("job_alias_conditional_join", '''
        import kotlinx.coroutines.*
        suspend fun start(wait: Boolean) {
            val background = kotlinx.coroutines.GlobalScope
            val job = background.launch { println(42) } // expect-finding
            if (wait) job.join()
        }''', JOB),
    Case("job_alias_awaited", '''
        import kotlinx.coroutines.*
        suspend fun start() {
            val background = GlobalScope
            val result = background.async { 42 }
            println(result.await())
        }'''),
    Case("job_alias_returned", '''
        import kotlinx.coroutines.*
        fun start(): Job {
            val background = GlobalScope
            return background.launch { println(42) }
        }'''),
    Case("job_alias_shadowed_by_scope_parameter", '''
        import kotlinx.coroutines.*
        fun start() {
            val background = GlobalScope
            fun submit(background: CoroutineScope) {
                background.launch { println(42) }
            }
        }'''),
    Case("job_alias_shadowed_by_local", '''
        import kotlinx.coroutines.*
        fun start(parent: CoroutineScope, active: Boolean) {
            val background = GlobalScope
            if (active) {
                val background = parent
                background.launch { println(42) }
            }
        }'''),
    Case("job_alias_replaced_mutable_scope", '''
        import kotlinx.coroutines.*
        fun start(parent: CoroutineScope) {
            var background: CoroutineScope = GlobalScope
            background = parent
            background.launch { println(42) }
        }'''),
    Case("job_alias_nested_property", '''
        import kotlinx.coroutines.*
        class Owner(val background: CoroutineScope)
        fun start(owner: Owner?) {
            val background = GlobalScope
            owner?.background?.launch { println(42) }
        }'''),
    Case("job_lookalike_alias", '''
        import kotlinx.coroutines.*
        object GlobalScope { fun launch(block: () -> Unit) = block() }
        fun start() {
            val background = GlobalScope
            background.launch { println(42) }
        }'''),
    Case("job_start_is_not_parent", '''
        import kotlinx.coroutines.*
        fun start() {
            GlobalScope.launch(start = CoroutineStart.DEFAULT) { println(42) } // expect-finding
        }''', JOB),
    Case("job_named_start_before_dispatcher", '''
        import kotlinx.coroutines.*
        fun start() {
            GlobalScope.async(start = CoroutineStart.DEFAULT, context = Dispatchers.IO) { 42 } // expect-finding
        }''', JOB),
    Case("job_named_start_before_parent", '''
        import kotlinx.coroutines.*
        fun start(parent: Job) {
            val scope = GlobalScope
            scope.launch(start = CoroutineStart.DEFAULT, context = parent) { println(42) }
        }'''),
    Case("job_composed_parent_context", '''
        import kotlinx.coroutines.*
        fun start(parent: Job) {
            val scope = GlobalScope
            scope.launch(Dispatchers.IO + parent) { println(42) }
        }'''),
    Case("job_dispatcher_snapshot_has_no_parent", '''
        import kotlinx.coroutines.*
        fun start() {
            val pool = Dispatchers.Default
            GlobalScope.launch(context = pool) { println(42) } // expect-finding
        }''', JOB),
    Case("job_explicit_empty_context", '''
        import kotlin.coroutines.EmptyCoroutineContext
        import kotlinx.coroutines.*
        fun start() {
            GlobalScope.launch(EmptyCoroutineContext) { println(42) } // expect-finding
        }''', JOB),
    Case("job_named_start_io_dispatcher", '''
        import kotlinx.coroutines.*
        suspend fun start() {
            GlobalScope.launch(start = CoroutineStart.DEFAULT, context = Dispatchers.IO) {
                Thread.sleep(5)
            }.join()
        }'''),
    Case("job_start_only_inherits_structured_dispatcher", '''
        import kotlinx.coroutines.*
        suspend fun start() {
            withContext(Dispatchers.IO) {
                launch(start = CoroutineStart.DEFAULT) { Thread.sleep(5) }
            }
        }'''),
    Case("job_detached_alias_resets_io", '''
        import kotlinx.coroutines.*
        suspend fun start() {
            val background = GlobalScope
            withContext(Dispatchers.IO) {
                background.launch {
                    Thread.sleep(5) // expect-finding
                }.join()
            }
        }''', BLOCKING),
    Case("job_io_alias_honored", '''
        import kotlinx.coroutines.*
        suspend fun start() {
            val pool = Dispatchers.IO
            withContext(pool) { Thread.sleep(5) }
        }'''),
    Case("job_named_block_discarded", '''
        import kotlinx.coroutines.*
        fun start() {
            GlobalScope.launch(block = { println(42) }) // expect-finding
        }''', JOB),
    Case("job_named_block_with_parent", '''
        import kotlinx.coroutines.*
        fun start(parent: Job) {
            GlobalScope.launch(block = { println(42) }, context = parent)
        }'''),
    Case("job_named_block_thread_context", '''
        import kotlinx.coroutines.*
        suspend fun start(scope: CoroutineScope) {
            scope.launch(block = {
                Thread.sleep(5) // expect-finding
            }, context = Dispatchers.Default).join()
        }''', BLOCKING),
    Case("job_named_block_io_context", '''
        import kotlinx.coroutines.*
        suspend fun start(scope: CoroutineScope) {
            scope.launch(block = { Thread.sleep(5) }, context = Dispatchers.IO).join()
        }'''),
    Case("job_named_block_not_implicit_handoff", '''
        import kotlinx.coroutines.*
        fun start(scope: CoroutineScope) {
            scope.launch(block = {
                GlobalScope.launch { println(42) } // expect-finding
            })
        }''', JOB),
    Case("job_named_block_wait_cancellation", '''
        import kotlinx.coroutines.*
        suspend fun start(scope: CoroutineScope) {
            try { scope.async(block = { 42 }).await() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("job_named_block_local_lookalike", '''
        import kotlinx.coroutines.*
        class Worker { fun launch(block: () -> Unit) = block() }
        fun start(scope: Worker) {
            scope.launch(block = { Thread.sleep(5) })
        }'''),
)
BROAD_CANCELLATION_CASES = (
    Case("broad_exception_swallows_delay", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_throwable_swallows_await_cancellation", '''
        import kotlinx.coroutines.awaitCancellation
        suspend fun poll() {
            try { awaitCancellation() }
            catch (problem: Throwable) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_runtime_exception_swallows_yield", '''
        import kotlinx.coroutines.yield
        suspend fun poll() {
            try { yield() }
            catch (problem: RuntimeException) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_illegal_state_swallows_delay", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (problem: IllegalStateException) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_imported_call_and_exception_aliases", '''
        import kotlinx.coroutines.delay as pause
        import java.lang.Exception as Failure
        suspend fun poll() {
            try { pause(1) }
            catch (problem: Failure) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_qualified_call_and_exception", '''
        suspend fun poll() {
            try { kotlinx.coroutines.delay(1) }
            catch (problem: kotlin.Throwable) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_rethrow_preserves_original", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { throw problem }
        }'''),
    Case("broad_cancellation_type_guard_rethrows", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                if (problem is CancellationException) throw problem
                println(problem.message)
            }
        }'''),
    Case("broad_negative_type_guard_else_rethrows", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Throwable) {
                if (problem !is CancellationException) println(problem.message)
                else throw problem
            }
        }'''),
    Case("broad_negative_type_guard_return_then_rethrow", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                if (problem !is CancellationException) return
                throw problem
            }
        }'''),
    Case("broad_negative_type_guard_swallows_cancellation", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { // expect-finding
                if (problem !is CancellationException) throw problem
                println("continued")
            }
        }''', CANCELLATION),
    Case("broad_alias_type_guard_rethrows", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                val original = problem
                if (original is CancellationException) throw original
                println(problem.message)
            }
        }'''),
    Case("broad_replaced_alias_does_not_rethrow_original", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { // expect-finding
                var original: Exception = problem
                original = IllegalArgumentException("replacement")
                if (original is CancellationException) throw original
            }
        }''', CANCELLATION),
    Case("broad_conditional_type_rethrow_has_loss_path", '''
        import kotlinx.coroutines.*
        suspend fun poll(stop: Boolean) {
            try { delay(1) }
            catch (problem: Exception) { // expect-finding
                if (problem is CancellationException && stop) throw problem
            }
        }''', CANCELLATION),
    Case("broad_negated_type_test_rethrows", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                if (!(problem !is CancellationException)) throw problem
            }
        }'''),
    Case("broad_supertype_guard_rethrows", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Throwable) {
                if (problem is RuntimeException) throw problem
            }
        }'''),
    Case("broad_shadowed_cancellation_type_is_not_proof", '''
        import kotlinx.coroutines.delay
        class CancellationException : Exception()
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { // expect-finding
                if (problem is CancellationException) throw problem
            }
        }''', CANCELLATION),
    Case("broad_earlier_typed_handler_propagates", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: CancellationException) { throw problem }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_after_unrelated_handler_still_catches", '''
        import kotlinx.coroutines.delay
        import java.io.IOException
        suspend fun poll() {
            try { delay(1) }
            catch (problem: IOException) { println(problem.message) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_first_handler_owns_one_cancellation_finding", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
            catch (problem: CancellationException) { println(problem.message) }
        }''', CANCELLATION),
    Case("broad_sync_failure_inside_suspend_stays_clean", '''
        suspend fun poll() {
            try { Integer.parseInt("42") }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_shadowed_delay_stays_clean", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            suspend fun delay(milliseconds: Long) { println(milliseconds) }
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_parameter_named_delay_stays_clean", '''
        suspend fun poll(delay: (Long) -> Unit) {
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_unrelated_receiver_delay_stays_clean", '''
        class Worker { fun delay(milliseconds: Long) { println(milliseconds) } }
        suspend fun poll(worker: Worker) {
            try { worker.delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_shadowed_exception_type_stays_clean", '''
        import kotlinx.coroutines.delay
        class Exception : RuntimeException()
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_deferred_lambda_is_not_protected_call", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { val later: suspend () -> Unit = { delay(1) }; println(later) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_nested_function_is_not_protected_call", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { suspend fun later() { delay(1) }; println("registered") }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_child_launch_is_not_caller_suspension", '''
        import kotlinx.coroutines.CoroutineScope
        import kotlinx.coroutines.delay
        import kotlinx.coroutines.launch
        suspend fun poll(scope: CoroutineScope) {
            try { scope.launch { delay(1) } }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_handler_in_structured_child", '''
        import kotlinx.coroutines.*
        suspend fun poll() = coroutineScope {
            launch {
                try { delay(1) }
                catch (problem: Exception) { println(problem.message) } // expect-finding
            }
        }''', CANCELLATION),
    Case("broad_zero_delay_does_not_check_cancellation", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(0) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_negative_delay_does_not_check_cancellation", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(-1L) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_unreachable_delay_after_return_stays_clean", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { return; delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_unreachable_delay_in_false_branch_stays_clean", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { if (false) { delay(1) } }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_possible_delay_in_branch_can_be_cancelled", '''
        import kotlinx.coroutines.delay
        suspend fun poll(wait: Boolean) {
            try { if (wait) delay(1) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_lexical_call_decoys_stay_clean", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try {
                val example = "delay(1); yield(); awaitCancellation()"
                // delay(1)
                /* kotlinx.coroutines.delay(1) */
                println(example)
            }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_type_aliases_preserve_handler_identity", '''
        import kotlinx.coroutines.delay
        typealias Failure = Exception
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Failure) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_type_alias_guard_preserves_cancellation", '''
        import kotlinx.coroutines.delay
        typealias Cancelled = kotlinx.coroutines.CancellationException
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                if (problem is Cancelled) throw problem
                println(problem.message)
            }
        }'''),
    Case("broad_type_guard_disjunction_rethrows", '''
        import kotlinx.coroutines.*
        suspend fun poll(stop: Boolean) {
            try { delay(1) }
            catch (problem: Exception) {
                if (problem is CancellationException || stop) throw problem
            }
        }'''),
    Case("broad_earlier_typed_swallow_owns_the_finding", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: CancellationException) { println(problem.message) } // expect-finding
            catch (problem: Exception) { println(problem.message) }
        }''', CANCELLATION),
    Case("broad_unknown_delay_duration_can_be_cancelled", '''
        import kotlinx.coroutines.delay
        suspend fun poll(milliseconds: Long) {
            try { delay(timeMillis = milliseconds) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_named_zero_delay_does_not_check_cancellation", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { delay(timeMillis = (0L)) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_unreachable_delay_in_false_loop_stays_clean", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { while (false) { delay(1) } }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_return_in_true_loop_prevents_later_delay", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { while (true) { return }; delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_break_in_true_loop_reaches_later_delay", '''
        import kotlinx.coroutines.delay
        suspend fun poll() {
            try { while (true) { break }; delay(1) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_return_branch_prevents_later_delay", '''
        import kotlinx.coroutines.delay
        suspend fun poll(stop: Boolean) {
            try { if (stop) return else return; delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_possible_loop_call_can_be_cancelled", '''
        import kotlinx.coroutines.delay
        suspend fun poll(values: List<Int>) {
            try { for (value in values) { delay(value.toLong()) } }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_unrelated_when_flow_stays_complete", '''
        suspend fun poll(stop: Boolean) {
            try { when (stop) { true -> println("yes"); false -> println("no") } }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_value_named_exception_does_not_shadow_type", '''
        import kotlinx.coroutines.delay
        val Exception = "ordinary value"
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_value_named_cancellation_does_not_shadow_type", '''
        import kotlinx.coroutines.*
        val CancellationException = "ordinary value"
        suspend fun poll() {
            try { delay(1) }
            catch (problem: CancellationException) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_explicit_cancellation_uses_first_handler", '''
        import kotlinx.coroutines.CancellationException
        suspend fun poll() {
            try { throw CancellationException("cancelled") }
            catch (problem: Exception) { println(problem.message) } // expect-finding
            catch (problem: CancellationException) { println(problem.message) }
        }''', CANCELLATION),
    Case("broad_explicit_cancellation_type_guard_rethrows", '''
        import kotlinx.coroutines.CancellationException
        suspend fun poll() {
            try { throw CancellationException("cancelled") }
            catch (problem: Exception) {
                if (problem is CancellationException) throw problem
            }
        }'''),
    Case("broad_constructor_name_does_not_establish_cancellation", '''
        import kotlinx.coroutines.CancellationException
        suspend fun poll() {
            fun CancellationException(message: String): Exception = IllegalArgumentException(message)
            try { throw CancellationException("ordinary failure") }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_captured_write_does_not_change_caught_parameter", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                var original: Exception = problem
                if (run { original = IllegalArgumentException("replacement"); false }
                    || problem is CancellationException) throw problem
            }
        }'''),
    Case("broad_short_circuit_does_not_execute_alias_write", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                var original: Exception = problem
                if (problem is CancellationException
                    || run { original = IllegalArgumentException("replacement"); false }) throw original
            }
        }'''),
    Case("broad_captured_identity_assignment_preserves_alias", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                var original: Exception = problem
                if (run { original = problem; false } || original is CancellationException) throw original
            }
        }'''),
    Case("broad_deferred_alias_writer_is_not_an_invocation", '''
        import kotlinx.coroutines.*
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) {
                var original: Exception = problem
                val later = { original = IllegalArgumentException("replacement") }
                if (original is CancellationException) throw original
            }
        }'''),
    Case("broad_explicit_import_beats_same_package_exception", '''
        import java.lang.Exception
        import kotlinx.coroutines.delay
        class Exception
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_explicit_import_beats_same_package_delay", '''
        import kotlinx.coroutines.delay
        suspend fun delay(milliseconds: Long) { println(milliseconds) }
        suspend fun poll() {
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("broad_local_exception_class_shadows_explicit_import", '''
        import java.lang.Exception
        import kotlinx.coroutines.delay
        suspend fun poll() {
            class Exception : RuntimeException()
            try { delay(1) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("broad_member_exception_class_shadows_explicit_import", '''
        import java.lang.Exception
        import kotlinx.coroutines.delay
        class Worker {
            class Exception : RuntimeException()
            suspend fun poll() {
                try { delay(1) }
                catch (problem: Exception) { println(problem.message) }
            }
        }'''),
)
SHORT_CIRCUIT_CANCELLATION_CASES = tuple(
    Case(name, "import kotlinx.coroutines.delay\nsuspend fun poll() {\n"
         "    try { " + body + " }\n"
         "    catch (problem: Exception) { println(problem.message) }"
         + (" // expect-finding" if unsafe else "") + "\n}",
         CANCELLATION if unsafe else "")
    for name, body, unsafe in (
        ("broad_false_and_skips_condition_source", "if (false && (delay(1) == Unit)) {}", False),
        ("broad_true_or_skips_condition_source", "if (true || (delay(1) == Unit)) {}", False),
        ("broad_true_and_evaluates_condition_source", "if (true && (delay(1) == Unit)) {}", True),
        ("broad_false_result_keeps_evaluated_left_source", "if ((delay(1) == Unit) && false) {}", True),
        ("broad_grouped_short_circuit_skips_source", "if (((false && (delay(1) == Unit)) || true)) {}", False),
        ("broad_false_and_skips_loop_condition_source", "while (false && (delay(1) == Unit)) {}", False),
        ("broad_false_and_skips_initializer_source", "val checked: Boolean = false && (delay(1) == Unit)", False),
        ("broad_true_and_evaluates_initializer_source", "val checked = true && (delay(1) == Unit)", True),
        ("broad_true_or_skips_standalone_source", "(true || (delay(1) == Unit))", False),
        ("broad_later_argument_source_is_evaluated", "println(listOf(false && (delay(1) == Unit), true && (delay(1) == Unit)))", True),
    )
)
BROAD_CANCELLATION_CASES += SHORT_CIRCUIT_CANCELLATION_CASES
WAIT_CANCELLATION_CASES = (
    Case("wait_job_join_swallowed", '''
        import kotlinx.coroutines.Job
        suspend fun waitFor(worker: Job) {
            try { worker.join() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_imported_deferred_value_alias", '''
        import kotlinx.coroutines.Deferred as Pending
        suspend fun load(result: Pending<String>) {
            val first = result
            val snapshot = (first)
            try { println(snapshot.await()) }
            catch (problem: Throwable) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_nullable_job_parameter", '''
        suspend fun waitFor(worker: kotlinx.coroutines.Job?) {
            try { worker?.join() }
            catch (problem: RuntimeException) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_deferred_type_alias", '''
        import kotlinx.coroutines.*
        typealias Pending = Deferred<String>
        suspend fun load(result: Pending) {
            try { result.await() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_deferred_inherits_join", '''
        import kotlinx.coroutines.*
        suspend fun load(result: CompletableDeferred<Int>) {
            try { result.join() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_cancel_and_join_alias", '''
        import kotlinx.coroutines.Job
        import kotlinx.coroutines.cancelAndJoin as stop
        suspend fun finish(worker: Job) {
            try { worker.stop() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_inferred_async", '''
        import kotlinx.coroutines.*
        suspend fun load(scope: CoroutineScope) {
            val item = scope.async { 42 }
            try { println(item.await()) }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_inferred_child_launch", '''
        import kotlinx.coroutines.*
        suspend fun load() = coroutineScope {
            val worker = launch(Dispatchers.Default) { println(42) }
            try { worker.join() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_same_name_snapshot", '''
        import kotlinx.coroutines.Job
        suspend fun load(worker: Job) {
            val worker = worker
            try { worker.join() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_direct_builder_result", '''
        import kotlinx.coroutines.*
        suspend fun load(scope: CoroutineScope) {
            try { scope.async { 42 }.await() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
        }''', CANCELLATION),
    Case("wait_known_null_local", '''
        import kotlinx.coroutines.Job
        suspend fun load() {
            val worker: Job? = null
            try { worker?.join() }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_takes_only_direct_builder_result", '''
        import kotlinx.coroutines.*
        class Group { fun await() = 42 }
        fun wrap(work: Deferred<Int>) = Group()
        suspend fun load(scope: CoroutineScope) {
            try { wrap(scope.async { 42 }).await() }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_guarded_rethrow", '''
        import kotlinx.coroutines.*
        suspend fun load(result: Deferred<Int>) {
            try { result.await() }
            catch (problem: Exception) {
                if (problem is CancellationException) throw problem
                println(problem.message)
            }
        }'''),
    Case("wait_earlier_typed_handler", '''
        import kotlinx.coroutines.*
        suspend fun finish(worker: Job) {
            try { worker.cancelAndJoin() }
            catch (problem: CancellationException) { throw problem }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_first_handler_owns_single_finding", '''
        import kotlinx.coroutines.*
        suspend fun finish(worker: Job, result: Deferred<Int>) {
            try { worker.join(); result.await() }
            catch (problem: Exception) { println(problem.message) } // expect-finding
            catch (problem: Throwable) { println(problem.message) }
        }''', CANCELLATION),
    Case("wait_does_not_conflate_cancel_and_inspection", '''
        import kotlinx.coroutines.Job
        suspend fun finish(worker: Job) {
            try { worker.cancel(); println(worker.isCompleted) }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_unrelated_shadow_class", '''
        import kotlinx.coroutines.*
        class Deferred<T> { fun await() = 42 }
        suspend fun load(result: Deferred<Int>) {
            try { result.await() }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_shadowed_local_receiver", '''
        import kotlinx.coroutines.Job
        class Group { fun join() = 42 }
        suspend fun finish(worker: Job) {
            try { val worker = Group(); worker.join() }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_nested_property_not_local_receiver", '''
        import kotlinx.coroutines.Job
        class Group { fun join() = 42 }
        class Holder(val worker: Group)
        suspend fun finish(worker: Job, holder: Holder) {
            try { holder.worker.join() }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_extension_not_native_member", '''
        import kotlinx.coroutines.Job
        fun Job.await() = 42
        fun Job.join(count: Int) = count
        fun Job.cancelAndJoin() = 0
        suspend fun finish(worker: Job) {
            try { worker.await(); worker.join(1); worker.cancelAndJoin() }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_shadowed_async_builder", '''
        import kotlinx.coroutines.*
        class Group { fun await() = 42 }
        class Worker { fun async(block: () -> Int): Group = Group() }
        suspend fun finish(scope: Worker) {
            val group = scope.async { 42 }
            try { group.await() }
            catch (problem: Exception) { println(problem.message) }
        }'''),
    Case("wait_deferred_callback_and_unreachable_call", '''
        import kotlinx.coroutines.Job
        suspend fun finish(worker: Job) {
            try {
                val later: suspend () -> Unit = { worker.join() }
                if (false) worker.join()
                println(later)
            }
            catch (problem: Exception) { println(problem.message) }
        }'''),
)
CASES = NULL_CASES + IF_EXPRESSION_CASES + COROUTINE_CASES + BUILDER_CASES + BROAD_CANCELLATION_CASES + WAIT_CANCELLATION_CASES
BY_NAME = {case.name: case for case in CASES}


class LoggedKotlinCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = ROOT / "test-suite/artifacts/kotlin-native-semantics" / (cls.__name__ + "-" + uuid.uuid4().hex[:12])
        cls.artifacts.mkdir(parents=True)
        paths = (HELPERS / "ubs_core/kotlin_scan.py", HELPERS / "ubs_core/analyzers/narrowing_kotlin.py",
                 HELPERS / "ubs_core/analyzers/coroutines_kotlin.py")
        identity = {"python": sys.version, "executable": sys.executable,
                    "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30).strip(),
                    "sources": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                                for path in paths if path.is_file()}}
        (cls.artifacts / "source-identity.json").write_text(json.dumps(identity, indent=2) + "\n", encoding="utf-8")
        print(f"[{cls.__name__}] artifacts: {cls.artifacts}", flush=True)

    def setUp(self):
        self.started = time.monotonic()
        result = self._outcome.result
        self.failures_before = len(result.failures) + len(result.errors)
        print(f"[{self.id()}] RUN", flush=True)

    def tearDown(self):
        result = self._outcome.result
        failed = len(result.failures) + len(result.errors) > self.failures_before
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} ({time.monotonic() - self.started:.3f}s)", flush=True)

    def fixture(self, case, suffix=""):
        directory = self.artifacts / (case.name + suffix)
        directory.mkdir(exist_ok=True)
        source = directory / "Input.kt"
        source.write_text(case.source, encoding="utf-8")
        return directory, source

    def assert_records(self, case, records):
        actual = sorted((record["rule"], record["line"]) for record in records
                        if record["rule"].startswith(PREFIXES))
        self.assertEqual(actual, case.expected, (case.source, records))
        for record in records:
            if record["rule"].startswith(PREFIXES):
                self.assertEqual(record["severity"], "warning", record)
                self.assertGreater(record["col"], 0, record)
                self.assertEqual(Path(record["path"]).name, "Input.kt", record)


class KotlinNativeAnalyzerTests(LoggedKotlinCase):
    def check_cases(self, cases):
        for case in cases:
            with self.subTest(case=case.name):
                directory, source = self.fixture(case)
                sink, stdout, stderr = io.StringIO(), io.StringIO(), io.StringIO()
                started = time.monotonic()
                status, error, records = "FAIL", None, []
                print(f"[{case.name}] RUN", flush=True)
                try:
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        kotlin_scan.scan_analyzers([source], sink, set())
                    records = [json.loads(line) for line in sink.getvalue().splitlines() if line]
                    self.assert_records(case, records)
                    status = "PASS"
                except Exception as exc:
                    error = f"{type(exc).__name__}: {exc}"
                    raise
                finally:
                    (directory / "stdout.log").write_text(stdout.getvalue(), encoding="utf-8")
                    (directory / "stderr.log").write_text(stderr.getvalue(), encoding="utf-8")
                    (directory / "result.json").write_text(json.dumps({
                        "case": case.name, "expected": case.expected, "status": status,
                        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                        "elapsed": time.monotonic() - started, "error": error, "findings": records,
                    }, indent=2) + "\n", encoding="utf-8")
                    print(f"[{case.name}] {status} ({time.monotonic() - started:.3f}s)", flush=True)

    def test_null_binding_and_control_flow(self):
        self.check_cases(NULL_CASES)

    def test_if_expressions_preserve_branch_values_and_boundaries(self):
        self.check_cases(IF_EXPRESSION_CASES)

    def test_if_expression_statement_boundaries(self):
        from ubs_core.analyzers.coroutines_kotlin import KotlinCoroutines
        from ubs_core.analyzers.narrowing_kotlin import NullParser

        statements = (
            "val value = if (flag) first else second",
            "val value = if (flag)\n    first\nelse\n    second",
            "val value = if (flag) if (inner) first else second else third",
            "val value = if (flag) first else if (inner) second else third",
            "val value = if (flag) { first } else { second }",
            "val value = if (flag)\n    counter++\nelse\n    counter--",
            "counter++",
            "counter--",
            "val value = _if(_else)",
            "val value = elsewhere + something_else",
            "val value = `if`(`else`)",
            "val `else` = 1",
        )
        for statement in statements:
            with self.subTest(statement=statement):
                source = statement + "\nprintln(value)\n"
                parser = NullParser(KotlinCoroutines(source))
                parsed = parser.block(0, len(source))
                self.assertEqual([source[item.start:item.end] for item in parsed],
                                 [statement, "println(value)"])

    def test_braced_compound_expression_outer_elvis(self):
        from ubs_core.analyzers.narrowing_kotlin import scan_text

        for expression in (
            'if (flag) { null } else { input }',
            'try { input } catch (problem: Exception) { null }',
        ):
            with self.subTest(expression=expression):
                source = ("fun f(flag: Boolean, input: String?) {\n"
                          "    val value = " + expression + " ?: \"fallback\"\n"
                          "    println(value!!.length)\n}\n")
                self.assertEqual(scan_text(source), [])

    def test_if_expressions_require_else(self):
        from ubs_core.analyzers.narrowing_kotlin import scan_text

        sources = (
            'fun f(flag: Boolean) { val value = if (flag) "ready"; println(value!!.length) }',
            'fun f(flag: Boolean) = if (flag) { val value = "ready"; value!!.length }',
            'fun f(flag: Boolean, value: String?) { if (if (flag) true) println(value!!.length) }',
        )
        for source in sources:
            with (
                self.subTest(source=source),
                self.assertRaisesRegex(ValueError, "if expression needs an else branch"),
            ):
                scan_text(source)

    def test_coroutine_api_identity_context_and_ownership(self):
        self.check_cases(COROUTINE_CASES)

    def test_builder_receivers_context_arguments_and_ownership(self):
        self.check_cases(BUILDER_CASES)

    def test_builder_alias_budget_is_explicit(self):
        from ubs_core.analyzers.coroutines_kotlin import scan_text
        from ubs_core.taint_flow import AnalysisLimit

        aliases = "".join(f"    val scope{i + 1} = scope{i}\n" for i in range(40))
        case = Case("builder_alias_depth", "import kotlinx.coroutines.*\nfun start() {\n"
                    "    val scope0 = GlobalScope\n" + aliases + "    scope40.launch { println(42) }\n}")
        self.fixture(case)
        with self.assertRaisesRegex(AnalysisLimit, "builder alias depth exceeded; analysis is incomplete"):
            scan_text(case.source)

    def test_java_kotlin_analyzer_parity_and_error_isolation(self):
        from unittest import mock
        from ubs_core import java_scan

        case = BY_NAME["blocking_sleep_in_suspend"]
        directory, source = self.fixture(case, "-parity")
        java_sink = io.StringIO()
        java_errors = []
        java_scan.run_analyzers([source], java_sink, set(), java_errors)
        java_records = [json.loads(line) for line in java_sink.getvalue().splitlines() if line]
        self.assertEqual(java_errors, [])
        self.assert_records(case, java_records)

        from ubs_core.analyzers import taint_java_traversal

        bad_file = directory / "BrokenTaint.kt"
        bad_file.write_text("fun ok() = 1\n", encoding="utf-8")
        kt_sink = io.StringIO()
        kt_errors = []
        original_run = taint_java_traversal.run

        def flaky_run(ctx):
            if any(Path(p) == bad_file for p in ctx.files):
                raise ValueError("synthetic taint failure")
            return original_run(ctx)

        with mock.patch.object(taint_java_traversal, "run", side_effect=flaky_run):
            kotlin_scan.scan_analyzers([bad_file, source], kt_sink, set(), errors=kt_errors)
        kt_records = [json.loads(line) for line in kt_sink.getvalue().splitlines() if line]
        self.assertEqual(len(kt_errors), 1)
        self.assertIn("taint_java_traversal", kt_errors[0])
        self.assertIn("BrokenTaint.kt", kt_errors[0])
        self.assert_records(case, kt_records)
    def test_broad_handlers_with_selected_cancellation_sources(self):
        self.check_cases(BROAD_CANCELLATION_CASES)

    def test_cancellation_during_job_and_deferred_waits(self):
        self.check_cases(WAIT_CANCELLATION_CASES)

    def test_wait_receiver_alias_budget_is_explicit(self):
        from ubs_core.analyzers.coroutines_kotlin import scan_text
        from ubs_core.taint_flow import AnalysisLimit

        aliases = "".join(f"    val item{i + 1} = item{i}\n" for i in range(40))
        case = Case("wait_alias_depth", "import kotlinx.coroutines.Job\nsuspend fun poll(item0: Job) {\n"
                    + aliases + "    try { item40.join() } catch (problem: Exception) { println(problem) }\n}")
        self.fixture(case)
        with self.assertRaisesRegex(AnalysisLimit, "wait receiver alias depth exceeded; analysis is incomplete"):
            scan_text(case.source)

    def test_selected_broad_handler_flow_limits_are_explicit(self):
        bodies = {
            "selected_when": 'when (stop) { true -> delay(1); false -> println("no") }',
            "selected_nested_try": 'try { delay(1) } finally { println("cleanup") }',
        }
        for name, body in bodies.items():
            with self.subTest(case=name):
                case = Case(name, "import kotlinx.coroutines.delay\n"
                            "suspend fun poll(stop: Boolean) {\n"
                            "    try { " + body + " }\n"
                            "    catch (problem: Exception) { println(problem.message) }\n}")
                directory, source = self.fixture(case)
                sink = io.StringIO()
                with self.assertRaisesRegex(ValueError, "unsupported (when|try) flow; analysis is incomplete"):
                    kotlin_scan.scan_analyzers([source], sink, set())
                (directory / "records.jsonl").write_text(sink.getvalue(), encoding="utf-8")

    def test_captured_alias_writes_do_not_prove_cancellation_propagation(self):
        handlers = {
            "inline_condition": ('Exception', 'if (run { original = IllegalArgumentException("replacement"); false } || original is CancellationException) throw original'),
            "typed_inline_condition": ('CancellationException', 'if (run { original = IllegalArgumentException("replacement"); false } || original is CancellationException) throw original'),
            "changed_rethrow_operand": ('Exception', 'if (run { original = IllegalArgumentException("replacement"); false } || problem is CancellationException) throw original'),
            "initializer_callback": ('Exception', 'val result = run { original = IllegalArgumentException("replacement"); false }; if (original is CancellationException) throw original'),
            "local_helper_chain": ('Exception', 'fun replace() { original = IllegalArgumentException("replacement") }; fun apply() { replace() }; if (run { apply(); false } || original is CancellationException) throw original'),
            "invoked_local_callback": ('Exception', 'val replace = { original = IllegalArgumentException("replacement") }; if (run { replace(); false } || original is CancellationException) throw original'),
            "transitive_alias_write": ('Exception', 'var selected: Exception = problem; if (run { original = IllegalArgumentException("replacement"); selected = original; false } || selected is CancellationException) throw selected'),
        }
        for name, (type_name, body) in handlers.items():
            with self.subTest(case=name):
                case = Case(name, "import kotlinx.coroutines.*\nsuspend fun poll() {\n"
                            "    try { delay(1) }\n    catch (problem: " + type_name + ") {\n"
                            "        var original: Exception = problem\n        " + body + "\n    }\n}")
                directory, source = self.fixture(case)
                sink = io.StringIO()
                with self.assertRaisesRegex(ValueError, "captured alias write; analysis is incomplete"):
                    kotlin_scan.scan_analyzers([source], sink, set())
                (directory / "records.jsonl").write_text(sink.getvalue(), encoding="utf-8")


@unittest.skipUnless(os.environ.get("UBS_KOTLIN_NATIVE_E2E") == "1", "set UBS_KOTLIN_NATIVE_E2E=1 for actual CLI scans")
class KotlinNativeCliTests(LoggedKotlinCase):
    @staticmethod
    def meta_records(payload):
        return [record for scanner in payload.get("scanners", []) for record in scanner.get("findings", [])]

    def scan(self, case, *, fmt="json", meta=False, flags=(), env_updates=None, suffix="", fail_on_warning=True):
        directory, source = self.fixture(case, suffix)
        cache = directory / "cache"
        temporary = directory / "temporary"
        temporary.mkdir(exist_ok=True)
        command = ([str(ROOT / "ubs"), "--only=kotlin"] if meta else ["bash", str(ROOT / "modules/ubs-kotlin.sh")])
        command += ["--ci", "--format=" + fmt]
        if fail_on_warning:
            command.append("--fail-on-warning")
        command += [*flags, str(source)]
        env = dict(os.environ, UBS_NO_AUTO_UPDATE="1", UBS_NO_CACHE="1", PYTHONDONTWRITEBYTECODE="1",
                   UBS_CACHE_DIR=str(cache), TMPDIR=str(temporary), XDG_CACHE_HOME=str(cache), NO_COLOR="1")
        if env_updates:
            env.update(env_updates)
        started = time.monotonic()
        print(f"[{case.name}:{'meta' if meta else 'module'}:{fmt}] RUN", flush=True)
        result = subprocess.run(command, cwd=directory, env=env, text=True, capture_output=True, timeout=120)  # ubs:ignore[py.security.command-injection] - trusted repo runner and fixed test fixtures form argv; subprocess uses shell=False.
        name = ("meta" if meta else "module") + "-" + fmt
        run_directory = directory / "runs" / (name + "-" + uuid.uuid4().hex[:8])
        run_directory.mkdir(parents=True)
        (run_directory / "Input.kt").write_text(case.source, encoding="utf-8")
        (run_directory / "stdout.log").write_text(result.stdout, encoding="utf-8")
        (run_directory / "stderr.log").write_text(result.stderr, encoding="utf-8")
        (run_directory / "command.json").write_text(json.dumps({
            "command": command, "cwd": str(directory), "elapsed": time.monotonic() - started,
            "returncode": result.returncode, "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "environment": {key: env[key] for key in ("UBS_NO_CACHE", "UBS_CACHE_DIR", "TMPDIR", "UBS_NO_AUTO_UPDATE")},
        }, indent=2) + "\n", encoding="utf-8")
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            self.fail((command, result.returncode, result.stdout, result.stderr))
        return result, payload

    def test_ordinary_module_json_and_sarif_agree(self):
        names = ("cancellation_explicit_swallowed", "blocking_sleep_in_suspend", "job_global_launch_discarded",
                 "null_guard_conditional_return", "elvis_return_proves_nonnull", "blocking_sleep_on_io_dispatcher")
        for name in names:
            case = BY_NAME[name]
            for fmt in ("json", "sarif"):
                with self.subTest(case=name, format=fmt):
                    result, payload = self.scan(case, fmt=fmt)
                    self.assertEqual(result.returncode, 1 if case.expected else 0, (result.stdout, result.stderr))
                    if fmt == "json":
                        self.assertEqual(payload["status"], "ok", payload)
                        self.assertEqual(payload["files"], 1, payload)
                        self.assert_records(case, payload["findings"])
                        self.assertEqual(payload["critical"], 0, payload)
                        self.assertEqual(payload["warning"], len(case.expected), payload)
                    else:
                        actual = sorted((record["ruleId"], record["locations"][0]["physicalLocation"]["region"]["startLine"])
                                        for run in payload["runs"] for record in run["results"]
                                        if record["ruleId"].startswith(PREFIXES))
                        self.assertEqual(actual, case.expected, payload)

    def test_broad_cancellation_handlers_through_public_formats(self):
        names = ("broad_exception_swallows_delay", "broad_imported_call_and_exception_aliases",
                 "broad_cancellation_type_guard_rethrows", "broad_earlier_typed_handler_propagates",
                 "broad_sync_failure_inside_suspend_stays_clean",
                 "broad_false_and_skips_condition_source", "broad_true_or_skips_condition_source",
                 "broad_true_and_evaluates_condition_source",
                 "wait_job_join_swallowed", "wait_imported_deferred_value_alias",
                 "wait_guarded_rethrow", "wait_unrelated_shadow_class")
        self.check_public_cases(names)

    def test_builder_receivers_through_public_formats(self):
        self.check_public_cases(("job_typed_snapshot_chain", "job_named_start_io_dispatcher",
                                 "job_named_start_before_parent", "job_detached_alias_resets_io"))

    def test_if_expressions_through_public_formats(self):
        self.check_public_cases(("if_expression_null_guard", "if_expression_empty_else_keeps_null_branch"))

    def check_public_cases(self, names):
        for name in names:
            case = BY_NAME[name]
            for meta in (False, True):
                for fmt in ("json", "sarif"):
                    with self.subTest(case=name, meta=meta, format=fmt):
                        result, payload = self.scan(case, fmt=fmt, meta=meta)
                        self.assertEqual(result.returncode, 1 if case.expected else 0,
                                         (result.stdout, result.stderr))
                        if fmt == "json":
                            self.assertEqual(payload["status"], "ok", payload)
                            records = self.meta_records(payload) if meta else payload["findings"]
                            self.assert_records(case, records)
                            totals = payload["totals"] if meta else payload
                            self.assertEqual(totals["critical"], 0, payload)
                            self.assertEqual(totals["warning"], len(case.expected), payload)
                        else:
                            actual = sorted((record["ruleId"], record["locations"][0]["physicalLocation"]["region"]["startLine"])
                                            for run in payload["runs"] for record in run["results"]
                                            if record["ruleId"].startswith(PREFIXES))
                            self.assertEqual(actual, case.expected, payload)

    def test_ordinary_meta_runner_counts_active_rules(self):
        for name in ("cancellation_explicit_swallowed", "blocking_sleep_in_suspend", "job_global_launch_discarded",
                     "null_guard_conditional_return", "elvis_literal_proves_nonnull"):
            case = BY_NAME[name]
            with self.subTest(case=name):
                result, payload = self.scan(case, meta=True)
                self.assertEqual(result.returncode, 1 if case.expected else 0, (result.stdout, result.stderr))
                self.assert_records(case, self.meta_records(payload))
                self.assertEqual(payload["totals"]["warning"], len(case.expected), payload)
                self.assertEqual(payload["totals"]["critical"], 0, payload)

    def test_category_selection_and_scoped_suppression(self):
        case = BY_NAME["blocking_sleep_in_suspend"]
        result, payload = self.scan(case, flags=("--skip=3",), suffix="-skip")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(payload["findings"], [], payload)
        suppressed = Case("blocking_suppressed", case.source.replace("// expect-finding", "// ubs:ignore[" + BLOCKING + "]"))
        result, payload = self.scan(suppressed, meta=True)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assert_records(suppressed, self.meta_records(payload))
        unrelated = Case("blocking_wrong_suppression", case.source.replace("// expect-finding", "// ubs:ignore[" + JOB + "] // expect-finding"), BLOCKING)
        result, payload = self.scan(unrelated, meta=True)
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assert_records(unrelated, self.meta_records(payload))

    def test_profiles_keep_findings_and_apply_their_exit_policy(self):
        case = BY_NAME["blocking_sleep_in_suspend"]
        for profile, expected_exit in ((None, 0), ("strict", 1), ("loose", 0)):
            with self.subTest(profile=profile):
                flags = ("--profile=" + profile,) if profile else ()
                result, payload = self.scan(case, meta=True, flags=flags, fail_on_warning=False,
                                            suffix="-profile-" + (profile or "default"))
                self.assertEqual(result.returncode, expected_exit, (result.stdout, result.stderr))
                self.assert_records(case, self.meta_records(payload))

    def test_malformed_source_and_budget_exhaustion_are_explicit(self):
        malformed = Case("malformed_block", "suspend fun poll() {\n    Thread.sleep(25)\n")
        cases = ((malformed, {}), (BY_NAME["blocking_sleep_in_suspend"], {"UBS_KOTLIN_MAX_TOKENS": "5"}))
        for case, env in cases:
            with self.subTest(case=case.name, environment=env):
                result, payload = self.scan(case, env_updates=env, suffix="-incomplete")
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                self.assertEqual(payload["status"], "partial", payload)
                self.assertEqual(payload["module_error"], "ANALYZER_ERROR", payload)
                self.assertIn("incomplete", result.stderr.lower(), result.stderr)

    def test_incomplete_sarif_has_failed_invocation_and_reason(self):
        malformed = Case("malformed's-block", "suspend fun poll() {\n    Thread.sleep(25)\n")
        for case, env in ((malformed, {}),
                          (BY_NAME["blocking_sleep_in_suspend"], {"UBS_KOTLIN_MAX_TOKENS": "5"})):
            for meta in (False, True):
                with self.subTest(case=case.name, meta=meta):
                    result, payload = self.scan(case, fmt="sarif", meta=meta,
                                                env_updates=env, suffix="-incomplete-sarif")
                    self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                    invocations = [inv for run in payload["runs"] for inv in run.get("invocations", [])]
                    self.assertTrue(any(inv.get("executionSuccessful") is False for inv in invocations), payload)
                    self.assertIn("incomplete", json.dumps(invocations).lower())

    def test_cache_replays_and_invalidates_changed_source_and_policy(self):
        unsafe = BY_NAME["blocking_sleep_in_suspend"]
        cache_root = self.artifacts / "shared-cache"
        env = {"UBS_NO_CACHE": "0", "UBS_CACHE_DIR": str(cache_root)}
        for iteration in range(2):
            result, payload = self.scan(unsafe, env_updates=env, suffix="-cached")
            self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
            self.assert_records(unsafe, payload["findings"])
            if iteration:
                self.assertEqual(payload["extras"]["profile"]["cache_hits"], 1, payload)
        safe = Case(unsafe.name, "fun poll() { Thread.sleep(25) }")
        result, payload = self.scan(safe, env_updates=env, suffix="-cached")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assert_records(safe, payload["findings"])
        self.assertEqual(payload["extras"]["profile"]["cache_misses"], 1, payload)
        result, payload = self.scan(unsafe, flags=("--skip=3",), env_updates=env, suffix="-cached")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(payload["findings"], [], payload)
        result, payload = self.scan(unsafe, env_updates=env, suffix="-cached")
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assert_records(unsafe, payload["findings"])

    def test_nul_file_selection_excludes_an_unselected_unsafe_file(self):
        safe = BY_NAME["elvis_literal_proves_nonnull"]
        directory, selected = self.fixture(safe, "-selection")
        unselected = directory / "Unselected.kt"
        unselected.write_text(BY_NAME["blocking_sleep_in_suspend"].source, encoding="utf-8")
        selection = directory / "selected-files.nul"
        selection.write_bytes(os.fsencode(selected) + b"\0")
        command = ["bash", str(ROOT / "modules/ubs-kotlin.sh"), "--ci", "--format=json", "--fail-on-warning",
                   "--files-from=" + str(selection), str(directory)]
        temporary = directory / "temporary"
        temporary.mkdir(exist_ok=True)
        env = dict(os.environ, UBS_NO_AUTO_UPDATE="1", UBS_NO_CACHE="1", PYTHONDONTWRITEBYTECODE="1",
                   TMPDIR=str(temporary), XDG_CACHE_HOME=str(directory / "cache"))
        started = time.monotonic()
        result = subprocess.run(command, cwd=directory, env=env, text=True, capture_output=True, timeout=120)
        (directory / "selection.stdout.log").write_text(result.stdout, encoding="utf-8")
        (directory / "selection.stderr.log").write_text(result.stderr, encoding="utf-8")
        (directory / "selection.command.json").write_text(json.dumps({"command": command,
            "elapsed": time.monotonic() - started, "returncode": result.returncode}, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            self.fail(("Invalid scanner JSON", str(exc), command, result.stdout, result.stderr))
        self.assertEqual(payload["files"], 1, payload)
        self.assertEqual(payload["findings"], [], payload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
