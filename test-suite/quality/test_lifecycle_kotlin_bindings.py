"""Independent Kotlin resource-identity oracle for mj1j.17 / mj1j.18.

The expected obligations follow the public APIs rather than an implementation:
https://kotlinlang.org/api/core/kotlin-stdlib/kotlin.io/use.html
https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/io/Closeable.html
https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/io/FileInputStream.html
https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/nio/file/Files.html
https://kotlinlang.org/api/core/kotlin-stdlib/kotlin.io/buffered.html
https://kotlinlang.org/api/core/kotlin-stdlib/kotlin.io/reader.html
https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/io/BufferedReader.html
https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/io/InputStreamReader.html
https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/Socket.html
https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/ServerSocket.html
https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/zip/GZIPInputStream.html
https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/zip/GZIPOutputStream.html
https://docs.oracle.com/en/java/javase/26/docs/api/java.base/java/util/zip/DeflaterOutputStream.html
https://kotlinlang.org/docs/packages.html#default-imports
https://kotlinlang.org/api/core/kotlin-stdlib/kotlin/-auto-closeable/
https://kotlinlang.org/spec/expressions.html#function-calls-and-property-access

Kotlin use closes its receiver on normal and exceptional exits, and returns the
block's result. Returning that receiver therefore exports a closed resource.
Closing Java Closeable twice is permitted; no double-close finding is expected.
Files.lines/walk streams own resources even after a terminal stream operation.
IO operations can throw before a later unprotected close. Cases are compiled
separately from analysis and never execute their file/network operations.
Socket stream getters can fail before an inner use acquires their shared lifetime.
An accepted client is independent of its listener; a failing listener use-close
can prevent transferring an otherwise returned client to the caller.
GZIP also owns its inflater/deflater. Closing the underlying file alone does not
release that compression resource; finish writes a trailer without closing.

Set UBS_KOTLIN_RESOURCE_E2E=1 for actual module/meta-runner integration probes.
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
from unittest.mock import patch

import test_kotlin_native_semantics as native

ROOT = native.ROOT
kotlin_scan = native.kotlin_scan
UNCLOSED = "kotlin.resource.unclosed"
CLOSED = "kotlin.resource.use-after-close"
ESCAPE = "kotlin.resource.escape-from-use"
RULES = {UNCLOSED, CLOSED, ESCAPE}
ONLY_RESOURCE = set(range(1, 23)) - {19}


@dataclass(frozen=True)
class Case:
    name: str
    code: str

    @property
    def source(self):
        return textwrap.dedent(self.code).strip("\n") + "\n"

    @property
    def expected(self):
        markers = {"unclosed": UNCLOSED, "closed": CLOSED, "escape": ESCAPE}
        return sorted((rule, number) for number, line in enumerate(self.source.splitlines(), 1)
                      for marker, rule in markers.items() if "// expect:" + marker in line)


CASES = (
    Case("file_input_unclosed", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
        }
        '''),
    Case("file_input_closed", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
        }
        '''),
    Case("file_output_unclosed", '''
        import java.io.FileOutputStream
        fun f() {
            val stream = FileOutputStream("output.bin") // expect:unclosed
        }
        '''),
    Case("file_reader_unclosed", '''
        import java.io.FileReader
        fun f() {
            val reader = FileReader("input.txt") // expect:unclosed
        }
        '''),
    Case("file_writer_unclosed", '''
        import java.io.FileWriter
        fun f() {
            val writer = FileWriter("output.txt") // expect:unclosed
        }
        '''),
    Case("random_access_unclosed", '''
        import java.io.RandomAccessFile
        fun f() {
            val file = RandomAccessFile("input.bin", "r") // expect:unclosed
        }
        '''),
    Case("files_input_unclosed", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path) {
            val stream = Files.newInputStream(path) // expect:unclosed
        }
        '''),
    Case("files_output_unclosed", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path) {
            val stream = Files.newOutputStream(path) // expect:unclosed
        }
        '''),
    Case("files_reader_unclosed", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path) {
            val reader = Files.newBufferedReader(path) // expect:unclosed
        }
        '''),
    Case("files_writer_unclosed", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path) {
            val writer = Files.newBufferedWriter(path) // expect:unclosed
        }
        '''),
    Case("files_lines_terminal_does_not_close", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path): Long {
            val lines = Files.lines(path) // expect:unclosed
            return lines.count()
        }
        '''),
    Case("files_lines_use_closes", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path): Long {
            return Files.lines(path).use { lines -> lines.count() }
        }
        '''),
    Case("files_walk_unclosed", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path) {
            val entries = Files.walk(path) // expect:unclosed
        }
        '''),
    Case("files_walk_use_closes", '''
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path): Long = Files.walk(path).use { it.count() }
        '''),
    Case("socket_unclosed", '''
        import java.net.Socket
        fun f() {
            val socket = Socket("localhost", 8080) // expect:unclosed
        }
        '''),
    Case("server_socket_closed_twice", '''
        import java.net.ServerSocket
        fun f() {
            val socket = ServerSocket(0)
            socket.close()
            socket.close()
        }
        '''),
    Case("kotlin_file_extension_unclosed", '''
        import java.io.File
        fun f() {
            val stream = File("input.bin").inputStream() // expect:unclosed
        }
        '''),
    Case("kotlin_file_extension_use", '''
        import java.io.File
        fun f(): String = File("input.txt").bufferedReader().use { it.readLine() }
        '''),
    Case("alias_closes_selected_handle", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin")
            val copy = stream
            copy.close()
        }
        '''),
    Case("unrelated_close_leaves_obligation", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun f(other: InputStream) {
            val stream = FileInputStream("input.bin") // expect:unclosed
            other.close()
        }
        '''),
    Case("rebind_loses_original_handle", '''
        import java.io.FileInputStream
        fun f() {
            var stream = FileInputStream("first.bin") // expect:unclosed
            stream = FileInputStream("second.bin")
            stream.close()
        }
        '''),
    Case("alias_survives_rebind", '''
        import java.io.FileInputStream
        fun f() {
            var stream = FileInputStream("first.bin")
            val copy = stream
            try {
                stream = FileInputStream("second.bin")
                stream.close()
            } finally { copy.close() }
        }
        '''),
    Case("one_branch_close_leaks", '''
        import java.io.FileInputStream
        fun f(close: Boolean) {
            val stream = FileInputStream("input.bin") // expect:unclosed
            if (close) stream.close()
        }
        '''),
    Case("if_condition_keeps_boolean_operators_in_expression_branches", '''
        import java.io.FileInputStream
        fun f(flag: Boolean) {
            val stream = if (if (flag) true else true && false) FileInputStream("input.bin") else null // expect:unclosed
        }
        '''),
    Case("if_condition_branch_resource_can_be_closed", '''
        import java.io.FileInputStream
        fun f(flag: Boolean) {
            val stream = if (if (flag) true else true && false) FileInputStream("input.bin") else null
            stream?.close()
        }
        '''),
    Case("both_branches_close", '''
        import java.io.FileInputStream
        fun f(close: Boolean) {
            val stream = FileInputStream("input.bin")
            if (close) stream.close() else stream.close()
        }
        '''),
    Case("early_return_leaks", '''
        import java.io.FileInputStream
        fun f(stop: Boolean) {
            val stream = FileInputStream("input.bin") // expect:unclosed
            if (stop) return
            stream.close()
        }
        '''),
    Case("explicit_throw_leaks", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
            throw IllegalStateException("stop")
        }
        '''),
    Case("finally_closes_on_return_and_throw", '''
        import java.io.FileInputStream
        fun f(stop: Boolean) {
            val stream = FileInputStream("input.bin")
            try {
                if (stop) return
                throw IllegalStateException("stop")
            } finally { stream.close() }
        }
        '''),
    Case("io_failure_bypasses_later_close", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
            stream.read()
            stream.close()
        }
        '''),
    Case("finally_closes_on_io_failure", '''
        import java.io.FileInputStream
        fun f(): Int {
            val stream = FileInputStream("input.bin")
            try { return stream.read() } finally { stream.close() }
        }
        '''),
    Case("use_named_parameter", '''
        import java.io.FileInputStream
        fun f(): Int = FileInputStream("input.bin").use { stream -> stream.read() }
        '''),
    Case("use_nonlocal_return", '''
        import java.io.FileInputStream
        fun f(): Int {
            FileInputStream("input.bin").use { return it.read() }
        }
        '''),
    Case("use_labeled_return", '''
        import java.io.FileInputStream
        fun f(stop: Boolean): Int {
            return FileInputStream("input.bin").use { stream ->
                if (stop) return@use 0
                stream.read()
            }
        }
        '''),
    Case("use_exception_closes", '''
        import java.io.FileInputStream
        fun f() {
            FileInputStream("input.bin").use { throw IllegalStateException("stop") }
        }
        '''),
    Case("return_transfers_live_handle", '''
        import java.io.FileInputStream
        fun f(): FileInputStream {
            val stream = FileInputStream("input.bin")
            return stream
        }
        '''),
    Case("return_alias_transfers_live_handle", '''
        import java.io.FileInputStream
        fun f(): FileInputStream {
            val stream = FileInputStream("input.bin")
            val copy = (stream)
            return copy
        }
        '''),
    Case("return_receiver_from_use_is_closed", '''
        import java.io.FileInputStream
        fun f(): FileInputStream {
            return FileInputStream("input.bin").use {
                it // expect:escape
            }
        }
        '''),
    Case("read_after_explicit_close", '''
        import java.io.FileInputStream
        fun f(): Int {
            val stream = FileInputStream("input.bin")
            stream.close()
            return stream.read() // expect:closed
        }
        '''),
    Case("alias_reads_closed_resource", '''
        import java.io.FileInputStream
        fun f(): Int {
            val stream = FileInputStream("input.bin")
            val copy = stream
            stream.close()
            return copy.read() // expect:closed
        }
        '''),
    Case("read_after_use_closed_receiver", '''
        import java.io.FileInputStream
        fun f(): Int {
            val stream = FileInputStream("input.bin")
            stream.use { it.read() }
            return stream.read() // expect:closed
        }
        '''),
    Case("double_close_is_valid", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
            stream.close()
        }
        '''),
    Case("separate_function_close_does_not_discharge", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
        }
        fun g(stream: FileInputStream) { stream.close() }
        '''),
    Case("inner_parameter_close_is_unrelated", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
            fun cleanup(stream: FileInputStream) { stream.close() }
        }
        '''),
    Case("constructor_import_alias", '''
        import java.io.FileInputStream as Source
        fun f() {
            val stream = Source("input.bin") // expect:unclosed
        }
        '''),
    Case("fully_qualified_constructor", '''
        fun f() {
            val stream = java.io.FileInputStream("input.bin") // expect:unclosed
        }
        '''),
    Case("local_type_shadows_constructor", '''
        class FileInputStream(val name: String)
        fun f() { val stream = FileInputStream("no-resource") }
        '''),
    Case("local_factory_shadows_import", '''
        import java.io.FileInputStream
        fun f() {
            fun FileInputStream(name: String): String = name
            val stream = FileInputStream("no-resource")
        }
        '''),
    Case("builtin_use_import_alias", '''
        import java.io.FileInputStream
        import kotlin.io.use as managed
        fun f(): Int = FileInputStream("input.bin").managed { it.read() }
        '''),
    Case("custom_use_does_not_close", '''
        import java.io.FileInputStream
        fun FileInputStream.use(block: (FileInputStream) -> Unit) { block(this) }
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
            stream.use { println("visited") }
        }
        '''),
    Case("lexical_decoys_do_not_acquire", '''
        fun f() {
            val example = """FileInputStream("input.bin").read()"""
            // val stream = java.io.FileInputStream("input.bin")
            /* val other = java.io.FileOutputStream("output.bin") */
            println(example)
        }
        '''),
    Case("all_selected_factories_close_with_use", '''
        import java.io.File
        import java.io.FileOutputStream
        import java.io.FileReader
        import java.io.FileWriter
        import java.io.RandomAccessFile
        import java.nio.file.Files
        import java.nio.file.Path
        fun f(path: Path) {
            FileOutputStream("output.bin").use { it.write(1) }
            FileReader("input.txt").use { it.read() }
            FileWriter("output.txt").use { it.write("ok") }
            RandomAccessFile("input.bin", "r").use { it.read() }
            Files.newInputStream(path).use { it.read() }
            Files.newOutputStream(path).use { it.write(1) }
            Files.newBufferedReader(path).use { it.readLine() }
            Files.newBufferedWriter(path).use { it.write("ok") }
            File("output.txt").writer().use { it.write("ok") }
            File("output.bin").outputStream().use { it.write(1) }
        }
        '''),
    Case("static_factory_import_alias", '''
        import java.nio.file.Files.newInputStream as openInput
        import java.nio.file.Path
        fun f(path: Path) {
            val stream = openInput(path) // expect:unclosed
        }
        '''),
    Case("files_object_shadow_is_not_java_factory", '''
        object Files { fun newInputStream(path: String): String = path }
        fun f() { val stream = Files.newInputStream("no-resource") }
        '''),
    Case("write_after_close", '''
        import java.io.FileOutputStream
        fun f() {
            val stream = FileOutputStream("output.bin")
            stream.close()
            stream.write(1) // expect:closed
        }
        '''),
    Case("read_open_handle_with_finally_is_safe", '''
        import java.io.FileInputStream
        fun f(): Int {
            val stream = FileInputStream("input.bin")
            try { return stream.read() } finally { stream.close() }
        }
        '''),
    Case("conditional_close_can_reach_invalid_read", '''
        import java.io.FileInputStream
        fun f(close: Boolean): Int {
            val stream = FileInputStream("input.bin")
            try {
                if (close) stream.close()
                return stream.read() // expect:closed
            } finally { stream.close() }
        }
        '''),
    Case("closed_alias_does_not_close_new_binding", '''
        import java.io.FileInputStream
        fun f(): Int {
            var stream = FileInputStream("first.bin")
            val old = stream
            old.close()
            stream = FileInputStream("second.bin")
            try { return stream.read() } finally { stream.close() }
        }
        '''),
    Case("outer_use_does_not_own_inner_acquisition", '''
        import java.io.FileInputStream
        fun f() {
            FileInputStream("first.bin").use {
                val inner = FileInputStream("second.bin") // expect:unclosed
            }
        }
        '''),
    Case("nested_use_closes_both_handles", '''
        import java.io.FileInputStream
        fun f() {
            FileInputStream("first.bin").use {
                FileInputStream("second.bin").use { inner -> inner.read() }
            }
        }
        '''),
    Case("println_is_not_ownership_transfer", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
            println(stream)
        }
        '''),
    Case("unrelated_callback_before_acquisition", '''
        import java.io.FileInputStream
        fun f(action: () -> Unit) {
            action()
            FileInputStream("input.bin").use { it.read() }
        }
        '''),
    Case("catch_runtime_exception_parent_closes", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin")
            try { throw IllegalStateException("stop") }
            catch (problem: RuntimeException) { stream.close() }
        }
        '''),
    Case("catch_unrelated_io_does_not_close_runtime", '''
        import java.io.FileInputStream
        import java.io.IOException
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
            try { throw IllegalStateException("stop") }
            catch (problem: IOException) { stream.close() }
        }
        '''),
    Case("catch_explicit_io_closes", '''
        import java.io.FileInputStream
        import java.io.IOException
        fun f() {
            val stream = FileInputStream("input.bin")
            try { throw IOException("stop") }
            catch (problem: IOException) { stream.close() }
        }
        '''),
    Case("catch_unrelated_runtime_does_not_close_io", '''
        import java.io.FileInputStream
        import java.io.IOException
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
            try { throw IOException("stop") }
            catch (problem: RuntimeException) { stream.close() }
        }
        '''),
    Case("use_returns_closed_resource_callback", '''
        import java.io.FileInputStream
        fun f(): () -> Int = FileInputStream("input.bin").use { stream ->
            { stream.read() } // expect:escape
        }
        '''),
    Case("use_returns_unrelated_callback", '''
        import java.io.FileInputStream
        fun f(): () -> Int = FileInputStream("input.bin").use { stream ->
            { 1 }
        }
        '''),
    Case("unrelated_recursion_does_not_poison_managed_resource", '''
        import java.io.FileInputStream
        fun sum(n: Int): Int = if (n <= 0) 0 else sum(n - 1) + n
        fun f(): Int = FileInputStream("input.bin").use { it.read() }
        '''),
    Case("unrelated_recursion_does_not_hide_unclosed_resource", '''
        import java.io.FileInputStream
        fun sum(n: Int): Int = if (n <= 0) 0 else sum(n - 1) + n
        fun f() {
            val stream = FileInputStream("input.bin") // expect:unclosed
        }
        '''),
    Case("third_iteration_resource_is_unclosed", '''
        import java.io.FileInputStream
        fun f() {
            var i = 0
            while (i < 3) {
                val stream = FileInputStream("input.bin") // expect:unclosed
                i++
                if (i < 3) stream.close()
            }
        }
        '''),
    Case("all_loop_iterations_close_selected_resource", '''
        import java.io.FileInputStream
        fun f() {
            var i = 0
            while (i < 3) {
                val stream = FileInputStream("input.bin")
                i++
                stream.close()
            }
        }
        '''),
)
# Explicit arguments run in call-site order; omitted defaults then run in
# declaration order and can use earlier parameters or the extension receiver.
# A default acquisition is an ordinary obligation, including on exceptional
# exits before the helper's body starts. Supplied/uncalled defaults do not run.
DEFAULT_ARGUMENT_CASES = (
    Case("omitted_flag_preserves_returned_handle", '''
        import java.io.FileInputStream
        fun openStream(path: String, flag: Boolean = false): FileInputStream {
            return FileInputStream(path)
        }
        fun safe(path: String) { openStream(path).use { it.read() } }
        '''),
    Case("omitted_flag_does_not_discharge_returned_handle", '''
        import java.io.FileInputStream
        fun openStream(path: String, flag: Boolean = false): FileInputStream {
            return FileInputStream(path) // expect:unclosed
        }
        fun leak(path: String) { openStream(path) }
        '''),
    Case("default_acquisition_runs_for_empty_body", '''
        import java.io.FileInputStream
        fun unused(raw: FileInputStream = FileInputStream("input.bin")) {} // expect:unclosed
        fun f() { unused() }
        '''),
    Case("transitive_call_transfers_default_handle", '''
        import java.io.FileInputStream
        fun open(raw: FileInputStream = FileInputStream("input.bin")): FileInputStream = raw // expect:unclosed
        fun forward(): FileInputStream = open()
        fun f() { forward() }
        '''),
    Case("transitive_call_manages_default_handle", '''
        import java.io.FileInputStream
        fun open(raw: FileInputStream = FileInputStream("input.bin")): FileInputStream = raw
        fun forward(): FileInputStream = open()
        fun f() { forward().use { it.read() } }
        '''),
    Case("default_alias_observes_earlier_default", '''
        import java.io.FileInputStream
        fun release(raw: FileInputStream = FileInputStream("input.bin"), copy: FileInputStream = raw) {
            copy.close()
        }
        fun f() { release() }
        '''),
    Case("default_flag_observes_explicit_argument", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun release(raw: InputStream, flag: Boolean, cleanup: Boolean = flag) {
            if (cleanup) raw.close()
        }
        fun f() {
            val raw = FileInputStream("input.bin")
            release(raw, true)
        }
        '''),
    Case("default_close_keeps_callee_parameter_identity", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun release(target: InputStream, ignored: Unit = target.close()) {}
        fun f() {
            FileInputStream("outer.bin").use { target ->
                FileInputStream("inner.bin").use { other ->
                    release(other)
                    target.read()
                    other.read() // expect:closed
                }
            }
        }
        '''),
    Case("default_callback_captures_earlier_parameter", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun release(raw: InputStream, cleanup: () -> Unit = { raw.close() }) { cleanup() }
        fun f() {
            val raw = FileInputStream("input.bin")
            release(raw)
        }
        '''),
    Case("default_uses_lexical_capture_at_call_time", '''
        import java.io.FileInputStream
        fun f() {
            FileInputStream("input.bin").use { raw ->
                fun release(ignored: Unit = raw.close()) {}
                release()
                raw.read() // expect:closed
            }
        }
        '''),
    Case("explicit_argument_skips_unused_default", '''
        import java.io.FileInputStream
        fun unused(raw: FileInputStream = FileInputStream("unused.bin")) {}
        fun f() { FileInputStream("input.bin").use { unused(it) } }
        '''),
    Case("default_acquisition_repeats_at_each_call", '''
        import java.io.FileInputStream
        fun open(raw: FileInputStream = FileInputStream("input.bin")): FileInputStream = raw // expect:unclosed
        fun f() {
            open().close()
            open().read()
        }
        '''),
    Case("explicit_argument_effect_precedes_default", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun closed(raw: InputStream): InputStream { raw.close(); return raw }
        fun inspect(raw: InputStream, value: Int = raw.read()) {} // expect:closed
        fun f() { FileInputStream("input.bin").use { inspect(closed(it)) } }
        '''),
    Case("throwing_default_skips_later_defaults_and_body", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun stop(): Unit { throw IllegalStateException("stop") }
        fun release(raw: InputStream, first: Unit = stop(), second: Unit = raw.close()) { raw.close() }
        fun f() {
            val raw = FileInputStream("input.bin") // expect:unclosed
            release(raw)
        }
        '''),
    Case("throwing_later_default_keeps_acquisition_obligation", '''
        import java.io.FileInputStream
        fun stop(): Unit { throw IllegalStateException("stop") }
        fun release(raw: FileInputStream = FileInputStream("input.bin"), done: Unit = stop()) { raw.close() } // expect:unclosed
        fun f() { release() }
        '''),
    Case("default_branch_keeps_unclosed_path", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun release(raw: InputStream, flag: Boolean, done: Unit = if (flag) raw.close() else Unit) {}
        fun f(flag: Boolean) {
            val raw = FileInputStream("input.bin") // expect:unclosed
            release(raw, flag)
        }
        '''),
    Case("if_expression_selects_resource_identity", '''
        import java.io.FileInputStream
        fun f(flag: Boolean) {
            val raw = if (flag) FileInputStream("first.bin") else FileInputStream("second.bin")
            raw.use { it.read() }
        }
        '''),
    Case("if_expression_keeps_default_condition_and_branch", '''
        import java.io.FileInputStream
        import java.io.InputStream
        fun release(raw: InputStream, flag: Boolean = true,
                    done: Unit = if (flag) raw.close() else {}) {}
        fun f() {
            val raw = FileInputStream("input.bin")
            release(raw)
        }
        '''),
    Case("named_helper_arguments_need_binding", '''
        import java.io.InputStream
        fun release(raw: InputStream, done: Unit = raw.close()) {}
        fun f(raw: InputStream) { release(raw = raw) }
        '''),
    Case("omission_before_trailing_lambda_needs_mapping", '''
        import java.io.InputStream
        fun release(raw: InputStream, ignored: Boolean = false, action: () -> Unit = {}) { action() }
        fun f(raw: InputStream) { release(raw) { raw.close() } }
        '''),
    Case("omitted_scalar_default_with_caller_use", '''
        import java.io.FileInputStream
        fun openStream(path: String, flag: Boolean = false): FileInputStream {
            return FileInputStream(path)
        }
        fun safe(path: String) { openStream(path).use { it.read() } }
        '''),
    Case("omitted_scalar_default_keeps_caller_obligation", '''
        import java.io.FileInputStream
        fun openStream(path: String, flag: Boolean = false): FileInputStream {
            return FileInputStream(path) // expect:unclosed
        }
        fun unsafe(path: String) { openStream(path) }
        '''),
    Case("unused_default_acquisition_still_leaks", '''
        import java.io.FileInputStream
        fun ignore(stream: FileInputStream = FileInputStream("default.bin")) { } // expect:unclosed
        fun f() { ignore() }
        '''),
    Case("uncalled_default_does_not_acquire", '''
        import java.io.FileInputStream
        fun ignore(stream: FileInputStream = FileInputStream("default.bin")) { }
        fun f() { }
        '''),
    Case("explicit_argument_skips_default_acquisition", '''
        import java.io.FileInputStream
        fun ignore(stream: FileInputStream = FileInputStream("default.bin")) { }
        fun f(other: FileInputStream) { ignore(other) }
        '''),
    Case("default_uses_prior_argument_in_callee_scope", '''
        import java.io.FileInputStream
        fun close(stream: FileInputStream, alias: FileInputStream = stream) { alias.close() }
        fun f(stream: FileInputStream) {
            val owned = FileInputStream("input.bin")
            close(owned)
        }
        '''),
    Case("default_uses_prior_default_resource", '''
        import java.io.FileInputStream
        fun close(stream: FileInputStream = FileInputStream("default.bin"),
                  alias: FileInputStream = stream) { alias.close() }
        fun f() { close() }
        '''),
    Case("default_uses_extension_receiver", '''
        import java.io.FileInputStream
        fun FileInputStream.closeDefault(alias: FileInputStream = this) { alias.close() }
        fun f() {
            val owned = FileInputStream("input.bin")
            owned.closeDefault()
        }
        '''),
    Case("local_default_captures_owned_resource", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin")
            fun close(alias: FileInputStream = stream) { alias.close() }
            close()
        }
        '''),
    Case("later_default_failure_keeps_prior_acquisition_live", '''
        import java.io.FileInputStream
        fun close(first: FileInputStream = FileInputStream("first.bin"), // expect:unclosed
                  second: FileInputStream = FileInputStream("second.bin")) {
            first.use { second.use { } }
        }
        fun f() { close() }
        '''),
    Case("abrupt_default_prevents_caller_continuation", '''
        import java.io.FileInputStream
        fun ignore(flag: Int = throw IllegalArgumentException()) { }
        fun f() {
            ignore()
            FileInputStream("unreachable.bin")
        }
        '''),
    Case("defaults_preserve_ordered_close_then_read", '''
        import java.io.FileInputStream
        fun ignore(stream: FileInputStream, closed: Unit = stream.close(),
                   value: Int = stream.read()) { } // expect:closed
        fun f() {
            val stream = FileInputStream("input.bin")
            ignore(stream)
        }
        '''),
    Case("default_side_effect_occurs_once_per_call", '''
        import java.io.FileInputStream
        fun f() {
            var count = 0
            fun tick(value: Int = count++) { }
            tick()
            tick()
            if (count != 2) { FileInputStream("unreachable.bin") }
        }
        '''),
    Case("supplied_default_skips_side_effect", '''
        import java.io.FileInputStream
        fun f() {
            var count = 0
            fun tick(value: Int = count++) { }
            tick(0)
            if (count != 0) { FileInputStream("unreachable.bin") }
        }
        '''),
    Case("default_helper_call_keeps_capture_side_effects", '''
        import java.io.FileInputStream
        fun f() {
            var count = 0
            fun next(): Int { count++; return count }
            fun tick(value: Int = next()) { }
            tick()
            if (count != 1) { FileInputStream("unreachable.bin") }
        }
        '''),
    Case("default_helper_call_propagates_abrupt_exit", '''
        import java.io.FileInputStream
        fun fail(): Int = throw IllegalArgumentException()
        fun ignore(flag: Int = fail()) { }
        fun f() {
            ignore()
            FileInputStream("unreachable.bin")
        }
        '''),
    Case("named_argument_skips_earlier_default", '''
        import java.io.FileInputStream
        fun close(flag: Boolean = false, stream: FileInputStream) { stream.close() }
        fun f() {
            val stream = FileInputStream("input.bin")
            close(stream = stream)
        }
        '''),
    Case("named_arguments_preserve_call_order_before_defaults", '''
        import java.io.FileInputStream
        fun f() {
            var order = 0
            fun take(first: Int, second: Int, third: Int = order++) {
                order = order + first + first + second + third
            }
            take(second = order++, first = order++)
            if (order != 7) { FileInputStream("unreachable.bin") }
        }
        '''),
    Case("named_argument_overrides_default_acquisition", '''
        import java.io.FileInputStream
        fun ignore(stream: FileInputStream = FileInputStream("default.bin")) { }
        fun f(other: FileInputStream) { ignore(stream = other) }
        '''),
    Case("trailing_lambda_binds_after_omitted_default", '''
        import java.io.FileInputStream
        fun invoke(flag: Boolean = false, block: () -> Unit) { block() }
        fun f() { invoke { FileInputStream("input.bin") } } // expect:unclosed
        '''),
    Case("default_callback_captures_prior_parameter", '''
        import java.io.FileInputStream
        fun close(stream: FileInputStream, cleanup: () -> Unit = { stream.close() }) { cleanup() }
        fun f() {
            val stream = FileInputStream("input.bin")
            close(stream)
        }
        '''),
    Case("transitive_helper_default_transfer_still_leaks", '''
        import java.io.FileInputStream
        fun open(stream: FileInputStream = FileInputStream("default.bin")): FileInputStream = stream // expect:unclosed
        fun forward(): FileInputStream = open()
        fun f() { forward() }
        '''),
    Case("transitive_helper_default_transfer_closes_with_use", '''
        import java.io.FileInputStream
        fun open(stream: FileInputStream = FileInputStream("default.bin")): FileInputStream = stream
        fun forward(): FileInputStream = open()
        fun f() { forward().use { it.read() } }
        '''),
)

DEFAULT_ARGUMENT_UNSUPPORTED_CASES = (
    Case("missing_required_parameter", '''
        fun helper(required: Int, optional: Int = 1) {}
        fun f() { helper() }
        '''),
    Case("extra_positional_parameter", '''
        fun helper(optional: Int = 1) {}
        fun f() { helper(1, 2) }
        '''),
    Case("vararg_helper_needs_argument_mapping", '''
        fun helper(vararg values: Int) {}
        fun f() { helper(1) }
        '''),
    Case("self_referencing_default_is_not_outer_binding", '''
        import java.io.InputStream
        fun f(raw: InputStream) {
            fun release(raw: InputStream = raw) { raw.close() }
            release()
        }
        '''),
    Case("later_default_parameter_is_uninitialized", '''
        fun helper(first: Int = second, second: Int = 1) {}
        fun f() { helper() }
        '''),
    Case("abrupt_default_is_not_a_body_return", '''
        fun helper(first: Unit = return) {}
        fun f() { helper() }
        '''),
    Case("overloaded_default_helper_needs_resolution", '''
        import java.io.FileInputStream
        fun release(raw: FileInputStream) {}
        fun release(raw: FileInputStream, flag: Boolean = false) { raw.close() }
        fun f() { val raw = FileInputStream("input.bin"); release(raw) }
        '''),
    Case("helper_missing_required_parameter_is_incomplete", '''
        import java.io.FileInputStream
        fun open(path: String, required: Boolean): FileInputStream = FileInputStream(path)
        fun f() { open("input.bin").use { it.read() } }
        '''),
    Case("helper_extra_argument_is_incomplete", '''
        import java.io.FileInputStream
        fun open(path: String, flag: Boolean = false): FileInputStream = FileInputStream(path)
        fun f() { open("input.bin", true, false).use { it.read() } }
        '''),
    Case("helper_unknown_named_argument_is_incomplete", '''
        import java.io.FileInputStream
        fun open(path: String, flag: Boolean = false): FileInputStream = FileInputStream(path)
        fun f() { open(unknown = "input.bin").use { it.read() } }
        '''),
    Case("helper_duplicate_named_argument_is_incomplete", '''
        import java.io.FileInputStream
        fun open(path: String, flag: Boolean = false): FileInputStream = FileInputStream(path)
        fun f() { open(path = "one.bin", path = "two.bin").use { it.read() } }
        '''),
)

# Wrapping a stream preserves the backing resource's obligation. Closing the
# wrapper closes that resource; returning a wrapper transfers it. Construction
# can fail before use starts: invalid buffer sizes and unsupported charset names
# must leave the original handle open unless an outer use/finally closes it.
WRAPPER_CASES = (
    Case("buffered_input_use", '''
        import java.io.FileInputStream
        fun f(): Int = FileInputStream("input.bin").buffered().use { it.read() }
        '''),
    Case("buffered_output_use", '''
        import java.io.FileOutputStream
        fun f() { FileOutputStream("output.bin").buffered().use { it.write(1) } }
        '''),
    Case("buffered_reader_use", '''
        import java.io.FileReader
        fun f(): String? = FileReader("input.txt").buffered().use { it.readLine() }
        '''),
    Case("buffered_writer_use", '''
        import java.io.FileWriter
        fun f() { FileWriter("output.txt").buffered().use { it.write("value") } }
        '''),
    Case("reader_buffer_chain", '''
        import java.io.FileInputStream
        fun f(): String? = FileInputStream("input.txt").reader().buffered().use { it.readLine() }
        '''),
    Case("buffered_reader_extension", '''
        import java.io.FileInputStream
        fun f(): String? = FileInputStream("input.txt").bufferedReader().use { it.readLine() }
        '''),
    Case("writer_buffer_chain", '''
        import java.io.FileOutputStream
        fun f() { FileOutputStream("output.txt").writer().buffered().use { it.write("value") } }
        '''),
    Case("buffered_writer_extension", '''
        import java.io.FileOutputStream
        fun f() { FileOutputStream("output.txt").bufferedWriter().use { it.write("value") } }
        '''),
    Case("wrapper_constructor_import_alias", '''
        import java.io.FileInputStream
        import java.io.BufferedInputStream as Buffer
        fun f(): Int = Buffer(FileInputStream("input.bin")).use { it.read() }
        '''),
    Case("reader_constructor_chain", '''
        import java.io.FileInputStream
        import java.io.InputStreamReader
        import java.io.BufferedReader
        fun f(): String? = BufferedReader(InputStreamReader(FileInputStream("input.txt"))).use { it.readLine() }
        '''),
    Case("writer_constructor_chain", '''
        import java.io.FileOutputStream
        import java.io.OutputStreamWriter
        import java.io.BufferedWriter
        fun f() {
            BufferedWriter(OutputStreamWriter(FileOutputStream("output.txt"))).use { it.write("value") }
        }
        '''),
    Case("buffered_resource_leaks_at_acquisition", '''
        import java.io.FileInputStream
        fun f() {
            val raw = FileInputStream("input.bin") // expect:unclosed
            val buffered = raw.buffered()
        }
        '''),
    Case("wrapper_close_invalidates_raw_alias", '''
        import java.io.FileInputStream
        fun f(): Int {
            val raw = FileInputStream("input.bin")
            val buffered = raw.buffered()
            buffered.close()
            return raw.read() // expect:closed
        }
        '''),
    Case("raw_close_invalidates_wrapper", '''
        import java.io.FileInputStream
        fun f(): Int {
            val raw = FileInputStream("input.bin")
            val buffered = raw.buffered()
            raw.close()
            return buffered.read() // expect:closed
        }
        '''),
    Case("noncallable_local_does_not_shadow_extension", '''
        import java.io.FileInputStream
        fun f(): Int {
            val raw = FileInputStream("input.bin")
            val buffered = raw.buffered()
            val another = raw.buffered()
            another.close()
            return buffered.read() // expect:closed
        }
        '''),
    Case("wrapper_escape_from_use", '''
        import java.io.FileInputStream
        import java.io.BufferedInputStream
        fun f(): BufferedInputStream = FileInputStream("input.bin").use {
            it.buffered() // expect:escape
        }
        '''),
    Case("returned_wrapper_transfers_backing_resource", '''
        import java.io.FileInputStream
        import java.io.BufferedInputStream
        fun f(): BufferedInputStream {
            val raw = FileInputStream("input.bin")
            return BufferedInputStream(raw)
        }
        '''),
    Case("helper_returns_wrapper_identity", '''
        import java.io.FileInputStream
        import java.io.InputStream
        import java.io.BufferedInputStream
        fun buffer(raw: InputStream): BufferedInputStream = BufferedInputStream(raw)
        fun f(): Int = buffer(FileInputStream("input.bin")).use { it.read() }
        '''),
    Case("selected_buffered_extension_body_wins", '''
        import java.io.FileInputStream
        fun FileInputStream.buffered(): FileInputStream {
            this.close()
            return this
        }
        fun f(): Int {
            val raw = FileInputStream("input.bin")
            val copy = raw.buffered()
            return copy.read() // expect:closed
        }
        '''),
    Case("dynamic_buffer_size_failure_leaks", '''
        import java.io.FileInputStream
        fun f(size: Int) {
            val raw = FileInputStream("input.bin") // expect:unclosed
            raw.buffered(size).close()
        }
        '''),
    Case("dynamic_buffer_size_outer_use", '''
        import java.io.FileInputStream
        fun f(size: Int) {
            FileInputStream("input.bin").use { raw -> raw.buffered(size).use { it.read() } }
        }
        '''),
    Case("invalid_buffer_size_never_enters_use", '''
        import java.io.FileInputStream
        fun f() {
            val raw = FileInputStream("input.bin") // expect:unclosed
            raw.buffered(0).use { raw.close() }
        }
        '''),
    Case("invalid_buffer_size_catch_closes", '''
        import java.io.FileInputStream
        fun f() {
            val raw = FileInputStream("input.bin")
            try { raw.buffered(0) }
            catch (problem: IllegalArgumentException) { raw.close() }
        }
        '''),
    Case("negative_buffer_size_catch_closes", '''
        import java.io.FileInputStream
        import java.io.BufferedInputStream
        fun f() {
            val raw = FileInputStream("input.bin")
            try { BufferedInputStream(raw, -1) }
            catch (problem: IllegalArgumentException) { raw.close() }
        }
        '''),
    Case("positive_buffer_size_use", '''
        import java.io.FileInputStream
        fun f(): Int = FileInputStream("input.bin").buffered(bufferSize = 4096).use { it.read() }
        '''),
    Case("already_buffered_does_not_reallocate", '''
        import java.io.FileInputStream
        fun f(): Int = FileInputStream("input.bin").buffered().buffered(0).use { it.read() }
        '''),
    Case("unsupported_charset_constructor_leaks", '''
        import java.io.FileInputStream
        import java.io.InputStreamReader
        fun f(charsetName: String) {
            val raw = FileInputStream("input.txt") // expect:unclosed
            InputStreamReader(raw, charsetName).use { it.read() }
        }
        '''),
    Case("charset_constructor_outer_use", '''
        import java.io.FileInputStream
        import java.io.InputStreamReader
        fun f(charsetName: String) {
            FileInputStream("input.txt").use { raw -> InputStreamReader(raw, charsetName).use { it.read() } }
        }
        '''),
    Case("charset_constructor_failure_catch", '''
        import java.io.FileInputStream
        import java.io.InputStreamReader
        import java.io.UnsupportedEncodingException
        fun f(charsetName: String) {
            val raw = FileInputStream("input.txt")
            try { InputStreamReader(raw, charsetName).close() }
            catch (problem: UnsupportedEncodingException) { raw.close() }
        }
        '''),
    Case("standard_charset_reader_use", '''
        import java.io.FileInputStream
        fun f(): Int = FileInputStream("input.txt").reader(Charsets.UTF_8).use { it.read() }
        '''),
    Case("standard_charset_literal_constructor", '''
        import java.io.FileInputStream
        import java.io.InputStreamReader
        fun f(): Int = InputStreamReader(FileInputStream("input.txt"), "UTF-8").use { it.read() }
        '''),
    Case("standard_charset_import_alias", '''
        import java.io.FileOutputStream
        import java.io.OutputStreamWriter
        import java.nio.charset.StandardCharsets as Encoding
        fun f() { OutputStreamWriter(FileOutputStream("output.txt"), Encoding.UTF_8).use { it.write("value") } }
        '''),
    Case("buffered_extension_import_alias", '''
        import java.io.FileInputStream
        import kotlin.io.buffered as wrap
        fun f(): Int = FileInputStream("input.bin").wrap().use { it.read() }
        '''),
    Case("wrapper_wildcard_constructor_import", '''
        import java.io.*
        fun f(): Int = BufferedInputStream(FileInputStream("input.bin")).use { it.read() }
        '''),
    Case("in_memory_wrapper_has_no_file_obligation", '''
        import java.io.BufferedReader
        import java.io.StringReader
        class Example { val text = BufferedReader(StringReader("value")) }
        fun f(): String? = BufferedReader(StringReader("value")).readLine()
        '''),
    Case("unrelated_wrapper_does_not_close_selected_resource", '''
        import java.io.FileInputStream
        fun f() {
            val raw = FileInputStream("first.bin") // expect:unclosed
            FileInputStream("second.bin").use { other -> other.buffered().close() }
        }
        '''),
    Case("wrapper_lexical_decoys", '''
        fun f(): String {
            // FileInputStream("unused").buffered().read()
            return "BufferedReader(FileReader(input)).close()"
        }
        '''),
)
NETWORK_CASES = (
    Case("accepted_socket_from_borrowed_listener_is_owned", '''
        import java.net.ServerSocket
        fun f(listener: ServerSocket) {
            val client = listener.accept() // expect:unclosed
        }
        '''),
    Case("closing_listener_does_not_close_accepted_socket", '''
        import java.net.ServerSocket
        fun f() {
            ServerSocket(8080).use { listener ->
                val client = listener.accept() // expect:unclosed
            }
        }
        '''),
    Case("closing_client_does_not_close_listener", '''
        import java.net.ServerSocket
        fun f() {
            val listener = ServerSocket(8080) // expect:unclosed
            listener.accept().use { client -> client.getOutputStream().write(1) }
        }
        '''),
    Case("accepted_socket_nested_use_closes_both", '''
        import java.net.ServerSocket
        fun f() {
            ServerSocket(8080).use { listener ->
                listener.accept().use { client -> client.getInputStream().read() }
            }
        }
        '''),
    Case("accepted_return_misses_listener_close_failure", '''
        import java.net.ServerSocket
        import java.net.Socket
        fun f(): Socket = ServerSocket(8080).use { listener -> listener.accept() } // expect:unclosed
        '''),
    Case("accepted_socket_transfers_from_borrowed_listener", '''
        import java.net.ServerSocket
        import java.net.Socket
        fun f(listener: ServerSocket): Socket = listener.accept()
        '''),
    Case("accept_failure_before_client_use_leaves_listener", '''
        import java.net.ServerSocket
        fun f() {
            val listener = ServerSocket(8080) // expect:unclosed
            listener.accept().use { client -> client.getInputStream().read() }
            listener.close()
        }
        '''),
    Case("accepted_socket_finally_closes_listener_and_client", '''
        import java.net.ServerSocket
        fun f() {
            val listener = ServerSocket(8080)
            try {
                listener.accept().use { client -> client.getOutputStream().write(1) }
            } finally {
                listener.close()
            }
        }
        '''),
    Case("accept_on_closed_listener_cannot_create_client", '''
        import java.net.ServerSocket
        fun f() {
            val listener = ServerSocket(8080)
            listener.close()
            listener.accept() // expect:closed
        }
        '''),
    Case("accepted_stream_close_preserves_listener", '''
        import java.net.ServerSocket
        fun f() {
            ServerSocket(8080).use { listener ->
                listener.accept().use { first -> first.getInputStream().close() }
                listener.accept().use { second -> second.getOutputStream().write(1) }
            }
        }
        '''),
    Case("accepted_helper_transfers_client_to_caller", '''
        import java.net.ServerSocket
        import java.net.Socket
        fun acceptOne(listener: ServerSocket): Socket = listener.accept() // expect:unclosed
        fun f(listener: ServerSocket) { val client = acceptOne(listener) }
        '''),
    Case("accepted_helper_caller_use_closes_client", '''
        import java.net.ServerSocket
        import java.net.Socket
        fun acceptOne(listener: ServerSocket): Socket = listener.accept()
        fun f(listener: ServerSocket) {
            acceptOne(listener).use { it.getInputStream().bufferedReader().readLine() }
        }
        '''),
    Case("socket_stream_getter_failure_io_catch_closes_socket", '''
        import java.io.IOException
        import java.net.Socket
        fun f() {
            val socket = Socket("localhost", 8080)
            try {
                socket.getInputStream().use { it.read() }
            } catch (failure: IOException) {
                socket.close()
            }
        }
        '''),
    Case("socket_shutdown_is_not_close", '''
        import java.net.Socket
        fun f() {
            val socket = Socket("localhost", 8080) // expect:unclosed
            socket.shutdownOutput()
        }
        '''),
    Case("borrowed_socket_stream_does_not_invent_local_ownership", '''
        import java.net.Socket
        fun f(socket: Socket) { val input = socket.getInputStream() }
        '''),
    Case("native_accept_member_wins_over_same_named_extension", '''
        import java.net.ServerSocket
        import java.net.Socket
        fun ServerSocket.accept(): Socket = Socket("localhost", 8080)
        fun f(listener: ServerSocket) {
            val client = listener.accept() // expect:unclosed
        }
        '''),
    Case("socket_stream_use_closes_socket", '''
        import java.net.Socket
        fun f() {
            Socket("localhost", 8080).use { socket -> socket.getInputStream().use { it.read() } }
        }
        '''),
    Case("socket_timeout_catch_can_acquire_unclosed_socket", '''
        import java.net.ServerSocket
        import java.net.Socket
        import java.net.SocketTimeoutException
        fun f(listener: ServerSocket) {
            try { listener.accept().close() }
            catch (timeout: SocketTimeoutException) {
                Socket("localhost", 8080) // expect:unclosed
            }
        }
        '''),
    Case("socket_timeout_catch_can_manage_socket", '''
        import java.net.ServerSocket
        import java.net.Socket
        import java.net.SocketTimeoutException
        fun f(listener: ServerSocket) {
            try { listener.accept().close() }
            catch (timeout: SocketTimeoutException) {
                Socket("localhost", 8080).use { it.getInputStream().read() }
            }
        }
        '''),
    Case("interrupted_io_catch_can_acquire_unclosed_socket", '''
        import java.io.InterruptedIOException
        import java.net.ServerSocket
        import java.net.Socket
        fun f(listener: ServerSocket) {
            try { listener.accept().close() }
            catch (interrupted: InterruptedIOException) {
                Socket("localhost", 8080) // expect:unclosed
            }
        }
        '''),
    Case("socket_exception_catch_can_acquire_unclosed_socket", '''
        import java.net.ServerSocket
        import java.net.Socket
        import java.net.SocketException
        fun f(listener: ServerSocket) {
            try { listener.accept().close() }
            catch (failure: SocketException) {
                Socket("localhost", 8080) // expect:unclosed
            }
        }
        '''),
    Case("runtime_catch_does_not_handle_io_family", '''
        import java.net.ServerSocket
        import java.net.Socket
        fun f(listener: ServerSocket) {
            try { listener.accept().close() }
            catch (failure: RuntimeException) { Socket("localhost", 8080) }
        }
        '''),
    Case("rethrow_preserves_previously_caught_subtypes", '''
        import java.io.IOException
        import java.net.ServerSocket
        import java.net.Socket
        import java.net.SocketTimeoutException
        fun f(listener: ServerSocket) {
            try {
                try { listener.accept().close() }
                catch (timeout: SocketTimeoutException) { }
                catch (failure: IOException) { val alias = failure; throw alias }
            } catch (alreadyHandled: SocketTimeoutException) {
                Socket("localhost", 8080)
            }
        }
        '''),
    Case("rethrow_preserves_narrowed_timeout_parent", '''
        import java.io.InterruptedIOException
        import java.net.ServerSocket
        import java.net.Socket
        import java.net.SocketTimeoutException
        fun f(listener: ServerSocket) {
            try {
                try { listener.accept().close() }
                catch (timeout: SocketTimeoutException) { val alias = timeout; throw alias }
            } catch (interrupted: InterruptedIOException) {
                Socket("localhost", 8080) // expect:unclosed
            }
        }
        '''),
    Case("explicit_io_exception_is_not_an_unknown_subtype", '''
        import java.io.IOException
        import java.net.Socket
        import java.net.SocketTimeoutException
        fun f() {
            try { throw IOException("exact") }
            catch (timeout: SocketTimeoutException) { Socket("localhost", 8080) }
        }
        '''),
    Case("exact_throwable_does_not_enter_exception_subtypes", '''
        import java.net.Socket
        fun runtime() {
            try { throw Throwable("exact") }
            catch (failure: RuntimeException) { Socket("localhost", 8080) }
        }
        fun ordinary() {
            try { throw Throwable("exact") }
            catch (failure: Exception) { Socket("localhost", 8080) }
        }
        '''),
    Case("timeout_and_io_catches_discharge_listener", '''
        import java.io.IOException
        import java.net.ServerSocket
        import java.net.SocketTimeoutException
        fun f() {
            val listener = ServerSocket(8080)
            try { listener.accept().close() }
            catch (timeout: SocketTimeoutException) { listener.close() }
            catch (failure: IOException) { listener.close() }
            listener.close()
        }
        '''),
)
GZIP_CASES = (
    Case("gzip_borrowed_input_still_owns_inflater", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun f(raw: InputStream) { GZIPInputStream(raw) } // expect:unclosed
        '''),
    Case("gzip_borrowed_output_still_owns_deflater", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun f(raw: OutputStream) { GZIPOutputStream(raw) } // expect:unclosed
        '''),
    Case("closing_backing_file_does_not_release_inflater", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f() {
            FileInputStream("input.gz").use { raw ->
                val gzip = GZIPInputStream(raw) // expect:unclosed
                raw.close()
            }
        }
        '''),
    Case("gzip_helper_transfers_owned_wrapper", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun wrap(raw: InputStream): GZIPInputStream = GZIPInputStream(raw)
        fun f(raw: InputStream) { wrap(raw).use { it.read() } }
        '''),
    Case("gzip_helper_return_does_not_discharge_caller", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun wrap(raw: InputStream): GZIPInputStream = GZIPInputStream(raw) // expect:unclosed
        fun f(raw: InputStream) { val gzip = wrap(raw) }
        '''),
    Case("gzip_finish_keeps_deflater_obligation", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun f(raw: OutputStream) {
            val gzip = GZIPOutputStream(raw) // expect:unclosed
            gzip.finish()
        }
        '''),
    Case("gzip_alias_close_is_idempotent", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun f(raw: OutputStream) {
            GZIPOutputStream(raw).use { gzip ->
                val alias = gzip
                alias.close()
                gzip.close()
            }
        }
        '''),
    Case("gzip_close_member_wins_over_empty_extension", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun GZIPOutputStream.close() { }
        fun f(raw: OutputStream) { GZIPOutputStream(raw).close() }
        '''),
    Case("gzip_string_write_extension_has_no_native_overload", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun GZIPOutputStream.write(value: String) { this.close() }
        fun f(raw: OutputStream) { GZIPOutputStream(raw).write("done") }
        '''),
    Case("gzip_zero_argument_write_keeps_extension_dispatch", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun GZIPOutputStream.write() { this.close() }
        fun f(raw: OutputStream) { GZIPOutputStream(raw).write() }
        '''),
    Case("gzip_read_text_keeps_kotlin_extension_dispatch", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun GZIPInputStream.readText(): String { this.close(); return "done" }
        fun f(raw: InputStream) { GZIPInputStream(raw).readText() }
        '''),
    Case("gzip_read_bytes_keeps_kotlin_extension_dispatch", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun GZIPInputStream.readBytes(): ByteArray { this.close(); return byteArrayOf() }
        fun f(raw: InputStream) { GZIPInputStream(raw).readBytes() }
        '''),
    Case("gzip_byte_array_write_member_wins_over_extension", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun GZIPOutputStream.write(value: ByteArray) { this.close() }
        fun f(raw: OutputStream, bytes: ByteArray) {
            val gzip = GZIPOutputStream(raw) // expect:unclosed
            gzip.write(bytes)
        }
        '''),
    Case("owned_file_is_independent_of_borrowed_gzip_close", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f(raw: FileInputStream) {
            GZIPInputStream(raw).close()
            FileInputStream("other.gz").use { owned ->
                GZIPInputStream(owned).use { it.read() }
            }
        }
        '''),
    Case("gzip_sibling_close_invalidates_shared_output", '''
        import java.io.FileOutputStream
        import java.util.zip.GZIPOutputStream
        fun f() {
            FileOutputStream("output.gz").use { raw ->
                GZIPOutputStream(raw).use { first ->
                    GZIPOutputStream(raw).use { second ->
                        first.close()
                        second.write(1) // expect:closed
                    }
                }
            }
        }
        '''),
    Case("gzip_sibling_close_does_not_release_other_deflater", '''
        import java.io.FileOutputStream
        import java.util.zip.GZIPOutputStream
        fun f() {
            FileOutputStream("output.gz").use { raw ->
                GZIPOutputStream(raw).use { first ->
                    val second = GZIPOutputStream(raw) // expect:unclosed
                    first.close()
                }
            }
        }
        '''),
    Case("separate_gzip_streams_have_independent_lifetimes", '''
        import java.io.FileOutputStream
        import java.util.zip.GZIPOutputStream
        fun f() {
            FileOutputStream("one.gz").use { one ->
                FileOutputStream("two.gz").use { two ->
                    GZIPOutputStream(one).use { first ->
                        GZIPOutputStream(two).use { second ->
                            first.close()
                            second.write(1)
                        }
                    }
                }
            }
        }
        '''),
    Case("gzip_buffered_reader_closes_compression_and_backing", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream as Compressed
        fun f() {
            FileInputStream("input.gz").use { raw ->
                Compressed(raw).bufferedReader().use { it.readLine() }
            }
        }
        '''),
    Case("gzip_output_size_and_flush_overload", '''
        import java.io.FileOutputStream
        import java.util.zip.GZIPOutputStream
        fun f(size: Int, syncFlush: Boolean) {
            FileOutputStream("output.gz").use { raw ->
                GZIPOutputStream(raw, size, syncFlush).use { it.write(1) }
            }
        }
        '''),
    Case("gzip_flush_boolean_is_not_a_buffer_size", '''
        import java.io.FileOutputStream
        import java.io.IOException
        import java.util.zip.GZIPOutputStream
        fun f(syncFlush: Boolean) {
            val raw = FileOutputStream("output.gz")
            try { GZIPOutputStream(raw, syncFlush).use { it.write(1) } }
            catch (failure: IOException) { raw.close() }
        }
        '''),
    Case("gzip_invalid_size_does_not_run_use_callback", '''
        import java.io.FileInputStream
        import java.io.FileOutputStream
        import java.io.IOException
        import java.util.zip.GZIPOutputStream
        fun f() {
            val raw = FileOutputStream("output.gz") // expect:unclosed
            try {
                GZIPOutputStream(raw, 0, true).use { FileInputStream("unreachable") }
            } catch (failure: IOException) { raw.close() }
        }
        '''),
    Case("gzip_known_invalid_size_only_throws_argument_error", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f() {
            val raw = FileInputStream("input.gz")
            try { GZIPInputStream(raw, 0).use { it.read() } }
            catch (failure: IllegalArgumentException) { raw.close() }
        }
        '''),
    Case("gzip_unknown_size_needs_more_than_io_cleanup", '''
        import java.io.FileOutputStream
        import java.io.IOException
        import java.util.zip.GZIPOutputStream
        fun f(size: Int) {
            val raw = FileOutputStream("output.gz") // expect:unclosed
            try { GZIPOutputStream(raw, size).use { it.write(1) } }
            catch (failure: IOException) { raw.close() }
        }
        '''),
    Case("gzip_finish_member_wins_over_closing_extension", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun GZIPOutputStream.finish() { close() }
        fun f(raw: OutputStream) {
            val gzip = GZIPOutputStream(raw) // expect:unclosed
            gzip.finish()
        }
        '''),
    Case("nested_gzip_failure_keeps_inner_inflater_obligation", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f() {
            FileInputStream("input.gz.gz").use { raw ->
                val inner = GZIPInputStream(raw) // expect:unclosed
                GZIPInputStream(inner).use { it.read() }
            }
        }
        '''),
    Case("nested_gzip_use_closes_both_inflaters", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f() {
            FileInputStream("input.gz.gz").use { raw ->
                GZIPInputStream(raw).use { inner ->
                    GZIPInputStream(inner).use { it.read() }
                }
            }
        }
        '''),
)
BY_NAME = {case.name: case for case in (*CASES, *DEFAULT_ARGUMENT_CASES, *WRAPPER_CASES, *NETWORK_CASES, *GZIP_CASES)}

UNRELATED_CATCH_CASES = (
    Case("unrelated_custom_catch", '''
        class DomainFailure : Exception()
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { println(failure.message) }
        }
        '''),
    Case("unrelated_sync_cancellation_catch", '''
        import kotlinx.coroutines.CancellationException
        fun f() {
            try { throw CancellationException("cancelled") }
            catch (failure: CancellationException) { println(failure.message) }
        }
        '''),
    Case("unrelated_catch_preserves_handler_assignment", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            var shouldOpen = true
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { shouldOpen = false }
            if (shouldOpen) { FileInputStream("input.bin") }
        }
        '''),
    Case("unrelated_catch_preserves_return", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { return }
            FileInputStream("input.bin")
        }
        '''),
    Case("unrelated_catch_preserves_finally_return", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { println("handled") }
            finally { return }
            FileInputStream("input.bin")
        }
        '''),
    Case("unrelated_catch_does_not_execute_unused_helper", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun open() = FileInputStream("input.bin")
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { println("handled") }
        }
        '''),
    Case("unrelated_catch_keeps_independent_resource_obligations", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun ordinary() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { println("handled") }
        }
        fun leaked() { FileInputStream("input.bin") } // expect:unclosed
        fun closed() { FileInputStream("input.bin").use { it.read() } }
        '''),
    Case("unrelated_catch_with_file_value", '''
        import java.io.File
        class DomainFailure : Exception()
        fun f() {
            val path = File("input.bin")
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { println(path) }
        }
        '''),
    Case("unrelated_catch_shadowed_auto_closeable", '''
        class DomainFailure : Exception()
        class AutoCloseable { fun close() { } }
        fun f(value: AutoCloseable) {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { value.close() }
        }
        '''),
    Case("pure_recursive_helper_after_closed_resource", '''
        import java.io.FileInputStream
        fun tick(n: Int): Int {
            if (n > 0) { return tick(n - 1) }
            return 0
        }
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
            tick(2)
        }
        '''),
    Case("pure_nested_recursive_helper_after_closed_resource", '''
        import java.io.FileInputStream
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
            fun tick(n: Int): Int {
                if (n > 0) { return tick(n - 1) }
                return 0
            }
            tick(2)
        }
        '''),
    Case("pure_recursive_helper_with_unrelated_borrowed_resource", '''
        import java.io.Closeable
        fun tick(n: Int): Int {
            if (n > 0) { return tick(n - 1) }
            return 0
        }
        fun f(stream: Closeable) { tick(2) }
        '''),
    Case("known_catch_recursive_helper_after_closed_resource", '''
        import java.io.FileInputStream
        fun tick(n: Int): Int {
            try { throw IllegalArgumentException("fixed") }
            catch (failure: IllegalArgumentException) {
                if (n > 0) { return tick(n - 1) }
            }
            return 0
        }
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
            tick(2)
        }
        '''),
    Case("pure_recursive_helper_with_unused_catch_callback", '''
        class DomainFailure : Exception()
        fun tick(n: Int): Int {
            val unused = {
                try { throw DomainFailure() }
                catch (failure: DomainFailure) { println(failure) }
            }
            if (n > 0) { return tick(n - 1) }
            return 0
        }
        fun f() { tick(2) }
        '''),
)

UNRESOLVED_CATCH_CASES = (
    Case("unknown_catch_with_live_resource", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            val stream = FileInputStream("input.bin")
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { stream.close() }
        }
        '''),
    Case("unknown_catch_with_closed_resource", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { stream.read() }
        }
        '''),
    Case("unknown_catch_with_borrowed_resource", '''
        import java.io.Closeable
        class DomainFailure : Exception()
        fun f(stream: Closeable) {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { stream.close() }
        }
        '''),
    Case("unknown_catch_with_default_auto_closeable", '''
        class DomainFailure : Exception()
        fun f(stream: AutoCloseable) {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { stream.close() }
        }
        '''),
    Case("unknown_catch_with_kotlin_auto_closeable", '''
        class DomainFailure : Exception()
        fun f(stream: kotlin.AutoCloseable) {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { stream.close() }
        }
        '''),
    Case("unknown_catch_in_helper_with_closed_capture", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
            fun inspect() {
                try { throw DomainFailure() }
                catch (failure: DomainFailure) { stream.read() }
            }
            inspect()
        }
        '''),
    Case("unknown_catch_borrows_listener", '''
        import java.net.ServerSocket
        class DomainFailure : Exception()
        fun f(listener: ServerSocket) {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { listener.accept().close() }
        }
        '''),
    Case("unknown_catch_handler_acquires", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { FileInputStream("input.bin") }
        }
        '''),
    Case("unknown_catch_finally_acquires", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { return }
            finally { FileInputStream("input.bin").use { it.read() } }
        }
        '''),
    Case("unknown_catch_later_acquires", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { println("handled") }
            FileInputStream("input.bin")
        }
        '''),
    Case("unknown_catch_transitive_helper_acquires", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun leaf() = FileInputStream("input.bin")
        fun middle() = leaf()
        fun f() {
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { middle().close() }
        }
        '''),
    Case("unknown_catch_callback_acquires", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            val open = { FileInputStream("input.bin") }
            try { throw DomainFailure() }
            catch (failure: DomainFailure) { open().close() }
        }
        '''),
    Case("unknown_catch_rethrow_retains_outer_uncertainty", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            try {
                try { throw DomainFailure() }
                catch (failure: DomainFailure) { throw failure }
            } catch (failure: Exception) { FileInputStream("input.bin") }
        }
        '''),
    Case("unknown_catch_in_transitive_helper_with_closed_capture", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        fun f() {
            val stream = FileInputStream("input.bin")
            stream.close()
            fun inspect() {
                try { throw DomainFailure() }
                catch (failure: DomainFailure) { stream.read() }
            }
            fun middle() { inspect() }
            middle()
        }
        '''),
    Case("unknown_helper_catch_reaches_acquiring_caller", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        class OtherFailure : Exception()
        fun fail() {
            try { throw DomainFailure() }
            catch (failure: OtherFailure) { println("handled") }
        }
        fun f() {
            try { fail() }
            catch (failure: DomainFailure) { FileInputStream("input.bin") }
        }
        '''),
    Case("unknown_helper_throw_type_reaches_earlier_caller", '''
        import java.io.FileInputStream
        import java.sql.SQLException
        fun f() {
            try { fail() }
            catch (failure: SQLException) { FileInputStream("input.bin") }
        }
        fun fail() {
            try { throw SQLException("database") }
            catch (failure: IllegalArgumentException) { println("handled") }
        }
        '''),
    Case("unknown_transitive_helper_catch_reaches_acquiring_caller", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        class OtherFailure : Exception()
        fun f() {
            try { middle() }
            catch (failure: DomainFailure) { FileInputStream("input.bin") }
        }
        fun middle() { fail() }
        fun fail() {
            try { throw DomainFailure() }
            catch (failure: OtherFailure) { println("handled") }
        }
        '''),
    Case("unknown_helper_callback_alias_reaches_acquiring_caller", '''
        import java.io.FileInputStream
        class DomainFailure : Exception()
        class OtherFailure : Exception()
        fun fail() {
            val callback = {
                try { throw DomainFailure() }
                catch (failure: OtherFailure) { println(failure) }
            }
            val invoke = callback
            invoke()
        }
        fun f() {
            try { fail() }
            catch (failure: DomainFailure) { FileInputStream("input.bin") }
        }
        '''),
)

UNSUPPORTED_CASES = (
    Case("unknown_resource_argument", '''
        import java.io.FileInputStream
        fun f(action: (FileInputStream) -> Unit) {
            val stream = FileInputStream("input.bin")
            action(stream)
        }
        '''),
    Case("unknown_callback_captures_resource", '''
        import java.io.FileInputStream
        fun f(action: (() -> Unit) -> Unit) {
            val stream = FileInputStream("input.bin")
            action { stream.close() }
        }
        '''),
    Case("unknown_heap_ownership", '''
        import java.io.FileInputStream
        fun f(handles: MutableMap<String, FileInputStream>) {
            val stream = FileInputStream("input.bin")
            handles["selected"] = stream
        }
        '''),
    Case("external_buffered_extension_is_not_stdlib", '''
        import java.io.FileInputStream
        import application.buffered
        fun f() {
            val raw = FileInputStream("input.bin")
            raw.buffered().use { it.read() }
        }
        '''),
    Case("callable_buffered_binding_is_not_stdlib", '''
        import java.io.FileInputStream
        fun f() {
            val buffered: FileInputStream.() -> FileInputStream = { this }
            val raw = FileInputStream("input.bin")
            raw.buffered().use { it.read() }
        }
        '''),
    Case("socket_channel_ownership_remains_incomplete", '''
        import java.net.Socket
        fun f() {
            Socket("localhost", 8080).use { socket -> socket.getChannel() }
        }
        '''),
    Case("borrowed_listener_channel_ownership_remains_incomplete", '''
        import java.net.ServerSocket
        fun f(listener: ServerSocket) {
            listener.getChannel().accept()
        }
        '''),
    Case("unknown_io_catch_hierarchy_remains_incomplete", '''
        import application.CustomIOException
        import java.net.ServerSocket
        import java.net.Socket
        fun f(listener: ServerSocket) {
            try { listener.accept().close() }
            catch (failure: CustomIOException) { Socket("localhost", 8080) }
        }
        '''),
    Case("unmodeled_compression_wrapper_remains_incomplete", '''
        import java.io.FileInputStream
        import java.util.zip.InflaterInputStream
        fun f() { InflaterInputStream(FileInputStream("input.deflate")).use { it.read() } }
        '''),
    Case("unresolved_gzip_backing_remains_incomplete", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun f(factory: () -> InputStream) { GZIPInputStream(factory()).use { it.read() } }
        '''),
    Case("custom_gzip_constructor_with_owned_stream_remains_incomplete", '''
        import java.io.FileInputStream
        import application.GZIPInputStream
        fun f() { GZIPInputStream(FileInputStream("input.gz")).use { it.read() } }
        '''),
    Case("borrowed_backing_close_before_gzip_needs_alias_identity", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun f(raw: InputStream) {
            raw.close()
            GZIPInputStream(raw).use { it.read() }
        }
        '''),
    Case("borrowed_backing_close_inside_gzip_needs_alias_identity", '''
        import java.io.InputStream
        import java.util.zip.GZIPInputStream
        fun f(raw: InputStream) {
            GZIPInputStream(raw).use { gzip ->
                raw.close()
                gzip.read()
            }
        }
        '''),
    Case("borrowed_file_read_after_gzip_close", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f(raw: FileInputStream) {
            GZIPInputStream(raw).close()
            raw.read()
        }
        '''),
    Case("borrowed_file_rewrapped_after_gzip_use", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f(raw: FileInputStream) {
            GZIPInputStream(raw).use { it.read() }
            GZIPInputStream(raw).use { it.read() }
        }
        '''),
    Case("borrowed_file_helper_alias_after_gzip_use", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun identity(raw: FileInputStream): FileInputStream = raw
        fun f(raw: FileInputStream) {
            GZIPInputStream(raw).use { it.read() }
            identity(raw).read()
        }
        '''),
    Case("borrowed_file_read_after_gzip_finally_close", '''
        import java.io.FileInputStream
        import java.util.zip.GZIPInputStream
        fun f(raw: FileInputStream) {
            val gzip = GZIPInputStream(raw)
            try { gzip.read() } finally { gzip.close() }
            raw.read()
        }
        '''),
    Case("borrowed_socket_sibling_getter_after_gzip_close", '''
        import java.net.Socket
        import java.util.zip.GZIPInputStream
        fun f(socket: Socket) {
            GZIPInputStream(socket.getInputStream()).close()
            socket.getOutputStream().write(1)
        }
        '''),
    Case("gzip_unresolved_native_write_overload_is_incomplete", '''
        import java.io.OutputStream
        import java.util.zip.GZIPOutputStream
        fun bytes(): ByteArray = externalBytes()
        fun GZIPOutputStream.write(value: Any) { this.close() }
        fun f(raw: OutputStream) {
            val gzip = GZIPOutputStream(raw)
            gzip.write(bytes())
        }
        '''),
)
MALFORMED = Case("malformed_resource_body", '''
    import java.io.FileInputStream
    fun f() {
        val stream = FileInputStream("input.bin")
    ''')


class LoggedResourceCase(native.LoggedKotlinCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = ROOT / "test-suite/artifacts/kotlin-resource-bindings" / (cls.__name__ + "-" + uuid.uuid4().hex[:12])
        cls.artifacts.mkdir(parents=True)
        paths = (Path(__file__), ROOT / "modules/helpers/ubs_core/kotlin_scan.py",
                 ROOT / "modules/helpers/ubs_core/analyzers/lifecycle_kotlin.py")
        identity = {"python": sys.version, "executable": sys.executable,
                    "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30).strip(),
                    "sources": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                                for path in paths if path.is_file()}}
        (cls.artifacts / "source-identity.json").write_text(json.dumps(identity, indent=2) + "\n", encoding="utf-8")
        print(f"[{cls.__name__}] artifacts: {cls.artifacts}", flush=True)

    def assert_records(self, case, records):
        actual = sorted((record["rule"], record["line"]) for record in records
                        if record["rule"].startswith("kotlin.resource."))
        self.assertEqual(actual, case.expected, (case.source, records))
        for record in records:
            if record["rule"].startswith("kotlin.resource."):
                self.assertIn(record["rule"], RULES, record)
                self.assertEqual(record["severity"], "warning", record)
                self.assertEqual(record["category_id"], "kotlin.resource-lifecycle", record)
                self.assertGreater(record["col"], 0, record)
                self.assertEqual(Path(record["path"]).name, "Input.kt", record)


class KotlinResourceAnalyzerTests(LoggedResourceCase):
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
                        kotlin_scan.scan_analyzers([source], sink, ONLY_RESOURCE)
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

    def test_selected_resource_bindings_and_exit_paths(self):
        self.check_cases(CASES)

    def test_default_arguments_and_inline_if_resource_paths(self):
        self.check_cases(DEFAULT_ARGUMENT_CASES)

    def test_unsupported_default_argument_binding_is_explicit(self):
        for case in DEFAULT_ARGUMENT_UNSUPPORTED_CASES:
            with self.subTest(case=case.name):
                directory, source = self.fixture(case)
                sink, errors = io.StringIO(), []
                kotlin_scan.scan_analyzers([source], sink, ONLY_RESOURCE, errors=errors)
                (directory / "result.json").write_text(json.dumps({"errors": errors, "sink": sink.getvalue()}, indent=2) + "\n", encoding="utf-8")
                self.assertTrue(errors, (case.name, "unsupported helper binding must remain incomplete"))

    def test_stream_wrapper_identity_and_construction_failures(self):
        self.check_cases(WRAPPER_CASES)

    def test_accepted_socket_identity_and_transfer(self):
        self.check_cases(NETWORK_CASES)

    def test_gzip_constructor_failures_and_dependent_ownership(self):
        self.check_cases(GZIP_CASES)

    def test_unrelated_catch_hierarchies_keep_resource_analysis_complete(self):
        self.check_cases(UNRELATED_CATCH_CASES)

    def test_unknown_catch_paths_cannot_certify_resource_effects(self):
        for case in UNRESOLVED_CATCH_CASES:
            with self.subTest(case=case.name):
                directory, source = self.fixture(case, "-unresolved")
                sink, errors = io.StringIO(), []
                started = time.monotonic()
                kotlin_scan.scan_analyzers([source], sink, ONLY_RESOURCE, errors=errors)
                (directory / "result.json").write_text(json.dumps({
                    "case": case.name, "expected": "incomplete", "errors": errors,
                    "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                    "elapsed": time.monotonic() - started, "sink": sink.getvalue(),
                }, indent=2) + "\n", encoding="utf-8")
                self.assertTrue(errors, (case.name, sink.getvalue()))
                self.assertTrue(any("catch hierarchy" in error for error in errors), errors)

    def test_gzip_has_no_archive_entry_names(self):
        from ubs_core.java_detectors import archive_extraction
        case = Case("gzip_output_has_no_archive_entries", '''
            import java.io.FileOutputStream
            import java.util.zip.GZIPOutputStream
            fun f() {
                FileOutputStream("output.gz").use { raw ->
                    GZIPOutputStream(raw).use { it.write(1) }
                }
            }
            ''')
        _, source = self.fixture(case)
        findings = list(archive_extraction.find([source], language="kotlin",
                                                rule_id="kotlin.security.archive-extraction"))
        self.assertEqual(findings, [])

    def test_selected_unknown_shapes_and_budgets_are_incomplete(self):
        cases = [(case, {}) for case in (*UNSUPPORTED_CASES, MALFORMED)]
        cases.append((BY_NAME["file_input_unclosed"], {"UBS_KOTLIN_MAX_TOKENS": "5"}))
        for case, environment in cases:
            with self.subTest(case=case.name, environment=environment):
                directory, source = self.fixture(case, "-incomplete")
                sink, stdout, stderr = io.StringIO(), io.StringIO(), io.StringIO()
                errors = []
                started = time.monotonic()
                with patch.dict(os.environ, environment):
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        kotlin_scan.scan_analyzers([source], sink, ONLY_RESOURCE, errors=errors)
                (directory / "stdout.log").write_text(stdout.getvalue(), encoding="utf-8")
                (directory / "stderr.log").write_text(stderr.getvalue(), encoding="utf-8")
                (directory / "result.json").write_text(json.dumps({
                    "case": case.name, "expected": "incomplete", "errors": errors,
                    "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                    "elapsed": time.monotonic() - started, "environment": environment,
                    "sink": sink.getvalue(),
                }, indent=2) + "\n", encoding="utf-8")
                self.assertTrue(errors, (case.name, "selected unsupported work must not certify a clean scan", sink.getvalue()))

    def test_disabled_resource_category_does_not_parse_selected_syntax(self):
        _, source = self.fixture(MALFORMED, "-disabled")
        sink, errors = io.StringIO(), []
        kotlin_scan.scan_analyzers([source], sink, set(range(1, 23)), errors=errors)
        self.assertEqual(errors, [])
        self.assertEqual(sink.getvalue(), "")


PUBLIC_UNSAFE = Case("public_obligations", '''
    import java.io.FileInputStream
    fun leaked() {
        val stream = FileInputStream("input.bin") // expect:unclosed
    }
    fun closed(): Int {
        val stream = FileInputStream("input.bin")
        stream.close()
        return stream.read() // expect:closed
    }
    fun escaped(): FileInputStream {
        return FileInputStream("input.bin").use {
            it // expect:escape
        }
    }
    ''')
PUBLIC_SAFE = Case("public_managed", '''
    import java.io.FileInputStream
    fun closed() {
        val stream = FileInputStream("input.bin")
        stream.close()
    }
    fun managed(): Int = FileInputStream("input.bin").use { it.read() }
    fun transferred(): FileInputStream = FileInputStream("input.bin")
    ''')
PUBLIC_WRAPPERS_UNSAFE = Case("public_wrapper_obligations", '''
    import java.io.FileInputStream
    import java.io.BufferedInputStream
    import java.io.InputStreamReader
    fun leaked() {
        val raw = FileInputStream("input.bin") // expect:unclosed
        val wrapped = raw.buffered()
    }
    fun closed(): Int {
        val raw = FileInputStream("input.bin")
        raw.buffered().close()
        return raw.read() // expect:closed
    }
    fun escaped(): BufferedInputStream = FileInputStream("input.bin").use {
        it.buffered() // expect:escape
    }
    fun invalidSize(size: Int) {
        val raw = FileInputStream("input.bin") // expect:unclosed
        raw.buffered(size).close()
    }
    fun charsetFailure(charsetName: String) {
        val raw = FileInputStream("input.txt") // expect:unclosed
        InputStreamReader(raw, charsetName).use { it.read() }
    }
    ''')
PUBLIC_WRAPPERS_SAFE = Case("public_wrapper_managed", '''
    import java.io.FileInputStream
    import java.io.FileOutputStream
    import java.io.BufferedInputStream
    import java.io.InputStreamReader
    import java.nio.charset.StandardCharsets
    fun read(): Int = FileInputStream("input.txt").bufferedReader().use { it.read() }
    fun write() { FileOutputStream("output.txt").writer(StandardCharsets.UTF_8).buffered().use { it.write("value") } }
    fun transferred(): BufferedInputStream = FileInputStream("input.bin").buffered()
    fun cleanup(size: Int) {
        FileInputStream("input.bin").use { raw -> raw.buffered(size).use { it.read() } }
    }
    fun charsetCleanup(charsetName: String) {
        FileInputStream("input.txt").use { raw -> InputStreamReader(raw, charsetName).use { it.read() } }
    }
    ''')
PUBLIC_NETWORK_UNSAFE = Case("public_network_obligations", '''
    import java.io.InputStream
    import java.net.ServerSocket
    import java.net.Socket
    import java.net.SocketTimeoutException
    fun leaked(listener: ServerSocket) {
        val client = listener.accept() // expect:unclosed
    }
    fun closed() {
        Socket("localhost", 8080).use { socket ->
            val output = socket.getOutputStream()
            socket.getInputStream().close()
            output.write(1) // expect:closed
        }
    }
    fun escaped(): InputStream = Socket("localhost", 8080).use {
        it.getInputStream() // expect:escape
    }
    fun timeout(listener: ServerSocket) {
        try { listener.accept().close() }
        catch (timeout: SocketTimeoutException) {
            Socket("localhost", 8080) // expect:unclosed
        }
    }
    ''')
PUBLIC_NETWORK_SAFE = Case("public_network_managed", '''
    import java.net.ServerSocket
    import java.net.Socket
    import java.net.SocketTimeoutException
    fun managed() {
        ServerSocket(8080).use { listener ->
            listener.accept().use { client ->
                client.getInputStream().bufferedReader().use { it.readLine() }
            }
        }
    }
    fun transferred(listener: ServerSocket): Socket = listener.accept()
    fun timeout(listener: ServerSocket) {
        try { listener.accept().close() }
        catch (timeout: SocketTimeoutException) {
            Socket("localhost", 8080).use { it.getInputStream().read() }
        }
    }
    ''')


@unittest.skipUnless(os.environ.get("UBS_KOTLIN_RESOURCE_E2E") == "1", "set UBS_KOTLIN_RESOURCE_E2E=1 for actual resource CLI scans")
class KotlinResourceCliTests(LoggedResourceCase):
    scan = native.KotlinNativeCliTests.scan
    meta_records = staticmethod(native.KotlinNativeCliTests.meta_records)

    def assert_sarif(self, case, payload):
        actual = []
        for run in payload["runs"]:
            for record in run["results"]:
                if record["ruleId"].startswith("kotlin.resource."):
                    self.assertEqual(record["level"], "warning", record)
                    location = record["locations"][0]["physicalLocation"]
                    self.assertTrue(location["artifactLocation"]["uri"].endswith("Input.kt"), record)
                    actual.append((record["ruleId"], location["region"]["startLine"]))
        self.assertEqual(sorted(actual), case.expected, payload)

    def test_default_argument_calls_through_public_formats(self):
        names = {"omitted_flag_preserves_returned_handle", "transitive_call_transfers_default_handle",
                 "default_close_keeps_callee_parameter_identity"}
        for case in (case for case in DEFAULT_ARGUMENT_CASES if case.name in names):
            for meta in (False, True):
                for fmt in ("json", "sarif"):
                    with self.subTest(case=case.name, meta=meta, format=fmt):
                        result, payload = self.scan(case, meta=meta, fmt=fmt)
                        self.assertEqual(result.returncode, 1 if case.expected else 0,
                                         (result.stdout, result.stderr))
                        if fmt == "sarif":
                            self.assert_sarif(case, payload)
                            self.assertFalse(any(inv.get("executionSuccessful") is False
                                                 for run in payload["runs"] for inv in run.get("invocations", [])), payload)
                        else:
                            self.assertEqual(payload["status"], "ok", payload)
                            self.assert_records(case, self.meta_records(payload) if meta else payload["findings"])
                            totals = payload["totals"] if meta else payload
                            self.assertEqual(totals["critical"], 0, payload)
                            self.assertEqual(totals["warning"], len(case.expected), payload)

    def test_unsupported_default_arguments_remain_publicly_partial(self):
        case = DEFAULT_ARGUMENT_UNSUPPORTED_CASES[0]
        flags = ("--skip=" + ",".join(map(str, sorted(ONLY_RESOURCE))),)
        for meta in (False, True):
            for fmt in ("json", "sarif"):
                with self.subTest(meta=meta, format=fmt):
                    result, payload = self.scan(case, meta=meta, fmt=fmt, flags=flags)
                    self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                    self.assertIn("helper arguments", result.stdout + result.stderr)
                    if fmt == "sarif":
                        self.assertTrue(any(inv.get("executionSuccessful") is False
                                            for run in payload["runs"] for inv in run.get("invocations", [])), payload)
                    else:
                        self.assertEqual(payload["status"], "partial", payload)
                        if not meta:
                            self.assertEqual(payload["module_error"], "ANALYZER_ERROR", payload)

    def test_public_json_sarif_and_exact_totals(self):
        for case in (PUBLIC_UNSAFE, PUBLIC_SAFE, PUBLIC_WRAPPERS_UNSAFE, PUBLIC_WRAPPERS_SAFE,
                     PUBLIC_NETWORK_UNSAFE, PUBLIC_NETWORK_SAFE,
                     BY_NAME["gzip_borrowed_input_still_owns_inflater"],
                     BY_NAME["gzip_alias_close_is_idempotent"]):
            for meta in (False, True):
                for fmt in ("json", "sarif"):
                    with self.subTest(case=case.name, meta=meta, format=fmt):
                        result, payload = self.scan(case, meta=meta, fmt=fmt)
                        self.assertEqual(result.returncode, 1 if case.expected else 0, (result.stdout, result.stderr))
                        if fmt == "sarif":
                            self.assert_sarif(case, payload)
                        else:
                            records = self.meta_records(payload) if meta else payload["findings"]
                            self.assert_records(case, records)
                            totals = payload["totals"] if meta else payload
                            self.assertEqual(totals["critical"], 0, payload)
                            self.assertEqual(totals["warning"], len(case.expected), payload)
                            if not meta:
                                self.assertEqual(payload["status"], "ok", payload)
                                self.assertEqual(payload["files"], 1, payload)

    def test_unrelated_catches_complete_through_public_formats(self):
        names = {"unrelated_custom_catch", "unrelated_sync_cancellation_catch",
                 "unrelated_catch_keeps_independent_resource_obligations",
                 "pure_recursive_helper_after_closed_resource"}
        for case in (case for case in UNRELATED_CATCH_CASES if case.name in names):
            for meta in (False, True):
                for fmt in ("json", "sarif"):
                    with self.subTest(case=case.name, meta=meta, format=fmt):
                        result, payload = self.scan(case, meta=meta, fmt=fmt)
                        self.assertEqual(result.returncode, 1 if case.expected else 0,
                                         (result.stdout, result.stderr))
                        if fmt == "sarif":
                            self.assert_sarif(case, payload)
                            self.assertFalse(any(inv.get("executionSuccessful") is False
                                                 for run in payload["runs"] for inv in run.get("invocations", [])))
                        else:
                            self.assertEqual(payload["status"], "ok", payload)
                            self.assert_records(case, self.meta_records(payload) if meta else payload["findings"])
                            totals = payload["totals"] if meta else payload
                            self.assertEqual((totals["critical"], totals["warning"]), (0, len(case.expected)))

    def test_unknown_catch_resource_effects_are_publicly_partial(self):
        names = {"unknown_catch_handler_acquires", "unknown_catch_transitive_helper_acquires",
                 "unknown_catch_in_helper_with_closed_capture",
                 "unknown_helper_throw_type_reaches_earlier_caller"}
        for case in (case for case in UNRESOLVED_CATCH_CASES if case.name in names):
            for meta in (False, True):
                for fmt in ("json", "sarif"):
                    with self.subTest(case=case.name, meta=meta, format=fmt):
                        result, payload = self.scan(case, meta=meta, fmt=fmt)
                        self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                        self.assertIn("catch hierarchy", result.stdout + result.stderr)
                        if fmt == "sarif":
                            self.assertTrue(any(inv.get("executionSuccessful") is False
                                                for run in payload["runs"] for inv in run.get("invocations", [])), payload)
                        else:
                            self.assertEqual(payload["status"], "partial", payload)
                            if not meta:
                                self.assertEqual(payload["module_error"], "ANALYZER_ERROR", payload)

    def test_scoped_suppression_and_profiles(self):
        unsafe = BY_NAME["file_input_unclosed"]
        suppressed = Case("resource_suppressed", unsafe.source.replace("// expect:unclosed", "// ubs:ignore[" + UNCLOSED + "]"))
        wrong = Case("resource_wrong_suppression", unsafe.source.replace("// expect:unclosed", "// ubs:ignore[" + CLOSED + "] // expect:unclosed"))
        for case in (suppressed, wrong):
            with self.subTest(case=case.name):
                result, payload = self.scan(case, meta=True)
                self.assertEqual(result.returncode, 1 if case.expected else 0, (result.stdout, result.stderr))
                self.assert_records(case, self.meta_records(payload))
        for profile, exit_code in ((None, 0), ("strict", 1), ("loose", 0)):
            with self.subTest(profile=profile):
                flags = ("--profile=" + profile,) if profile else ()
                result, payload = self.scan(unsafe, meta=True, flags=flags, fail_on_warning=False,
                                            suffix="-profile-" + (profile or "default"))
                self.assertEqual(result.returncode, exit_code, (result.stdout, result.stderr))
                self.assert_records(unsafe, self.meta_records(payload))

    def test_cache_source_and_category_context(self):
        unsafe = BY_NAME["file_input_unclosed"]
        environment = {"UBS_NO_CACHE": "0", "UBS_CACHE_DIR": str(self.artifacts / "shared-cache")}
        for iteration in range(2):
            result, payload = self.scan(unsafe, env_updates=environment, suffix="-cached")
            self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
            self.assert_records(unsafe, payload["findings"])
            if iteration:
                self.assertEqual(payload["extras"]["profile"]["cache_hits"], 1, payload)
        safe = Case(unsafe.name, BY_NAME["file_input_closed"].source)
        result, payload = self.scan(safe, env_updates=environment, suffix="-cached")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assert_records(safe, payload["findings"])
        self.assertEqual(payload["extras"]["profile"]["cache_misses"], 1, payload)
        result, payload = self.scan(unsafe, flags=("--skip=19",), env_updates=environment, suffix="-cached")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(payload["findings"], [], payload)
        result, payload = self.scan(unsafe, env_updates=environment, suffix="-cached")
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assert_records(unsafe, payload["findings"])

    def test_selected_unknown_budget_and_syntax_failures_are_publicly_partial(self):
        only_resource = ("--skip=" + ",".join(map(str, sorted(ONLY_RESOURCE))),)
        cases = ((UNSUPPORTED_CASES[0], {}), (MALFORMED, {}),
                 (BY_NAME["file_input_unclosed"], {"UBS_KOTLIN_MAX_TOKENS": "5"}))
        for case, environment in cases:
            with self.subTest(case=case.name, environment=environment):
                result, payload = self.scan(case, flags=only_resource, env_updates=environment, suffix="-partial")
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                self.assertEqual(payload["status"], "partial", payload)
                self.assertEqual(payload["module_error"], "ANALYZER_ERROR", payload)
                self.assertIn("lifecycle_kotlin", result.stderr, result.stderr)

    def test_nul_selection_and_ignored_sibling(self):
        directory = self.artifacts / "selection"
        inputs = directory / "sources"
        inputs.mkdir(parents=True)
        selected = inputs / "Input.kt"
        ignored = inputs / "Ignored.kt"
        selected.write_text(PUBLIC_SAFE.source, encoding="utf-8")
        ignored.write_text(PUBLIC_UNSAFE.source, encoding="utf-8")
        selection = directory / "selected-files.nul"
        selection.write_bytes(os.fsencode(selected) + b"\0")
        temporary = directory / "temporary"
        temporary.mkdir()
        environment = dict(os.environ, UBS_NO_AUTO_UPDATE="1", UBS_NO_CACHE="1", PYTHONDONTWRITEBYTECODE="1",
                           TMPDIR=str(temporary), XDG_CACHE_HOME=str(directory / "cache"))
        commands = (
            ["bash", str(ROOT / "modules/ubs-kotlin.sh"), "--ci", "--format=json", "--fail-on-warning",
             "--files-from=" + str(selection), str(inputs)],
            [str(ROOT / "ubs"), "--only=kotlin", "--ci", "--format=json", "--fail-on-warning",
             "--exclude=Ignored.kt", str(inputs)],
        )
        for index, command in enumerate(commands):
            with self.subTest(command=command):
                started = time.monotonic()
                result = subprocess.run(command, cwd=directory, env=environment, text=True, capture_output=True, timeout=120)  # ubs:ignore[py.security.command-injection] - trusted repo runner and fixed fixture argv, with shell=False.
                prefix = directory / ("selection-" + str(index))
                prefix.with_suffix(".stdout.log").write_text(result.stdout, encoding="utf-8")
                prefix.with_suffix(".stderr.log").write_text(result.stderr, encoding="utf-8")
                prefix.with_suffix(".command.json").write_text(json.dumps({
                    "command": command, "elapsed": time.monotonic() - started, "returncode": result.returncode,
                    "sources": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (selected, ignored)},
                }, indent=2) + "\n", encoding="utf-8")
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                try:
                    payload = json.loads(result.stdout)
                except json.JSONDecodeError as exc:
                    self.fail(("Invalid scanner JSON", str(exc), command, result.stdout, result.stderr))
                if index == 0:
                    self.assertEqual(payload["files"], 1, payload)
                    self.assertEqual(payload["findings"], [], payload)
                else:
                    self.assertEqual(payload["totals"]["warning"], 0, payload)
                    self.assert_records(PUBLIC_SAFE, self.meta_records(payload))


if __name__ == "__main__":
    unittest.main(verbosity=2)
