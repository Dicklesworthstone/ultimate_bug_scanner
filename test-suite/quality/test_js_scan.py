#!/usr/bin/env python3
"""Unit tests for ubs_core.js_scan — contract-v2 pattern layer (bead 0xjg.4)."""
from __future__ import annotations

import json
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import nullcontext
from unittest import mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPERS_DIR = REPO_ROOT / "modules" / "helpers"
if str(HELPERS_DIR) not in sys.path:
    sys.path.insert(0, str(HELPERS_DIR))

import re  # noqa: E402

from ubs_core.js_scan import (  # noqa: E402
    Pattern,
    _record_category,
    iter_matches,
    load_patterns,
    resolve_severity,
    scan_patterns,
)


def gnu_time() -> str:
    """GNU time from PATH; the peak-RSS checks need its `-f %M -o FILE` (issue #166).

    A missing or non-GNU `time` fails the test by name. Nothing is skipped
    and no RSS figure is substituted.
    """
    found = shutil.which("time")
    if found is None:
        raise AssertionError("GNU time is not on PATH; the peak-RSS checks need `time -f %M -o FILE`")
    probe = subprocess.run([found, "--version"], capture_output=True, text=True, timeout=10)
    if "GNU" not in probe.stdout + probe.stderr:
        raise AssertionError(f"{found} is not GNU time; the peak-RSS checks need `time -f %M -o FILE`")
    return found


def _pat(**overrides) -> Pattern:
    fields = dict(
        category=11,
        rule_id="js.debug.debugger",
        title="debugger statements",
        regex=re.compile(r"\bdebugger\b"),
        thresholds=((0, "critical"),),
    )
    fields.update(overrides)
    return Pattern(**fields)


class ThresholdTests(unittest.TestCase):
    def test_ladder_first_match_wins(self) -> None:
        p = _pat(thresholds=((50, "warning"), (20, "info")))
        self.assertEqual(resolve_severity(p, 51), "warning")
        self.assertEqual(resolve_severity(p, 21), "info")
        self.assertIsNone(resolve_severity(p, 20))  # exclusive: 20 is not > 20

    def test_exact_counts_are_exclusive(self) -> None:
        p = _pat(thresholds=((15, "warning"), (0, "info")))
        self.assertEqual(resolve_severity(p, 16), "warning")
        self.assertEqual(resolve_severity(p, 15), "info")


class MatchTests(unittest.TestCase):
    def test_case_insensitive_flag_preserves_other_regex_flags(self) -> None:
        p = _pat(regex=re.compile(r"^debugger", re.MULTILINE), case_insensitive=True)
        self.assertEqual(list(iter_matches(p, "safe();\nDEBUGGER;\nDeBuGgEr;\n")),
                         [(2, "DEBUGGER;"), (3, "DeBuGgEr;")])

    def test_default_matching_remains_case_sensitive(self) -> None:
        self.assertEqual(list(iter_matches(_pat(), "DEBUGGER;\ndebugger;\n")),
                         [(2, "debugger;")])

    def test_sensitive_log_rule_matches_identifier_case_and_honors_ignore(self) -> None:
        p = next(p for p in load_patterns() if p.rule_id == "js.debug.sensitive-log")
        text = ("console.log(process.env.ACCRETIVE_GOOGLE_CLIENT_SECRET);\n"
                "console.dir(accessToken);\n"
                "console.log(PASSWORD);\n"
                "console.log(status);\n"
                "console.log(TOKEN); // ubs:ignore - intentional negative test\n")
        self.assertEqual([line for line, _ in iter_matches(p, text)], [1, 2, 3])

    def test_marker_lines_excluded(self) -> None:
        p = _pat()
        text = "debugger;\ndebugger;  // ubs:ignore\n"
        hits = list(iter_matches(p, text))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], 1)

    def test_hash_text_is_not_a_javascript_comment_marker(self) -> None:
        hits = list(iter_matches(_pat(), "debugger;  # ubs:ignore\n"))
        self.assertEqual([hit[0] for hit in hits], [1])

    def test_body_markers_do_not_suppress_unrelated_function_headers(self) -> None:
        pattern = _pat(rule_id="js.function-scope.callback-density", regex=re.compile(r"function"))
        for body in (
            "  const outputPath = getPath(); // ubs:ignore\n  write(outputPath);\n",
            "  if (token !== expected) {\n    // ubs:ignore\n    return false;\n  }\n",
        ):
            with self.subTest(body=body):
                source = "export function check(): boolean {\n" + body + "}\n"
                self.assertEqual([hit[0] for hit in iter_matches(pattern, source)], [1])

    def test_comment_markers_own_preceding_and_formatter_header_positions(self) -> None:
        pattern = _pat(rule_id="js.function-scope.callback-density", regex=re.compile(r"function"))
        for source in (
            '// A quoted "ubs:ignore" in a comment is still a directive.\n'
            "export function check() {\n  work();\n}\n",
            "export function check() {\n  // ubs:ignore\n  work();\n}\n",
        ):
            with self.subTest(source=source):
                self.assertEqual(list(iter_matches(pattern, source)), [])

    def test_exclude_regex_drops_lines(self) -> None:
        p = _pat(
            regex=re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*!"),
            exclude_regex=re.compile(r"!=|!=="),
        )
        text = "a!.b;\nif (x !== y) { z!; }\n"
        hits = list(iter_matches(p, text))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], 1)


class ScanTests(unittest.TestCase):
    def test_case_insensitive_code_only_candidate_is_not_discarded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-jsv2-") as tmp:
            src = Path(tmp) / "s.js"
            src.write_text('DEBUGGER;\n"DEBUGGER";\n// DEBUGGER\n', encoding="utf-8")
            sink = io.StringIO()
            counts = scan_patterns([_pat(case_insensitive=True, code_only=True)], [src], sink, skip=set())
            self.assertEqual(counts, {"critical": 1, "warning": 0, "info": 0})
            self.assertEqual([json.loads(line)["line"] for line in sink.getvalue().splitlines()], [1])

    def test_sensitive_log_prefilter_preserves_uppercase_findings(self) -> None:
        from ubs_core.prefilter import build_prefilter_index, run_prefilter

        with tempfile.TemporaryDirectory(prefix="ubs-jsv2-") as tmp:
            src = Path(tmp) / "s.js"
            src.write_text("console.log(process.env.CLIENT_SECRET);\nconsole.log(status);\n", encoding="utf-8")
            patterns = [p for p in load_patterns() if p.rule_id == "js.debug.sensitive-log"]
            index = build_prefilter_index(patterns=patterns, lang="javascript")
            with mock.patch.dict(os.environ, {"UBS_NO_PREFILTER": "0"}):
                prefilter = run_prefilter([src], index, project_dir=Path(tmp))
            self.assertFalse(prefilter.is_bypass)
            filtered, unfiltered = io.StringIO(), io.StringIO()
            expected = {"critical": 1, "warning": 0, "info": 0}
            self.assertEqual(scan_patterns(patterns, [src], filtered, skip=set(), prefilter=prefilter), expected)
            self.assertEqual(scan_patterns(patterns, [src], unfiltered, skip=set()), expected)
            self.assertEqual(filtered.getvalue(), unfiltered.getvalue())

    def test_counters_and_sink_records(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-jsv2-") as tmp:
            src = Path(tmp) / "s.js"
            src.write_text("debugger;\n// TODO: x\n// FIXME: y\n", encoding="utf-8")
            sink_path = Path(tmp) / "sink.ndjson"
            patterns = [
                _pat(),
                _pat(
                    category=14,
                    rule_id="js.markers.todo-family",
                    title="Technical debt markers",
                    regex=re.compile(r"TODO|FIXME"),
                    thresholds=((0, "info"),),
                ),
            ]
            with sink_path.open("w", encoding="utf-8") as sink:
                counters = scan_patterns(patterns, [src], sink, skip=set())
            self.assertEqual(counters, {"critical": 1, "warning": 0, "info": 2})
            records = [json.loads(line) for line in sink_path.read_text().splitlines()]
            self.assertEqual(len(records), 3)
            self.assertEqual(records[0]["rule"], "js.debug.debugger")
            self.assertEqual(records[0]["severity"], "critical")
            self.assertTrue(all(r["category_id"] for r in records))

    def test_skip_category_silences_patterns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-jsv2-") as tmp:
            src = Path(tmp) / "s.js"
            src.write_text("debugger;\n", encoding="utf-8")
            sink_path = Path(tmp) / "sink.ndjson"
            with sink_path.open("w", encoding="utf-8") as sink:
                counters = scan_patterns([_pat()], [src], sink, skip={11})
            self.assertEqual(counters["critical"], 0)
            self.assertEqual(sink_path.read_text(), "")


class HookPublicationSuppressionTests(unittest.TestCase):
    def findings(self, marker):
        from ubs_core.js_scan import run_analyzers

        artifacts = REPO_ROOT / "test-suite/artifacts/hook-publication"
        artifacts.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="case-", dir=artifacts) as tmp:
            source = Path(tmp) / "component.tsx"
            source.write_text(
                "export function Widget({ userId }) {\n"
                + marker
                + "  useEffect(() => { consume(userId); }, []);\n}\n",
                encoding="utf-8",
            )
            sink = io.StringIO()
            run_analyzers([source], sink)
            return [json.loads(line) for line in sink.getvalue().splitlines()]

    def test_matching_comment_suppresses_only_the_named_hook_rule(self):
        records = self.findings("  // ubs:ignore[js.hooks.missing-critical] -- intentional mount snapshot\n")
        self.assertFalse(any(record["rule"] == "js.hooks.missing-critical" for record in records))
        self.assertTrue(any(record["rule"] == "js.hooks.missing-warning" for record in records))

    def test_unmarked_wrong_rule_and_string_markers_keep_the_defect(self):
        for marker in (
            "",
            "  // ubs:ignore[js.hooks.unstable]\n",
            '  const note = "ubs:ignore[js.hooks.missing-critical]";\n',
            "  // ubs:ignore[js.hooks.missing-critical]\n  const unrelated = 1;\n",
        ):
            with self.subTest(marker=marker):
                records = self.findings(marker)
                critical = [record for record in records if record["rule"] == "js.hooks.missing-critical"]
                self.assertEqual(len(critical), 1, records)
                self.assertEqual(critical[0]["message"], "Add userId to the dependency array")


class AnalyzerFailureTests(unittest.TestCase):
    def run(self, result=None):
        started = time.monotonic()
        print(f'[{self.id()}] RUN', flush=True)
        result = super().run(result)
        failed = any(case is self for case, _ in (*result.failures, *result.errors))
        print(f'[{self.id()}] {"FAIL" if failed else "PASS"} ({time.monotonic() - started:.3f}s)', flush=True)
        return result

    def setUp(self):
        artifacts = REPO_ROOT / 'test-suite/artifacts/js-analyzer-failures'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = tempfile.TemporaryDirectory(prefix='case-', dir=artifacts)
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.source = self.root / 'input.js'
        self.source.write_text('const value = "safe";\n')

    def analyzers(self, failure):
        from ubs_core.registry import Analyzer

        def record(rule):
            return {'rule': rule, 'path': str(self.source), 'line': 1, 'col': 1,
                    'severity': 'critical', 'message': 'Retained independently confirmed finding'}

        def broken(ctx):
            yield record('javascript.taint.eval')
            raise failure

        def later(ctx):
            yield record('javascript.taint.xss')

        return [Analyzer(layer='taint', lang='javascript', name='taint_js', run=broken),
                Analyzer(layer='guards', lang='javascript', name='failure-control', run=later)]

    def test_failure_retains_prefix_and_runs_other_analyzers(self):
        from ubs_core import js_scan, registry
        from ubs_core.taint_flow import AnalysisLimit

        for failure in (AnalysisLimit('analysis is incomplete'), RuntimeError('invalid transfer state')):
            with self.subTest(failure=type(failure).__name__):
                sink, errors = io.StringIO(), []
                with mock.patch.object(registry, 'analyzers_for_lang', return_value=self.analyzers(failure)):
                    js_scan.run_analyzers([self.source], sink, errors=errors)
                self.assertEqual([json.loads(line)['rule'] for line in sink.getvalue().splitlines()],
                                 ['javascript.taint.eval', 'javascript.taint.xss'])
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(f'taint_js: {type(failure).__name__}', errors[0])
                self.assertIn(str(failure), errors[0])

    def test_without_error_collector_failure_still_raises(self):
        from ubs_core import js_scan, registry
        from ubs_core.taint_flow import AnalysisLimit

        failure = AnalysisLimit('analysis is incomplete')
        with mock.patch.object(registry, 'analyzers_for_lang', return_value=self.analyzers(failure)):
            with self.assertRaises(AnalysisLimit):
                js_scan.run_analyzers([self.source], io.StringIO())

    def test_analyzer_error_sets_partial_counts_and_refuses_cache(self):
        from ubs_core import js_scan, registry
        from ubs_core.cache import ScanCache
        from ubs_core.taint_flow import AnalysisLimit

        selected = self.root / 'files.list'
        selected.write_bytes(os.fsencode(self.source) + b'\0')
        # A work-budget limit is a coverage boundary (GH #177): partial and
        # exit 2, but not an environment failure. A crash keeps its identity.
        for failure, code_name, prefix in (
                (AnalysisLimit('heap work limit exceeded; analysis is incomplete'),
                 'ANALYSIS_INCOMPLETE', 'JavaScript semantic coverage is incomplete: '),
                (RuntimeError('heap work limit exceeded; invalid transfer state'),
                 'ANALYZER_ERROR', 'JavaScript analysis did not complete: ')):
            with self.subTest(failure=type(failure).__name__):
                report = self.root / f'result-{type(failure).__name__}.json'
                text = self.root / f'result-{type(failure).__name__}.txt'
                with mock.patch.object(registry, 'analyzers_for_lang', return_value=self.analyzers(failure)), \
                        mock.patch.object(ScanCache, 'store_scanned_files') as store, \
                        mock.patch.dict(os.environ, {'UBS_CACHE_DIR': str(self.root / 'cache'), 'UBS_NO_CACHE': '0'}):
                    code = js_scan.main([
                        '--files-from', str(selected), '--sink', str(self.root / f'findings-{code_name}.jsonl'),
                        '--json-out', str(report), '--text-out', str(text), '--project-dir', str(self.root),
                    ])
                self.assertEqual(code, 2, report.read_text())
                doc = json.loads(report.read_text())
                self.assertEqual(doc['status'], 'partial', doc)
                self.assertEqual(doc['module_error'], code_name, doc)
                self.assertTrue(doc['message'].startswith(prefix + 'taint_js: '), doc['message'])
                self.assertEqual(doc['files'], 1, doc)
                self.assertEqual(doc['critical'], 2, doc)
                self.assertIn('heap work limit exceeded', doc['message'])
                self.assertEqual({item['rule'] for item in doc['findings']},
                                 {'javascript.taint.eval', 'javascript.taint.xss'})
                self.assertIn(f'Partial: [{code_name}] {prefix}taint_js: ', text.read_text())
                store.assert_not_called()

    def test_any_non_limit_failure_keeps_analyzer_error(self):
        from ubs_core import js_scan
        from ubs_core.taint_flow import AnalysisLimit

        limit, crash = 'taint_js: AnalysisLimit: budget', 'guards: KeyError: node'
        self.assertEqual(js_scan.execution_status([limit], [limit])[0], 'ANALYSIS_INCOMPLETE')
        self.assertEqual(js_scan.execution_status([limit, crash], [limit])[0], 'ANALYZER_ERROR')
        self.assertEqual(js_scan.execution_status([crash], [])[0], 'ANALYZER_ERROR')
        # Only AnalysisLimit is collected as semantic; other exceptions are not.
        from ubs_core import registry
        for failure, semantic in ((AnalysisLimit('analysis is incomplete'), 1), (ValueError('bad'), 0)):
            errors, semantic_errors = [], []
            with mock.patch.object(registry, 'analyzers_for_lang', return_value=self.analyzers(failure)):
                js_scan.run_analyzers([self.source], io.StringIO(), errors=errors,
                                      semantic_errors=semantic_errors)
            self.assertEqual((len(errors), len(semantic_errors)), (1, semantic), errors)


@unittest.skipUnless(sys.platform.startswith("linux"), "GNU time reports peak RSS in KiB")
class TextReportMemoryTests(unittest.TestCase):
    def test_bridge_recounts_400k_records_and_preserves_error_below_64_mib(self) -> None:
        case = "c6-bridge-memory"
        started = time.perf_counter()
        print(f"[{case}] RUN", flush=True)
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / case
        artifacts.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(prefix="bridge-", dir=artifacts) as tmp:
                root = Path(tmp)
                sink = root / "findings.ndjson"
                with sink.open("w", encoding="utf-8") as stream:
                    for severity, count, category in (("critical", 399_970, "js.debug"),
                                                      ("warning", 30, "js.typescript")):
                        for index in range(count):
                            stream.write(json.dumps({"severity": severity, "category_id": category,
                                                     "message": f"sample {index}\u2028detail"},
                                                    ensure_ascii=False) + "\n")
                files = root / "files.0"
                files.write_bytes(b"source.js\0")
                module = (REPO_ROOT / "modules/ubs-js.sh").read_text()
                begin = module.index("run_v2_legacy_parity_bridges(){")
                end = module.index("\n}\n", begin) + 2
                script = root / "bridge.sh"
                script.write_text(module[begin:end] + '\nrun_v2_legacy_parity_bridges "$@"\n')
                text_out = artifacts / "report.txt"
                text_out.write_text("")
                json_out = artifacts / "report.json"
                json_out.write_text(json.dumps({
                    "language": "js", "files": 1, "critical": 0, "warning": 0, "info": 0,
                    "status": "partial", "module_error": "ANALYZER_ERROR", "findings": [],
                }))
                peak = artifacts / "peak-rss-kib.txt"
                env = dict(os.environ, UBS_SKIP_TYPE_NARROWING="1", PYTHONPATH=str(HELPERS_DIR))
                # Exercise the production bridge independently of the scanner:
                # it must retain findings and the scanner's incomplete exit.
                result = subprocess.run(
                    [gnu_time(), "-f", "%M", "-o", str(peak),
                     "bash", str(script), str(sink), str(files), "2", str(text_out), str(json_out)],
                    cwd=root, env=env, capture_output=True, text=True, timeout=60,
                )
                (artifacts / "stdout.log").write_text(result.stdout)
                (artifacts / "stderr.log").write_text(result.stderr)
                self.assertEqual(result.returncode, 2, result.stderr)
                report = text_out.read_text()
                self.assertIn("Files scanned: 1", report)
                self.assertIn("Critical issues: 399970", report)
                self.assertIn("Warning issues: 30", report)
                self.assertIn("Info items: 0", report)
                self.assertNotIn("DEBUGGING & PRODUCTION CODE", report)
                self.assertNotIn("TYPESCRIPT STRICTNESS", report)
                self.assertIn("NODE.JS I/O & MODULES", report)
                summary = json.loads(json_out.read_text())
                self.assertEqual(summary["status"], "partial")
                self.assertEqual(summary["module_error"], "ANALYZER_ERROR")
                self.assertEqual((summary["critical"], summary["warning"], summary["info"]), (399970, 30, 0))
                self.assertEqual(len(summary["findings"]), 400000)
                rss_kib = int(peak.read_text().splitlines()[-1])
                self.assertLess(rss_kib, 64 * 1024,
                                f"bridge peaked at {rss_kib / 1024:.1f} MiB")
        except Exception:
            print(f"[{case}] FAIL ({time.perf_counter() - started:.2f}s)", flush=True)
            for name in ("report.txt", "stdout.log", "stderr.log"):
                path = artifacts / name
                if path.exists():
                    print(f"{name}:\n{path.read_text()}", flush=True)
            raise
        print(f"[{case}] PASS ({time.perf_counter() - started:.2f}s, {rss_kib / 1024:.1f} MiB)", flush=True)

    def test_large_sink_keeps_counts_and_first_samples_below_64_mib(self) -> None:
        case = "c6-text-memory"
        started = time.perf_counter()
        print(f"[{case}] RUN", flush=True)
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / case
        artifacts.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(prefix="sink-", dir=artifacts) as tmp:
                root = Path(tmp)
                sink = root / "findings.ndjson"
                with sink.open("w", encoding="utf-8") as stream:
                    for rule, count, category in (("js.debug.debugger", 399_970, "js.debug"),
                                                  ("js.security.sql-injection", 30, "js.security")):
                        for index in range(count):
                            stream.write(json.dumps({
                                "rule": rule, "severity": "critical", "category_id": category,
                                "path": "source.ts", "line": index + 1,
                                "message": f"sample {index + 1}\u2028detail",
                            }, ensure_ascii=False) + "\n")
                peak = artifacts / "peak-rss-kib.txt"
                report = artifacts / "report.txt"
                script = (
                    "import sys; from pathlib import Path; from types import SimpleNamespace; "
                    "from ubs_core.js_scan import _render_text; "
                    "args = SimpleNamespace(sink=sys.argv[1], text_out=sys.argv[2], "
                    "project='project', project_dir='project'); "
                    "_render_text(args, [Path('source.ts')], "
                    "{'critical': 400000, 'warning': 0, 'info': 0})"
                )
                env = os.environ.copy()
                env["PYTHONPATH"] = str(HELPERS_DIR)
                result = subprocess.run(
                    [gnu_time(), "-f", "%M", "-o", str(peak), sys.executable,
                     "-c", script, str(sink), str(report)],
                    cwd=root, env=env, capture_output=True, text=True, timeout=60,
                )
                (artifacts / "stdout.log").write_text(result.stdout, encoding="utf-8")
                (artifacts / "stderr.log").write_text(result.stderr, encoding="utf-8")
                self.assertEqual(result.returncode, 0, result.stderr)
                text = report.read_text(encoding="utf-8")
                self.assertIn("(399970 found) — js.debug.debugger", text)
                self.assertIn("(30 found) — js.security.sql-injection", text)
                self.assertIn("Critical issues: 400000", text)
                samples = [line for line in text.split("\n") if line.startswith("    source.ts:")]
                self.assertEqual(len(samples), 30)
                self.assertEqual(samples[:5],
                                 [f"    source.ts:{i}  sample {i}\u2028detail" for i in range(1, 6)])
                self.assertEqual(samples[5:],
                                 [f"    source.ts:{i}  sample {i}\u2028detail" for i in range(1, 26)])
                self.assertNotIn("good: No debugger statements found", text)
                rss_kib = int(peak.read_text(encoding="utf-8"))
                self.assertLess(rss_kib, 64 * 1024,
                                f"text renderer peaked at {rss_kib / 1024:.1f} MiB")
        except Exception:
            print(f"[{case}] FAIL ({time.perf_counter() - started:.2f}s)", flush=True)
            for name in ("report.txt", "stdout.log", "stderr.log"):
                path = artifacts / name
                if path.exists():
                    print(f"{name}:\n{path.read_text(encoding='utf-8')}", flush=True)
            raise
        print(f"[{case}] PASS ({time.perf_counter() - started:.2f}s, {rss_kib / 1024:.1f} MiB)", flush=True)


@unittest.skipUnless(sys.platform.startswith("linux"), "GNU time reports peak RSS in KiB")
class JsonReportMemoryTests(unittest.TestCase):
    def test_complete_400k_finding_summary_stays_below_64_mib(self) -> None:
        case = "c6-json-memory"
        started = time.perf_counter()
        print(f"[{case}] RUN", flush=True)
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / case
        artifacts.mkdir(parents=True, exist_ok=True)
        try:
            rss_kib = self.check_summary(artifacts)
        except Exception:
            print(f"[{case}] FAIL ({time.perf_counter() - started:.2f}s)", flush=True)
            for name in ("stdout.log", "stderr.log"):
                path = artifacts / name
                if path.exists():
                    print(f"{name}:\n{path.read_text(encoding='utf-8')}", flush=True)
            raise
        print(f"[{case}] PASS ({time.perf_counter() - started:.2f}s, {rss_kib / 1024:.1f} MiB)", flush=True)

    def check_summary(self, artifacts: Path) -> int:
        with tempfile.TemporaryDirectory(prefix="summary-", dir=artifacts) as tmp:
            root = Path(tmp)
            report = artifacts / "summary.json"
            peak = artifacts / "peak-rss-kib.txt"
            script = (
                "import sys; from ubs_core.js_scan import _write_summary; "
                "doc = {'language': 'js', 'critical': 400000, 'status': 'partial', "
                "'findings': None, 'module_error': 'ANALYZER_ERROR', "
                "'extras': {'profile': {'cache_hits': 0}}}; "
                "records = ({'rule': 'javascript.taint.xss', 'path': 'source.ts', "
                "'line': i + 1, 'severity': 'critical', "
                "'message': 'value\\u0085middle\\u2028next\\u2029end'} for i in range(400000)); "
                "_write_summary(sys.argv[1], doc, records)"
            )
            env = dict(os.environ, PYTHONPATH=str(HELPERS_DIR))
            result = subprocess.run(
                [gnu_time(), "-f", "%M", "-o", str(peak), sys.executable,
                 "-c", script, str(report)],
                cwd=root, env=env, capture_output=True, text=True, timeout=60,
            )
            (artifacts / "stdout.log").write_text(result.stdout, encoding="utf-8")
            (artifacts / "stderr.log").write_text(result.stderr, encoding="utf-8")
            self.assertEqual(result.returncode, 0, result.stderr)
            with report.open(encoding="utf-8") as stream:
                doc = json.load(stream)
            self.assertEqual(doc["critical"], 400000)
            self.assertEqual(doc["status"], "partial")
            self.assertEqual(doc["module_error"], "ANALYZER_ERROR")
            self.assertEqual(doc["extras"], {"profile": {"cache_hits": 0}})
            records = doc["findings"]
            self.assertEqual(len(records), 400000)
            for line, record in enumerate(records, 1):
                self.assertEqual(record, {"rule": "javascript.taint.xss", "path": "source.ts",
                                          "line": line, "severity": "critical",
                                          "message": "value\u0085middle\u2028next\u2029end"})
            rss_kib = int(peak.read_text(encoding="utf-8"))
            self.assertLess(rss_kib, 64 * 1024,
                            f"JSON renderer peaked at {rss_kib / 1024:.1f} MiB")
        return rss_kib


@unittest.skipUnless(shutil.which("node"), "Node required")
class NarrowingGuardTests(unittest.TestCase):
    def run_guard_cases(self, cases, *, force_fallback=False):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="js-guard-cases-", dir=artifacts))
        files = root / "files.0"
        selected = []
        expected = []
        for name, (body, lines) in cases.items():
            path = root / (name if name.endswith(".tsx") else name + ".ts")
            path.write_text(body + "\n", encoding="utf-8")
            selected.append(os.fsencode(path))
            expected.extend((str(path), line) for line in lines)
        files.write_bytes(b"\0".join(selected) + b"\0")
        args = ["node"]
        if force_fallback:
            preload = root / "without-compiler.cjs"
            preload.write_text('const Module = require("module");\n'
                               'const load = Module._load;\n'
                               'Module._load = function(name, ...args) {\n'
                               '  return name === "typescript" ? null : load.call(this, name, ...args);\n};\n')
            args += ["--require", str(preload)]
        run = subprocess.run([*args, str(HELPERS_DIR / "type_narrowing_ts.js"),
                              str(root), f"--files-from={files}", "--jsonl"],
                             cwd=HELPERS_DIR, capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        rows = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual([(row["path"], row["line"]) for row in rows], expected)

    def test_text_fallback_checks_immediate_use_after_guard(self):
        self.run_guard_cases({
            "inline": ('function render(value: string | null) {\n'
                       '  if (!value) { console.warn("missing"); }\n  return value.length;\n}', [3]),
            "multiline": ('function render(value: string | null) {\n  if (!value) {\n'
                          '    console.warn("return } please"); // }\n  }\n  return value[0];\n}', [5]),
            "optional": ('function render(value: string | null) {\n'
                         '  if (!value) console.warn("missing");\n  return value?.length;\n}', []),
            "recheck": ('function render(value: string | null) {\n'
                        '  if (!value) console.warn("missing");\n  if (value) return value.length;\n}', []),
            "repair": ('function render(value: string | null) {\n'
                       '  if (!value) console.warn(value = "replacement");\n  return value.length;\n}', []),
            "never": ('declare function fail(): never;\nfunction render(value?: string) {\n'
                      '  if (!value) { fail(); }\n  return value.length;\n}', []),
            "closure": ('function render(value?: string) {\n  function logger() { value = "fixed"; }\n'
                        '  if (!value) logger();\n  return value.length;\n}', []),
            "shadow": ('function render(value?: string) {\n  const console = {warn() { value = "fixed"; }};\n'
                       '  if (!value) console.warn();\n  return value.length;\n}', []),
            "member-write": ('function render(value?: string) {\n  console.warn = () => { value = "fixed"; };\n'
                             '  if (!value) console.warn();\n  return value.length;\n}', []),
            "nested": ('function render(value?: string) {\n  const repair = () => { value = "fixed"; };\n'
                       '  if (!value) console.warn(repair());\n  return value.length;\n}', []),
            "redirect": ('import { redirect as leave } from "next/navigation";\n'
                         'function render(value: string | null) {\n'
                         '  if (!value) { leave("/login"); }\n  return value.length;\n}', []),
        }, force_fallback=True)

    def test_text_fallback_refines_only_known_code_lines(self):
        fake = 'if (!value) {}\nreturn value.length'
        real = 'function show(value?: string) {\n  if (!value) {}\n  return value.length;\n}'
        self.run_guard_cases({
            "template": ('const doc = `\n' + fake + '\n`;\n' + real, [7]),
            "comment": ('/*\n' + fake + '\n*/\n' + real, [7]),
            "escaped": ('const doc = "continued\\\nif (!value) {}\\\nreturn value.length";\n' + real, [6]),
            "nested": ('const doc = `${ `\n' + fake + '\n` }`;', []),
            "view.tsx": (real + '\nconst view = <pre>\n' + fake + '\n</pre>;', [3]),
            "line-separator": ('// text\u2028const doc = `\n' + fake + '\n`;', []),
        }, force_fallback=True)

    def require_compiler(self):
        probe = subprocess.run(["node", "-e", "try { process.exit(typeof require('typescript').createSourceFile === 'function' ? 0 : 1) } catch { process.exit(1) }"],
                               cwd=HELPERS_DIR, capture_output=True, timeout=10)
        if probe.returncode:
            self.skipTest("TypeScript compiler API required")

    def test_compiler_checks_only_reachable_nullish_reads(self):
        self.require_compiler()
        prefix = ('function render(value: string | null | undefined, next: string, enabled: boolean, '
                  'undefined: unknown, obj: any) {\n  if (!value) console.warn("missing");\n')
        cases = {
            "truthy": ("if (value) return value.length;", []),
            "truthyElse": ("if (value) return value.length;\nelse return value.length;", [4]),
            "short": ("return value && value.length && value.toString();", []),
            "or": ("return value || value.length;", [3]),
            "falseAnd": ("return !value && value.length;", [3]),
            "falseOr": ("return !value || value.length;", []),
            "coalesce": ("return value ?? value.length;", [3]),
            "ternary": ("return (value != null) ? value.length : 0;", []),
            "ternaryBad": ("return value ? 0 : value.length;", [3]),
            "unknown": ("if (enabled) return value.length;", [3]),
            "repair": ("value = next;\nreturn value.length;", []),
            "rhs": ("value = value.trim();\nreturn value.length;", [3]),
            "rhsChain": ("value = value?.trim() ?? next;\nreturn value.length;", []),
            "exit": ("if (null == value) return;\nreturn value.length;", []),
            "continuing": ("if (null == value) console.warn('again');\nreturn value.length;", [4,4]),
            "elseExit": ("if (value) consume(value.length); else throw Error();\nreturn value.length;", []),
            "strict": ("if (value !== null) return value.length;", [3]),
            "shadowUndefined": ("if (value != undefined) return value.length;", [3]),
            "conditionRead": ("if (value.length || enabled) return;\nreturn value;", [3]),
            "nextUnsafe": ("if (value) consume(value.length);\nreturn value.length;", [4]),
            "negativeParentheses": ("return (!(value)) || value.length;", []),
            "unevaluatedPositive": ("return null != value && value?.trim().length;", []),
            "propertyDecoy": ("if (obj.value) return value.length;", [3]),
        }
        self.run_guard_cases({key: (prefix + tail + "\n}", lines)
                              for key, (tail, lines) in cases.items()})

    def test_compiler_resolves_lexical_bindings_for_guards_and_uses(self):
        self.require_compiler()
        prefix = 'function f(v?: string) {\n  if (!v) warn();\n'
        named = 'import { redirect as leave } from "next/navigation";\n'
        namespace = 'import * as nav from "next/navigation";\n'
        self.run_guard_cases({
            "named-local": (named + 'function f(v: string | null, leave: () => void) {\n'
                            '  if (!v) leave();\n  return v.length;\n}', [4]),
            "namespace-local": (namespace + 'function f(v: string | null, nav: {redirect(): void}) {\n'
                                '  if (!v) nav.redirect();\n  return v.length;\n}', [4]),
            "named-import": (named + 'function f(v?: string) {\n  if (!v) leave("/login");\n'
                             '  return v.length;\n}', []),
            "namespace-import": (namespace + 'function f(v?: string) {\n  if (!v) nav.redirect("/login");\n'
                                 '  return v.length;\n}', []),
            "nested-parameter": (prefix + '  return ["hi"].map(v => v.length);\n}', []),
            "destructured-parameter": (prefix + '  return [{k:"hi"}].map(({k:v}) => v.length);\n}', []),
            "outer-after-shadow": (prefix + '  ["hi"].map(v => v.length);\n  return v.length;\n}', [4]),
            "catch-binding": (prefix + '  try { run(); } catch(v: any) { log(v.message); }\n'
                              '  return v.length;\n}', [4]),
            "capture": (prefix + '  (() => log(v.length))();\n}', [3]),
            "shadowed-write": ('function f(v?: string) {\n  if (!v) { { let v = "local"; v = "new"; } }\n'
                               '  return v.length;\n}', [3]),
            "undefined-local": ('function f(v: string, undefined: number) {\n  if (v === undefined) warn();\n'
                                '  return v.length;\n}', []),
            "bare-var": (prefix + '  var v;\n  return v.length;\n}', [4]),
            "initializer-use": (prefix + '  var v = v.trim();\n  return v.length;\n}', [3]),
            "ordered-declarators": (prefix + '  var v = "restored", n = v.length;\n  return n;\n}', []),
        })

    def test_compiler_distinguishes_optional_receiver_from_optional_method(self):
        self.require_compiler()
        self.run_guard_cases({
            "property": ('function render(value?: string) {\n  if (!value) console.warn("missing");\n'
                         '  return value?.length;\n}', []),
            "element": ('function render(value?: string) {\n  if (!value) console.warn("missing");\n'
                        '  return value?.[0];\n}', []),
            "call": ('function render(value?: () => void) {\n  if (!value) console.warn("missing");\n'
                     '  return value?.();\n}', []),
            "later": ('function render(value?: string) {\n  if (!value) console.warn("missing");\n'
                      '  const maybe = value?.length;\n  return value.length;\n}', [4]),
            "safe-index-argument": ('function render(v?: any) {\n  if (!v) console.warn("missing");\n'
                                    '  return v?.[v.length];\n}', []),
            "safe-call-argument": ('function render(v?: any) {\n  if (!v) console.warn("missing");\n'
                                   '  return v?.(v.length);\n}', []),
            "safe-method-argument": ('function render(v?: any) {\n  if (!v) console.warn("missing");\n'
                                     '  return v?.f(v.length);\n}', []),
            "grouped-call": ('function render(v?: any) {\n  if (!v) console.warn("missing");\n'
                             '  return (v?.f)(v.length);\n}', [3]),
            "other-chain": ('function render(v?: any, other?: any) {\n  if (!v) console.warn("missing");\n'
                            '  return other?.f(v.length);\n}', [3]),
            "asserted-member": ('function render(v?: any) {\n  if (!v) console.warn("missing");\n'
                                '  return v?.f!(v.length);\n}', []),
            "method": ('function render(value?: { f?: () => void }) {\n  if (!value) console.warn("missing");\n'
                       '  return value.f?.();\n}', [3]),
        })


@unittest.skipUnless(shutil.which("ast-grep") and shutil.which("node"),
                     "real ast-grep and Node required")
class NarrowingReportIntegrationTests(unittest.TestCase):
    """Late narrowing findings must survive every public report renderer."""

    def test_bridge_preserves_partial_status_and_rejects_invalid_metadata(self):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="js-final-summary-", dir=artifacts) as tmp:
            root = Path(tmp)
            module = (REPO_ROOT / "modules/ubs-js.sh").read_text()
            begin = module.index("run_v2_legacy_parity_bridges(){")
            end = module.index("\n}\n", begin) + 2
            script = root / "bridge.sh"
            script.write_text(module[begin:end] + '\nrun_v2_legacy_parity_bridges "$@"\n')
            records = [{"rule": "js.debug.debugger", "severity": "critical", "category_id": "js.debug"},
                       {"rule": "js.typescript.type-narrowing", "severity": "warning", "category_id": "js.typescript"}]
            sink = root / "findings.ndjson"
            sink.write_text("".join(json.dumps(record) + "\n" for record in records))
            files = root / "files.0"
            files.write_bytes(b"source.ts\0")
            report = root / "summary.json"
            metadata = {"language": "js", "files": 1, "critical": 0, "warning": 0, "info": 0,
                        "status": "partial", "module_error": "ANALYZER_ERROR", "message": "scan interrupted",
                        "findings": [], "extras": {"profile": {"cache_hits": 0}}}
            env = {**os.environ, "UBS_SKIP_TYPE_NARROWING": "1", "PYTHONPATH": str(HELPERS_DIR)}
            for value in (metadata, None):
                with self.subTest(valid_metadata=isinstance(value, dict)):
                    report.write_text(json.dumps(value))
                    result = subprocess.run(["bash", str(script), str(sink), str(files), "2", "", str(report)],
                                            cwd=root, env=env, capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    if value is None:
                        self.assertIn("cannot finalize report", result.stderr)
                    else:
                        doc = json.loads(report.read_text())
                        self.assertEqual(doc["findings"], records)
                        self.assertEqual((doc["critical"], doc["warning"], doc["info"]), (1, 1, 0))
                        for key in ("language", "files", "status", "module_error", "message", "extras"):
                            self.assertEqual(doc[key], metadata[key])


    def test_inline_ignore_uses_the_narrowing_location_and_rule(self):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        project = Path(tempfile.mkdtemp(prefix="js-narrowing-ignore-", dir=artifacts))
        rule = "js.typescript.type-narrowing"
        uses = {
            "ignored.ts": f"console.log(value.length); // ubs:ignore[{rule}]",
            "different-rule.ts": "console.log(value.length); // ubs:ignore[js.debug.debugger]",
            "string-literal.ts": f'console.log("ubs:ignore[{rule}]", value.length);',
        }
        for name, use in uses.items():
            (project / name).write_text(
                'function show(value: string | null) {\n'
                '  if (!value) { console.warn("missing"); }\n'
                f'  {use}\n}}\n', encoding="utf-8",
            )
        env = dict(os.environ, UBS_NO_CACHE="1", UBS_SKIP_TYPE_NARROWING="0")
        for fmt in ("json", "sarif"):
            with self.subTest(fmt=fmt):
                run = subprocess.run(
                    [str(REPO_ROOT / "modules/ubs-js.sh"), "--ci", f"--format={fmt}", str(project)],
                    env=env, capture_output=True, text=True, timeout=60,
                )
                self.assertIn(run.returncode, (0, 1), run.stdout + run.stderr)
                report = json.loads(run.stdout)
                if fmt == "json":
                    paths = [Path(r["path"]).name for r in report["findings"] if r["rule"] == rule]
                    self.assertEqual(report["warning"], sum(r["severity"] == "warning" for r in report["findings"]))
                else:
                    paths = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].rsplit("/", 1)[-1]
                             for run_doc in report["runs"] for r in run_doc["results"] if r["ruleId"] == rule]
                self.assertCountEqual(paths, ["different-rule.ts", "string-literal.ts"])

    def test_module_narrowing_obeys_manifest_and_skip(self):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        project = Path(tempfile.mkdtemp(prefix="js-narrowing-selection-", dir=artifacts))
        selected = project / "selected\nwith\tseparators.ts"
        sibling = project / "unselected.ts"
        source = ('function show(value: string | null) {\n'
                  '  if (!value) { console.log("missing"); }\n'
                  '  console.log(value.length);\n}\n')
        for path in (selected, sibling):
            path.write_text(source, encoding="utf-8")
        manifest = project / "selected.0"
        manifest.write_bytes(os.fsencode(selected.name) + b"\0")
        env = dict(os.environ, UBS_NO_CACHE="1", UBS_SKIP_TYPE_NARROWING="0")
        for options, expected in (([], [str(selected)]), (["--skip=17"], [])):
            with self.subTest(options=options):
                run = subprocess.run(
                    [str(REPO_ROOT / "modules/ubs-js.sh"), "--ci", "--format=json", *options,
                     f"--files-from={manifest}", str(project)], env=env,
                    capture_output=True, text=True, timeout=60)
                self.assertIn(run.returncode, (0, 1), run.stderr)
                report = json.loads(run.stdout)
                self.assertEqual(report["files"], 1)
                records = [r for r in report["findings"] if r["rule"] == "js.typescript.type-narrowing"]
                self.assertEqual([r["path"] for r in records], expected)
                self.assertTrue(all(r["line"] == 3 and r["col"] > 0 for r in records))

    def test_narrowing_file_read_failure_keeps_other_findings_and_partial_status(self):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="js-narrowing-partial-", dir=artifacts))
        selected = root / "valid.ts"
        selected.write_text('function show(value: string | null) {\n'
                            '  if (!value) { console.log("missing"); }\n'
                            '  console.log(value.length);\n}\n')
        files = root / "files.0"
        files.write_bytes(os.fsencode(root / "vanished.ts") + b"\0" + os.fsencode(selected) + b"\0")
        module = (REPO_ROOT / "modules/ubs-js.sh").read_text()
        begin = module.index("run_v2_legacy_parity_bridges(){")
        end = module.index("\n}\n", begin) + 2
        script = root / "bridge.sh"
        script.write_text('source "$COMMON"\n_EXT_ARR=(ts)\nEXCLUDE_DIRS=()\n'
                          'ubs_resolve_helper() { printf -v "$1" "%s/%s" "$MODULE_DIR" "$2"; }\n'
                          + module[begin:end] + '\nrun_v2_legacy_parity_bridges "$@"\n')
        sink = root / "findings.ndjson"
        sink.touch()
        summary = root / "summary.json"
        summary.write_text(json.dumps({"status": "ok", "findings": [], "language": "js"}))
        env = dict(os.environ, COMMON=str(REPO_ROOT / "modules/lib/ubs-common.sh"),
                   MODULE_DIR=str(REPO_ROOT / "modules"), PROJECT_DIR=str(root), UBS_KEEP_TEMP="1",
                   UBS_SKIP_TYPE_NARROWING="0", PYTHONPATH=str(HELPERS_DIR))
        run = subprocess.run(["bash", str(script), str(sink), str(files), "0", "", str(summary)],
                             env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 2, run.stderr)
        report = json.loads(summary.read_text())
        self.assertEqual((report["status"], report["module_error"]), ("partial", "ANALYZER_ERROR"))
        self.assertEqual([(r["path"], r["line"]) for r in report["findings"]], [(str(selected), 3)])
        self.assertEqual(report["warning"], 1)

    def test_final_findings_and_counts_agree_across_report_formats(self):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="js-narrowing-reports-", dir=artifacts) as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            (project / "sample.ts").write_text(
                'function render(value: string | null) {\n'
                '  if (!value) { console.log("missing"); }\n'
                '  console.log(value.length);\n}\n')
            env = {**os.environ, "UBS_NO_AUTO_UPDATE": "1", "UBS_NO_CACHE": "1",
                   "UBS_SKIP_TYPE_NARROWING": "0"}
            rule = "js.typescript.type-narrowing"
            for meta in (False, True):
                for fmt in (("json", "sarif", "text") if not meta else ("json", "jsonl", "sarif")):
                    with self.subTest(meta=meta, format=fmt):
                        command = REPO_ROOT / ("ubs" if meta else "modules/ubs-js.sh")
                        sidecar = root / f"{meta}-{fmt}.ndjson"
                        args = [str(command), f"--format={fmt}", "--no-color", "--fail-on-warning"]
                        args += ["--only=js"] if meta else [f"--report-json={sidecar}"]
                        result = subprocess.run([*args, str(project)], cwd=root, env=env,
                                                capture_output=True, text=True, timeout=60)
                        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                        if fmt == "json":
                            doc = json.loads(result.stdout)
                            records = doc["findings"]
                            totals = doc["totals"] if meta else doc
                            self.assertIn(rule, {r.get("rule", r.get("rule_id")) for r in records})
                            for severity in ("critical", "warning", "info"):
                                self.assertEqual(totals[severity], sum(r["severity"] == severity for r in records))
                            if meta:
                                self.assertEqual(doc["scanners"][0]["warning"], totals["warning"])
                        elif fmt == "jsonl":
                            rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
                            records = [r for r in rows if r["type"] == "finding"]
                            totals = next(r for r in rows if r["type"] == "totals")
                            self.assertIn(rule, {r.get("rule", r.get("rule_id")) for r in records})
                            for severity in ("critical", "warning", "info"):
                                self.assertEqual(totals[severity], sum(r["severity"] == severity for r in records))
                        elif fmt == "sarif":
                            doc = json.loads(result.stdout)
                            records = [r for run in doc["runs"] for r in run["results"]]
                            narrowing = [r for r in records if r["ruleId"] == rule]
                            self.assertTrue(narrowing, result.stdout)
                            self.assertTrue(all(r["level"] == "warning" for r in narrowing))
                        else:
                            records = [json.loads(line) for line in sidecar.read_text().splitlines()]
                            self.assertIn(rule, {r["rule"] for r in records})
                            for severity, label in (("critical", "Critical issues"), ("warning", "Warning issues"), ("info", "Info items")):
                                counts = re.findall(rf"{label}: (\d+)", result.stdout)
                                self.assertTrue(counts, result.stdout)
                                self.assertEqual(int(counts[-1]), sum(r["severity"] == severity for r in records))


class ExemplarPatternsTests(unittest.TestCase):
    def test_exemplar_module_loads(self) -> None:
        patterns = load_patterns()
        rules = {p.rule_id for p in patterns}
        self.assertIn("js.debug.debugger", rules)
        self.assertIn("js.markers.todo-family", rules)
        self.assertIn("js.typescript.non-null-assertion", rules)


@unittest.skipUnless(shutil.which("ast-grep"), "real ast-grep required")
class CustomPolicyIntegrationTests(unittest.TestCase):
    """Requested policies must reach the real analyzer, report and exit gate."""

    def setUp(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix="js-policy-", dir=artifacts)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.rules = self.root / "team's policies"
        self.rules.mkdir()
        self.source = self.project / "sample.js"
        self.source.write_text("policyProbe();\n")

    def policy(self, name="policy.yml", rule_id="org.must-not-call", language="javascript"):
        path = self.rules / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f'id: "{rule_id}"\nlanguage: {language}\nseverity: error\n'
            'message: Project policy violation\nrule:\n  pattern: policyProbe()\n'
        )
        return path

    def scan(self, *args, meta=False, env=None):
        command = REPO_ROOT / ("ubs" if meta else "modules/ubs-js.sh")
        return subprocess.run(
            [str(command), "--format=json", "--no-color", f"--rules={self.rules}",
             *args, str(self.project)], cwd=self.root,
            env={**os.environ, "UBS_NO_AUTO_UPDATE": "1", "UBS_NO_CACHE": "1",
                 "UBS_SKIP_TYPE_NARROWING": "1", **(env or {})},
            capture_output=True, text=True, timeout=45,
        )

    def assert_policy(self, result, rule_id="org.must-not-call"):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIn(rule_id, result.stdout)
        return report

    def test_error_policy_is_critical_without_fail_on_warning(self):
        self.policy()
        report = self.assert_policy(self.scan())
        self.assertGreater(report["critical"], 0)

    def test_nested_yaml_policy_reaches_meta_runner(self):
        self.policy("nested/custom.yaml")
        self.assert_policy(self.scan(meta=True))

    def test_custom_policy_is_not_downgraded_by_builtin_async_calibration(self):
        self.policy(rule_id="js.async.await-no-try")
        self.assert_policy(self.scan(), "js.async.await-no-try")

    def test_custom_policy_does_not_inherit_builtin_listener_filter(self):
        self.policy(rule_id="js.resource.listener-no-remove")
        self.assert_policy(self.scan(), "js.resource.listener-no-remove")

    def test_custom_filename_cannot_be_overwritten_by_builtin(self):
        self.policy("parseInt-no-radix.yml")
        self.assert_policy(self.scan())

    def test_multiple_documents_and_quoted_ids_are_all_counted(self):
        path = self.policy()
        path.write_text(path.read_text() + '\n---\n' +
                        path.read_text().replace('org.must-not-call', 'org.second-policy'))
        report = self.assert_policy(self.scan())
        self.assertIn("org.second-policy", json.dumps(report))

    def test_typescript_and_tsx_keep_the_authored_grammar(self):
        self.source.write_text("const value = 1;\n")
        for suffix, language in (("ts", "typescript"), ("tsx", "tsx")):
            with self.subTest(language=language):
                self.policy(f"{suffix}.yaml", f"org.{suffix}", language)
                (self.project / f"sample.{suffix}").write_text("policyProbe();\n")
                self.assert_policy(self.scan(), f"org.{suffix}")

    def test_invalid_policy_never_becomes_success(self):
        self.policy().write_text("id: broken\nlanguage: javascript\nrule: [\n")
        result = self.scan()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_empty_policy_never_becomes_success(self):
        result = self.scan()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("rules", result.stderr.lower())

    def test_missing_policy_never_becomes_success(self):
        self.rules = self.root / "missing-policy"
        result = self.scan()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_policy_not_filtered_by_native_token_prefilter(self):
        self.policy().write_text('id: org.loop\nlanguage: javascript\nseverity: error\n'
                                 'rule:\n  kind: while_statement\n')
        self.source.write_text("while (ready) { tick(); }\n")
        self.assert_policy(self.scan(), "org.loop")

    def test_list_and_dump_include_nested_yaml_without_flattening(self):
        self.policy("nested/custom.yaml")
        dump = self.root / "team's dump"
        result = self.scan("--list-rules", f"--dump-rules={dump}")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("org.must-not-call", result.stdout)
        self.assertTrue((dump / "rules/custom/nested/custom.yaml").is_file())
        self.assertTrue((dump / "sgconfig-custom.yml").is_file())

    def test_custom_cache_is_invalidated_when_policy_changes(self):
        path = self.policy("nested/custom.yaml")
        path.write_text(path.read_text().replace("policyProbe()", "notCalled()"))
        env = {"UBS_NO_CACHE": "0", "UBS_CACHE_DIR": str(self.root / "cache")}
        first = self.scan(env=env)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.policy("nested/custom.yaml")
        self.assert_policy(self.scan(env=env))

    def broken_analyzer(self):
        binary = self.root / "ast-grep"
        state = self.root / "analyzer-state"
        state.write_text("broken")
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\nfrom pathlib import Path\n"
            "if '--version' in sys.argv:\n    print('ast-grep 0.45.3'); sys.exit(0)\n"
            "if '-c' not in sys.argv:\n    sys.exit(0)\n"
            "config = sys.argv[sys.argv.index('-c') + 1]\n"
            "if not config.endswith('sgconfig-custom.yml'):\n    sys.exit(0)\n"
            "print(json.dumps({'ruleId': 'org.must-not-call', 'file': sys.argv[-1],\n"
            "    'range': {'start': {'line': 0, 'column': 0}}, 'severity': 'error',\n"
            "    'message': 'Retained policy finding'}))\n"
            f"if Path({str(state)!r}).read_text() == 'broken':\n    print('{{invalid-json')\n"
        )
        binary.chmod(0o755)
        return binary, state

    def test_partial_findings_reach_every_meta_renderer(self):
        self.policy()
        binary, _ = self.broken_analyzer()
        for fmt in ("json", "jsonl", "sarif", "text"):
            with self.subTest(format=fmt):
                result = self.scan(f"--format={fmt}", meta=True,
                                   env={"UBS_AST_GREP_BIN": str(binary),
                                        "PATH": str(binary.parent) + os.pathsep + os.environ["PATH"]})
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("org.must-not-call", result.stdout)
                if fmt == "json":
                    self.assertEqual(json.loads(result.stdout)["status"], "partial")
                elif fmt == "jsonl":
                    records = [json.loads(line) for line in result.stdout.splitlines()]
                    self.assertEqual(records[-1]["status"], "partial")
                elif fmt == "sarif":
                    runs = json.loads(result.stdout)["runs"]
                    self.assertTrue(any(inv.get("executionSuccessful") is False
                                        for run in runs for inv in run.get("invocations", [])))
                else:
                    self.assertIn("Partial: [ANALYZER_ERROR]", result.stdout)
                    self.assertNotIn("good:", result.stdout)

    def test_failed_analysis_is_retried_and_can_recover_with_cache_enabled(self):
        self.policy()
        binary, state = self.broken_analyzer()
        env = {"UBS_AST_GREP_BIN": str(binary), "UBS_NO_CACHE": "0",
               "UBS_CACHE_DIR": str(self.root / "cache")}
        for _ in range(2):
            result = self.scan(env=env)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout)["status"], "partial")
        state.write_text("healthy")
        self.assert_policy(self.scan(env=env))

    @unittest.skipUnless(os.name == "posix" and Path("/proc").exists(), "Linux process-group check")
    def test_meta_deadline_stops_isolated_analyzer(self):
        import signal
        import time
        self.policy()
        binary = self.root / "ast-grep"
        pid_file = self.root / "analyzer.pid"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys, time\nfrom pathlib import Path\n"
            "if '--version' in sys.argv:\n    print('ast-grep 0.45.3'); sys.exit(0)\n"
            "if '-c' not in sys.argv:\n    sys.exit(0)\n"
            f"Path({str(pid_file)!r}).write_text(json.dumps([os.getpid(), "
            "Path('/proc/self/stat').read_text().partition(' ')[0]]))\n"
            "time.sleep(30)\n"
        )
        binary.chmod(0o755)
        try:
            result = self.scan(meta=True, env={
                "PATH": str(binary.parent) + os.pathsep + os.environ["PATH"],
                "UBS_MODULE_TIMEOUT": "4", "UBS_MODULE_TIMEOUT_GRACE": "1",
            })
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("MODULE_TIMEOUT", result.stdout + result.stderr)
            self.assertTrue(pid_file.is_file(), result.stdout + result.stderr)
            _local_pid, proc_pid = json.loads(pid_file.read_text())
            state = Path(f"/proc/{proc_pid}/stat")
            deadline = time.monotonic() + 1.0
            while True:
                try:
                    child_state = state.read_text().rpartition(")")[2].split()[0]
                except FileNotFoundError:
                    break
                if child_state == "Z":
                    break
                self.assertLess(time.monotonic(), deadline, "analyzer survived the module deadline")
                time.sleep(0.01)
        finally:
            if pid_file.is_file():
                try:
                    os.kill(int(json.loads(pid_file.read_text())[0]), signal.SIGKILL)
                except ProcessLookupError:
                    pass


class AstCompletenessTests(unittest.TestCase):
    """Broken analyzer output must retain evidence and fail the coverage gate."""

    def setUp(self):
        from ubs_core import js_ast
        self.ast = js_ast
        self.tmp = tempfile.TemporaryDirectory(prefix="js-ast-boundary-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = self.root / "sgconfig-custom.yml"
        self.config.write_text("ruleDirs: []\n")
        self.source = self.root / "sample.js"
        self.source.write_text("policyProbe();\n")
        self.match = {
            "ruleId": "org.critical-policy", "file": str(self.source),
            "range": {"start": {"line": 0, "column": 0}},
            "severity": "error", "message": "Policy violation",
        }

    def invoke(self, stdout, returncode=0, stderr="", **kwargs):
        from ubs_core.external_tools import ToolStreamOutput
        sink, errors = io.StringIO(), []
        output = ToolStreamOutput(returncode, io.BytesIO(stdout.encode("utf-8")), stderr)
        with mock.patch.object(self.ast, "run_command_stream", return_value=nullcontext(output)):
            counts = self.ast.scan_config(
                self.config, [self.source], sink, "custom", errors=errors, **kwargs,
            )
        records = [json.loads(line) for line in sink.getvalue().splitlines()]
        return counts, records, errors

    def test_invalid_json_keeps_valid_diagnostics(self):
        counts, records, errors = self.invoke("{broken\n" + json.dumps(self.match) + '\n{"truncated":')
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(records[0]["line"], 1)
        self.assertIn("2 malformed diagnostic(s)", errors[0])

    def test_invalid_record_shapes_never_crash_or_look_clean(self):
        invalid = [None, [], 1, "diagnostic", {}, {**self.match, "ruleId": []},
                   {**self.match, "file": 42}, {**self.match, "file": "a\0.js"},
                   {**self.match, "range": None}, {**self.match, "range": {"start": []}},
                   {**self.match, "severity": "fatal-typo"}, {**self.match, "message": {}}]
        for record in invalid:
            with self.subTest(record=record):
                counts, rows, errors = self.invoke(json.dumps(record) + "\n" + json.dumps(self.match))
                self.assertEqual(counts["critical"], 1)
                self.assertEqual(len(rows), 1)
                self.assertTrue(errors)

    def test_invalid_positions_are_not_invented_as_line_one(self):
        for field in ("line", "column"):
            for value in (None, -1, True, 1.5, "1", [], {}):
                with self.subTest(field=field, value=value):
                    start = {"line": 0, "column": 0, field: value}
                    record = {**self.match, "range": {"start": start}}
                    counts, rows, errors = self.invoke(json.dumps(record))
                    self.assertEqual(sum(counts.values()), 0)
                    self.assertFalse(rows)
                    self.assertTrue(errors)

    def test_invalid_end_ranges_are_not_complete_evidence(self):
        for end in (None, [], {}, {"line": True, "column": 0}, {"line": -1, "column": 0},
                    {"line": 0, "column": 1}):
            with self.subTest(end=end):
                invalid = {**self.match, "range": {"start": {"line": 0, "column": 2}, "end": end}}
                counts, rows, errors = self.invoke(json.dumps(invalid) + "\n" + json.dumps(self.match))
                self.assertEqual(counts["critical"], 1)
                self.assertEqual(len(rows), 1)
                self.assertTrue(errors)

    def test_error_exit_without_evidence_is_partial(self):
        counts, rows, errors = self.invoke("", returncode=1)
        self.assertFalse(rows)
        self.assertEqual(sum(counts.values()), 0)
        self.assertIn("without valid diagnostics", errors[0])

    def test_successful_empty_stream_is_complete(self):
        _, rows, errors = self.invoke(" \n\n")
        self.assertFalse(rows or errors)

    def test_filtered_valid_diagnostic_does_not_become_analyzer_error(self):
        _, rows, errors = self.invoke(json.dumps(self.match), returncode=1, count_only=set())
        self.assertFalse(rows or errors)

    def test_abnormal_exit_keeps_findings(self):
        counts, rows, errors = self.invoke(json.dumps(self.match), returncode=2)
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(len(rows), 1)
        self.assertIn("exited 2", errors[0])

    def test_native_stderr_error_cannot_hide_behind_zero_exit(self):
        counts, rows, errors = self.invoke(json.dumps(self.match), stderr="ERROR: missing selected source\n")
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(len(rows), 1)
        self.assertTrue(any("analyzer error(s) on stderr" in error for error in errors))

    def test_complete_stderr_stream_is_checked_beyond_preview(self):
        counts, rows, errors = self.real_analyzer(
            "import json, sys\n"
            f"print(json.dumps({self.match!r}))\n"
            "sys.stderr.write('Warning: analyzer note\\n' * 300)\n"
            "sys.stderr.write('ERROR: missing selected source\\n')\n"
        )
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(len(rows), 1)
        self.assertTrue(any("analyzer error(s) on stderr" in error for error in errors))

    def test_many_malformed_records_have_bounded_diagnostics(self):
        _, _, errors = self.invoke("not-json\n" * 10000)
        self.assertEqual(len(errors), 1)
        self.assertIn("10000 malformed", errors[0])
        self.assertLess(len(errors[0]), 400)

    def test_observed_corruption_survives_sink_failure(self):
        from ubs_core.external_tools import ToolStreamOutput
        errors = []
        output = ToolStreamOutput(0, io.BytesIO(b"null\n" + json.dumps(self.match).encode() + b"\n"), "")
        sink = mock.Mock()
        sink.write.side_effect = OSError("consumer sink failed")
        with mock.patch.object(self.ast, "run_command_stream", return_value=nullcontext(output)):
            with self.assertRaisesRegex(OSError, "consumer sink failed"):
                self.ast.scan_config(self.config, [self.source], sink, "custom", errors=errors)
        self.assertEqual(len(errors), 1)
        self.assertIn("1 malformed diagnostic", errors[0])

    def test_no_error_accumulator_still_rejects_incomplete_analysis(self):
        from ubs_core.external_tools import ToolStreamOutput
        for code, payload in ((1, b""), (2, b""), (0, b"null\n"), (0, b"\xff\n")):
            with self.subTest(code=code, payload=payload):
                valid = json.dumps(self.match).encode() + b"\n" if payload else b""
                output = ToolStreamOutput(code, io.BytesIO(valid + payload), "")
                sink = io.StringIO()
                with mock.patch.object(self.ast, "run_command_stream", return_value=nullcontext(output)):
                    with self.assertRaises(RuntimeError):
                        self.ast.scan_config(self.config, [self.source], sink, "custom")
                self.assertEqual(bool(sink.getvalue()), bool(valid))
        with mock.patch.dict(os.environ, {"UBS_AST_GREP_BIN": str(self.root / "absent")}):
            with self.assertRaisesRegex(RuntimeError, "could not launch"):
                self.ast.scan_config(self.config, [self.source], io.StringIO(), "custom")

    def test_missing_config_is_not_a_clean_scan(self):
        sink, errors = io.StringIO(), []
        self.ast.scan_config(self.root / "absent.yml", [self.source], sink, "custom", errors=errors)
        self.assertTrue(errors)
        self.assertEqual(sink.getvalue(), "")

    def test_missing_rule_pack_is_not_a_clean_scan(self):
        errors = []
        self.ast.scan_all(self.root / "absent", [self.source], io.StringIO(), errors=errors)
        self.assertTrue(errors)

    def test_missing_config_and_grammar_raise_without_error_accumulator(self):
        with self.assertRaisesRegex(RuntimeError, "missing or nonregular config"):
            self.ast.scan_config(self.root / "absent.yml", [self.source], io.StringIO(), "custom")
        with self.assertRaisesRegex(RuntimeError, "missing or nonregular config"):
            self.ast.scan_all(self.root / "absent", [self.source], io.StringIO())

    def test_no_error_accumulator_keeps_custom_findings_before_missing_grammar_error(self):
        from ubs_core.external_tools import ToolStreamOutput
        output = ToolStreamOutput(1, io.BytesIO(json.dumps(self.match).encode() + b"\n"), "")
        sink = io.StringIO()
        with mock.patch.object(self.ast, "run_command_stream", return_value=nullcontext(output)):
            with self.assertRaisesRegex(RuntimeError, "sgconfig-typescript.yml"):
                self.ast.scan_all(self.root, [self.source], sink, count_only=set(),
                                  severity_overrides={self.match["ruleId"]: "info"})
        record = json.loads(sink.getvalue())
        self.assertEqual(record["rule"], self.match["ruleId"])
        self.assertEqual(record["severity"], "critical")

    def test_missing_grammar_is_partial_even_with_other_configs_present(self):
        errors = []
        from ubs_core.external_tools import ToolStreamOutput
        output = ToolStreamOutput(0, io.BytesIO(), "")
        with mock.patch.object(self.ast, "run_command_stream", return_value=nullcontext(output)):
            self.ast.scan_all(self.root, [self.source], io.StringIO(), errors=errors)
        self.assertEqual(len(errors), 3)
        self.assertTrue(any("typescript" in error for error in errors))

    def test_empty_selection_does_not_require_config(self):
        errors = []
        self.ast.scan_config(self.root / "absent.yml", [], io.StringIO(), "custom", errors=errors)
        self.assertFalse(errors)
        self.assertEqual(self.ast.scan_config(self.root / "absent.yml", [], io.StringIO(), "custom"),
                         {"critical": 0, "warning": 0, "info": 0})
        self.assertEqual(self.ast.scan_all(self.root / "absent", [], io.StringIO()),
                         {"critical": 0, "warning": 0, "info": 0})

    def test_partial_output_sets_summary_exit_and_refuses_cache(self):
        from ubs_core import js_scan
        from ubs_core.cache import ScanCache
        from ubs_core.external_tools import ToolStreamOutput
        selected = self.root / "files.list"
        selected.write_bytes(os.fsencode(self.source) + b"\0")
        report = self.root / "report.json"
        for grammar in ("javascript", "typescript", "tsx"):
            (self.root / f"sgconfig-{grammar}.yml").write_text("ruleDirs: []\n")
        def analyzer(tool, *args, **kwargs):
            payload = (json.dumps(self.match) + "\ninvalid-json\n").encode() if "custom" in tool else b""
            return nullcontext(ToolStreamOutput(0, io.BytesIO(payload), ""))
        with mock.patch.object(self.ast, "run_command_stream", side_effect=analyzer), \
                mock.patch.object(ScanCache, "store_scanned_files") as store, \
                mock.patch.dict(os.environ, {"UBS_CACHE_DIR": str(self.root / "cache"), "UBS_NO_CACHE": "0"}):
            code = js_scan.main([
                "--files-from", str(selected), "--sink", str(self.root / "findings.jsonl"),
                "--json-out", str(report), "--project-dir", str(self.root),
                "--ast-rule-dir", str(self.root),
            ])
        self.assertEqual(code, 2)
        doc = json.loads(report.read_text())
        self.assertEqual(doc["status"], "partial")
        self.assertEqual(doc["module_error"], "ANALYZER_ERROR")
        self.assertEqual(doc["critical"], 1)
        self.assertIn("org.critical-policy", report.read_text())
        store.assert_not_called()

    def real_analyzer(self, body):
        binary = self.root / "ast-grep"
        binary.write_text(f"#!{sys.executable}\n" + body)
        binary.chmod(0o755)
        sink, errors = io.StringIO(), []
        with mock.patch.dict(os.environ, {"UBS_AST_GREP_BIN": str(binary)}):
            counts = self.ast.scan_config(self.config, [self.source], sink, "custom", errors=errors)
        return counts, [json.loads(line) for line in sink.getvalue().splitlines()], errors

    def test_invalid_utf8_marks_partial_without_losing_valid_prefix(self):
        payload = (json.dumps(self.match) + "\n").encode() + b"\xff\n"
        counts, rows, errors = self.real_analyzer(f"import sys\nsys.stdout.buffer.write({payload!r})\n")
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(len(rows), 1)
        self.assertTrue(any("UTF-8" in error for error in errors), errors)

    def test_record_limit_is_partial_and_preserves_later_diagnostics(self):
        from ubs_core import external_tools
        prefix = json.dumps(self.match) + "\n"
        later = json.dumps({**self.match, "ruleId": "org.later-policy"}) + "\n"
        with mock.patch.object(external_tools, "OUTPUT_RECORD_LIMIT", len(prefix.encode()) + 10):
            counts, rows, errors = self.real_analyzer(
                f"import sys\nsys.stdout.write({prefix!r} + 'x' * 10000 + '\\n' + {later!r})\n"
            )
        self.assertEqual(counts["critical"], 2)
        self.assertEqual([row["rule"] for row in rows], ["org.critical-policy", "org.later-policy"])
        self.assertTrue(any("output exceeds" in error for error in errors), errors)

    def test_large_stream_preserves_every_finding_with_bounded_memory(self):
        import tracemalloc
        row = {**self.match, "text": "x" * 1024}
        count = 20000
        self.source.write_text("policyProbe();\n" * count)
        self.assertGreater(len((json.dumps(row) + "\n").encode()) * count, 16 * 1024 * 1024)
        binary = self.root / "ast-grep"
        binary.write_text(
            f"#!{sys.executable}\nimport json, sys\nrow = {row!r}\n"
            f"for line in range({count}):\n"
            "    row['range']['start']['line'] = line\n"
            "    sys.stdout.write(json.dumps(row) + '\\n')\n"
            "sys.exit(1)\n"
        )
        binary.chmod(0o755)
        output = self.root / "large-findings.jsonl"
        errors = []
        with output.open("w", encoding="utf-8") as sink, \
                mock.patch.dict(os.environ, {"UBS_AST_GREP_BIN": str(binary)}):
            tracemalloc.start()
            try:
                counts = self.ast.scan_config(self.config, [self.source], sink, "custom", errors=errors)
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
        self.assertEqual(counts, {"critical": count, "warning": 0, "info": 0}, errors)
        self.assertFalse(errors)
        # Includes the source-line cache, but a whole analyzer-output buffer
        # or a larger total cap would exceed this budget by many MiB.
        self.assertLess(peak, 4 * 1024 * 1024, f"AST ingestion peaked at {peak} bytes")
        actual = 0
        with output.open(encoding="utf-8") as sink:
            for actual, line in enumerate(sink, 1):
                finding = json.loads(line)
                self.assertEqual((finding["rule"], finding["path"], finding["line"], finding["col"],
                                  finding["severity"]),
                                 (self.match["ruleId"], str(self.source), actual, 1, "critical"))
        self.assertEqual(actual, count)

    def test_failed_stream_does_not_prevent_later_batches(self):
        invocations = self.root / "commands.jsonl"
        binary = self.root / "ast-grep"
        binary.write_text(
            f"#!{sys.executable}\nimport json, sys\nfrom pathlib import Path\n"
            f"log = Path({str(invocations)!r})\nfirst = not log.exists()\n"
            "with log.open('a') as sink:\n    sink.write(json.dumps(sys.argv) + '\\n')\n"
            f"row = {self.match!r}\nrow['range']['start']['line'] = 0 if first else 1\n"
            "print(json.dumps(row))\nsys.exit(2 if first else 1)\n"
        )
        binary.chmod(0o755)
        sink, errors = io.StringIO(), []
        with mock.patch.object(self.ast, "_BATCH", 1), \
                mock.patch.dict(os.environ, {"UBS_AST_GREP_BIN": str(binary)}):
            counts = self.ast.scan_config(self.config, [self.source, self.source], sink, "custom", errors=errors)
        self.assertEqual(counts, {"critical": 2, "warning": 0, "info": 0})
        self.assertTrue(any("exited 2" in error for error in errors), errors)
        self.assertEqual([json.loads(line)["line"] for line in sink.getvalue().splitlines()], [1, 2])
        commands = [json.loads(line) for line in invocations.read_text().splitlines()]
        self.assertEqual(len(commands), 2)
        self.assertTrue(all("--" in command for command in commands))

    def test_timeout_preserves_flushed_findings(self):
        with mock.patch.object(self.ast, "_TIMEOUT", 1.0):
            counts, rows, errors = self.real_analyzer(
                f"import sys, time\nprint({json.dumps(self.match)!r}, flush=True)\ntime.sleep(30)\n"
            )
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(len(rows), 1)
        self.assertTrue(any("timed out" in error for error in errors), errors)

    @unittest.skipUnless(os.name == "posix" and Path("/proc").exists(), "Linux process-group check")
    def test_timeout_stops_analyzer_descendants(self):
        import signal
        import time
        pid_file = self.root / "child.pid"
        state_file = self.root / "child-proc.pid"
        child_code = (
            "import time\nfrom pathlib import Path\n"
            f"Path({str(state_file)!r}).write_text(Path('/proc/self/stat').read_text().partition(' ')[0])\n"
            "time.sleep(30)\n"
        )
        try:
            with mock.patch.object(self.ast, "_TIMEOUT", 1.0):
                _, _, errors = self.real_analyzer(
                    "import subprocess, sys, time\nfrom pathlib import Path\n"
                    f"child = subprocess.Popen([sys.executable, '-c', {child_code!r}])\n"
                    f"Path({str(pid_file)!r}).write_text(str(child.pid))\n"
                    f"print({json.dumps(self.match)!r}, flush=True)\ntime.sleep(30)\n"
                )
            self.assertTrue(any("timed out" in error for error in errors), errors)
            self.assertTrue(pid_file.is_file())
            self.assertTrue(state_file.is_file())
            state = Path(f"/proc/{int(state_file.read_text())}/stat")
            # Waiting for the direct child does not wait for its descendants.
            # Give group SIGKILL delivery a bounded grace period, but fail if
            # the descendant remains alive (its own sleep lasts 30 seconds).
            deadline = time.monotonic() + 1.0
            while True:
                try:
                    child_state = state.read_text().rpartition(")")[2].split()[0]
                except FileNotFoundError:
                    break
                if child_state == "Z":
                    break
                self.assertLess(time.monotonic(), deadline, "analyzer child is still running")
                time.sleep(0.01)
        finally:
            # Do not leave a live test child behind if the assertion regresses.
            if pid_file.is_file():
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_missing_binary_is_partial(self):
        errors = []
        with mock.patch.dict(os.environ, {"UBS_AST_GREP_BIN": str(self.root / "absent")}):
            self.ast.scan_config(self.config, [self.source], io.StringIO(), "custom", errors=errors)
        self.assertTrue(any("could not launch" in error for error in errors), errors)

    @unittest.skipUnless(os.name == "posix", "POSIX signal handlers")
    def test_execution_restores_signal_handlers(self):
        import signal
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        before = {sig: signal.getsignal(sig) for sig in signals}
        self.real_analyzer("pass\n")
        self.assertEqual({sig: signal.getsignal(sig) for sig in signals}, before)
        with mock.patch.object(self.ast, "_TIMEOUT", 0.2):
            self.real_analyzer("import time\ntime.sleep(30)\n")
        self.assertEqual({sig: signal.getsignal(sig) for sig in signals}, before)

    @unittest.skipUnless(os.name == "posix", "POSIX signal handlers")
    def test_execution_respects_explicit_signal_policy(self):
        import signal
        previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            self.real_analyzer("pass\n")
            self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGTERM, previous)

    def test_process_runner_can_be_called_from_worker_thread(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=1) as executor:
            counts, rows, errors = executor.submit(self.real_analyzer, "pass\n").result(timeout=5)
        self.assertFalse(rows or errors)
        self.assertEqual(sum(counts.values()), 0)


class MaskRegexTests(unittest.TestCase):
    """Pattern.mask_regex blanks an idiom before the search without moving
    line numbers or hiding the rest of the line."""

    def test_masked_span_is_invisible_but_the_rest_of_the_line_counts(self) -> None:
        p = _pat(
            regex=re.compile(r"\bdebugger\b"),
            mask_regex=re.compile(r"debugger\s*;\s*//\s*allowed"),
        )
        text = "\n".join([
            "debugger; // allowed",
            "debugger; // allowed  debugger;",
            "debugger;",
        ])
        hits = list(iter_matches(p, text))
        self.assertEqual([line for line, _ in hits], [2, 3])
        # Reported text is the original source, not the masked copy.
        self.assertEqual(hits[0][1], "debugger; // allowed  debugger;")


class LooseEqualityNullishTests(unittest.TestCase):
    """GH #137: `x == null` / `x != undefined` is the deliberate nullish idiom
    (ESLint eqeqeq "smart" exempts it); every other loose comparison on the
    same line must still count."""

    def setUp(self) -> None:
        patterns = [p for p in load_patterns() if p.rule_id == "js.type-coercion.loose-equality"]
        self.assertEqual(len(patterns), 1)
        self.pattern = patterns[0]

    def hits(self, text: str) -> list[int]:
        return [line for line, _ in iter_matches(self.pattern, text)]

    def test_nullish_comparisons_are_exempt(self) -> None:
        src = "\n".join([
            "if (value == null) {",
            "const unknown = summary?.costUsd == null;",
            "meta.agentUsed != null && meta.originalModel != null",
            "if (leaders.get(key) == null) {}",
            "if (x == undefined) {}",
            "if (null == x) {}",
            "if (undefined != x) {}",
            "x==null",
        ])
        self.assertEqual(self.hits(src), [])

    def test_other_loose_comparisons_still_report(self) -> None:
        src = "\n".join([
            "if (x == 'x') {}",              # 1
            "if (x == null && y == 5) {}",   # 2: the nullish half is masked, y == 5 is not
            "if (x == nullable) {}",         # 3: not the literal null
            "if (x == undefinedValue) {}",   # 4
            "x==5",                          # 5
            "if (typeof x == 'string') {}",  # 6
            "if (a === null) {}",            # strict: never reported
            "if (a <= null) {}",             # relational: never reported
        ])
        self.assertEqual(self.hits(src), [1, 2, 3, 4, 5, 6])


class LooseEqualityCodeOnlyTests(unittest.TestCase):
    """GH #157: `==` inside a string, template text, comment or regex literal
    is not a comparison; `${...}` interpolation bodies are code and count."""

    def lines(self, src: str) -> list[int]:
        patterns = [p for p in load_patterns() if p.rule_id == "js.type-coercion.loose-equality"]
        self.assertTrue(patterns[0].code_only)
        with tempfile.TemporaryDirectory(prefix="ubs-js157-") as tmp:
            path = Path(tmp) / "repro.ts"
            path.write_text(src, encoding="utf-8")
            sink = io.StringIO()
            scan_patterns(patterns, [path], sink, skip=set())
        return [json.loads(line)["line"] for line in sink.getvalue().splitlines()]

    def test_non_code_text_is_not_a_comparison(self) -> None:
        src = "\n".join([
            "const s = 'pip install pkg==1.0.0';",
            'const t = "a != b";',
            "const u = `x == y`;",
            "// comment a == b",
            "/* block a != b */",
            "const r = /a==b/.test(s);",
        ]) + "\n"
        self.assertEqual(self.lines(src), [])

    def test_real_comparisons_still_report(self) -> None:
        src = "\n".join([
            "const u = `x == ${a == b} y`;",    # 1: interpolation is code
            "if (a == b) {}",                   # 2
            "const m = y != z; // tail a == b", # 3: code before the comment
            "const q = `${`in ${p == q}`}`;",   # 4: nested interpolation
            "const s = 'pkg==1' == other;",     # 5: string blanked, operator kept
            "const n = x == null;",             # nullish idiom: still exempt
        ]) + "\n"
        self.assertEqual(self.lines(src), [1, 2, 3, 4, 5])

    def test_exclusion_reads_code_and_marker_reads_comments(self) -> None:
        src = "\n".join([
            "expect(x == y).toBe(true); // prefer ===",  # 1: `===` only in a comment
            "log('use !=='); if (a != b) {}",             # 2: `!==` only in a string
            "if (a == b && c === d) {}",                  # legacy: strict on the line drops it
            "if (a == b) {} // ubs:ignore",               # the marker is a comment: honoured
        ]) + "\n"
        self.assertEqual(self.lines(src), [1, 2])

    def test_lexer_edges_neither_hide_code_nor_expose_literals(self) -> None:
        src = "\n".join([
            "<p>Don't {a == b ? 'x' : 'y'}</p>",  # 1: a JSX apostrophe opens no string
            "return /==/.test(s);",               # a regex literal starting with `=`
            "f(/=x==y/.test(s));",                # same, after `(`
            'return"a==b";',                      # minified keyword + string
            "x /= 2; if (y == z) {}",             # 5: `/=` after an operand still assigns
        ]) + "\n"
        self.assertEqual(self.lines(src), [1, 5])


class OperatorRulesCodeOnlyTests(unittest.TestCase):
    """Bead a1oa: the operator rules in eq_regex_dom read executable code only,
    like loose-equality (GH #157). Thresholds are zeroed so single lines show;
    regex, exclusions and code_only are the shipped pattern's."""

    def lines(self, rule_id: str, src: str) -> list[int]:
        import dataclasses
        patterns = [dataclasses.replace(p, thresholds=((0, "info"),))
                    for p in load_patterns() if p.rule_id == rule_id]
        self.assertEqual(len(patterns), 1)
        self.assertTrue(patterns[0].code_only)
        with tempfile.TemporaryDirectory(prefix="ubs-a1oa-") as tmp:
            path = Path(tmp) / "ops.ts"
            path.write_text(src, encoding="utf-8")
            sink = io.StringIO()
            scan_patterns(patterns, [path], sink, skip=set())
        return [json.loads(line)["line"] for line in sink.getvalue().splitlines()]

    def test_bitwise_ops(self) -> None:
        src = "\n".join([
            "const url = '/api?a=1&b=2';",       # `&` in a string
            "const re = /^\\s*private/;",         # `^` anchor in a regex literal
            "// flags & MASK",                    # comment
            "const t = `x ^ y`;",                 # template text
            "const m = flags & MASK;",            # 5: real bitwise and
            "const s = `${a ^ b}`;",              # 6: interpolation is code
            "const k = x << 2; // shift",         # 7: code before a trailing comment
            "if (a && b) {}",                     # logical and: still excluded
        ]) + "\n"
        self.assertEqual(self.lines("js.equality.bitwise-ops", src), [5, 6, 7])

    def test_float_equality(self) -> None:
        src = "\n".join([
            "log('x == 0.5');",                   # string
            "// if (x === 0.1)",                  # comment
            "if (ratio === 0.1) {}",              # 3
        ]) + "\n"
        self.assertEqual(self.lines("js.equality.float-equality", src), [3])

    def test_modulo_variable(self) -> None:
        src = "\n".join([
            "printf('%d items', n);",             # format specifier in a string
            "const s = `${pct}%s`;",              # template text after the interpolation
            "const r = total % count;",           # 3
        ]) + "\n"
        self.assertEqual(self.lines("js.equality.modulo-variable", src), [3])


class AnalyzerCategoryTests(unittest.TestCase):
    """GH #134: analyzer findings must resolve to the category number that
    --skip and the text renderer use, whatever prefix their rule id carries."""

    def test_ctcompare_maps_to_security(self) -> None:
        self.assertEqual(_record_category({"rule": "javascript.ctcompare.unsafe_secret_compare"}), 7)

    def test_explicit_category_id_is_honoured(self) -> None:
        self.assertEqual(_record_category({"rule": "javascript.something.new",
                                           "category_id": "js.type-coercion"}), 4)
        self.assertEqual(_record_category({"rule": "javascript.something.new",
                                           "category_id": "js.security"}), 7)

    def test_unknown_rule_without_category_stays_unmapped(self) -> None:
        self.assertIsNone(_record_category({"rule": "javascript.something.new"}))
        self.assertIsNone(_record_category({"rule": "javascript.something.new",
                                            "category_id": "js.not-a-category"}))


class MetaRunnerRegressionTests(unittest.TestCase):
    """End-to-end through the meta-runner, the way the reports were filed."""

    def setUp(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix="js-issue-", dir=artifacts)
        self.addCleanup(self.tmp.cleanup)
        self.project = Path(self.tmp.name) / "project"
        self.project.mkdir()

    def scan(self, *args):
        result = subprocess.run(
            [str(REPO_ROOT / "ubs"), "--format=json", "--no-color", "--ci", "--only=js",
             *args, str(self.project)], cwd=self.tmp.name,
            env={**os.environ, "UBS_NO_AUTO_UPDATE": "1", "UBS_NO_CACHE": "1",
                 "UBS_SKIP_TYPE_NARROWING": "1"},
            capture_output=True, text=True, timeout=120,
        )
        self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
        report = json.loads(result.stdout)
        rules = sorted(f["rule"] for s in report["scanners"] for f in s.get("findings", []))
        return report, rules

    def test_gh134_skip_category_reaches_ctcompare_findings(self) -> None:
        (self.project / "a.ts").write_text(
            "export function nonceReplayCheck(sessionNonce: string, expectedNonce: string): boolean {\n"
            "  return sessionNonce === expectedNonce;\n}\n"
        )
        report, rules = self.scan()
        self.assertIn("javascript.ctcompare.unsafe_secret_compare", rules)
        self.assertEqual(report["totals"]["critical"], 1, report)
        report, rules = self.scan("--skip=js.security")
        self.assertEqual(rules, [], report)
        self.assertEqual(report["totals"]["critical"], 0, report)

    def test_gh137_nullish_check_is_not_a_loose_equality_finding(self) -> None:
        (self.project / "nullish.ts").write_text(
            "export function label(value: string | null | undefined): string {\n"
            "  if (value == null) {\n    return \"unknown\";\n  }\n"
            "  const unknown = value != null;\n"
            "  return value;\n}\n"
        )
        report, rules = self.scan()
        self.assertNotIn("js.type-coercion.loose-equality", rules, report)
        (self.project / "loose.ts").write_text(
            "export function isX(value: string): boolean {\n  return value == \"x\";\n}\n"
        )
        report, rules = self.scan()
        self.assertIn("js.type-coercion.loose-equality", rules, report)
        loose = [f for s in report["scanners"] for f in s.get("findings", [])
                 if f["rule"] == "js.type-coercion.loose-equality"]
        self.assertEqual([(Path(f["path"]).name, f["line"]) for f in loose], [("loose.ts", 2)])

    def test_gh157_version_pin_in_string_is_not_loose_equality(self) -> None:
        (self.project / "repro.ts").write_text("const s = 'pip install pkg==1.0.0';\n")
        report, rules = self.scan()
        self.assertEqual(rules, [], report)
        self.assertEqual(report["totals"]["critical"], 0, report)

    def test_gh149_lockfile_integrity_padding_is_not_js_code(self) -> None:
        (self.project / "package-lock.json").write_text(
            '{"lockfileVersion":3,"integrity":"sha512-abc=="}\n')
        (self.project / "pnpm-lock.yaml").write_text(
            "lockfileVersion: 9.0\npackages:\n  left-pad@1.3.0:\n"
            "    resolution: {integrity: sha512-abc==}\n")
        (self.project / "yarn.lock").write_text(
            'left-pad@^1.3.0:\n  version "1.3.0"\n  integrity sha512-abc==\n')
        (self.project / "ok.ts").write_text("export const ok = (a: number) => a + 1;\n")
        report, rules = self.scan()
        self.assertEqual(rules, [], report)
        self.assertEqual(report["totals"]["critical"], 0, report)
        # Routed manifests stay selected; they are just not regex-scanned as code.
        self.assertGreaterEqual(report["totals"]["files"], 2, report)
        (self.project / "loose.ts").write_text(
            "export function isX(value: string): boolean {\n  return value == \"x\";\n}\n")
        report, rules = self.scan()
        self.assertEqual(rules, ["js.type-coercion.loose-equality"], report)
        # An explicitly named lockfile is not source either.
        result = subprocess.run(
            [str(REPO_ROOT / "ubs"), "--format=json", "--no-color", "--ci",
             str(self.project / "package-lock.json")], cwd=self.tmp.name,
            env={**os.environ, "UBS_NO_AUTO_UPDATE": "1", "UBS_NO_CACHE": "1"},
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["totals"]["critical"], 0, result.stdout)



class EvalPatternTests(unittest.TestCase):
    """GH #189: js.security.eval reported every call of an identifier ending
    in "eval" (`executeKbRetrieval(`) and the word "eval (" in comments and
    strings as a critical. The shipped patterns run as the engine runs them."""

    def lines(self, rule_id: str, src: str) -> list[int]:
        patterns = [p for p in load_patterns() if p.rule_id == rule_id]
        self.assertEqual(len(patterns), 1)
        self.assertTrue(patterns[0].code_only)
        with tempfile.TemporaryDirectory(prefix="ubs-js189-") as tmp:
            path = Path(tmp) / "repro.ts"
            path.write_text(src, encoding="utf-8")
            sink = io.StringIO()
            scan_patterns(patterns, [path], sink, skip=set())
        return [json.loads(line)["line"] for line in sink.getvalue().splitlines()]

    def test_real_eval_calls_report(self) -> None:
        src = "\n".join([
            "eval(code);",                       # 1
            "const r = eval (expr);",            # 2
            "window.eval(code);",                # 3
            "globalThis . eval (code);",         # 4
            "frame.contentWindow.eval(code);",   # 5: another realm's eval
            "const t = `${eval(x)}`;",           # 6: interpolation is code
            "run(); eval",                       # 7: the call opens on the next line
            "  (code);",
            "x = 1; eval(y); // eval (comment)", # 9: code before the comment
        ]) + "\n"
        self.assertEqual(self.lines("js.security.eval", src), [1, 2, 3, 4, 5, 6, 7, 9])

    def test_identifier_tails_and_prose_do_not_report(self) -> None:
        src = "\n".join([
            "export async function executeKbRetrieval(userId: string, query: string) {}",
            "const chunks = await executeKbRetrieval(userId, query);",
            "await makeFakeRunDualRetrieval(x); corruptRagRetrieval(y);",
            "const text = await page.$eval('#id', (el) => el.textContent);",
            "const ü = retrïeval(x);",
            "// against a real eval (the promptfoo run)",
            'const d = "golden set for greenwashing detection eval (detection + severity judges)";',
            "const e = `template eval (text)`;",
            "/* eval(code) in a block comment */",
            "const re = /eval(uate)?/;",
            "Eval(x); // JS has no global Eval",
        ]) + "\n"
        self.assertEqual(self.lines("js.security.eval", src), [])

    def test_new_function_reads_code_only(self) -> None:
        src = "\n".join([
            "const f = new Function('a', 'return a');",  # 1
            "const g = new  Function (body);",           # 2
            "// never use new Function() here",
            'log("avoid new Function(code)");',
            "const k = new FunctionRegistry();",
        ]) + "\n"
        self.assertEqual(self.lines("js.security.new-function", src), [1, 2])

    def test_debugger_reads_code_only_and_keeps_real_statements(self) -> None:
        src = "\n".join([
            'export function describeWaitFailure(): string {',
            '  const msg = "Process exited before debugger readiness";',
            '  const tpl = `Waiting for debugger port`;',
            '  // Wait for debugger readiness',
            '  /* debugger in block comment */',
            '  const re = /debugger/;',
            '  return `${msg} ${tpl} ${re.source}`;',
            '}',
            'export function halt(): void {',
            '  debugger;',                                     # 10
            '  const x = `${(() => { debugger; return 1; })()}`;',  # 11
            '}',
        ]) + "\n"
        self.assertEqual(self.lines("js.debug.debugger", src), [10, 11])


if __name__ == "__main__":
    unittest.main()
