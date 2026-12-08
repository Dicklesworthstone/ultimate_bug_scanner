"""Python stage failures must never become successful, reusable scan results."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPERS = REPO_ROOT / "modules/helpers"
sys.path.insert(0, str(HELPERS))

from ubs_core import analyzers, py_detectors, py_patterns, py_scan
from ubs_core.cache import CapturingSink, ScanCache
from ubs_core.registry import Analyzer, analyzers_for_lang
from ubs_core.taint_flow import AnalysisLimit


class PythonCompletionTests(unittest.TestCase):
    def setUp(self):
        artifacts = REPO_ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="python-completion-", dir=artifacts))
        self.source = self.root / "sample.py"
        self.source.write_text('handle = open("data", encoding="utf-8")\n', encoding="utf-8")
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("UBS_", "XDG_"))}
        self.env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(HELPERS),
                        UBS_NO_AUTO_UPDATE="1", ENABLE_UV_TOOLS="0", UBS_KEEP_TEMP="1",
                        UBS_CACHE_DIR=str(self.root / "cache"), UBS_NO_PREFILTER="1")

    def run(self, result=None):
        print(f"[{self.id()}] RUN", flush=True)
        started = time.monotonic()
        result = super().run(result)
        failed = any(test is self or getattr(test, "test_case", None) is self
                     for test, _ in result.failures + result.errors)
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} "
              f"({time.monotonic() - started:.3f}s)", flush=True)
        return result

    def decode_json(self, payload, description):
        try:
            return json.loads(payload)
        except json.JSONDecodeError as exc:
            self.fail(f"{description}: invalid JSON: {exc}\n{payload[:2000]}")

    def scan(self, *, files=None, no_cache=False, skip="", jobs=1):
        selected = self.root / "files"
        selected.write_bytes(b"".join(os.fsencode(path) + b"\0"
                                     for path in (files if files is not None else [self.source])))
        sink, report, text = (self.root / name for name in ("sink.jsonl", "report.json", "report.txt"))
        env = {**self.env, "UBS_NO_CACHE": str(int(no_cache))}
        stderr = io.StringIO()
        with patch.dict(os.environ, env, clear=True), contextlib.redirect_stderr(stderr):
            code = py_scan.main(["--files-from", str(selected), "--sink", str(sink),
                                 "--json-out", str(report), "--text-out", str(text),
                                 "--project-dir", str(self.root), "--skip", skip,
                                 "--jobs", str(jobs)])
        doc = self.decode_json(report.read_text(), str(report))
        records = [self.decode_json(line, str(sink)) for line in sink.read_text().splitlines()]
        return code, doc, records, text.read_text(), stderr.getvalue()

    def assert_partial(self, result, message, *, semantic=False):
        code, doc, records, text, stderr = result
        self.assertEqual(code, 2, result)
        self.assertEqual(doc["status"], "partial", result)
        error_code = "ANALYSIS_INCOMPLETE" if semantic else "ANALYZER_ERROR"
        self.assertEqual(doc["module_error"], error_code, result)
        self.assertEqual(doc["error"], "analysis" if semantic else "environment", result)
        self.assertIn(f"Partial: [{error_code}] {doc['message']}", text, result)
        self.assertIn(message, stderr, result)
        self.assertNotIn("good:", text, result)
        for severity in ("critical", "warning", "info"):
            self.assertEqual(doc[severity], sum(row.get("severity") == severity for row in records))
        self.assertFalse(list((self.root / "cache").glob("*/files/**/*.json")),
                         "an incomplete run must not admit fresh per-file cache entries")

    @staticmethod
    def finding(ctx, rule="python.lifecycle.probe"):
        return {"rule": rule, "path": str(ctx.files[0]), "line": 1,
                "col": 1, "severity": "warning", "message": "observed before failure"}

    def test_analyzer_failure_preserves_records_and_runs_sibling_analyzers(self):
        for exception in (RuntimeError("producer crashed"), SystemExit(0)):
            def broken(ctx):
                yield self.finding(ctx)
                raise exception

            def healthy(ctx):
                yield self.finding(ctx, "python.guards.sibling")

            registered = [Analyzer("lifecycle", "python", "lifecycle_py", broken),
                          Analyzer("guards", "python", "guards_py", healthy)]
            with self.subTest(exception=type(exception).__name__), \
                 patch("ubs_core.registry.analyzers_for_lang", return_value=registered):
                for _ in range(2):
                    result = self.scan()
                    self.assert_partial(result, type(exception).__name__)
                    self.assertTrue({"python.lifecycle.probe", "python.guards.sibling"}
                                    <= {row["rule"] for row in result[2]})

    def test_file_local_analyzer_failure_does_not_drop_later_source(self):
        second = self.root / "later.py"
        second.write_text("value = 1\n")

        def run(ctx):
            for path in ctx.files:
                if path == self.source:
                    raise RuntimeError("first source failed")
                yield {"rule": "python.guards.later", "path": str(path), "line": 1}

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("guards", "python", "guards_py", run)]):
            result = self.scan(files=[self.source, second])
        self.assert_partial(result, "first source failed")
        self.assertEqual([row["path"] for row in result[2] if row["rule"] == "python.guards.later"],
                         [str(second)])

    def test_project_analyzer_keeps_its_full_selected_file_context(self):
        second = self.root / "helper.py"
        second.write_text("value = 1\n")
        observed = []

        def run(ctx):
            observed.append(ctx.files)
            yield self.finding(ctx, "python.taint.probe")
            raise RuntimeError("project pass failed")

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("taint", "python", "taint_py", run)]):
            result = self.scan(files=[self.source, second])
        self.assert_partial(result, "project pass failed")
        self.assertEqual(observed, [[self.source, second]])

    def test_analyzer_failure_preserves_every_structured_component(self):
        components = [{"file": str(self.source), "symbol": f"Worker.method_{index}",
                       "start_line": index + 1, "end_line": index + 2,
                       "reason": f"unsupported operation {index}: " + "details " * 100}
                      for index in range(9)]

        def run(ctx):
            yield self.finding(ctx, "python.taint.probe")
            raise AnalysisLimit("nine independent scopes could not finish", components=components)

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("taint", "python", "taint_py", run)]):
            result = self.scan()
        self.assert_partial(result, "nine independent scopes", semantic=True)
        self.assertEqual(result[1]["analysis_errors"], [{
            "stage": f"taint_py ({self.source})", "exception_type": "AnalysisLimit",
            "message": "nine independent scopes could not finish", "components": components,
            "semantic": True,
        }])
        self.assertIn("python.taint.probe", {row["rule"] for row in result[2]})

    def test_detector_worker_preserves_structured_failure_metadata(self):
        components = [{"file": str(self.source), "symbol": "query", "start_line": 2,
                       "end_line": 8, "reason": "unresolved callback"}]

        def broken(files):
            yield files[0], 2, 1, "finding before failure"
            raise AnalysisLimit("incomplete SQL coverage", components=components)

        output = io.StringIO()
        request = json.dumps(["sql_injection", [str(self.source)], None])
        with patch("ubs_core.py_detectors.sql_injection.find", side_effect=broken), \
                patch.object(sys, "stdin", io.StringIO(request)), contextlib.redirect_stdout(output):
            py_scan._detector_worker()
        records, errors, invalid = py_scan._detector_response(output.getvalue().encode())
        self.assertIsNone(invalid)
        self.assertTrue(records)
        self.assertEqual(py_scan._error_records(errors), [{
            "stage": "detector sql_injection", "exception_type": "AnalysisLimit",
            "message": "incomplete SQL coverage", "components": components, "semantic": True,
        }])
        for component in (None, {"file": "sample.py"},
                          {**components[0], "start_line": 0},
                          {**components[0], "end_line": True}):
            with self.subTest(component=component):
                detail = {**py_scan._error_records(errors)[0], "components": [component]}
                wire = (json.dumps(["complete", [detail]]) + "\n").encode()
                _records, _errors, invalid = py_scan._detector_response(wire)
                self.assertIsNotNone(invalid)
        for semantic in (None, "true", 1, [], {}):
            with self.subTest(semantic=semantic):
                detail = {**py_scan._error_records(errors)[0], "semantic": semantic}
                wire = (json.dumps(["complete", [detail]]) + "\n").encode()
                _records, _errors, invalid = py_scan._detector_response(wire)
                self.assertIsNotNone(invalid)

    def test_semantic_limit_identity_and_infrastructure_failure_precedence(self):
        from ubs_core.py_detectors import command_injection, sql_injection

        for exception, semantic in (
                (AnalysisLimit("bounded flow stopped"), True),
                (sql_injection.SQLFlowLimit("bounded SQL stopped"), True),
                (command_injection.CommandAnalysisLimit("bounded command flow stopped"), True),
                (RuntimeError("SQLFlowLimit: analysis incomplete after a crash"), False)):
            def broken(files):
                yield "py.security.sql-injection", files[0], 1, 1, "independent finding"
                raise exception

            with self.subTest(exception=type(exception).__name__), \
                    patch.object(sql_injection, "find", side_effect=broken):
                result = self.scan(no_cache=True)
                self.assert_partial(result, str(exception), semantic=semantic)
                self.assertIn("py.security.sql-injection", {row["rule"] for row in result[2]})
                self.assertEqual(result[1]["analysis_errors"][0]["semantic"], semantic)
                if semantic:
                    with patch.object(py_scan, "scan_patterns", side_effect=OSError("capture failed")):
                        mixed = self.scan(no_cache=True)
                    self.assert_partial(mixed, "capture failed")
                    self.assertTrue(any(row["semantic"] for row in mixed[1]["analysis_errors"]))
                    self.assertIn("py.security.sql-injection", {row["rule"] for row in mixed[2]})

    def test_real_sql_limit_keeps_its_status_through_worker_transport(self):
        self.source.write_text(
            'async def report(con):\n    con.execute("select 1")\n'
            '    return list(x async for x in source)\n', encoding="utf-8")
        with patch.dict(os.environ, self.env, clear=True):
            _records, problems = py_scan._detector_process("sql_injection", [self.source], None)
        self.assertTrue(problems)
        self.assertEqual(py_scan.execution_status(problems)["module_error"], "ANALYSIS_INCOMPLETE")
        self.assertEqual(problems[0].exception_type, "SQLFlowLimit")
        self.assertIn("asynchronous generator consumption", problems[0].message)

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "public UBS requires jq and ripgrep")
    def test_public_python_semantic_status_matches_text_json_and_partial_acceptance(self):
        project = self.root / "status-project"
        project.mkdir()
        source = project / "boundary.py"
        base = ('async def report(con):\n    con.execute("select 1")\n'
                '    return list(x async for x in source)\n')
        env = {**self.env, "UBS_KEEP_TEMP": "1", "UBS_NO_CACHE": "1"}
        for finding in (False, True):
            source.write_text(base + ("eval(input())\n" if finding else ""), encoding="utf-8")
            for accepted in (False, True):
                for output_format in ("text", "json"):
                    with self.subTest(finding=finding, accepted=accepted, format=output_format):
                        proc = subprocess.run(
                            [str(REPO_ROOT / "ubs"), "--ci", "--only=python", "--skip=20",
                             "--format=" + output_format, str(project)], cwd=self.root,
                            env={**env, "UBS_ALLOW_PARTIAL": str(int(accepted))},
                            text=True, capture_output=True, timeout=120)
                        label = f"status-{finding}-{accepted}-{output_format}"
                        (self.root / (label + ".stdout")).write_text(proc.stdout)
                        (self.root / (label + ".stderr")).write_text(proc.stderr)
                        detail = proc.stdout + proc.stderr
                        self.assertEqual(proc.returncode, int(finding) if accepted else 2, detail)
                        self.assertNotIn("This is a tooling/dependency problem", detail)
                        if output_format == "text":
                            self.assertIn("Partial: [ANALYSIS_INCOMPLETE]", proc.stdout)
                            self.assertIn("SQLFlowLimit", proc.stdout)
                            if finding:
                                self.assertIn("python.taint.eval", proc.stdout)
                        else:
                            doc = self.decode_json(proc.stdout, label)
                            self.assertEqual(doc["status"], "partial", detail)
                            failure = next(row for row in doc["failed_modules"]
                                           if row["language"] == "python")
                            self.assertEqual(failure["module_error"], "ANALYSIS_INCOMPLETE", detail)
                            self.assertIn("SQLFlowLimit", failure["message"], detail)
                            self.assertEqual(doc["totals"]["critical"] > 0, finding, detail)

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "public UBS requires jq and ripgrep")
    def test_module_merges_native_and_optional_failures_before_final_text_render(self):
        project = self.root / "mixed-status-project"
        project.mkdir()
        (project / "boundary.py").write_text(
            'async def report(con):\n    con.execute("select 1")\n'
            '    return list(x async for x in source)\n'
            'eval(input())\n', encoding="utf-8")
        (project / "requirements.txt").write_text("example-package==1.0\n", encoding="utf-8")
        summary = self.root / "mixed-status-summary.json"
        # Retention explicitly refuses external audit scratch before launch.
        # Exercise that real adapter error together with a native coverage
        # limit without invoking a package resolver or deleting its scratch.
        env = {**self.env, "ENABLE_UV_TOOLS": "1", "UBS_NO_CACHE": "1"}
        for output_format in ("text", "json", "sarif"):
            with self.subTest(format=output_format):
                proc = subprocess.run(
                    [str(REPO_ROOT / "modules/ubs-python.sh"), str(project),
                     "--format=" + output_format, "--uv-tools=pip-audit",
                     "--summary-json=" + str(summary)], cwd=self.root,
                    env=env, text=True, capture_output=True, timeout=120)
                detail = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, 2, detail)
                doc = self.decode_json(summary.read_text(), str(summary))
                self.assertEqual((doc["status"], doc["error"], doc["module_error"]),
                                 ("partial", "environment", "ANALYZER_ERROR"), doc)
                diagnostics = doc["analysis_errors"]
                self.assertTrue(any(row["semantic"] and row["exception_type"] == "SQLFlowLimit"
                                    for row in diagnostics), diagnostics)
                self.assertTrue(any(not row["semantic"] and "cannot retain external analyzer scratch"
                                    in row["message"] for row in diagnostics), diagnostics)
                self.assertIn("python.taint.eval", {row["rule"] for row in doc["findings"]})
                if output_format == "text":
                    self.assertIn("Partial: [ANALYZER_ERROR]", proc.stdout)
                    self.assertNotIn("Partial: [ANALYSIS_INCOMPLETE]", proc.stdout)
                    self.assertIn("SQLFlowLimit", proc.stdout)
                    self.assertNotIn("good:", proc.stdout)
                elif output_format == "json":
                    self.assertEqual(self.decode_json(proc.stdout, "module JSON"), doc)
                else:
                    sarif = self.decode_json(proc.stdout, "module SARIF")
                    self.assertFalse(sarif["runs"][0]["invocations"][0]["executionSuccessful"])

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "public UBS requires jq and ripgrep")
    def test_public_reports_keep_all_failed_components_and_independent_findings(self):
        project = self.root / "project"
        project.mkdir()
        for index in range(5):
            (project / f"boundary_{index}.py").write_text(
                f"def update_{index}(key):\n    globals()[key] = 1\n", encoding="utf-8")
        (project / "vulnerable.py").write_text("eval(input())\n", encoding="utf-8")
        (project / "safe.sh").write_text("#!/bin/bash\nprintf '%s\\n' ok\n", encoding="utf-8")
        expected = {f"boundary_{index}.py" for index in range(5)}
        for languages in ("python", "python,bash"):
            for output_format in ("json", "jsonl", "sarif"):
                with self.subTest(languages=languages, format=output_format):
                    command = [str(REPO_ROOT / "ubs"), "--ci", "--only=" + languages,
                               "--format=" + output_format, str(project)]
                    proc = subprocess.run(command, cwd=self.root, env=self.env, text=True,
                                          capture_output=True, timeout=120)
                    prefix = self.root / f"components-{languages}-{output_format}"
                    prefix.with_suffix(".stdout").write_text(proc.stdout)
                    prefix.with_suffix(".stderr").write_text(proc.stderr)
                    detail = proc.stdout + proc.stderr
                    self.assertEqual(proc.returncode, 2, detail)
                    if output_format == "json":
                        doc = self.decode_json(proc.stdout, str(prefix))
                        self.assertEqual(doc["status"], "partial", detail)
                        python = next(row for row in doc["scanners"] if row["language"] == "python")
                        failed = next(row for row in doc["failed_modules"] if row["language"] == "python")
                        diagnostics = python["analysis_errors"]
                        self.assertEqual(diagnostics, failed["analysis_errors"], detail)
                        rules = {row["rule_id"] for row in doc["findings"]}
                    elif output_format == "jsonl":
                        rows = [self.decode_json(line, str(prefix)) for line in proc.stdout.splitlines()]
                        python = next(row for row in rows if row["type"] == "scanner"
                                      and row["language"] == "python")
                        diagnostics = python["analysis_errors"]
                        failed = next(row for row in rows[-1]["failed_modules"] if row["language"] == "python")
                        self.assertEqual(diagnostics, failed["analysis_errors"], detail)
                        rules = {row["rule_id"] for row in rows if row["type"] == "finding"}
                    else:
                        doc = self.decode_json(proc.stdout, str(prefix))
                        notifications = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
                        diagnostics = next(row["properties"]["analysis_errors"] for row in notifications
                                           if row["message"]["text"].startswith("python:"))
                        rules = {row["ruleId"] for run in doc["runs"] for row in run["results"]}
                    components = [component for error in diagnostics if error["stage"].startswith("taint_py")
                                  for component in error["components"]]
                    self.assertEqual({Path(row["file"]).name for row in components}, expected, detail)
                    self.assertEqual(len(components), 5, detail)
                    for row in components:
                        self.assertEqual(row["start_line"], 1, detail)
                        self.assertEqual(row["end_line"], 2, detail)
                        self.assertTrue(row["symbol"].startswith("update_"), detail)
                        self.assertIn("dynamic globals mapping key", row["reason"], detail)
                    self.assertIn("python.taint.eval", rules, detail)
                    if languages == "python":
                        self.assertFalse(list((self.root / "cache").glob("*/files/**/*.json")))

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "public UBS requires jq and ripgrep")
    def test_text_can_expand_full_component_list_and_export_it_without_rescanning(self):
        project = self.root / "components"
        project.mkdir()
        files = [project / f"component_{index}.py" for index in range(5)]
        for index, path in enumerate(files):
            path.write_text(f"def update_{index}(key):\n    globals()[key] = 1\n", encoding="utf-8")

        for expanded in (False, True):
            with self.subTest(expanded=expanded):
                summary = self.root / f"summary-{expanded}.json"
                env = {**self.env, "UBS_KEEP_TEMP": "0"}
                if expanded:
                    env["UBS_ANALYSIS_COMPONENTS"] = "all"
                proc = subprocess.run(
                    [str(REPO_ROOT / "ubs"), "--ci", "--only=python", "--format=text",
                     f"--also=json:{summary}", str(project)], cwd=self.root, env=env,
                    text=True, capture_output=True, timeout=120)
                detail = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, 2, detail)
                self.assertIn("Partial: [ANALYSIS_INCOMPLETE]", proc.stdout, detail)
                self.assertEqual("Incomplete analysis components (python):" in proc.stdout, expanded, detail)
                report = self.decode_json(summary.read_text(encoding="utf-8"), str(summary))
                self.assertEqual(report["status"], "partial", report)
                diagnostics = report["failed_modules"][0]["analysis_errors"]
                rows = [row for error in diagnostics for row in error["components"]]
                self.assertEqual({row["file"] for row in rows}, {str(path) for path in files}, rows)
                if expanded:
                    for row in rows:
                        location = f'{row["file"]}:{row["start_line"]}-{row["end_line"]}'
                        self.assertIn(f'{location} {row["symbol"]}: {row["reason"]}', proc.stdout)

    def test_recovery_after_project_failure_is_cold_then_reusable(self):
        fail = True
        calls = []

        def run(ctx):
            calls.append("taint")
            if fail:
                raise RuntimeError("project pass failed")
            return []

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("taint", "python", "taint_py", run)]):
            self.assert_partial(self.scan(), "project pass failed")
            fail = False
            cold, warm = self.scan(), self.scan()
        self.assertEqual(cold[1]["extras"]["profile"]["cache_hits"], 0)
        self.assertEqual(warm[1]["extras"]["profile"]["cache_hits"], 1)
        self.assertEqual(cold[1]["status"], "ok")
        self.assertEqual(cold[2], warm[2])
        self.assertEqual(calls, ["taint"] * 3)

    def test_disabled_builtin_analyzers_are_not_executed(self):
        def broken(ctx):
            raise RuntimeError("disabled analyzer ran")

        for name, layer, category in (("taint_py", "taint", 7),
                                      ("ctcompare_py", "ctcompare", 7),
                                      ("lifecycle_py", "lifecycle", 19),
                                      ("guards_py", "guards", 1)):
            with self.subTest(analyzer=name), patch("ubs_core.registry.analyzers_for_lang", return_value=[
                    Analyzer(layer, "python", name, broken)]):
                result = self.scan(skip=str(category), no_cache=True)
                self.assertEqual(result[1]["status"], "ok", result)
                self.assertNotEqual(result[0], 2, result)

    def test_pattern_import_failure_cannot_report_or_cache_a_clean_scan(self):
        original = importlib.import_module

        def broken(name, *args, **kwargs):
            if name == "ubs_core.py_patterns.foundations":
                raise ImportError("pattern pack missing")
            return original(name, *args, **kwargs)

        with patch("importlib.import_module", side_effect=broken):
            for _ in range(2):
                self.assert_partial(self.scan(), "pattern pack missing")

    def test_detector_import_failure_preserves_other_layer_findings(self):
        original = importlib.import_module

        def broken(name, *args, **kwargs):
            if name == "ubs_core.py_detectors.sql_injection":
                raise ImportError("SQL detector missing")
            return original(name, *args, **kwargs)

        with patch("importlib.import_module", side_effect=broken):
            for _ in range(2):
                result = self.scan()
                self.assert_partial(result, "SQL detector missing")
                self.assertIn("python.lifecycle.file_handle", {row["rule"] for row in result[2]})

    def test_detector_iteration_failure_keeps_earlier_hits(self):
        module = importlib.import_module("ubs_core.py_detectors.sql_injection")

        def broken(files):
            yield "py.security.sql-injection", files[0], 1, 1, "before crash"
            raise RuntimeError("SQL detector crashed")

        with patch.object(module, "find", side_effect=broken):
            for _ in range(2):
                result = self.scan()
                self.assert_partial(result, "SQL detector crashed")
                self.assertIn("py.security.sql-injection", {row["rule"] for row in result[2]})
                self.assertIn("python.lifecycle.file_handle", {row["rule"] for row in result[2]})

    def test_detector_thresholds_follow_current_selection_across_cache_hits(self):
        paths = [self.root / name for name in ("alpha.py", "beta.py")]
        for path in paths:
            path.write_text("value = numerator / divisor\n" * 13
                            + "value = items[i + 1]\n" * 7)
        # Run only the two categories under test.
        skip = ",".join(str(category) for category in range(1, 20) if category not in (2, 3))

        def scan_rules(selected, **kwargs):
            code, doc, records, _, _ = self.scan(files=selected, skip=skip, **kwargs)
            self.assertNotEqual(code, 2, doc)
            rows = sorted((row["rule"], row["severity"], row["path"], row["line"])
                          for row in records if row["rule"].startswith(
                              ("py.numeric.division", "py.collections.index-arithmetic")))
            return rows, doc["extras"]["profile"]["cache_hits"]

        rows, hits = scan_rules(paths[:1])
        self.assertEqual(hits, 0)
        self.assertEqual(len(rows), 20)
        self.assertEqual({row[1] for row in rows}, {"info"})
        for selection, expected_hits in ((paths, 1), (paths[::-1], 2), (paths[1:], 1)):
            with self.subTest(selection=selection):
                rows, hits = scan_rules(selection)
                fresh, _ = scan_rules(selection, no_cache=True)
                self.assertEqual(hits, expected_hits)
                self.assertEqual(rows, fresh)
                self.assertEqual(len(rows), len(selection) * 20)
                self.assertEqual({row[1] for row in rows},
                                 {"warning" if len(selection) == 2 else "info"})

    def test_index_thresholds_count_only_sites_eligible_for_the_selected_tier(self):
        from ubs_core.py_detectors import index_arithmetic
        source = "value = items[i + 1]"
        self.source.write_text((source + "\n") * 11
                               + source + '  # ubs:ignore[unrelated.rule]\n'
                               + source + '  # ubs:ignore[py.collections.index-arithmetic]\n'
                               + 'text = "ubs:ignore"\n'
                               + source + '  # ubs:ignore[py.collections.index-arithmetic-info]\n')
        # The high tier has 13 eligible sites, including the one scoped to
        # the info tier and the site following a quoted marker.
        hits = list(index_arithmetic.find([self.source]))
        self.assertEqual({hit[0] for hit in hits}, {"py.collections.index-arithmetic"})
        self.assertEqual([hit[2] for hit in hits], [*range(1, 13), 15])
        self.source.write_text(self.source.read_text().replace(
            source + '  # ubs:ignore[unrelated.rule]',
            source + '  # ubs:ignore[py.collections.index-arithmetic]'))
        hits = list(index_arithmetic.find([self.source]))
        self.assertEqual({hit[0] for hit in hits}, {"py.collections.index-arithmetic-info"})
        self.assertEqual([hit[2] for hit in hits], list(range(1, 14)))

    def test_parallel_detectors_preserve_full_project_thresholds_and_capture(self):
        files = []
        for index in range(8):
            path = self.root / f"divisions{index}.py"
            path.write_text('import os\nos.system(input())\n' +
                            ''.join(f'value{line} = numerator / divisor\n' for line in range(4)))
            files.append(path)
        outputs = []
        for jobs in (1, 3):
            target = io.StringIO()
            sink = CapturingSink(target)
            errors = []
            py_scan.run_detectors(files, sink, errors=errors, jobs=jobs)
            self.assertEqual(errors, [])
            records = [self.decode_json(line, 'detector JSON record')
                       for line in target.getvalue().splitlines()]
            self.assertTrue(any(row['severity'] == 'critical' for row in records), records)
            divisions = [row for row in records if row['rule'].startswith('py.numeric.division')]
            self.assertEqual(len(divisions), 32)
            self.assertEqual({(row['rule'], row['severity']) for row in divisions},
                             {('py.numeric.division-heavy', 'warning')})
            for path in files:
                self.assertEqual(sink.get_for_file(path),
                                 [row for row in records if row['path'] == str(path)])
            outputs.append(records)
        self.assertEqual(*outputs)
        sink = io.StringIO()
        errors = []
        py_scan.run_detectors(files, sink, skip={2}, errors=errors, jobs=3)
        self.assertEqual(errors, [])
        records = [self.decode_json(line, 'detector JSON record')
                   for line in sink.getvalue().splitlines()]
        self.assertFalse(any(row['rule'].startswith('py.numeric.division') for row in records))
        self.assertTrue(any(row['severity'] == 'critical' for row in records), records)

    def test_detector_worker_protocol_retains_hits_before_failure(self):
        module = importlib.import_module("ubs_core.py_detectors.sql_injection")

        def broken(files):
            yield "py.security.sql-injection", files[0], 1, 1, "before worker failure"
            raise RuntimeError("worker detector failed")

        with patch.object(module, "find", side_effect=broken):
            payload, errors = py_scan._detector_job("sql_injection", [self.source], None)
        self.assertEqual(self.decode_json(payload, 'worker payload')['rule'], 'py.security.sql-injection')
        self.assertEqual(errors, ['detector sql_injection: RuntimeError: worker detector failed'])

    def test_parallel_category_selection_avoids_disabled_workers_without_losing_findings(self):
        files = []
        for index in range(8):
            path = self.root / f"selected{index}.py"
            path.write_text('import os\nimport json\nos.system(input())\n'
                            'json.loads(payload)\n' +
                            ''.join(f'value{line} = numerator / divisor\n' for line in range(4)))
            files.append(path)
        expected = io.StringIO()
        py_scan.run_detectors(files, expected, skip={7}, jobs=1, errors=[])
        expected_records = [self.decode_json(line, 'selected serial record')
                            for line in expected.getvalue().splitlines()]
        self.assertEqual(sum(row['rule'] == 'py.numeric.division-heavy'
                             for row in expected_records), 32)
        self.assertEqual(sum(row['rule'] == 'py.parsing.json-loads-no-try'
                             for row in expected_records), 8)
        enabled = {'division', 'index_arithmetic', 'io_open_checks', 'is_literal',
                   'json_loads', 'missing_returns', 'mutation_during_iteration'}
        for jobs in (2, 4):
            target, errors = io.StringIO(), []
            with self.subTest(jobs=jobs), patch.object(
                    py_scan, '_detector_process', wraps=py_scan._detector_process) as worker:
                py_scan.run_detectors(files, target, skip={7}, jobs=jobs, errors=errors)
                self.assertEqual(errors, [])
                self.assertEqual(target.getvalue(), expected.getvalue())
                self.assertEqual({call.args[0] for call in worker.call_args_list}, enabled)
                self.assertEqual(worker.call_count, len(enabled))
                self.assertTrue(all(call.args[1] == files for call in worker.call_args_list))
        with patch.object(py_scan, '_detector_process',
                          side_effect=AssertionError('a disabled detector started a worker')):
            target, errors = io.StringIO(), []
            py_scan.run_detectors(files, target, skip=set(range(1, 24)), jobs=4, errors=errors)
            self.assertEqual((target.getvalue(), errors), ('', []))

    def test_parallel_category_selection_reports_invalid_metadata_and_keeps_siblings(self):
        from types import SimpleNamespace

        module = importlib.import_module('ubs_core.py_detectors.sql_injection')
        files = []
        for index in range(8):
            path = self.root / f"metadata{index}.py"
            path.write_text(''.join(f'value{line} = numerator / divisor\n' for line in range(4)))
            files.append(path)
        for skip in ({7}, set(range(1, 24))):
            outputs = []
            for jobs in (1, 2):
                target, errors = io.StringIO(), []
                with self.subTest(jobs=jobs, skip=skip), \
                        patch.object(module, 'RULES', [('incomplete',)]), \
                        patch('pkgutil.iter_modules', return_value=[
                            SimpleNamespace(name='sql_injection'),
                            SimpleNamespace(name='division'),
                            SimpleNamespace(name='missing_detector_probe')]):
                    py_scan.run_detectors(files, target, skip=skip, jobs=jobs, errors=errors)
                records = [self.decode_json(line, 'sibling record')
                           for line in target.getvalue().splitlines()]
                self.assertEqual(len(records), 0 if 2 in skip else 32)
                if 2 not in skip:
                    self.assertEqual({row['rule'] for row in records}, {'py.numeric.division-heavy'})
                    self.assertEqual({row['path'] for row in records}, {str(path) for path in files})
                self.assertEqual(len(errors), 2)
                self.assertTrue(any('sql_injection: IndexError:' in error for error in errors), errors)
                self.assertTrue(any('missing_detector_probe: ModuleNotFoundError:' in error
                                    for error in errors), errors)
                outputs.append(records)
            self.assertEqual(*outputs)
        with patch.object(module, 'RULES', [('incomplete',)]), \
                patch('pkgutil.iter_modules', return_value=[SimpleNamespace(name='sql_injection')]):
            with self.assertRaises(IndexError):
                py_scan.run_detectors(files, io.StringIO(), skip=set(range(1, 24)), jobs=2)
        with patch('pkgutil.iter_modules', return_value=[SimpleNamespace(name='missing_detector_probe')]):
            with self.assertRaises(ModuleNotFoundError):
                py_scan.run_detectors(files, io.StringIO(), skip={7}, jobs=2)

    def test_detector_worker_deadline_terminates_a_stalled_child(self):
        stalled = self.root / 'stalled-python'
        stalled.write_text(f'#!{sys.executable}\nimport time\ntime.sleep(30)\n')
        stalled.chmod(0o755)
        with patch.object(sys, 'executable', str(stalled)), \
                patch.dict(os.environ, {'UBS_MODULE_TIMEOUT': '1'}):
            with self.assertRaises(subprocess.TimeoutExpired):
                py_scan._detector_process('division', [self.source], None)

    def test_interrupted_workers_keep_real_header_findings_and_partial_status(self):
        from types import SimpleNamespace

        files = []
        for index in range(8):
            path = self.root / f'worker-prefix{index}.py'
            source = ("from flask import request, Response\n"
                      "value = request.args['name']\n"
                      "Response(headers={'X-Name': value})\n") if index == 0 else ''
            path.write_text(source + ''.join(
                f'value{line} = numerator / divisor\n' for line in range(4)))
            files.append(path)
        original = py_scan.run_detectors

        def selected_detectors(*args, **kwargs):
            with patch('pkgutil.iter_modules', return_value=[
                    SimpleNamespace(name='header_injection'), SimpleNamespace(name='division')]):
                return original(*args, **kwargs)

        for mode, diagnostic in (('exit17', 'worker exited 17'),
                                 ('exit0', 'missing completion record'),
                                 ('timeout', 'TimeoutExpired')):
            worker = self.root / f'interrupted-worker-{mode}'
            action = 'time.sleep(30)' if mode == 'timeout' else f'os._exit({17 if mode == "exit17" else 0})'
            worker.write_text(
                f'#!{sys.executable}\n'
                'import os, time\n'
                'from ubs_core.py_detectors import header_injection\n'
                'from ubs_core.py_scan import _detector_worker\n'
                'original = header_injection.find\n'
                'def interrupted(files):\n'
                '    for hit in original(files):\n'
                '        yield hit\n'
                f'        {action}\n'
                'header_injection.find = interrupted\n'
                '_detector_worker()\n')
            worker.chmod(0o755)
            with self.subTest(mode=mode), patch.object(sys, 'executable', str(worker)), \
                    patch.dict(self.env, {'UBS_MODULE_TIMEOUT': '1'}), \
                    patch.object(py_scan, 'run_detectors', side_effect=selected_detectors):
                for _ in range(2):
                    started = time.monotonic()
                    result = self.scan(files=files, jobs=2)
                    self.assertLess(time.monotonic() - started, 10, result)
                    self.assert_partial(result, diagnostic)
                    headers = [row for row in result[2] if row['rule'] == 'py.security.header-injection']
                    self.assertEqual([(row['path'], row['line'], row['col']) for row in headers],
                                     [(str(files[0]), 3, 1)], result)
                    self.assertEqual(headers[0]['severity'], 'critical')
                    self.assertEqual(sum(row['rule'] == 'py.numeric.division-heavy'
                                         for row in result[2]), 32, result)

    def test_worker_protocol_retains_only_valid_prefix_before_corruption(self):
        from types import SimpleNamespace

        record = self.finding(SimpleNamespace(files=[self.source]))
        record['message'] = 'first\u0085second\u2028third\u2029fourth'
        first = (json.dumps(['finding', record], ensure_ascii=False) + '\n').encode('utf-8')
        complete = b'["complete", []]\n'
        for index, tail in enumerate((b'', b'not JSON\n', b'\xff\n',
                                      b'["finding", {"rule": "unfinished',
                                      b'["finding", null]\n', b'["finding", {}]\n' + complete,
                                      (json.dumps(['finding', {**record, 'rule': ''}]) + '\n').encode() + complete,
                                      (json.dumps(['finding', {**record, 'line': '1'}]) + '\n').encode() + complete,
                                      b'["complete", [null]]\n',
                                      complete + first, complete + complete)):
            worker = self.root / f'corrupt-prefix-worker{index}'
            worker.write_text(f'#!{sys.executable}\nimport sys\n'
                              f'sys.stdout.buffer.write({first + tail!r})\n')
            worker.chmod(0o755)
            with self.subTest(tail=tail), patch.object(sys, 'executable', str(worker)):
                with self.assertRaisesRegex(ValueError, 'Invalid detector worker response') as raised:
                    py_scan._detector_process('header_injection', [self.source], None)
                payload = raised.exception.detector_records
                self.assertEqual(self.decode_json(payload, 'retained worker prefix'), record)
                self.assertEqual(raised.exception.detector_errors, [])

    def test_malformed_detector_protocol_fails_loudly(self):
        for request in ('not JSON', 'null', '[]'):
            with self.subTest(request=request), patch.object(sys, 'stdin', io.StringIO(request)):
                with self.assertRaisesRegex(ValueError, 'Invalid detector worker request'):
                    py_scan._detector_worker()
        for index, reply in enumerate(('not JSON', '[null, []]', '["", [null]]')):
            invalid = self.root / f'invalid-worker{index}'
            invalid.write_text(f'#!{sys.executable}\nprint({reply!r})\n')
            invalid.chmod(0o755)
            with self.subTest(reply=reply), patch.object(sys, 'executable', str(invalid)):
                with self.assertRaisesRegex(ValueError, 'Invalid detector worker response'):
                    py_scan._detector_process('division', [self.source], None)

    def test_detector_worker_protocol_uses_utf8_independent_of_parent_encoding(self):
        self.source.write_text("from flask import request, Response\n"
                               "Response(headers={'X-Name': request.args['name']})\n")
        outputs = []
        for encoding in ('utf-8', 'ascii', 'latin-1'):
            with self.subTest(encoding=encoding), patch.dict(os.environ, {'PYTHONIOENCODING': encoding}):
                records, errors = py_scan._detector_process('header_injection', [self.source], None)
                self.assertEqual(errors, [])
                finding = self.decode_json(records, 'encoded header worker finding')
                self.assertEqual((finding['rule'], finding['line'], finding['col']),
                                 ('py.security.header-injection', 2, 1))
                outputs.append(finding)
        self.assertEqual(outputs, [outputs[0]] * 3)

    def test_parallel_worker_capture_preserves_unicode_line_separators(self):
        from types import SimpleNamespace

        record = self.finding(SimpleNamespace(files=[self.source]))
        record['message'] = 'first\u0085second\u2028third\u2029fourth'
        payload = (json.dumps(['finding', record], ensure_ascii=False) + '\n'
                   + json.dumps(['complete', []]) + '\n')
        worker = self.root / 'unicode-worker'
        worker.write_text(f'#!{sys.executable}\nimport sys\nsys.stdout.write({payload!r})\n')
        worker.chmod(0o755)
        target = io.StringIO()
        sink = CapturingSink(target)
        errors = []
        with patch.object(sys, 'executable', str(worker)), \
                patch('pkgutil.iter_modules', return_value=[SimpleNamespace(name='unicode_probe')]):
            py_scan.run_detectors([self.source] * 8, sink, errors=errors, jobs=2)
        self.assertEqual(errors, [])
        self.assertEqual(self.decode_json(target.getvalue(), 'worker Unicode record'), record)
        self.assertEqual(sink.get_for_file(self.source), [record])

    def test_parallel_detector_failure_is_partial_and_keeps_sibling_records(self):
        from types import SimpleNamespace

        files = []
        for index in range(8):
            path = self.root / f"sibling{index}.py"
            path.write_text('handle = open("data", encoding="utf-8")\n' +
                            ''.join(f'value{line} = numerator / divisor\n' for line in range(4)))
            files.append(path)
        original = py_scan.run_detectors

        def selected_detectors(*args, **kwargs):
            with patch('pkgutil.iter_modules', return_value=[
                    SimpleNamespace(name='division'), SimpleNamespace(name='missing_detector_probe')]):
                return original(*args, **kwargs)

        with patch.object(py_scan, 'run_detectors', side_effect=selected_detectors):
            result = self.scan(files=files, jobs=3)
        self.assert_partial(result, 'missing_detector_probe')
        self.assertEqual(sum(row['rule'] == 'py.numeric.division-heavy' for row in result[2]), 32)
        self.assertIn('python.lifecycle.file_handle', {row['rule'] for row in result[2]})

    def test_unreadable_input_is_not_an_empty_successful_source(self):
        missing = self.root / "missing.py"
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                result = self.scan(files=[missing, self.source], jobs=jobs)
                self.assert_partial(result, "missing.py")
                self.assertIn("python.lifecycle.file_handle", {row["rule"] for row in result[2]})

    def test_direct_analyzer_api_does_not_hide_failure_without_error_collector(self):
        def broken(ctx):
            raise RuntimeError("direct API failure")

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("guards", "python", "guards_py", broken)]):
            with self.assertRaisesRegex(RuntimeError, "direct API failure"):
                py_scan.run_analyzers([self.source], io.StringIO())

    def test_failed_analyzer_keeps_suppression_as_a_reporting_operation(self):
        self.source.write_text("value = 1  # ubs:ignore\nvalue = 2\n")

        def broken(ctx):
            for line in (1, 2):
                yield {**self.finding(ctx), "line": line}
            raise RuntimeError("suppressed producer failed")

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("lifecycle", "python", "lifecycle_py", broken)]):
            result = self.scan()
        self.assert_partial(result, "suppressed producer failed")
        self.assertEqual([row["line"] for row in result[2] if row["rule"] == "python.lifecycle.probe"], [2])

    def test_suppressing_every_finding_does_not_suppress_analyzer_failure(self):
        self.source.write_text("value = 1  # ubs:ignore\n")

        def broken(ctx):
            yield self.finding(ctx)
            raise RuntimeError("no findings does not mean complete")

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("guards", "python", "guards_py", broken)]):
            result = self.scan()
        self.assert_partial(result, "no findings does not mean complete")
        self.assertEqual(result[2], [])
        self.assertEqual(result[1]["critical"], 0)
        self.assertEqual(result[1]["warning"], 0)

    def test_failed_report_write_does_not_admit_fresh_cache_entries(self):
        (self.root / "report.json").mkdir()
        with self.assertRaises(IsADirectoryError):
            self.scan()
        self.assertFalse(list((self.root / "cache").glob("*/files/**/*.json")))

    def test_unexpected_pattern_failure_still_runs_other_layers(self):
        with patch.object(py_scan, "scan_patterns", side_effect=RuntimeError("pattern failed")):
            result = self.scan()
        self.assert_partial(result, "pattern failed")
        self.assertIn("python.lifecycle.file_handle", {row["rule"] for row in result[2]})

    def test_malformed_detector_metadata_does_not_discard_other_layers(self):
        module = importlib.import_module("ubs_core.py_detectors.sql_injection")
        with patch.object(module, "RULES", [("incomplete",)]):
            result = self.scan()
        self.assert_partial(result, "IndexError")
        self.assertIn("python.lifecycle.file_handle", {row["rule"] for row in result[2]})

    def test_registry_load_failure_is_partial_and_preserves_pattern_findings(self):
        original = __import__

        def broken(name, *args, **kwargs):
            fromlist = args[2] if len(args) > 2 else kwargs.get("fromlist", ())
            if name == "ubs_core" and "analyzers" in fromlist:
                raise ImportError("registry import failed")
            return original(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=broken):
            result = self.scan()
        self.assert_partial(result, "registry import failed")
        self.assertIn("py.io.open-missing-with", {row["rule"] for row in result[2]})

    def test_warm_directory_cache_cannot_treat_a_missing_source_as_a_hit(self):
        with patch.dict(os.environ, self.env, clear=True):
            cache = ScanCache("python", self.root)
            cache.partition_files([self.source])
            cache.store_scanned_files([self.source], {})
            missing = self.root / "missing.py"
            cached, uncached = cache.partition_files([self.source, missing])
            self.assertNotIn(missing, cached)
            self.assertEqual(uncached, [missing])
            self.assertIn(self.source, cached)

    def test_cache_admission_rejects_edited_sources_but_keeps_stable_siblings(self):
        stable = self.root / "stable.py"
        stable.write_text("VALUE = 1\n")
        record = {"rule": "probe.stable", "path": str(stable), "line": 1}
        with patch.dict(os.environ, self.env, clear=True):
            cache = ScanCache("python", self.root)
            cache.partition_files([self.source, stable])
            self.source.write_text("CHANGED = True\n")
            cache.store_scanned_files([self.source, stable], {str(stable): [record]})
            cached, misses = ScanCache("python", self.root).partition_files([self.source, stable])
        self.assertEqual(cached, {stable: [record]})
        self.assertEqual(misses, [self.source])

    def test_cache_admission_rechecks_same_size_timestamp_preserving_edits(self):
        self.source.write_text("VALUE = 1\n")
        before = self.source.stat()
        with patch.dict(os.environ, self.env, clear=True):
            cache = ScanCache("python", self.root)
            cache.partition_files([self.source])
            self.source.write_text("VALUE = 2\n")
            os.utime(self.source, ns=(before.st_atime_ns, before.st_mtime_ns))
            cache.store_scanned_files([self.source], {})
            # Both a retained object and a fresh process must reject stale
            # scan results; a stat memo is not proof of the analyzed bytes.
            for instance in (cache, ScanCache("python", self.root)):
                self.assertEqual(instance.partition_files([self.source]), ({}, [self.source]))

    def test_retained_cache_rechecks_timestamp_preserving_edits_between_scans(self):
        self.source.write_text("VALUE = 1\n")
        with patch.dict(os.environ, self.env, clear=True):
            cache = ScanCache("python", self.root)
            cache.partition_files([self.source])
            cache.store_scanned_files([self.source], {})
            self.assertEqual(cache.partition_files([self.source]), ({self.source: []}, []))
            before = self.source.stat()
            self.source.write_text("VALUE = 2\n")
            os.utime(self.source, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertEqual(cache.partition_files([self.source]), ({}, [self.source]))

    def test_cache_admission_rejects_a_source_that_only_appeared_after_partition(self):
        missing = self.root / "new.py"
        with patch.dict(os.environ, self.env, clear=True):
            cache = ScanCache("python", self.root)
            cache.partition_files([missing])
            missing.write_text("VALUE = 1\n")
            cache.store_scanned_files([missing], {})
            self.assertEqual(ScanCache("python", self.root).partition_files([missing]), ({}, [missing]))

    def test_cache_admission_accepts_identical_contents_after_metadata_changes(self):
        original = self.source.read_text()
        record = {"rule": "probe.stable", "path": str(self.source), "line": 1}
        with patch.dict(os.environ, self.env, clear=True):
            cache = ScanCache("python", self.root)
            cache.partition_files([self.source])
            self.source.write_text(original)
            cache.store_scanned_files([self.source], {str(self.source): [record]})
            self.assertEqual(ScanCache("python", self.root).partition_files([self.source]),
                             ({self.source: [record]}, []))

    def test_project_pass_edit_cannot_cache_earlier_clean_python_results(self):
        self.source.write_text("VALUE = 1\n")
        edited = False

        def edit_after_file_pass(ctx):
            nonlocal edited
            if not edited:
                self.source.write_text('handle = open("data", encoding="utf-8")\n')
                edited = True
            return []

        registered = [item for item in analyzers_for_lang("python") if item.name != "taint_py"]
        registered.append(Analyzer("taint", "python", "taint_py", edit_after_file_pass))
        with patch("ubs_core.registry.analyzers_for_lang", return_value=registered):
            first = self.scan()
            self.assertEqual(first[0], 2, first)
            self.assertEqual(first[1]["status"], "partial", first)
            self.assertIn("source changed during analysis", first[4], first)
            self.assertFalse(list((self.root / "cache").glob("*/files/**/*.json")))
            fresh, warm = self.scan(), self.scan()
        self.assertEqual(fresh[1]["extras"]["profile"]["cache_misses"], 1)
        self.assertEqual(warm[1]["extras"]["profile"]["cache_hits"], 1)
        for result in (fresh, warm):
            self.assertEqual(result[0], 1, result)
            self.assertEqual(result[1]["critical"], 1)
            self.assertIn("python.lifecycle.file_handle", {row["rule"] for row in result[2]})

    def test_structured_analyzer_evidence_survives_the_pipeline(self):
        extras = {"source_count": 1, "taint_path": [
            {"path": str(self.source), "line": 1, "col": 1,
             "kind": "source", "label": "input"}]}

        def run(ctx):
            yield {**self.finding(ctx), "extras": extras}

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("lifecycle", "python", "lifecycle_py", run)]):
            for result in (self.scan(), self.scan(), self.scan(no_cache=True)):
                found = [row for row in result[2] if row["rule"] == "python.lifecycle.probe"]
                self.assertEqual(found[0]["extras"], extras)

    def test_python_syntax_failures_are_partial_and_never_cached(self):
        healthy = self.root / "healthy.py"
        healthy.write_text('handle = open("data", encoding="utf-8")\n')
        for source in ("def unfinished(:\n    pass\n", "if True:\n", "value = \x00\n"):
            self.source.write_text(source)
            for no_cache in (False, False, True):
                with self.subTest(source=source, no_cache=no_cache):
                    result = self.scan(files=[self.source, healthy], no_cache=no_cache)
                    self.assert_partial(result, "Python syntax")
                    self.assertTrue(any(row["rule"] == "python.lifecycle.file_handle"
                                        and Path(row["path"]).resolve() == healthy.resolve()
                                        for row in result[2]), result)

    def test_syntax_failure_cannot_be_suppressed_into_a_successful_scan(self):
        self.source.write_text("def unfinished(:  # ubs:ignore\n    pass\n")
        for result in (self.scan(), self.scan(), self.scan(no_cache=True)):
            self.assert_partial(result, "Python syntax")

    def test_repaired_syntax_recovers_without_replaying_partial_cache(self):
        self.source.write_text("if True:\n")
        self.assert_partial(self.scan(), "Python syntax")
        self.source.write_text("VALUE = 1\n")
        cold, warm, disabled = self.scan(), self.scan(), self.scan(no_cache=True)
        self.assertEqual(cold[1]["extras"]["profile"]["cache_misses"], 1)
        self.assertEqual(warm[1]["extras"]["profile"]["cache_hits"], 1)
        for result in (cold, warm, disabled):
            self.assertEqual(result[0], 0, result)
            self.assertEqual(result[1]["status"], "ok", result)

    def test_syntax_validation_covers_stubs_but_not_other_grammars(self):
        self.source = self.root / "types.pyi"
        self.source.write_text("def unfinished(: ...\n")
        self.assert_partial(self.scan(), "Python syntax")
        for filename, contents in (("extension.pyx", "cdef int count = 1\n"),
                                   ("settings.toml", "[project]\nname = 'example'\n")):
            self.source = self.root / filename
            self.source.write_text(contents)
            result = self.scan(no_cache=True)
            self.assertEqual(result[1]["status"], "ok", result)

    def test_syntax_validation_respects_the_declared_source_encoding(self):
        self.source.write_bytes(b'# coding: latin-1\nname = "caf\xe9"\n')
        for result in (self.scan(), self.scan(), self.scan(no_cache=True)):
            self.assertEqual(result[1]["status"], "ok", result)
            self.assertEqual(result[0], 0, result)

    def test_encoded_python_keeps_real_resource_findings(self):
        sources = (b'# coding: latin-1\nr\xe9source = open("caf\xe9", encoding="utf-8")\n',
                   b'\xef\xbb\xbf# UTF-8 BOM\nhandle = open("data", encoding="utf-8")\n')
        for source in sources:
            self.source.write_bytes(source)
            for no_cache in (False, False, True):
                with self.subTest(source=source, no_cache=no_cache):
                    result = self.scan(no_cache=no_cache)
                    self.assertEqual(result[1]["status"], "ok", result)
                    self.assertEqual(result[0], 1, result)
                    self.assertEqual([row["line"] for row in result[2]
                                      if row["rule"] == "python.lifecycle.file_handle"], [2])

    def test_source_edit_during_cold_warm_and_uncached_scans_is_partial(self):
        original_run = py_scan.run_analyzers
        for mode in ("cold", "warm", "disabled"):
            self.source = self.root / (mode + ".py")
            self.source.write_text("VALUE = 1\n")
            if mode == "warm":
                self.assertEqual(self.scan()[0], 0)
            cache_before = {path: path.read_bytes()
                            for path in (self.root / "cache").glob("*/files/**/*.json")}
            before = self.source.stat()

            def mutate(*args, **kwargs):
                result = original_run(*args, **kwargs)
                if kwargs.get("taint") is True:
                    self.source.write_text("VALUE = 2\n")
                    os.utime(self.source, ns=(before.st_atime_ns, before.st_mtime_ns))
                return result

            with self.subTest(cache=mode), patch.object(py_scan, "run_analyzers", side_effect=mutate):
                result = self.scan(no_cache=mode == "disabled")
                self.assertEqual(result[0], 2, result)
                self.assertEqual(result[1]["status"], "partial", result)
                self.assertEqual(result[1]["module_error"], "ANALYZER_ERROR", result)
                self.assertIn("source changed during analysis", result[4], result)
                self.assertEqual(result[1]["extras"]["profile"]["cache_hits"], int(mode == "warm"))
                self.assertEqual({path: path.read_bytes()
                                  for path in (self.root / "cache").glob("*/files/**/*.json")}, cache_before)

    def test_completion_barrier_includes_source_suppression_reads(self):
        self.source.write_text("VALUE = 1  # ubs:ignore\n")
        original_filter = py_scan.SourceSuppressions.filter

        def mutate(index, records):
            result = original_filter(index, records)
            self.source.write_text("VALUE = 2  # ubs:ignore\n")
            return result

        with patch.object(py_scan.SourceSuppressions, "filter", new=mutate):
            self.assert_partial(self.scan(no_cache=True), "source changed during analysis")

    def test_completion_barrier_preserves_metadata_only_rewrites(self):
        self.source.write_text("VALUE = 1\n")
        original_run = py_scan.run_analyzers

        def touch(*args, **kwargs):
            result = original_run(*args, **kwargs)
            if kwargs.get("taint") is True:
                self.source.write_text("VALUE = 1\n")
            return result

        with patch.object(py_scan, "run_analyzers", side_effect=touch):
            for result in (self.scan(), self.scan(), self.scan(no_cache=True)):
                self.assertEqual(result[0], 0, result)
                self.assertEqual(result[1]["status"], "ok", result)

    def test_unselected_file_edits_do_not_invalidate_selected_source(self):
        self.source.write_text("VALUE = 1\n")
        other = self.root / "unselected.py"
        other.write_text("VALUE = 1\n")
        original_run = py_scan.run_analyzers

        def mutate(*args, **kwargs):
            result = original_run(*args, **kwargs)
            other.write_text("VALUE = 2\n")
            return result

        with patch.object(py_scan, "run_analyzers", side_effect=mutate):
            result = self.scan(no_cache=True)
        self.assertEqual(result[0], 0, result)
        self.assertEqual(result[1]["status"], "ok", result)

    def test_capturing_sink_preserves_locationless_records_without_file_identity(self):
        sink = CapturingSink()
        records = [{"rule": "project.probe", "line": 0},
                   {"rule": "project.probe", "path": "", "line": 0},
                   {"rule": "project.probe", "path": None, "line": 0}]
        for row in records:
            sink.write(json.dumps(row) + "\n")
        self.assertEqual(sink.unscoped, records)
        self.assertEqual(sink.by_file, {})

    def test_project_findings_are_reported_not_suppressed_or_cached_as_source_facts(self):
        self.source.write_text("value = 1  # ubs:ignore\n")

        def run(ctx):
            yield {"rule": "python.project.probe", "path": "", "line": 0,
                   "severity": "critical", "message": "project configuration is unsafe"}
            yield self.finding(ctx)

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("guards", "python", "project_extension", run)]):
            for result in (self.scan(), self.scan(), self.scan(no_cache=True)):
                self.assertEqual(result[0], 1, result)
                self.assertEqual(result[1]["status"], "ok", result)
                self.assertEqual([row["rule"] for row in result[2]], ["python.project.probe"])
                self.assertEqual(result[1]["critical"], 1)
                self.assertEqual(result[1]["extras"]["profile"]["cache_hits"], 0)
        self.assertFalse(list((self.root / "cache").glob("*/files/**/*.json")))

    def test_always_run_project_findings_survive_warm_source_caches(self):
        self.source.write_text("value = 1  # ubs:ignore\n")

        def run(ctx):
            yield {"rule": "python.project.probe", "line": 0, "severity": "critical"}

        with patch("ubs_core.registry.analyzers_for_lang", return_value=[
                Analyzer("taint", "python", "taint_py", run)]):
            cold, warm, disabled = self.scan(), self.scan(), self.scan(no_cache=True)
        self.assertEqual(warm[1]["extras"]["profile"]["cache_hits"], 1)
        for result in (cold, warm, disabled):
            self.assertEqual(result[0], 1, result)
            self.assertEqual([row["rule"] for row in result[2]], ["python.project.probe"])

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "public UBS requires jq and ripgrep")
    def test_public_cli_syntax_failures_are_partial_even_without_findings(self):
        for invalid in (True, False):
            self.source.write_text("def unfinished(:  # ubs:ignore\n    pass\n" if invalid else "VALUE = 1\n")
            for output_format in ("json", "sarif"):
                for attempt in (1, 2):
                    with self.subTest(invalid=invalid, format=output_format, attempt=attempt):
                        command = [str(REPO_ROOT / "ubs"), "--ci", "--only=python",
                                   "--format=" + output_format, str(self.source)]
                        proc = subprocess.run(command, cwd=self.root, env=self.env, text=True,
                                              capture_output=True, timeout=120)
                        prefix = self.root / f"syntax-{invalid}-{output_format}-{attempt}"
                        prefix.with_suffix(".stdout").write_text(proc.stdout)
                        prefix.with_suffix(".stderr").write_text(proc.stderr)
                        self.assertEqual(proc.returncode, 2 if invalid else 0, proc.stdout + proc.stderr)
                        doc = self.decode_json(proc.stdout, str(prefix))
                        if output_format == "json":
                            self.assertEqual(doc["status"], "partial" if invalid else "ok", doc)
                            self.assertEqual(bool(doc["failed_modules"]), invalid, doc)
                            self.assertEqual(doc["totals"]["critical"], 0, doc)
                        else:
                            self.assertTrue(doc["runs"], doc)
                            for run in doc["runs"]:
                                if invalid:
                                    invocation = run["invocations"][0]
                                    self.assertIs(invocation["executionSuccessful"], False, doc)
                                    self.assertEqual(invocation["exitCode"], 2, doc)
                                else:
                                    self.assertTrue(all(inv["executionSuccessful"] is True
                                                        for inv in run.get("invocations", [])), doc)
                        self.assertEqual(bool(list((self.root / "cache").glob("*/files/**/*.json"))), not invalid)

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "public UBS requires jq and ripgrep")
    def test_public_cli_retains_findings_and_failed_completion_through_recovery(self):
        # Exercise the actual verified scanner with a real faulting detector,
        # not a simulated report or altered expected severity. Keep all fixture
        # code and subprocess artifacts under the supported artifacts directory.
        checkout = self.root / "scanner"
        shutil.copytree(REPO_ROOT, checkout,
                        ignore=shutil.ignore_patterns(".git", "artifacts", "__pycache__"))
        detector = checkout / "modules/helpers/ubs_core/py_detectors/zzz_completion_probe.py"
        detector.write_text(
            'import os\n'
            'RULE_ID = "py.security.completion-probe"\n'
            'CATEGORY = 7\n'
            'TITLE = "Completion probe"\n'
            'SEVERITY = "critical"\n'
            'def find(files):\n'
            '    for path in files:\n'
            '        yield path, 1, 1, "record emitted before failure"\n'
            '    if os.environ.get("UBS_TEST_PRODUCER_FAIL") == "1":\n'
            '        raise RuntimeError("deliberate completion regression")\n', encoding="utf-8")
        env = {**self.env, "UBS_ALLOW_PARTIAL": "0"}
        updated = subprocess.run([sys.executable, "scripts/update_checksums.py"], cwd=checkout,
                                 env=env, text=True, capture_output=True, timeout=60)
        self.assertEqual(updated.returncode, 0, updated.stdout + updated.stderr)
        for failure in (True, False):
            for output_format in ("json", "sarif"):
                for attempt in (1, 2):
                    with self.subTest(failure=failure, format=output_format, attempt=attempt):
                        env["UBS_TEST_PRODUCER_FAIL"] = str(int(failure))
                        command = [str(checkout / "ubs"), "--ci", "--only=python",
                                   "--format=" + output_format, str(self.source)]
                        proc = subprocess.run(command, cwd=self.root, env=env, text=True,
                                              capture_output=True, timeout=120)
                        prefix = self.root / f"public-{failure}-{output_format}-{attempt}"
                        prefix.with_suffix(".stdout").write_text(proc.stdout)
                        prefix.with_suffix(".stderr").write_text(proc.stderr)
                        self.assertEqual(proc.returncode, 2 if failure else 1, proc.stdout + proc.stderr)
                        doc = self.decode_json(proc.stdout, str(prefix))
                        if output_format == "json":
                            self.assertEqual(doc["status"], "partial" if failure else "ok", doc)
                            self.assertEqual(bool(doc["failed_modules"]), failure, doc)
                            self.assertEqual(doc["totals"]["critical"], 2, doc)
                            rows = doc["findings"]
                            rules = {row["rule_id"] for row in rows}
                        else:
                            self.assertTrue(doc["runs"], doc)
                            for run in doc["runs"]:
                                if failure:
                                    invocation = run["invocations"][0]
                                    self.assertIs(invocation["executionSuccessful"], False, doc)
                                    self.assertEqual(invocation["exitCode"], 2, doc)
                                else:
                                    # Successful UBS runs may omit the optional
                                    # invocation object; no failure may survive
                                    # recovery. The real process exit is checked
                                    # above, independently of this report field.
                                    self.assertTrue(all(inv["executionSuccessful"] is True
                                                        for inv in run.get("invocations", [])), doc)
                            rules = {row["ruleId"] for run in doc["runs"] for row in run["results"]}
                        self.assertTrue({"py.security.completion-probe", "python.lifecycle.file_handle"} <= rules)
                        entries = list((self.root / "cache").glob("*/files/**/*.json"))
                        self.assertEqual(bool(entries), not failure)


class CoreCliCompletionTests(unittest.TestCase):
    """The generic helper CLI must retain findings when any worker is incomplete."""

    def setUp(self):
        artifacts = REPO_ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="core-cli-completion-", dir=artifacts))
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("UBS_", "XDG_"))}
        self.env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(HELPERS))

    def source(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def invoke(self, files, *, layer="taint", lang="python", jobs=1,
               file_output=False, in_process=False):
        selected = self.root / "files.nul"
        selected.write_bytes(b"".join(os.fsencode(path) + b"\0" for path in files))
        args = [layer, "--lang", lang, "--files-from", str(selected), "--jobs", str(jobs)]
        output = self.root / "findings.ndjson"
        if file_output:
            args.extend(["--out", str(output)])
        if in_process:
            from ubs_core import cli

            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli.main(args)
            stdout, stderr = stdout.getvalue(), stderr.getvalue()
        else:
            proc = subprocess.run([sys.executable, "-B", "-m", "ubs_core", *args],
                                  cwd=self.root, env=self.env, text=True,
                                  capture_output=True, timeout=60)
            code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
        if file_output:
            self.assertEqual(stdout, "", stderr)
            payload = output.read_text(encoding="utf-8")
        else:
            payload = stdout
        records = [json.loads(line) for line in payload.splitlines()]
        self.assertNotIn("Traceback", stderr)
        return code, records, stderr

    def test_real_syntax_failure_keeps_independent_findings_and_output_file(self):
        first = self.source("first.py", "eval(input())\n")
        broken = self.source("broken.py", "def broken(:\n")
        last = self.source("last.py", "eval(input())\n")
        for layer in ("taint", "scan"):
            for jobs in (1, 2, 4):
                with self.subTest(layer=layer, jobs=jobs):
                    code, rows, stderr = self.invoke([first, broken, last], layer=layer,
                                                     jobs=jobs, file_output=jobs == 2)
                    self.assertEqual(code, 2, stderr)
                    self.assertEqual({(row["rule"], row["path"]) for row in rows},
                                     {("python.taint.eval", str(first)),
                                      ("python.taint.eval", str(last))})
                    self.assertEqual(len(rows), 2)
                    self.assertIn("analysis incomplete", stderr)
                    self.assertIn("SyntaxError", stderr)
                    self.assertIn(str(broken), stderr)

    def test_missing_input_is_incomplete_with_empty_or_suppressed_findings(self):
        missing = self.root / "missing.py"
        suppressed = self.source("suppressed.py",
                                 "eval(input())  # ubs:ignore[python.taint.eval]\n")
        for files in ([missing], [suppressed, missing]):
            for jobs in (1, 4):
                with self.subTest(files=len(files), jobs=jobs):
                    code, rows, stderr = self.invoke(files, jobs=jobs)
                    self.assertEqual(code, 2, stderr)
                    self.assertEqual(rows, [])
                    self.assertIn("analysis incomplete", stderr)
                    self.assertIn("FileNotFoundError", stderr)
                    self.assertIn(str(missing), stderr)

    def test_imported_source_retains_taint_for_every_requested_worker_count(self):
        source = self.source("source.py", "def read_value():\n    return input()\n")
        sink = self.source("sink.py", "from source import read_value\neval(read_value())\n")
        for unsafe in (True, False):
            if not unsafe:
                source.write_text('def read_value():\n    return "trusted"\n', encoding="utf-8")
            for layer in ("taint", "scan"):
                baseline = None
                for jobs in (1, 2, 4):
                    with self.subTest(unsafe=unsafe, layer=layer, jobs=jobs):
                        code, rows, stderr = self.invoke([source, sink], layer=layer, jobs=jobs)
                        self.assertEqual(code, 0, stderr)
                        self.assertEqual(stderr, "")
                        expected = [("python.taint.eval", str(sink), 2)] if unsafe else []
                        self.assertEqual([(row["rule"], row["path"], row["line"])
                                          for row in rows], expected)
                        if baseline is None:
                            baseline = rows
                        self.assertEqual(rows, baseline)

    @staticmethod
    def record(path, rule):
        return {"rule": rule, "path": str(path), "line": 1}

    def test_worker_failures_keep_earlier_records_other_shards_and_sibling_analyzers(self):
        from ubs_core import cli, registry

        for lang, layer in (("python", "guards"), ("javascript", "scan")):
            extension = "py" if lang == "python" else "js"
            files = [self.source(f"source_{index}.{extension}", "") for index in range(8)]
            for fault in (None, "RuntimeError", "SystemExit", "ValueError"):
                def broken(ctx):
                    for path in ctx.files:
                        yield self.record(path, "probe.before")
                    if fault == "RuntimeError":
                        raise RuntimeError("producer failed after findings")
                    if fault == "SystemExit":
                        raise SystemExit(0)
                    if fault == "ValueError":
                        yield {"rule": "malformed.finding"}

                def healthy(ctx):
                    for path in ctx.files:
                        yield self.record(path, "probe.sibling")

                registered = [Analyzer("guards", lang, "failing_producer", broken),
                              Analyzer("guards" if layer == "guards" else "taint", lang,
                                       "healthy_sibling", healthy)]
                for jobs in (1, 2, 4):
                    with self.subTest(lang=lang, fault=fault, jobs=jobs), \
                         patch.object(cli, "get_analyzer", return_value=registered), \
                         patch.object(registry, "get", return_value=registered), \
                         patch.object(registry, "analyzers_for_lang", return_value=registered):
                        code, rows, stderr = self.invoke(files, layer=layer, lang=lang,
                                                         jobs=jobs, file_output=jobs == 4,
                                                         in_process=True)
                        self.assertEqual(code, 2 if fault else 0, stderr)
                        self.assertCountEqual([(row["path"], row["rule"]) for row in rows],
                                              [(str(path), rule) for path in files
                                               for rule in ("probe.before", "probe.sibling")])
                        if fault:
                            self.assertIn("analysis incomplete", stderr)
                            self.assertIn("failing_producer", stderr)
                            self.assertIn(fault, stderr)
                        else:
                            self.assertEqual(stderr, "")

    def test_registry_direct_call_still_raises_unless_errors_are_requested(self):
        from ubs_core import registry

        source = self.source("source.py", "")
        ctx = registry.RunContext(lang="python", files=[source])
        for exception in (RuntimeError("iteration failed"), SystemExit(0)):
            def broken(context):
                yield self.record(source, "probe.before")
                raise exception

            def healthy(context):
                yield self.record(source, "probe.sibling")

            registered = [Analyzer("guards", "python", "failing_producer", broken),
                          Analyzer("guards", "python", "healthy_sibling", healthy)]
            with patch.object(registry, "get", return_value=registered), \
                 patch.object(registry, "analyzers_for_lang", return_value=registered):
                for run in (lambda **kw: registry.run_layer("guards", ctx, **kw),
                            lambda **kw: registry.run_scan(ctx, **kw)):
                    with self.subTest(exception=type(exception).__name__, run=run):
                        stream = run()
                        self.assertEqual(next(stream)["rule"], "probe.before")
                        with self.assertRaises(type(exception)):
                            next(stream)
                        errors = []
                        self.assertEqual([row["rule"] for row in run(errors=errors)],
                                         ["probe.before", "probe.sibling"])
                        self.assertEqual(len(errors), 1)
                        self.assertIn("failing_producer", errors[0])
                        self.assertIn(type(exception).__name__, errors[0])

    def test_registry_discovery_failure_reports_incomplete_in_every_dispatch_path(self):
        from ubs_core import cli, registry

        files = [self.source(f"empty_{index}.js", "") for index in range(3)]
        for lang, layer in (("python", "guards"), ("javascript", "scan")):
            for jobs in (1, 2):
                with self.subTest(lang=lang, jobs=jobs), \
                     patch.object(cli, "get_analyzer", return_value=[]), \
                     patch.object(registry, "get", side_effect=ImportError("registry unavailable")), \
                     patch.object(registry, "analyzers_for_lang",
                                  side_effect=ImportError("registry unavailable")):
                    code, rows, stderr = self.invoke(files, layer=layer, lang=lang,
                                                     jobs=jobs, in_process=True)
                    self.assertEqual(code, 2)
                    self.assertEqual(rows, [])
                    self.assertIn("analysis incomplete", stderr)
                    self.assertIn("ImportError: registry unavailable", stderr)

    def test_cli_setup_failure_is_explicit_and_does_not_pollute_stdout(self):
        from ubs_core import cli

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(["taint", "--lang", "python", "--files-from",
                             str(self.root / "missing.nul")])
        self.assertEqual(code, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("analysis incomplete", stderr.getvalue())
        self.assertIn("FileNotFoundError", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())


class PythonMissingReturnSelectionTests(unittest.TestCase):
    """A project-wide deficit must never become a reusable source fact."""

    RULE = "py.functions.missing-returns"
    TITLE = "Some functions may lack return statements"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="python-return-selection-",
                                         dir=REPO_ROOT / "test-suite/artifacts"))
        self.sources = self.root / "sources"
        self.sources.mkdir()
        self.a, self.b, self.c = (self.sources / name for name in ("a.py", "b.py", "c.py"))
        self.a.write_text("def alpha():\n    pass\n")
        self.b.write_text("def complete():\n    return 1\n")
        self.c.write_text("def charlie():\n    pass\n")
        self.cache = self.root / "cache"
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("UBS_", "XDG_"))}
        self.env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(HELPERS),
                        UBS_NO_AUTO_UPDATE="1", ENABLE_UV_TOOLS="0",
                        UBS_CACHE_DIR=str(self.cache), UBS_NO_PREFILTER="1",
                        UBS_PROFILE="1")
        self.watched = [HELPERS / "ubs_core/py_scan.py", HELPERS / "ubs_core/cache.py",
                        HELPERS / "ubs_core/py_detectors/missing_returns.py", Path(__file__)]
        import hashlib
        self.hashes = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in self.watched}
        (self.root / "producer-hashes.json").write_text(json.dumps(self.hashes, indent=2) + "\n")

    def tearDown(self):
        import hashlib
        self.assertEqual({str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in self.watched}, self.hashes)

    def run(self, result=None):
        print(f"[{self.id()}] RUN", flush=True)
        started = time.monotonic()
        result = super().run(result)
        failed = any(test is self or getattr(test, "test_case", None) is self
                     for test, _ in result.failures + result.errors)
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} "
              f"({time.monotonic() - started:.3f}s)", flush=True)
        return result

    def invoke(self, label, files, *, disabled=False, skip=""):
        import hashlib
        output = self.root / label
        output.mkdir()
        selected = output / "files.nul"
        selected.write_bytes(b"".join(os.fsencode(path) + b"\0" for path in files))
        sink, report, text = (output / name for name in ("findings.jsonl", "report.json", "report.txt"))
        command = [sys.executable, "-m", "ubs_core.py_scan", "--files-from", str(selected),
                   "--sink", str(sink), "--json-out", str(report), "--text-out", str(text),
                   "--project-dir", str(self.sources), "--skip", skip]
        proc = subprocess.run(command, cwd=self.sources,
                              env={**self.env, "UBS_NO_CACHE": str(int(disabled))},
                              capture_output=True, text=True, timeout=120)
        (output / "stdout.log").write_text(proc.stdout)
        (output / "stderr.log").write_text(proc.stderr)
        receipt = {"command": command, "exit": proc.returncode,
                   "disabled_cache": disabled,
                   "inputs": {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in files}}
        (output / "execution.json").write_text(json.dumps(receipt, indent=2) + "\n")
        context = f"{label}: exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        self.assertTrue(report.is_file(), context)
        self.assertTrue(sink.is_file(), context)
        doc = json.loads(report.read_text())
        rows = [json.loads(line) for line in sink.read_text().splitlines()]
        telemetry = json.loads(proc.stderr.splitlines()[-1])
        self.assertEqual(telemetry["errors"], [], context)
        self.assertEqual(proc.returncode, 0, context)
        self.assertEqual(doc["status"], "ok", context)
        self.assertNotIn("module_error", doc, context)
        return doc, rows, context

    def check_selection(self, label, files, sites, hits, *, skip=""):
        started = time.monotonic()
        print(f"[{self.id()}:{label}] RUN", flush=True)
        actual = self.invoke(label, files, skip=skip)
        fresh = self.invoke(label + "-disabled", files, disabled=True, skip=skip)
        expected = [{"rule": self.RULE, "category_id": "python.functions",
                     "path": str(path), "line": line, "col": 1, "severity": "info",
                     "message": f"{self.TITLE} — {code}", "suppressed": False}
                    for path, line, code in sites]
        (self.root / label / "expected.json").write_text(json.dumps({
            "records": expected, "critical": 0, "warning": 0, "info": len(expected),
            "cache_hits": hits, "cache_misses": len(files) - hits,
        }, indent=2) + "\n")
        # Discovery order is not source identity. Compare every record field
        # and retain duplicates while permitting the selected files to reorder.
        def canonical(rows):
            return sorted(rows, key=lambda row: (row["path"], row["line"], row["col"],
                                                row["rule"], json.dumps(row, sort_keys=True)))

        for result, expected_hits in ((actual, hits), (fresh, 0)):
            doc, rows, context = result
            self.assertEqual(canonical(rows), canonical(expected), context)
            self.assertEqual((doc["critical"], doc["warning"], doc["info"]),
                             (0, 0, len(expected)), context)
            self.assertEqual(doc["files"], len(files), context)
            for profile in (doc["profile"], doc["extras"]["profile"]):
                self.assertEqual(profile["cache_hits"], expected_hits, context)
                self.assertEqual(profile["cache_misses"], len(files) - expected_hits, context)
        self.assertEqual(canonical(actual[1]), canonical(fresh[1]), label)
        for key in ("critical", "warning", "info", "findings", "report"):
            self.assertEqual(actual[0][key], fresh[0][key], label)
        for entry in self.cache.glob("*/*/**/*.json"):
            doc = json.loads(entry.read_text())
            findings = doc.get("findings", [])
            groups = findings.values() if isinstance(findings, dict) else (findings,)
            self.assertFalse(any(row.get("rule") == self.RULE
                                 for group in groups for row in group), str(entry))
        print(f"[{self.id()}:{label}] PASS ({time.monotonic() - started:.3f}s)", flush=True)

    def test_multi_to_singleton_reorder_and_subsets_recompute_the_deficit(self):
        alpha = (self.a, 1, "def alpha():")
        charlie = (self.c, 1, "def charlie():")
        cases = [
            ("multi-cold", [self.a, self.b], [alpha], 0),
            ("singleton-warm", [self.a], [alpha], 1),
            ("reorder-warm", [self.b, self.a], [alpha], 2),
            ("other-singleton-cold", [self.c], [charlie], 0),
            ("three-reordered-warm", [self.c, self.b, self.a],
             [alpha, (self.b, 1, "def complete():")], 3),
            ("safe-subset-warm", [self.b], [], 1),
            ("positive-subset-warm", [self.c, self.a], [alpha, charlie], 2),
        ]
        for label, files, sites, hits in cases:
            with self.subTest(selection=label):
                self.check_selection(label, files, sites, hits)

    def test_singleton_primes_and_sibling_edits_change_project_counts(self):
        alpha = (self.a, 1, "def alpha():")
        charlie = (self.c, 1, "def charlie():")
        for label, files, sites in (("prime-alpha", [self.a], [alpha]),
                                   ("prime-complete", [self.b], []),
                                   ("prime-charlie", [self.c], [charlie])):
            with self.subTest(selection=label):
                self.check_selection(label, files, sites, 0)
        self.b.write_text("def complete(value):\n    if value:\n        return 1\n    return 2\n")
        for label, files, sites, hits in (
            ("edited-safe-twin", [self.a, self.b], [], 1),
            ("edited-safe-warm", [self.b, self.a], [], 2),
            ("edited-three", [self.c, self.b, self.a], [alpha], 3),
            ("edited-subset", [self.c, self.a], [alpha, charlie], 2),
        ):
            with self.subTest(selection=label):
                self.check_selection(label, files, sites, hits)
        self.b.write_text("def complete():\n    pass\n")
        complete = (self.b, 1, "def complete():")
        for label, files, sites, hits in (
            ("edited-positive-twin", [self.a, self.b], [alpha, complete], 1),
            ("edited-positive-warm", [self.b, self.a], [alpha, complete], 2),
        ):
            with self.subTest(selection=label):
                self.check_selection(label, files, sites, hits)

    def test_source_owned_counts_and_category_skip_survive_cache_selection(self):
        alpha = (self.a, 1, "def alpha():  # ubs:ignore[unrelated.rule]")
        self.a.write_text("def alpha():  # ubs:ignore[unrelated.rule]\n    pass\n")
        self.b.write_text('def complete():\n    note = "ubs:ignore"\n    return 1\n')
        for label, files, sites, hits in (
            ("wrong-and-quoted-cold", [self.a, self.b], [alpha], 0),
            ("wrong-and-quoted-warm", [self.b, self.a], [alpha], 2),
        ):
            with self.subTest(selection=label):
                self.check_selection(label, files, sites, hits)
        self.a.write_text(f"def alpha():  # ubs:ignore[{self.RULE}]\n    pass\n")
        for label, files, sites, hits in (
            ("owned-def-cold", [self.a, self.b], [], 1),
            ("owned-def-warm", [self.b, self.a], [], 2),
            ("owned-def-subset", [self.a], [], 1),
        ):
            with self.subTest(selection=label):
                self.check_selection(label, files, sites, hits)
        self.a.write_text("def alpha():\n    pass\n")
        self.b.write_text(f"def complete():\n    return 1  # ubs:ignore[{self.RULE}]\n")
        sites = [(self.a, 1, "def alpha():"), (self.b, 1, "def complete():")]
        for label, files, expected, hits in (
            ("owned-return-cold", [self.a, self.b], sites, 0),
            ("owned-return-warm", [self.b, self.a], sites, 2),
        ):
            with self.subTest(selection=label):
                self.check_selection(label, files, expected, hits)
        with self.subTest(selection="category-skip"):
            self.check_selection("category-skip", [self.a, self.b], [], 0, skip="8")
        with self.subTest(selection="category-skip-warm"):
            self.check_selection("category-skip-warm", [self.b, self.a], [], 2, skip="8")


if __name__ == "__main__":
    unittest.main()
