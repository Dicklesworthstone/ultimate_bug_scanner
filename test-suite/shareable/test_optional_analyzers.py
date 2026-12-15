#!/usr/bin/env python3
"""Issue #128: optional analyzers must not turn coverage failures into passes."""
from __future__ import annotations

import io
import json
import os
from contextlib import contextmanager
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "modules/helpers"))
from ubs_core import bash_scan, csharp_scan, external_tools, findings_merge


def diagnostic(**changes: object) -> dict:
    result = {"file": "sample.sh", "line": 3, "column": 1, "code": 2086,
              "level": "warning", "message": "Double quote to prevent splitting"}
    result.update(changes)
    return result


def audit_dependency(**changes: object) -> dict:
    """The published pip-audit JSON schema, with fixed advisory service data."""
    result = {"name": "example-package", "version": "1.0", "vulns": [
        {"id": "PYSEC-2026-123", "fix_versions": ["1.1"], "aliases": ["CVE-2026-12345"]},
    ]}
    result.update(changes)
    return result


def bandit_diagnostic(**changes: object) -> dict:
    """Bandit's JSON finding schema; source fixtures are never executed."""
    result = {"filename": "sample.py", "test_id": "B602", "test_name": "subprocess_popen_with_shell",
              "issue_severity": "HIGH", "issue_confidence": "HIGH", "line_number": 2,
              "col_offset": 2, "issue_text": "Bandit diagnostic sentinel",
              "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}}
    result.update(changes)
    return result


def ruff_diagnostic(**changes: object) -> dict:
    """Ruff's located JSON diagnostic; source fixtures are never executed."""
    result = {"filename": "sample.py", "code": "F821", "message": "Undefined name `missing`",
              "location": {"row": 2, "column": 3}, "end_location": {"row": 2, "column": 10},
              "fix": None, "url": "https://docs.astral.sh/ruff/rules/undefined-name/"}
    result.update(changes)
    return result


def swiftlint_diagnostic(**changes: object) -> dict:
    """SwiftLint's JSON reporter schema, including its nullable positions."""
    result = {
        "file": "Example.swift", "line": 2, "character": 1,
        "severity": "Warning", "rule_id": "trailing_whitespace",
        "reason": "SwiftLint whitespace fixture", "type": "Trailing Whitespace",
    }
    result.update(changes)
    return result


def uv_lock(*pins: tuple[str, str], revision: int = 3) -> str:
    return f"version = 1\nrevision = {revision}\n" + "".join(
        f'\n[[package]]\nname = {json.dumps(name)}\nversion = {json.dumps(version)}\n'
        'source = { registry = "https://pypi.org/simple" }\n' for name, version in pins)


def poetry_lock(*pins: tuple[str, str], schema: str = "2.1") -> str:
    return f'[metadata]\nlock-version = "{schema}"\n' + "".join(
        f'\n[[package]]\nname = {json.dumps(name)}\nversion = {json.dumps(version)}\n'
        for name, version in pins)


def pipenv_lock(default, **categories):
    return {"_meta": {"pipfile-spec": 6, "sources": [
        {"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}]},
        "default": default, "develop": {}, **categories}


class RuffResults(unittest.TestCase):
    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="ruff-results-", dir=artifacts))
        self.source = self.root / "sample.py"
        self.source.write_text("first = 1\nsecond = 2\n")

    def parse(self, rows=(), *, raw=None):
        sink, errors = io.StringIO(), []
        counts = external_tools.parse_ruff_report(
            json.dumps(list(rows)) if raw is None else raw, [self.source], self.root, sink, errors)
        return counts, [json.loads(line) for line in sink.getvalue().splitlines()], errors

    def test_rule_identity_locations_and_native_metadata_survive(self):
        counts, records, errors = self.parse([
            ruff_diagnostic(name="undefined-name", severity="error"),
            ruff_diagnostic(code=None, name="preview-rule", severity="warning"),
        ])
        self.assertFalse(errors, errors)
        self.assertEqual(counts, {"reported": 2, "findings": 2})
        self.assertEqual([(row["rule"], row["severity"], row["line"], row["col"]) for row in records],
                         [("py.ruff.F821", "warning", 2, 3), ("py.ruff.preview-rule", "warning", 2, 3)])
        self.assertEqual(records[0]["extras"]["severity"], "error")
        self.assertEqual(records[0]["extras"]["end_col"], 10)
        self.assertTrue(all(row["path"] == str(self.source) for row in records))

    def test_selection_and_suppression_preserve_reported_count(self):
        self.source.write_text("first = 1\nsecond = 2  # ubs:ignore[py.ruff.F821]\n")
        counts, records, errors = self.parse([ruff_diagnostic(), ruff_diagnostic(filename="other.py")])
        self.assertEqual(counts, {"reported": 2, "findings": 0})
        self.assertFalse(records)
        self.assertFalse(errors, errors)

    def test_missing_invalid_and_truncated_reports_never_pass_silently(self):
        row = json.dumps(ruff_diagnostic())
        for raw in ("", " \n", "{}", "null", "not-json"):
            with self.subTest(raw=raw):
                counts, records, errors = self.parse(raw=raw)
                self.assertTrue(errors)
                self.assertEqual(counts["findings"], 0)
                self.assertFalse(records)
        for raw in ("[" + row + ",", "[" + row + "] trailing", io.BytesIO(("[" + row + ",").encode() + b"\xff")):
            with self.subTest(raw=raw):
                counts, records, errors = self.parse(raw=raw)
                self.assertTrue(errors)
                self.assertEqual(counts, {"reported": 1, "findings": 1})
                self.assertEqual(records[0]["rule"], "py.ruff.F821")
        for row in (ruff_diagnostic(location={"row": True, "column": 1}),
                    ruff_diagnostic(code=0), ruff_diagnostic(cell=1),
                    ruff_diagnostic(end_location={"row": 1, "column": 1})):
            with self.subTest(row=row):
                counts, records, errors = self.parse([row, ruff_diagnostic()])
                self.assertTrue(errors)
                self.assertEqual(counts["findings"], 1)
                self.assertEqual(len(records), 1)

    def test_source_errors_remain_partial_even_when_suppressed(self):
        for code in (None, "invalid-syntax", "E999", "E902", "io-error"):
            with self.subTest(code=code):
                rule = code or "unclassified"
                self.source.write_text(f"first = 1\nsecond = 2  # ubs:ignore[py.ruff.{rule}]\n")
                counts, records, errors = self.parse([ruff_diagnostic(code=code)])
                self.assertTrue(errors)
                self.assertEqual(counts, {"reported": 1, "findings": 0})
                self.assertFalse(records)

    def scan(self, outputs, *, files=None, timeout=10):
        calls, errors, sink = [], [], io.StringIO()

        @contextmanager
        def execute(tool, argv, root, remaining, problems, **kwargs):
            calls.append((tool, argv, root, remaining, kwargs))
            code, stdout, stderr = outputs[len(calls) - 1]
            yield external_tools.ToolStreamOutput(code, io.BytesIO(stdout.encode()), stderr)

        with patch.object(external_tools, "run_command_stream", execute), \
                patch.dict(os.environ, {"UBS_KEEP_TEMP": "0", "RUFF_OUTPUT_FILE": "must-not-write.json"}):
            outcome = external_tools.scan_python_ruff(
                [self.source] if files is None else files, str(self.root), sink, timeout, errors, command=["ruff"])
        return outcome, [json.loads(line) for line in sink.getvalue().splitlines()], errors, calls

    def test_exit_contract_preserves_valid_prefix_and_checks_raw_count(self):
        row = json.dumps([ruff_diagnostic()])
        for code, output, status, count in ((0, "[]", "ok", 0), (1, row, "ok", 1),
                                           (0, row, "partial", 1), (1, "[]", "partial", 0),
                                           (2, row, "partial", 1), (0, "", "partial", 0)):
            with self.subTest(code=code, output=output):
                outcome, records, errors, calls = self.scan([(code, output, "native context")])
                self.assertEqual(outcome["status"], status)
                self.assertEqual(bool(errors), status == "partial", errors)
                self.assertEqual(len(records), count)
                self.assertNotIn("RUFF_OUTPUT_FILE", calls[0][4]["env"])
        self.source.write_text("first = 1\nsecond = 2  # ubs:ignore[py.ruff.F821]\n")
        outcome, records, errors, _calls = self.scan([(1, row, "")])
        self.assertEqual(outcome["status"], "ok")
        self.assertFalse(records)
        self.assertFalse(errors, errors)

    def test_batches_share_one_deadline_and_never_expand_selected_files(self):
        files = [self.root / f"selected-{i}.py" for i in range(51)]
        with patch.object(external_tools.time, "monotonic", side_effect=[1, 1, 5]):
            outcome, _records, errors, calls = self.scan([(0, "[]", "")], files=files, timeout=4)
        self.assertEqual(outcome["status"], "partial")
        self.assertIn("shared scan deadline", " ".join(errors))
        self.assertEqual(len(calls), 1)
        argv = calls[0][1]
        self.assertEqual(argv[argv.index("--") + 1:], list(map(str, files[:50])))
        for timeout in (0, -1, float("inf"), float("nan")):
            outcome, _records, errors, calls = self.scan([], timeout=timeout)
            self.assertEqual(outcome["status"], "partial")
            self.assertTrue(errors)
            self.assertFalse(calls)

    def test_absent_empty_and_retained_scans_do_not_launch(self):
        for files, command, retention, status in (([], ["ruff"], "0", "skipped"),
                                                  ([self.source], [], "0", "skipped"),
                                                  ([self.source], ["ruff"], "1", "partial")):
            with self.subTest(status=status), patch.object(external_tools, "run_command_stream") as execute, \
                    patch.dict(os.environ, {"UBS_KEEP_TEMP": retention}):
                errors = []
                outcome = external_tools.scan_python_ruff(
                    files, str(self.root), io.StringIO(), 10, errors, command=command)
                self.assertEqual(outcome["status"], status)
                execute.assert_not_called()

    @unittest.skipUnless(shutil.which("ruff"), "requires real Ruff")
    def test_real_ruff_preserves_sources_policy_and_current_configuration(self):
        self.source.write_text("import os\nvalue = 1\n")
        ignored = self.root / "ignored.py"
        ignored.write_text("missing\n")
        config = self.root / "ruff.toml"
        config.write_text('fix = true\nfix-only = true\nexclude = ["ignored.py"]\n[lint]\nselect = ["F401"]\n')
        original = self.source.read_bytes()
        report_path = self.root / "must-not-write.json"
        for selected, count in (("F401", 1), ("F821", 0)):
            config.write_text(f'fix = true\nfix-only = true\nexclude = ["ignored.py"]\n[lint]\nselect = ["{selected}"]\n')
            sink, errors = io.StringIO(), []
            with patch.dict(os.environ, {"UBS_KEEP_TEMP": "0", "RUFF_OUTPUT_FILE": str(report_path)}):
                outcome = external_tools.scan_python_ruff(
                    [self.source, ignored], str(self.root), sink, 10, errors, command=[shutil.which("ruff")])
            self.assertFalse(errors, errors)
            self.assertEqual((outcome["status"], outcome["findings"]), ("ok", count))
            self.assertEqual(self.source.read_bytes(), original)
            self.assertFalse(report_path.exists())
            self.assertNotIn(str(ignored), sink.getvalue())
        self.source.write_text("value = (\n")
        errors = []
        outcome = external_tools.scan_python_ruff(
            [self.source], str(self.root), io.StringIO(), 10, errors, command=[shutil.which("ruff")])
        self.assertEqual(outcome["status"], "partial")
        self.assertTrue(errors)


class BanditResults(unittest.TestCase):
    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="bandit-results-", dir=artifacts))
        self.source = self.root / "sample.py"
        self.source.write_text("first = 1\nsecond = 2\nthird = 3\n")

    def parse(self, doc=None, *, raw=None):
        sink, errors = io.StringIO(), []
        counts = external_tools.parse_bandit_report(
            json.dumps(doc) if raw is None else raw, [self.source], self.root, sink, errors)
        return counts, [json.loads(line) for line in sink.getvalue().splitlines()], errors

    def test_native_fields_severity_and_columns_survive(self):
        rows = [bandit_diagnostic(issue_severity=severity, line_number=line)
                for line, severity in enumerate(("HIGH", "MEDIUM", "LOW"), 1)]
        counts, records, errors = self.parse({"results": rows, "errors": []})
        self.assertFalse(errors, errors)
        self.assertEqual(counts, {"reported": 3, "findings": 3})
        self.assertEqual([(row["rule"], row["severity"], row["line"], row["col"]) for row in records],
                         [("py.bandit.B602", severity, line, 3)
                          for line, severity in enumerate(("critical", "warning", "info"), 1)])
        self.assertTrue(all(row["path"] == str(self.source) for row in records))
        self.assertEqual(records[0]["extras"]["cwe"]["id"], 78)

    def test_selection_and_suppression_keep_reported_count_separate(self):
        self.source.write_text("first = 1\nsecond = 2  # ubs:ignore[py.bandit.B602]\n")
        counts, records, errors = self.parse({
            "results": [bandit_diagnostic(), bandit_diagnostic(filename="unselected.py")], "errors": []})
        self.assertFalse(errors, errors)
        self.assertEqual(counts, {"reported": 2, "findings": 0})
        self.assertEqual(records, [])

    def test_bad_document_or_record_never_becomes_empty_success(self):
        documents = [
            {}, [], {"results": [], "errors": {}}, {"results": []},
            {"results": [bandit_diagnostic(line_number=True)], "errors": []},
            {"results": [bandit_diagnostic(col_offset=-2)], "errors": []},
            {"results": [bandit_diagnostic(issue_severity="UNKNOWN")], "errors": []},
        ]
        for doc in documents:
            with self.subTest(doc=doc):
                _counts, records, errors = self.parse(doc)
                self.assertTrue(errors, doc)
                self.assertFalse(records, records)
        for raw in ("", " \t\r\n", "not a Bandit report"):
            with self.subTest(raw=raw):
                _counts, records, errors = self.parse(raw=raw)
                self.assertTrue(errors)
                self.assertFalse(records)

    def test_skipped_inputs_and_corrupt_tails_keep_valid_findings(self):
        row = json.dumps(bandit_diagnostic())
        reports = [
            '{"results":[' + row + '],"errors":[{"filename":"other.py","reason":"syntax error"}]}',
            '{"results":[' + row + ',{"filename":',
            '{"results":[' + row + '],"errors":[],"results":[]}',
            '{"results":[' + row + '],"errors":[]} trailing data',
        ]
        for raw in reports:
            with self.subTest(raw=raw):
                counts, records, errors = self.parse(raw=raw)
                self.assertTrue(errors)
                self.assertEqual(counts, {"reported": 1, "findings": 1})
                self.assertEqual([record["rule"] for record in records], ["py.bandit.B602"])
        raw = io.BytesIO(('{"results":[' + row + ',').encode() + b"\xff")
        counts, records, errors = self.parse(raw=raw)
        self.assertTrue(errors)
        self.assertEqual((counts["findings"], len(records)), (1, 1))

    def scan(self, outputs, *, files=None, timeout=10, project=None):
        calls, errors, sink, diagnostics = [], [], io.StringIO(), io.StringIO()

        @contextmanager
        def execute(tool, argv, root, deadline, problems, **kwargs):
            calls.append((tool, argv, root, deadline, kwargs))
            code, stdout, stderr = outputs[len(calls) - 1]
            yield external_tools.ToolStreamOutput(code, io.BytesIO(stdout.encode()), stderr,
                                                 io.BytesIO(stderr.encode()))

        with patch.object(external_tools, "run_command_stream", execute), \
                patch.dict(os.environ, {"UBS_KEEP_TEMP": "0", "FORCE_COLOR": "1"}):
            outcome = external_tools.scan_python_bandit(
                files or [self.source], str(project or self.root), sink, timeout, errors,
                command=["bandit"], excludes="artifacts/**,vendor", diagnostics=diagnostics)
        return outcome, [json.loads(line) for line in sink.getvalue().splitlines()], errors, calls, diagnostics.getvalue()

    def test_exit_one_requires_results_and_valid_stderr_is_not_failure(self):
        valid = json.dumps({"results": [bandit_diagnostic()], "errors": []})
        clean = json.dumps({"results": [], "errors": []})
        for code, report, partial, count in (
                (0, clean, False, 0), (1, valid, False, 1), (0, valid, False, 1),
                (1, clean, True, 0), (2, valid, True, 1), (1, " \t\n", True, 0),
                (0, "", True, 0)):
            with self.subTest(code=code, report=report):
                outcome, records, errors, _calls, diagnostics = self.scan(
                    [(code, report, "meaningful analyzer stderr\n")])
                self.assertEqual(outcome["status"], "partial" if partial else "ok", errors)
                self.assertEqual(len(records), count)
                self.assertEqual(bool(errors), partial, errors)
                self.assertIn("meaningful analyzer stderr", diagnostics)
                self.assertIn("meaningful analyzer stderr", outcome["stderr_preview"])

    def test_selected_batches_share_deadline_and_project_configuration(self):
        files = [self.root / f"selected-{index}.py" for index in range(51)]
        for path in files:
            path.write_text("answer = 42\n")
        (self.root / ".bandit").write_text("[bandit]\nskips = B101\n")
        clean = json.dumps({"results": [], "errors": []})
        with patch.object(external_tools.time, "monotonic", side_effect=[100, 100, 101, 104]):
            outcome, _records, errors, calls, _diagnostics = self.scan(
                [(0, clean, ""), (0, clean, "")], files=files, timeout=5)
        self.assertFalse(errors, errors)
        self.assertEqual((outcome["status"], outcome["selected_files"]), ("ok", 51))
        self.assertEqual([call[3] for call in calls], [4, 1])
        selected = []
        for _tool, argv, root, _deadline, options in calls:
            self.assertEqual(root, self.root)
            self.assertEqual(argv[argv.index("-f") + 1], "json")
            self.assertEqual(argv[argv.index("-x") + 1], "artifacts/**,vendor")
            self.assertEqual(argv[argv.index("--ini") + 1], str(self.root / ".bandit"))
            self.assertNotIn("-r", argv)
            self.assertNotIn("FORCE_COLOR", options["env"])
            selected.extend(argv[argv.index("--") + 1:])
        self.assertEqual(selected, [str(path) for path in files])

    def test_nested_configuration_is_used_only_for_directory_targets(self):
        nested = self.root / "src"
        nested.mkdir()
        config = nested / ".bandit"
        config.write_text("[bandit]\nskips = B101\n")
        clean = json.dumps({"results": [], "errors": []})
        outcome, _records, errors, calls, _diagnostics = self.scan([(0, clean, "")])
        self.assertFalse(errors, errors)
        self.assertEqual(outcome["status"], "ok")
        argv = calls[0][1]
        self.assertEqual(argv[argv.index("--ini") + 1], str(config))
        (self.root / ".bandit").write_text("[bandit]\nskips = B102\n")
        outcome, _records, errors, calls, _diagnostics = self.scan(
            [(0, clean, "")], project=self.source)
        self.assertFalse(errors, errors)
        self.assertEqual(outcome["status"], "ok")
        self.assertNotIn("--ini", calls[0][1])

    def test_ambiguous_configuration_never_silently_uses_defaults(self):
        (self.root / ".bandit").write_text("[bandit]\nskips = B101\n")
        nested = self.root / "vendor"
        nested.mkdir()
        (nested / ".bandit").write_text("[bandit]\nskips = B102\n")
        outcome, _records, errors, calls, _diagnostics = self.scan([])
        self.assertEqual(outcome["status"], "partial")
        self.assertTrue(any("multiple .bandit" in error for error in errors), errors)
        self.assertEqual(calls, [])

    def test_configuration_errors_and_deadline_prevent_tool_launch(self):
        with patch.object(external_tools.os, "walk", side_effect=PermissionError("cannot read policy")):
            outcome, _records, errors, calls, _diagnostics = self.scan([])
        self.assertEqual(outcome["status"], "partial")
        self.assertTrue(any("cannot read policy" in error for error in errors), errors)
        self.assertEqual(calls, [])
        with patch.object(external_tools.time, "monotonic", side_effect=[100, 102]):
            outcome, _records, errors, calls, _diagnostics = self.scan([], timeout=1)
        self.assertEqual(outcome["status"], "partial")
        self.assertTrue(any("deadline exhausted" in error for error in errors), errors)
        self.assertEqual(calls, [])

    def test_missing_tools_inputs_and_retention_do_not_launch_analyzers(self):
        for files, command, retention, status in (
                ([], ["bandit"], "0", "skipped"), ([self.source], [], "0", "skipped"),
                ([self.source], ["bandit"], "1", "partial")):
            with self.subTest(files=files, command=command, retention=retention), \
                    patch.object(external_tools, "run_command_stream") as execute, \
                    patch.dict(os.environ, {"UBS_KEEP_TEMP": retention}):
                errors = []
                outcome = external_tools.scan_python_bandit(
                    files, str(self.root), io.StringIO(), 10, errors, command=command)
                self.assertEqual(outcome["status"], status)
                self.assertEqual(bool(errors), status == "partial")
                execute.assert_not_called()


class PipAuditResults(unittest.TestCase):
    def parse(self, doc=None, *, raw=None, expected=None):
        sink, errors = io.StringIO(), []
        counts = external_tools.parse_pip_audit_report(
            json.dumps(doc) if raw is None else raw, Path("requirements.txt"), sink, errors, expected=expected,
        )
        return counts, [json.loads(line) for line in sink.getvalue().splitlines()], errors

    def normalized_scan(self, root, name, dependencies, *, baseline=""):
        """Exercise the real sink, canonical ledger and new-only filter."""
        manifest = root / "requirements.txt"
        manifest.write_text("# resolved dependencies\n" + "".join(
            f"{row['name']}=={row['version']}\n" for row in dependencies))
        run = root / name
        run.mkdir()
        errors = []
        with (run / "python.findings.json").open("w", encoding="utf-8") as sink:
            counts = external_tools.parse_pip_audit_report(
                json.dumps({"dependencies": dependencies, "fixes": []}), manifest, sink, errors)
        self.assertFalse(errors)
        severities = {"critical": counts["vulnerabilities"], "warning": 0, "info": 0}
        report = run / "combined.json"
        report.write_text(json.dumps({
            "status": "ok", "totals": severities,
            "scanners": [{"language": "python", "status": "ok", **severities}],
        }), encoding="utf-8")
        with patch.dict(os.environ, {"UBS_KEEP_TEMP": "1"}):
            findings_merge.merge(run, report, project_dir=root,
                                 baseline_path=baseline, new_only=bool(baseline))
        return report, json.loads(report.read_text(encoding="utf-8")), counts

    def identity_workspace(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="pip-audit-identity-", dir=artifacts))

    def test_new_only_keeps_another_package_with_the_same_advisory(self):
        root = self.identity_workspace()
        old = audit_dependency(name="first-package")
        new = audit_dependency(name="different-package")
        baseline, previous, _counts = self.normalized_scan(root, "baseline", [old])
        self.assertEqual(previous["totals"]["critical"], 1)
        for index, dependencies in enumerate(([new], [old, new], [new, old])):
            with self.subTest(dependencies=dependencies):
                _report, current, counts = self.normalized_scan(
                    root, f"current-{index}", dependencies, baseline=baseline)
                self.assertEqual(counts["vulnerabilities"], len(dependencies))
                self.assertEqual(current["totals"]["critical"], 1)
                self.assertEqual([row["extras"]["package"] for row in current["findings"]],
                                 ["different-package"])

    def test_package_name_aliases_deduplicate_and_preserve_baseline_identity(self):
        root = self.identity_workspace()
        baseline, previous, _counts = self.normalized_scan(
            root, "baseline", [audit_dependency(name="Example.Package")])
        aliases = [audit_dependency(name=name, version="1.0.1")
                   for name in ("example-package", "example_package", "EXAMPLE...Package")]
        _report, all_findings, counts = self.normalized_scan(root, "unfiltered", aliases)
        self.assertEqual(counts["vulnerabilities"], 1)
        self.assertEqual(len(all_findings["findings"]), 1)
        self.assertEqual(all_findings["findings"][0]["fingerprint"],
                         previous["findings"][0]["fingerprint"])
        _report, current, _counts = self.normalized_scan(root, "current", aliases, baseline=baseline)
        self.assertEqual(current["totals"]["critical"], 0)
        self.assertEqual(current["findings"], [])

    def test_advisory_becomes_project_finding_with_remediation(self):
        counts, rows, errors = self.parse({"dependencies": [audit_dependency()], "fixes": []})
        self.assertEqual(counts, {"dependencies": 1, "vulnerabilities": 1, "skipped": 0})
        self.assertEqual(errors, [])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["rule"], rows[0]["severity"], rows[0]["path"], rows[0]["line"]),
                         ("py.pip-audit.PYSEC-2026-123.example-package", "critical", "requirements.txt", 1))
        self.assertEqual(rows[0]["extras"], {
            "tool": "pip-audit", "scope": "project", "package": "example-package", "version": "1.0",
            "advisory": "PYSEC-2026-123", "fix_versions": ["1.1"], "aliases": ["CVE-2026-12345"],
        })
        self.assertIn("fixed in 1.1", rows[0]["message"])

    def test_clean_inventory_and_empty_inventory_are_distinguishable(self):
        for dependencies, expected in (([], 0), ([audit_dependency(vulns=[])], 1)):
            with self.subTest(dependencies=dependencies):
                counts, rows, errors = self.parse({"dependencies": dependencies, "fixes": []})
                self.assertEqual(counts, {"dependencies": expected, "vulnerabilities": 0, "skipped": 0})
                self.assertFalse(rows or errors)

    def test_skipped_and_malformed_dependencies_keep_valid_advisories(self):
        for bad in (None, {}, {"name": "unresolved", "skip_reason": "no distribution metadata"},
                    audit_dependency(vulns=None), audit_dependency(version=1)):
            with self.subTest(bad=bad):
                counts, rows, errors = self.parse({"dependencies": [bad, audit_dependency()], "fixes": []})
                self.assertTrue(errors)
                self.assertEqual(counts["vulnerabilities"], 1)
                self.assertEqual([row["rule"] for row in rows], ["py.pip-audit.PYSEC-2026-123.example-package"])

    def test_malformed_advisory_does_not_erase_other_advisories(self):
        good = audit_dependency()["vulns"][0]
        for bad in (None, {}, {**good, "fix_versions": None}, {**good, "aliases": [1]},
                    {**good, "id": "bad/id"}):
            with self.subTest(bad=bad):
                counts, rows, errors = self.parse({"dependencies": [audit_dependency(vulns=[bad, good])]})
                self.assertTrue(errors)
                self.assertEqual(counts["vulnerabilities"], 1)
                self.assertEqual(len(rows), 1)

    def test_truncation_preserves_complete_dependency_prefix(self):
        raw = '{"dependencies":[' + json.dumps(audit_dependency()) + ',{"name":'
        counts, rows, errors = self.parse(raw=raw)
        self.assertEqual(counts["vulnerabilities"], 1)
        self.assertEqual(len(rows), 1)
        self.assertIn("incomplete report", errors[0])

    def test_missing_duplicate_and_invalid_documents_are_incomplete(self):
        for raw in ("", "[]", "null", "{}", '{"dependencies":null}',
                    '{"dependencies":[],"dependencies":[]}', '{"dependencies":[]}junk'):
            with self.subTest(raw=raw):
                _counts, rows, errors = self.parse(raw=raw)
                self.assertFalse(rows)
                self.assertTrue(errors)


    def test_expected_pins_require_exact_unique_audited_identities(self):
        expected = {("example-package", "1.0"), ("second", "2.0")}
        cases = (
            ([audit_dependency()], "second==2.0 was not audited"),
            ([audit_dependency(version="2.0")], "unexpected audited identity"),
            ([audit_dependency(), audit_dependency()], "duplicate audited identity"),
            ([audit_dependency(), {"name": "second", "skip_reason": "not on PyPI"}], "second==2.0 was not audited"),
        )
        for dependencies, message in cases:
            with self.subTest(message=message):
                counts, findings, errors = self.parse({"dependencies": dependencies}, expected=expected)
                self.assertGreaterEqual(counts["vulnerabilities"], 1)
                self.assertTrue(findings)
                self.assertTrue(any(message in error for error in errors), errors)
        counts, findings, errors = self.parse(
            {"dependencies": [audit_dependency(name="Example_Package"),
                              audit_dependency(name="second", version="2.0", vulns=[])]}, expected=expected)
        self.assertFalse(errors, errors)
        self.assertEqual(counts["dependencies"], 2)
        self.assertEqual(len(findings), 1)

    def test_truncated_expected_inventory_preserves_prefix_and_missing_obligation(self):
        raw = '{"dependencies":[' + json.dumps(audit_dependency()) + ',{"name":'
        counts, findings, errors = self.parse(raw=raw, expected={("example-package", "1.0"), ("missing", "2")})
        self.assertEqual(counts["vulnerabilities"], 1)
        self.assertEqual(len(findings), 1)
        self.assertTrue(any("incomplete report" in error for error in errors), errors)
        self.assertTrue(any("missing==2 was not audited" in error for error in errors), errors)


class UvLockAudit(unittest.TestCase):
    """Inventory/transport proofs; native pip-audit witnesses are separate."""

    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="uv-lock-audit-", dir=artifacts))
        self.project = self.root / "project"
        self.project.mkdir()
        self.lock = self.project / "uv.lock"
        self.lock.write_text(uv_lock(("example-package", "1.0")))
        self.calls = []

    def audit(self, *, transform=None, timeout=30):
        @contextmanager
        def run(tool, argv, root, remaining, errors, *, env):
            self.assertEqual(tool, "pip-audit")
            self.assertIn("--no-deps", argv)
            self.assertIn("--disable-pip", argv)
            self.assertNotIn("--path", argv)
            requirements = Path(argv[argv.index("-r") + 1])
            pins = [tuple(line.split("==", 1)) for line in requirements.read_text().splitlines()]
            self.assertEqual(len({name for name, _version in pins}), len(pins))
            self.calls.append({"argv": argv, "pins": pins, "remaining": remaining})
            rows = [audit_dependency(name=name, version=version,
                                     vulns=audit_dependency()["vulns"] if name == "example-package" else [])
                    for name, version in pins]
            if transform is not None:
                rows = transform(rows)
            code = 1 if any(row.get("vulns") for row in rows) else 0
            yield external_tools.ToolStreamOutput(code, io.BytesIO(json.dumps({"dependencies": rows}).encode()), "")
        sink, errors = io.StringIO(), []
        with patch.object(external_tools, "run_command_stream", side_effect=run):
            outcome = external_tools.scan_python_audit(str(self.project), sink, timeout, errors, command=["pip-audit"])
        findings = [json.loads(line) for line in sink.getvalue().splitlines()]
        return outcome, findings, errors

    def test_exact_lock_pins_precede_conflicting_project_constraints(self):
        (self.project / "pyproject.toml").write_text(
            '[project]\nname = "project"\nversion = "0.0.0"\ndependencies = ["example-package>=9"]\n')
        outcome, findings, errors = self.audit()
        self.assertFalse(errors, errors)
        self.assertEqual(outcome["status"], "ok")
        self.assertEqual(outcome["input_kind"], "uv-lock")
        self.assertEqual(outcome["coverage"], "all-locked-registry-packages")
        self.assertEqual(outcome["lock_freshness"], "not-checked")
        self.assertEqual((outcome["locked_dependencies"], outcome["dependencies"]), (1, 1))
        self.assertEqual(self.calls[0]["pins"], [("example-package", "1.0")])
        self.assertEqual(findings[0]["extras"]["version"], "1.0")
        self.assertEqual(findings[0]["path"], str(self.lock))

    def test_all_versions_are_audited_in_nonconflicting_batches(self):
        self.lock.write_text(uv_lock(("example-package", "1.0"), ("example-package", "2.0"), ("other", "3.0")))
        outcome, findings, errors = self.audit()
        self.assertFalse(errors, errors)
        self.assertEqual((outcome["audit_batches"], outcome["dependencies"], outcome["vulnerabilities"]), (2, 3, 2))
        self.assertEqual({(row["extras"]["package"], row["extras"]["version"]) for row in findings},
                         {("example-package", "1.0"), ("example-package", "2.0")})
        self.assertLessEqual(self.calls[1]["remaining"], self.calls[0]["remaining"])

    def test_known_schema_revisions_keep_the_same_all_pins_inventory(self):
        for revision in range(6):
            with self.subTest(revision=revision):
                self.lock.write_text(uv_lock(("example-package", "1.0"), revision=revision))
                outcome, findings, errors = self.audit()
                self.assertFalse(errors, errors)
                self.assertEqual(outcome["status"], "ok")
                self.assertEqual(outcome["dependencies"], 1)
                self.assertEqual(len(findings), 1)

    def test_poetry_audits_all_pins_and_reports_unverified_origins(self):
        self.project = self.root / "poetry-project"
        self.project.mkdir()
        lock = self.project / "poetry.lock"
        for schema in ("1.1", "2.0", "2.1"):
            with self.subTest(schema=schema):
                lock.write_text(poetry_lock(("Example_Package", "1.0"), ("example-package", "2.0"),
                                            ("other", "1.0"), schema=schema)
                                + '[package.source]\ntype = "legacy"\nurl = "https://pypi.org/simple/"\n')
                outcome, findings, errors = self.audit()
                self.assertFalse(errors, errors)
                self.assertEqual((outcome["input_kind"], outcome["status"]), ("poetry-lock", "ok"))
                self.assertEqual((outcome["audit_batches"], outcome["dependencies"], len(findings)), (2, 3, 2))

        for source in ('{type="legacy", url="https://index.example/simple"}',
                       '{type="git", url="https://pypi.org/simple"}', '{}', '""'):
            with self.subTest(source=source):
                lock.write_text(poetry_lock(("example-package", "1.0"), ("private-name", "2.0"))
                                + f"source = {source}\n")
                outcome, findings, errors = self.audit()
                self.assertTrue(errors)
                self.assertEqual((outcome["status"], len(findings)), ("partial", 1))
                self.assertEqual(self.calls[-1]["pins"], [("example-package", "1.0")])

        lock.write_text(poetry_lock(("example-package", "1.0"), schema="3.0"))
        calls_before = len(self.calls)
        outcome, findings, errors = self.audit()
        self.assertEqual((outcome["status"], findings, len(self.calls)), ("partial", [], calls_before))
        self.assertTrue(any("schema" in error for error in errors))

    def use_pipenv_lock(self):
        self.project = self.root / "pipenv-project"
        self.project.mkdir()
        self.lock = self.project / "Pipfile.lock"

    def test_pipenv_checks_all_categories_markers_and_versions(self):
        self.use_pipenv_lock()
        doc = pipenv_lock({"Example_Package": {"version": "==1.0", "index": "pypi"}},
                          develop={"other": {"version": "==3.0"}},
                          docs={"example-package": {"version": "==2.0", "markers": "sys_platform == 'win32'"},
                                "other": {"version": "==3.0"}})
        self.lock.write_text(json.dumps(doc))
        outcome, findings, errors = self.audit()
        self.assertFalse(errors, errors)
        self.assertEqual(outcome["status"], "ok")
        self.assertEqual(outcome["input_kind"], "pipenv-lock")
        self.assertEqual((outcome["dependencies"], outcome["audit_batches"]), (3, 2))
        self.assertEqual({row["extras"]["version"] for row in findings}, {"1.0", "2.0"})
        self.assertTrue(all(row["path"] == str(self.lock) for row in findings))

    def test_pipenv_only_sends_verified_registry_pins_to_auditor(self):
        self.use_pipenv_lock()
        for unsupported in ({"version": "==1", "index": "internal"}, {"version": "==1"},
                            {"version": "==1", "git": "local"}, {"version": "==1", "path": "."},
                            {"version": "==1", "file": "./pkg.whl"}, {"version": ">=1", "index": "pypi"},
                            {"version": "==1\nother==2", "index": "pypi"}):
            with self.subTest(unsupported=unsupported):
                doc = pipenv_lock({"example-package": {"version": "==1.0", "index": "pypi"},
                                   "unverified": unsupported})
                doc["_meta"]["sources"].append({"name": "internal", "url": "https://index.invalid/simple"})
                self.lock.write_text(json.dumps(doc))
                outcome, findings, errors = self.audit()
                self.assertEqual(outcome["status"], "partial")
                self.assertTrue(errors)
                self.assertEqual(len(findings), 1)
                self.assertEqual(self.calls[-1]["pins"], [("example-package", "1.0")])

    def test_invalid_pipenv_lock_never_launches_audit(self):
        self.use_pipenv_lock()
        doc = pipenv_lock({"example-package": {"version": "==1.0"}})
        raw = json.dumps(doc)
        for invalid in (raw.replace('"pipfile-spec": 6', '"pipfile-spec": 7'),
                        raw.replace('"version": "==1.0"', '"version":"==0", "version":"==1.0"'),
                        raw.replace('"default":', '"develop":'), "{}",
                        json.dumps(pipenv_lock({"x": {"version": "==*"}}))):
            with self.subTest(invalid=invalid):
                self.lock.write_text(invalid)
                outcome, findings, errors = self.audit()
                self.assertEqual(outcome["status"], "partial")
                self.assertTrue(errors)
                self.assertFalse(findings)
                self.assertFalse(self.calls)

    def test_shared_deadline_does_not_restart_for_each_version(self):
        self.lock.write_text(uv_lock(("example-package", "1.0"), ("example-package", "2.0")))
        with patch.object(external_tools.time, "monotonic", side_effect=[0, 0, 31]):
            outcome, findings, errors = self.audit()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(outcome["status"], "partial")
        self.assertEqual(len(findings), 1)
        self.assertTrue(any("shared audit deadline" in error for error in errors), errors)

    def test_project_members_are_excluded_only_after_identity_and_containment_proof(self):
        (self.project / "pyproject.toml").write_text('[project]\nname = "root-project"\nversion = "0.0.0"\n')
        member = self.project / "packages/member"
        member.mkdir(parents=True)
        (member / "pyproject.toml").write_text('[project]\nname = "local-member"\nversion = "0.0.0"\n')
        self.lock.write_text(uv_lock(("example-package", "1.0")) + '''
[manifest]
members = ["root-project", "local-member"]
[[package]]
name = "root-project"
version = "0.0.0"
source = { virtual = "." }
[package.dev-dependencies]
dev = [{ name = "example-package" }]
[[package]]
name = "local-member"
version = "0.0.0"
source = { editable = "packages/member" }
[package.optional-dependencies]
extra = [{ name = "example-package" }]
''')
        outcome, findings, errors = self.audit()
        self.assertFalse(errors, errors)
        self.assertEqual(outcome["dependencies"], 1)
        self.assertEqual(len(outcome["workspace_projects"]), 2)
        self.assertEqual(len(findings), 1)
        (member / "pyproject.toml").write_text('[project]\nname = "different"\n')
        outcome, findings, errors = self.audit()
        self.assertEqual(outcome["status"], "partial")
        self.assertEqual(len(findings), 1)
        self.assertTrue(any("identity does not match" in error for error in errors), errors)

    def test_workspace_symlink_escape_cannot_disappear_from_coverage(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "pyproject.toml").write_text('[project]\nname = "local-member"\n')
        (self.project / "member").symlink_to(outside, target_is_directory=True)
        self.lock.write_text(uv_lock(("example-package", "1.0")) + '''
[manifest]
members = ["local-member"]
[[package]]
name = "local-member"
version = "0.0.0"
source = { editable = "member" }
''')
        outcome, findings, errors = self.audit()
        self.assertEqual(outcome["status"], "partial")
        self.assertEqual(len(findings), 1)
        self.assertTrue(any("escapes the selected project" in error for error in errors), errors)

    def test_unsupported_origins_and_manifest_groups_retain_registry_advisories(self):
        additions = (
            '\n[[package]]\nname = "private"\nversion = "1.0"\nsource = { registry = "https://private.invalid/simple" }\n',
            '\n[[package]]\nname = "git-package"\nversion = "1.0"\nsource = { git = "https://example.invalid/repo#abc" }\n',
            '\n[[package]]\nname = "local"\nversion = "1.0"\nsource = { editable = "vendor" }\n',
            '\n[manifest.dependency-groups]\ndev = [{ name = "missing", specifier = ">=1" }]\n',
            '\n[manifest]\nrequirements = [{ name = "missing", specifier = ">=1" }]\n',
            '\n[manifest]\nrequirements = "missing"\n',
        )
        for addition in additions:
            with self.subTest(addition=addition):
                self.lock.write_text(uv_lock(("example-package", "1.0")) + addition)
                outcome, findings, errors = self.audit()
                self.assertEqual(outcome["status"], "partial")
                self.assertEqual(outcome["dependencies"], 1)
                self.assertEqual(len(findings), 1)
                self.assertTrue(errors)

    def test_missing_ambiguous_and_malformed_dependency_edges_are_partial(self):
        fields = ('dependencies = [{ name = "missing" }]\n',
                  '[package.optional-dependencies]\nextra = [{ name = "missing" }]\n',
                  '[package.dev-dependencies]\ndev = [{ name = "missing" }]\n',
                  'dependencies = "missing"\n')
        for field in fields:
            with self.subTest(field=field):
                self.lock.write_text(uv_lock(("example-package", "1.0")) + field)
                outcome, findings, errors = self.audit()
                self.assertEqual(outcome["status"], "partial")
                self.assertEqual(len(findings), 1)
                self.assertTrue(errors)
        self.lock.write_text(uv_lock(("example-package", "1.0"), ("example-package", "2.0"))
                            + 'dependencies = [{ name = "example-package" }]\n')
        outcome, _findings, errors = self.audit()
        self.assertEqual(outcome["status"], "partial")
        self.assertTrue(any("does not identify one locked package" in error for error in errors), errors)

    def test_future_empty_and_injectable_inventories_never_launch_an_audit(self):
        for content in ('version = 2\n', 'version = 1\nrevision = 6\n', 'version = 1\npackage = []\n',
                        uv_lock(("example-package", "1.0;python_version > '2'")),
                        uv_lock(("-r requirements.txt", "1.0"))):
            with self.subTest(content=content):
                self.lock.write_text(content)
                outcome, findings, errors = self.audit()
                self.assertEqual(outcome["status"], "partial")
                self.assertFalse(self.calls)
                self.assertFalse(findings)
                self.assertTrue(errors)

    def test_missing_duplicate_and_wrong_report_pins_are_partial(self):
        for transform in (lambda rows: [], lambda rows: rows + rows,
                          lambda rows: [dict(rows[0], version="9.0")]):
            with self.subTest(transform=transform):
                outcome, _findings, errors = self.audit(transform=transform)
                self.assertEqual(outcome["status"], "partial")
                self.assertTrue(errors)


@unittest.skipUnless(os.environ.get("UBS_TEST_PIP_AUDIT"),
                     "set UBS_TEST_PIP_AUDIT to explicitly enable live dependency audits")
class RealPipAuditIntegration(unittest.TestCase):
    """Opt-in real resolver/service tests; no network in the default suite.

    UBS_TEST_PIP_AUDIT=/path/to/pip-audit python3 \
        test-suite/shareable/test_optional_analyzers.py RealPipAuditIntegration -v
    The selected pip-audit must support PEP 751 --locked (2.10.1 or newer).
    """

    def audit(self, filename, content):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="pip-audit-live-", dir=artifacts))
        project = root / "project"
        project.mkdir()
        (project / filename).write_text(content, encoding="utf-8")
        sink, diagnostics, errors = io.StringIO(), io.StringIO(), []
        outcome = external_tools.scan_python_audit(
            str(project), sink, 90, errors,
            command=[os.environ["UBS_TEST_PIP_AUDIT"]], diagnostics=diagnostics)
        findings = [json.loads(line) for line in sink.getvalue().splitlines()]
        (root / "audit-evidence.json").write_text(json.dumps({
            "case": self.id(), "command": os.environ["UBS_TEST_PIP_AUDIT"],
            "outcome": outcome, "errors": errors, "findings": findings,
        }, indent=2) + "\n", encoding="utf-8")
        (root / "diagnostics.txt").write_text(diagnostics.getvalue(), encoding="utf-8")
        print(f"[{self.id()}] evidence: {root}")
        return outcome, findings, errors

    def assert_vulnerable(self, filename, content):
        outcome, findings, errors = self.audit(filename, content)
        self.assertFalse(errors, errors)
        self.assertEqual(outcome["status"], "ok", outcome)
        self.assertEqual(outcome["exit_code"], 1, outcome)
        self.assertEqual(outcome["dependencies"], 1, outcome)
        self.assertEqual({(row["extras"]["package"], row["extras"]["version"])
                          for row in findings}, {("urllib3", "1.26.4")})
        identities = {row["extras"]["advisory"] for row in findings}
        identities.update(alias for row in findings for alias in row["extras"]["aliases"])
        self.assertIn("PYSEC-2021-108", identities)
        self.assertTrue(all(row["severity"] == "critical" for row in findings))

    def test_real_pyproject_resolves_known_vulnerable_package(self):
        self.assert_vulnerable("pyproject.toml",
                               '[project]\nname = "ubs-audit-witness"\nversion = "0.0.0"\n'
                               'dependencies = ["urllib3==1.26.4"]\n')

    def test_real_requirements_resolves_known_vulnerable_package(self):
        self.assert_vulnerable("requirements.txt", "urllib3==1.26.4\n")

    def test_real_pep751_lock_audits_known_vulnerable_package(self):
        self.assert_vulnerable("pylock.toml",
                               'lock-version = "1.0"\ncreated-by = "ubs-regression-witness"\n'
                               '[[packages]]\nname = "urllib3"\nversion = "1.26.4"\n')

    def test_real_uv_lock_audits_known_vulnerable_package_without_resolution(self):
        self.assert_vulnerable("uv.lock", uv_lock(("urllib3", "1.26.4")))

    def test_real_poetry_lock_audits_known_vulnerable_package_without_resolution(self):
        self.assert_vulnerable("poetry.lock", poetry_lock(("urllib3", "1.26.4")))

    def test_real_pipenv_lock_audits_known_vulnerable_package_without_resolution(self):
        self.assert_vulnerable("Pipfile.lock", json.dumps(pipenv_lock({"urllib3": {"version": "==1.26.4"}})))

    def test_real_uv_lock_audits_multiple_versions_of_one_package(self):
        outcome, findings, errors = self.audit("uv.lock", uv_lock(("urllib3", "1.26.4"), ("urllib3", "1.26.5")))
        self.assertFalse(errors, errors)
        self.assertEqual(outcome["status"], "ok", outcome)
        self.assertEqual((outcome["dependencies"], outcome["audit_batches"]), (2, 2))
        self.assertEqual({row["extras"]["version"] for row in findings}, {"1.26.4", "1.26.5"})
        self.assertEqual(outcome["lock_freshness"], "not-checked")

    def test_real_uv_lock_retains_known_advisory_when_other_origins_are_uncovered(self):
        outcome, findings, errors = self.audit("uv.lock", uv_lock(("urllib3", "1.26.4")) + '''
[[package]]
name = "private-package"
version = "1.0"
source = { registry = "https://private.invalid/simple" }
''')
        self.assertEqual(outcome["status"], "partial", outcome)
        self.assertEqual(outcome["dependencies"], 1)
        self.assertTrue(findings)
        self.assertTrue(any("unsupported package origin" in error for error in errors), errors)

    def test_real_empty_requirements_is_partial(self):
        outcome, findings, errors = self.audit("requirements.txt", "# empty inventory\n")
        self.assertEqual(outcome["status"], "partial", outcome)
        self.assertEqual(outcome["dependencies"], 0, outcome)
        self.assertFalse(findings)
        self.assertTrue(any("empty dependency inventory" in error for error in errors), errors)

    def test_real_failed_resolution_is_partial(self):
        outcome, findings, errors = self.audit(
            "requirements.txt", "--no-index\nubs-impossible-dependency-207==0.0.0\n")
        self.assertEqual(outcome["status"], "partial", outcome)
        self.assertEqual(outcome["exit_code"], 1, outcome)
        self.assertFalse(findings)
        self.assertTrue(errors)


class ShellCheckResults(unittest.TestCase):
    def invoke(self, result: subprocess.CompletedProcess | Exception,
               *, skip: set[int] | None = None, installed: bool = True,
               files: list[Path] | None = None, reported: set | None = None):
        sink, errors = io.StringIO(), []
        with patch.object(bash_scan.shutil, "which", return_value="/bin/shellcheck" if installed else None), \
             patch.object(bash_scan.subprocess, "run") as run:
            if isinstance(result, Exception):
                run.side_effect = result
            else:
                run.return_value = result
            counts = bash_scan.scan_shellcheck(
                files or [Path("sample.sh")], sink, skip or set(), reported or set(), errors=errors,
            )
        return counts, [json.loads(line) for line in sink.getvalue().splitlines()], errors, run

    def result(self, code: int = 0, data: object = None, *, raw: str | None = None):
        return subprocess.CompletedProcess(["shellcheck"], code,
                                           json.dumps([] if data is None else data) if raw is None else raw,
                                           "analyzer diagnostic on stderr\n")

    def test_absent_and_explicitly_skipped_are_complete(self):
        for options in ({"installed": False}, {"skip": {6}}):
            with self.subTest(options=options):
                counts, rows, errors, run = self.invoke(self.result(), **options)
                self.assertEqual(sum(counts.values()), 0)
                self.assertFalse(rows or errors)
                run.assert_not_called()

    def test_success_empty_array_is_clean(self):
        _, rows, errors, run = self.invoke(self.result())
        self.assertFalse(rows or errors)
        self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_findings_exit_one_is_not_analyzer_failure(self):
        counts, rows, errors, _ = self.invoke(self.result(1, [diagnostic()]))
        self.assertEqual(counts["warning"], 1)
        self.assertEqual(rows[0]["rule"], "bash.shellcheck.SC2086")
        self.assertFalse(errors)

    def test_ignored_diagnostic_does_not_turn_exit_one_into_failure(self):
        _, rows, errors, _ = self.invoke(self.result(1, [diagnostic(code=2034)]))
        self.assertFalse(rows or errors)

    def test_independent_shellcheck_finding_survives_native_warning(self):
        native = ("sample.sh", 3, "bash.robustness.cd_without_exit")
        counts, rows, errors, _ = self.invoke(
            self.result(1, [diagnostic()]), reported={native},
        )
        self.assertEqual(counts["warning"], 1)
        self.assertEqual([row["rule"] for row in rows], ["bash.shellcheck.SC2086"])
        self.assertFalse(errors)

    def test_same_shellcheck_rule_is_not_reported_twice(self):
        _, rows, errors, _ = self.invoke(
            self.result(1, [diagnostic()]),
            reported={("sample.sh", 3, "bash.shellcheck.SC2086")},
        )
        self.assertFalse(rows or errors)

    def test_processing_usage_timeout_and_signal_exits_are_partial(self):
        for code in (2, 3, 4, 124, 127, -9):
            with self.subTest(code=code):
                counts, rows, errors, _ = self.invoke(self.result(code, [diagnostic()]))
                self.assertEqual(counts["warning"], 1)
                self.assertEqual(len(rows), 1)
                self.assertIn(f"shellcheck exited {code}", errors[0])
                self.assertIn("diagnostic on stderr", errors[0])

    def test_launch_and_timeout_errors_are_partial(self):
        for exc, expected in ((OSError("cannot execute"), "could not be launched"),
                              (subprocess.TimeoutExpired(["shellcheck"], 120), "timed out")):
            with self.subTest(exc=exc):
                _, rows, errors, _ = self.invoke(exc)
                self.assertFalse(rows)
                self.assertIn(expected, errors[0])

    def test_empty_truncated_and_non_array_json_are_partial(self):
        for raw in ("", "[", "null", "{}", '"oops"', "false"):
            with self.subTest(raw=raw):
                _, rows, errors, _ = self.invoke(self.result(raw=raw))
                self.assertFalse(rows)
                self.assertTrue(errors)

    def test_malformed_rows_preserve_valid_rows(self):
        for bad in (None, 4, [], {}, diagnostic(line="three"), diagnostic(line=True),
                    diagnostic(column=0), diagnostic(code="SC2086"), diagnostic(file=None),
                    diagnostic(message=[]), diagnostic(level="unknown")):
            with self.subTest(bad=bad):
                counts, rows, errors, _ = self.invoke(self.result(0, [bad, diagnostic()]))
                self.assertEqual(counts["warning"], 1)
                self.assertEqual(len(rows), 1)
                self.assertIn("malformed diagnostic", errors[0])

    def test_failure_does_not_prevent_later_batches(self):
        artifacts = ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix="shellcheck-small-batches-", dir=artifacts))
        files = [scratch / f"sample-{i}.sh" for i in range(51)]
        for path in files:
            path.write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
        sink, errors = io.StringIO(), []
        with patch.object(bash_scan.shutil, "which", return_value="/bin/shellcheck"), \
             patch.object(bash_scan.subprocess, "run", side_effect=[OSError("failed batch"), self.result(1, [diagnostic()])]) as run:
            counts = bash_scan.scan_shellcheck(files, sink, set(), set(), errors)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(counts["warning"], 1)
        self.assertIn("failed batch", errors[0])


SHELLCHECK_STUB = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
with open(os.environ["SHELLCHECK_CALLS"], "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\n")
mode = os.environ.get("SHELLCHECK_MODE", "clean")
if mode == "malformed":
    print("not JSON")
    sys.exit(0)
rows = []
if mode in ("findings", "partial-findings"):
    rows = [{"file": sys.argv[-1], "line": 3, "column": 1, "code": 2086,
             "level": "warning", "message": "sentinel ShellCheck finding"}]
print(json.dumps(rows))
if mode in ("failure", "partial-findings"):
    print("sentinel could not process a file", file=sys.stderr)
    sys.exit(2)
sys.exit(1 if rows else 0)
'''


class ShellCheckIntegration(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="ubs-optional-analyzer-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.source = self.project / "sample.sh"
        self.source.write_text('#!/bin/bash\neval "$command"\necho "$HOME"\n', encoding="utf-8")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.stub = self.bin / "shellcheck"
        self.stub.write_text(SHELLCHECK_STUB, encoding="utf-8")
        self.stub.chmod(0o755)
        self.calls = self.root / "calls.jsonl"
        self.env = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                    "HOME": str(self.root), "XDG_CACHE_HOME": str(self.root / "cache"),
                    "XDG_DATA_HOME": str(self.root / "data"), "NO_COLOR": "1", "CI": "1",
                    "UBS_CACHE_DIR": str(self.root / "cache"), "UBS_NO_CACHE": "0",
                    "UBS_ENABLE_AUTO_UPDATE": "0", "UBS_NO_AUTO_UPDATE": "1",
                    "UBS_TEST_FORCE_NO_AST_GREP": "1", "PYTHONDONTWRITEBYTECODE": "1",
                    "SHELLCHECK_CALLS": str(self.calls)}

    def scan(self, mode: str, fmt: str = "json", *, meta: bool = False, args: tuple = ()):
        binary = ROOT / "ubs" if meta else ROOT / "modules/ubs-bash.sh"
        cmd = [str(binary), str(self.project), f"--format={fmt}", *args]
        if meta:
            cmd.append("--only=bash")
        return subprocess.run(cmd, cwd=self.root, env={**self.env, "SHELLCHECK_MODE": mode},
                              capture_output=True, text=True, timeout=60, check=False)

    def document(self, proc):
        try:
            return json.loads(proc.stdout)
        except ValueError:
            self.fail(proc.stdout + proc.stderr)

    def test_module_partial_keeps_native_and_external_findings(self):
        proc = self.scan("partial-findings")
        doc = self.document(proc)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual(doc["status"], "partial")
        self.assertEqual(doc["module_error"], "ANALYZER_ERROR")
        self.assertIn("shellcheck", doc["message"])
        self.assertGreater(doc["critical"], 0)
        self.assertIn("bash.shellcheck.SC2086", {r.get("rule") for r in doc["findings"]})

    def test_valid_findings_are_not_partial(self):
        proc = self.scan("findings")
        doc = self.document(proc)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)  # native eval is critical
        self.assertEqual(doc["status"], "ok")
        self.assertNotIn("module_error", doc)

    def test_warm_cache_retries_external_layer_and_recovers(self):
        for mode, status, code in (("clean", "ok", 1), ("failure", "partial", 2),
                                   ("malformed", "partial", 2), ("findings", "ok", 1)):
            with self.subTest(mode=mode):
                proc = self.scan(mode)
                doc = self.document(proc)
                self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], status)
                if mode != "clean":
                    self.assertGreater(doc["extras"]["profile"]["cache_hits"], 0)
        self.assertEqual(len(self.calls.read_text().splitlines()), 4)
        proc = self.scan("clean")
        doc = self.document(proc)
        self.assertNotIn("bash.shellcheck.SC2086", {r.get("rule") for r in doc["findings"]})

    def test_skip_does_not_launch_external_tool(self):
        for args in (("--no-shellcheck",), ("--skip=6",)):
            with self.subTest(args=args):
                proc = self.scan("failure", args=args)
                self.assertEqual(self.document(proc)["status"], "ok")
        self.assertFalse(self.calls.exists())

    def test_text_never_labels_failed_shellcheck_clean(self):
        proc = self.scan("failure", "text")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("Partial: [ANALYZER_ERROR] shellcheck", proc.stdout)
        self.assertIn("Not evaluated: ShellCheck did not complete", proc.stdout)

    def test_module_sarif_reports_failed_invocation_with_findings(self):
        proc = self.scan("failure", "sarif")
        doc = self.document(proc)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        run = doc["runs"][0]
        self.assertFalse(run["invocations"][0]["executionSuccessful"])
        self.assertTrue(run["results"])

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "meta-runner requires jq/rg")
    def test_production_meta_runner_preserves_partial_evidence(self):
        for fmt in ("json", "sarif", "text"):
            with self.subTest(fmt=fmt):
                proc = self.scan("partial-findings", fmt, meta=True)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                if fmt == "json":
                    doc = self.document(proc)
                    self.assertIn(doc["status"], ("partial", "error"))
                    self.assertTrue(doc["failed_modules"])
                    self.assertGreater(doc["totals"]["critical"], 0)
                    self.assertEqual([s["language"] for s in doc["scanners"]], ["bash"])
                elif fmt == "sarif":
                    doc = self.document(proc)
                    self.assertTrue(any(run.get("results") for run in doc["runs"]))
                    self.assertTrue(any(not inv["executionSuccessful"]
                                        for run in doc["runs"] for inv in run.get("invocations", [])))
                else:
                    self.assertIn("shellcheck", proc.stdout + proc.stderr)

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "meta-runner requires jq/rg")
    def test_contract_snapshot_and_exports_never_become_scanners(self):
        report = self.root / "report.json"
        proc = self.scan("clean", meta=True, args=(f"--report-json={report}",))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        for doc in (self.document(proc), json.loads(report.read_text())):
            self.assertEqual([s["language"] for s in doc["scanners"]], ["bash"])
            self.assertEqual(doc["totals"]["critical"], 1)
            self.assertNotIn("contract_version", doc["scanners"][0])

    @unittest.skipUnless(shutil.which("jq") and shutil.which("rg"), "meta-runner requires jq/rg")
    def test_multilanguage_failure_keeps_healthy_scanner(self):
        (self.project / "clean.py").write_text("answer = 42\n", encoding="utf-8")
        proc = subprocess.run(
            [str(ROOT / "ubs"), str(self.project), "--only=python,bash", "--format=json"],
            cwd=self.root, env={**self.env, "SHELLCHECK_MODE": "partial-findings"},
            capture_output=True, text=True, timeout=60, check=False,
        )
        doc = self.document(proc)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual(doc["status"], "partial")
        self.assertEqual({s["language"] for s in doc["scanners"]}, {"bash", "python"})
        self.assertEqual([s["language"] for s in doc["failed_modules"]], ["bash"])
        self.assertGreater(doc["totals"]["critical"], 0)


@unittest.skipUnless(shutil.which("jq"), "aggregation requires jq")
class ScannerMergeResults(unittest.TestCase):
    def test_only_selected_summaries_are_merged_on_every_call(self):
        text = (ROOT / "ubs").read_text(encoding="utf-8")
        start = text.index("merge_json_scanners(){")
        function = text[start:text.index("\n}\n", start) + 3]
        for languages in (("bash",), ("bash", "python")):
            with self.subTest(languages=languages), tempfile.TemporaryDirectory(prefix="ubs-merge-") as tmp:
                root = Path(tmp)
                for lang in languages:
                    (root / f"{lang}.json").write_text(json.dumps({
                        "language": lang, "files": 1, "critical": 1, "warning": 0,
                        "info": 0, "status": "ok", "findings": [],
                    }))
                # Large compatibility previews must not become an exec argument.
                samples = [{"file": f"src/file-{i}.sh", "line": i + 1} for i in range(6000)]
                (root / "bash.findings.json").write_text(json.dumps({
                    "language": "bash", "files": 1, "findings": [{"samples": samples}],
                }))
                if "python" in languages:
                    # Native modules supply one canonical occurrence per line.
                    (root / "python.findings.json").write_text(
                        '{"rule":"test.rule","path":"sample.py"}\n' * 6000)
                # Both authentic internal metadata and a scanner-looking file
                # are irrelevant unless a selected module owns that basename.
                (root / "detection-contract.json").write_text('{"modules":{}}')
                (root / "unselected.json").write_text('{"language":"rogue","critical":999}')
                script = '''set -euo pipefail
TMPDIR_RUN="$1"; SOURCE_PROJECT_DIR="$1"; shift
langs=("$@")
GIT_BLOB_BASE=https://example.test/repo/blob/rev
need_cmd(){ command -v "$1" >/dev/null; }
ensure_git_metadata(){ :; }
date_iso(){ printf '%s' '2026-01-01T00:00:00Z'; }
say(){ printf '%s\\n' "$*" >&2; }
''' + function + '''
merge_json_scanners > "$TMPDIR_RUN/first.out"
cp "$TMPDIR_RUN/first.out" "$TMPDIR_RUN/combined.json"
merge_json_scanners > "$TMPDIR_RUN/second.out"
cmp "$TMPDIR_RUN/first.out" "$TMPDIR_RUN/second.out"
cat "$TMPDIR_RUN/second.out"
'''
                proc = subprocess.run(["bash", "-c", script, "ubs-merge", tmp, *languages],  # ubs:ignore[py.security.command-injection] Runs repository-owned code; fixture data stays in positional argv.
                                      capture_output=True, text=True, check=False, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                doc = json.loads(proc.stdout)
                self.assertEqual([s["language"] for s in doc["scanners"]], list(languages))
                self.assertEqual(doc["totals"]["critical"], len(languages))
                result = doc["scanners"][0]["findings"][0]["samples"]
                self.assertEqual(len(result), len(samples))
                self.assertEqual(result[-1]["permalink"],
                                 "https://example.test/repo/blob/rev/src/file-5999.sh#L6000")


@unittest.skipUnless(os.name == "posix", "Python module requires a POSIX shell")
class PythonOptionalIntegration(unittest.TestCase):
    """Real module and processes; injected tools pin external report contracts."""

    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="python-optional-", dir=artifacts))
        self.project = self.root / "project"
        self.project.mkdir()
        self.source = self.project / "sample.py"
        self.source.write_text('import os\nhandle = open("data", encoding="utf-8")\n')
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.sysbin = self.root / "sysbin"
        self.sysbin.mkdir()
        for base in ("/usr/bin", "/bin"):
            if os.path.isdir(base):
                with os.scandir(base) as entries:
                    for entry in entries:
                        if entry.name in ("uv", "uvx", "ruff", "bandit", "pip-audit"):
                            continue
                        link = self.sysbin / entry.name
                        if not link.exists():
                            link.symlink_to(entry.path)
        # Omit user tool directories so the direct route cannot accidentally
        # provision an audit through an installed uv. Use the test interpreter
        # and modern Bash (>= 4.0 on macOS where /bin/bash is 3.2).
        (self.bin / "python3").symlink_to(sys.executable)
        if real_bash := shutil.which("bash"):
            (self.bin / "bash").symlink_to(real_bash)
        self.calls = self.root / "calls.jsonl"
        self.pids = self.root / "pids.json"
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("UBS_", "UV_", "XDG_"))}
        self.env.update(PATH=f"{self.bin}:{self.sysbin}", NO_COLOR="1", CI="1",
                        PYTHONDONTWRITEBYTECODE="1", ENABLE_UV_TOOLS="1",
                        UBS_CACHE_DIR=str(self.root / "cache"), UBS_NO_AUTO_UPDATE="1",
                        UBS_TEST_FORCE_NO_AST_GREP="1", UV_TIMEOUT="10",
                        AUDIT_CALLS=str(self.calls), AUDIT_PIDS=str(self.pids))

    def failure_tool(self, tool, *, uv=False):
        # An executable with a recorded PID and real descendants verifies
        # cancellation without pretending to provide successful audit results.
        if tool == "pip-audit":
            (self.project / "requirements.txt").write_text("urllib3==1.26.0\n")
        script = f"#!{sys.executable}\n" + r'''
import json, os, signal, subprocess, sys, time
from pathlib import Path
with open(os.environ["AUDIT_CALLS"], "a") as stream:
    stream.write(json.dumps(sys.argv[1:]) + "\n")
mode = os.environ.get("AUDIT_MODE", "empty")
if mode == "resolution-error":
    print("No matching distribution found for ubs-unresolvable-example==0", file=sys.stderr)
if mode in ("output", "stall"):
    print('[{"message":"audit evidence before failure"}]', flush=True)
    print("audit stderr before failure", file=sys.stderr, flush=True)
if mode == "stall":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    Path(os.environ["AUDIT_PIDS"]).write_text(json.dumps([os.getpid(), child.pid]))
    time.sleep(120)
sys.exit(int(os.environ.get("AUDIT_EXIT", "2")))
'''
        target = self.bin / ("uv" if uv else tool)
        target.write_text(script)
        target.chmod(0o755)

    def command(self, tool, *, format="text"):
        return [str(ROOT / "modules/ubs-python.sh"), str(self.project),
                f"--format={format}", f"--uv-tools={tool}",
                f"--summary-json={self.root / 'summary.json'}"]

    def scan(self, tool, *, format="text", **env):
        proc = subprocess.run(self.command(tool, format=format), cwd=self.root,
                              env={**self.env, **env}, capture_output=True,
                              text=True, timeout=60, check=False)
        (self.root / "stdout.txt").write_text(proc.stdout)
        (self.root / "stderr.txt").write_text(proc.stderr)
        return proc, json.loads((self.root / "summary.json").read_text())

    def assert_partial(self, proc, summary, tool):
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual(summary["status"], "partial", summary)
        self.assertEqual(summary["module_error"], "ANALYZER_ERROR", summary)
        self.assertIn(tool, summary["message"])
        self.assertIn("analysis incomplete", proc.stderr)
        self.assertNotIn("Ruff clean", proc.stdout)
        # The external error must not replace independently observed findings.
        self.assertIn("python.lifecycle.file_handle",
                      {row["rule"] for row in summary["findings"]})
        self.assertIn("sample.py", proc.stdout)
        self.assertIn("coverage is incomplete", proc.stdout)

    def test_empty_abnormal_output_is_partial_for_all_default_tools(self):
        for tool in ("ruff", "bandit", "pip-audit"):
            self.failure_tool(tool)
            for code in ((0, 2) if tool == "ruff" else (1, 2)):
                with self.subTest(tool=tool, code=code):
                    proc, summary = self.scan(tool, AUDIT_EXIT=str(code))
                    self.assert_partial(proc, summary, tool)
        self.assertEqual(len(self.calls.read_text().splitlines()), 6)
        self.assertGreater(summary["extras"]["profile"]["cache_hits"], 0)

    def python_tool_public_scan(self, *, tool="bandit", target=None, meta=False, format="text", args=(), **env):
        number = getattr(self, "optional_runs", 0) + 1
        self.optional_runs = number
        artifact = self.root / f"{tool}-{number}-{meta}-{format}"
        summary = artifact.with_suffix(".summary.json")
        if meta:
            command = [str(ROOT / "ubs"), str(target or self.project), "--only=python",
                       f"--format={format}", "--ci", f"--report-json={summary}"]
        else:
            command = [str(ROOT / "modules/ubs-python.sh"), str(target or self.project),
                       f"--format={format}", f"--uv-tools={tool}", f"--summary-json={summary}"]
        command.extend(args)
        proc = subprocess.run(command, cwd=self.root,
                              env={**self.env, "UV_TOOLS": tool, **env},
                              capture_output=True, text=True, timeout=60, check=False)
        artifact.with_suffix(".stdout").write_text(proc.stdout)
        artifact.with_suffix(".stderr").write_text(proc.stderr)
        self.assertTrue(summary.is_file(), proc.stdout + proc.stderr)
        return proc, json.loads(summary.read_text())

    def bandit_tool(self, results=(), *, errors=(), code=0, stderr="", raw=None, uv=False, delay=0):
        """Pinned Bandit transport fixture; it does not analyze or execute sources."""
        config = {"stdout": json.dumps({"results": list(results), "errors": list(errors)})
                  if raw is None else raw, "stderr": stderr, "exit": code, "delay": delay}
        (self.root / "bandit-config.json").write_text(json.dumps(config))
        script = f"#!{sys.executable}\n" + r'''
import json, os, sys, time
from pathlib import Path
calls = Path(os.environ["AUDIT_CALLS"])
with calls.open("a") as stream:
    stream.write(json.dumps(sys.argv[1:]) + "\n")
config = json.loads(calls.with_name("bandit-config.json").read_text())
sys.stdout.write(config["stdout"])
sys.stdout.flush()
sys.stderr.write(config["stderr"])
sys.stderr.flush()
if config["delay"]:
    Path(os.environ["AUDIT_PIDS"]).write_text(json.dumps([os.getpid()]))
    time.sleep(config["delay"])
sys.exit(config["exit"])
'''
        target = self.bin / ("uv" if uv else "bandit")
        target.write_text(script)
        target.chmod(0o755)

    def ruff_tool(self, results=(), *, code=0, stderr="", raw=None):
        config = {"stdout": json.dumps(list(results)) if raw is None else raw,
                  "stderr": stderr, "exit": code}
        (self.root / "ruff-config.json").write_text(json.dumps(config))
        target = self.bin / "ruff"
        target.write_text(f"#!{sys.executable}\n" + r'''
import json, os, sys
from pathlib import Path
calls = Path(os.environ["AUDIT_CALLS"])
with calls.open("a") as stream:
    stream.write(json.dumps(sys.argv[1:]) + "\n")
config = json.loads(calls.with_name("ruff-config.json").read_text())
sys.stdout.write(config["stdout"])
sys.stderr.write(config["stderr"])
sys.exit(config["exit"])
''')
        target.chmod(0o755)

    def test_ruff_clean_and_findings_agree_in_every_public_format(self):
        self.source.write_text("first = 1\nsecond = 2\n")
        for code, diagnostics in ((0, []), (1, [ruff_diagnostic()])):
            self.ruff_tool(diagnostics, code=code, stderr="non-fatal Ruff note\n")
            for meta in (False, True):
                for format in ("text", "json", "sarif"):
                    with self.subTest(code=code, meta=meta, format=format):
                        proc, summary = self.python_tool_public_scan(
                            tool="ruff", meta=meta, format=format, args=("--fail-on-warning",))
                        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
                        self.assertEqual(summary["status"], "ok", summary)
                        counts = summary["totals"] if meta else summary
                        self.assertEqual((counts["critical"], counts["warning"]), (0, len(diagnostics)))
                        scan = summary["scanners"][0] if meta else summary
                        outcome, = scan["extras"]["external_tools"]
                        self.assertEqual((outcome["tool"], outcome["status"], outcome["findings"]),
                                         ("ruff", "ok", len(diagnostics)))
                        self.assertIn("non-fatal Ruff note", outcome["stderr_preview"])
                        key = "rule_id" if meta else "rule"
                        rows = [row for row in summary.get("findings", []) if row[key] == "py.ruff.F821"]
                        self.assertEqual(len(rows), len(diagnostics))
                        if rows and meta:
                            self.assertEqual((rows[0]["line"], rows[0]["col"]), (2, 3))
                        elif rows:
                            self.assertEqual((rows[0]["count"], rows[0]["samples"][0]["line"]), (1, 2))
                        if format == "json":
                            self.assertEqual(json.loads(proc.stdout)["status"], "ok")
                        elif format == "sarif":
                            runs = json.loads(proc.stdout)["runs"]
                            rows = [row for run in runs for row in run.get("results", [])
                                    if row["ruleId"] == "py.ruff.F821"]
                            self.assertEqual(len(rows), len(diagnostics))
                            self.assertFalse(any(inv.get("executionSuccessful") is False
                                                 for run in runs for inv in run.get("invocations", [])))
                            if rows:
                                region = rows[0]["locations"][0]["physicalLocation"]["region"]
                                self.assertEqual((region["startLine"], region["startColumn"]), (2, 3))
                        elif diagnostics:
                            self.assertIn("Ruff F821", proc.stdout)
        calls = [json.loads(raw) for raw in self.calls.read_text().splitlines()]
        self.assertEqual(len(calls), 12)
        for argv in calls:
            self.assertIn("--no-fix", argv)
            self.assertIn("--no-fix-only", argv)
            self.assertIn("--no-cache", argv)
            self.assertEqual(argv[argv.index("--") + 1:], [str(self.source)])

    def test_ruff_selection_and_suppression_do_not_widen_or_fail_the_scan(self):
        self.source.write_text("first = 1\nsecond = 2  # ubs:ignore[py.ruff.F821]\n")
        sibling = self.project / "unselected.py"
        sibling.write_text("value = 1\n")
        self.ruff_tool([ruff_diagnostic(), ruff_diagnostic(filename=str(sibling))], code=1)
        for meta in (False, True):
            for format in ("text", "json", "sarif"):
                with self.subTest(meta=meta, format=format):
                    proc, summary = self.python_tool_public_scan(
                        tool="ruff", target=self.source, meta=meta, format=format)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(summary["status"], "ok", summary)
                    scan = summary["scanners"][0] if meta else summary
                    outcome, = scan["extras"]["external_tools"]
                    self.assertEqual((outcome["selected_files"], outcome["reported"], outcome["findings"]),
                                     (1, 2, 0))
                    counts = summary["totals"] if meta else summary
                    self.assertEqual((counts["critical"], counts["warning"]), (0, 0))
                    self.assertFalse(summary.get("findings", []))
        for raw in self.calls.read_text().splitlines():
            argv = json.loads(raw)
            self.assertEqual(argv[argv.index("--") + 1:], [str(self.source)])

    def test_ruff_resolution_failure_reaches_every_public_format(self):
        self.failure_tool("ruff", uv=True)
        for meta in (False, True):
            for format in ("text", "json", "sarif"):
                with self.subTest(meta=meta, format=format):
                    proc, summary = self.python_tool_public_scan(
                        tool="ruff", meta=meta, format=format, AUDIT_MODE="resolution-error", AUDIT_EXIT="1")
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertEqual(summary["status"], "partial", summary)
                    self.assertIn("No matching distribution found", proc.stdout + proc.stderr)
                    key = "rule_id" if meta else "rule"
                    self.assertIn("python.lifecycle.file_handle", {row[key] for row in summary["findings"]})
                    scan = summary["scanners"][0] if meta else summary
                    self.assertEqual(scan["extras"]["external_tools"][0]["status"], "partial")
                    if format == "sarif":
                        self.assertTrue(any(inv.get("executionSuccessful") is False
                                            for run in json.loads(proc.stdout)["runs"]
                                            for inv in run.get("invocations", [])))

    def test_bandit_clean_and_findings_agree_in_every_public_format(self):
        self.source.write_text("first = 1\nsecond = 2\n")
        for code, diagnostics in ((0, []), (1, [bandit_diagnostic()])):
            self.bandit_tool(diagnostics, code=code, stderr="non-fatal Bandit note\n")
            for meta in (False, True):
                for format in ("text", "json", "sarif"):
                    with self.subTest(code=code, meta=meta, format=format):
                        proc, summary = self.python_tool_public_scan(meta=meta, format=format)
                        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
                        self.assertEqual(summary["status"], "ok", summary)
                        counts = summary["totals"] if meta else summary
                        self.assertEqual(counts["critical"], len(diagnostics), summary)
                        tool_summary = summary["scanners"][0] if meta else summary
                        outcome, = tool_summary["extras"]["external_tools"]
                        self.assertEqual((outcome["tool"], outcome["status"], outcome["findings"]),
                                         ("bandit", "ok", len(diagnostics)))
                        # Successful module stderr is not echoed by the
                        # meta-runner; its public outcome retains the context.
                        self.assertIn("non-fatal Bandit note", outcome["stderr_preview"])
                        if not meta or format == "text":
                            self.assertIn("non-fatal Bandit note", proc.stdout + proc.stderr)
                        key = "rule_id" if meta else "rule"
                        rows = [row for row in summary.get("findings", []) if row[key] == "py.bandit.B602"]
                        self.assertEqual(len(rows), len(diagnostics))
                        if rows and meta:
                            self.assertEqual((rows[0]["line"], rows[0]["col"]), (2, 3))
                        elif rows:
                            self.assertEqual((rows[0]["count"], rows[0]["samples"][0]["line"]), (1, 2))
                        if format == "json":
                            self.assertEqual(json.loads(proc.stdout)["status"], "ok")
                        elif format == "sarif":
                            runs = json.loads(proc.stdout)["runs"]
                            rows = [row for run in runs for row in run.get("results", [])
                                    if row["ruleId"] == "py.bandit.B602"]
                            self.assertEqual(len(rows), len(diagnostics))
                            self.assertFalse(any(inv.get("executionSuccessful") is False
                                                 for run in runs for inv in run.get("invocations", [])))
                            if rows:
                                region = rows[0]["locations"][0]["physicalLocation"]["region"]
                                self.assertEqual((region["startLine"], region["startColumn"]), (2, 3))
                        elif diagnostics:
                            self.assertIn("Bandit diagnostic sentinel", proc.stdout)
                        else:
                            self.assertIn("Bandit scan completed", proc.stdout)
        self.assertEqual(len(self.calls.read_text().splitlines()), 12)
        for raw in self.calls.read_text().splitlines():
            argv = json.loads(raw)
            self.assertEqual(argv[argv.index("-f") + 1], "json")
            self.assertIn("-q", argv)

    def test_bandit_resolution_failure_reaches_every_public_format(self):
        self.failure_tool("bandit", uv=True)
        for meta in (False, True):
            for format in ("text", "json", "sarif"):
                with self.subTest(meta=meta, format=format):
                    proc, summary = self.python_tool_public_scan(
                        meta=meta, format=format, AUDIT_MODE="resolution-error", AUDIT_EXIT="1")
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertEqual(summary["status"], "partial", summary)
                    self.assertIn("No matching distribution found", proc.stdout + proc.stderr)
                    self.assertNotIn("Bandit scan completed", proc.stdout + proc.stderr)
                    key = "rule_id" if meta else "rule"
                    self.assertIn("python.lifecycle.file_handle",
                                  {row[key] for row in summary["findings"]})
                    if not meta:
                        self.assertEqual(summary["module_error"], "ANALYZER_ERROR")
                    if format == "json":
                        self.assertEqual(json.loads(proc.stdout)["status"], "partial")
                    elif format == "sarif":
                        runs = json.loads(proc.stdout)["runs"]
                        self.assertTrue(any(inv.get("executionSuccessful") is False
                                            for run in runs for inv in run.get("invocations", [])))
                        self.assertIn("python.lifecycle.file_handle",
                                      {row["ruleId"] for run in runs for row in run.get("results", [])})
                    else:
                        self.assertIn("Partial", proc.stdout)
                        self.assertIn("sample.py", proc.stdout)
        self.assertEqual(len(self.calls.read_text().splitlines()), 6)

    def audit_tool(self, dependencies, *, code=0, uv=False):
        """A transport fixture, not a substitute for dependency-resolution proof."""
        (self.root / "audit.json").write_text(json.dumps({"dependencies": dependencies, "fixes": []}))
        script = f"#!{sys.executable}\n" + r'''
import json, os, sys
from pathlib import Path
with open(os.environ["AUDIT_CALLS"], "a") as stream:
    stream.write(json.dumps(sys.argv[1:]) + "\n")
if "--disable-pip" in sys.argv:
    requirements = Path(sys.argv[sys.argv.index("-r") + 1]).read_text()
    with open(Path(os.environ["AUDIT_CALLS"]).with_name("requirements.jsonl"), "a") as stream:
        stream.write(json.dumps(requirements) + "\n")
sys.stdout.write(Path(os.environ["AUDIT_CALLS"]).with_name("audit.json").read_text())
sys.exit(CODE)
'''.replace("CODE", str(code))
        target = self.bin / ("uv" if uv else "pip-audit")
        target.write_text(script)
        target.chmod(0o755)

    def test_pyproject_uses_project_resolution_and_all_formats_keep_advisories(self):
        self.source.write_text("answer = 42\n")
        (self.project / "pyproject.toml").write_text(
            '[project]\nname = "example"\nversion = "1.0"\ndependencies = ["example-package==1.0"]\n')
        self.audit_tool([audit_dependency()], code=1)
        for format in ("text", "json", "sarif"):
            with self.subTest(format=format):
                proc, summary = self.scan("pip-audit", format=format)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertEqual(summary["status"], "ok", summary)
                self.assertEqual(summary["critical"], 1)
                self.assertEqual(summary["extras"]["external_tools"][0]["dependencies"], 1)
                self.assertEqual([r["rule"] for r in summary["findings"]], ["py.pip-audit.PYSEC-2026-123.example-package"])
                if format == "json":
                    self.assertEqual(json.loads(proc.stdout), summary)
                elif format == "sarif":
                    results = json.loads(proc.stdout)["runs"][0]["results"]
                    self.assertEqual([r["ruleId"] for r in results], ["py.pip-audit.PYSEC-2026-123.example-package"])
                    self.assertTrue(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("pyproject.toml"))
                else:
                    self.assertIn("example-package 1.0: PYSEC-2026-123 (fixed in 1.1)", proc.stdout)
                    critical_lines = [line for line in proc.stdout.splitlines()
                                      if line.startswith("Critical issues:")]
                    self.assertTrue(critical_lines)
                    self.assertEqual(set(critical_lines), {"Critical issues: 1"})
        for line in self.calls.read_text().splitlines():
            argv = json.loads(line)
            self.assertNotIn("--path", argv)
            self.assertEqual(argv[-1], str(self.project))
            self.assertIn("--format=json", argv)

    def test_requirements_precede_pyproject_and_audits_are_not_source_cached(self):
        self.source.write_text("answer = 42\n")
        (self.project / "requirements.txt").write_text("example-package==1.0\n")
        (self.project / "pyproject.toml").write_text('[project]\ndynamic = ["dependencies"]\n')
        (self.project / "pylock.toml").write_text('lock-version = "1.0"\n')
        (self.project / "uv.lock").write_text("version = 1\n")
        self.audit_tool([audit_dependency(vulns=[])], uv=True)
        clean, summary = self.scan("pip-audit", format="json")
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        self.assertEqual(summary["critical"], 0)
        self.audit_tool([audit_dependency()], code=1, uv=True)
        vulnerable, summary = self.scan("pip-audit", format="json")
        self.assertEqual(vulnerable.returncode, 1, vulnerable.stdout + vulnerable.stderr)
        self.assertEqual(summary["critical"], 1)
        self.assertGreater(summary["extras"]["profile"]["cache_hits"], 0)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(len(calls), 2)
        for argv in calls:
            self.assertEqual(argv[:4], ["tool", "run", "--quiet", "pip-audit"])
            self.assertEqual(argv[-2:], ["-r", str(self.project / "requirements.txt")])
            self.assertNotIn("--path", argv)

    def test_pep751_locks_precede_dynamic_pyproject_and_keep_advisories(self):
        self.source.write_text("answer = 42\n")
        names = ("pylock.toml", "pylock.linux.toml", "pylock.windows.toml")
        for name in names:
            (self.project / name).write_text(
                'lock-version = "1.0"\n[[packages]]\nname = "example-package"\nversion = "1.0"\n')
        (self.project / "pyproject.toml").write_text('[project]\ndynamic = ["dependencies"]\n')
        (self.project / "uv.lock").write_text("version = 1\n")
        self.audit_tool([audit_dependency()], code=1)
        for format in ("text", "json", "sarif"):
            with self.subTest(format=format):
                proc, summary = self.scan("pip-audit", format=format)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertEqual(summary["status"], "ok", summary)
                outcome = summary["extras"]["external_tools"][0]
                self.assertEqual(outcome["input_kind"], "pylock")
                self.assertEqual(outcome["input"], str(self.project / "pylock.toml"))
                self.assertEqual(outcome["inputs"], [str(self.project / name) for name in names])
                self.assertEqual(outcome["dependencies"], 1)
                self.assertEqual([r["rule"] for r in summary["findings"]],
                                 ["py.pip-audit.PYSEC-2026-123.example-package"])
                if format == "sarif":
                    row = json.loads(proc.stdout)["runs"][0]["results"][0]
                    self.assertTrue(row["locations"][0]["physicalLocation"]
                                    ["artifactLocation"]["uri"].endswith("pylock.toml"))
        for line in self.calls.read_text().splitlines():
            argv = json.loads(line)
            self.assertEqual(argv[-2:], ["--locked", str(self.project)])
            self.assertNotIn("--path", argv)

    def test_named_lock_only_project_is_audited(self):
        self.project = self.root / "lock-only"
        self.project.mkdir()
        lock = self.project / "pylock.production.toml"
        lock.write_text('lock-version = "1.0"\n')
        self.audit_tool([audit_dependency()], code=1, uv=True)
        proc, summary = self.scan("pip-audit", format="json")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(summary["status"], "ok", summary)
        outcome = summary["extras"]["external_tools"][0]
        self.assertEqual(outcome["input_kind"], "pylock")
        self.assertEqual(outcome["inputs"], [str(lock)])
        argv = json.loads(self.calls.read_text().splitlines()[0])
        self.assertEqual(argv[-2:], ["--locked", str(self.project)])
        # Exercise automatic runner language detection with only a named
        # PEP 751 lock, no .py file or --only=python selection to help it.
        proc = subprocess.run([str(ROOT / "ubs"), str(self.project), "--format=json", "--ci"],
                              cwd=self.root, env={**self.env, "UV_TOOLS": "pip-audit"},
                              capture_output=True, text=True, timeout=60, check=False)
        (self.root / "lock-only-runner.stdout.json").write_text(proc.stdout)
        (self.root / "lock-only-runner.stderr.txt").write_text(proc.stderr)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(report["totals"]["critical"], 1)
        self.assertEqual([row["language"] for row in report["scanners"]], ["python"])
        outcome = report["scanners"][0]["extras"]["external_tools"][0]
        self.assertEqual(outcome["inputs"], [str(lock)])
        self.assertEqual(outcome["dependencies"], 1)
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)

    def test_lock_only_poetry_project_is_discovered_and_audited(self):
        self.project = self.root / "poetry-only"
        self.project.mkdir()
        lock = self.project / "poetry.lock"
        lock.write_text(poetry_lock(("example-package", "1.0")))
        self.audit_tool([audit_dependency()], code=1)
        for fmt in ("json", "sarif"):
            with self.subTest(fmt=fmt):
                proc = subprocess.run([str(ROOT / "ubs"), str(self.project), f"--format={fmt}", "--ci"],
                                      cwd=self.root, env={**self.env, "UV_TOOLS": "pip-audit"},
                                      capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                report = json.loads(proc.stdout)
                if fmt == "json":
                    self.assertEqual((report["status"], report["totals"]["critical"]), ("ok", 1))
                    self.assertEqual(report["scanners"][0]["extras"]["external_tools"][0]["inputs"], [str(lock)])
                else:
                    result, = report["runs"][0]["results"]
                    self.assertEqual(result["ruleId"], "py.pip-audit.PYSEC-2026-123.example-package")
                    self.assertTrue(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                                    .endswith("poetry.lock"))

    def test_lock_only_pipenv_project_emits_advisory_and_audit_status(self):
        self.project = self.root / "pipenv-only"
        self.project.mkdir()
        lock = self.project / "Pipfile.lock"
        self.audit_tool([audit_dependency()], code=1)
        for partial in (False, True):
            doc = pipenv_lock({"example-package": {"version": "==1.0"}})
            if partial:
                doc["develop"]["local-project"] = {"path": "."}
            lock.write_text(json.dumps(doc))
            for fmt in ("json", "sarif"):
                with self.subTest(partial=partial, fmt=fmt):
                    proc = subprocess.run([str(ROOT / "ubs"), str(self.project), f"--format={fmt}", "--ci"],
                                          cwd=self.root, env={**self.env, "UV_TOOLS": "pip-audit"},
                                          capture_output=True, text=True, timeout=60, check=False)
                    self.assertEqual(proc.returncode, 2 if partial else 1, proc.stdout + proc.stderr)
                    report = json.loads(proc.stdout)
                    if fmt == "json":
                        self.assertEqual(report["status"], "partial" if partial else "ok")
                        self.assertEqual(report["totals"]["critical"], 1)
                        outcome = report["scanners"][0]["extras"]["external_tools"][0]
                        self.assertEqual((outcome["input_kind"], outcome["inputs"]), ("pipenv-lock", [str(lock)]))
                    else:
                        run = report["runs"][0]
                        self.assertEqual([r["ruleId"] for r in run["results"]],
                                         ["py.pip-audit.PYSEC-2026-123.example-package"])
                        location = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                        self.assertTrue(location.endswith("Pipfile.lock"), location)
        self.assertEqual([json.loads(line) for line in (self.root / "requirements.jsonl").read_text().splitlines()],
                         ["example-package==1.0\n"] * 4)

    def test_uv_lock_advisories_and_partial_coverage_reach_all_public_formats(self):
        self.source.write_text("answer = 42\n")
        lock = self.project / "uv.lock"
        (self.project / "pyproject.toml").write_text(
            '[project]\nname = "project"\ndependencies = ["example-package>=9.0"]\n')
        self.audit_tool([audit_dependency()], code=1)
        for unsupported in (False, True):
            lock.write_text(uv_lock(("example-package", "1.0")) + (
                '\n[manifest.dependency-groups]\ndev = [{ name = "missing", specifier = ">=1" }]\n'
                if unsupported else ""))
            for format in ("text", "json", "sarif"):
                with self.subTest(unsupported=unsupported, format=format):
                    proc, summary = self.scan("pip-audit", format=format)
                    self.assertEqual(proc.returncode, 2 if unsupported else 1, proc.stdout + proc.stderr)
                    self.assertEqual(summary["status"], "partial" if unsupported else "ok", summary)
                    outcome = summary["extras"]["external_tools"][0]
                    self.assertEqual((outcome["input_kind"], outcome["dependencies"]), ("uv-lock", 1))
                    self.assertEqual(outcome["lock_freshness"], "not-checked")
                    self.assertEqual(summary["critical"], 1)
                    self.assertEqual(len(summary["findings"]), 1)
                    finding = summary["findings"][0]
                    title = "example-package 1.0: PYSEC-2026-123 (fixed in 1.1)"
                    self.assertEqual((finding["rule"], finding["title"], finding["count"], finding["severity"]),
                                     ("py.pip-audit.PYSEC-2026-123.example-package", title, 1, "critical"))
                    self.assertEqual(finding["samples"], [{"file": str(lock), "line": 1, "code": "version = 1"}])
                    if format == "text":
                        self.assertIn(title, proc.stdout)
                    elif format == "json":
                        self.assertEqual(json.loads(proc.stdout), summary)
                    if format == "sarif":
                        run = json.loads(proc.stdout)["runs"][0]
                        if unsupported:
                            self.assertFalse(run["invocations"][0]["executionSuccessful"])
                            self.assertEqual(run["invocations"][0]["exitCode"], 2)
                        else:
                            self.assertNotIn("invocations", run)
                        self.assertEqual(len(run["results"]), 1)
                        self.assertEqual(run["results"][0]["ruleId"], finding["rule"])
                        self.assertEqual(run["results"][0]["message"]["text"], title)
                        self.assertEqual(run["results"][0]["properties"]["extras"]["version"], "1.0")
                        self.assertTrue(run["results"][0]["locations"][0]["physicalLocation"]
                                        ["artifactLocation"]["uri"].endswith("uv.lock"))
        for line in (self.root / "requirements.jsonl").read_text().splitlines():
            self.assertEqual(json.loads(line), "example-package==1.0\n")

    def test_unsupported_project_inventory_is_partial_without_guessing_versions(self):
        self.audit_tool([audit_dependency(vulns=[])])
        names = ("uv.lock", "poetry.lock", "Pipfile.lock", "setup.py", "setup.cfg", "Pipfile")
        for filename in names:
            # Static PEP 621 metadata is authoritative alongside legacy build
            # files, but an unsupported lock must not be silently re-resolved.
            for with_pyproject in ((False, True) if filename.endswith(".lock") else (False,)):
                with self.subTest(filename=filename, with_pyproject=with_pyproject):
                    self.project = self.root / (filename + ("-pyproject" if with_pyproject else "-alone"))
                    self.project.mkdir()
                    (self.project / filename).write_text("# project inventory\n")
                    (self.project / "sample.py").write_text("answer = 42\n")
                    if with_pyproject:
                        (self.project / "pyproject.toml").write_text(
                            '[project]\ndependencies = ["example-package>=1.0"]\n')
                    proc, summary = self.scan("pip-audit", format="json")
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertEqual(summary["status"], "partial", summary)
                    self.assertEqual(summary["module_error"], "ANALYZER_ERROR")
                    self.assertFalse(self.calls.exists(), "unsupported inventory launched an unconstrained audit")
                    self.assertEqual(summary["extras"]["external_tools"][0]["status"], "partial")
                    self.assertTrue(any(filename in row["message"]
                                        for row in summary["analysis_errors"]))

    def test_static_pyproject_preserves_hybrid_build_layouts(self):
        self.source.write_text("answer = 42\n")
        (self.project / "pyproject.toml").write_text(
            '[project]\ndependencies = ["example-package==1.0"]\n')
        for filename in ("setup.py", "setup.cfg", "Pipfile"):
            (self.project / filename).write_text("# legacy build metadata\n")
        self.audit_tool([audit_dependency(vulns=[])])
        proc, summary = self.scan("pip-audit", format="json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(summary["status"], "ok", summary)
        outcome = summary["extras"]["external_tools"][0]
        self.assertEqual(outcome["input_kind"], "project-runtime-dependencies")
        self.assertEqual(outcome["dependencies"], 1)
        argv = json.loads(self.calls.read_text().splitlines()[0])
        self.assertEqual(argv[-1], str(self.project))
        self.assertNotIn("--locked", argv)

    def test_unavailable_auditor_is_an_explicit_optional_skip(self):
        self.source.write_text("answer = 42\n")
        for filename in ("requirements.txt", "uv.lock"):
            with self.subTest(filename=filename):
                self.project = self.root / (filename + "-optional")
                self.project.mkdir()
                (self.project / "sample.py").write_text("answer = 42\n")
                (self.project / filename).write_text("# dependency manifest\n")
                proc, summary = self.scan("pip-audit", format="json")
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(summary["status"], "ok", summary)
                outcome = summary["extras"]["external_tools"][0]
                self.assertEqual(outcome["status"], "skipped")
                self.assertIn("pip-audit not available", outcome["reason"])
                self.assertFalse(summary["analysis_errors"])

    def test_no_uv_disables_dependency_auditing(self):
        self.source.write_text("answer = 42\n")
        (self.project / "requirements.txt").write_text("urllib3==1.26.0\n")
        self.audit_tool([])
        proc = subprocess.run([*self.command("pip-audit", format="json"), "--no-uv"],
                              cwd=self.root, env=self.env, capture_output=True,
                              text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["status"], "ok", summary)
        self.assertFalse(self.calls.exists(), "--no-uv launched pip-audit")
        self.assertFalse(summary.get("extras", {}).get("external_tools"))
        self.assertFalse(summary["analysis_errors"])

    def test_no_manifest_is_explicit_skip_and_never_audits_tool_environment(self):
        self.audit_tool([])
        proc, summary = self.scan("pip-audit", format="json")
        self.assertIn(proc.returncode, (0, 1), proc.stdout + proc.stderr)
        self.assertFalse(self.calls.exists())
        outcome = summary["extras"]["external_tools"][0]
        self.assertEqual(outcome["status"], "skipped")
        self.assertIn("no requirements.txt or pyproject.toml", outcome["reason"])

    def test_dynamic_pyproject_dependencies_are_partial_instead_of_empty_audit(self):
        (self.project / "pyproject.toml").write_text('[project]\ndynamic = ["dependencies"]\n')
        self.audit_tool([])
        proc, summary = self.scan("pip-audit")
        self.assert_partial(proc, summary, "pip-audit")
        self.assertFalse(self.calls.exists())
        self.assertIn("dynamic project dependencies", proc.stdout)
        self.assertTrue(any("dynamic project dependencies" in row["message"]
                            for row in summary["analysis_errors"]))

    def test_explicit_empty_runtime_dependencies_do_not_provision_an_audit(self):
        (self.project / "pyproject.toml").write_text('[project]\ndependencies = []\n')
        self.audit_tool([], uv=True)
        proc, summary = self.scan("pip-audit", format="json")
        self.assertIn(proc.returncode, (0, 1), proc.stdout + proc.stderr)
        self.assertEqual(summary["status"], "ok", summary)
        self.assertFalse(self.calls.exists())
        outcome = summary["extras"]["external_tools"][0]
        self.assertEqual(outcome["dependencies"], 0)
        self.assertEqual(outcome["reason"], "pyproject.toml declares no runtime dependencies")

    def test_empty_audit_inventory_is_partial_in_every_format(self):
        layouts = (
            ("empty-requirements", "requirements.txt", ""),
            ("comment-requirements", "requirements.txt", "# no resolved packages\n"),
            ("pinned-requirements", "requirements.txt", "urllib3==1.26.0\n"),
            ("pyproject", "pyproject.toml",
             '[project]\nname = "example"\nversion = "1.0"\ndependencies = ["urllib3==1.26.0"]\n'),
            ("pylock", "pylock.toml", 'lock-version = "1.0"\n'),
        )
        self.audit_tool([])
        for label, filename, content in layouts:
            self.project = self.root / label
            self.project.mkdir()
            self.source = self.project / "sample.py"
            self.source.write_text('handle = open("data", encoding="utf-8")\n')
            (self.project / filename).write_text(content)
            for format in ("text", "json", "sarif"):
                with self.subTest(layout=label, format=format):
                    proc, summary = self.scan("pip-audit", format=format)
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertEqual(summary["status"], "partial", summary)
                    self.assertEqual(summary["module_error"], "ANALYZER_ERROR")
                    outcome = summary["extras"]["external_tools"][0]
                    self.assertEqual((outcome["status"], outcome["dependencies"]), ("partial", 0))
                    self.assertTrue(any("empty dependency inventory" in row["message"]
                                        for row in summary["analysis_errors"]))
                    self.assertIn("python.lifecycle.file_handle",
                                  {row["rule"] for row in summary["findings"]})
                    self.assertNotIn("pip-audit audited 0 dependencies", proc.stdout + proc.stderr)
                    if format == "json":
                        self.assertEqual(json.loads(proc.stdout), summary)
                    elif format == "sarif":
                        run = json.loads(proc.stdout)["runs"][0]
                        self.assertFalse(run["invocations"][0]["executionSuccessful"])
                        self.assertIn("python.lifecycle.file_handle",
                                      {row["ruleId"] for row in run["results"]})
        self.assertEqual(len(self.calls.read_text().splitlines()), len(layouts) * 3)

    def test_skipped_packages_keep_advisories_but_make_the_scan_partial(self):
        (self.project / "requirements.txt").write_text("example-package==1.0\n")
        self.audit_tool([audit_dependency(), {"name": "private-package", "skip_reason": "not on PyPI"}], code=1)
        proc, summary = self.scan("pip-audit")
        self.assert_partial(proc, summary, "pip-audit")
        self.assertIn("py.pip-audit.PYSEC-2026-123.example-package", {row["rule"] for row in summary["findings"]})
        outcome = summary["extras"]["external_tools"][0]
        self.assertEqual((outcome["status"], outcome["dependencies"], outcome["skipped"]), ("partial", 1, 1))

    def test_exit_one_without_advisories_is_an_execution_failure(self):
        (self.project / "requirements.txt").write_text("example-package==1.0\n")
        self.audit_tool([audit_dependency(vulns=[])], code=1)
        proc, summary = self.scan("pip-audit")
        self.assert_partial(proc, summary, "pip-audit")
        self.assertIn("exit 1 contradicts 0 valid advisory findings", proc.stdout)

    def test_failed_resolution_is_partial_and_retains_native_findings_in_every_format(self):
        self.failure_tool("pip-audit")
        for format in ("text", "json", "sarif"):
            with self.subTest(format=format):
                proc, summary = self.scan("pip-audit", format=format,
                                          AUDIT_MODE="resolution-error", AUDIT_EXIT="1")
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertEqual(summary["status"], "partial", summary)
                self.assertEqual(summary["module_error"], "ANALYZER_ERROR")
                self.assertEqual(summary["extras"]["external_tools"][0]["status"], "partial")
                self.assertIn("No matching distribution found", proc.stdout + proc.stderr)
                self.assertTrue(summary["analysis_errors"])
                self.assertIn("python.lifecycle.file_handle",
                              {row["rule"] for row in summary["findings"]})
                if format == "json":
                    self.assertEqual(json.loads(proc.stdout), summary)
                elif format == "sarif":
                    run = json.loads(proc.stdout)["runs"][0]
                    self.assertFalse(run["invocations"][0]["executionSuccessful"])
                    self.assertIn("python.lifecycle.file_handle",
                                  {row["ruleId"] for row in run["results"]})

    def test_uv_without_companion_preserves_both_streams_and_native_findings(self):
        self.failure_tool("ruff", uv=True)
        self.assertFalse((self.bin / "uvx").exists())
        proc, summary = self.scan("ruff", AUDIT_MODE="output")
        self.assert_partial(proc, summary, "ruff")
        self.assertIn("audit evidence before failure", proc.stdout)
        self.assertIn("audit stderr before failure", proc.stdout)
        argv = json.loads(self.calls.read_text().splitlines()[0])
        self.assertEqual(argv[:5], ["tool", "run", "--quiet", "ruff", "check"])
        self.assertIn("--no-fix", argv)

    @staticmethod
    def running(pid):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            return False
        return state not in ("Z", "X")

    @unittest.skipUnless(Path("/proc/self/stat").exists(), "Linux process cleanup evidence")
    def test_tool_deadline_stops_descendants_and_keeps_earlier_evidence(self):
        self.failure_tool("pip-audit", uv=True)
        proc, summary = self.scan("pip-audit", AUDIT_MODE="stall", UV_TIMEOUT="1")
        self.assert_partial(proc, summary, "pip-audit")
        self.assertIn("timed out after 1s", proc.stdout)
        self.assertIn("audit evidence before failure", proc.stdout)
        self.assertIn("audit stderr before failure", proc.stdout)
        for pid in json.loads(self.pids.read_text()):
            self.assertFalse(self.running(pid), f"audit process {pid} survived its deadline")

    @unittest.skipUnless(Path("/proc/self/stat").exists(), "Linux process cleanup evidence")
    def test_module_cancellation_stops_isolated_audit_descendants(self):
        self.failure_tool("pip-audit", uv=True)
        with (self.root / "cancel.stdout").open("w") as out, \
                (self.root / "cancel.stderr").open("w") as err:
            proc = subprocess.Popen(self.command("pip-audit"), cwd=self.root,
                                    env={**self.env, "AUDIT_MODE": "stall", "UV_TIMEOUT": "60"},
                                    stdout=out, stderr=err, start_new_session=True)
            pids = []
            try:
                deadline = time.monotonic() + 30
                while not self.pids.exists() and proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(self.pids.exists(), "audit child never started")
                pids = json.loads(self.pids.read_text())
                self.assertTrue(all(self.running(pid) for pid in pids))
                # The analyzer really is isolated from the module's group.
                self.assertNotEqual(os.getpgid(pids[0]), proc.pid)
                os.killpg(proc.pid, signal.SIGTERM)
                self.assertNotEqual(proc.wait(timeout=5), 0)
                deadline = time.monotonic() + 3
                while any(self.running(pid) for pid in pids) and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertFalse(any(self.running(pid) for pid in pids), pids)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
                for pid in pids:
                    if self.running(pid):
                        os.kill(pid, signal.SIGKILL)

    @unittest.skipUnless(shutil.which("ruff"), "requires an installed real Ruff")
    def test_real_ruff_keeps_findings_and_recovers_after_failed_audit(self):
        self.failure_tool("ruff", uv=True)
        failed, summary = self.scan("ruff")
        self.assert_partial(failed, summary, "ruff")
        # Use a separate PATH without uv, so the next pass runs genuine Ruff.
        direct = self.root / "direct"
        direct.mkdir()
        (direct / "python3").symlink_to(sys.executable)
        if real_bash := shutil.which("bash"):
            (direct / "bash").symlink_to(real_bash)
        (direct / "ruff").symlink_to(shutil.which("ruff"))
        proc, summary = self.scan("ruff", PATH=f"{direct}:{self.sysbin}")
        self.assertIn(proc.returncode, (0, 1), proc.stdout + proc.stderr)
        self.assertEqual(summary["status"], "ok", summary)
        self.assertNotIn("module_error", summary)
        self.assertGreater(summary["extras"]["profile"]["cache_hits"], 0)
        self.assertIn("Ruff F401", proc.stdout)
        self.assertIn("py.ruff.F401", {row["rule"] for row in summary["findings"]})
        self.assertGreater(summary["warning"], 0)
        self.assertIn("Ruff scan completed", proc.stdout)
        self.assertNotIn("analysis incomplete", proc.stderr)

    def test_retention_skips_inapplicable_dependency_audits_without_launching_tools(self):
        self.source.write_text("answer = 42\n")
        self.audit_tool([], uv=True)
        scratch = self.root / "retained"
        scratch.mkdir()
        for scope in ("no-manifest", "empty-runtime", "selected-file"):
            with self.subTest(scope=scope):
                if scope == "empty-runtime":
                    (self.project / "pyproject.toml").write_text('[project]\ndependencies = []\n')
                elif scope == "selected-file":
                    # A manifest next to the selected file must not widen a
                    # targeted scan into a project dependency audit.
                    (self.project / "pyproject.toml").write_text(
                        '[project]\ndependencies = ["example-package==1.0"]\n')
                    self.project = self.source
                proc, summary = self.scan("pip-audit", format="json", UBS_KEEP_TEMP="1", TMPDIR=str(scratch))
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(summary["status"], "ok", summary)
                self.assertFalse(self.calls.exists(), "a skipped audit launched an external tool")
                outcome = summary["extras"]["external_tools"][0]
                self.assertEqual(outcome["status"], "skipped", outcome)
                self.assertFalse(summary.get("analysis_errors"))
                self.assertNotIn("cannot retain", proc.stderr)

    def test_retention_refuses_required_dependency_audit_before_launch(self):
        self.source.write_text("answer = 42\n")
        self.audit_tool([audit_dependency()], code=1, uv=True)
        scratch = self.root / "retained"
        scratch.mkdir()
        for manifest in ("pyproject.toml", "requirements.txt"):
            with self.subTest(manifest=manifest):
                (self.project / manifest).write_text(
                    '[project]\ndependencies = ["example-package==1.0"]\n'
                    if manifest == "pyproject.toml" else "example-package==1.0\n")
                proc, summary = self.scan("pip-audit", format="json", UBS_KEEP_TEMP="1", TMPDIR=str(scratch))
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertEqual(summary["status"], "partial", summary)
                self.assertEqual(summary["module_error"], "ANALYZER_ERROR", summary)
                self.assertFalse(self.calls.exists(), "retention mode launched an external tool")
                self.assertEqual(summary["extras"]["external_tools"][0]["status"], "partial")
                self.assertTrue(any("cannot retain external analyzer scratch" in row["message"]
                                    for row in summary["analysis_errors"]))
                self.assertIn("UBS_KEEP_TEMP=1", proc.stderr)


class ElixirOptionalAnalyzers(unittest.TestCase):
    """Real core/module scans with deterministic external CLI report fixtures."""
    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="elixir-optional-", dir=artifacts))
        self.project = self.work / "project"
        (self.project / "lib").mkdir(parents=True)
        (self.project / "mix.exs").write_text("# Fixture Mix project with :phoenix\n")
        self.source = self.project / "lib/sample.ex"
        self.source.write_text('defmodule Sample do\n  def run do\n    File.write("output", "value")\n    :ok\n  end\nend\n')
        self.files = self.work / "files"
        self.files.write_bytes(os.fsencode(self.source) + b"\0")
        self.config, self.calls = self.work / "tools.json", self.work / "calls.jsonl"
        self.bin = self.work / "bin"
        self.bin.mkdir()
        self.mix_script = '''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["UBS_ELIXIR_TEST_CALLS"], "a") as log:
    log.write(json.dumps([Path(sys.argv[0]).name, *args]) + "\\n")
spec = json.loads(Path(os.environ["UBS_ELIXIR_TEST_CONFIG"]).read_text())
help_call = args[:1] == ["help"]
task = args[1] if help_call else "deps.audit" if Path(sys.argv[0]).name == "mix_audit" else args[0]
config = spec.get(task, {})
if help_call:
    if "help_exit" in config:
        sys.stderr.write(config.get("help_stderr", "Mix project could not load"))
        raise SystemExit(config["help_exit"])
    if not config or config.get("missing"):
        sys.stderr.write('** (Mix) The task "' + task + '" could not be found\\n')
        raise SystemExit(1)
    raise SystemExit(0)
sys.stdout.write(config.get("stdout", ""))
sys.stdout.flush()
sys.stderr.write(config.get("stderr", ""))
sys.stderr.flush()
time.sleep(config.get("sleep", 0))
raise SystemExit(config.get("exit", 0))
'''
        mix = self.bin / "mix"
        mix.write_text(self.mix_script)
        mix.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ.get("PATH", ""),
                        UBS_ELIXIR_TEST_CONFIG=str(self.config), UBS_ELIXIR_TEST_CALLS=str(self.calls),
                        UBS_CACHE_DIR=str(self.work / "cache"), UBS_NO_CACHE="0",
                        UBS_TEST_FORCE_NO_AST_GREP="1", UBS_KEEP_TEMP="0", NO_COLOR="1",
                        PYTHONDONTWRITEBYTECODE="1")
        self.runs = 0

    @staticmethod
    def credo(**changes):
        row = {"check": "Credo.Check.Readability.ModuleDoc", "filename": "lib/sample.ex",
               "line_no": 1, "column": 1, "message": "Module documentation is missing"}
        row.update(changes)
        return row

    def module(self, spec, tools="credo", fmt="json", extra=(), env=None):
        self.config.write_text(json.dumps(spec))
        self.runs += 1
        summary = self.work / f"summary-{self.runs}.json"
        records = self.work / f"findings-{self.runs}.jsonl"
        proc = subprocess.run([
            "bash", str(ROOT / "modules/ubs-elixir.sh"), f"--format={fmt}",
            f"--summary-json={summary}", f"--report-json={records}",
            f"--files-from={self.files}", "--only=2,16", f"--ex-tools={tools}",
            *extra, str(self.project),
        ], text=True, capture_output=True, env={**self.env, **(env or {})}, timeout=30)
        self.assertTrue(summary.is_file(), proc.stdout + proc.stderr)
        doc = json.loads(summary.read_text())
        rows = [json.loads(line) for line in records.read_text().splitlines()]
        self.assertEqual(doc["findings"], rows)
        for severity in ("critical", "warning", "info"):
            self.assertEqual(doc[severity], sum(row["severity"] == severity for row in rows), doc)
        return proc, doc

    def parse(self, tool, report):
        sink, errors = io.StringIO(), []
        findings = external_tools.ElixirFindings([self.source], self.project, sink)
        raw = report if isinstance(report, bytes) else json.dumps(report).encode()
        count = findings.json_report(tool, io.BytesIO(raw), errors)
        return count, [json.loads(line) for line in sink.getvalue().splitlines()], errors

    def assert_native_finding(self, doc):
        self.assertTrue(any(row["rule"] == "ex.error.unhandled-file-result" for row in doc["findings"]), doc)

    def test_every_executed_tool_failure_is_partial_and_keeps_core_findings(self):
        for tool in ("dialyzer", "credo", "sobelow", "doctor", "inch", "mix_audit"):
            with self.subTest(tool=tool):
                task = "deps.audit" if tool == "mix_audit" else tool
                proc, doc = self.module({task: {"exit": 70, "stderr": "analyzer runtime unavailable"}}, tool)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], "partial")
                self.assertEqual(doc["module_error"], "ANALYZER_ERROR")
                self.assertEqual(doc["extras"]["external_tools"][0]["status"], "partial")
                self.assertIn(tool, doc["message"])
                self.assert_native_finding(doc)

    def test_valid_native_reports_and_finding_exits_reach_all_canonical_counts(self):
        sobelow = {"findings": {"high_confidence": [
            {"type": "Config.CSP: Missing policy", "file": "lib/sample.ex", "line": 1}],
            "medium_confidence": [], "low_confidence": []}, "total_findings": 1}
        audit = {"pass": False, "vulnerabilities": [{
            "dependency": {"package": "sample_dependency", "version": "1.0"},
            "advisory": {"id": "TEST-ADVISORY", "title": "Upgrade required"}}]}
        inch = {"results": [{"name": f"Sample.function_{n}", "grade": "U", "location": "lib/sample.ex:1"}
                            for n in range(6)]}
        spec = {"dialyzer": {"exit": 2, "stdout": "lib/sample.ex:3:1:no_return Function has no local return\ndone (warnings were emitted)\n"},
                "credo": {"exit": 124, "stdout": json.dumps({"issues": [self.credo()]})},
                "sobelow": {"exit": 1, "stdout": json.dumps(sobelow)},
                "doctor": {"exit": 1, "stdout": "Summary:\nPassed Modules: 0\nFailed Modules: 1\nDoctor validation has failed!\n"},
                "inch": {"exit": 0, "stdout": "==> sample\nCompiling 1 file (.ex)\nGenerated sample app\n" + json.dumps(inch)},
                "deps.audit": {"exit": 1, "stdout": json.dumps(audit)}}
        proc, doc = self.module(spec, "dialyzer,credo,sobelow,doctor,inch,mix_audit")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(doc["status"], "ok", doc)
        self.assertTrue(all(row["status"] == "ok" for row in doc["extras"]["external_tools"]), doc)
        self.assert_native_finding(doc)
        expected = {"dialyzer": 1, "credo": 1, "sobelow": 1, "doctor": 1, "inch": 6, "mix_audit": 1}
        for tool, count in expected.items():
            rows = [row for row in doc["findings"] if row.get("extras", {}).get("tool") == tool]
            self.assertEqual(len(rows), count, (tool, doc))

    def test_partial_reports_preserve_findings_in_text_json_and_sarif(self):
        spec = {"credo": {"exit": 16, "stdout": json.dumps({"issues": [self.credo()]})},
                "dialyzer": {"exit": 70, "stderr": "unable to read PLT"}}
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                proc, doc = self.module(spec, "credo,dialyzer", fmt)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assert_native_finding(doc)
                self.assertTrue(any(row["rule"].startswith("ex.credo.") for row in doc["findings"]))
                if fmt == "text":
                    self.assertIn("Partial: [ANALYZER_ERROR]", proc.stdout)
                    self.assertIn("Optional analyzer dialyzer: partial", proc.stdout)
                elif fmt == "json":
                    self.assertEqual(json.loads(proc.stdout)["findings"], doc["findings"])
                else:
                    run = json.loads(proc.stdout)["runs"][0]
                    self.assertFalse(run["invocations"][0]["executionSuccessful"])
                    self.assertTrue(any(row["ruleId"].startswith("ex.credo.") for row in run["results"]))
                    self.assertTrue(any(row["ruleId"] == "ex.error.unhandled-file-result" for row in run["results"]))

    def test_real_deadline_retains_output_and_is_not_credo_finding_exit_124(self):
        report = json.dumps({"issues": [self.credo()]})
        proc, doc = self.module({"credo": {"stdout": report, "sleep": 3}}, env={"EX_TIMEOUT": "0.2"})
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("timed out", proc.stderr)
        self.assertTrue(any(row["rule"].startswith("ex.credo.") for row in doc["findings"]))

    def test_missing_tasks_are_optional_but_broken_mix_help_is_partial(self):
        proc, doc = self.module({})
        self.assertEqual(doc["status"], "ok", proc.stderr)
        self.assertEqual(doc["extras"]["external_tools"][0]["status"], "skipped")
        proc, doc = self.module({"credo": {"help_exit": 1, "help_stderr": "cannot load Mix project"}})
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("availability check exited 1", proc.stderr)
        self.assertEqual(doc["extras"]["external_tools"][0]["status"], "partial")
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertTrue(all(call[1] == "help" for call in calls))

    def test_disabled_or_skipped_tools_do_not_launch(self):
        for extra in (("--no-mix",), ("--skip=16",)):
            proc, doc = self.module({"credo": {"exit": 70}}, extra=extra)
            self.assertEqual(doc["status"], "ok", proc.stderr)
            self.assertEqual(doc["extras"]["external_tools"], [])
            self.assertFalse(self.calls.exists())

    def test_tools_refresh_on_native_cache_hits_and_recover_after_failure(self):
        proc, first = self.module({"credo": {"stdout": json.dumps({"issues": [self.credo()]})}})
        self.assertEqual(first["status"], "ok", proc.stderr)
        proc, failed = self.module({"credo": {"exit": 70}})
        self.assertEqual(proc.returncode, 2)
        self.assertGreater(failed["extras"]["profile"]["cache_hits"], 0)
        self.assert_native_finding(failed)
        proc, recovered = self.module({"credo": {"stdout": '{"issues": []}'}})
        self.assertEqual(recovered["status"], "ok", proc.stderr)
        self.assertGreater(recovered["extras"]["profile"]["cache_hits"], 0)
        self.assertFalse(any(row["rule"].startswith("ex.credo.") for row in recovered["findings"]))

    def test_malformed_rows_and_truncated_reports_keep_valid_diagnostics(self):
        valid = self.credo()
        count, rows, errors = self.parse("credo", {"issues": [None, valid, {"filename": "broken"}, valid]})
        self.assertEqual((count, len(rows)), (2, 2))
        self.assertTrue(errors)
        count, rows, errors = self.parse("credo", ('{"issues": [' + json.dumps(valid) + ',').encode())
        self.assertEqual((count, len(rows)), (1, 1))
        self.assertTrue(any("incomplete report" in message for message in errors))

    def test_selection_suppression_and_unknown_locations_preserve_exit_evidence(self):
        self.source.write_text("# ubs:ignore[ex.credo.Credo.Check.Readability.ModuleDoc]\ndefmodule Sample do\nend\n")
        count, rows, errors = self.parse("credo", {"issues": [
            self.credo(line_no=2), self.credo(filename="lib/excluded.ex"),
            self.credo(check="Credo.Check.Design.TagTODO", line_no=None, column=None)]})
        self.assertEqual(count, 3)
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual((rows[0]["line"], rows[0]["col"]), (1, 1))
        self.assertFalse(errors)

    def test_compact_json_is_streamed_without_a_total_report_size_limit(self):
        report = {"issues": [self.credo(message=f"Documentation issue {n}") for n in range(40)]}
        with patch.object(external_tools, "OUTPUT_RECORD_LIMIT", 512):
            count, rows, errors = self.parse("credo", report)
        self.assertEqual((count, len(rows)), (40, 40))
        self.assertFalse(errors, errors)

    def test_text_output_errors_keep_later_valid_diagnostics(self):
        for invalid in (b"\xff\n", b"x" * 300 + b"\n"):
            for tool, report in (("dialyzer", b"lib/sample.ex:3:1:no_return Function has no local return\ndone (warnings were emitted)\n"),
                                 ("doctor", b"Failed Modules: 1\nDoctor validation has failed!\n")):
                with self.subTest(tool=tool, invalid=invalid[:10]):
                    sink, errors = io.StringIO(), []
                    findings = external_tools.ElixirFindings([self.source], self.project, sink)
                    with patch.object(external_tools, "OUTPUT_RECORD_LIMIT", 256):
                        count = findings.text_report(tool, io.BytesIO(invalid + report), errors)
                    self.assertEqual(count, 1)
                    self.assertEqual(len(sink.getvalue().splitlines()), 1)
                    self.assertTrue(errors)

    def test_valid_empty_reports_are_complete_for_every_tool(self):
        groups = {"high_confidence": [], "medium_confidence": [], "low_confidence": []}
        spec = {"dialyzer": {"stdout": "done (passed successfully)\n"},
                "credo": {"stdout": '{"issues": []}'},
                "sobelow": {"stdout": json.dumps({"findings": groups, "total_findings": 0})},
                "doctor": {"stdout": "Failed Modules: 0\nDoctor validation has passed!\n"},
                "inch": {"stdout": '{"results": []}'},
                "deps.audit": {"stdout": '{"pass": true, "vulnerabilities": []}'}}
        proc, doc = self.module(spec, "dialyzer,credo,sobelow,doctor,inch,mix_audit")
        self.assertEqual(doc["status"], "ok", proc.stderr)
        self.assertTrue(all(row["status"] == "ok" for row in doc["extras"]["external_tools"]))
        self.assertFalse(any(row.get("extras", {}).get("tool") for row in doc["findings"]))

    def test_no_report_or_empty_finding_exit_never_means_clean(self):
        for report, code in (("", 0), ("{}", 0), ('{"issues": []}', 16),
                             ('{"issues": []}', 128), ('{"issues": []} trailing', 0)):
            with self.subTest(report=report, code=code):
                proc, doc = self.module({"credo": {"stdout": report, "exit": code}})
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], "partial")
                self.assert_native_finding(doc)

    def test_standalone_audit_fallback_preserves_dependency_finding(self):
        audit = self.bin / "mix_audit"
        audit.write_text(self.mix_script)
        audit.chmod(0o755)
        report = {"pass": False, "vulnerabilities": [{
            "dependency": {"package": "sample", "version": "1.0"},
            "advisory": {"id": "TEST-ADVISORY", "title": "Upgrade required"}}]}
        proc, doc = self.module({"deps.audit": {"missing": True, "exit": 1, "stdout": json.dumps(report)}}, "mix_audit")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(doc["status"], "ok")
        row = next(row for row in doc["findings"] if row["rule"].startswith("ex.mix_audit."))
        self.assertEqual(row["extras"]["scope"], "project")
        self.assertEqual(Path(row["path"]).name, "mix.lock")

    def test_retention_policy_refuses_external_scratch_before_launch(self):
        proc, doc = self.module({"credo": {"stdout": '{"issues": []}'}}, env={"UBS_KEEP_TEMP": "1"})
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("cannot retain external Mix analyzer scratch", proc.stderr)
        self.assertFalse(self.calls.exists())
        self.assert_native_finding(doc)


class DotnetPackageResults(unittest.TestCase):
    """Native NuGet JSON fixtures; only external process execution is replaced."""

    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="dotnet-results-", dir=artifacts))
        self.source = self.root / "Program.cs"
        self.source.write_text("class Program { static void Main() {} }\n", encoding="utf-8")
        self.project = self.make_project("App.csproj")

    def make_project(self, relative):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            '<TargetFramework>net8.0</TargetFramework>'
            '</PropertyGroup></Project>\n', encoding="utf-8")
        return path.resolve()

    @staticmethod
    def package(package="Fixture.Direct", severity="High", advisory="advisory-a"):
        return {
            "id": package, "requestedVersion": "1.0.0", "resolvedVersion": "1.0.0",
            "vulnerabilities": [{
                "severity": severity, "advisoryurl": "https://example.invalid/" + advisory,
            }],
        }

    def project_report(self, path=None, *, framework="net8.0", direct=None, transitive=None):
        frame = {"framework": framework}
        if direct is not None:
            frame["topLevelPackages"] = direct
        if transitive is not None:
            frame["transitivePackages"] = transitive
        return {"path": str(path or self.project), "frameworks": [frame]}

    @staticmethod
    def report(projects, **extra):
        return {
            "version": 1, "parameters": "--vulnerable --include-transitive",
            "sources": ["https://example.invalid/v3/index.json"], "projects": projects, **extra,
        }

    def parse(self, document, *, projects=None):
        sink, errors = io.StringIO(), []
        raw = document if isinstance(document, (str, bytes)) else json.dumps(document)
        data = raw if isinstance(raw, bytes) else raw.encode("utf-8")
        counts = external_tools.parse_dotnet_package_report(
            io.BytesIO(data), [self.project] if projects is None else projects,
            self.root, sink, errors)
        return counts, [json.loads(line) for line in sink.getvalue().splitlines()], errors

    def scan(self, document, *, sdk="9.0.300", code=0, probe_code=0, installed=True,
             project_dir=None, target="", timeout=30.0):
        calls, sink, errors = [], io.StringIO(), []
        payload = document if isinstance(document, str) else json.dumps(document)

        @contextmanager
        def command(tool, argv, root, remaining, problems, **kwargs):
            args = list(argv)
            calls.append((tool, args, Path(root), remaining, kwargs))
            is_version = args[1:] == ["--version"]
            returncode = probe_code if is_version else code
            output = sdk + "\n" if is_version else payload
            yield external_tools.ToolStreamOutput(
                returncode, io.BytesIO(output.encode("utf-8")),
                "" if returncode == 0 else "fixture command failed")

        with patch.object(external_tools.shutil, "which",
                          return_value="/fixture/dotnet" if installed else None), \
                patch.object(external_tools, "run_command_stream", command), \
                patch.dict(os.environ, {"UBS_KEEP_TEMP": "0"}):
            outcomes = external_tools.scan_dotnet_packages(
                [self.source], sink, str(project_dir or self.root), target, timeout, errors)
        records = [json.loads(line) for line in sink.getvalue().splitlines()]
        return records, errors, outcomes, calls

    def normalized_scan(self, name, document, *, projects=None, baseline=""):
        """Exercise the canonical ledger and new-only filter at manifest line one."""
        run = self.root / name
        run.mkdir()
        _counts, records, errors = self.parse(document, projects=projects)
        self.assertFalse(errors, errors)
        (run / "csharp.findings.json").write_text(
            "".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
        severities = {
            severity: sum(row["severity"] == severity for row in records)
            for severity in ("critical", "warning", "info")
        }
        report = run / "combined.json"
        report.write_text(json.dumps({
            "status": "ok", "totals": severities,
            "scanners": [{"language": "csharp", "status": "ok", **severities}],
        }), encoding="utf-8")
        with patch.dict(os.environ, {"UBS_KEEP_TEMP": "1"}):
            findings_merge.merge(run, report, project_dir=self.root,
                                 baseline_path=baseline, new_only=bool(baseline))
        return report, json.loads(report.read_text(encoding="utf-8"))

    def test_native_clean_shapes_are_complete(self):
        for project in ({"path": str(self.project)}, self.project_report(),
                        self.project_report(direct=[], transitive=[])):
            with self.subTest(project=project):
                counts, records, errors = self.parse(self.report([project]))
                self.assertEqual((records, errors), ([], []))
                self.assertEqual(counts["projects"], 1)
                self.assertEqual(counts["vulnerabilities"], 0)

    def test_package_advisory_framework_and_project_identities_survive_sarif(self):
        second = self.make_project("Library/Library.csproj")
        direct = self.package()
        direct["vulnerabilities"].append({
            "severity": "Critical", "advisoryurl": "https://example.invalid/advisory-b"})
        transitive = self.package("Fixture.Transitive", "Moderate")
        transitive.pop("requestedVersion")
        first = self.project_report(direct=[direct], transitive=[transitive])
        first["frameworks"].append({
            "framework": "net9.0", "topLevelPackages": [self.package(severity="Low")]})
        document = self.report([
            first, self.project_report(second, direct=[self.package()])])
        _counts, records, errors = self.parse(document, projects=[self.project, second])
        self.assertFalse(errors, errors)
        self.assertEqual(len(records), 5)
        self.assertEqual(sorted(row["severity"] for row in records),
                         ["critical", "critical", "critical", "warning", "warning"])
        self.assertEqual({row["category_id"] for row in records}, {"csharp.dependencies"})
        self.assertEqual({(row["line"], row["col"]) for row in records}, {(1, 1)})
        identities = {(row["path"], row["rule"]) for row in records}
        self.assertEqual(len(identities), 5)
        self.assertTrue(all(row["rule"].startswith("csharp.nuget.vulnerable-package.")
                            for row in records))
        metadata = [row["extras"] for row in records]
        self.assertEqual({item["tool"] for item in metadata}, {"dotnet list package"})
        self.assertEqual({item["scope"] for item in metadata}, {"project"})
        self.assertEqual({item["framework"] for item in metadata}, {"net8.0", "net9.0"})
        self.assertEqual({item["dependency_type"] for item in metadata}, {"direct", "transitive"})
        self.assertEqual({item["advisory_severity"] for item in metadata},
                         {"low", "moderate", "high", "critical"})
        self.assertEqual({item["version"] for item in metadata}, {"1.0.0"})
        _counts, repeated, errors = self.parse(document, projects=[self.project, second])
        self.assertFalse(errors, errors)
        self.assertEqual(identities, {(row["path"], row["rule"]) for row in repeated})
        sarif = findings_merge.to_sarif({
            "tool": "ubs-csharp", "language": "csharp", "version": "test", "files": 2,
            "status": "ok", "critical": 3, "warning": 2, "info": 0, "findings": records,
        })
        self.assertEqual(sum(len(run["results"]) for run in sarif["runs"]), 5)

    def test_duplicate_advisory_does_not_duplicate_finding(self):
        package = self.package()
        package["vulnerabilities"].append(dict(package["vulnerabilities"][0]))
        counts, records, errors = self.parse(self.report([
            self.project_report(direct=[package])]))
        self.assertFalse(errors, errors)
        self.assertEqual((len(records), counts["vulnerabilities"]), (1, 1))

    def test_resolved_version_changes_identity(self):
        old, new = self.package(), self.package()
        new["resolvedVersion"] = "1.0.1"
        _counts, before, before_errors = self.parse(self.report([
            self.project_report(direct=[old])]))
        _counts, after, after_errors = self.parse(self.report([
            self.project_report(direct=[new])]))
        self.assertEqual((before_errors, after_errors), ([], []))
        self.assertEqual((len(before), len(after)), (1, 1))
        self.assertNotEqual(before[0]["rule"], after[0]["rule"])

    def test_baseline_cannot_hide_new_package_advisory_framework_or_project(self):
        baseline, previous = self.normalized_scan(
            "baseline", self.report([self.project_report(direct=[self.package()])]))
        second = self.make_project("Library/Library.csproj")
        direct = self.package()
        direct["vulnerabilities"].append({
            "severity": "High", "advisoryurl": "https://example.invalid/advisory-b"})
        project = self.project_report(direct=[direct, self.package("Fixture.Other")])
        project["frameworks"].append({
            "framework": "net9.0", "topLevelPackages": [self.package()]})
        current = self.report([
            project, self.project_report(second, direct=[self.package()])])
        _path, all_findings = self.normalized_scan(
            "all", current, projects=[self.project, second])
        self.assertEqual(len(all_findings["findings"]), 5)
        self.assertEqual(len({row["fingerprint"] for row in all_findings["findings"]}), 5)
        _path, filtered = self.normalized_scan(
            "new-only", current, projects=[self.project, second], baseline=baseline)
        self.assertEqual(filtered["totals"]["critical"], 4)
        self.assertEqual(len(filtered["findings"]), 4)
        self.assertNotIn(previous["findings"][0]["fingerprint"],
                         {row["fingerprint"] for row in filtered["findings"]})

    def test_relative_project_path_uses_analysis_root(self):
        _counts, records, errors = self.parse(self.report([
            self.project_report("App.csproj", direct=[self.package()])]))
        self.assertFalse(errors, errors)
        self.assertEqual(len(records), 1)
        path = Path(records[0]["path"])
        actual = path if path.is_absolute() else self.root / path
        self.assertEqual(actual.resolve(), self.project)

    def test_foreign_and_missing_projects_cannot_satisfy_expected_coverage(self):
        foreign = self.make_project("Other/Other.csproj")
        _counts, records, errors = self.parse(self.report([
            self.project_report(foreign, direct=[self.package()])]))
        self.assertFalse(records)
        self.assertTrue(errors)
        _counts, records, errors = self.parse(
            self.report([self.project_report(direct=[self.package()])]),
            projects=[self.project, foreign])
        self.assertEqual(len(records), 1)
        self.assertTrue(errors)

    def test_empty_project_array_is_not_clean_coverage(self):
        _counts, records, errors = self.parse(self.report([]))
        self.assertFalse(records)
        self.assertTrue(errors)

    def test_native_errors_and_audit_warnings_keep_valid_findings(self):
        for problem in (
            {"level": "error", "project": str(self.project), "text": "Assets unavailable"},
            {"level": "warning", "text": "NU1900: Error getting package vulnerability data"},
            {"level": "warning", "text": "NU1905: Audit source provides no vulnerability data"},
        ):
            with self.subTest(problem=problem):
                _counts, records, errors = self.parse(self.report(
                    [self.project_report(direct=[self.package()])], problems=[problem]))
                self.assertEqual(len(records), 1)
                self.assertTrue(errors)

    def test_native_auto_reference_legend_is_not_a_failed_audit(self):
        _counts, records, errors = self.parse(self.report(
            [{"path": str(self.project)}],
            problems=[{"level": "warning", "text": "(A) : Auto-referenced package."}]))
        self.assertEqual((records, errors), ([], []))

    def test_malformed_package_keeps_valid_neighbors(self):
        bad = self.package("Fixture.Invalid")
        bad["vulnerabilities"] = "invalid"
        _counts, records, errors = self.parse(self.report([self.project_report(direct=[
            self.package("Fixture.First"), bad, self.package("Fixture.Last"),
        ])]))
        self.assertEqual(len(records), 2)
        self.assertEqual({row["extras"]["package"] for row in records},
                         {"Fixture.First", "Fixture.Last"})
        self.assertTrue(errors)

    def test_truncated_document_preserves_a_completed_project(self):
        first = json.dumps(self.project_report(direct=[self.package()]))
        raw = ('{"version":1,"parameters":"--vulnerable --include-transitive",'
               '"projects":[' + first + ',{"path":')
        _counts, records, errors = self.parse(raw)
        self.assertEqual(len(records), 1)
        self.assertTrue(errors)

    def test_truncated_package_array_keeps_completed_advisory(self):
        raw = ('{"version":1,"parameters":"--vulnerable --include-transitive",'
               '"projects":[{"path":' + json.dumps(str(self.project)) +
               ',"frameworks":[{"framework":"net8.0","topLevelPackages":[' +
               json.dumps(self.package()) + ',{"id":"Incomplete"')
        _counts, records, errors = self.parse(raw)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["extras"]["package"], "Fixture.Direct")
        self.assertTrue(errors)

    def test_arrays_before_identity_fields_retain_the_correct_context(self):
        # JSON object ordering is not part of the SDK schema. Delay every
        # enclosing identity until after the array that needs it.
        package = {
            "vulnerabilities": self.package()["vulnerabilities"],
            "resolvedVersion": "1.0.0", "id": "Fixture.Reordered",
        }
        frame = {"topLevelPackages": [package], "framework": "net9.0"}
        project = {"frameworks": [frame], "path": str(self.project)}
        document = {
            "projects": [project], "parameters": "--include-transitive --vulnerable",
            "version": 1,
        }
        _counts, records, errors = self.parse(document)
        self.assertFalse(errors, errors)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["path"], str(self.project))
        self.assertEqual(records[0]["extras"]["package"], "Fixture.Reordered")
        self.assertEqual(records[0]["extras"]["framework"], "net9.0")

    def test_invalid_document_and_problem_types_cannot_report_clean(self):
        clean = [{"path": str(self.project)}]
        for document in (
            "", "null", self.report(clean, version=True), self.report(clean, version=2),
            self.report({}), self.report(clean, problems={}),
            self.report(clean, problems=[{"level": "error"}]),
        ):
            with self.subTest(document=document):
                _counts, records, errors = self.parse(document)
                self.assertFalse(records)
                self.assertTrue(errors)

    def test_invalid_advisory_severity_keeps_valid_sibling(self):
        package = self.package()
        package["vulnerabilities"].insert(
            0, {"severity": "unknown", "advisoryurl": "https://example.invalid/invalid"})
        _counts, records, errors = self.parse(self.report([
            self.project_report(direct=[package])]))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["extras"]["advisory_severity"], "high")
        self.assertTrue(errors)

    def test_sdk_matrix_pins_json_schema_and_disables_implicit_restore(self):
        document = self.report([{"path": str(self.project)}])
        for sdk in ("7.0.200", "8.0.100", "9.0.300", "10.0.100"):
            with self.subTest(sdk=sdk):
                records, errors, outcomes, calls = self.scan(document, sdk=sdk)
                self.assertEqual((records, errors), ([], []))
                self.assertEqual(len(outcomes), 1)
                self.assertEqual((outcomes[0]["status"], outcomes[0]["scope"]), ("ok", "project"))
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[0][1][1:], ["--version"])
                args = calls[1][1]
                self.assertEqual(args[args.index("--format") + 1], "json")
                self.assertEqual(args[args.index("--output-version") + 1], "1")
                self.assertIn("--vulnerable", args)
                self.assertIn("--include-transitive", args)
                self.assertNotIn("--interactive", args)
                self.assertNotIn("restore", args)
                self.assertNotIn("build", args)
                self.assertEqual(calls[0][2], calls[1][2])
                self.assertEqual(calls[0][2].resolve(), self.root.resolve())
                self.assertLessEqual(calls[1][3], calls[0][3])
                if sdk.startswith("10."):
                    self.assertEqual(args[1:3], ["package", "list"])
                    self.assertIn("--no-restore", args)
                    self.assertEqual(args[args.index("--project") + 1], str(self.project))
                else:
                    self.assertEqual(args[1], "list")
                    self.assertIn("package", args)
                    self.assertIn(str(self.project), args)
                    self.assertNotIn("--no-restore", args)

    def test_unsupported_sdk_never_attempts_a_json_package_scan(self):
        records, errors, outcomes, calls = self.scan(
            self.report([{"path": str(self.project)}]), sdk="7.0.100")
        self.assertFalse(records)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1][1:], ["--version"])
        self.assertNotEqual(outcomes[0]["status"], "ok")
        self.assertTrue(outcomes[0].get("reason") or errors)

    def test_missing_sdk_is_optional_before_discovery_or_target_validation(self):
        self.make_project("Another.csproj")
        for target in ("", str(self.root / "missing.csproj")):
            with self.subTest(target=target):
                records, errors, outcomes, calls = self.scan(
                    self.report([]), installed=False, target=target)
                self.assertEqual((records, errors, calls), ([], [], []))
                self.assertEqual(outcomes[0]["status"], "skipped")

    def test_single_source_file_does_not_implicitly_audit_its_parent(self):
        records, errors, outcomes, calls = self.scan(
            self.report([{"path": str(self.project)}]), project_dir=self.source)
        self.assertEqual((records, errors, calls), ([], [], []))
        self.assertEqual(outcomes[0]["status"], "skipped")

    def test_explicit_project_target_with_spaces_is_one_selected_argument(self):
        selected = self.make_project("Nested Folder/Chosen Project.csproj")
        records, errors, outcomes, calls = self.scan(
            self.report([{"path": str(selected)}]), target=str(selected), sdk="10.0.100")
        self.assertEqual((records, errors), ([], []))
        self.assertEqual(outcomes[0]["status"], "ok")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1].count(str(selected)), 1)
        self.assertNotIn(str(self.project), calls[1][1])

    def test_ambiguous_project_root_never_selects_an_arbitrary_project(self):
        self.make_project("Other.csproj")
        records, errors, outcomes, calls = self.scan(
            self.report([{"path": str(self.project)}]))
        self.assertFalse(records)
        self.assertTrue(errors)
        self.assertEqual(outcomes[0]["status"], "partial")
        self.assertFalse([call for call in calls if call[1][1:] != ["--version"]])

    def make_solution(self, *relative_projects):
        solution = self.root / "Workspace.sln"
        lines = ["Microsoft Visual Studio Solution File, Format Version 12.00"]
        for index, relative in enumerate(relative_projects, start=1):
            lines += [
                'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = '
                f'"Project{index}", "{relative}", "{{00000000-0000-0000-0000-{index:012X}}}"',
                "EndProject",
            ]
        solution.write_text("\n".join([*lines, "Global", "EndGlobal", ""]), encoding="utf-8")
        return solution

    def test_root_solution_selects_its_exact_project_membership(self):
        second = self.make_project("Library/Library.csproj")
        solution = self.make_solution("App.csproj", "Library\\Library.csproj")
        records, errors, outcomes, calls = self.scan(self.report([
            {"path": str(self.project)}, {"path": str(second)}]))
        self.assertEqual((records, errors), ([], []))
        self.assertEqual(outcomes[0]["status"], "ok")
        self.assertEqual(len(calls), 2)
        self.assertIn(str(solution), calls[1][1])
        self.assertNotIn(str(self.project), calls[1][1])

    def test_missing_solution_member_and_unsupported_target_are_incomplete(self):
        solution = self.make_solution("App.csproj", "Missing/Missing.csproj")
        unsupported = self.root / "Workspace.slnx"
        unsupported.write_text('<Solution><Project Path="App.csproj" /></Solution>\n')
        for target in (solution, unsupported):
            with self.subTest(target=target):
                records, errors, outcomes, calls = self.scan(
                    self.report([{"path": str(self.project)}]), target=str(target))
                self.assertFalse(records)
                self.assertTrue(errors)
                self.assertEqual(outcomes[0]["status"], "partial")
                self.assertFalse([call for call in calls if call[1][1:] != ["--version"]])

    def test_nonzero_package_exit_keeps_findings_but_is_partial(self):
        records, errors, outcomes, calls = self.scan(
            self.report([self.project_report(direct=[self.package()])]), code=1)
        self.assertEqual(len(records), 1)
        self.assertTrue(errors)
        self.assertEqual(outcomes[0]["status"], "partial")
        self.assertEqual(len(calls), 2)

    def test_success_exit_with_native_error_document_is_partial(self):
        records, errors, outcomes, _calls = self.scan(self.report(
            [self.project_report(direct=[self.package()])],
            problems=[{"level": "error", "text": "Assets unavailable"}]))
        self.assertEqual(len(records), 1)
        self.assertTrue(errors)
        self.assertEqual(outcomes[0]["status"], "partial")

    def test_failed_or_malformed_sdk_probe_never_launches_package_scan(self):
        for sdk, code in (("9.0.300", 1), ("not an SDK version", 0)):
            with self.subTest(sdk=sdk, code=code):
                records, errors, outcomes, calls = self.scan(
                    self.report([{"path": str(self.project)}]), sdk=sdk, probe_code=code)
                self.assertFalse(records)
                self.assertTrue(errors)
                self.assertEqual(outcomes[0]["status"], "partial")
                self.assertEqual(len(calls), 1)


@unittest.skipUnless(os.name == "posix", "C# module requires a POSIX shell")
class CsharpNugetIntegration(unittest.TestCase):
    """Real C# entry points and native cache with a deterministic dotnet executable."""

    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="csharp-nuget-", dir=artifacts))
        self.project = self.work / "project"
        self.project.mkdir()
        self.source = self.project / "Program.cs"
        self.source.write_text(
            'class Program {\n  static void Main() { System.Console.WriteLine("fixture"); }\n}\n')
        self.manifest = self.project / "App.csproj"
        self.manifest.write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0'
            '</TargetFramework></PropertyGroup></Project>\n')
        self.files = self.work / "selected-files"
        self.files.write_bytes(os.fsencode(self.source) + b"\0")
        self.bin = self.work / "bin"
        self.bin.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        for tool_name in ("bash", "jq"):
            located = (
                next((p for p in ("/opt/homebrew/bin/bash", "/usr/local/bin/bash", shutil.which("bash"))
                      if p and Path(p).is_file()), None)
                if tool_name == "bash" else shutil.which(tool_name)
            )
            if located:
                (self.bin / tool_name).symlink_to(located)
        self.bash_exe = str(self.bin / "bash") if (self.bin / "bash").exists() else "bash"
        self.config, self.calls = self.work / "dotnet.json", self.work / "calls.jsonl"
        dotnet = self.bin / "dotnet"
        dotnet.write_text(f"#!{sys.executable}\n" + r'''
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["UBS_DOTNET_TEST_CALLS"], "a") as log:
    log.write(json.dumps({"argv": args, "cwd": str(Path.cwd())}) + "\n")
spec = json.loads(Path(os.environ["UBS_DOTNET_TEST_CONFIG"]).read_text())
if args == ["--version"]:
    print(spec.get("sdk", "10.0.100"))
    raise SystemExit(spec.get("probe_exit", 0))
if args[:2] != ["package", "list"]:
    print("unexpected fixture command", file=sys.stderr)
    raise SystemExit(64)
sys.stdout.write(spec["stdout"])
sys.stderr.write(spec.get("stderr", ""))
raise SystemExit(spec.get("exit", 0))
''')
        dotnet.chmod(0o755)
        temporary = self.work / "tmp"
        temporary.mkdir()
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("UBS_", "DOTNET_", "XDG_")) and key != "SOURCE_PROJECT_DIR"
        }
        self.env.update(
            PATH=f"{self.bin}:/usr/bin:/bin", NO_COLOR="1", CI="1",
            PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(temporary),
            UBS_DOTNET_TEST_CONFIG=str(self.config), UBS_DOTNET_TEST_CALLS=str(self.calls),
            UBS_CACHE_DIR=str(self.work / "cache"), UBS_NO_CACHE="0",
            UBS_NO_AUTO_UPDATE="1", UBS_TEST_FORCE_NO_AST_GREP="1", UBS_KEEP_TEMP="0")
        self.runs = 0

    def report(self, packages=(), *, manifest=None, problems=()):
        return DotnetPackageResults.report([{
            "path": str(manifest or self.manifest),
            "frameworks": [{"framework": "net8.0", "topLevelPackages": list(packages)}],
        }], problems=list(problems))

    def module(self, report, *, code=0, fmt="json", extra=(), env=None, meta=False):
        self.config.write_text(json.dumps({
            "stdout": report if isinstance(report, str) else json.dumps(report), "exit": code,
        }))
        self.runs += 1
        artifact = self.work / f"run-{self.runs}-{fmt}"
        summary = artifact.with_suffix(".summary.json")
        records = artifact.with_suffix(".findings.jsonl")
        cache = artifact.with_suffix(".cache.json")
        if meta:
            command = [
                self.bash_exe, str(ROOT / "ubs"), str(self.project), "--only=csharp", "--ci",
                f"--format={fmt}", f"--report-json={summary}",
                f"--module-dir={ROOT / 'modules'}", *extra,
            ]
        else:
            command = [
                self.bash_exe, str(ROOT / "modules/ubs-csharp.sh"), f"--format={fmt}", "--ci",
                f"--summary-json={summary}", f"--report-json={records}",
                f"--files-from={self.files}", "--only=11,14,18", *extra, str(self.project),
            ]
        proc = subprocess.run(
            command, cwd=self.work,
            env={**self.env, "UBS_CACHE_FILE": str(cache), **(env or {})},
            capture_output=True, text=True, timeout=60, check=False)
        artifact.with_suffix(".stdout").write_text(proc.stdout)
        artifact.with_suffix(".stderr").write_text(proc.stderr)
        self.assertTrue(summary.is_file(), proc.stdout + proc.stderr)
        doc = json.loads(summary.read_text())
        if not meta:
            self.assertTrue(records.is_file(), proc.stdout + proc.stderr)
            self.assertEqual(doc["findings"],
                             [json.loads(line) for line in records.read_text().splitlines()])
        counts = doc["totals"] if meta else doc
        for severity in ("critical", "warning", "info"):
            self.assertEqual(counts[severity],
                             sum(row["severity"] == severity for row in doc["findings"]), doc)
        return proc, doc, json.loads(cache.read_text()) if cache.is_file() else {}

    @staticmethod
    def dependency_rows(doc):
        return [row for row in doc["findings"]
                if row.get("rule", row.get("rule_id", "")).startswith(
                    "csharp.nuget.vulnerable-package.")]

    def assert_native_finding(self, doc):
        rows = [row for row in doc["findings"]
                if row.get("rule", row.get("rule_id")) == "cs.pattern.console-write"]
        self.assertEqual(len(rows), 1, doc)
        self.assertEqual(rows[0]["line"], 2)

    def test_clean_findings_and_partial_reports_agree_across_public_formats(self):
        packages = [
            DotnetPackageResults.package(),
            DotnetPackageResults.package("Fixture.Other", "Moderate", "advisory-b"),
        ]
        for findings, code, status, expected_exit in (
            ([], 0, "ok", 0), (packages, 0, "ok", 1), (packages, 70, "partial", 2),
        ):
            for fmt in ("text", "json", "sarif"):
                with self.subTest(count=len(findings), code=code, fmt=fmt):
                    proc, doc, _cache = self.module(self.report(findings), code=code, fmt=fmt)
                    self.assertEqual(proc.returncode, expected_exit, proc.stdout + proc.stderr)
                    self.assertEqual(doc["status"], status, doc)
                    self.assertEqual(len(self.dependency_rows(doc)), len(findings))
                    self.assert_native_finding(doc)
                    outcome, = doc["extras"]["external_tools"]
                    self.assertEqual((outcome["tool"], outcome["status"], outcome["scope"]),
                                     ("dotnet list package", status, "project"))
                    if fmt == "json":
                        self.assertEqual(json.loads(proc.stdout)["findings"], doc["findings"])
                    elif fmt == "sarif":
                        run = json.loads(proc.stdout)["runs"][0]
                        invocations = run.get("invocations", [])
                        if status == "partial":
                            self.assertTrue(invocations)
                            self.assertFalse(invocations[0]["executionSuccessful"])
                        else:
                            self.assertFalse(any(inv.get("executionSuccessful") is False
                                                 for inv in invocations))
                        rows = [row for row in run["results"]
                                if row["ruleId"].startswith("csharp.nuget.vulnerable-package.")]
                        self.assertEqual(len(rows), len(findings))
                    else:
                        self.assertIn("[14] Dependency Hygiene (NuGet)", proc.stdout)
                        self.assertNotIn("dotnet list package skipped", proc.stdout)
                        if findings:
                            self.assertIn("Fixture.Direct", proc.stdout)
                            self.assertIn("Fixture.Other", proc.stdout)
                    if status == "partial":
                        self.assertEqual(doc["module_error"], "ANALYZER_ERROR")

    def test_external_results_refresh_across_native_cache_hits_and_recovery(self):
        original = self.source.read_bytes()
        vulnerable = [DotnetPackageResults.package()]
        for index, (packages, code, status, exit_code) in enumerate((
            ([], 0, "ok", 0), (vulnerable, 0, "ok", 1),
            (vulnerable, 70, "partial", 2), ([], 0, "ok", 0),
        )):
            with self.subTest(index=index):
                proc, doc, cache = self.module(self.report(packages), code=code)
                self.assertEqual(proc.returncode, exit_code, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], status)
                self.assertEqual(len(self.dependency_rows(doc)), len(packages))
                self.assertEqual(doc["extras"]["external_tools"][0]["status"], status)
                self.assert_native_finding(doc)
                self.assertEqual(self.source.read_bytes(), original)
                if index:
                    self.assertGreater(cache["hits"], 0, cache)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(len(calls), 8)
        self.assertEqual(sum(call["argv"] == ["--version"] for call in calls), 4)
        self.assertTrue(all(call["cwd"] == str(self.project) for call in calls))

    def test_disabled_dependency_flags_never_launch_dotnet(self):
        for extra in (("--no-dotnet",), ("--no-deps",), ("--skip=14",), ("--only=11,18",)):
            with self.subTest(extra=extra):
                proc, doc, _cache = self.module(self.report(), extra=extra)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], "ok")
                self.assertEqual(doc.get("extras", {}).get("external_tools", []), [])
                self.assert_native_finding(doc)
                self.assertFalse(self.calls.exists())

    def test_both_explicit_target_forms_preserve_a_path_with_spaces(self):
        chosen = self.project / "Nested Folder/Chosen Project.csproj"
        chosen.parent.mkdir()
        chosen.write_text(self.manifest.read_text())
        for extra in ((f"--dotnet-target={chosen}",), ("--dotnet-target", str(chosen))):
            with self.subTest(extra=extra):
                proc, doc, _cache = self.module(self.report(manifest=chosen), extra=extra)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(doc["extras"]["external_tools"][0]["status"], "ok")
                call = json.loads(self.calls.read_text().splitlines()[-1])
                self.assertEqual(call["argv"].count(str(chosen)), 1)
                self.assertNotIn(str(self.manifest), call["argv"])

    def test_display_project_label_does_not_change_the_audit_root(self):
        display = self.work / "original-checkout"
        display.mkdir()
        (display / "Other.csproj").write_text(self.manifest.read_text())
        self.config.write_text(json.dumps({
            "stdout": json.dumps(self.report([DotnetPackageResults.package()])),
        }))
        sink = self.work / "helper.findings.jsonl"
        status = self.work / "helper.status.json"
        text = self.work / "helper.txt"
        skip = ",".join(str(n) for n in range(1, 25) if n not in (11, 14, 18))
        proc = subprocess.run([
            sys.executable, "-m", "ubs_core.csharp_scan",
            "--files-from", str(self.files), "--sink", str(sink),
            "--status-out", str(status), "--text-out", str(text),
            "--project-dir", str(self.project), "--project", str(display),
            "--skip", skip, "--ci",
        ], cwd=self.work, env={**self.env, "PYTHONPATH": str(ROOT / "modules/helpers")},
            capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn(str(display), text.read_text().splitlines()[0])
        producer = json.loads(status.read_text())
        self.assertEqual(producer["status"], "ok")
        self.assertEqual(producer["external_tools"][0]["status"], "ok")
        doc = {"findings": [json.loads(line) for line in sink.read_text().splitlines()]}
        self.assertEqual(self.dependency_rows(doc)[0]["path"], str(self.manifest))
        self.assert_native_finding(doc)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertTrue(all(call["cwd"] == str(self.project) for call in calls))

    @unittest.skipUnless(shutil.which("jq"), "meta-runner aggregation requires jq")
    def test_meta_runner_preserves_dependency_identity_and_target_in_all_formats(self):
        chosen = self.project / "Nested Folder/Chosen Project.csproj"
        chosen.parent.mkdir()
        chosen.write_text(self.manifest.read_text())
        packages = [
            DotnetPackageResults.package(),
            DotnetPackageResults.package("Fixture.Other", "High", "advisory-b"),
        ]
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                extra = (("--dotnet-target", str(chosen)) if fmt == "json"
                         else (f"--dotnet-target={chosen}",))
                proc, doc, _cache = self.module(
                    self.report(packages, manifest=chosen), fmt=fmt, meta=True, extra=extra)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], "ok", doc)
                rows = self.dependency_rows(doc)
                self.assertEqual(len(rows), 2)
                self.assertEqual(len({row["fingerprint"] for row in rows}), 2)
                scanner = next(row for row in doc["scanners"] if row["language"] == "csharp")
                self.assertEqual(scanner["extras"]["external_tools"][0]["status"], "ok")
                self.assert_native_finding(doc)
                if fmt == "sarif":
                    results = [row for run in json.loads(proc.stdout)["runs"]
                               for row in run["results"]
                               if row["ruleId"].startswith("csharp.nuget.vulnerable-package.")]
                    self.assertEqual(len(results), 2)
                elif fmt == "json":
                    self.assertEqual(len(self.dependency_rows(json.loads(proc.stdout))), 2)
                else:
                    self.assertIn("Fixture.Direct", proc.stdout)
                    self.assertIn("Fixture.Other", proc.stdout)


class CsharpNugetExecutionStatus(unittest.TestCase):
    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="csharp-status-", dir=artifacts))
        self.status = self.root / "execution.json"
        self.outcomes = [{
            "tool": "dotnet list package", "scope": "project", "status": "ok",
        }]

    def read(self, document, code):
        self.status.write_text(json.dumps(document), encoding="utf-8")
        return csharp_scan.read_execution_status(str(self.status), code)

    def test_complete_status_transports_fresh_outcomes_but_no_empty_metadata(self):
        for code in (0, 1):
            with self.subTest(code=code):
                result = self.read({
                    "status": "ok", "exit_code": code,
                    "external_tools": self.outcomes,
                }, code)
                self.assertEqual(result["extras"]["external_tools"], self.outcomes)
                self.assertEqual(self.read({"status": "ok", "exit_code": code}, code), {})
                self.assertEqual(self.read({
                    "status": "ok", "exit_code": code, "external_tools": [],
                }, code), {})

    def test_stale_and_invalid_success_status_cannot_transport_outcomes(self):
        for changes in (
            {"exit_code": 1}, {"exit_code": True}, {"status": "partial"},
            {"external_tools": [{"tool": "dotnet list package", "status": "invalid"}]},
        ):
            with self.subTest(changes=changes):
                document = {
                    "status": "ok", "exit_code": 0,
                    "external_tools": self.outcomes, **changes,
                }
                self.assertEqual(self.read(document, 0), {})

    def test_optional_tool_failure_preserves_infrastructure_vs_semantic_status(self):
        for errors, semantic, module_error in (
            (["bounded semantic scan"], ["bounded semantic scan"], "ANALYSIS_INCOMPLETE"),
            (["bounded semantic scan", "dotnet list package failed"],
             ["bounded semantic scan"], "ANALYZER_ERROR"),
        ):
            with self.subTest(module_error=module_error):
                document = csharp_scan.execution_status(2, errors, semantic)
                document["external_tools"] = self.outcomes
                result = self.read(document, 2)
                self.assertEqual(result["module_error"], module_error)
                self.assertEqual(result["extras"]["external_tools"], self.outcomes)


class SwiftLintResults(unittest.TestCase):
    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="swiftlint-results-", dir=artifacts))
        self.source = self.root / "Example.swift"
        self.source.write_text("let value = 1\nprint(value)\n", encoding="utf-8")

    def parse(self, rows=(), *, raw=None, files=None):
        sink, errors = io.StringIO(), []
        output = json.dumps(list(rows)) if raw is None else raw
        counts = external_tools.parse_swiftlint_report(
            output, [self.source] if files is None else files, self.root, sink, errors)
        return counts, [json.loads(line) for line in sink.getvalue().splitlines()], errors

    def scan(self, report, *, code=0, stderr="", stderr_stream=None, files=None,
             installed=True, timeout=10, env=None):
        sink, errors, calls = io.StringIO(), [], []
        payload = report if isinstance(report, str) else json.dumps(report)

        @contextmanager
        def command(tool, argv, root, remaining, problems, **kwargs):
            environment = kwargs.get("env", {})
            selected = [environment[f"SCRIPT_INPUT_FILE_{index}"]
                        for index in range(int(environment.get("SCRIPT_INPUT_FILE_COUNT", 0)))]
            for index in range(int(environment.get("SCRIPT_INPUT_FILE_LIST_COUNT", 0))):
                selected.extend(Path(environment[f"SCRIPT_INPUT_FILE_LIST_{index}"])
                                .read_text().splitlines())
            calls.append({"tool": tool, "argv": list(argv), "root": Path(root),
                          "timeout": remaining, "env": environment, "selected": selected})
            yield external_tools.ToolStreamOutput(
                code, io.BytesIO(payload.encode()), stderr,
                io.BytesIO(stderr_stream) if stderr_stream is not None else None)

        with patch.object(external_tools.shutil, "which",
                          return_value="/fixture/swiftlint" if installed else None), \
                patch.object(external_tools, "run_command_stream", command), \
                patch.dict(os.environ, {"UBS_KEEP_TEMP": "0", **(env or {})}):
            outcomes = external_tools.scan_swiftlint(
                [self.source] if files is None else files, sink, str(self.root), timeout, errors)
        rows = [json.loads(line) for line in sink.getvalue().splitlines()]
        return outcomes, rows, errors, calls

    def test_native_rules_locations_and_severities_survive(self):
        counts, rows, errors = self.parse([
            swiftlint_diagnostic(character=3),
            swiftlint_diagnostic(rule_id="fixture_error", severity="Error", line=1, character=7,
                                 reason="SwiftLint error fixture"),
        ])
        self.assertFalse(errors, errors)
        self.assertEqual(counts, {"reported": 2, "reported_errors": 1, "findings": 2})
        self.assertEqual([(row["rule"], row["severity"], row["line"], row["col"]) for row in rows],
                         [("swift.swiftlint.trailing_whitespace", "warning", 2, 3),
                          ("swift.swiftlint.fixture_error", "critical", 1, 7)])
        self.assertEqual({row["path"] for row in rows}, {str(self.source)})
        self.assertEqual({row["category_id"] for row in rows}, {"swift.code-quality"})
        self.assertIn("SwiftLint error fixture", rows[1]["message"])
        sarif = findings_merge.to_sarif({
            "tool": "ubs-swift", "language": "swift", "status": "ok", "findings": rows,
        })
        self.assertEqual(sum(len(run["results"]) for run in sarif["runs"]), 2)

    def test_native_null_positions_use_the_file_location(self):
        counts, rows, errors = self.parse([
            swiftlint_diagnostic(line=None, character=None, rule_id="file_name"),
            swiftlint_diagnostic(line=2, character=None, rule_id="line_length"),
        ])
        self.assertFalse(errors, errors)
        self.assertEqual(counts["findings"], 2)
        self.assertEqual([(row["line"], row["col"]) for row in rows], [(1, 1), (2, 1)])

    def test_reported_files_are_filtered_to_exact_selected_sources(self):
        foreign = self.root / "Unselected/Example.swift"
        foreign.parent.mkdir()
        foreign.write_text("let excluded = 1\n")
        counts, rows, errors = self.parse([
            swiftlint_diagnostic(file=str(self.source)),
            swiftlint_diagnostic(file=str(foreign), severity="Error"),
        ])
        self.assertFalse(errors, errors)
        self.assertEqual(counts, {"reported": 2, "reported_errors": 1, "findings": 1})
        self.assertEqual([row["path"] for row in rows], [str(self.source)])

    def test_unlocated_global_diagnostic_is_partial_without_an_invented_file(self):
        _counts, rows, errors = self.parse([
            swiftlint_diagnostic(file=None, line=None, character=None, severity="Error"),
        ])
        self.assertFalse(rows)
        self.assertTrue(errors)

    def test_source_suppression_does_not_erase_native_exit_evidence(self):
        self.source.write_text(
            "let value = 1\nprint(value) // ubs:ignore[swift.swiftlint.trailing_whitespace]\n")
        counts, rows, errors = self.parse([swiftlint_diagnostic(severity="Error")])
        self.assertFalse(errors, errors)
        self.assertEqual(counts, {"reported": 1, "reported_errors": 1, "findings": 0})
        self.assertFalse(rows)

    def test_marker_text_inside_a_string_is_not_source_suppression(self):
        self.source.write_text(
            'let marker = "// ubs:ignore[swift.swiftlint.trailing_whitespace]"\nprint(marker)\n')
        counts, rows, errors = self.parse([swiftlint_diagnostic(line=1)])
        self.assertFalse(errors, errors)
        self.assertEqual((counts["findings"], len(rows)), (1, 1))

    def test_malformed_rows_preserve_valid_neighbors(self):
        for invalid in (None, {}, swiftlint_diagnostic(line=True),
                        swiftlint_diagnostic(line=0), swiftlint_diagnostic(character=-1),
                        swiftlint_diagnostic(severity="unknown"), swiftlint_diagnostic(rule_id="")):
            with self.subTest(invalid=invalid):
                _counts, rows, errors = self.parse([
                    swiftlint_diagnostic(rule_id="first"), invalid,
                    swiftlint_diagnostic(rule_id="last"),
                ])
                self.assertTrue(errors)
                self.assertEqual({row["rule"] for row in rows},
                                 {"swift.swiftlint.first", "swift.swiftlint.last"})

    def test_truncated_invalid_utf8_and_trailing_data_keep_completed_diagnostics(self):
        row = json.dumps(swiftlint_diagnostic())
        for raw in ("[" + row + ",", "[" + row + "] trailing",
                    io.BytesIO(("[" + row + ",").encode() + b"\xff")):
            with self.subTest(raw=raw):
                counts, rows, errors = self.parse(raw=raw)
                self.assertTrue(errors)
                self.assertEqual((counts["reported"], counts["findings"], len(rows)), (1, 1, 1))

    def test_missing_and_wrong_shape_reports_never_mean_clean(self):
        for raw in ("", "null", "{}", '{"violations":[]}', "not-json"):
            with self.subTest(raw=raw):
                counts, rows, errors = self.parse(raw=raw)
                self.assertTrue(errors)
                self.assertEqual(counts["findings"], 0)
                self.assertFalse(rows)
        counts, rows, errors = self.parse([])
        self.assertEqual((rows, errors), ([], []))
        self.assertEqual(counts, {"reported": 0, "reported_errors": 0, "findings": 0})

    def test_streaming_has_no_total_report_size_limit(self):
        rows = [swiftlint_diagnostic(rule_id=f"fixture_{index}") for index in range(40)]
        with patch.object(external_tools, "OUTPUT_RECORD_LIMIT", 512):
            counts, records, errors = self.parse(raw=io.BytesIO(json.dumps(rows).encode()))
        self.assertFalse(errors, errors)
        self.assertEqual((counts["reported"], counts["findings"], len(records)), (40, 40, 40))

    def test_collector_owns_selected_inputs_and_redirects_baseline_writes(self):
        other = self.root / "Other File.swift"
        other.write_text("let other = 1\n")
        non_swift = self.root / "Info.plist"
        non_swift.write_text("<plist/>\n")
        outcomes, rows, errors, calls = self.scan([], files=[self.source, other, non_swift], env={
            "SCRIPT_INPUT_FILE_COUNT": "99", "SCRIPT_INPUT_FILE_98": "/outside/Unselected.swift",
            "SCRIPT_INPUT_FILE_LIST_COUNT": "1", "SCRIPT_INPUT_FILE_LIST_0": "/outside/inputs",
            "BUILD_WORKSPACE_DIRECTORY": "/outside/workspace",
        })
        self.assertEqual((rows, errors), ([], []))
        self.assertEqual(outcomes[0]["status"], "ok")
        self.assertEqual(outcomes[0]["scope"], "files")
        self.assertEqual(len(calls), 1)
        call = calls[0]
        self.assertEqual(set(call["selected"]), {str(self.source), str(other)})
        self.assertEqual(call["root"], self.root)
        self.assertNotIn("SCRIPT_INPUT_FILE_98", call["env"])
        self.assertNotIn("SCRIPT_INPUT_FILE_LIST_0", call["env"])
        self.assertNotIn("BUILD_WORKSPACE_DIRECTORY", call["env"])
        args = call["argv"]
        self.assertIn("--quiet", args)
        self.assertIn("--no-cache", args)
        self.assertEqual(args[args.index("--reporter") + 1], "json")
        self.assertIn("--use-script-input-files", args)
        self.assertIn("--write-baseline", args)
        self.assertNotIn("--strict", args)
        self.assertNotIn("--lenient", args)
        self.assertNotIn("--fix", args)
        self.assertNotIn(str(self.root), args)
        baseline = Path(args[args.index("--write-baseline") + 1])
        self.assertNotEqual(baseline.parent, self.root)

    def test_native_exit_contract_retains_findings_and_rejects_false_success(self):
        warning, error = swiftlint_diagnostic(), swiftlint_diagnostic(severity="Error")
        for code, report, status, count in (
            (0, [], "ok", 0), (0, [warning], "ok", 1), (2, [error], "ok", 1),
            (0, [error], "partial", 1), (2, [], "partial", 0),
            (2, [warning], "partial", 1), (1, [error], "partial", 1),
            (70, [warning], "partial", 1), (0, "", "partial", 0),
        ):
            with self.subTest(code=code, report=report):
                outcomes, rows, errors, calls = self.scan(report, code=code)
                self.assertEqual(outcomes[0]["status"], status, outcomes)
                self.assertEqual(bool(errors), status == "partial", errors)
                self.assertEqual(len(rows), count)
                self.assertEqual(len(calls), 1)

    def test_suppressed_error_still_establishes_a_completed_violation_exit(self):
        self.source.write_text(
            "let value = 1\nprint(value) // ubs:ignore[swift.swiftlint.trailing_whitespace]\n")
        outcomes, rows, errors, _calls = self.scan([swiftlint_diagnostic(severity="Error")], code=2)
        self.assertEqual((rows, errors), ([], []))
        self.assertEqual(outcomes[0]["status"], "ok")
        self.assertEqual((outcomes[0]["reported_errors"], outcomes[0]["findings"]), (1, 0))

    def test_full_stderr_is_checked_even_when_its_preview_is_blank(self):
        outcomes, rows, errors, _calls = self.scan(
            [swiftlint_diagnostic()], stderr="\n" * 4096,
            stderr_stream=b"\n" * 8192 + b"warning: configuration could not be loaded\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(outcomes[0]["status"], "partial")
        self.assertTrue(errors)

    def test_absent_empty_and_retained_scans_do_not_launch(self):
        for files, installed, retention, status in (
            ([self.source], False, "0", "skipped"), ([], True, "0", "skipped"),
            ([self.source], True, "1", "partial"),
        ):
            with self.subTest(status=status):
                outcomes, rows, errors, calls = self.scan(
                    [], files=files, installed=installed, env={"UBS_KEEP_TEMP": retention})
                self.assertEqual(outcomes[0]["status"], status)
                self.assertFalse(rows)
                self.assertFalse(calls)
                self.assertEqual(bool(errors), status == "partial", errors)


@unittest.skipUnless(os.name == "posix", "Swift module requires a POSIX shell")
class SwiftLintIntegration(unittest.TestCase):
    """Public scans with an inert native-report fixture and the real source cache."""

    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="swiftlint-public-", dir=artifacts))
        self.project = self.work / "project"
        self.project.mkdir()
        self.source = self.project / "Example.swift"
        self.source.write_text("let value = 1\nprint(value)\n", encoding="utf-8")
        self.policy = self.project / ".swiftlint.yml"
        self.policy.write_text("write_baseline: should-not-write.json\n")
        self.files = self.work / "selected-files"
        self.files.write_bytes(os.fsencode(self.source) + b"\0")
        self.bin = self.work / "bin"
        self.bin.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        for tool_name in ("bash", "jq"):
            located = (
                next((p for p in ("/opt/homebrew/bin/bash", "/usr/local/bin/bash", shutil.which("bash"))
                      if p and Path(p).is_file()), None)
                if tool_name == "bash" else shutil.which(tool_name)
            )
            if located:
                (self.bin / tool_name).symlink_to(located)
        self.bash_exe = str(self.bin / "bash") if (self.bin / "bash").exists() else "bash"
        self.config = self.work / "swiftlint.json"
        self.calls = self.work / "calls.jsonl"
        self.other_calls = self.work / "other-calls"
        executable = self.bin / "swiftlint"
        executable.write_text(f"#!{sys.executable}\n" + r'''
import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
files = [os.environ[f"SCRIPT_INPUT_FILE_{index}"]
         for index in range(int(os.environ.get("SCRIPT_INPUT_FILE_COUNT", 0)))]
for index in range(int(os.environ.get("SCRIPT_INPUT_FILE_LIST_COUNT", 0))):
    files.extend(Path(os.environ[f"SCRIPT_INPUT_FILE_LIST_{index}"]).read_text().splitlines())
if not files:
    print("fixture requires explicit selected input files", file=sys.stderr)
    raise SystemExit(64)
baseline = (Path(args[args.index("--write-baseline") + 1])
            if "--write-baseline" in args else Path("should-not-write.json"))
baseline.write_text("[]")
with open(os.environ["UBS_SWIFTLINT_TEST_CALLS"], "a") as log:
    log.write(json.dumps({"argv": args, "cwd": str(Path.cwd()), "selected": files,
                          "baseline": str(baseline)}) + "\n")
spec = json.loads(Path(os.environ["UBS_SWIFTLINT_TEST_CONFIG"]).read_text())
sys.stdout.write(spec["stdout"].replace('"__selected__"', json.dumps(files[0])))
sys.stdout.flush()
sys.stderr.write(spec.get("stderr", ""))
sys.stderr.flush()
time.sleep(spec.get("delay", 0))
raise SystemExit(spec.get("exit", 0))
''')
        executable.chmod(0o755)
        for tool in ("swiftformat", "periphery", "xcodebuild"):
            other = self.bin / tool
            other.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "{tool}" >> "$UBS_SWIFTLINT_TEST_OTHER_CALLS"\nexit 0\n')
            other.chmod(0o755)
        temporary = self.work / "tmp"
        temporary.mkdir()
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("UBS_", "XDG_", "SCRIPT_INPUT_FILE"))}
        self.env.update(
            PATH=f"{self.bin}:/usr/bin:/bin", NO_COLOR="1", CI="1", TMPDIR=str(temporary),
            PYTHONDONTWRITEBYTECODE="1", UBS_KEEP_TEMP="0", UBS_NO_AUTO_UPDATE="1",
            UBS_CACHE_DIR=str(self.work / "cache"), UBS_NO_CACHE="0",
            UBS_TEST_FORCE_NO_AST_GREP="1", UBS_SWIFTLINT_TEST_CONFIG=str(self.config),
            UBS_SWIFTLINT_TEST_CALLS=str(self.calls),
            UBS_SWIFTLINT_TEST_OTHER_CALLS=str(self.other_calls))
        self.runs = 0

    def scan(self, report, *, code=0, fmt="json", meta=False, target=None,
             extra=(), env=None, delay=0, stderr=""):
        self.config.write_text(json.dumps({
            "stdout": report if isinstance(report, str) else json.dumps(report),
            "exit": code, "delay": delay, "stderr": stderr,
        }))
        self.runs += 1
        artifact = self.work / f"run-{self.runs}-{fmt}"
        summary = artifact.with_suffix(".summary.json")
        records = artifact.with_suffix(".findings.jsonl")
        cache = artifact.with_suffix(".cache.json")
        if meta:
            command = [
                self.bash_exe, str(ROOT / "ubs"), str(target or self.project), "--only=swift", "--ci",
                f"--format={fmt}", f"--report-json={summary}",
                f"--module-dir={ROOT / 'modules'}", *extra,
            ]
        else:
            command = [
                self.bash_exe, str(ROOT / "modules/ubs-swift.sh"), str(target or self.project),
                "--ci", f"--format={fmt}", "--only=11,15",
                f"--files-from={self.files}", f"--summary-json={summary}",
                f"--report-json={records}", *extra,
            ]
        original, policy = self.source.read_bytes(), self.policy.read_bytes()
        proc = subprocess.run(
            command, cwd=self.work,
            env={**self.env, "UBS_CACHE_FILE": str(cache), **(env or {})},
            text=True, capture_output=True, timeout=60, check=False)
        artifact.with_suffix(".stdout").write_text(proc.stdout)
        artifact.with_suffix(".stderr").write_text(proc.stderr)
        self.assertEqual(self.source.read_bytes(), original)
        self.assertEqual(self.policy.read_bytes(), policy)
        self.assertFalse((self.project / "should-not-write.json").exists())
        self.assertTrue(summary.is_file(), proc.stdout + proc.stderr)
        doc = json.loads(summary.read_text())
        if not meta:
            self.assertTrue(records.is_file(), proc.stdout + proc.stderr)
            self.assertEqual(doc["findings"],
                             [json.loads(line) for line in records.read_text().splitlines()])
        counts = doc["totals"] if meta else doc
        for severity in ("critical", "warning", "info"):
            self.assertEqual(counts[severity],
                             sum(row.get("count", 1) for row in doc["findings"]
                                 if row["severity"] == severity), doc)
        return proc, doc, json.loads(cache.read_text()) if cache.is_file() else {}

    @staticmethod
    def lint_rows(doc):
        return [row for row in doc["findings"]
                if row.get("rule", row.get("rule_id", "")).startswith("swift.swiftlint.")]

    @staticmethod
    def tool_outcomes(doc):
        summary = (next(row for row in doc["scanners"] if row["language"] == "swift")
                   if "scanners" in doc else doc)
        return summary.get("extras", {}).get("external_tools", [])

    def assert_native_finding(self, doc):
        rows = [row for row in doc["findings"]
                if row.get("rule", row.get("rule_id")) == "swift.debug.print-minimal"]
        self.assertEqual(sum(row.get("count", 1) for row in rows), 1, doc)

    @staticmethod
    def native_report(severity="Warning", **changes):
        return swiftlint_diagnostic(file="__selected__", severity=severity, **changes)

    def test_native_violation_and_failure_exits_reach_every_public_format(self):
        for report, code, status, expected_exit in (
            ([], 0, "ok", 0), ([self.native_report()], 0, "ok", 0),
            ([self.native_report("Error")], 2, "ok", 1),
            ([self.native_report()], 70, "partial", 2),
        ):
            for fmt in ("text", "json", "sarif"):
                with self.subTest(code=code, count=len(report), fmt=fmt):
                    proc, doc, _cache = self.scan(
                        report, code=code, fmt=fmt, env={"UBS_INCLUDE_OPTIONALS_IN_TOTALS": "0"})
                    self.assertEqual(proc.returncode, expected_exit, proc.stdout + proc.stderr)
                    self.assertEqual(doc["status"], status, doc)
                    rows = self.lint_rows(doc)
                    self.assertEqual(len(rows), len(report))
                    self.assert_native_finding(doc)
                    outcome, = self.tool_outcomes(doc)
                    self.assertEqual((outcome["tool"], outcome["scope"], outcome["status"]),
                                     ("swiftlint", "files", status))
                    if rows:
                        self.assertEqual((rows[0]["line"], rows[0]["col"]), (2, 1))
                    if fmt == "json":
                        self.assertEqual(json.loads(proc.stdout)["findings"], doc["findings"])
                    elif fmt == "sarif":
                        run = json.loads(proc.stdout)["runs"][0]
                        results = [row for row in run["results"]
                                   if row["ruleId"].startswith("swift.swiftlint.")]
                        self.assertEqual(len(results), len(report))
                        if status == "partial":
                            self.assertFalse(run["invocations"][0]["executionSuccessful"])
                        else:
                            self.assertFalse(any(inv.get("executionSuccessful") is False
                                                 for inv in run.get("invocations", [])))
                    elif rows:
                        self.assertIn("SwiftLint whitespace fixture", proc.stdout)
                    if status == "partial":
                        self.assertEqual(doc["module_error"], "ANALYZER_ERROR")

    def test_results_refresh_with_unchanged_source_and_changed_tool_configuration(self):
        original = self.source.read_bytes()
        for index, (report, code, status, expected_exit) in enumerate((
            ([], 0, "ok", 0), ([self.native_report("Error")], 2, "ok", 1),
            ([self.native_report()], 70, "partial", 2), ([], 0, "ok", 0),
        )):
            self.policy.write_text(f"write_baseline: should-not-write.json\n# policy pass {index}\n")
            proc, doc, cache = self.scan(report, code=code)
            self.assertEqual(proc.returncode, expected_exit, proc.stdout + proc.stderr)
            self.assertEqual(doc["status"], status)
            self.assertEqual(len(self.lint_rows(doc)), len(report))
            self.assertEqual(self.tool_outcomes(doc)[0]["status"], status)
            self.assert_native_finding(doc)
            self.assertEqual(self.source.read_bytes(), original)
            if index:
                self.assertGreater(cache["hits"], 0, cache)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(call["selected"] == [str(self.source)] for call in calls))
        self.assertTrue(all(call["cwd"] == str(self.project) for call in calls))

    def test_selected_file_scan_cannot_import_a_neighbor_diagnostic(self):
        foreign = self.project / "Excluded.swift"
        foreign.write_text("let excluded = 1\n")
        report = [self.native_report(), swiftlint_diagnostic(file=str(foreign), severity="Error")]
        proc, doc, _cache = self.scan(report, code=2)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual(len(self.lint_rows(doc)), 1)
        self.assertEqual(self.lint_rows(doc)[0]["path"], str(self.source))
        call = json.loads(self.calls.read_text().splitlines()[-1])
        self.assertEqual(call["selected"], [str(self.source)])

    def test_truncated_and_timed_out_reports_preserve_valid_prefix_and_native_findings(self):
        row = json.dumps(self.native_report())
        for report, delay, extra in (
            ("[" + row + ",", 0, ()),
            ("[" + row + "]", 3, ("--timeout-seconds=1",)),
        ):
            with self.subTest(delay=delay):
                proc, doc, _cache = self.scan(report, delay=delay, extra=extra)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], "partial")
                self.assertEqual(doc["module_error"], "ANALYZER_ERROR")
                self.assertEqual(len(self.lint_rows(doc)), 1)
                self.assertEqual(self.tool_outcomes(doc)[0]["status"], "partial")
                self.assert_native_finding(doc)
                if delay:
                    self.assertIn("timed out", proc.stderr + doc["message"])

    def test_category_and_global_controls_disable_external_execution(self):
        for extra, env, fmt in (
            (("--skip=15",), {}, "json"), (("--only=11",), {}, "text"),
            ((), {"UBS_SKIP_EXTRA_TOOLS": "1"}, "text"),
        ):
            with self.subTest(extra=extra, env=env):
                before = (len(self.other_calls.read_text().splitlines())
                          if self.other_calls.exists() else 0)
                proc, doc, _cache = self.scan(
                    [self.native_report("Error")], code=2, extra=extra, env=env, fmt=fmt)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], "ok")
                self.assertFalse(self.lint_rows(doc))
                self.assertTrue(all(item["status"] == "skipped" for item in self.tool_outcomes(doc)))
                self.assertFalse(self.calls.exists())
                self.assert_native_finding(doc)
                if env:
                    after = (len(self.other_calls.read_text().splitlines())
                             if self.other_calls.exists() else 0)
                    self.assertEqual(after, before)

    def test_suppression_cannot_reenter_totals_through_the_legacy_optional_switch(self):
        self.source.write_text(
            "let value = 1\nprint(value) // ubs:ignore[swift.swiftlint.trailing_whitespace]\n")
        proc, doc, _cache = self.scan(
            [self.native_report("Error")], code=2, fmt="text",
            env={"UBS_INCLUDE_OPTIONALS_IN_TOTALS": "1"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual((doc["critical"], doc["warning"]), (0, 0))
        self.assertFalse(self.lint_rows(doc))
        outcome, = self.tool_outcomes(doc)
        self.assertEqual((outcome["status"], outcome["reported_errors"], outcome["findings"]),
                         ("ok", 1, 0))
        self.assert_native_finding(doc)

    @unittest.skipUnless(shutil.which("jq"), "meta-runner aggregation requires jq")
    def test_meta_runner_preserves_swiftlint_identity_in_all_formats(self):
        report = [self.native_report(), self.native_report(
            "Error", rule_id="fixture_error", reason="SwiftLint error fixture")]
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                proc, doc, _cache = self.scan(report, code=2, fmt=fmt, meta=True)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertEqual(doc["status"], "ok", doc)
                rows = self.lint_rows(doc)
                self.assertEqual(len(rows), 2)
                self.assertEqual(len({row["fingerprint"] for row in rows}), 2)
                self.assertEqual({row["severity"] for row in rows}, {"critical", "warning"})
                self.assert_native_finding(doc)
                outcome, = self.tool_outcomes(doc)
                self.assertEqual((outcome["status"], outcome["reported_errors"], outcome["findings"]),
                                 ("ok", 1, 2))
                if fmt == "sarif":
                    results = [row for run in json.loads(proc.stdout)["runs"]
                               for row in run["results"]
                               if row["ruleId"].startswith("swift.swiftlint.")]
                    self.assertEqual(len(results), 2)
                elif fmt == "json":
                    self.assertEqual(len(self.lint_rows(json.loads(proc.stdout))), 2)
                else:
                    self.assertIn("SwiftLint whitespace fixture", proc.stdout)
                    self.assertIn("SwiftLint error fixture", proc.stdout)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(len(call["selected"]) == 1 for call in calls))


if __name__ == "__main__":
    unittest.main()
