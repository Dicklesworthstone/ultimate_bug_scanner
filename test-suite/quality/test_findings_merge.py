#!/usr/bin/env python3
"""Unit tests for ubs_core.findings_merge — K2 combined findings[] assembly."""
from __future__ import annotations

import json
import hashlib
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPERS_DIR = REPO_ROOT / "modules" / "helpers"
if str(HELPERS_DIR) not in sys.path:
    sys.path.insert(0, str(HELPERS_DIR))

from ubs_core.findings_merge import load_sink, merge, to_sarif, write_sarif  # noqa: E402


def sarif_uri(path) -> str:
    """The SARIF 2.1.0 section 3.10 form of a native path, computed independently.

    An absolute path is a file URI (pathlib's own encoding); a relative path is
    a percent-encoded relative reference.
    """
    from urllib.parse import quote

    native = Path(path)
    return native.as_uri() if native.is_absolute() else quote(str(path))

SUMMARY_DOC = {
    "scanners": [
        {"language": "python", "files": 1, "critical": 0, "warning": 0, "info": 0, "status": "ok"},
        {"language": "js", "files": 2, "critical": 1, "warning": 0, "info": 0, "status": "ok"},
    ],
    "totals": {"files": 3, "critical": 1, "warning": 0, "info": 0},
}

SINK_PY = "\n".join([
    json.dumps({
        "rule": "python.narrowing.partial_none_guard",
        "category_id": "python.narrowing",
        "path": "src/a.py",
        "line": 17,
        "col": 9,
        "severity": "warning",
        "message": "use after partial guard",
        "suppressed": False,
    }),
    "",  # blank lines are skipped
    # Malformed payloads have their own fail-closed regression cases.
    json.dumps({"language": "python", "files": 1, "critical": 0}),  # summary object: skipped
]) + "\n"

SINK_JS = json.dumps({
    "rule": "js.taint.xss",
    "path": "src/b.js",
    "line": 3,
    "severity": "critical",
    "message": "tainted sink",
}) + "\n"


def decode_report(test: unittest.TestCase, text: str, context: str = "scanner output") -> dict:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        test.fail(f"{context} is not valid JSON: {exc}")


class FindingsMergeTests(unittest.TestCase):
    def test_streamed_sarif_preserves_late_metadata_ast_and_interleaved_languages(self):
        records = [{"rule": str(i), "path": "a b", "line": i + 1, "lang": lang}
                   for i, lang in enumerate(("", "js", "python", "", "js"))]
        doc = {"findings": records, "scanners": [
            {"extras": {"ast_findings": [records[0], records[1]]}, "language": "python"},
            {"language": "ruby", "extras": {"ast_findings": []}}],
            "extras": {"ast_findings": [records[1]]}, "language": "python",
            "status": "partial", "exit_code": 2, "version": "test", "message": "scan incomplete"}
        options = dict(git_blob_base="https://example.invalid/code", git_top=".",
                       git_remote="https://example.invalid", git_commit="a", sarif_automation_id="ci")
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "combined.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            output = io.StringIO()
            write_sarif(path, output, **options)
        report = json.loads(output.getvalue())
        self.assertEqual(report, to_sarif(doc, **options))
        self.assertEqual([(r["tool"]["driver"]["name"], [f["ruleId"] for f in r["results"]])
                          for r in report["runs"]], [
            ("ubs-python-heuristics", ["0", "2", "3"]), ("ubs-ruby-heuristics", []),
            ("ubs-js", ["1", "4"]), ("ubs-python-ast", ["1"]),
            ("ubs-python-ast", ["0"]), ("ubs-python-ast", ["1"]), ("ubs-ruby-ast", [])])
        self.assertTrue(all(r["invocations"][0]["exitCode"] == 2 for r in report["runs"]))

    def test_streamed_sarif_validates_entire_ledger_before_stdout(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root / "combined.json"
            # The malformed last record is beyond the parser's first read.
            good = {"rule": "sample", "message": "x" * 1024}
            bad = {"rule": "bad", "extras": {"taint_path": [{}]}}
            path.write_text(json.dumps({"findings": [good] * 100 + [bad]}), encoding="utf-8")
            output = io.StringIO()
            with self.assertRaisesRegex(ValueError, "invalid evidence step"):
                write_sarif(path, output)
            self.assertEqual(output.getvalue(), "")

            complete = json.dumps({"findings": [good] * 100})
            for invalid in (complete[:-1], complete + " trailing"):
                path.write_text(invalid, encoding="utf-8")
                with self.assertRaises(ValueError):
                    write_sarif(path, output)
                self.assertEqual(output.getvalue(), "")

            sink = root / "python.findings.json"
            path.write_text(json.dumps({"findings": [bad], "language": "python"}), encoding="utf-8")
            sink.write_text(SINK_PY, encoding="utf-8")
            write_sarif(path, output, findings=sink)
            result, = json.loads(output.getvalue())["runs"][0]["results"]
            self.assertEqual(result["ruleId"], "python.narrowing.partial_none_guard")
            self.assertEqual(result["locations"][0]["physicalLocation"]["region"],
                             {"startLine": 17, "startColumn": 9})

    def read_report(self, path: Path) -> dict:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            self.fail(f"merged report is not valid JSON: {exc}")

    def test_reporting_survives_a_broken_analyzer_registry(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="ubs-cli-registry-", dir=artifacts))
        helpers = root / "helpers"
        package = helpers / "ubs_core"
        shutil.copytree(HELPERS_DIR / "ubs_core", package,
                        ignore=shutil.ignore_patterns("analyzers", "__pycache__"))
        (package / "analyzers").mkdir()
        (package / "analyzers" / "__init__.py").write_text(
            'raise RuntimeError("registry-fault-probe")\n', encoding="utf-8")
        source = root / "sample.py"
        source.write_text("value = 1\n" * 17, encoding="utf-8")
        record = decode_report(self, SINK_PY.splitlines()[0], "registry probe finding fixture")
        record["path"] = str(source)
        sink = root / "python.findings.json"
        sink.write_text(json.dumps(record) + "\n", encoding="utf-8")
        combined = root / "combined.json"
        combined.write_text(json.dumps({
            "language": "python", "status": "partial", "exit_code": 2,
            "scanners": [{"language": "python", "files": 1, "critical": 0,
                          "warning": 1, "info": 0, "status": "partial"}],
            "totals": {"files": 1, "critical": 0, "warning": 1, "info": 0},
        }), encoding="utf-8")
        files = root / "files.nul"
        files.write_bytes(os.fsencode(source) + b"\0")
        env = dict(os.environ, PYTHONPATH=str(helpers), PYTHONDONTWRITEBYTECODE="1")

        def run(label, *arguments):
            result = subprocess.run([sys.executable, "-m", "ubs_core", *arguments],
                                    cwd=root, env=env, text=True, capture_output=True,
                                    timeout=30, check=False)
            (root / (label + ".stdout")).write_text(result.stdout, encoding="utf-8")
            (root / (label + ".stderr")).write_text(result.stderr, encoding="utf-8")
            return result

        with self.subTest(command="help"):
            result = run("help", "--help")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("findings-merge", result.stdout)
        with self.subTest(command="merge"):
            result = run("merge", "findings-merge", "--tmp-dir", str(root),
                         "--combined", str(combined), "--project-dir", str(root))
            self.assertEqual(result.returncode, 0, result.stderr)
            findings = self.read_report(combined)["findings"]
            self.assertEqual([(f["rule_id"], f["file"], f["line"]) for f in findings],
                             [(record["rule"], str(source), 17)])
        with self.subTest(command="sarif"):
            result = run("sarif", "findings-sarif", "--combined", str(combined), "--findings", str(sink))
            self.assertEqual(result.returncode, 0, result.stderr)
            report = decode_report(self, result.stdout, "registry-independent SARIF")
            findings = [finding for entry in report["runs"] for finding in entry["results"]]
            self.assertEqual([finding["ruleId"] for finding in findings], [record["rule"]])
            self.assertTrue(all(not entry["invocations"][0]["executionSuccessful"] for entry in report["runs"]))
        with self.subTest(command="suppress"):
            result = run("suppress", "suppress", "--lang", "python", "--findings", str(sink))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([decode_report(self, row, "registry-independent suppression")
                              for row in result.stdout.splitlines()], [record])
        for label, arguments in (("scan", ("scan", "--lang", "python", "--files-from", str(files))),
                                 ("self-test", ("--self-test",))):
            with self.subTest(command=label):
                result = run(label, *arguments)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("registry-fault-probe", result.stderr)

    def test_installed_layout_preserves_findings_across_formats(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="ubs-installed-findings-", dir=artifacts))
        runner = root / "bin" / "ubs"
        runner.parent.mkdir()
        shutil.copy2(REPO_ROOT / "ubs", runner)
        modules = root / "share" / "ubs" / "modules"
        shutil.copytree(REPO_ROOT / "modules", modules,
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.assertFalse((runner.parent / "modules").exists())
        project = root / "project"
        project.mkdir()
        buggy = project / "buggy.py"
        clean = project / "clean.py"
        buggy.write_text("def run(user):\n    return eval(user)\n", encoding="utf-8")
        clean.write_text("value = 1\n", encoding="utf-8")
        env = {key: value for key, value in os.environ.items() if not key.startswith("UBS_")}
        env.update(UBS_NO_AUTO_UPDATE="1", UBS_KEEP_TEMP="1", NO_COLOR="1")
        for variable in ("XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME"):
            env[variable] = str(root / variable.lower())
        identities = {}
        for source, fmt in ((buggy, "json"), (buggy, "jsonl"), (buggy, "sarif"),
                            (clean, "json"), (clean, "sarif")):
            with self.subTest(source=source.name, format=fmt):
                proc = subprocess.run(
                    ["bash", str(runner), "--ci", "--no-cache", "--fail-on-warning",
                     "--only=python", "--format=" + fmt, "--module-dir=" + str(modules), str(source)],
                    cwd=project, env=env, text=True, capture_output=True, timeout=120,
                )
                prefix = root / (source.stem + "-" + fmt)
                prefix.with_suffix(".stdout").write_text(proc.stdout, encoding="utf-8")
                prefix.with_suffix(".stderr").write_text(proc.stderr, encoding="utf-8")
                self.assertEqual(proc.returncode, 1 if source == buggy else 0, proc.stderr)
                if fmt == "jsonl":
                    findings = [decode_report(self, row) for row in proc.stdout.splitlines()]
                    findings = [row for row in findings if row.get("type") == "finding"]
                elif fmt == "json":
                    doc = decode_report(self, proc.stdout)
                    self.assertEqual(doc["status"], "ok")
                    self.assertEqual(doc["failed_modules"], [])
                    if source == clean:
                        self.assertEqual((doc["totals"]["critical"], doc["totals"]["warning"]), (0, 0))
                        findings = doc.get("findings", [])
                    else:
                        findings = doc["findings"]
                else:
                    doc = decode_report(self, proc.stdout)
                    self.assertEqual(doc["version"], "2.1.0")
                    findings = []
                    for run in doc["runs"]:
                        for result in run.get("results", []):
                            if result.get("level", "warning") not in {"error", "warning"}:
                                continue
                            physical = result["locations"][0]["physicalLocation"]
                            findings.append({
                                "rule_id": result["ruleId"],
                                "file": unquote(physical["artifactLocation"]["uri"]),
                                "line": physical["region"]["startLine"],
                                "severity": {"error": "critical", "warning": "warning", "note": "info",
                                             "none": "info"}[result["level"]],
                            })
                relevant = [finding for finding in findings if finding["severity"] in {"critical", "warning"}]
                actual = {(finding["rule_id"], Path(finding["file"]).name,
                           finding["line"], finding["severity"]) for finding in relevant}
                if source == buggy:
                    self.assertTrue(any(item[2:] == (2, "critical") for item in actual), actual)
                    identities[fmt] = actual
                else:
                    self.assertEqual(actual, set())
        self.assertEqual(identities["json"], identities["jsonl"])
        self.assertEqual(identities["json"], identities["sarif"])

        # Checkout resolution follows the real runner through a symlink and
        # takes precedence over an empty installed cache. Exercise that path
        # without --module-dir; a split-install-only fix regresses checkouts.
        checkout = root / "checkout"
        checkout.mkdir()
        shutil.copy2(REPO_ROOT / "ubs", checkout / "ubs")
        (checkout / "modules").symlink_to(modules, target_is_directory=True)
        launcher = root / "launcher" / "ubs"
        launcher.parent.mkdir()
        launcher.symlink_to(checkout / "ubs")
        proc = subprocess.run(
            ["bash", str(launcher), "--ci", "--no-cache", "--fail-on-warning", "--only=python",
             "--format=sarif", str(buggy)],
            cwd=project, env=env, text=True, capture_output=True, timeout=120,
        )
        (root / "checkout-symlink.stdout").write_text(proc.stdout, encoding="utf-8")
        (root / "checkout-symlink.stderr").write_text(proc.stderr, encoding="utf-8")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        doc = decode_report(self, proc.stdout)
        self.assertTrue(any(result["level"] == "error"
                            and result["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
                            for run in doc["runs"] for result in run.get("results", [])))

        # Fail only the real converter subprocess, after the real scan and
        # findings merge succeeded. A renderer failure must not mean runs:[].
        python_shim = runner.parent / "python3"
        python_shim.write_text(
            '#!/usr/bin/env bash\n'
            'if [[ "${1:-}" == -m && "${2:-}" == ubs_core && "${3:-}" == findings-sarif ]]; then\n'
            '  printf "forced converter failure\\n" >&2; exit 42\n'
            'fi\nexec ' + shlex.quote(sys.executable) + ' "$@"\n', encoding="utf-8",
        )
        python_shim.chmod(0o755)
        fault_env = {**env, "PATH": str(runner.parent) + os.pathsep + os.environ.get("PATH", "")}
        proc = subprocess.run(
            ["bash", str(runner), "--ci", "--no-cache", "--fail-on-warning", "--only=python",
             "--format=sarif", "--module-dir=" + str(modules), str(buggy)],
            cwd=project, env=fault_env, text=True, capture_output=True, timeout=120,
        )
        (root / "converter-failure.stdout").write_text(proc.stdout, encoding="utf-8")
        (root / "converter-failure.stderr").write_text(proc.stderr, encoding="utf-8")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("forced converter failure", proc.stderr)
        doc = decode_report(self, proc.stdout)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertTrue(any(invocation.get("executionSuccessful") is False
                            for run in doc["runs"] for invocation in run.get("invocations", [])))

    def test_repeated_findings_read_source_once_and_preserve_fingerprints(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-source-") as tmp:
            root = Path(tmp)
            source = root / "source.rs"
            source.write_bytes(b'let value = 1;\r\n// invalid utf8: \xff\n' + b'// padding\n' * 100_000)
            records = [{"rule": "rust.test", "path": str(source), "line": 1} for _ in range(128)]
            (root / "rust.findings.json").write_text(
                "".join(json.dumps(rec) + "\n" for rec in records), encoding="utf-8",
            )
            combined = root / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")
            source_reads = 0

            def count_reads(frame, event, arg):
                nonlocal source_reads
                if (event == "call" and frame.f_code is Path.read_text.__code__
                        and frame.f_locals.get("self") == source):
                    source_reads += 1

            previous_profile = sys.getprofile()
            sys.setprofile(count_reads)
            try:
                self.assertEqual(merge(root, combined, project_dir=root), len(records))
            finally:
                sys.setprofile(previous_profile)
            self.assertEqual(source_reads, 1)
            findings = self.read_report(combined)["findings"]
            expected = [hashlib.sha256(
                f"rust.test\x1fsource.rs\x1flet _ID_ = 1;\x1f{ordinal}".encode()
            ).hexdigest()[:16] for ordinal in range(len(records))]
            self.assertEqual([f["fingerprint"] for f in findings], expected)

            # A second merge in the same Python process must observe new bytes.
            source.write_text("let value = 2;\n", encoding="utf-8")
            merge(root, combined, project_dir=root)
            changed = self.read_report(combined)["findings"]
            self.assertTrue(all(a["fingerprint"] != b["fingerprint"]
                                for a, b in zip(findings, changed)))

    def test_source_cache_eviction_and_unreadable_line_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-source-") as tmp:
            root = Path(tmp)
            for index in range(10):
                (root / f"source{index}.rs").write_text(f"let value = {index};\n", encoding="utf-8")
            records = [{"rule": "rust.test", "path": f"source{i}.rs", "line": 1}
                       for i in [*range(10), 0]]
            records += [
                {"rule": "rust.test", "path": "source0.rs", "line": 100, "message": "missing line"},
                {"rule": "rust.test", "path": "absent.rs", "line": 1, "message": "missing file"},
                {"rule": "rust.test", "path": "source0.rs", "line": "invalid"},
                {"rule": "rust.test", "path": "source0.rs", "line": -1},
            ]
            (root / "rust.findings.json").write_text(
                "".join(json.dumps(rec) + "\n" for rec in records), encoding="utf-8",
            )
            combined = root / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")
            reads = []

            def count_reads(frame, event, arg):
                if event == "call" and frame.f_code is Path.read_text.__code__:
                    path = frame.f_locals.get("self")
                    if isinstance(path, Path) and path.suffix == ".rs":
                        reads.append(path.name)

            previous_profile = sys.getprofile()
            sys.setprofile(count_reads)
            try:
                self.assertEqual(merge(root, combined, project_dir=root), len(records))
            finally:
                sys.setprofile(previous_profile)
            self.assertEqual(reads, [f"source{i}.rs" for i in [*range(10), 0]])
            findings = self.read_report(combined)["findings"]
            fallbacks = [f for f in findings if f["file"] == "absent.rs" or f["line"] != 1]
            self.assertEqual([(f["file"], f["line"]) for f in fallbacks], [
                ("absent.rs", 1), ("source0.rs", -1), ("source0.rs", 0), ("source0.rs", 100),
            ])
            expected_statements = ["_ID_ _ID_", "_ID_._ID_", "_ID_._ID_", "_ID_ _ID_"]
            for finding, statement, ordinal in zip(fallbacks, expected_statements, [0, 1, 0, 0]):
                normalized_path = Path(finding["file"]).name
                expected = hashlib.sha256(
                    f"rust.test\x1f{normalized_path}\x1f{statement}\x1f{ordinal}".encode()
                ).hexdigest()[:16]
                self.assertEqual(finding["fingerprint"], expected)

    def test_snapshot_fingerprints_use_index_bytes_and_logical_worktree_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-snapshot-") as tmp:
            root = Path(tmp)
            project = root / "project"
            snapshot = root / "snapshot"
            (project / "src").mkdir(parents=True)
            (snapshot / "src").mkdir(parents=True)
            (project / "src" / "changed.py").write_text("value = 999\n", encoding="utf-8")
            (snapshot / "src" / "changed.py").write_text("value = 1\n", encoding="utf-8")
            (snapshot / "src" / "deleted.py").write_text("value = 2\n", encoding="utf-8")
            (snapshot / "src" / "linked.py").write_text("value = 3\n", encoding="utf-8")
            (project / "src" / "linked.py").symlink_to(project / "src" / "changed.py")
            (project / "src" / "unscanned.py").write_text("value = 999\n", encoding="utf-8")
            paths = [str(project / "src" / "changed.py"), "src/changed.py",
                     str(project / "src" / "deleted.py"), str(project / "src" / "linked.py"),
                     str(project / "src" / "unscanned.py")]
            (root / "python.findings.json").write_text("".join(
                json.dumps({"rule": "py.snapshot", "path": path, "line": 1, "message": "missing source"}) + "\n"
                for path in paths), encoding="utf-8")
            combined = root / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")
            self.assertEqual(merge(root, combined, project_dir=project, source_root=snapshot), 5)
            findings = self.read_report(combined)["findings"]
            expected = [hashlib.sha256(f"py.snapshot\x1f{path}\x1f{statement}\x1f{ordinal}".encode()).hexdigest()[:16]
                        for path, statement, ordinal in [
                            ("src/changed.py", "_ID_ = 1", 0), ("src/changed.py", "_ID_ = 1", 1),
                            ("src/deleted.py", "_ID_ = 2", 0), ("src/linked.py", "_ID_ = 3", 0),
                            ("src/unscanned.py", "_ID_ _ID_", 0),
                        ]]
            self.assertEqual([(f["file"], f["fingerprint"]) for f in findings],
                             sorted(zip(paths, expected)))

    def test_ordinal_spill_preserves_duplicates_before_and_after_baseline_filter(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-ordinals-") as tmp:
            root = Path(tmp)
            indices = [*range(4200), 0, 4095, 4096, 4199, 0]
            (root / "python.findings.json").write_text("".join(
                json.dumps({"rule": "py.spill", "path": "absent.py", "line": 0,
                            "severity": "warning", "message": f"statement {index}"}) + "\n"
                for index in indices), encoding="utf-8")
            expected = []
            seen = {}
            for index in indices:
                ordinal = seen.get(index, 0)
                seen[index] = ordinal + 1
                expected.append(hashlib.sha256(
                    f"py.spill\x1fabsent.py\x1f_ID_ {index}\x1f{ordinal}".encode()).hexdigest()[:16])
            combined = root / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")
            self.assertEqual(merge(root, combined), len(indices))
            self.assertEqual([f["fingerprint"] for f in self.read_report(combined)["findings"]], expected)
            baseline = root / "baseline.json"
            baseline.write_text(json.dumps(expected[:4200]), encoding="utf-8")
            # This ledger contains Python warnings, not the shared fixture's
            # unrelated JavaScript critical finding.
            counts = {"files": 1, "critical": 0, "warning": len(indices), "info": 0}
            combined.write_text(json.dumps({
                "scanners": [{"language": "python", **counts}], "totals": counts,
            }), encoding="utf-8")
            self.assertEqual(merge(root, combined, baseline_path=baseline, new_only=True), 5)
            doc = self.read_report(combined)
            self.assertEqual([f["fingerprint"] for f in doc["findings"]], expected[4200:])
            self.assertEqual(doc["totals"]["warning"], 5)

    def test_publication_orders_parallel_files_across_renderers_and_baseline_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-order-") as tmp:
            root = Path(tmp)
            sink = root / "python.findings.json"
            combined = root / "combined.json"
            baseline = root / "baseline.json"
            full = root / "full.json"

            def record(path, line, rule, col=1):
                return {"path": path, "line": line, "col": col, "rule": rule, "message": rule}

            first = [record("a.py", 10, "py.b"), record("a.py", 2, "py.z"),
                     record("a.py", 10, "py.a", 9), record("a.py", 10, "py.a", 3),
                     record("a.py", 10, "py.a", 3)]
            last = [record("z.py", 10**20, "py.b")]
            js = record("middle.js", 2, "js.a")
            (root / "js.findings.json").write_text(json.dumps(js) + "\n", encoding="utf-8")
            totals = {"warning": 7, "critical": 0, "info": 0}
            summary = json.dumps({"scanners": [{"language": "js", **totals, "warning": 1},
                                               {"language": "python", **totals, "warning": 6}],
                                  "totals": totals})
            expected = [first[1], first[3], first[4], first[2], first[0], js, last[0]]
            canonical = None
            for records in (last + first, first + last):
                sink.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
                combined.write_text(summary, encoding="utf-8")
                self.assertEqual(merge(root, combined), 7)
                report = self.read_report(combined)
                findings = report["findings"]
                self.assertEqual([(f["file"], f["line"], f["rule_id"], f["col"]) for f in findings],
                                 [(r["path"], r["line"], r["rule"], r["col"]) for r in expected])
                if canonical is None:
                    canonical = findings
                self.assertEqual(findings, canonical)
                self.assertNotEqual(findings[1]["fingerprint"], findings[2]["fingerprint"])
                runs = to_sarif(report)["runs"]
                py_results = next(run["results"] for run in runs if run["tool"]["driver"]["name"] == "ubs-python")
                self.assertEqual([r["partialFingerprints"]["ubs/v1"] for r in py_results],
                                 [f["fingerprint"] for f in findings if f["lang"] == "python"])
                baseline.write_text(json.dumps({"findings": findings[1:2]}), encoding="utf-8")
                combined.write_text(summary, encoding="utf-8")
                self.assertEqual(merge(root, combined, baseline_path=baseline, new_only=True,
                                       full_snapshot=full), 6)
                self.assertEqual(self.read_report(combined)["findings"], findings[:1] + findings[2:])
                self.assertEqual(self.read_report(full)["findings"], findings)

    def test_position_order_accepts_coordinates_outside_sqlite_integer_range(self) -> None:
        coordinates = [-2**256, -2**63 - 1, -129, -128, -1, 0, 1, 127, 128,
                       255, 256, 2**63, 2**256]
        with tempfile.TemporaryDirectory(prefix="ubs-fm-positions-") as tmp:
            root = Path(tmp)
            sink = root / "python.findings.json"
            combined = root / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")
            sink.write_text("".join(
                json.dumps({"path": "missing.py", "line": value, "rule": "py.position"}) + "\n"
                for value in reversed(coordinates)), encoding="utf-8")
            self.assertEqual(merge(root, combined), len(coordinates))
            self.assertEqual([f["line"] for f in self.read_report(combined)["findings"]], coordinates)

    def test_read_validation_and_publish_failures_preserve_original_summary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-atomic-") as tmp:
            root = Path(tmp)
            combined = root / "combined.json"
            original = json.dumps(SUMMARY_DOC)
            combined.write_text(original, encoding="utf-8")
            sink = root / "python.findings.json"
            sink.write_text(json.dumps({"rule": "py.invalid", "path": "", "line": 0,
                                        "scope": "project_aggregate", "count": "1", "severity": "warning"}) + "\n",
                            encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid project aggregate"):
                merge(root, combined)
            self.assertEqual(combined.read_text(encoding="utf-8"), original)
            sink.write_text(SINK_PY, encoding="utf-8")
            with patch("ubs_core.findings_merge.os.replace", side_effect=OSError("disk unavailable")):
                with self.assertRaisesRegex(ValueError, "disk unavailable"):
                    merge(root, combined)
            self.assertEqual(combined.read_text(encoding="utf-8"), original)
            (root / "rust.findings.json").mkdir()
            with self.assertRaisesRegex(ValueError, "cannot read findings sink"):
                merge(root, combined)
            self.assertEqual(combined.read_text(encoding="utf-8"), original)

    @unittest.skipUnless(sys.platform.startswith("linux"), "peak RSS units are Linux KiB")
    def test_large_findings_ledger_stays_below_64_mib(self) -> None:
        # Measures the merger, not the entire scanner or later JSON consumers.
        # Distinct statements also exercise the counter spill; repeating one
        # fingerprint key would not bound memory for real diverse diagnostics.
        started = time.monotonic()
        print("[findings-merge-memory] RUN 120000 distinct findings", flush=True)
        with tempfile.TemporaryDirectory(prefix="ubs-fm-memory-") as tmp:
            root = Path(tmp)
            with (root / "python.findings.json").open("w", encoding="utf-8") as stream:
                for number in range(120_000):
                    stream.write(json.dumps({"rule": "py.memory", "path": "missing.py", "line": 0,
                                             "severity": "warning", "message": f"diagnostic {number} " + "detail " * 35}) + "\n")
            combined = root / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")
            # Linux ru_maxrss can retain the parent runner's resident size
            # across fork/exec. VmHWM measures the child's current executable
            # image and retains peaks even after its allocations are freed.
            code = (
                "import json, pathlib, sys\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from ubs_core.findings_merge import merge\n"
                "count = merge(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))\n"
                "peak = next(int(line.split()[1]) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if line.startswith('VmHWM:'))\n"
                "print(json.dumps({'count':count,'rss':peak}))\n"
            )
            proc = subprocess.run([sys.executable, "-c", code, str(HELPERS_DIR), str(root), str(combined)],
                                  capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            measured = decode_report(self, proc.stdout, "merger memory measurement")
            self.assertEqual(measured["count"], 120_000)
            self.assertLess(measured["rss"], 64 * 1024, measured)
            # JSON parsing is outside the measured merger process. Verify the
            # entire record count, both endpoints and preserved summary totals.
            doc = self.read_report(combined)
            self.assertEqual(len(doc["findings"]), 120_000)
            self.assertEqual(doc["totals"], SUMMARY_DOC["totals"])
            for index in (0, 119_999):
                fingerprint = hashlib.sha256(
                    f"py.memory\x1fmissing.py\x1f_ID_ {index} {'_ID_ ' * 35}".rstrip().encode() + b"\x1f0"
                ).hexdigest()[:16]
                self.assertEqual(doc["findings"][index]["fingerprint"], fingerprint)
        print(f"[findings-merge-memory] PASS {measured['rss']} KiB ({time.monotonic() - started:.2f}s)", flush=True)

    def test_load_sink_skips_non_findings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-") as tmp:
            sink = Path(tmp) / "s.json"
            sink.write_text(SINK_PY, encoding="utf-8")
            records = list(load_sink(sink))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "python.narrowing.partial_none_guard")

    def test_merge_builds_normalized_findings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-") as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "python.findings.json").write_text(SINK_PY, encoding="utf-8")
            (tmp_dir / "js.findings.json").write_text(SINK_JS, encoding="utf-8")
            combined = tmp_dir / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")

            count = merge(tmp_dir, combined)
            self.assertEqual(count, 2)

            doc = self.read_report(combined)
            findings = doc["findings"]
            self.assertEqual(len(findings), 2)
            py = next(f for f in findings if f["lang"] == "python")
            self.assertEqual(py["rule_id"], "python.narrowing.partial_none_guard")
            self.assertEqual(py["file"], "src/a.py")
            self.assertEqual(py["line"], 17)
            self.assertEqual(py["col"], 9)
            self.assertEqual(py["severity"], "warning")
            self.assertFalse(py["suppressed"])
            self.assertEqual(len(py["fingerprint"]), 16)
            js = next(f for f in findings if f["lang"] == "js")
            self.assertEqual(js["rule_id"], "js.taint.xss")
            self.assertEqual(js["severity"], "critical")
            # scanners get the sink marker
            py_scanner = next(s for s in doc["scanners"] if s["language"] == "python")
            self.assertTrue(py_scanner.get("findings_sink"))

    def test_merge_no_sinks_is_noop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-") as tmp:
            tmp_dir = Path(tmp)
            combined = tmp_dir / "combined.json"
            combined.write_text(json.dumps(SUMMARY_DOC), encoding="utf-8")
            self.assertEqual(merge(tmp_dir, combined), 0)
            self.assertNotIn("findings", self.read_report(combined))

    def test_merge_missing_combined_raises(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-") as tmp:
            with self.assertRaises(ValueError):
                merge(Path(tmp), Path(tmp) / "missing.json")

    def test_standalone_sarif_reads_all_concrete_records(self) -> None:
        from ubs_core.cli import main

        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="ubs-sarif-sink-", dir=artifacts) as tmp:
            root = Path(tmp)
            summary = root / "summary.json"
            sink = root / "findings.ndjson"
            summary.write_text(json.dumps({
                "language": "python", "status": "partial", "exit_code": 2,
                "findings": [{"rule": "py.sql", "count": 32, "samples": []}],
            }), encoding="utf-8")
            records = [{"rule": "py.sql", "path": "space dir/query.py", "line": n,
                        "col": 3, "message": f"unsafe SQL at {n}", "severity": "critical"}
                       for n in range(1, 33)]
            sink.write_text("\n".join(json.dumps(rec) for rec in records) + "\n", encoding="utf-8")
            output = io.StringIO()
            with patch("sys.stdout", output):
                status = main(["findings-sarif", "--combined", str(summary), "--findings", str(sink)])
            self.assertEqual(status, 0)
            run = decode_report(self, output.getvalue(), "standalone SARIF")["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "ubs-python")
            self.assertEqual(len(run["results"]), 32)
            for expected, finding in zip(records, run["results"]):
                self.assertEqual(finding["ruleId"], "py.sql")
                self.assertEqual(finding["level"], "error")
                self.assertEqual(finding["message"]["text"], expected["message"])
                physical = finding["locations"][0]["physicalLocation"]
                # SARIF 2.1.0 section 3.10.1: the space is percent-encoded.
                self.assertEqual(physical["artifactLocation"]["uri"], "space%20dir/query.py")
                self.assertEqual(physical["artifactLocation"]["uri"], sarif_uri(expected["path"]))
                self.assertEqual(physical["region"], {"startLine": expected["line"], "startColumn": 3})
            self.assertFalse(run["invocations"][0]["executionSuccessful"])
            self.assertEqual(run["invocations"][0]["exitCode"], 2)

    def test_sarif_artifact_locations_are_rfc3986_uris(self) -> None:
        # SARIF 2.1.0 section 3.10.1: every URI-valued property is an RFC 3986
        # string, so ' ', '#', '?' and '%' in a file name must not read as URI
        # syntax (a fragment, a query, an escape). Section 3.10.2: file URIs
        # start with file:///. Primary locations and taint code flows agree.
        from urllib.parse import unquote, urlparse

        expected = {
            "/src/source #100%.py": "file:///src/source%20%23100%25.py",
            "/src/q?x=1.py": "file:///src/q%3Fx%3D1.py",
            "/src/sör.py": "file:///src/s%C3%B6r.py",
            "rel dir/a#b.py": "rel%20dir/a%23b.py",
            "plain/ok.py": "plain/ok.py",
            # An already encoded file URI is kept, not encoded again.
            "file:///src/encoded%20name.py": "file:///src/encoded%20name.py",
        }
        findings = [{"rule": "py.sql", "path": name, "line": line, "col": 1, "severity": "critical",
                     "message": "unsafe SQL",
                     "extras": {"taint_path": [{"path": name, "line": line, "col": 1,
                                                "kind": "source", "label": "request"}]}}
                    for line, name in enumerate(expected, 1)]
        sarif = to_sarif({"language": "python", "findings": findings},
                         git_blob_base="https://example.test/o/r/blob/abc", git_top="/src")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(expected))
        for (name, uri), result in zip(expected.items(), results):
            with self.subTest(path=name):
                location = result["locations"][0]
                self.assertEqual(location["physicalLocation"]["artifactLocation"]["uri"], uri)
                flow = result["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
                self.assertEqual(flow["physicalLocation"]["artifactLocation"]["uri"], uri)
                parsed = urlparse(uri)
                self.assertEqual((parsed.query, parsed.fragment), ("", ""))
                if not name.startswith("file://"):
                    self.assertEqual(unquote(parsed.path), name)
                    self.assertEqual(uri, sarif_uri(name))
        permalinks = [result["locations"][0]["properties"]["permalink"] for result in results]
        # The permalink is a URL as well; its path is encoded exactly once.
        self.assertEqual(permalinks[0], "https://example.test/o/r/blob/abc/source%20%23100%25.py#L1")
        self.assertEqual(permalinks[3], "https://example.test/o/r/blob/abc/rel%20dir/a%23b.py#L4")
        self.assertEqual(permalinks[5], "https://example.test/o/r/blob/abc/encoded%20name.py#L6")

    def test_public_sarif_names_special_file_names_by_uri(self) -> None:
        from urllib.parse import unquote, urlparse

        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="ubs-sarif-uri-", dir=artifacts) as tmp:
            root = Path(tmp).resolve()
            project = root / "project"
            source = project / "sub dir" / "source #100%.py"
            source.parent.mkdir(parents=True)
            source.write_text("def run(value):\n    eval(value)\n", encoding="utf-8")
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith(("UBS_", "XDG_"))}
            env.update(NO_COLOR="1", UBS_NO_AUTO_UPDATE="1", UBS_NO_CACHE="1",
                       PYTHONDONTWRITEBYTECODE="1", XDG_DATA_HOME=str(root / "data"),
                       XDG_CACHE_HOME=str(root / "cache"))
            proc = subprocess.run([str(REPO_ROOT / "ubs"), "--ci", "--no-config", "--only=python",
                                   "--format=sarif", str(project)], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=180, check=False)
            detail = f"exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
            self.assertIn(proc.returncode, (0, 1), detail)
            uris = {location["physicalLocation"]["artifactLocation"]["uri"]
                    for run in decode_report(self, proc.stdout, detail)["runs"]
                    for result in run["results"] for location in result.get("locations", [])}
            self.assertIn(source.as_uri(), uris, detail)
            for uri in uris:
                parsed = urlparse(uri)
                self.assertEqual((parsed.scheme, parsed.query, parsed.fragment), ("file", "", ""), uri)
                self.assertTrue(Path(unquote(parsed.path)).is_file(), uri)

    def test_standalone_sarif_refuses_lost_or_corrupt_sink(self) -> None:
        from ubs_core.cli import main

        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="ubs-sarif-invalid-", dir=artifacts) as tmp:
            root = Path(tmp)
            summary = root / "summary.json"
            summary.write_text('{"language":"python","findings":[]}', encoding="utf-8")
            for name, contents in (("missing", None), ("truncated", '{"rule":'),
                                   ("invalid-record", '{"rule":"py.sql"}\n')):
                with self.subTest(case=name):
                    sink = root / name
                    if contents is not None:
                        sink.write_text(contents, encoding="utf-8")
                    output, error = io.StringIO(), io.StringIO()
                    with patch("sys.stdout", output), patch("sys.stderr", error):
                        status = main(["findings-sarif", "--combined", str(summary), "--findings", str(sink)])
                    self.assertEqual(status, 2)
                    self.assertEqual(output.getvalue(), "")
                    self.assertIn("findings-sarif:", error.getvalue())

    def test_to_sarif_builds_valid_runs_and_results(self) -> None:
        doc = {
            "version": "5.3.13",
            "scanners": [{"language": "python"}, {"language": "js"}],
            "findings": [
                {
                    "lang": "python",
                    "rule_id": "py.eval-exec",
                    "category_id": "py",
                    "severity": "critical",
                    "file": "src/a.py",
                    "line": 10,
                    "col": 5,
                    "message": "eval used",
                    "fingerprint": "abc123",
                    "suppressed": False,
                },
                {
                    "lang": "js",
                    "rule_id": "js.taint.xss",
                    "category_id": "js.taint",
                    "severity": "warning",
                    "file": "src/b.js",
                    "line": 20,
                    "col": 1,
                    "message": "xss risk",
                    "fingerprint": "def456",
                    "suppressed": False,
                },
            ],
        }
        sarif = to_sarif(doc, git_blob_base="https://github.com/repo/blob/sha", git_top="src")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 2)
        total_results = sum(len(r["results"]) for r in sarif["runs"])
        self.assertEqual(total_results, 2)

        py_run = next(r for r in sarif["runs"] if r["tool"]["driver"]["name"] == "ubs-python")
        self.assertEqual(len(py_run["results"]), 1)
        res = py_run["results"][0]
        self.assertEqual(res["ruleId"], "py.eval-exec")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 10)
        self.assertTrue(res["locations"][0]["properties"]["permalink"].startswith("https://github.com/repo/blob/sha/"))

    def test_swift_project_notes_survive_direct_and_merged_sarif(self) -> None:
        from ubs_core.swift_patterns.foundations import PATTERNS
        from ubs_core.swift_patterns.misc_cats import _packaging
        from ubs_core.swift_scan import ScanContext, _write_record, scan_patterns

        task_pattern = next(pattern for pattern in PATTERNS
                            if pattern.rule_id == "swift.concurrency.task-usages")
        with tempfile.TemporaryDirectory(prefix="ubs-project-notes-") as tmp:
            root = Path(tmp)
            source = root / "sample.swift"
            source.write_text("let value = 1\n", encoding="utf-8")
            ctx = ScanContext(files=[source], project_dir=root)
            sink = root / "swift.findings.json"
            with sink.open("w", encoding="utf-8") as stream:
                scan_patterns([task_pattern], ctx, stream, set())
                for record in _packaging(ctx):
                    _write_record(stream, record, set())
            records = list(load_sink(sink))
            expected = {
                "swift.concurrency.task-usages": "Task usages",
                "swift.packaging.no-manifest": "Package.swift not found in selected files",
            }
            self.assertEqual({record["rule"]: record["message"] for record in records}, expected)
            self.assertEqual(len(records), 2)
            for record in records:
                self.assertEqual((record["scope"], record["path"], record["line"],
                                  record["severity"], record["count"]),
                                 ("project", "", 0, "info", 0))
                self.assertIs(type(record["count"]), int)

            direct = to_sarif({"language": "swift", "findings": records})
            combined = root / "combined.json"
            totals = {"files": 1, "critical": 0, "warning": 0, "info": 0}
            combined.write_text(json.dumps({
                "scanners": [{"language": "swift", **totals, "status": "ok"}],
                "totals": totals,
            }), encoding="utf-8")
            self.assertEqual(merge(root, combined, project_dir=root), 2)
            merged = self.read_report(combined)
            self.assertEqual(merged["totals"], totals)
            for finding in merged["findings"]:
                self.assertEqual((finding["scope"], finding["file"], finding["line"], finding["count"]),
                                 ("project", "", 0, 0))
                self.assertIs(type(finding["count"]), int)
            for sarif in (direct, to_sarif(merged)):
                results = [result for run in sarif["runs"] for result in run["results"]]
                self.assertEqual({result["ruleId"]: result["message"]["text"] for result in results},
                                 expected)
                self.assertEqual(len(results), 2)
                for result in results:
                    self.assertEqual((result["kind"], result["level"]), ("informational", "none"))
                    self.assertEqual(result["properties"]["scope"], "project")
                    self.assertIs(type(result["properties"]["count"]), int)
                    self.assertEqual(result["properties"]["count"], 0)
                    self.assertNotIn("locations", result)

            baseline = root / "baseline.json"

            def check_new_only(label, baseline_records, expected_findings, expected_info):
                baseline.write_text(json.dumps({"findings": baseline_records}), encoding="utf-8")
                expected_totals = {**totals, "info": expected_info}
                for has_scanner in (True, False):
                    with self.subTest(baseline=label, has_scanner=has_scanner):
                        combined.write_text(json.dumps({
                            "scanners": [{"language": "swift", **totals, "status": "ok"}]
                            if has_scanner else [],
                            "totals": totals,
                            "status": "ok",
                        }), encoding="utf-8")
                        self.assertEqual(merge(root, combined, project_dir=root,
                                               baseline_path=baseline, new_only=True),
                                         len(expected_findings))
                        filtered = self.read_report(combined)
                        self.assertEqual(filtered["findings"], expected_findings)
                        self.assertEqual(filtered["totals"], expected_totals)
                        self.assertEqual(filtered["status"], "ok")
                        if has_scanner:
                            scanner = filtered["scanners"][0]
                            self.assertEqual({key: scanner[key] for key in expected_totals},
                                             expected_totals)
                        results = [result for run in to_sarif(filtered)["runs"]
                                   for result in run["results"]]
                        self.assertEqual([result["ruleId"] for result in results],
                                         [finding["rule_id"] for finding in expected_findings])
                        for finding, result in zip(expected_findings, results):
                            if finding.get("scope") == "project":
                                self.assertEqual((result["kind"], result["level"]),
                                                 ("informational", "none"))
                                self.assertEqual((result["properties"]["scope"],
                                                  result["properties"]["count"]), ("project", 0))
                                self.assertNotIn("locations", result)
                            else:
                                self.assertEqual(result["level"], "note")
                                self.assertNotIn("scope", result["properties"])
                                physical = result["locations"][0]["physicalLocation"]
                                self.assertEqual(physical["artifactLocation"]["uri"], sarif_uri(source))
                                self.assertEqual(physical["region"],
                                                 {"startLine": 1, "startColumn": 1})

            note_findings = merged["findings"]
            nonmatching = [{"fingerprint": "0000000000000000"}]
            self.assertNotIn(nonmatching[0]["fingerprint"],
                             {finding["fingerprint"] for finding in note_findings})
            check_new_only("empty", [], note_findings, 0)
            check_new_only("nonmatching", nonmatching, note_findings, 0)
            check_new_only("one note", note_findings[:1], note_findings[1:], 0)
            check_new_only("both notes", note_findings, [], 0)

            # The same rule with a real Task occurrence remains a located
            # source finding; it must not inherit the zero-count note marker.
            source.write_text("Task { operation() }\n", encoding="utf-8")
            ctx = ScanContext(files=[source], project_dir=root)
            with sink.open("w", encoding="utf-8") as stream:
                scan_patterns([task_pattern], ctx, stream, set())
            located = list(load_sink(sink))
            self.assertEqual(len(located), 1)
            self.assertEqual((located[0]["path"], located[0]["line"], located[0]["count"]),
                             (str(source), 1, 1))
            self.assertNotIn("scope", located[0])
            result = to_sarif({"language": "swift", "findings": located})["runs"][0]["results"][0]
            self.assertEqual(result["level"], "note")
            self.assertNotIn("kind", result)
            self.assertNotIn("scope", result["properties"])
            physical = result["locations"][0]["physicalLocation"]
            self.assertEqual(physical["artifactLocation"]["uri"], sarif_uri(source))
            self.assertEqual(physical["region"], {"startLine": 1, "startColumn": 1})

            # A retained source info occurrence still counts when a zero-count
            # project note survives beside it, or the baseline removes that note.
            with sink.open("a", encoding="utf-8") as stream:
                for record in _packaging(ctx):
                    _write_record(stream, record, set())
            totals = {**totals, "info": 1}
            combined.write_text(json.dumps({"scanners": [], "totals": totals}), encoding="utf-8")
            self.assertEqual(merge(root, combined, project_dir=root), 2)
            source_findings = self.read_report(combined)["findings"]
            self.assertEqual([finding["rule_id"] for finding in source_findings],
                             ["swift.packaging.no-manifest", "swift.concurrency.task-usages"])
            self.assertNotIn(nonmatching[0]["fingerprint"],
                             {finding["fingerprint"] for finding in source_findings})
            check_new_only("source plus note, empty", [], source_findings, 1)
            check_new_only("source plus note, nonmatching", nonmatching, source_findings, 1)
            check_new_only("old notes, new Task", note_findings, source_findings[1:], 1)
            check_new_only("known Task, new note", source_findings[1:], source_findings[:1], 0)

    def test_real_swift_project_aggregates_preserve_severity_and_new_only_counts(self) -> None:
        from ubs_core.swift_patterns.foundations import PATTERNS, _unawaited_async
        from ubs_core.swift_patterns.misc_cats import _packaging, _storyboards
        from ubs_core.swift_patterns.threading_perf import _filehandle_imbalance, _main_actor_presence
        from ubs_core.swift_scan import ScanContext, _write_record, scan_patterns

        task_pattern = next(pattern for pattern in PATTERNS
                            if pattern.rule_id == "swift.concurrency.task-usages")
        with tempfile.TemporaryDirectory(prefix="ubs-project-aggregates-") as tmp:
            root = Path(tmp)
            first = root / "first.swift"
            first.write_text(
                "import SwiftUI\nfunc first() async {}\nfunc second() async {}\n"
                "let firstHandle = try FileHandle(forReadingFrom: url)\n"
                "let secondHandle = try FileHandle(forReadingFrom: url)\n"
                "Task { operation() }\n", encoding="utf-8",
            )
            second = root / "second.swift"
            second.write_text(
                "import UIKit\nfunc third() async {}\n"
                "let thirdHandle = try FileHandle(forReadingFrom: url)\n"
                "firstHandle.close()\n", encoding="utf-8",
            )
            storyboards = [root / f"screen-{index}.storyboard" for index in range(6)]
            for storyboard in storyboards:
                storyboard.write_text("<document/>\n", encoding="utf-8")
            ctx = ScanContext(files=[first, second, *storyboards], project_dir=root)
            sink = root / "swift.findings.json"
            with sink.open("w", encoding="utf-8") as stream:
                scan_patterns([task_pattern], ctx, stream, set())
                for producer in (_unawaited_async, _filehandle_imbalance,
                                 _main_actor_presence, _storyboards, _packaging):
                    for record in producer(ctx):
                        _write_record(stream, record, set())
            records = list(load_sink(sink))
            expected = {
                "swift.concurrency.unawaited-async": ("info", 3, "Possible un-awaited async paths"),
                "swift.files.filehandle": ("warning", 2, "FileHandle open without matching close"),
                "swift.threading.main-actor": ("info", 2, "UI frameworks used but no @MainActor annotations found"),
                "swift.uisafety.storyboards": ("info", 6, "Many storyboards - consider modularization"),
            }
            aggregates = [record for record in records if record.get("scope") == "project_aggregate"]
            self.assertEqual(len(records), 6)
            self.assertEqual({record["rule"]: (record["severity"], record["count"], record["message"])
                              for record in aggregates}, expected)
            for record in aggregates:
                self.assertEqual((record["path"], record["line"]), ("", 0))
                self.assertIs(type(record["count"]), int)

            def check_sarif(document, expected_rules):
                results = [result for run in to_sarif(document)["runs"] for result in run["results"]]
                self.assertEqual([result["ruleId"] for result in results], expected_rules)
                for result in results:
                    rule = result["ruleId"]
                    if rule in expected:
                        severity, count, message = expected[rule]
                        self.assertEqual((result["kind"], result["level"]),
                                         ("fail", "warning" if severity == "warning" else "note"))
                        self.assertEqual(result["message"]["text"], message)
                        self.assertEqual((result["properties"]["scope"], result["properties"]["count"]),
                                         ("project_aggregate", count))
                        self.assertIs(type(result["properties"]["count"]), int)
                        self.assertNotIn("locations", result)
                    elif rule == "swift.packaging.no-manifest":
                        self.assertEqual((result["kind"], result["level"]), ("informational", "none"))
                        self.assertEqual((result["properties"]["scope"], result["properties"]["count"]),
                                         ("project", 0))
                        self.assertNotIn("locations", result)
                    else:
                        self.assertEqual(rule, "swift.concurrency.task-usages")
                        self.assertEqual(result["level"], "note")
                        self.assertNotIn("scope", result["properties"])
                        physical = result["locations"][0]["physicalLocation"]
                        self.assertEqual(physical["artifactLocation"]["uri"], sarif_uri(first))
                        self.assertEqual(physical["region"], {"startLine": 6, "startColumn": 1})

            check_sarif({"language": "swift", "findings": records}, [record["rule"] for record in records])
            totals = {"files": 8, "critical": 0, "warning": 2, "info": 12}
            combined = root / "combined.json"
            combined.write_text(json.dumps({"scanners": [], "totals": totals}), encoding="utf-8")
            self.assertEqual(merge(root, combined, project_dir=root), 6)
            merged = self.read_report(combined)
            self.assertEqual(merged["totals"], totals)
            all_findings = merged["findings"]
            baseline = root / "baseline.json"
            cases = [
                ("empty", [], all_findings, 2, 12),
                ("nonmatching", [{"fingerprint": "0000000000000000"}], all_findings, 2, 12),
            ]
            self.assertNotIn("0000000000000000", {finding["fingerprint"] for finding in all_findings})
            for rule, warning, info in (("swift.concurrency.unawaited-async", 2, 9),
                                        ("swift.files.filehandle", 0, 12)):
                known = [finding for finding in all_findings if finding["rule_id"] == rule]
                remaining = [finding for finding in all_findings if finding["rule_id"] != rule]
                cases.append((rule, known, remaining, warning, info))
            cases.append(("all aggregates", [finding for finding in all_findings
                                              if finding.get("scope") == "project_aggregate"],
                          [finding for finding in all_findings
                           if finding.get("scope") != "project_aggregate"], 0, 1))
            cases.append(("all findings", all_findings, [], 0, 0))
            for label, known, remaining, warning, info in cases:
                baseline.write_text(json.dumps({"findings": known}), encoding="utf-8")
                expected_totals = {**totals, "warning": warning, "info": info}
                for has_scanner in (True, False):
                    with self.subTest(baseline=label, has_scanner=has_scanner):
                        combined.write_text(json.dumps({
                            "scanners": [{"language": "swift", **totals}] if has_scanner else [],
                            "totals": totals,
                        }), encoding="utf-8")
                        self.assertEqual(merge(root, combined, project_dir=root,
                                               baseline_path=baseline, new_only=True), len(remaining))
                        filtered = self.read_report(combined)
                        self.assertEqual(filtered["findings"], remaining)
                        self.assertEqual(filtered["totals"], expected_totals)
                        if has_scanner:
                            scanner = filtered["scanners"][0]
                            self.assertEqual({key: scanner[key] for key in expected_totals}, expected_totals)
                        check_sarif(filtered, [finding["rule_id"] for finding in remaining])

    def test_project_note_validation_rejects_lossy_or_source_metadata(self) -> None:
        from ubs_core.swift_scan import _write_record

        valid = {
            "rule": "swift.packaging.no-manifest", "category": 20,
            "path": "", "line": 0, "severity": "info", "count": 0,
            "scope": "project", "message": "Package.swift not found in selected files",
        }
        invalid = [
            (key, value) for key, values in (
                ("path", ("source.swift", ".", " ", None)),
                ("file", ("source.swift",)),
                ("line", (1, -1, "0", "bad", False, 0.0, None)),
                ("severity", ("warning", "critical", "INFO", None)),
                ("count", (1, -1, "0", "bad", False, True, 0.0, None)),
            ) for value in values
        ]
        with tempfile.TemporaryDirectory(prefix="ubs-invalid-project-note-") as tmp:
            root = Path(tmp)
            combined = root / "combined.json"
            original = json.dumps({"scanners": [{"language": "swift"}], "totals": {"info": 0}})
            combined.write_text(original, encoding="utf-8")
            sink = root / "swift.findings.json"
            for key, value in [*invalid, ("count", "missing"), ("line", "missing")]:
                with self.subTest(key=key, value=value):
                    record = dict(valid)
                    if value == "missing":
                        record.pop(key)
                    else:
                        record[key] = value
                    with self.assertRaisesRegex(ValueError, "invalid project note"):
                        to_sarif({"language": "swift", "findings": [record]})
                    sink.write_text(json.dumps(record) + "\n", encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "invalid project note"):
                        merge(root, combined, project_dir=root)
                    self.assertEqual(combined.read_text(encoding="utf-8"), original)

                    if key in ("line", "count"):
                        # Swift's shared writer must preserve malformed numeric
                        # types until validation, rather than coercing them to 0.
                        stream = io.StringIO()
                        _write_record(stream, record, set())
                        sink.write_text(stream.getvalue(), encoding="utf-8")
                        forwarded = list(load_sink(sink))
                        self.assertEqual(len(forwarded), 1)
                        with self.assertRaisesRegex(ValueError, "invalid project note"):
                            to_sarif({"language": "swift", "findings": forwarded})

    def test_project_aggregate_contract_rejects_invalid_metadata_and_preserves_levels(self) -> None:
        from ubs_core.swift_scan import _write_record

        # Exercise the converter's three allowed severities, including critical
        # even though the current Swift aggregate producers emit info/warning.
        valid = {
            "rule": "swift.files.filehandle", "category": 8,
            "scope": "project_aggregate", "path": "", "line": 0,
            "severity": "warning", "count": 3, "message": "FileHandle open without matching close",
        }
        with tempfile.TemporaryDirectory(prefix="ubs-aggregate-contract-") as tmp:
            root = Path(tmp)
            sink = root / "swift.findings.json"
            combined = root / "combined.json"
            baseline = root / "baseline.json"
            baseline.write_text("[]", encoding="utf-8")
            for severity, level in (("info", "note"), ("warning", "warning"), ("critical", "error")):
                for suppressed in (False, True):
                    record = {**valid, "severity": severity, "suppressed": suppressed}
                    sink.write_text(json.dumps(record) + "\n", encoding="utf-8")
                    for has_scanner in (True, False):
                        with self.subTest(severity=severity, suppressed=suppressed, has_scanner=has_scanner):
                            original_totals = {"files": 1, "critical": 0, "warning": 0, "info": 0}
                            original_totals[severity] = 0 if suppressed else 3
                            combined.write_text(json.dumps({
                                "scanners": [{"language": "swift", **original_totals}] if has_scanner else [],
                                "totals": original_totals,
                            }), encoding="utf-8")
                            self.assertEqual(merge(root, combined, baseline_path=baseline, new_only=True), 1)
                            merged = self.read_report(combined)
                            expected_totals = {**original_totals, severity: 0 if suppressed else 3}
                            self.assertEqual(merged["totals"], expected_totals)
                            if has_scanner:
                                scanner = merged["scanners"][0]
                                self.assertEqual({key: scanner[key] for key in expected_totals}, expected_totals)
                            for document in ({"language": "swift", "findings": [record]}, merged):
                                result = to_sarif(document)["runs"][0]["results"][0]
                                self.assertEqual((result["kind"], result["level"]), ("fail", level))
                                self.assertEqual((result["properties"]["scope"], result["properties"]["count"]),
                                                 ("project_aggregate", 3))
                                self.assertIs(type(result["properties"]["count"]), int)
                                self.assertEqual(result["properties"]["suppressed"], suppressed)
                                self.assertNotIn("locations", result)

            invalid = [
                (key, value) for key, values in (
                    ("path", ("source.swift", ".", " ", None)),
                    ("file", ("source.swift", ".", " ", None)),
                    ("line", (1, -1, "0", False, 0.0, None)),
                    ("severity", ("none", "INFO", "error", None)),
                    ("count", (0, -1, "3", "bad", False, True, 3.0, None)),
                ) for value in values
            ]
            original = json.dumps({"scanners": [{"language": "swift"}], "totals": {"warning": 3}})
            for key, value in [*invalid, ("count", "missing"), ("line", "missing")]:
                with self.subTest(key=key, value=value):
                    record = dict(valid)
                    if value == "missing":
                        record.pop(key)
                    else:
                        record[key] = value
                    with self.assertRaisesRegex(ValueError, "invalid project aggregate"):
                        to_sarif({"language": "swift", "findings": [record]})
                    sink.write_text(json.dumps(record) + "\n", encoding="utf-8")
                    for new_only in (False, True):
                        combined.write_text(original, encoding="utf-8")
                        with self.assertRaisesRegex(ValueError, "invalid project aggregate"):
                            merge(root, combined, baseline_path=baseline, new_only=new_only)
                        self.assertEqual(combined.read_text(encoding="utf-8"), original)
                    if key in ("line", "count"):
                        stream = io.StringIO()
                        _write_record(stream, record, set())
                        sink.write_text(stream.getvalue(), encoding="utf-8")
                        forwarded = list(load_sink(sink))
                        self.assertEqual(len(forwarded), 1)
                        with self.assertRaisesRegex(ValueError, "invalid project aggregate"):
                            to_sarif({"language": "swift", "findings": forwarded})

    def test_ast_reports_preserve_counter_totals_locations_and_baseline_filtering(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-ast-report-") as tmp:
            root = Path(tmp)
            source = root / "sample.rb"
            source.write_text("value == nil\n", encoding="utf-8")
            ast_finding = {
                "rule": "rb.nil-eq.eq", "path": str(source), "line": 1, "col": 1,
                "severity": "warning", "message": "Prefer nil?", "suppressed": False,
            }
            summary = {
                "language": "ruby", "files": 1, "critical": 0, "warning": 0, "info": 0,
                "extras": {"ast_findings": [ast_finding]},
            }
            combined = root / "combined.json"
            original = {"scanners": [summary], "totals": {"files": 1, "critical": 0, "warning": 0, "info": 0}}
            combined.write_text(json.dumps(original), encoding="utf-8")
            self.assertEqual(merge(root, combined, project_dir=root), 0)
            doc = self.read_report(combined)
            self.assertEqual(doc["findings"], [])
            self.assertEqual(doc["totals"], original["totals"])
            self.assertEqual(doc["scanners"][0]["warning"], 0)
            ast_records = doc["scanners"][0]["extras"]["ast_findings"]
            self.assertEqual(len(ast_records), 1)
            self.assertTrue(ast_records[0]["fingerprint"])
            sarif = to_sarif(doc, git_remote="https://example.invalid/repo", git_commit="revision")
            runs = {run["tool"]["driver"]["name"]: run for run in sarif["runs"]}
            self.assertEqual(runs["ubs-ruby-heuristics"]["results"], [])
            result = runs["ubs-ruby-ast"]["results"][0]
            self.assertEqual(result["ruleId"], "rb.nil-eq.eq")
            self.assertEqual(result["level"], "warning")
            location = result["locations"][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], sarif_uri(source))
            self.assertEqual(location["region"], {"startLine": 1, "startColumn": 1})
            self.assertEqual(runs["ubs-ruby-ast"]["versionControlProvenance"][0]["revisionId"], "revision")

            baseline = root / "baseline.json"
            baseline.write_text(json.dumps(doc), encoding="utf-8")
            combined.write_text(json.dumps(original), encoding="utf-8")
            self.assertEqual(merge(root, combined, project_dir=root, baseline_path=baseline, new_only=True), 0)
            filtered = self.read_report(combined)
            self.assertEqual(filtered["scanners"][0]["extras"]["ast_findings"], [])
            self.assertEqual(sum(len(run["results"]) for run in to_sarif(filtered)["runs"]), 0)
            original["scanners"][0]["extras"]["ast_findings"].append({**ast_finding, "rule": "rb.new-rule"})
            combined.write_text(json.dumps(original), encoding="utf-8")
            self.assertEqual(merge(root, combined, project_dir=root, baseline_path=baseline, new_only=True), 0)
            added = self.read_report(combined)
            self.assertEqual([r["rule_id"] for r in added["scanners"][0]["extras"]["ast_findings"]], ["rb.new-rule"])
            self.assertEqual(added["totals"]["warning"], 0)

    def test_direct_ast_report_and_malformed_evidence(self) -> None:
        record = {"rule": "rb.rule", "path": "sample.rb", "line": 2, "severity": "critical", "message": "hazard"}
        direct = {"language": "ruby", "extras": {"ast_findings": [record]}}
        runs = to_sarif(direct)["runs"]
        self.assertEqual([run["tool"]["driver"]["name"] for run in runs], ["ubs-ruby-heuristics", "ubs-ruby-ast"])
        self.assertEqual(runs[1]["results"][0]["level"], "error")
        for invalid in ({}, [None], "findings"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "ast_findings"):
                to_sarif({"language": "ruby", "extras": {"ast_findings": invalid}})

    def test_to_sarif_partial_status_invocations(self) -> None:
        doc = {
            "version": "5.3.13",
            "status": "partial",
            "failed_modules": [{"language": "golang", "status": "timeout", "message": "timed out"}],
            "scanners": [{"language": "golang"}],
            "findings": [],
        }
        sarif = to_sarif(doc)
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), 0)
        self.assertIn("invocations", run)
        inv = run["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        self.assertEqual(inv["toolExecutionNotifications"][0]["descriptor"]["id"], "ubs/module-timeout")

    def test_sarif_preserves_standalone_and_unlisted_failure_reasons(self) -> None:
        finding = {"rule": "py.security.sql-injection", "severity": "critical",
                   "path": "sample.py", "line": 2, "message": "known SQL bug"}
        for status in ("partial", "error", "ok"):
            for combined in (False, True):
                with self.subTest(status=status, combined=combined):
                    summary = {"language": "python", "status": status,
                               "module_error": "ANALYZER_ERROR", "message": "SQLFlowLimit: incomplete",
                               "findings": [finding]}
                    document = {"status": "ok", "scanners": [summary],
                                "findings": [dict(finding, language="python")]} if combined else summary
                    report = to_sarif(document)
                    self.assertEqual(sum(len(run["results"]) for run in report["runs"]), 1)
                    invocation = report["runs"][0]["invocations"][0]
                    self.assertIs(invocation["executionSuccessful"], False)
                    self.assertEqual(invocation["exitCode"], 2)
                    notices = invocation["toolExecutionNotifications"]
                    self.assertEqual(len(notices), 1)
                    self.assertIn("SQLFlowLimit: incomplete", notices[0]["message"]["text"])
                    expected = "partial" if status == "partial" else "error"
                    self.assertEqual(notices[0]["descriptor"]["id"], "ubs/module-" + expected)
        complete = to_sarif({"language": "python", "status": "ok", "findings": [finding]})
        self.assertNotIn("invocations", complete["runs"][0])
        root_failure = {"status": "ok", "module_error": "ANALYZER_ERROR",
                        "message": "root analysis failed", "scanners": [{"language": "python", "status": "ok"}],
                        "findings": [dict(finding, language="python")]}
        invocation = to_sarif(root_failure)["runs"][0]["invocations"][0]
        self.assertIs(invocation["executionSuccessful"], False)
        self.assertEqual(invocation["toolExecutionNotifications"][0]["message"]["text"],
                         "unknown: error — root analysis failed")

    def test_sarif_emits_partial_fingerprints(self) -> None:
        doc = {
            "version": "5.3.13",
            "findings": [
                {
                    "lang": "python",
                    "rule_id": "py.eval-exec",
                    "severity": "critical",
                    "file": "src/a.py",
                    "line": 10,
                    "fingerprint": "abc1234567890123",
                }
            ],
        }
        sarif = to_sarif(doc)
        res = sarif["runs"][0]["results"][0]
        self.assertIn("partialFingerprints", res)
        self.assertEqual(res["partialFingerprints"]["ubs/v1"], "abc1234567890123")

    def test_normalize_statement_invariance(self) -> None:
        from ubs_core.findings_merge import normalize_statement
        stmt1 = "    result = 1 / 0  # division by zero"
        stmt2 = "answer = 1 / 0 // zero div"
        self.assertEqual(normalize_statement(stmt1), "_ID_ = 1 / 0")
        self.assertEqual(normalize_statement(stmt2), "_ID_ = 1 / 0")

    def test_baseline_filtering_new_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-base-") as tmp:
            tmp_dir = Path(tmp)
            sink = tmp_dir / "python.findings.json"
            sink.write_text(SINK_PY, encoding="utf-8")
            combined = tmp_dir / "combined.json"
            counts = {"files": 1, "critical": 0, "warning": 1, "info": 0}
            summary = {"scanners": [{"language": "python", **counts}], "totals": counts}
            combined.write_text(json.dumps(summary), encoding="utf-8")

            # First merge: save as baseline
            merge(tmp_dir, combined)
            base_doc = self.read_report(combined)
            base_file = tmp_dir / "baseline.json"
            base_file.write_text(json.dumps(base_doc), encoding="utf-8")

            # Second merge with new_only=True and same finding: should filter out
            combined2 = tmp_dir / "combined2.json"
            combined2.write_text(json.dumps(summary), encoding="utf-8")
            count = merge(tmp_dir, combined2, baseline_path=base_file, new_only=True)
            self.assertEqual(count, 0)
            doc2 = self.read_report(combined2)
            self.assertEqual(doc2["findings"], [])
            self.assertEqual(doc2["totals"]["critical"], 0)
            self.assertEqual(doc2["totals"]["warning"], 0)

            # Add a second genuinely new finding
            sink2_content = SINK_PY + json.dumps({
                "rule": "python.security.eval",
                "path": "src/new_eval.py",
                "line": 5,
                "severity": "critical",
                "message": "eval execution",
            }) + "\n"
            sink.write_text(sink2_content, encoding="utf-8")
            combined3 = tmp_dir / "combined3.json"
            counts = {"files": 2, "critical": 1, "warning": 1, "info": 0}
            summary = {"scanners": [{"language": "python", **counts}], "totals": counts}
            combined3.write_text(json.dumps(summary), encoding="utf-8")
            count = merge(tmp_dir, combined3, baseline_path=base_file, new_only=True)
            self.assertEqual(count, 1)
            doc3 = self.read_report(combined3)
            self.assertEqual(len(doc3["findings"]), 1)
            self.assertEqual(doc3["findings"][0]["rule_id"], "python.security.eval")
            self.assertEqual(doc3["totals"]["critical"], 1)


class RustFindingsDispatchIntegrationTests(unittest.TestCase):
    """Exercise Rust's canonical ledger through the actual meta-runner."""

    def setUp(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="ubs-rust-findings-", dir=artifacts))
        self.project = self.root / "project"
        self.project.mkdir()
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("UBS_", "XDG_"))}
        self.env.update(NO_COLOR="1", UBS_NO_AUTO_UPDATE="1", UBS_ENABLE_AUTO_UPDATE="0",
                        UBS_NO_CACHE="1", UBS_KEEP_TEMP="1", UBS_ALLOW_PARTIAL="0",
                        PYTHONDONTWRITEBYTECODE="1")
        for key in ("XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "TMPDIR"):
            path = self.root / key.lower()
            path.mkdir()
            self.env[key] = str(path)

    def invoke(self, label, command, env=None):
        started = time.monotonic()
        print(f"[rust-findings:{label}] RUN {shlex.join(command)}", flush=True)
        proc = subprocess.run(command, cwd=self.project, env=env or self.env,
                              capture_output=True, text=True, timeout=180, check=False)
        (self.root / f"{label}.stdout").write_text(proc.stdout, encoding="utf-8")
        (self.root / f"{label}.stderr").write_text(proc.stderr, encoding="utf-8")
        (self.root / f"{label}.receipt.json").write_text(json.dumps({
            "command": command, "exit_code": proc.returncode,
            "elapsed_seconds": time.monotonic() - started,
        }), encoding="utf-8")
        return proc

    def scan(self, label, *arguments, fmt="json", env=None):
        command = [str(REPO_ROOT / "ubs"), "--ci", "--no-config", "--no-cache",
                   "--no-cargo", "--ignore-file=/dev/null", "--only=rust"]
        if fmt != "text":
            command.append("--format=" + fmt)
        return self.invoke(label, [*command, *arguments, str(self.project)], env)

    def read_json(self, path):
        return decode_report(self, path.read_text(encoding="utf-8"), str(path))

    def read_jsonl(self, text):
        return [decode_report(self, row) for row in text.splitlines() if row.strip()]

    def test_real_rust_findings_survive_all_combined_formats_and_exports(self) -> None:
        source = self.project / "secrets.rs"
        source.write_text("".join(
            f"pub fn authenticate_{index}(password: &str, candidate: &str) -> bool {{\n"
            "    password == candidate\n}\n" for index in range(8)), encoding="utf-8")
        rule = "rust.security.constant-time-compare"
        expected = {(rule, source.name, 2 + 3 * index, "critical") for index in range(8)}

        def identities(records, raw=False):
            return {(row["rule" if raw else "rule_id"],
                     Path(row["path" if raw else "file"]).name,
                     row["line"], row["severity"])
                    for row in records if row.get("rule" if raw else "rule_id") == rule}

        ledger = self.root / "module.ndjson"
        preview = self.root / "module-preview.json"
        module = self.invoke("module", [
            "bash", str(REPO_ROOT / "modules" / "ubs-rust.sh"), "--ci", "--no-cargo",
            "--format=json", f"--report-json={ledger}", f"--emit-findings-json={preview}",
            str(self.project),
        ])
        self.assertEqual(module.returncode, 1, module.stdout + module.stderr)
        raw = self.read_jsonl(ledger.read_text(encoding="utf-8"))
        self.assertEqual(identities(raw, raw=True), expected)
        aggregates = [row for row in self.read_json(preview)["findings"]
                      if row["severity"] == "critical" and row["count"] == 8]
        self.assertTrue(aggregates)
        self.assertEqual(len(aggregates[0]["samples"]), 3)

        for fmt in ("json", "jsonl", "sarif", "text"):
            with self.subTest(format=fmt):
                report = self.root / f"{fmt}-report.json"
                beads = self.root / f"{fmt}-beads.jsonl"
                proc = self.scan(fmt, f"--report-json={report}", f"--beads-jsonl={beads}", fmt=fmt)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                doc = self.read_json(report)
                self.assertEqual(doc["status"], "ok")
                self.assertEqual(doc["failed_modules"], [])
                scanner = next(row for row in doc["scanners"] if row["language"] == "rust")
                self.assertIs(scanner["findings_sink"], True)
                self.assertEqual(scanner["critical"], 8)
                self.assertEqual(doc["totals"]["critical"], 8)
                self.assertEqual(identities(doc["findings"]), expected)
                relevant = [row for row in doc["findings"] if row["rule_id"] == rule]
                self.assertEqual(len(relevant), 8)
                self.assertTrue(all(row["message"] and len(row["fingerprint"]) == 16 for row in relevant))
                beads_rows = self.read_jsonl(beads.read_text(encoding="utf-8"))
                self.assertEqual(identities([row for row in beads_rows if row["type"] == "finding"]), expected)
                if fmt == "json":
                    primary = decode_report(self, proc.stdout)
                    for key in ("status", "totals", "findings"):
                        self.assertEqual(primary[key], doc[key])
                elif fmt == "jsonl":
                    self.assertEqual(identities([row for row in self.read_jsonl(proc.stdout)
                                                 if row["type"] == "finding"]), expected)
                elif fmt == "sarif":
                    sarif = decode_report(self, proc.stdout)
                    results = [row for run in sarif["runs"] for row in run["results"]
                               if row["ruleId"] == rule]
                    actual = set()
                    fingerprints = {row["line"]: row["fingerprint"] for row in relevant}
                    for row in results:
                        location = row["locations"][0]["physicalLocation"]
                        line = location["region"]["startLine"]
                        actual.add((row["ruleId"], Path(unquote(location["artifactLocation"]["uri"])).name,
                                    line, {"error": "critical", "warning": "warning", "note": "info"}[row["level"]]))
                        self.assertEqual(row["partialFingerprints"]["ubs/v1"], fingerprints[line])
                    self.assertEqual(actual, expected)

        source.write_text("use std::sync::Mutex;\n"
                          "pub fn read(lock: &Mutex<i32>) -> i32 {\n"
                          "    *lock.lock().unwrap()\n}\n", encoding="utf-8")
        for strict in (False, True):
            proc = self.scan("warning-strict" if strict else "warning-default",
                             *(["--fail-on-warning"] if strict else []))
            self.assertEqual(proc.returncode, 1 if strict else 0, proc.stdout + proc.stderr)
            doc = decode_report(self, proc.stdout)
            self.assertEqual(doc["status"], "ok")
            self.assertTrue(any(row["severity"] == "warning" and row["line"] == 3
                                for row in doc["findings"]))
        source.write_text("pub fn identity(value: i32) -> i32 { value }\n", encoding="utf-8")
        proc = self.scan("clean", "--fail-on-warning")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        doc = decode_report(self, proc.stdout)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual((doc["totals"]["critical"], doc["totals"]["warning"]), (0, 0))

    def test_public_schemas_describe_and_validate_canonical_findings(self) -> None:
        from jsonschema import Draft202012Validator

        schemas = {}
        for fmt in ("json", "jsonl"):
            proc = self.invoke("schema-" + fmt, [str(REPO_ROOT / "ubs"), "--schema=" + fmt])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            schemas[fmt] = decode_report(self, proc.stdout)
            Draft202012Validator.check_schema(schemas[fmt])
        schema = schemas["json"]
        properties = schema["$defs"]["report"]["properties"]
        self.assertIn("findings", properties)
        self.assertEqual(properties["findings"]["type"], "array")
        item = properties["findings"]["items"]
        if "$ref" in item:
            item = schema["$defs"][item["$ref"].rsplit("/", 1)[-1]]
        fields = {"lang", "rule_id", "category_id", "severity", "file", "line", "col",
                  "message", "fingerprint", "suppressed", "scope", "count", "extras"}
        self.assertTrue(fields <= item["properties"].keys())
        self.assertEqual(schema["$defs"]["scanner"]["properties"]["findings_sink"]["type"], "boolean")
        line_properties = schemas["jsonl"]["$defs"]["finding_line"]["properties"]
        self.assertTrue((fields - {"lang"} | {"language"}) <= line_properties.keys())

        finding = {"lang": "rust", "rule_id": "rust.example", "severity": "warning",
                   "file": "source.rs", "line": 2, "col": 1, "message": "example",
                   "fingerprint": "0123456789abcdef", "suppressed": False}
        counts = {"files": 1, "critical": 0, "warning": 1, "info": 0}
        report = {"project": ".", "timestamp": "2026-01-01T00:00:00Z", "status": "ok",
                  "failed_modules": [], "totals": counts, "findings": [finding],
                  "scanners": [{"language": "rust", "status": "ok", "findings_sink": True, **counts}]}
        jsonl = {key: value for key, value in finding.items() if key != "lang"}
        jsonl.update(type="finding", project=".", language="rust", title="example", count=1)
        validators = {fmt: Draft202012Validator(doc) for fmt, doc in schemas.items()}
        validators["json"].validate(report)
        validators["jsonl"].validate(jsonl)
        for key, invalid in (("rule_id", 1), ("file", []), ("line", "2"),
                             ("severity", "unknown"), ("suppressed", "false")):
            with self.subTest(field=key):
                bad_report = {**report, "findings": [{**finding, key: invalid}]}
                self.assertFalse(validators["json"].is_valid(bad_report))
                self.assertFalse(validators["jsonl"].is_valid({**jsonl, key: invalid}))

    def test_missing_v2_rust_ledger_is_incomplete_not_a_successful_empty_report(self) -> None:
        (self.project / "probe.rs").write_text("pub fn identity(value: i32) -> i32 { value }\n", encoding="utf-8")
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "ubs-rust"
        stub.write_text(r'''#!/usr/bin/env bash
if [[ "${1:-}" == --help ]]; then echo 'contract: v2'; exit 0; fi
format=text
report=
mode="${UBS_TEST_RUST_LEDGER_MODE:-missing}"
warning=1
for arg in "$@"; do
  case "$arg" in
    --format=*) format="${arg#*=}" ;;
    --report-json=*) report="${arg#*=}" ;;
  esac
done
[[ "$mode" == aggregate ]] && warning=3
[[ "$mode" == clean-* ]] && warning=0
if [[ -n "$report" ]]; then
  case "$mode" in
    missing|clean-missing) ;;
    empty|clean-empty) : > "$report" ;;
    summary) printf '%s\n' '{"language":"rust","files":1,"critical":0,"warning":1,"info":0}' > "$report" ;;
    suppressed) printf '%s\n' '{"rule":"rust.ledger-probe","path":"probe.rs","line":1,"severity":"warning","suppressed":true}' > "$report" ;;
    zero-project) printf '%s\n' '{"rule":"rust.ledger-probe","path":"","line":0,"severity":"info","scope":"project","count":0}' > "$report" ;;
    zero-aggregate) printf '%s\n' '{"rule":"rust.ledger-probe","path":"","line":0,"severity":"warning","scope":"project_aggregate","count":0}' > "$report" ;;
    info-only) printf '%s\n' '{"rule":"rust.ledger-probe","path":"probe.rs","line":1,"severity":"info"}' > "$report" ;;
    default-severity) printf '%s\n' '{"rule":"rust.ledger-probe","path":"probe.rs","line":1,"message":"evidence"}' > "$report" ;;
    aggregate) printf '%s\n' '{"rule":"rust.ledger-probe","path":"","line":0,"severity":"warning","scope":"project_aggregate","count":3,"message":"evidence"}' > "$report" ;;
    valid) printf '%s\n' '{"rule":"rust.ledger-probe","path":"probe.rs","line":1,"severity":"warning","message":"evidence"}' > "$report" ;;
  esac
fi
if [[ "$format" == json ]]; then
  printf '{"language":"rust","project":".","files":1,"critical":0,"warning":%s,"info":0,"timestamp":"2026-01-01T00:00:00Z","status":"ok"}\n' "$warning"
else
  printf 'UBS module: rust (contract v2)\nFiles scanned: 1\nCritical issues: 0\nWarning issues: %s\nInfo items: 0\n' "$warning"
fi
''', encoding="utf-8")
        stub.chmod(0o755)
        env = {**self.env, "PATH": str(bin_dir) + os.pathsep + self.env.get("PATH", "")}
        cases = (("missing", "json"), ("empty", "jsonl"), ("summary", "sarif"), ("missing", "text"),
                 ("suppressed", "json"), ("zero-project", "json"), ("zero-aggregate", "json"), ("info-only", "json"))
        for mode, fmt in cases:
            with self.subTest(mode=mode, format=fmt):
                label = f"lost-{mode}-{fmt}"
                report = self.root / f"{label}.json"
                proc = self.scan(label, f"--report-json={report}", fmt=fmt,
                                 env={**env, "UBS_TEST_RUST_LEDGER_MODE": mode})
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                doc = self.read_json(report)
                self.assertNotEqual(doc["status"], "ok")
                scanner = next(row for row in doc["scanners"] if row["language"] == "rust")
                self.assertEqual(scanner["warning"], 1)
                self.assertEqual(scanner["module_error"], "MODULE_MISSING_FINDINGS")
                self.assertTrue(any(row.get("module_error") == "MODULE_MISSING_FINDINGS"
                                    for row in doc["failed_modules"]))
                if fmt == "jsonl":
                    self.assertTrue(any(row.get("status") == "partial" for row in self.read_jsonl(proc.stdout)))
                elif fmt == "sarif":
                    sarif = decode_report(self, proc.stdout)
                    self.assertTrue(any(inv.get("executionSuccessful") is False
                                        for run in sarif["runs"] for inv in run.get("invocations", [])))
                print(f"[rust-findings:{label}] PASS", flush=True)

        for mode in ("valid", "default-severity", "aggregate", "clean-empty", "clean-missing"):
            with self.subTest(control=mode):
                proc = self.scan("control-" + mode, env={**env, "UBS_TEST_RUST_LEDGER_MODE": mode})
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                doc = decode_report(self, proc.stdout)
                self.assertEqual(doc["status"], "ok")
                self.assertEqual(doc["failed_modules"], [])
                expected = 0 if mode.startswith("clean-") else 3 if mode == "aggregate" else 1
                self.assertEqual(doc["totals"]["warning"], expected)
                if expected:
                    self.assertTrue(any(row["rule_id"] == "rust.ledger-probe" for row in doc["findings"]))
        proc = self.scan("plain-text", fmt="text", env={**env, "UBS_TEST_RUST_LEDGER_MODE": "missing"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        (self.project / "buggy.py").write_text("def run(user):\n    return eval(user)\n", encoding="utf-8")
        proc = self.scan("mixed", "--only=python,rust",
                         env={**env, "ENABLE_UV_TOOLS": "0", "UBS_TEST_RUST_LEDGER_MODE": "missing"})
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        doc = decode_report(self, proc.stdout)
        scanner = next(row for row in doc["scanners"] if row["language"] == "rust")
        self.assertEqual(scanner["warning"], 1)
        self.assertEqual(scanner["module_error"], "MODULE_MISSING_FINDINGS")
        self.assertTrue(any(row["lang"] == "python" and row["rule_id"] == "py.security.eval-exec-usage"
                            and row["line"] == 2 and row["severity"] == "critical" for row in doc["findings"]))


class FindingsMergeFailureIntegrationTests(unittest.TestCase):
    """Drive the real runner with a module whose ledger fails validation."""

    def test_default_text_baseline_filters_existing_bugs_and_keeps_new_ones(self) -> None:
        started = time.monotonic()
        print("[findings-merge-text-baseline] RUN real bash scanner", flush=True)
        with tempfile.TemporaryDirectory(prefix="ubs-fm-text-baseline-") as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            source = project / "existing.sh"
            source.write_text('#!/bin/bash\neval "$command"\n', encoding="utf-8")
            baseline = root / "baseline.json"
            env = {**os.environ, "NO_COLOR": "1", "UBS_NO_AUTO_UPDATE": "1", "UBS_ENABLE_AUTO_UPDATE": "0",
                   "UBS_NO_CACHE": "1", "UBS_ALLOW_PARTIAL": "0"}

            def scan(*args):
                return subprocess.run([str(REPO_ROOT / "ubs"), "--ci", "--only=bash", *args, str(project)],
                                      cwd=root, env=env, capture_output=True, text=True, timeout=120, check=False)

            initial = scan(f"--save-baseline={baseline}")
            self.assertEqual(initial.returncode, 1, initial.stdout + initial.stderr)
            known = decode_report(self, baseline.read_text(encoding="utf-8"), "saved baseline")
            self.assertTrue(any(f["rule_id"] == "bash.security.eval_variable" for f in known["findings"]), known)
            unchanged = scan("--format=json", f"--baseline={baseline}", "--new-only")
            self.assertEqual(unchanged.returncode, 0, unchanged.stdout + unchanged.stderr)
            self.assertEqual(decode_report(self, unchanged.stdout)["findings"], [])
            unchanged_text = scan(f"--baseline={baseline}", "--new-only")
            self.assertEqual(unchanged_text.returncode, 0, unchanged_text.stdout + unchanged_text.stderr)
            self.assertNotIn("bash.security.eval_variable", unchanged_text.stdout)
            (project / "new.sh").write_text('#!/bin/bash\neval "$other"\n', encoding="utf-8")
            changed = scan("--format=json", f"--baseline={baseline}", "--new-only")
            self.assertEqual(changed.returncode, 1, changed.stdout + changed.stderr)
            findings = decode_report(self, changed.stdout)["findings"]
            self.assertTrue(any(f["rule_id"] == "bash.security.eval_variable" for f in findings), findings)
            self.assertTrue(all(Path(f["file"]).name == "new.sh" for f in findings), findings)
            changed_text = scan(f"--baseline={baseline}", "--new-only")
            self.assertEqual(changed_text.returncode, 1, changed_text.stdout + changed_text.stderr)
            self.assertIn("new.sh:2", changed_text.stdout)
            self.assertNotIn("existing.sh:2", changed_text.stdout)
            self.assertEqual(changed_text.stdout.count("bash.security.eval_variable"), 1)
        print(f"[findings-merge-text-baseline] PASS ({time.monotonic() - started:.2f}s)", flush=True)

    def test_staged_text_baseline_restores_paths_and_uses_snapshot_fingerprints(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-fm-staged-baseline-") as tmp:
            root = Path(tmp)
            project = root / "project"
            (project / "src").mkdir(parents=True)
            source = project / "src" / "active.sh"
            source.write_text('#!/bin/bash\neval "$command"\n', encoding="utf-8")
            for args in (["init", "-b", "main"], ["add", "src/active.sh"]):
                subprocess.run(["git", "-C", str(project), *args], capture_output=True,
                               text=True, check=True, timeout=30)
            source.write_text("#!/bin/bash\ntrue\n", encoding="utf-8")
            baseline = root / "baseline.json"
            env = {**os.environ, "NO_COLOR": "1", "UBS_NO_AUTO_UPDATE": "1", "UBS_ENABLE_AUTO_UPDATE": "0",
                   "UBS_NO_CACHE": "1", "UBS_ALLOW_PARTIAL": "0"}

            def scan(*args):
                return subprocess.run([str(REPO_ROOT / "ubs"), "--ci", "--only=bash", "--staged",
                                       *args, str(project)], cwd=root, env=env, capture_output=True,
                                      text=True, timeout=120, check=False)

            initial = scan(f"--save-baseline={baseline}")
            self.assertEqual(initial.returncode, 1, initial.stdout + initial.stderr)
            findings = decode_report(self, baseline.read_text(encoding="utf-8"), "staged baseline")["findings"]
            self.assertTrue(findings)
            self.assertTrue(all(Path(f["file"]) == source for f in findings), findings)
            unchanged = scan("--format=json", f"--baseline={baseline}", "--new-only")
            self.assertEqual(unchanged.returncode, 0, unchanged.stdout + unchanged.stderr)
            self.assertEqual(decode_report(self, unchanged.stdout)["findings"], [])

    def test_failed_combined_report_is_never_published_or_reused(self) -> None:
        real_jq = shutil.which("jq")
        self.assertIsNotNone(real_jq)
        with tempfile.TemporaryDirectory(prefix="ubs-combined-writer-") as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            (project / "sample.py").write_text("value = 1\n", encoding="utf-8")
            shim = root / "jq"
            shim.write_text(
                '#!/bin/sh\nprevious=""\nfor arg do\n'
                '  if [ "$previous" = "--slurpfile" ] && [ "$arg" = "$UBS_TEST_WRITE_FAILURE" ]; then\n'
                """    printf '{"incomplete":'\n    exit 5\n  fi\n  previous="$arg"\ndone\n"""
                'exec "$UBS_TEST_REAL_JQ" "$@"\n', encoding="utf-8")
            shim.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                   "UBS_TEST_REAL_JQ": real_jq, "UBS_NO_AUTO_UPDATE": "1",
                   "UBS_ENABLE_AUTO_UPDATE": "0", "UBS_NO_CACHE": "1", "UBS_ALLOW_PARTIAL": "1"}
            for failed_stage in ("previews", "failures"):
                for fmt in ("json", "jsonl", "sarif"):
                    with self.subTest(stage=failed_stage, format=fmt):
                        report = root / "report.json"
                        baseline = root / "baseline.json"
                        for target in (report, baseline):
                            target.write_bytes(b'{"sentinel":true}\n')
                        proc = subprocess.run(
                            [str(REPO_ROOT / "ubs"), "--only=python", "--ci", f"--format={fmt}",
                             f"--report-json={report}", f"--save-baseline={baseline}", str(project)],
                            cwd=root, env={**env, "UBS_TEST_WRITE_FAILURE": failed_stage},
                            text=True, capture_output=True, timeout=120)
                        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                        doc = decode_report(self, proc.stdout, proc.stderr)
                        if fmt == "jsonl":
                            self.assertEqual(doc["type"], "error")
                        elif fmt == "sarif":
                            invocation = doc["runs"][0]["invocations"][0]
                            self.assertFalse(invocation["executionSuccessful"])
                            doc = invocation["properties"]
                        self.assertEqual(doc["reason"], "report-assembly-failed")
                        self.assertEqual(doc["exit_code"], 2)
                        for target in (report, baseline):
                            self.assertEqual(target.read_bytes(), b'{"sentinel":true}\n')

    def test_failed_ledger_cannot_pass_or_replace_a_baseline(self) -> None:
        stub_source = r'''#!/usr/bin/env bash
if [[ "${1:-}" == "--help" ]]; then echo "contract: v2"; exit 0; fi
format=text
report=
for arg in "$@"; do
  case "$arg" in
    --format=*) format="${arg#*=}" ;;
    --report-json=*) report="${arg#*=}" ;;
  esac
done
count='"invalid"'
[[ "${UBS_TEST_MERGE_MODE:-}" == valid ]] && count=1
if [[ -n "$report" ]]; then
  printf '{"rule":"py.aggregate","path":"","line":0,"scope":"project_aggregate","count":%s,"severity":"warning","message":"aggregate evidence"}\n' "$count" > "$report"
fi
if [[ "$format" == json ]]; then
  printf '{"language":"python","project":".","files":1,"critical":0,"warning":1,"info":0,"timestamp":"2026-01-01T00:00:00Z","status":"ok"}\n'
else
  printf 'UBS module: python (contract v2)\nFiles scanned: 1\nCritical issues: 0\nWarning issues: 1\nInfo items: 0\n'
fi
'''
        with tempfile.TemporaryDirectory(prefix="ubs-fm-failure-") as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            (project / "clean.py").write_text("value = 1\n", encoding="utf-8")
            bin_dir = root / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "ubs-python"
            stub.write_text(stub_source, encoding="utf-8")
            stub.chmod(0o755)
            baseline = root / "baseline.json"
            saved_bytes = b'{"status":"ok","findings":[],"sentinel":"known-good"}\n'
            baseline.write_bytes(saved_bytes)
            report = root / "report.json"

            def scan(fmt, *args, valid=False, allow_partial=False):
                env = {**os.environ, "NO_COLOR": "1", "UBS_NO_AUTO_UPDATE": "1",
                       "UBS_ENABLE_AUTO_UPDATE": "0", "UBS_NO_CACHE": "1",
                       "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                       "UBS_TEST_MERGE_MODE": "valid" if valid else "invalid",
                       "UBS_ALLOW_PARTIAL": "1" if allow_partial else "0"}
                return subprocess.run([str(REPO_ROOT / "ubs"), "--ci", "--only=python", f"--format={fmt}",
                                       *args, str(project)], cwd=root, env=env, capture_output=True,
                                      text=True, timeout=120, check=False)

            control = scan("json", valid=True)
            self.assertEqual(control.returncode, 0, control.stdout + control.stderr)
            control_doc = decode_report(self, control.stdout, "positive control")
            self.assertEqual(control_doc["status"], "ok")
            self.assertEqual(control_doc["findings"][0]["count"], 1)
            cases = [
                ("json", [], False),
                ("json", [f"--baseline={baseline}", "--new-only"], False),
                ("json", [], True),
                ("jsonl", [], False),
                ("sarif", [], False),
                ("text", [f"--save-baseline={baseline}"], False),
                ("json", [f"--save-baseline={baseline}", f"--report-json={report}"], False),
            ]
            for fmt, args, allow_partial in cases:
                with self.subTest(format=fmt, args=args, allow_partial=allow_partial):
                    started = time.monotonic()
                    print(f"[findings-merge-failure:{fmt}] RUN {args}", flush=True)
                    proc = scan(fmt, *args, allow_partial=allow_partial)
                    detail = f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
                    self.assertEqual(proc.returncode, 2, detail)
                    self.assertIn("FINDINGS_MERGE_ERROR", proc.stderr, detail)
                    self.assertEqual(baseline.read_bytes(), saved_bytes, detail)
                    if fmt == "json":
                        doc = decode_report(self, proc.stdout, detail)
                        self.assertEqual(doc["status"], "partial", detail)
                        self.assertEqual(doc["reason"], "findings-merge-failed", detail)
                        self.assertEqual(doc["exit_code"], 2, detail)
                        self.assertEqual(doc["failed_modules"][-1]["module_error"], "FINDINGS_MERGE_ERROR", detail)
                        self.assertEqual(doc["scanners"][0]["warning"], 1, detail)
                    elif fmt == "jsonl":
                        rows = [decode_report(self, line, detail) for line in proc.stdout.splitlines()]
                        self.assertTrue(any(row.get("status") == "partial" for row in rows), detail)
                    elif fmt == "sarif":
                        doc = decode_report(self, proc.stdout, detail)
                        invocation = doc["runs"][0]["invocations"][0]
                        self.assertFalse(invocation["executionSuccessful"], detail)
                        self.assertEqual(invocation["exitCode"], 2, detail)
                    print(f"[findings-merge-failure:{fmt}] PASS ({time.monotonic() - started:.2f}s)", flush=True)
            self.assertEqual(decode_report(self, report.read_text(encoding="utf-8"), "saved partial report")["status"], "partial")


if __name__ == "__main__":
    unittest.main()
