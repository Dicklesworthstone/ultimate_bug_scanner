"""Exercise Swift external tool status through the module's public reporting contract."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class SwiftOptionalToolTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.source = self.work / "Example.swift"
        self.source.write_text("if value == nil { log() }\nshow(value!)\n", encoding="utf-8")
        for tool, output, status in (
            ("swiftlint", "LINT_REPORT", "LINT_EXIT"),
            ("swiftformat", "FORMAT_REPORT", "FORMAT_EXIT"),
        ):
            stub = self.work / tool
            stub.write_text(f'#!/bin/sh\nprintf "%s" "${output}"\nexit "${status}"\n',
                            encoding="utf-8")
            stub.chmod(0o755)

    def scan(self, *, lint="[]", lint_exit=0, formatter="", format_exit=0, runner=False):
        env = {**os.environ, "PATH": str(self.work) + os.pathsep + os.environ["PATH"],
               "LINT_REPORT": lint, "LINT_EXIT": str(lint_exit), "FORMAT_REPORT": formatter,
               "FORMAT_EXIT": str(format_exit), "UBS_NO_CACHE": "1", "UBS_KEEP_TEMP": "0",
               "UBS_NO_AUTO_UPDATE": "1", "UBS_ENABLE_AUTO_UPDATE": "0",
               "UBS_TEST_FORCE_NO_AST_GREP": "1", "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1",
               "XDG_DATA_HOME": str(self.work / "data"), "XDG_CONFIG_HOME": str(self.work / "config"),
               "XDG_CACHE_HOME": str(self.work / "cache")}
        summary = self.work / "summary.json"
        if runner:
            args = [str(ROOT / "ubs"), "--only=swift", "--no-cache"]
        else:
            args = ["bash", str(ROOT / "modules/ubs-swift.sh"), f"--summary-json={summary}"]
        result = subprocess.run([*args, "--ci", "--format=text", str(self.source)], cwd=self.work,
                                env=env, text=True, capture_output=True, timeout=120)
        report = None if runner else json.loads(summary.read_text(encoding="utf-8"))
        return result, report

    def test_invalid_reports_and_tool_failures_retain_native_evidence(self):
        for output, status in (("truncated", 0), ("{}", 0), ("[]", 2), ("", 124)):
            with self.subTest(output=output, status=status):
                result, report = self.scan(lint=output, lint_exit=status, format_exit=70)
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                self.assertEqual(report["status"], "partial")
                self.assertEqual(report["module_error"], "ANALYZER_ERROR")
                self.assertIn("SwiftLint", report["message"])
                self.assertIn(f"exit {status}", report["message"])
                self.assertIn("SwiftFormat did not complete (exit 70)", report["message"])
                self.assertTrue(any(row["rule"] == "swift.narrowing.negative_nil_guard" and
                                    row["line"] == 2 for row in report["findings"]), report)
                self.assertIn("SCAN INCOMPLETE", result.stdout)
                self.assertNotIn("No SwiftLint findings", result.stdout)
                self.assertNotIn("No SwiftFormat findings", result.stdout)

    def test_valid_rows_survive_mixed_reports_and_unexpected_exits(self):
        for rows, status in (([{"severity": "Warning"}, {}], 0), ([{"severity": "Warning"}], 70)):
            with self.subTest(rows=rows, status=status):
                result, report = self.scan(lint=json.dumps(rows), lint_exit=status)
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                self.assertEqual(report["status"], "partial")
                self.assertIn("errors=0 warnings=1", result.stdout)
                self.assertIn("SwiftLint", report["message"])

    def test_documented_violation_exits_are_complete_and_quiet_lint_differences_are_visible(self):
        result, report = self.scan(lint='[{"severity":"Error"},{"severity":"Warning"}]',
                                   lint_exit=2, format_exit=1)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(report["status"], "ok")
        self.assertIn("errors=1 warnings=1", result.stdout)
        self.assertIn("SwiftFormat reported formatting differences", result.stdout)
        self.assertNotIn("No SwiftFormat findings", result.stdout)

        result, report = self.scan()
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(report["status"], "ok")
        self.assertIn("No SwiftLint findings", result.stdout)
        self.assertIn("No SwiftFormat findings", result.stdout)

    def test_runner_surfaces_partial_text(self):
        result, _ = self.scan(lint="truncated", runner=True)
        self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
        self.assertIn("Partial: [ANALYZER_ERROR]", result.stdout)
        self.assertIn("SwiftLint", result.stdout)
        self.assertNotIn("No SwiftLint findings", result.stdout)


if __name__ == "__main__":
    unittest.main()
