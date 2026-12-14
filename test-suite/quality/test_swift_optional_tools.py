"""Exercise Swift external tool status through the module's public reporting contract."""
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class SwiftOptionalToolTests(unittest.TestCase):
    def setUp(self):
        artifacts = ROOT / "test-suite/artifacts"
        artifacts.mkdir(exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="swift-optionals-", dir=artifacts))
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

    def lint_violation(self, **changes):
        return {
            "file": str(self.source), "line": 2, "character": 6,
            "severity": "Warning", "rule_id": "fixture_rule",
            "reason": "SwiftLint fixture diagnostic", "type": "Fixture Rule", **changes,
        }

    def scan(self, *, lint="[]", lint_exit=0, formatter="", format_exit=0, runner=False,
             target=None, tool_env=None):
        env = {**os.environ, "PATH": str(self.work) + os.pathsep + os.environ["PATH"],
               "LINT_REPORT": lint, "LINT_EXIT": str(lint_exit), "FORMAT_REPORT": formatter,
               "FORMAT_EXIT": str(format_exit), "UBS_NO_CACHE": "1", "UBS_KEEP_TEMP": "0",
               "UBS_NO_AUTO_UPDATE": "1", "UBS_ENABLE_AUTO_UPDATE": "0",
               "UBS_TEST_FORCE_NO_AST_GREP": "1", "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1",
               "XDG_DATA_HOME": str(self.work / "data"), "XDG_CONFIG_HOME": str(self.work / "config"),
               "XDG_CACHE_HOME": str(self.work / "cache")}
        env.update(tool_env or {})
        summary = self.work / "summary.json"
        if runner:
            args = [str(ROOT / "ubs"), "--only=swift", "--no-cache"]
        else:
            args = ["bash", str(ROOT / "modules/ubs-swift.sh"), f"--summary-json={summary}"]
        result = subprocess.run([*args, "--ci", "--format=text", str(target or self.source)], cwd=self.work,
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
                outcome, = report["extras"]["external_tools"]
                self.assertEqual(outcome["exit_code"], status)
                self.assertEqual(outcome["status"], "partial")
                self.assertIn("SwiftFormat did not complete (exit 70)", report["message"])
                self.assertTrue(any(row["rule"] == "swift.narrowing.negative_nil_guard" and
                                    row["line"] == 2 for row in report["findings"]), report)
                self.assertIn("SCAN INCOMPLETE", result.stdout)
                self.assertNotIn("No SwiftLint findings", result.stdout)
                self.assertNotIn("No SwiftFormat findings", result.stdout)

    def test_valid_rows_survive_mixed_reports_and_unexpected_exits(self):
        for rows, status in (([self.lint_violation(), {}], 0), ([self.lint_violation()], 70)):
            with self.subTest(rows=rows, status=status):
                result, report = self.scan(lint=json.dumps(rows), lint_exit=status)
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                self.assertEqual(report["status"], "partial")
                findings = [row for row in report["findings"]
                            if row["rule"] == "swift.swiftlint.fixture_rule"]
                self.assertEqual(len(findings), 1)
                self.assertEqual((findings[0]["severity"], findings[0]["line"]), ("warning", 2))
                self.assertIn("SwiftLint fixture diagnostic", result.stdout)
                self.assertIn("SwiftLint", report["message"])

    def test_documented_violation_exits_are_complete_and_quiet_lint_differences_are_visible(self):
        result, report = self.scan(lint=json.dumps([
            self.lint_violation(severity="Error", rule_id="fixture_error"),
            self.lint_violation(),
        ]),
                                   lint_exit=2, format_exit=1)
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assertEqual(report["status"], "ok")
        findings = [row for row in report["findings"] if row["rule"].startswith("swift.swiftlint.")]
        self.assertEqual(sorted(row["severity"] for row in findings), ["critical", "warning"])
        for severity in ("critical", "warning", "info"):
            self.assertEqual(report[severity], sum(row.get("count", 1) for row in report["findings"]
                                                  if row["severity"] == severity))
        self.assertIn("SwiftFormat reported formatting differences", result.stdout)
        self.assertNotIn("No SwiftFormat findings", result.stdout)

        result, report = self.scan()
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(report["status"], "ok")
        outcome, = report["extras"]["external_tools"]
        self.assertEqual((outcome["status"], outcome["findings"]), ("ok", 0))
        self.assertIn("No SwiftFormat findings", result.stdout)

    def configure_xcode(self):
        project = self.work / "source"
        project.mkdir()
        (project / self.source.name).write_bytes(self.source.read_bytes())
        stub = self.work / "xcodebuild"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys, time\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['XCODE_CALLS'], 'a') as calls:\n"
            "    print(json.dumps(args), file=calls)\n"
            "stage = 'LIST' if args[0] == '-list' else 'ANALYZE'\n"
            "if os.environ.get('XCODE_DELAY') == stage:\n"
            "    time.sleep(5)\n"
            "print(os.environ.get('XCODE_' + stage + '_REPORT', ''))\n"
            "print(os.environ.get('XCODE_' + stage + '_STDERR', ''), file=sys.stderr)\n"
            "sys.exit(int(os.environ.get('XCODE_' + stage + '_EXIT', '0')))\n",
            encoding="utf-8")
        stub.chmod(0o755)
        # A host installation must not launch a real Periphery project build.
        periphery = self.work / "periphery"
        periphery.write_text("#!/bin/sh\necho 'unused test symbol'\n", encoding="utf-8")
        periphery.chmod(0o755)
        return project

    def xcode_scan(self, project, **options):
        calls = self.work / "xcode-calls.jsonl"
        calls.write_text("", encoding="utf-8")
        result, report = self.scan(target=project, tool_env={
            "XCODE_CALLS": str(calls), "SDK_KIND": "ios",
            "XCODE_LIST_REPORT": '{"project":{"schemes":["Release Tests"]}}', **options})
        return result, report, [json.loads(line) for line in calls.read_text().splitlines()]

    def test_periphery_failure_preserves_unused_symbol_and_native_evidence(self):
        project = self.work / "periphery-project"
        project.mkdir()
        (project / self.source.name).write_bytes(self.source.read_bytes())
        calls = self.work / "periphery-calls"
        diagnostic = "Example.swift:1: warning: unused fixture symbol"
        periphery = self.work / "periphery"
        periphery.write_text(
            '#!/bin/sh\nprintf "called\\n" >> "$PERIPHERY_CALLS"\n'
            f"printf '%s\\n' '{diagnostic}'\n"
            "printf '%s\\n' 'fixture build service unavailable' >&2\nexit 70\n",
            encoding="utf-8")
        periphery.chmod(0o755)
        result, report = self.scan(tool_env={"PERIPHERY_CALLS": str(calls)})
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(report["status"], "ok")
        self.assertFalse(calls.exists(), "Periphery must skip a single-file scan")
        result, report = self.scan(target=project, tool_env={"PERIPHERY_CALLS": str(calls)})
        self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["module_error"], "ANALYZER_ERROR")
        self.assertIn("Periphery did not complete (exit 70)", report["message"])
        self.assertIn(diagnostic, result.stdout)
        self.assertNotIn("No obvious dead code reported", result.stdout)
        self.assertEqual(calls.read_text().splitlines(), ["called"])
        self.assertTrue(any(row["rule"] == "swift.narrowing.negative_nil_guard"
                            and row["line"] == 2 for row in report["findings"]), report)

    def test_xcode_listing_failure_never_guesses_a_scheme_or_reports_clean(self):
        project = self.configure_xcode()
        bundle = project / "App.xcodeproj"
        (bundle / "project.xcworkspace").mkdir(parents=True)
        expected_call = ["-list", "-json", "-project", str(bundle)]
        for status, listing in ((69, '{"project":{"schemes":["Guess"]}}'), (124, ""),
                                (0, "{}"), (0, '{"project":{"schemes":[]}}')):
            with self.subTest(status=status, listing=listing):
                result, report, calls = self.xcode_scan(
                    project, XCODE_LIST_EXIT=str(status), XCODE_LIST_REPORT=listing,
                    XCODE_LIST_STDERR="xcodebuild: error: simulator SDK not found")
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                self.assertEqual(report["status"], "partial")
                self.assertEqual(report["module_error"], "ANALYZER_ERROR")
                self.assertIn("xcodebuild -list", report["message"])
                if status:
                    self.assertIn(f"exit {status}", report["message"])
                    self.assertIn("simulator SDK not found", result.stdout)
                self.assertEqual(calls, [expected_call])
                self.assertNotIn("No analyzer issues surfaced", result.stdout)

    def test_xcode_analyze_exit_and_diagnostics_are_independent(self):
        project = self.configure_xcode()
        (project / "App.xcodeproj").mkdir()
        workspace = project / "Product Workspace.xcworkspace"
        workspace.mkdir()
        listing = '{"workspace":{"schemes":["Release Tests"]}}'
        for status, output in ((0, ""), (0, "App.swift:2: warning: example"),
                               (65, "App.swift:2: warning: example\nApp.swift:4: error: example"),
                               (124, ""), (70, "build service unavailable")):
            with self.subTest(status=status, output=output):
                result, report, calls = self.xcode_scan(
                    project, XCODE_LIST_REPORT=listing, XCODE_ANALYZE_EXIT=str(status),
                    XCODE_ANALYZE_REPORT=output)
                self.assertEqual(calls, [["-list", "-json", "-workspace", str(workspace)],
                    ["-workspace", str(workspace), "-scheme", "Release Tests", "analyze", "-sdk", "iphonesimulator"]])
                self.assertEqual(report["status"], "partial" if status else "ok", report)
                self.assertEqual(result.returncode, 2 if status else 0, (result.stdout, result.stderr))
                if status:
                    self.assertIn(f"xcodebuild analyze did not complete (exit {status})", report["message"])
                    self.assertTrue(any(row["rule"] == "swift.narrowing.negative_nil_guard"
                                        for row in report["findings"]), report)
                if "warning:" in output:
                    self.assertIn(f"1 warnings, {int('error:' in output)} errors", result.stdout)
                    for diagnostic in output.splitlines():
                        self.assertIn(diagnostic, result.stdout)
                self.assertEqual("No analyzer issues surfaced" in result.stdout, not status and not output)

    @unittest.skipUnless(shutil.which("timeout") or shutil.which("gtimeout"), "requires a timeout utility")
    def test_xcode_listing_obeys_the_external_tool_deadline(self):
        project = self.configure_xcode()
        (project / "App.xcodeproj").mkdir()
        result, report, calls = self.xcode_scan(project, XCODE_DELAY="LIST", TIMEOUT_SECONDS="1")
        self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
        self.assertIn("xcodebuild -list did not complete (exit 124)", report["message"])
        self.assertEqual(len(calls), 1)

    def test_xcode_is_skipped_without_a_project_or_workspace_bundle(self):
        project = self.configure_xcode()
        (project / "sample.xcodeproj").write_text("a regular file", encoding="utf-8")
        result, report, calls = self.xcode_scan(project)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(calls, [])

    def test_runner_surfaces_partial_text(self):
        result, _ = self.scan(lint="truncated", runner=True)
        self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
        self.assertIn("Partial: [ANALYZER_ERROR]", result.stdout)
        self.assertIn("SwiftLint", result.stdout)
        self.assertNotIn("No SwiftLint findings", result.stdout)


if __name__ == "__main__":
    unittest.main()
