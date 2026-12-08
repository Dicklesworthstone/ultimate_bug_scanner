#!/usr/bin/env python3
"""Real CLI regressions for report delivery and protection of scan inputs.

Every source, command, output stream and before-image is retained under
test-suite/artifacts/report-delivery. Fault controls replace only the external
tee writer; the ordinary runner, modules and integrity checks remain active.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
UBS = ROOT / "ubs"
ARTIFACTS = ROOT / "test-suite" / "artifacts" / "report-delivery"
UNSAFE = '#!/bin/bash\nuser_command="$1"\neval "$user_command"\n'
CLEAN = '#!/bin/bash\nprintf "%s\\n" "hello"\n'
SENTINEL = b"previous complete report\n"
DESTINATIONS = (
    "--output={}", "--report-json={}", "--html-report={}",
    "--save-baseline={}", "--beads-jsonl={}", "--also=json:{}",
)


class ReportDeliveryTests(unittest.TestCase):
    def setUp(self):
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix=self._testMethodName + "-", dir=ARTIFACTS))
        self.scratch = self.work / "scratch"
        self.scratch.mkdir()
        self.calls = 0
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("UBS_", "GIT_", "XDG_", "TOON_"))
            and key not in {"PYTHONPATH", "JOBS", "ENABLE_UV_TOOLS", "UPDATE_GOLDENS"}
        }
        self.env.update(
            UBS_KEEP_TEMP="1", UBS_NO_AUTO_UPDATE="1", UBS_ENABLE_AUTO_UPDATE="0",
            UBS_NO_CACHE="1", ENABLE_UV_TOOLS="0", PYTHONDONTWRITEBYTECODE="1",
            NO_COLOR="1", TMPDIR=str(self.scratch),
            XDG_CONFIG_HOME=str(self.work / "config"),
            XDG_CACHE_HOME=str(self.work / "cache"),
            XDG_DATA_HOME=str(self.work / "data"),
        )

    def source(self, name="unsafe.sh", text=UNSAFE):
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.with_name(path.name + ".before").write_bytes(path.read_bytes())
        return path

    def invoke(self, *args, fmt="json", env=None, cwd=None, language="bash", default_policy=True, runner=UBS):
        self.calls += 1
        command = [
            str(runner), f"--only={language}", "--ci", f"--format={fmt}",
            "--no-cache", *(("--no-config", "--ignore-file=/dev/null") if default_policy else ()),
            f"--module-dir={ROOT / 'modules'}", *map(str, args),
        ]
        directory = cwd or self.work
        prefix = self.work / f"scan-{self.calls:03d}"
        with prefix.with_suffix(".stdout").open("w", encoding="utf-8") as out:
            with prefix.with_suffix(".stderr").open("w", encoding="utf-8") as err:
                result = subprocess.run(  # ubs:ignore[python.taint.command] Fixture argv, no shell.
                    command, cwd=directory, env={**self.env, **(env or {})},
                    stdout=out, stderr=err, timeout=90, check=False,
                )
        result.stdout = prefix.with_suffix(".stdout").read_text(encoding="utf-8")
        result.stderr = prefix.with_suffix(".stderr").read_text(encoding="utf-8")
        prefix.with_suffix(".receipt.json").write_text(json.dumps({
            "command": command, "cwd": str(directory), "exit_code": result.returncode,
            "ubs_sha256": hashlib.sha256(runner.read_bytes()).hexdigest(),
            "stdout": str(prefix.with_suffix(".stdout")),
            "stderr": str(prefix.with_suffix(".stderr")),
        }, indent=2) + "\n", encoding="utf-8")
        return result

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("report", result.stderr.lower())
        self.assertIn(text, result.stderr.lower())

    def alias(self, original, kind, name):
        if kind == "same":
            return original.parent / "." / original.name
        alias = original.with_name(name)
        if kind == "symlink":
            alias.symlink_to(original)
        else:
            os.link(original, alias)
        return alias

    def unchanged_project(self, name):
        source = self.source(f"{name}/clean.sh", CLEAN)
        project = source.parent
        git = [
            "git", "-c", f"core.hooksPath={project / 'empty-hooks'}",
            "-c", "user.name=UBS report tests", "-c", "user.email=ubs@example.invalid",
        ]
        for args in (["init", "-q", "-b", "main"], ["add", "clean.sh"],
                     ["commit", "-qm", "clean input"]):
            subprocess.run(git + args, cwd=project, env=self.env, capture_output=True,
                           timeout=30, check=True)  # ubs:ignore[python.taint.command] Fixture argv.
        return project

    def test_all_report_destinations_protect_explicit_source_aliases(self):
        for option in DESTINATIONS:
            for kind in ("same", "symlink", "hardlink"):
                with self.subTest(option=option, kind=kind):
                    case = f"case-{self.calls}"
                    source = self.source(f"{case}/unsafe.sh")
                    output = self.alias(source, kind, "report.json")
                    result = self.invoke(option.format(output), source)
                    self.assert_refused(result, "input")
                    self.assertEqual(source.read_text(encoding="utf-8"), UNSAFE)
                    self.assertEqual(output.read_bytes(), source.read_bytes())

    def test_pattern_count_destination_cannot_replace_python_source(self):
        source = self.source("source.py", "value = input()\neval(value)\n")  # ubs:ignore[python.taint.eval] Scanned, never executed.
        original = source.read_bytes()
        result = self.invoke(f"--python-pattern-counts={source}", source, language="python")
        self.assert_refused(result, "input")
        self.assertEqual(source.read_bytes(), original)

    def test_reports_preserve_discovered_and_explicit_policies(self):
        project = self.unchanged_project("project")
        config = self.source("project/.ubs.json", '{"version":1}\n')
        ignores = self.source("project/.ubsignore", "# ignore policy\n")
        external = self.source("external\npolicy.json", '{"only":["bash"]}\n')
        external_ignore = self.source("external ignores", "generated.sh\n")
        for path, option, extra, kind in (
            (config, "--output={}", [], "same"),
            (ignores, "--report-json={}", [], "hardlink"),
            (external, "--save-baseline={}", [f"--config={external}"], "symlink"),
            (external_ignore, "--also=json:{}", [f"--ignore-file={external_ignore}"], "same"),
        ):
            with self.subTest(path=path, kind=kind):
                before = path.read_bytes()
                output = self.alias(path, kind, f"alias-{self.calls}.json")
                result = self.invoke(*extra, option.format(output), ".", cwd=project, default_policy=False)
                self.assert_refused(result, "scan policy input")
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(output.read_bytes(), before)

    def test_reports_preserve_custom_rules_and_their_project_config(self):
        project = self.unchanged_project("project")
        config = self.source("custom/sgconfig.yml", "ruleDirs: [rules]\n")
        rule = self.source("custom/rules/nested/check.yaml", "id: custom-check\nlanguage: Bash\nrule:\n  pattern: echo hello\n")
        for path in (config, rule):
            with self.subTest(path=path):
                before = path.read_bytes()
                output = self.alias(path, "hardlink", "report.json")
                result = self.invoke(f"--rules={config.parent}", f"--output={output}", ".", cwd=project)
                self.assert_refused(result, "scan policy input")
                self.assertEqual(output.read_bytes(), before)

    def test_staged_scan_preserves_worktree_copy_of_index_ignore_policy(self):
        project = self.unchanged_project("project")
        policy = self.source("project/.ubsignore", "staged.sh\n")
        subprocess.run(["git", "-C", str(project), "add", ".ubsignore"], check=True, timeout=10)
        policy.write_text("unstaged.sh\n", encoding="utf-8")
        result = self.invoke("--staged", f"--output={policy}", ".", cwd=project, default_policy=False)
        self.assert_refused(result, "scan policy input")
        self.assertEqual(policy.read_text(encoding="utf-8"), "unstaged.sh\n")

    def test_directory_and_external_directory_sources_are_protected(self):
        for external in (False, True):
            for option in ("--output={}", "--report-json={}"):
                with self.subTest(external=external, option=option):
                    source = self.source(f"case-{self.calls}/project/src/unsafe.sh")
                    output = self.alias(source, "hardlink", "report.json")
                    project = source.parent.parent
                    cwd = self.work / f"caller-{self.calls}"
                    cwd.mkdir()
                    targets = [project]
                    if external:
                        targets.append(self.source(f"caller-{self.calls}/other.sh", CLEAN))
                    result = self.invoke(option.format(output), *targets, cwd=cwd)
                    self.assert_refused(result, "input")
                    self.assertEqual(source.read_text(encoding="utf-8"), UNSAFE)
                    self.assertEqual(output.read_bytes(), source.read_bytes())

    def test_reports_cannot_replace_comparison_baseline(self):
        source = self.source()
        for option in (x for x in DESTINATIONS if not x.startswith("--save-baseline")):
            for kind in ("same", "symlink", "hardlink"):
                with self.subTest(option=option, kind=kind):
                    baseline = self.work / f"baseline-{self.calls}.json"
                    baseline.write_text("[]\n", encoding="utf-8")
                    output = self.alias(baseline, kind, f"baseline-alias-{self.calls}.json")
                    result = self.invoke("--new-only", f"--baseline={baseline}", option.format(output), source)
                    self.assert_refused(result, "baseline")
                    self.assertEqual(baseline.read_bytes(), b"[]\n")
                    self.assertEqual(output.read_bytes(), b"[]\n")

    def test_output_collisions_are_rejected_without_also(self):
        source = self.source()
        pairs = (
            ("--output={}", "--report-json={}"),
            ("--output={}", "--save-baseline={}"),
            ("--report-json={}", "--html-report={}"),
            ("--save-baseline={}", "--beads-jsonl={}"),
        )
        for first, second in pairs:
            for kind in ("same", "symlink", "hardlink"):
                with self.subTest(first=first, second=second, kind=kind):
                    output = self.work / f"report-{self.calls}.json"
                    output.write_bytes(SENTINEL)
                    other = self.alias(output, kind, f"alias-{self.calls}.json")
                    result = self.invoke(first.format(output), second.format(other), source)
                    self.assert_refused(result, "same file")
                    self.assertEqual(output.read_bytes(), SENTINEL)
                    self.assertEqual(other.read_bytes(), SENTINEL)

    def test_target_validation_failure_preserves_existing_output(self):
        output = self.work / "previous.json"
        output.write_bytes(SENTINEL)
        result = self.invoke(f"--output={output}", self.work / "missing.sh")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("scan target not found", result.stdout + result.stderr)
        self.assertEqual(output.read_bytes(), SENTINEL)

    def test_source_aliases_are_protected_in_git_selections(self):
        for mode in ("--staged", "--diff"):
            with self.subTest(mode=mode):
                source = self.source(f"{mode[2:]}/unsafe.sh", CLEAN)
                project = source.parent
                git = [
                    "git", "-c", f"core.hooksPath={project / 'empty-hooks'}",
                    "-c", "user.name=UBS report tests", "-c", "user.email=ubs@example.invalid",
                ]
                for args in (["init", "-q", "-b", "main"], ["add", "unsafe.sh"],
                             ["commit", "-qm", "clean input"]):
                    subprocess.run(git + args, cwd=project, env=self.env, capture_output=True,
                                   timeout=30, check=True)  # ubs:ignore[python.taint.command] Fixture argv.
                source.write_text(UNSAFE, encoding="utf-8")
                if mode == "--staged":
                    subprocess.run(git + ["add", "unsafe.sh"], cwd=project, env=self.env,
                                   capture_output=True, timeout=30, check=True)  # ubs:ignore[python.taint.command]
                result = self.invoke(mode, f"--output={source}", project, cwd=project)
                self.assert_refused(result, "input")
                self.assertEqual(source.read_text(encoding="utf-8"), UNSAFE)

    def test_empty_git_selections_publish_complete_reports(self):
        for mode in ("--staged", "--diff"):
            project = self.unchanged_project(mode[2:])
            for fmt in ("json", "jsonl", "sarif", "text"):
                with self.subTest(mode=mode, fmt=fmt):
                    output = self.work / f"empty-{mode[2:]}.{fmt}"
                    output.write_bytes(SENTINEL)
                    additional = self.work / f"additional-{mode[2:]}-{fmt}.json"
                    additional.write_bytes(SENTINEL)
                    result = self.invoke(mode, f"--output={output}", f"--also=json:{additional}",
                                         project, cwd=project, fmt=fmt)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(output.read_text(encoding="utf-8"), result.stdout)
                    report = json.loads(additional.read_bytes())
                    self.assertEqual(report["exit_code"], 0)
                    self.assertEqual(report["totals"], {"critical": 0, "warning": 0, "info": 0, "files": 0})
                    self.assertEqual(report["scanners"], [])
                    if fmt == "json":
                        self.assertEqual(json.loads(result.stdout), report)
                    elif fmt == "jsonl":
                        rows = [json.loads(line) for line in result.stdout.splitlines()]
                        self.assertEqual(rows[-1]["type"], "totals")
                        for field in ("critical", "warning", "info", "files"):
                            self.assertEqual(rows[-1][field], 0)
                    elif fmt == "sarif":
                        sarif = json.loads(result.stdout)
                        self.assertEqual(sarif["version"], "2.1.0")
                        self.assertEqual(sarif["runs"][0]["results"], [])
                        self.assertEqual(sarif["runs"][0]["invocations"][0]["exitCode"], 0)
                    else:
                        self.assertIn("No changed files to scan", result.stdout)
                    self.assertEqual((project / "clean.sh").read_text(encoding="utf-8"), CLEAN)

    def test_empty_git_delivery_failure_preserves_previous_report(self):
        project = self.unchanged_project("unchanged")
        output = self.work / "previous.json"
        output.write_bytes(SENTINEL)
        env = self.tee_environment('printf "injected writer failure\\n" >&2\nstatus=74')
        result = self.invoke("--staged", f"--output={output}", project, cwd=project, env=env)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(output.read_bytes(), SENTINEL)
        self.assertIn("injected writer failure", result.stderr)
        self.assertEqual(json.loads(result.stdout)["totals"]["files"], 0)

    def test_successful_reports_match_stdout_in_all_native_formats(self):
        source = self.source()
        for fmt in ("json", "jsonl", "sarif", "text"):
            with self.subTest(fmt=fmt):
                output = self.work / f"report.{fmt}"
                output.write_bytes(SENTINEL)
                result = self.invoke(f"--output={output}", source, fmt=fmt)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(output.read_text(encoding="utf-8"), result.stdout)
                self.assertEqual(source.read_text(encoding="utf-8"), UNSAFE)
                if fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["status"], "ok")
                    self.assertEqual(report["totals"], {"critical": 1, "warning": 0, "info": 0, "files": 1})
                    self.assertEqual([(x["rule_id"], x["line"]) for x in report["findings"]],
                                     [("bash.security.eval_variable", 3)])
                elif fmt == "jsonl":
                    rows = [json.loads(line) for line in result.stdout.splitlines()]
                    self.assertEqual(rows[-1]["critical"], 1)
                    self.assertEqual(rows[-1]["status"], "ok")
                elif fmt == "sarif":
                    findings = [item for run in json.loads(result.stdout)["runs"] for item in run["results"]]
                    self.assertEqual([x["ruleId"] for x in findings], ["bash.security.eval_variable"])
                else:
                    self.assertIn("Critical: 1", result.stdout)

    def test_successful_clean_and_no_language_reports_replace_output(self):
        for name, contents, code in (("clean.sh", CLEAN, 0), ("notes.txt", "No source code.\n", 3)):
            with self.subTest(name=name):
                source = self.source(name, contents)
                output = self.work / f"{name}.json"
                output.write_bytes(SENTINEL)
                result = self.invoke(f"--output={output}", source)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertEqual(output.read_text(encoding="utf-8"), result.stdout)
                self.assertEqual(json.loads(result.stdout)["totals"]["critical"], 0)

    def test_diff_only_uses_the_selected_project_and_retains_new_critical_findings(self):
        project = self.unchanged_project("diff-project")
        known = self.source("diff-project/src/known.sh")
        baseline = project / ".ubs-baseline.json"
        recorded = self.invoke(f"--save-baseline={baseline}", project)
        self.assertEqual(recorded.returncode, 1, recorded.stderr)
        original = baseline.read_bytes()
        known_fingerprints = {f["fingerprint"] for f in json.loads(original)["findings"]}
        self.assertTrue(known_fingerprints)
        # This valid but empty baseline would expose the old defect again.
        (self.work / ".ubs-baseline.json").write_text("[]", encoding="utf-8")
        for flags in ((project,), (known,), ("--files=src/known.sh", project)):
            with self.subTest(selection=flags):
                same = self.invoke("--diff-only", *flags)
                self.assertEqual(same.returncode, 0, same.stderr)
                self.assertEqual(json.loads(same.stdout)["findings"], [])
        new = self.source("diff-project/src/new.sh")
        for flags in ((project,), (known, new)):
            with self.subTest(selection=flags):
                result = self.invoke(*flags, "--diff-only")
                report = json.loads(result.stdout)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(report["status"], "ok")
                self.assertEqual(report["totals"]["critical"], 1)
                self.assertEqual({Path(f["file"]).name for f in report["findings"]}, {"new.sh"})
                self.assertTrue(known_fingerprints.isdisjoint(f["fingerprint"] for f in report["findings"]))
        self.assertEqual(baseline.read_bytes(), original)

    def test_diff_only_explicit_baseline_wins_in_both_orders(self):
        project = self.unchanged_project("diff-override")
        self.source("diff-override/known.sh")
        baseline = self.work / "saved.json"
        recorded = self.invoke(f"--save-baseline={baseline}", project)
        self.assertEqual(recorded.returncode, 1, recorded.stderr)
        (project / ".ubs-baseline.json").write_text("[]", encoding="utf-8")
        for flags in (("--diff-only", "--baseline", baseline),
                      (f"--comparison={baseline}", "--diff-only"),
                      ("--new-only", f"--baseline={baseline}")):
            with self.subTest(flags=flags):
                result = self.invoke(*flags, project)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["findings"], [])
        implicit = self.invoke("--diff-only", project)
        self.assertEqual(implicit.returncode, 1, implicit.stderr)
        self.assertTrue(json.loads(implicit.stdout)["findings"])

    def test_diff_only_missing_baseline_refuses_even_an_empty_git_selection(self):
        project = self.unchanged_project("diff-empty")
        # The fixture helper retains a before-image. Exclude it so --changed,
        # like --staged, really selects zero paths.
        (project / ".git/info/exclude").write_text("*.before\n", encoding="utf-8")
        baseline = project / ".ubs-baseline.json"
        for selection, fmt in (((), "json"), (("--staged",), "sarif"), (("--changed",), "jsonl")):
            with self.subTest(selection=selection, format=fmt):
                result = self.invoke("--diff-only", *selection, project, fmt=fmt)
                self.assertEqual(result.returncode, 2, result.stderr)
                payload = json.loads(result.stdout)
                if fmt == "sarif":
                    invocation = payload["runs"][0]["invocations"][0]
                    self.assertFalse(invocation["executionSuccessful"])
                    payload = invocation["properties"]
                self.assertEqual(payload["reason"], "baseline-unavailable")
                self.assertEqual(payload["baseline"], str(baseline))
                self.assertFalse(baseline.exists())

    def test_empty_git_diff_only_validates_the_entire_baseline(self):
        project = self.unchanged_project("baseline-check")
        baseline = project / ".ubs-baseline.json"
        invalid = (
            ("{bad", "json", "--staged"),
            ('{"status":"partial","findings":[]}', "sarif", "--diff"),
            ('[{"fingerprint":"id","severity":"invalid"}]', "text", "--staged"),
            ('{"findings":[],"scanners":[{"status":"error"}]}', "jsonl", "--diff"),
        )
        for contents, fmt, selection in invalid:
            with self.subTest(format=fmt, selection=selection):
                baseline.write_text(contents, encoding="utf-8")
                result = self.invoke("--diff-only", selection, project, fmt=fmt)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(baseline.read_text(encoding="utf-8"), contents)
                if fmt == "text":
                    self.assertIn(str(baseline), result.stdout + result.stderr)
                    self.assertNotIn("No changed files to scan", result.stdout)
                else:
                    doc = json.loads(result.stdout)
                    if fmt == "sarif":
                        invocation = doc["runs"][0]["invocations"][0]
                        self.assertFalse(invocation["executionSuccessful"])
                        doc = invocation["properties"]
                    self.assertEqual((doc["reason"], doc["exit_code"]), ("invalid-baseline", 2))

        # Legacy fingerprint lists and complete reports are both accepted. The
        # project default is still corrupt when the explicit baseline wins.
        alternate = self.work / "large-baseline.json"
        explicit = self.invoke("--new-only", "--baseline", baseline, "--staged", project)
        self.assertEqual(explicit.returncode, 2, explicit.stderr)
        self.assertEqual(json.loads(explicit.stdout)["reason"], "invalid-baseline")
        summary_only = self.invoke("--comparison", baseline, "--staged", project)
        self.assertEqual(summary_only.returncode, 0, summary_only.stderr)
        legacy = [f"known-{index}" for index in range(4100)]
        alternate.write_text(json.dumps(legacy), encoding="utf-8")
        valid = self.invoke("--diff-only", "--comparison", alternate, "--staged", project)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual(json.loads(valid.stdout)["totals"]["files"], 0)
        baseline.write_text('{"status":"ok","findings":[]}', encoding="utf-8")
        valid = self.invoke("--diff-only", "--staged", project, fmt="text")
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertIn("No changed files to scan", valid.stdout + valid.stderr)
        # Reject conflicting allowances even past the in-memory ledger limit.
        record = {"fingerprint": "duplicate", "severity": "warning"}
        alternate.write_text(json.dumps([record, *legacy, dict(record, severity="critical")]), encoding="utf-8")
        invalid = self.invoke("--baseline", alternate, "--diff-only", "--staged", project)
        self.assertEqual(invalid.returncode, 2, invalid.stderr)
        self.assertEqual(json.loads(invalid.stdout)["reason"], "invalid-baseline")
        self.assertIn("conflicting records", invalid.stderr)

    def test_installed_empty_baseline_check_requires_verified_helpers(self):
        project = self.unchanged_project("installed-project")
        (project / ".ubs-baseline.json").write_text("[]", encoding="utf-8")
        runner = self.work / "installed" / "ubs"
        runner.parent.mkdir()
        shutil.copy2(UBS, runner)
        cache = self.work / "flat-cache"
        # An empty selection needs only the detection contract and the ledger
        # parser's package. Missing unrelated language helpers must not block it.
        (cache / "helpers/ubs_core").mkdir(parents=True)
        shutil.copy2(ROOT / "modules/contract.json", cache)
        for name in ("__init__.py", "io.py", "lexer.py", "findings_merge.py"):
            shutil.copy2(ROOT / "modules/helpers/ubs_core" / name, cache / "helpers/ubs_core")
        args = ("--diff-only", "--staged", f"--module-dir={cache}", project)
        valid = self.invoke(*args, runner=runner)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        helper = cache / "helpers/ubs_core/findings_merge.py"
        marker = self.work / "unverified-import"
        with helper.open("a", encoding="utf-8") as out:
            out.write(f"\nopen({str(marker)!r}, 'w').close()\n")
        invalid = self.invoke(*args, runner=runner)
        self.assertEqual(invalid.returncode, 2, invalid.stderr)
        self.assertEqual(json.loads(invalid.stdout)["reason"], "baseline-validator-unavailable")
        self.assertFalse(marker.exists())

    def test_diff_only_uses_selected_policy_and_keeps_staged_files_scoped(self):
        project = self.unchanged_project("policy-project")
        outside = self.unchanged_project("caller-project")
        (project / ".ubs-baseline.json").write_text("[]", encoding="utf-8")
        (project / ".ubs.json").write_text('{"fail_on_warning":true}', encoding="utf-8")
        (outside / ".ubs.json").write_text('{"fail_on_warning":false}', encoding="utf-8")
        warning = "#!/bin/bash\nexample() {\n  local first=$(printf first)\n}\n"
        selected = self.source("policy-project/src/selected.sh", warning)
        other = self.source("policy-project/src/other.sh", CLEAN)
        result = self.invoke("--diff-only", selected, other, cwd=outside, default_policy=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["totals"]["critical"], 0)
        self.assertGreater(report["totals"]["warning"], 0)

        selected.write_text(UNSAFE, encoding="utf-8")
        other.write_text(UNSAFE, encoding="utf-8")
        subprocess.run(["git", "add", "--", "src/selected.sh", "src/other.sh"], cwd=project,
                       env=self.env, check=True, capture_output=True, timeout=30)
        # Only the index contains the requested path now.
        selected.rename(self.work / "selected-working-copy.sh")
        result = self.invoke("--diff-only", "--staged", selected, cwd=outside)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["totals"]["files"], 1)
        self.assertEqual(report["totals"]["critical"], 1)
        self.assertEqual({Path(f["file"]).name for f in report["findings"]}, {"selected.sh"})

    def test_diff_only_directory_boundary_and_implicit_baseline_output_protection(self):
        project = self.unchanged_project("scope-project")
        baseline = project / ".ubs-baseline.json"
        baseline.write_text("[]", encoding="utf-8")
        child = project / "subproject"
        child.mkdir()
        missing = self.invoke("--diff-only", child)
        self.assertEqual(missing.returncode, 2, missing.stderr)
        self.assertEqual(json.loads(missing.stdout)["baseline"], str(child / ".ubs-baseline.json"))
        empty_target = self.invoke("--diff-only", f"--files=,{project / 'clean.sh'}", cwd=project)
        self.assertEqual(empty_target.returncode, 2, empty_target.stderr)
        self.assertEqual(json.loads(empty_target.stdout)["reason"], "invalid-target")
        alias = self.alias(baseline, "hardlink", "output.json")
        collision = self.invoke("--diff-only", f"--output={alias}", project)
        self.assert_refused(collision, "baseline")
        self.assertEqual(baseline.read_text(encoding="utf-8"), "[]")

    def test_explicit_baseline_refresh_is_still_supported(self):
        source = self.source()
        baseline = self.work / "baseline.json"
        first = self.invoke(f"--save-baseline={baseline}", source)
        self.assertEqual(first.returncode, 1, first.stdout + first.stderr)
        before = baseline.read_bytes()
        baseline.with_suffix(".before").write_bytes(before)
        source.write_text(UNSAFE + 'eval "$user_command"\n', encoding="utf-8")
        output = self.work / "new-report.json"
        result = self.invoke(f"--baseline={baseline}", f"--save-baseline={baseline}",
                             f"--output={output}", source)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotEqual(baseline.read_bytes(), before)
        self.assertEqual(json.loads(baseline.read_bytes())["totals"]["critical"], 2)
        self.assertEqual(output.read_text(encoding="utf-8"), result.stdout)
        self.assertEqual(source.read_text(encoding="utf-8"), UNSAFE + 'eval "$user_command"\n')

    def test_new_only_refresh_saves_full_current_ledger(self):
        first = "  local first=$(printf first)\n"
        second = "  local second=$(printf second)\n"
        header, footer = "#!/bin/bash\nexample() {\n", "}\n"
        source = self.source("example.sh", header + first + footer)
        baseline = self.work / "baseline.json"
        initial = self.invoke("--fail-on-warning", f"--save-baseline={baseline}", source)
        self.assertEqual(initial.returncode, 1, initial.stdout + initial.stderr)
        source.write_text(header + first + second + footer, encoding="utf-8")
        flags = ("--new-only", "--fail-on-warning", f"--baseline={baseline}")
        refreshed = self.invoke(*flags, f"--save-baseline={baseline}", source)
        self.assertEqual(refreshed.returncode, 1, refreshed.stdout + refreshed.stderr)
        filtered = json.loads(refreshed.stdout)
        complete = json.loads(baseline.read_bytes())
        self.assertEqual(filtered["totals"]["warning"], 1)
        self.assertEqual(complete["totals"]["warning"], 2)
        rule = "bash.variable.local_command_subst"
        self.assertEqual([(f["rule_id"], f["line"]) for f in filtered["findings"]], [(rule, 4)])
        self.assertEqual([(f["rule_id"], f["line"]) for f in complete["findings"]], [(rule, 3), (rule, 4)])
        repeated = self.invoke(*flags, f"--save-baseline={baseline}", source)
        self.assertEqual(repeated.returncode, 0, repeated.stdout + repeated.stderr)
        self.assertEqual(json.loads(repeated.stdout)["findings"], [])
        self.assertEqual(json.loads(baseline.read_bytes())["findings"], complete["findings"])
        saved = baseline.read_bytes()
        blocked = self.work / "not-a-directory"
        blocked.write_text("ordinary file\n", encoding="utf-8")
        failed = self.invoke(*flags, f"--save-baseline={baseline}",
                             f"--also=json:{blocked / 'report.json'}", source)
        self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
        self.assertEqual(baseline.read_bytes(), saved)

    def test_complete_partial_report_is_delivered_with_failure_exit(self):
        source = self.source()
        baseline = self.work / "incomplete-baseline.json"
        baseline.write_text('{"status":"partial","findings":[]}\n', encoding="utf-8")
        before = baseline.read_bytes()
        output = self.work / "partial.json"
        output.write_bytes(SENTINEL)
        result = self.invoke("--new-only", f"--baseline={baseline}", f"--output={output}", source)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(output.read_text(encoding="utf-8"), result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["totals"]["critical"], 1)
        self.assertEqual(baseline.read_bytes(), before)

    @unittest.skipUnless(Path("/dev/full").exists(), "requires the POSIX full device")
    def test_unwritable_primary_destination_is_not_success(self):
        source = self.source("clean.sh", CLEAN)
        result = self.invoke("--output=/dev/full", source)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("output", result.stderr.lower())
        self.assertTrue(Path("/dev/full").is_char_device())

    def tee_environment(self, actions):
        real = shutil.which("tee")
        self.assertIsNotNone(real)
        shim = self.work / "writer-bin"
        shim.mkdir()
        script = shim / "tee"
        script.write_text(
            "#!/bin/bash\n" + shlex.quote(real) + ' "$@"\nstatus=$?\n'
            + actions + '\nexit "$status"\n', encoding="utf-8",
        )
        script.chmod(0o755)
        return {"PATH": str(shim) + os.pathsep + self.env["PATH"]}

    def test_stream_writer_failure_preserves_previous_report_and_exits_two(self):
        source = self.source("clean.sh", CLEAN)
        output = self.work / "report.json"
        output.write_bytes(SENTINEL)
        env = self.tee_environment('printf "injected writer failure\\n" >&2\nstatus=74')
        result = self.invoke(f"--output={output}", source, env=env)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("injected writer failure", result.stderr)
        self.assertEqual(output.read_bytes(), SENTINEL)
        self.assertEqual(json.loads(result.stdout)["totals"]["critical"], 0)

    @unittest.skipUnless(os.name == "posix", "requires POSIX signal delivery")
    def test_interrupted_delivery_preserves_previous_report(self):
        source = self.source("clean.sh", CLEAN)
        output = self.work / "report.json"
        output.write_bytes(SENTINEL)
        env = self.tee_environment('kill -TERM "$PPID"')
        result = self.invoke(f"--output={output}", source, env=env)
        self.assertIn(result.returncode, (-signal.SIGTERM, 128 + signal.SIGTERM), result.stderr)
        self.assertEqual(output.read_bytes(), SENTINEL)

    def test_jsonl_renderer_failure_preserves_output_including_new_only(self):
        source = self.source()
        baseline = self.work / "baseline.json"
        first = self.invoke(f"--save-baseline={baseline}", source)
        self.assertEqual(first.returncode, 1, first.stdout + first.stderr)
        real = shutil.which("jq")
        self.assertIsNotNone(real)
        shim = self.work / "render-bin"
        shim.mkdir()
        writer = shim / "jq"
        writer.write_text('''#!/usr/bin/env python3
import os
import sys

args = sys.argv[1:]
if (any(arg.endswith("/combined.json") for arg in args)
        and any('type:"totals"' in arg for arg in args)):
    with open(os.environ["UBS_REPORT_TEST_JQ_LOG"], "a", encoding="utf-8") as log:
        log.write("injected totals failure\\n")
    sys.stdout.write('{"incomplete":')
    sys.exit(73)
real = os.environ["UBS_REPORT_TEST_REAL_JQ"]
os.execv(real, [real, *args])
''', encoding="utf-8")
        writer.chmod(0o755)
        for filtered in (False, True):
            with self.subTest(new_only=filtered):
                output = self.work / f"report-{filtered}.jsonl"
                output.write_bytes(SENTINEL)
                other = self.work / f"usable-{filtered}.json"
                log = self.work / f"render-failure-{filtered}.log"
                flags = ["--new-only", f"--baseline={baseline}"] if filtered else []
                result = self.invoke(
                    f"--output={output}", f"--also=json:{other}", *flags, source, fmt="jsonl",
                    env={"PATH": str(shim) + os.pathsep + self.env["PATH"],
                         "UBS_REPORT_TEST_REAL_JQ": real, "UBS_REPORT_TEST_JQ_LOG": str(log)},
                )
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(log.read_text(encoding="utf-8"), "injected totals failure\n")
                self.assertEqual(output.read_bytes(), SENTINEL)
                records = [json.loads(line) for line in result.stdout.splitlines()]
                self.assertEqual([(row["type"], row["reason"], row["exit_code"]) for row in records],
                                 [("error", "report-assembly-failed", 2)])
                report = json.loads(other.read_bytes())
                self.assertEqual(report["status"], "ok")
                self.assertEqual(report["totals"]["critical"], 0 if filtered else 1)

    def test_empty_selections_deliver_reports_and_describe_the_actual_coverage(self):
        project = self.unchanged_project("project")
        unknown = self.work / "unsupported"
        unknown.mkdir()
        (unknown / "only.dart").write_text("void main() {}\n")
        baseline = self.work / "old.json"
        baseline.write_text('{"totals":{"critical":4},"findings":[]}\n')
        for cwd, flags, verdict, reason in (
            (project, ["--staged"], 0, "no-changed-files"),
            (unknown, [], 3, "no-supported-languages"),
        ):
            with self.subTest(reason=reason):
                report = self.work / (reason + ".json")
                html = self.work / (reason + ".html")
                beads = self.work / (reason + ".jsonl")
                sarif = self.work / (reason + ".sarif")
                result = self.invoke(*flags, f"--comparison={baseline}", f"--report-json={report}",
                                     f"--html-report={html}", f"--beads-jsonl={beads}",
                                     f"--also=sarif:{sarif}", ".", cwd=cwd)
                self.assertEqual(result.returncode, verdict, result.stderr)
                primary = json.loads(result.stdout)
                self.assertEqual(primary["result"], reason)
                exported = json.loads(report.read_bytes())
                self.assertEqual(exported["result"], reason)
                self.assertEqual(exported["totals"], primary["totals"])
                self.assertEqual(exported["comparison"]["status"], "unavailable")
                self.assertNotIn("delta", exported["comparison"])
                self.assertIn("No files were scanned", html.read_text())
                rows = [json.loads(line) for line in beads.read_text().splitlines()]
                self.assertEqual(rows[-1]["type"], "totals")
                self.assertEqual(rows[-1]["result"], reason)
                invocation = json.loads(sarif.read_bytes())["runs"][0]["invocations"][0]
                self.assertEqual(invocation["properties"]["result"], reason)

    def test_empty_selection_preserves_baseline_and_reports_unavailable_exports(self):
        project = self.unchanged_project("project")
        previous = self.work / "baseline.json"
        previous.write_bytes(SENTINEL)
        result = self.invoke("--staged", f"--save-baseline={previous}", ".", cwd=project)
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
        self.assertIn("baseline", result.stderr.lower())
        self.assertEqual(previous.read_bytes(), SENTINEL)

    def test_late_delivery_failure_preserves_report_and_exits_two(self):
        source = self.source("clean.sh", CLEAN)
        parent = self.work / "destination"
        parent.mkdir()
        output = parent / "report.json"
        output.write_bytes(SENTINEL)
        moved = self.work / "previous-destination"
        env = self.tee_environment(
            "mv -- " + shlex.quote(str(parent)) + " " + shlex.quote(str(moved)) + "\n"
            + "printf 'blocked parent\\n' > " + shlex.quote(str(parent)),
        )
        result = self.invoke(f"--output={output}", source, env=env)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("output", result.stderr.lower())
        self.assertEqual((moved / "report.json").read_bytes(), SENTINEL)
        self.assertEqual(json.loads(result.stdout)["totals"]["critical"], 0)


    def test_standalone_sarif_sidecar_is_independent_of_primary_format(self):
        cases = (
            ("bash", "sample.sh", UNSAFE),
            ("java", "Sample.java", "class Sample {}\n"),
            ("ruby", "sample.rb", "value = 1\n"),
            ("elixir", "sample.ex", "defmodule Sample do\nend\n"),
        )
        for lang, filename, body in cases:
            source = self.source(f"{lang}/{filename}", body)
            module = ROOT / "modules" / f"ubs-{lang}.sh"
            options = ["--no-bundler"] if lang == "ruby" else []
            for fmt in ("text", "json", "sarif"):
                with self.subTest(lang=lang, fmt=fmt):
                    report = self.work / f"{lang}-{fmt}.sarif"
                    result = subprocess.run(
                        [str(module), *options, f"--format={fmt}", f"--sarif-out={report}", str(source)],
                        cwd=source.parent, env=self.env, capture_output=True, text=True, timeout=90,
                    )
                    self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
                    sarif = json.loads(report.read_bytes())
                    self.assertEqual(sarif["version"], "2.1.0")
                    self.assertTrue(sarif["runs"])
                    if lang == "bash":
                        self.assertEqual(result.returncode, 1)
                        records = [r for run in sarif["runs"] for r in run["results"]
                                   if r["ruleId"] == "bash.security.eval_variable"]
                        self.assertEqual([r["locations"][0]["physicalLocation"]["region"]["startLine"]
                                          for r in records], [3])
                    if fmt == "text":
                        self.assertIn("Summary", result.stdout)
                    elif fmt == "json":
                        self.assertEqual(json.loads(result.stdout)["language"], lang)
                    else:
                        self.assertEqual(json.loads(result.stdout), sarif)

    def test_standalone_sarif_failure_preserves_previous_report(self):
        source = self.source("sample.sh", CLEAN)
        report = self.work / "existing.sarif"
        report.write_bytes(SENTINEL)
        shim_dir = self.work / "bin"
        shim_dir.mkdir()
        python = shutil.which("python3", path=self.env["PATH"])
        self.assertIsNotNone(python)
        shim = shim_dir / "python3"
        shim.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "-m" ] && [ "$2" = "ubs_core" ] && [ "$3" = "findings-sarif" ]; then\n'
            "  echo 'partial converter output'\n  echo 'injected SARIF failure' >&2\n  exit 1\nfi\n"
            f'exec {shlex.quote(python)} "$@"\n'
        )
        shim.chmod(0o755)
        result = subprocess.run(
            [str(ROOT / "modules/ubs-bash.sh"), "--format=sarif", f"--sarif-out={report}", str(source)],
            cwd=self.work, env={**self.env, "PATH": str(shim_dir) + os.pathsep + self.env["PATH"]},
            capture_output=True, text=True, timeout=90,
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("injected SARIF failure", result.stderr)
        self.assertNotIn("partial converter output", result.stdout)
        self.assertEqual(report.read_bytes(), SENTINEL)

    def test_standalone_sarif_refuses_selected_input_and_directory_destinations(self):
        source = self.source("input/clean.sh", CLEAN)
        for dest in (source, self.work):
            with self.subTest(dest=dest):
                result = subprocess.run(
                    [str(ROOT / "modules/ubs-bash.sh"), "--format=text", f"--sarif-out={dest}", str(source)],
                    cwd=self.work, env=self.env, capture_output=True, text=True, timeout=90,
                )
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("SARIF", result.stderr)
                self.assertEqual(source.read_text(), CLEAN)


if __name__ == "__main__":
    unittest.main()
