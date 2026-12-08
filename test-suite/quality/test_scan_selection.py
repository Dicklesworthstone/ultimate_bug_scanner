#!/usr/bin/env python3
"""Regression tests for which files a scan selects and stages.

Issue #114: the ignore spec had four readers. ``ignore_globs_for_rg`` turned
``/ignored/**`` into the ripgrep glob ``!ignored/**``, but the no-rg directory
walk, the git shadow-list filter and the size guard's directory walk each
tested the raw pattern with ``fnmatch`` against a relative path, where a
leading slash can never match. A root-anchored exclude therefore applied on
hosts with ripgrep and silently did nothing on hosts without it, and the size
guard counted bytes the scan would not read. All four now share the generated
``ubs_ignore`` matcher, whose contract is "mean exactly what the rg glob
means".

Issue #113: a regular-file target outside the scan root kept its absolute or
``../`` spelling in the NUL-delimited list handed to ``copy_file_list``, whose
contract is paths relative to its source root. rsync sanitized the name away
and failed the whole run; the python tier would have joined it outside the
workspace. External files are now mirrored under the workspace and copied from
their own parent, and findings report the path the user actually named.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
UBS = REPO_ROOT / "ubs"

# Every fixture file carries one unambiguous critical finding, so the set of
# files a run reports findings for is exactly the set it selected.
FINDING_SOURCE = "import os\neval(input())\n"  # ubs:ignore[python.taint.eval] -- literal positive scanner fixture, never executed

# Every child this file spawns is bounded, so a hung git/bash/rg fails the test
# with its command instead of stalling the suite.
HELPER_TIMEOUT = 120


def write_tree(root: Path, relatives) -> None:
    for rel in relatives:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(FINDING_SOURCE, encoding="utf-8")


def run_ubs(args, cwd, env_extra=None, timeout=600):
    env = os.environ.copy()
    env["UBS_NO_AUTO_UPDATE"] = "1"
    env.update(env_extra or {})
    return subprocess.run(  # ubs:ignore[py.security.command-injection] Fixed repo script and test-owned paths.
        [str(UBS), "--format=json", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=timeout,
    )


def summary(result):
    """The run's JSON document, with a readable failure when it is not JSON."""
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"ubs exited {result.returncode} without a JSON document ({exc})\n"
            f"--- stdout ---\n{result.stdout[-2000:]}\n"
            f"--- stderr ---\n{result.stderr[-2000:]}"
        ) from exc


def reported_files(result) -> set:
    """The files a run reported findings against.

    The top-level ``findings`` ledger carries one entry per finding and is not
    capped, unlike the per-rule ``samples`` lists, so it is the readout that
    can prove exactly which files a scan selected.
    """
    doc = summary(result)
    files = {finding["file"] for finding in doc.get("findings", [])}
    files.update(
        sample["file"]
        for scanner in doc.get("scanners", [])
        for finding in scanner.get("findings", [])
        for sample in finding.get("samples", [])
    )
    return files


def scanned_count(result) -> int:
    return summary(result)["totals"]["files"]


def run_helper(command, *, env=None, timeout=HELPER_TIMEOUT, capture_output=True, **kwargs):
    """A bounded local child: a hung helper must fail the test, not the run."""
    return subprocess.run(command, env=env, timeout=timeout, capture_output=capture_output, **kwargs)  # ubs:ignore[py.security.command-injection] Fixed repo sources and test-owned paths.


def bash_function(name: str) -> str:
    """The source of one top-level shell function from ``ubs``."""
    lines = UBS.read_text(encoding="utf-8").splitlines(keepends=True)
    for index, line in enumerate(lines):
        if line.startswith(f"{name}(){{"):
            for end in range(index + 1, len(lines)):
                if lines[end].startswith("}"):
                    return "".join(lines[index:end + 1])
            break
    raise AssertionError(f"{name}() definition not found in {UBS}")


class IgnoreMatcherParityTest(unittest.TestCase):
    """The shared matcher must select exactly what the rg globs select."""

    TREE = (
        "keep.py",
        "ignored/bad.py",
        "nested/ignored/keep.py",
        "a/b/c.py",
        "x/a/b/c.py",
        "foo.py",
        "deep/foo.py",
        "deep/deeper/foo.py",
        "dir.with.dots/keep.py",
    )

    # The nested controls are the point: stripping a leading slash and matching
    # anywhere would wrongly drop nested/ignored/keep.py, and a glob with a
    # separator has to prune the subtree the way rg does when it matches a
    # directory.
    PATTERNS = (
        "/ignored/**", "ignored", "a/b", "/a/b/**", "**/foo.py", "foo.py",
        "deep/**", "**/ignored/**", "/keep.py", "*.py", "nested",
        # Single-component anchored patterns: the shape whose leading slash
        # used to be stripped and therefore matched at any depth (#121).
        "/ignored", "/nested", "/deep", "/foo.py",
        "dir.with.dots", "/a/b/c.py", "**/deeper", "ignored/bad.py",
        "", "a,b",
        # Bracket expressions, including the two spellings where a `]` directly
        # after `[` or `[!` is a member rather than the terminator.
        "[a-z]*.py", "keep[.]py", "[!k]eep.py", "[]]", "[!]]",
        # `**` that is not surrounded by separators, and the bare wildcards.
        "a**b", "**.py", "deep**foo.py", "a/**b", "**", "*", "a/**/c.py",
        "**/a/**", "/**/foo.py", "?eep.py", "deep/*/foo.py",
    )

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="ubs-matcher-parity-")
        cls.root = Path(cls._tmp.name) / "project"
        write_tree(cls.root, cls.TREE)
        cls.all_files = sorted(
            str(p.relative_to(cls.root)) for p in cls.root.rglob("*") if p.is_file())

        # Generate ubs_ignore.py exactly as a run would, then import it.
        cls._module_dir = tempfile.TemporaryDirectory(prefix="ubs-ignore-module-")
        script = (
            "set -Eeuo pipefail\n"
            f'TMPDIR_RUN="{cls._module_dir.name}"\n'
            "ensure_tmpdir_run(){ :; }\n"
            "IGNORE_MATCHER_DIR=\n"
            + bash_function("ensure_ignore_matcher")
            + "\nensure_ignore_matcher\n"
        )
        run_helper(["bash", "-c", script], check=True)
        import sys
        sys.path.insert(0, cls._module_dir.name)
        import ubs_ignore
        cls.ubs_ignore = ubs_ignore

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()
        cls._module_dir.cleanup()

    def rg_selection(self, spec: str):
        """What rg keeps, given the globs ignore_globs_for_rg emits for spec."""
        script = bash_function("ignore_globs_for_rg") + f'\nignore_globs_for_rg "{spec}"\n'
        globs = run_helper(["bash", "-c", script], check=True, text=True).stdout.split()
        args = ["rg", "--files", "--hidden", "--no-ignore", "--no-messages"]
        for glob in globs:
            args += ["-g", glob]
        listing = run_helper(args, cwd=str(self.root), text=True, check=False)
        return sorted(line.removeprefix("./") for line in listing.stdout.splitlines())

    def test_matcher_matches_ripgrep_for_every_pattern(self) -> None:
        if not shutil.which("rg"):
            self.skipTest("ripgrep is not installed")
        for spec in self.PATTERNS:
            with self.subTest(spec=spec):
                matcher = self.ubs_ignore.IgnoreMatcher(spec)
                kept = sorted(f for f in self.all_files if not matcher.excluded(f))
                self.assertEqual(kept, self.rg_selection(spec))

    def test_root_anchor_keeps_the_same_name_deeper_in_the_tree(self) -> None:
        matcher = self.ubs_ignore.IgnoreMatcher("/ignored/**")
        self.assertTrue(matcher.excluded("ignored/bad.py"))
        self.assertFalse(matcher.excluded("nested/ignored/keep.py"))

    def test_root_anchor_applies_to_a_single_component_pattern(self) -> None:
        # #121: the leading slash was stripped, so `/ignored` became the bare
        # glob `ignored`. A glob with no separator matches a component at any
        # depth in rg, so the anchor silently did nothing and nested/ignored
        # was dropped too — while `/ignored/**` anchored correctly, because it
        # kept a separator. The two spellings now agree.
        matcher = self.ubs_ignore.IgnoreMatcher("/ignored")
        self.assertTrue(matcher.excluded("ignored/bad.py"))
        self.assertFalse(matcher.excluded("nested/ignored/keep.py"))

    def test_path_glob_prunes_the_whole_subtree(self) -> None:
        matcher = self.ubs_ignore.IgnoreMatcher("a/b")
        self.assertTrue(matcher.excluded("a/b"))
        self.assertTrue(matcher.excluded("a/b/c.py"))
        self.assertTrue(matcher.excluded("x/a/b/c.py"))
        self.assertFalse(matcher.excluded("a/bb/c.py"))

    def test_star_does_not_cross_a_separator(self) -> None:
        matcher = self.ubs_ignore.IgnoreMatcher("/a/*")
        self.assertTrue(matcher.excluded("a/b"))
        self.assertFalse(matcher.excluded("x/a/b"))

    def test_empty_spec_excludes_nothing(self) -> None:
        matcher = self.ubs_ignore.IgnoreMatcher("")
        for rel in self.all_files:
            self.assertFalse(matcher.excluded(rel))

    def test_invalid_config_json_fails_closed_with_policy_context(self) -> None:
        for policy in ("{", '{"root":', '{"root":"/project","patterns":[]} trailing'):
            with self.subTest(policy=policy), patch.dict(
                    os.environ, {"UBS_SCAN_CONFIG_EXCLUDES": policy}):
                with self.assertRaisesRegex(ValueError, "Invalid scanner exclusion policy") as failure:
                    self.ubs_ignore.IgnoreMatcher("", root=self.root)
                self.assertIsInstance(failure.exception.__cause__, json.JSONDecodeError)

    def test_valid_config_json_preserves_project_anchoring(self) -> None:
        policy = json.dumps({"root": str(self.root), "patterns": ["/ignored/**"]})
        with patch.dict(os.environ, {"UBS_SCAN_CONFIG_EXCLUDES": policy}):
            matcher = self.ubs_ignore.IgnoreMatcher("", root=self.root)
            self.assertTrue(matcher.excluded("ignored/bad.py"))
            self.assertFalse(matcher.excluded("nested/ignored/keep.py"))
            self.assertFalse(matcher.excluded("keep.py"))
            narrow = self.ubs_ignore.IgnoreMatcher("", root=self.root / "ignored")
            self.assertTrue(narrow.excluded("bad.py"))
            external = self.ubs_ignore.IgnoreMatcher("", root=self.root.parent / "external")
            self.assertFalse(external.excluded("ignored/bad.py"))

    def test_degenerate_patterns_do_not_raise(self) -> None:
        # rg refuses these outright — an empty glob, or an unclosed character
        # class ("error parsing glob") — so there is no selection to compare
        # against and they are checked only for "does not blow up and does not
        # swallow the tree". An ignore pattern that cannot be translated must
        # never abort a scan, which an uncompilable regex previously did.
        for spec in ("/", ",", ",,", "[", "a[b", "[a-", "[]", "[!"):
            with self.subTest(spec=spec):
                matcher = self.ubs_ignore.IgnoreMatcher(spec)
                self.assertFalse(matcher.excluded("keep.py"))
                self.assertFalse(matcher.excluded("a/b/c.py"))


class SelectionPathParityTest(unittest.TestCase):
    """The ripgrep path and the no-rg walk must select the same files."""

    # (pattern, the files it must remove from the tree). Leaving a same-named
    # directory deeper in the tree is what distinguishes a root anchor from an
    # anywhere-match, so those controls carry the test.
    CASES = (
        ("/ignored/**", ("ignored/bad.py",)),
        ("ignored", ("ignored/bad.py", "nested/ignored/keep.py")),
        ("a/b", ("a/b/c.py", "x/a/b/c.py")),
        ("/a/b/**", ("a/b/c.py",)),
        ("**/foo.py", ("foo.py", "deep/foo.py", "deep/deeper/foo.py")),
        ("deep/**", ("deep/foo.py", "deep/deeper/foo.py")),
    )

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="ubs-selection-parity-")
        cls.root = Path(cls._tmp.name) / "project"
        write_tree(cls.root, IgnoreMatcherParityTest.TREE)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_both_paths_scan_the_same_files(self) -> None:
        for pattern, removed in self.CASES:
            survivors = {str(self.root / rel)
                         for rel in IgnoreMatcherParityTest.TREE
                         if rel not in removed}
            with self.subTest(pattern=pattern):
                with_rg = run_ubs(["--exclude", pattern, str(self.root)], self.root)
                without_rg = run_ubs(["--exclude", pattern, str(self.root)], self.root,
                                     {"UBS_TEST_NO_RG": "1"})
                self.assertEqual(reported_files(with_rg), survivors,
                                 f"ripgrep path selected the wrong files for {pattern}")
                self.assertEqual(reported_files(without_rg), survivors,
                                 f"walk path selected the wrong files for {pattern}")
                self.assertEqual(scanned_count(with_rg), len(survivors))
                self.assertEqual(scanned_count(without_rg), len(survivors))


class DirectoryInventoryFailureTest(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "requires POSIX directory permissions")
    def test_unreadable_selected_subtree_cannot_publish_a_clean_scan(self):
        with tempfile.TemporaryDirectory(prefix="ubs-inventory-failure-") as work:
            base = Path(work)
            project = base / "project"
            locked = project / "locked"
            locked.mkdir(parents=True)
            (locked / "second.py").write_text("second = 2\n", encoding="utf-8")
            (project / "first.py").write_text("first = 1\n", encoding="utf-8")
            outside = base / "external.py"
            outside.write_text("external = 3\n", encoding="utf-8")
            (project / "linked.py").symlink_to(outside)
            locked.chmod(0)
            try:
                if os.access(locked, os.R_OK):
                    self.skipTest("host can traverse a mode-000 directory")
                common = {"HOME": str(base), "XDG_DATA_HOME": str(base / "data"),
                          "UBS_MAX_DIR_SIZE_MB": "0", "ENABLE_UV_TOOLS": "0"}
                for no_rg in ("0", "1"):
                    env = dict(common, UBS_TEST_NO_RG=no_rg)
                    for fmt, targets in (("json", ["."]), ("sarif", ["first.py", "locked"])):
                        with self.subTest(no_rg=no_rg, fmt=fmt):
                            result = run_ubs(["--ci", "--no-cache", "--only=python", "--format=" + fmt,
                                              *targets], project, env)
                            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                            doc = summary(result)
                            if fmt == "json":
                                self.assertEqual(doc["reason"], "file-list-failed")
                            else:
                                invocation = doc["runs"][0]["invocations"][0]
                                self.assertFalse(invocation["executionSuccessful"])
                                self.assertEqual(invocation["properties"]["reason"], "file-list-failed")
                            self.assertIn("locked", result.stderr)
                    # The root-anchored project exclusion must be applied
                    # before traversing its children on either listing path.
                    config = project / ".ubs.json"
                    config.write_text(json.dumps({"exclude": ["/locked/**"]}), encoding="utf-8")
                    try:
                        clean = run_ubs(["--ci", "--no-cache", "--only=python", "."], project, env)
                        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
                        # A policy-aware retry must keep rg's symlink contract.
                        # Without rg the original walk includes the file link.
                        self.assertEqual(scanned_count(clean), 2 if no_rg == "1" else 1)
                    finally:
                        config.rename(base / ("policy-" + no_rg + ".json"))
            finally:
                locked.chmod(0o700)


class GoInventorySelectionTest(unittest.TestCase):
    """Go inventory must consume the same selected files as every other pass."""

    def setUp(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        self.scratch = tempfile.TemporaryDirectory(prefix="go-inventory-selection-", dir=artifacts)
        self.root = Path(self.scratch.name)
        self.project = self.root / "project with spaces"
        self.project.mkdir()
        (self.project / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
        for directory, version in ((self.project, "1.24"), (self.project / "ignored", "1.10")):
            directory.mkdir(exist_ok=True)
            (directory / "go.mod").write_text(f"module example.invalid/inventory\n\ngo {version}\n", encoding="utf-8")
            (directory / "go.sum").write_text("", encoding="utf-8")
            (directory / "go.work").write_text(f"go {version}\nuse .\n", encoding="utf-8")
            (directory / "go.work.sum").write_text("", encoding="utf-8")
        (self.project / ".ubsignore").write_text("/ignored/**\n", encoding="utf-8")
        self.env = dict(os.environ, UBS_NO_AUTO_UPDATE="1", UBS_CACHE_DIR=str(self.root / "cache"))
        self.env.pop("UBS_NO_CACHE", None)

    def tearDown(self) -> None:
        self.scratch.cleanup()

    def scan(self, label, command, extra=None):
        started = time.perf_counter()
        print(f"[go-inventory:{label}] RUN {command!r}", flush=True)
        result = run_helper(command, cwd=self.project, env={**self.env, **(extra or {})},
                            text=True, check=False, timeout=180)
        elapsed = time.perf_counter() - started
        logs = self.root / label
        logs.mkdir()
        (logs / "stdout.log").write_text(result.stdout, encoding="utf-8")
        (logs / "stderr.log").write_text(result.stderr, encoding="utf-8")
        (logs / "command.json").write_text(json.dumps({
            "command": [str(arg) for arg in command], "cwd": str(self.project),
            "exit": result.returncode, "elapsed": elapsed, "python": sys.version,
            "source_sha256": {str(path.relative_to(REPO_ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in (UBS, REPO_ROOT / "modules/helpers/ubs_core/go_scan.py")},
        }, indent=2) + "\n", encoding="utf-8")
        context = f"{command!r}\nexit={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        print(f"[go-inventory:{label}] END exit={result.returncode} ({elapsed:.3f}s); {logs}", flush=True)
        return result, context

    def meta_command(self, output="json", target=None):
        return [str(UBS), "--ci", "--fail-on-warning", "--only=golang",
                "--format=" + output, str(target or self.project)]

    def test_meta_inventory_respects_ignore_with_cold_warm_and_walk_selection(self):
        for label, extra in (("cold", {}), ("warm", {}), ("walk", {"UBS_TEST_NO_RG": "1"})):
            with self.subTest(case=label):
                result, context = self.scan(label, self.meta_command(), extra)
                doc = summary(result)
                self.assertEqual(result.returncode, 0, context)
                self.assertEqual(doc["status"], "ok", context)
                self.assertEqual(doc["totals"]["files"], 5, context)
                self.assertEqual(doc["totals"]["critical"], 0, context)
                self.assertEqual(doc["totals"]["warning"], 0, context)
                self.assertFalse(any("/ignored/" in item["file"] for item in doc["findings"]), context)
                present = [item for item in doc["findings"] if item["rule_id"] == "go.build.go-mod-present"]
                self.assertEqual([Path(item["file"]) for item in present], [self.project.resolve() / "go.mod"], context)

    def test_sarif_drops_ignored_manifest_hazards(self):
        result, context = self.scan("sarif-ignored", self.meta_command("sarif"))
        doc = summary(result)
        self.assertEqual(result.returncode, 0, context)
        self.assertFalse(any(item["ruleId"] == "go.build.go-mod-outdated"
                             for run in doc["runs"] for item in run.get("results", [])), context)

    def test_selected_manifest_still_reports_outdated_directive_in_sarif(self):
        selected = self.root / "selected manifest" / "go.mod"
        selected.parent.mkdir()
        selected.write_bytes((self.project / "ignored" / "go.mod").read_bytes())
        result, context = self.scan("sarif-selected", self.meta_command("sarif", selected))
        doc = summary(result)
        self.assertEqual(result.returncode, 1, context)
        outdated = [item for run in doc["runs"] for item in run.get("results", [])
                    if item["ruleId"] == "go.build.go-mod-outdated"]
        self.assertEqual(len(outdated), 1, context)
        self.assertEqual(outdated[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3, context)
        self.assertEqual(outdated[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         selected.resolve().as_uri(), context)

    def test_directory_alias_keeps_inventory_exclusions_cache_and_source_findings(self):
        source = self.project / "main.go"
        source.write_text("package main\nimport mathrand \"math/rand\"\n"
                          "func sessionToken() int64 {\n  return mathrand.Int63()\n}\n"
                          "func main() {}\n", encoding="utf-8")
        alias = self.root / "directory alias"
        alias.symlink_to(self.project.resolve(), target_is_directory=True)
        expected_files = {
            "go.build.go-mod-present": self.project.resolve() / "go.mod",
            "go.build.go-work": self.project.resolve() / "go.work",
            "go.security.insecure-random": source.resolve(),
        }
        baseline = None
        for label, target, extra in (("alias-cold", alias, {}), ("alias-warm", alias, {}),
                                     ("alias-walk", alias, {"UBS_TEST_NO_RG": "1"}),
                                     ("alias-physical", self.project.resolve(), {})):
            with self.subTest(case=label):
                result, context = self.scan(label, self.meta_command(target=target), extra)
                doc = summary(result)
                self.assertEqual(result.returncode, 1, context)
                self.assertEqual(doc["status"], "ok", context)
                self.assertEqual(doc["project"], str(self.project.resolve()), context)
                self.assertEqual(doc["totals"]["files"], 5, context)
                self.assertEqual(doc["totals"]["critical"], 1, context)
                self.assertEqual(doc["totals"]["warning"], 0, context)
                self.assertFalse(any("/ignored/" in item["file"] for item in doc["findings"]), context)
                for rule, path in expected_files.items():
                    findings = [item for item in doc["findings"] if item["rule_id"] == rule]
                    self.assertEqual([Path(item["file"]) for item in findings], [path], context)
                    if rule == "go.security.insecure-random":
                        self.assertEqual(findings[0]["line"], 4, context)
                findings = sorted(json.dumps(item, sort_keys=True) for item in doc["findings"])
                if baseline is None:
                    baseline = findings
                else:
                    self.assertEqual(findings, baseline, context)
                profile = doc["scanners"][0]["extras"]["profile"]
                self.assertEqual(profile["cache_hits"], 0 if label == "alias-cold" else 5, context)
                self.assertEqual(profile["cache_misses"], 5 if label == "alias-cold" else 0, context)

    def test_direct_module_directory_keeps_selected_manifests(self):
        command = [str(REPO_ROOT / "modules/ubs-golang.sh"), "--ci", "--fail-on-warning",
                   "--format=json", "--exclude=ignored", str(self.project)]
        result, context = self.scan("module-directory", command)
        doc = summary(result)
        self.assertEqual(result.returncode, 0, context)
        self.assertEqual(doc["files"], 5, context)
        self.assertEqual(doc["critical"], 0, context)
        self.assertEqual(doc["warning"], 0, context)
        present = [item for item in doc["findings"] if item["rule"] == "go.build.go-mod-present"]
        self.assertEqual([Path(item["path"]) for item in present], [self.project / "go.mod"], context)

    def test_direct_module_nul_file_list_is_authoritative_for_inventory(self):
        source = self.project / "main.go"
        manifest = self.project / "ignored" / "go.mod"
        for label, selected in (("files-source", [source]), ("files-manifest", [source, manifest])):
            with self.subTest(case=label):
                listing = self.root / (label + ".files")
                listing.write_bytes(b"\0".join(os.fsencode(path) for path in selected) + b"\0")
                command = [str(REPO_ROOT / "modules/ubs-golang.sh"), "--ci", "--fail-on-warning",
                           "--format=json", "--files-from=" + str(listing), str(self.project)]
                result, context = self.scan(label, command)
                doc = summary(result)
                self.assertEqual(result.returncode, 1 if manifest in selected else 0, context)
                self.assertEqual(doc["status"], "ok", context)
                self.assertEqual(doc["files"], len(selected), context)
                self.assertEqual(doc["critical"], 0, context)
                self.assertEqual(doc["warning"], 1 if manifest in selected else 0, context)
                outdated = [item for item in doc["findings"] if item["rule"] == "go.build.go-mod-outdated"]
                self.assertEqual([(Path(item["path"]), item["line"]) for item in outdated],
                                 [(manifest, 3)] if manifest in selected else [], context)


class GitShadowFilterTest(unittest.TestCase):
    """The staged-file filter reads the ignore spec the same way."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ubs-git-filter-")
        self.root = Path(self._tmp.name) / "repo"
        write_tree(self.root, ("keep.py", "ignored/bad.py", "nested/ignored/keep.py"))
        for command in (
            ["git", "init", "-q", "-b", "main"],
            ["git", "add", "-A"],
            ["git", "-c", "user.email=t@example.com", "-c", "user.name=t",
             "commit", "-qm", "init"],
        ):
            run_helper(command, cwd=str(self.root), check=True)
        for rel in ("keep.py", "ignored/bad.py", "nested/ignored/keep.py"):
            path = self.root / rel
            path.write_text(path.read_text(encoding="utf-8") + "import sys\n",
                            encoding="utf-8")
        run_helper(["git", "add", "-A"], cwd=str(self.root), check=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_staged_scan_honours_root_anchored_exclude(self) -> None:
        result = run_ubs(["--staged", "--exclude", "/ignored/**", "."], self.root)
        # nested/ignored/keep.py is not at the root, so anchoring must keep it.
        self.assertEqual(scanned_count(result), 2)
        self.assertNotIn(str(self.root / "ignored/bad.py"), reported_files(result))


class GitIndexSelectionTest(unittest.TestCase):
    """A pre-commit scan checks the index, including partially staged files."""

    CLEAN = "value = 1\n"

    def setUp(self) -> None:
        self.started = time.monotonic()
        print(f"[{self.id()}] RUN", flush=True)
        self._tmp = tempfile.TemporaryDirectory(prefix="ubs-git-index-")
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        self.artifacts = REPO_ROOT / "test-suite" / "artifacts" / "git-index-selection" / self._testMethodName
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.git("init", "--quiet", "-b", "main")

    def tearDown(self) -> None:
        result = self._outcome.result
        failed = any(test is self for test, _ in result.failures + result.errors)
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} "
              f"({time.monotonic() - self.started:.3f}s)", flush=True)
        self._tmp.cleanup()

    def git(self, *args, check=True):
        return run_helper(
            ["git", "-c", "user.name=UBS Test", "-c", "user.email=ubs-test@example.invalid",
             "-c", "commit.gpgsign=false", "-C", str(self.root), *args],
            text=True, check=check,
        )

    def write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def initial_commit(self, files=None):
        for relative, content in (files or {"sample.py": "value = 0\n"}).items():
            self.write(relative, content)
        self.git("add", "-A")
        self.git("commit", "--quiet", "-m", "initial fixture")

    def scan(self, label="staged", *, mode="--staged", target=".", cwd=None, env=None):
        result = run_ubs(
            ["--ci", "--only=python", mode, target], cwd or self.root,
            {"UBS_NO_CACHE": "1", "UBS_ENABLE_AUTO_UPDATE": "0", **(env or {})},
        )
        (self.artifacts / f"{label}.stdout.log").write_text(result.stdout, encoding="utf-8")
        (self.artifacts / f"{label}.stderr.log").write_text(result.stderr, encoding="utf-8")
        return result

    def assert_report(self, result, *, files, buggy=()):
        details = f"exit={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        self.assertEqual(result.returncode, 1 if buggy else 0, details)
        doc = summary(result)
        self.assertEqual(doc.get("status"), "ok", details)
        self.assertFalse(doc.get("failed_modules"), details)
        self.assertEqual(doc["totals"]["files"], len(files), details)
        self.assertEqual(reported_files(result), {str(self.root / name) for name in buggy}, details)
        tainted = {finding["file"] for finding in doc.get("findings", [])
                   if finding.get("rule_id") == "python.taint.eval"}
        self.assertEqual(tainted, {str(self.root / name) for name in buggy}, details)
        if not buggy:
            self.assertEqual(doc["totals"]["critical"], 0, details)
            self.assertEqual(doc["totals"]["warning"], 0, details)

    def test_staged_literal_paths_select_index_even_if_worktree_file_was_moved(self) -> None:
        self.initial_commit()
        for name in ("scope/name[1].py", "scope/name1.py", "outside.py"):
            self.write(name, FINDING_SOURCE)
        self.git("add", "-A")
        (self.root / "scope/name[1].py").rename(self.root / "moved.txt")
        for keep in ("0", "1"):
            with self.subTest(keep=keep):
                result = self.scan("literal-" + keep, target="name[1].py", cwd=self.root / "scope",
                                   env={"UBS_KEEP_TEMP": keep})
                self.assert_report(result, files=["scope/name[1].py"], buggy=["scope/name[1].py"])

    def test_diff_literal_path_excludes_neighbor_changes(self) -> None:
        self.initial_commit({"scope/name[1].py": self.CLEAN, "scope/name1.py": self.CLEAN})
        self.write("scope/name[1].py", "clean = 2\n")
        self.write("scope/name1.py", FINDING_SOURCE)
        result = self.scan("literal-diff", mode="--diff", target="scope/name[1].py")
        self.assert_report(result, files=["scope/name[1].py"])

    def test_staged_multiple_file_and_directory_targets_keep_their_union(self) -> None:
        self.initial_commit()
        for name in ("scope/a.py", "b.py", "other.py"):
            self.write(name, FINDING_SOURCE)
        self.git("add", "-A")
        result = run_ubs(["--ci", "--only=python", "--staged", "--files=scope,b.py"], self.root,
                         {"UBS_NO_CACHE": "1"})
        self.assert_report(result, files=["scope/a.py", "b.py"], buggy=["scope/a.py", "b.py"])

    def test_staged_hazard_survives_unstaged_fix(self) -> None:
        self.initial_commit()
        self.write("sample.py", FINDING_SOURCE)
        self.git("add", "sample.py")
        self.write("sample.py", self.CLEAN)
        self.assert_report(self.scan(), files=["sample.py"], buggy=["sample.py"])
        self.assert_report(self.scan("diff", mode="--diff"), files=["sample.py"])

    def test_staged_selection_uses_the_index_ignore_file(self) -> None:
        self.initial_commit({"scope/.ubsignore": "previous.py\n"})
        for name in ("commit.py", "ignore.py"):
            self.write("scope/" + name, FINDING_SOURCE)
        self.write("scope/.ubsignore", "/ignore.py\n")
        self.git("add", "-A")
        self.write("scope/.ubsignore", "/commit.py\n")
        for keep in ("0", "1"):
            with self.subTest(keep=keep):
                self.assert_report(
                    self.scan("snapshot-" + keep, target="scope", env={"UBS_KEEP_TEMP": keep}),
                    files=["scope/commit.py"], buggy=["scope/commit.py"])

    def test_worktree_only_ignore_file_cannot_hide_a_staged_source(self) -> None:
        self.initial_commit()
        self.write("sample.py", FINDING_SOURCE)
        self.git("add", "sample.py")
        self.write(".ubsignore", "sample.py\n")
        self.assert_report(self.scan(), files=["sample.py"], buggy=["sample.py"])

    def test_staged_scan_honours_an_explicit_external_ignore_file(self) -> None:
        self.write(".ubsignore", "include.py\n")
        for name in ("include.py", "omit.py"):
            self.write(name, FINDING_SOURCE)
        self.git("add", "-A")
        external = Path(self._tmp.name) / "policy"
        external.write_text("omit.py\n", encoding="utf-8")
        result = run_ubs(["--staged", "--only=python", "--ci", "--ignore-file", str(external),
                          "."], self.root, {"UBS_NO_CACHE": "1"})
        self.assert_report(result, files=["include.py"], buggy=["include.py"])

    def test_unstaged_hazard_is_not_part_of_staged_scan(self) -> None:
        self.initial_commit()
        self.write("sample.py", self.CLEAN)
        self.git("add", "sample.py")
        self.write("sample.py", FINDING_SOURCE)
        self.assert_report(self.scan(), files=["sample.py"])
        self.assert_report(self.scan("diff", mode="--diff"),
                           files=["sample.py"], buggy=["sample.py"])

    def test_staged_source_missing_from_worktree_is_still_scanned(self) -> None:
        self.initial_commit()
        source = self.write("sample.py", FINDING_SOURCE)
        self.git("add", "sample.py")
        source.rename(Path(self._tmp.name) / "parked.py")
        self.assertFalse(source.exists())
        self.assert_report(self.scan(), files=["sample.py"], buggy=["sample.py"])

    def test_initial_commit_scans_the_index_without_head(self) -> None:
        self.write("sample.py", FINDING_SOURCE)
        self.git("add", "sample.py")
        self.assertNotEqual(self.git("rev-parse", "--verify", "HEAD", check=False).returncode, 0)
        self.write("sample.py", self.CLEAN)
        self.assert_report(self.scan(), files=["sample.py"], buggy=["sample.py"])

    def test_staged_rename_and_add_report_index_destinations(self) -> None:
        self.initial_commit({"old.py": FINDING_SOURCE})
        renamed = 'renamed "ü"\\name.py'
        added = "new source.py"
        self.git("mv", "old.py", renamed)
        self.write(added, FINDING_SOURCE)
        self.git("add", added)
        self.write(renamed, self.CLEAN)
        self.write(added, self.CLEAN)
        self.assert_report(self.scan(), files=[renamed, added], buggy=[renamed, added])

    def test_subdirectory_scope_does_not_scan_sibling_changes(self) -> None:
        self.initial_commit({"scope/sample.py": self.CLEAN, "sibling.py": self.CLEAN})
        for name in ("scope/sample.py", "sibling.py"):
            self.write(name, FINDING_SOURCE)
        self.git("add", "-A")
        for name in ("scope/sample.py", "sibling.py"):
            self.write(name, self.CLEAN)
        self.assert_report(self.scan(target="scope"),
                           files=["scope/sample.py"], buggy=["scope/sample.py"])
        self.assert_report(self.scan("scoped-cwd", cwd=self.root / "scope"),
                           files=["scope/sample.py"], buggy=["scope/sample.py"])

    def test_ignore_filter_preserves_newline_names_and_root_scope(self) -> None:
        self.write(".ubsignore", "/ignored/**\n")
        names = ["line\nbreak.py", "ignored/bad.py", "nested/ignored/keep.py"]
        for name in names:
            self.write(name, FINDING_SOURCE)
        self.git("add", "-A")
        for name in names:
            self.write(name, self.CLEAN)
        expected = ["line\nbreak.py", "nested/ignored/keep.py"]
        self.assert_report(self.scan(), files=expected, buggy=expected)

    def test_git_enumeration_failure_cannot_report_clean(self) -> None:
        self.initial_commit()
        self.write("sample.py", FINDING_SOURCE)
        self.git("add", "sample.py")
        real_git = shutil.which("git")
        self.assertIsNotNone(real_git)
        stub_dir = Path(self._tmp.name) / "bin"
        stub_dir.mkdir()
        wrapper = stub_dir / "git"
        wrapper.write_text(
            '#!/usr/bin/env bash\n'
            'for arg in "$@"; do\n'
            '  case "$arg" in diff|diff-index|diff-tree)\n'
            '    printf "%s\\n" "fatal: index enumeration test failure" >&2; exit 71;;\n'
            '  esac\n'
            'done\n'
            'exec "$UBS_TEST_REAL_GIT" "$@"\n', encoding="utf-8",
        )
        wrapper.chmod(0o755)
        env = {"PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}",
               "UBS_TEST_REAL_GIT": real_git}
        for mode in ("--staged", "--diff"):
            with self.subTest(mode=mode):
                result = self.scan(mode[2:], mode=mode, env=env)
                details = result.stdout + result.stderr
                self.assertEqual(result.returncode, 2, details)
                self.assertIn("index enumeration test failure", details)
                self.assertNotIn("No changed files to scan", details)

    def test_unmerged_index_cannot_report_clean(self) -> None:
        self.initial_commit()
        self.git("switch", "--quiet", "-c", "conflicting")
        self.write("sample.py", FINDING_SOURCE)
        self.git("add", "sample.py")
        self.git("commit", "--quiet", "-m", "conflicting change")
        self.git("switch", "--quiet", "main")
        self.write("sample.py", self.CLEAN)
        self.git("add", "sample.py")
        self.git("commit", "--quiet", "-m", "main change")
        self.assertEqual(self.git("merge", "--no-edit", "conflicting", check=False).returncode, 1)
        self.assertTrue(self.git("ls-files", "--unmerged").stdout)
        result = self.scan()
        details = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, details)
        self.assertRegex(details.lower(), r"unmerged|unresolved|conflict")
        self.assertNotIn("No changed files to scan", details)

    def test_diff_without_head_fails_instead_of_reporting_clean(self) -> None:
        self.write("sample.py", FINDING_SOURCE)
        self.git("add", "sample.py")
        result = self.scan("diff", mode="--diff")
        details = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, details)
        self.assertIn("HEAD", details)
        self.assertNotIn("No changed files to scan", details)

    def test_changed_uses_scoped_worktree_with_untracked_files(self) -> None:
        self.initial_commit({"scope/modified.py": self.CLEAN, "scope/stable.py": self.CLEAN,
                             ".gitignore": "ignored.py\n", "scope/.ubsignore": "skip.py\n"})
        for name in ("scope/modified.py", "scope/new\nfile.py", "scope/ignored.py",
                     "scope/skip.py", "scope/node_modules/pkg.py", "outside.py"):
            self.write(name, FINDING_SOURCE)
        self.write("scope/added.py", FINDING_SOURCE)
        self.git("add", "scope/added.py")
        self.write("scope/added.py", self.CLEAN)
        expected = ["scope/modified.py", "scope/new\nfile.py"]
        self.assert_report(self.scan(mode="--changed", target="scope"),
                           files=[*expected, "scope/added.py"], buggy=expected)
        self.assert_report(self.scan(mode="--diff", target="scope"),
                           files=["scope/modified.py", "scope/added.py"], buggy=["scope/modified.py"])

    def test_changed_before_first_commit(self) -> None:
        empty = self.scan(mode="--changed")
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertEqual(scanned_count(empty), 0)
        self.assertEqual(summary(empty)["scanners"], [])
        self.write("staged.py", self.CLEAN)
        self.git("add", "staged.py")
        self.write("new.py", FINDING_SOURCE)
        self.assert_report(self.scan(mode="--changed"), files=["staged.py", "new.py"], buggy=["new.py"])

    def test_changed_pathspecs_are_literal_and_stay_in_scope(self) -> None:
        self.initial_commit({"scope/name[1].py": self.CLEAN, "scope/name1.py": self.CLEAN})
        for name in ("scope/name[1].py", "scope/name1.py", "outside.py"):
            self.write(name, FINDING_SOURCE)
        self.assert_report(self.scan(mode="--changed", target="scope/name[1].py"),
                           files=["scope/name[1].py"], buggy=["scope/name[1].py"])
        outside = self.scan(mode="--changed", target="../outside.py", cwd=self.root / "scope")
        self.assertEqual(outside.returncode, 2, outside.stderr)
        self.assertIn("invalid-target", outside.stdout)

    def test_changed_checks_combined_size_before_copy(self) -> None:
        self.initial_commit()
        for name in ("new1.py", "new2.py"):
            self.write(name, "#" * (600 * 1024))
        result = self.scan(mode="--changed", env={"UBS_MAX_DIR_SIZE_MB": "1"})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("directory-too-large", result.stdout)


class ExternalTargetTest(unittest.TestCase):
    """Targets outside the scan root are staged, scanned and named correctly."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ubs-external-target-")
        base = Path(self._tmp.name)
        self.project = base / "project"
        write_tree(self.project, ("local.py",))
        write_tree(base, ("outside.py", "extdir/other.py"))
        self.outside = base / "outside.py"
        self.extdir = base / "extdir"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def assert_scanned(self, result, expected_paths) -> None:
        self.assertEqual(scanned_count(result), len(expected_paths))
        self.assertEqual(reported_files(result), {str(p) for p in expected_paths})
        for path in expected_paths:
            self.assertTrue(Path(path).exists(),
                            f"reported a path that does not exist: {path}")

    def test_absolute_external_file_is_scanned(self) -> None:
        result = run_ubs(["local.py", str(self.outside)], self.project)
        self.assert_scanned(result, [self.project / "local.py", self.outside])

    def test_parent_relative_external_file_is_scanned(self) -> None:
        result = run_ubs(["local.py", "../outside.py"], self.project)
        self.assert_scanned(result, [self.project / "local.py", self.outside])

    def test_external_file_and_directory_together(self) -> None:
        result = run_ubs(["local.py", "../outside.py", str(self.extdir)], self.project)
        self.assert_scanned(result, [self.project / "local.py", self.outside,
                                     self.extdir / "other.py"])

    def test_in_root_file_named_through_parent_is_not_treated_as_external(self) -> None:
        result = run_ubs(["local.py", "../project/local.py"], self.project)
        self.assert_scanned(result, [self.project / "local.py"])

    def test_missing_external_target_is_still_rejected(self) -> None:
        result = run_ubs(["local.py", "../nope.py"], self.project)
        self.assertEqual(result.returncode, 2)

    def test_external_targets_survive_the_python_copy_tier(self) -> None:
        """Without rsync or tar the python tier stages the same files.

        It joins each listed name onto the destination, so an absolute or
        ``..`` entry would land outside the workspace instead of being scanned.
        """
        stub_dir = Path(tempfile.mkdtemp(prefix="ubs-no-tar-"))
        try:
            stub = stub_dir / "tar"
            stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            stub.chmod(0o755)
            env = {
                "UBS_TEST_NO_RSYNC": "1",
                "UBS_TEST_NO_TAR": "1",
                "PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            }
            result = run_ubs(["local.py", "../outside.py"], self.project, env)
            self.assert_scanned(result, [self.project / "local.py", self.outside])
        finally:
            for child in stub_dir.iterdir():
                child.unlink()
            stub_dir.rmdir()


class PostprocessStreamingTests(unittest.TestCase):
    """Exercise the live generated postprocessor, including large reports."""

    def setUp(self) -> None:
        self.started = time.monotonic()
        print(f"[{self.id()}] RUN", flush=True)
        self._tmp = tempfile.TemporaryDirectory(prefix="ubs-postprocess-")
        self.root = Path(self._tmp.name)
        self.raw = self.root / "module.raw"
        self.text = self.root / "module.txt"
        self.summary = self.root / "module.json"
        self.findings = self.root / "module.findings.json"
        self.project = self.root / "project"
        self.project.mkdir()
        run_helper([
            "bash", "-c", 'TMPDIR_RUN="$1"\n' + bash_function("write_postprocess_script")
            + "\nwrite_postprocess_script\n", "postprocess-test", str(self.root),
        ], check=True)

    def tearDown(self) -> None:
        result = self._outcome.result
        failed = any(test is self for test, _ in result.failures + result.errors)
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} "
              f"({time.monotonic() - self.started:.3f}s)", flush=True)
        self._tmp.cleanup()

    def command(self, mode="text", **options):
        args = {
            "mode": mode, "lang": "python", "raw": self.raw, "txt": self.text,
            "json": self.summary, "findings": self.findings, "source": self.project,
            "project": self.project, "require-marker": "1", "timestamp": "fixed",
            "helpers-dir": REPO_ROOT / "modules" / "helpers",
        }
        args.update(options)
        command = [sys.executable, str(self.root / "postprocess.py")]
        for key, value in args.items():
            command.extend([f"--{key}", str(value)])
        return command

    def process(self, mode="text", expected_code=0, **options):
        result = run_helper(self.command(mode, **options), text=True)
        self.assertEqual(result.returncode, expected_code,
                         f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        return result

    def parse_report(self, text, source):
        """Fail with the report identity when a subprocess emits invalid JSON."""
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            self.fail(f"Invalid JSON report {source}: {exc}")

    def test_stream_preserves_counts_partial_paths_suppression_and_permalinks(self) -> None:
        workspace = self.root / "workspace"
        workspace.mkdir()
        source = "value = 1  # ubs:ignore[py.example]\nvalue = 2\n"
        (workspace / "sample.py").write_text(source, encoding="utf-8")
        (self.project / "sample.py").write_text(source, encoding="utf-8")
        raw = (
            "\x1b[34mUBS module: python (contract v2)\x1b[0m\r\n"
            "Files: 9\r\nWarning issues: 88\r\n"
            f"  {workspace}/sample.py:1:3 py.example hidden\r\n"
            f"  {workspace}/sample.py:2:3 py.example visible\r\n"
            "\x1b[31mPartial: [AST_UNAVAILABLE] analyzer unavailable\x1b[0m\r\n"
            "Partial: [OTHER_FAILURE] later reason\r\n"
            "Files scanned: 0\r\nCritical issues: 3\r\n"
            "Warning issues: 2\r\nInfo items: 1\x00\r\nfooter without newline"
        )
        self.raw.write_bytes(raw.encode("utf-8"))
        metrics = self.root / "metrics"
        metrics.mkdir()
        (metrics / "timings.json").write_text('{"elapsed_ms":123}', encoding="utf-8")
        blob = "https://example.test/repo/blob/revision"
        self.process(**{"workspace": workspace, "blob-base": blob,
                        "toplevel": self.project, "metrics-dir": metrics})
        expected = raw.replace("\r\n", "\n").replace(
            f"  {workspace}/sample.py:1:3 py.example hidden\n", ""
        ).replace(str(workspace), str(self.project)).replace(
            "py.example visible\n", f"py.example visible ({blob}/sample.py#L2)\n"
        )
        self.assertEqual(self.text.read_text(encoding="utf-8"), expected)
        self.assertEqual(self.parse_report(self.summary.read_text(encoding="utf-8"), self.summary), {
            "language": "python", "project": str(self.project), "files": 9,
            "critical": 3, "warning": 2, "info": 1, "timestamp": "fixed",
            "status": "partial", "module_error": "AST_UNAVAILABLE",
            "message": "analyzer unavailable", "extras": {"elapsed_ms": 123},
        })

    def test_contract_rejection_preserves_text_without_inventing_summary(self) -> None:
        raw = "Critical issues: 99\nThis is not a contract report.\n"
        self.raw.write_text(raw, encoding="utf-8")
        self.process(expected_code=3)
        self.assertEqual(self.text.read_text(encoding="utf-8"), raw)
        self.assertFalse(self.summary.exists())

    def test_suppression_remains_correct_after_source_cache_eviction(self) -> None:
        rows = ["UBS module: python (contract v2)\n"]
        kept = []
        for number in [*range(12), 0]:
            path = self.project / f"source{number}.py"
            path.write_text("value = 1  # ubs:ignore[py.hidden]\n", encoding="utf-8")
            rows.append(f"{path}:1:1 py.hidden omitted\n")
            visible = f"{path}:1:1 py.visible retained\n"
            rows.append(visible)
            kept.append(visible)
        self.raw.write_text("".join(rows), encoding="utf-8")
        self.process()
        self.assertEqual(self.text.read_text(encoding="utf-8"), rows[0] + "".join(kept))

    def test_ndjson_restores_each_single_file_record_without_changing_messages(self) -> None:
        source = self.project / "nested" / 'quoted"name.py'
        source.parent.mkdir()
        source.write_text("value = 1\n", encoding="utf-8")
        records = [
            {"rule": "py.first", "path": source.name, "line": 1,
             "message": f"keep the literal {source.name} and {source}"},
            {"rule": "py.second", "path": str(source), "line": 1,
             "samples": [{"file": source.name, "uri": str(source)}]},
            {"rule": "py.third", "path": "other.py", "line": 1},
        ]
        self.findings.write_text("".join(json.dumps(record) + "\n" for record in records),
                                 encoding="utf-8")
        self.summary.write_text('{"files":1,"critical":0,"warning":3,"info":0}',
                                encoding="utf-8")
        self.process("json", **{"single-file": source})
        restored = [self.parse_report(line, f"{self.findings}:{number}")
                    for number, line in enumerate(
                        self.findings.read_text(encoding="utf-8").splitlines(), start=1)]
        self.assertEqual([record["path"] for record in restored],
                         ['nested/quoted"name.py', 'nested/quoted"name.py', "other.py"])
        self.assertEqual(restored[0]["message"], records[0]["message"])
        self.assertEqual(restored[1]["samples"],
                         [{"file": 'nested/quoted"name.py', "uri": 'nested/quoted"name.py'}])

    def test_ndjson_workspace_mirrors_take_precedence_and_keep_malformed_lines(self) -> None:
        workspace = self.root / "workspace"
        mirror = workspace / "external" / "sample.py"
        outside = self.root / "outside.py"
        mapping = self.root / "mirrors.0"
        mapping.write_bytes(f"{mirror}\0{outside}\0".encode("utf-8"))
        raw = (json.dumps({"rule": "py.a", "path": str(mirror), "line": 1}) + "\n\n"
               + "malformed line\n"
               + json.dumps({"rule": "py.b", "path": str(workspace / "local.py"), "line": 2}))
        self.findings.write_text(raw, encoding="utf-8")
        self.summary.write_text('{"files":2,"critical":0,"warning":2,"info":0}',
                                encoding="utf-8")
        self.process("json", **{"workspace": workspace, "mirror-map": mapping})
        self.assertEqual(self.findings.read_text(encoding="utf-8"),
                         raw.replace(str(mirror), str(outside)).replace(str(workspace), str(self.project)))

    def test_escaped_workspace_paths_round_trip_in_json_ndjson_and_sarif(self) -> None:
        # Exercise JSON escaping on both sides of the replacement, including
        # producers that escape non-ASCII and those that emit literal UTF-8.
        workspace = self.root / 'shadow"\\café'
        source = self.root / 'source"\\雪'
        mirror = workspace / 'mirror"\\é.py'
        outside = self.root / 'outside"\\界.py'
        local = workspace / "app.py"
        mapping = self.root / "mirrors.0"
        mapping.write_bytes(f"{mirror}\0{outside}\0".encode("utf-8"))
        options = {"workspace": workspace, "source": source, "mirror-map": mapping}
        counts = {"files": 2, "critical": 0, "warning": 2, "info": 0}
        self.summary.write_text(json.dumps({
            **counts, "project": str(workspace), "extras": {str(mirror): [str(local)]},
        }), encoding="utf-8")
        bad = f'bad record referencing {workspace}\n'
        rows = [{"path": str(mirror), "message": f"found in {mirror}"},
                {"path": str(local), "samples": [{"file": str(local)}]}]
        self.findings.write_text(json.dumps(rows[0]) + "\n" + bad
                                 + json.dumps(rows[1], ensure_ascii=False), encoding="utf-8")
        self.process("json", **options)
        doc = json.loads(self.summary.read_text(encoding="utf-8"))
        self.assertEqual(doc["project"], str(source))
        self.assertEqual(doc["extras"], {str(outside): [str(source / "app.py")]})
        first, malformed, last = self.findings.read_text(encoding="utf-8").splitlines(keepends=True)
        self.assertEqual(json.loads(first), {"path": str(outside), "message": f"found in {outside}"})
        self.assertEqual(malformed, bad)
        self.assertFalse(last.endswith("\n"))
        self.assertEqual(json.loads(last), {"path": str(source / "app.py"),
                                           "samples": [{"file": str(source / "app.py")}]})

        sarif = self.root / "out.sarif"
        locations = [{"uri": str(local)}, {"uri": str(mirror)}]
        sarif.write_text(json.dumps({"runs": [{"locations": locations}]}), encoding="utf-8")
        self.process("sarif", sarif=sarif, **options)
        self.assertEqual(json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["locations"],
                         [{"uri": str(source / "app.py")}, {"uri": str(outside)}])

        # Even a plain workspace prefix can map to a destination that needs
        # JSON escaping. This used to turn valid producer output into invalid JSON.
        plain = self.root / "plain"
        self.summary.write_text(json.dumps({**counts, "project": str(plain)}), encoding="utf-8")
        self.process("json", workspace=plain, source=source)
        self.assertEqual(json.loads(self.summary.read_text(encoding="utf-8"))["project"], str(source))

    def test_workspace_spellings_are_resolved_once_for_the_whole_report(self) -> None:
        import runpy
        from types import SimpleNamespace

        restore = runpy.run_path(str(self.root / "postprocess.py"))["restore_json_doc"]
        workspace = self.root / "alias"
        resolved = self.root / "resolved"
        mirrors = [(workspace / f"external{i}", self.root / f"original{i}") for i in range(32)]
        mapping = self.root / "mirrors.0"
        mapping.write_bytes("".join(f"{shadow}\0{original}\0" for shadow, original in mirrors).encode())
        args = SimpleNamespace(workspace=str(workspace), source=str(self.project),
                               mirror_map=str(mapping), single_file="")
        with patch.object(os.path, "realpath", return_value=str(resolved)) as realpath:
            for shadow, original in mirrors:
                row = {"path": str(resolved / shadow.name), "details": [str(workspace / "app.py")]}
                self.assertEqual(restore(row, args), {"path": str(original),
                                                       "details": [str(self.project / "app.py")]})
        realpath.assert_called_once_with(str(workspace))

    def test_malformed_summary_cannot_be_repaired_by_path_replacement(self) -> None:
        workspace = self.root / 'unescaped"quote'
        raw = '{"files":0,"critical":0,"warning":0,"info":0,"project":"' + str(workspace) + '"}'
        self.summary.write_text(raw, encoding="utf-8")
        self.process("json", expected_code=3, workspace=workspace)
        self.assertEqual(self.summary.read_text(encoding="utf-8"), raw)

    @unittest.skipUnless(sys.platform.startswith("linux"), "peak RSS units are Linux KiB")
    def test_large_reports_stay_below_128_mib_and_preserve_every_byte(self) -> None:
        import hashlib

        # 400K physical output lines exercise the formerly unbounded raw-text,
        # split-lines and suppression buffers. This is a postprocessor probe,
        # not a claim about total memory of a 400K-line source-tree scan.
        with self.raw.open("w", encoding="utf-8") as stream:
            stream.write("UBS module: python (contract v2)\n")
            row = "  source.py:9:2 py.example " + "long diagnostic detail " * 6 + "\n"
            block = row * 1000
            for _ in range(400):
                stream.write(block)
            stream.write("Files scanned: 1\nCritical issues: 0\nWarning issues: 400000\nInfo items: 0\n")
        peak = self.root / "peak-rss.txt"
        # Linux ru_maxrss can include the test runner's resident size before
        # exec. VmHWM retains this executable's peak, including freed buffers.
        wrapper = (
            "import pathlib, runpy, sys\n"
            "peak = pathlib.Path(sys.argv.pop(1))\n"
            "sys.argv = sys.argv[1:]\n"
            "try:\n"
            "    runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "finally:\n"
            "    high_water = next(line.split()[1] for line in pathlib.Path('/proc/self/status').read_text().splitlines() if line.startswith('VmHWM:'))\n"
            "    peak.write_text(high_water)\n"
        )
        result = run_helper([sys.executable, "-c", wrapper, str(peak),
                             *self.command(**{"no-suppress": "1"})[1:]], text=True)
        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertLess(int(peak.read_text()), 128 * 1024)

        def digest(path):
            with path.open("rb") as stream:
                return hashlib.file_digest(stream, "sha256").hexdigest()

        self.assertEqual(digest(self.raw), digest(self.text))
        doc = self.parse_report(self.summary.read_text(encoding="utf-8"), self.summary)
        self.assertEqual((doc["files"], doc["critical"], doc["warning"], doc["info"]),
                         (1, 0, 400000, 0))

        # JSON scans used to read their NDJSON sink in full, then try to parse
        # it as one document. No restoration is needed for source-tree scans.
        with self.findings.open("w", encoding="utf-8") as stream:
            row = json.dumps({"rule": "py.example", "path": "sample.py", "line": 9,
                              "message": "long diagnostic detail " * 6}) + "\n"
            for _ in range(400):
                stream.write(row * 1000)
        expected_digest = digest(self.findings)
        result = run_helper([sys.executable, "-c", wrapper, str(peak),
                             *self.command("json")[1:]], text=True)
        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertLess(int(peak.read_text()), 128 * 1024)
        self.assertEqual(digest(self.findings), expected_digest)
        self.assertEqual(self.parse_report(self.summary.read_text(encoding="utf-8"), self.summary), doc)


class ReadOnlyWorkspaceTest(unittest.TestCase):
    """Issue #228: writable private copies and verdict-preserving cleanup.

    Fixtures remain in artifacts. Cleanup faults are injected at the removal
    boundary, while copy-tier checks use the actual available copy tools.
    """

    def setUp(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="readonly-workspace-", dir=artifacts))

    @unittest.skipUnless(os.name == "posix", "requires POSIX permission bits")
    def test_readonly_sources_have_writable_copies_in_every_copy_tier(self):
        source = self.root / "source"
        nested = source / "nested dir" / "sub"
        nested.mkdir(parents=True)
        files = (nested / "a.rs", nested / "b.rs")
        for path, mode in zip(files, (0o444, 0o555)):
            path.write_text("pub fn answer() -> i32 { 42 }\n", encoding="utf-8")
            path.chmod(mode)
        for directory in (nested, nested.parent, source):
            directory.chmod(0o555)
        paths = [source, *source.rglob("*")]
        before = {str(path): (path.stat().st_mode, path.read_bytes() if path.is_file() else None)
                  for path in paths}
        listing = self.root / "files.0"
        listing.write_bytes(b"".join(os.fsencode(path.relative_to(source)) + b"\0" for path in files))
        script = "\n".join([
            "set -Eeuo pipefail", 'TMPDIR_RUN="$1"', "DIM= INFO= RESET= RED= X=",
            'ensure_dir(){ mkdir -p "$1"; }', 'say(){ printf "%s\\n" "$*" >&2; }',
            *(bash_function(name) for name in ("need_cmd", "ubs_remove_temp", "copy_file_list",
                                               "report_copy_failure", "report_rsync_failure")),
            'copy_file_list "$2" "$3" "$4"',
        ])
        tiers = (("rsync", {}), ("tar", {"UBS_TEST_NO_RSYNC": "1"}),
                 ("python", {"UBS_TEST_NO_RSYNC": "1", "UBS_TEST_NO_TAR": "1"}))
        for tier, overrides in tiers:
            with self.subTest(tier=tier):
                if tier != "python" and not shutil.which(tier):
                    self.skipTest(f"real {tier} is required for this copy-tier check")
                scratch = self.root / tier
                scratch.mkdir()
                destination = scratch / "shadow"
                env = dict(os.environ, UBS_KEEP_TEMP="1", UBS_TEST_NO_RSYNC="0", UBS_TEST_NO_TAR="0")
                env.update(overrides)
                result = run_helper(["bash", "-c", script, "copy-test", str(scratch),
                                     str(source), str(listing), str(destination)], env=env, text=True)
                (scratch / "stdout.log").write_text(result.stdout, encoding="utf-8")
                (scratch / "stderr.log").write_text(result.stderr, encoding="utf-8")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual({str(path): (path.stat().st_mode,
                                             path.read_bytes() if path.is_file() else None)
                                  for path in paths}, before)
                for path in files:
                    copied = destination / path.relative_to(source)
                    self.assertEqual(copied.read_bytes(), path.read_bytes())
                    self.assertEqual(copied.stat().st_mode & 0o111, path.stat().st_mode & 0o111)
                    if tier == "rsync":
                        self.assertEqual(copied.stat().st_mode & 0o600, 0o600, str(copied))
                for directory in [destination, *destination.rglob("*")]:
                    if directory.is_dir():
                        self.assertEqual(directory.stat().st_mode & 0o700, 0o700, str(directory))

    def test_cleanup_failures_preserve_exit_report_and_signal_status(self):
        first, second, run = (self.root / name for name in ("first", "second", "run"))
        first.write_text("retained\n", encoding="utf-8")
        second.write_text("retained\n", encoding="utf-8")
        run.mkdir()
        lines = UBS.read_text(encoding="utf-8").splitlines()
        early = next(line for line in lines if line.startswith("trap 'finish_early_exit' EXIT"))
        normal = next(line for line in lines if line.startswith("trap 'ubs_exit_status=$?;"))
        term = next(line for line in lines if line.startswith("trap 'on_interrupt TERM' TERM"))
        on_err = next(line for line in lines if line.startswith("on_err(){"))
        definitions = "\n".join(bash_function(name) for name in
                                 ("early_cleanup", "finish_early_exit", "cleanup", "on_interrupt"))
        cases = [(handler, status, 0, False) for handler in ("early", "normal")
                 for status in (0, 1, 2, 130)]
        cases += [(handler, 0, write_error, closed) for handler in ("early", "normal")
                  for write_error, closed in ((1, False), (0, True))]
        # Python exposes signal termination as a negative return code on POSIX.
        if os.name == "posix":
            cases += [("term", 0, 0, False), ("term", 0, 1, True)]
        for handler, status, write_error, closed in cases:
            label = f"{handler}-{status}-{write_error}-{closed}"
            with self.subTest(case=label):
                calls = self.root / (label + ".calls")
                trap_line = early if handler == "early" else normal
                script = "\n".join([
                    "set -Eeuo pipefail", "RED= BOLD= DIM= WHITE= RESET=",
                    'calls="$3"; write_error="$4"',
                    'EARLY_TMP_PATHS=("$1/run" "$1/first" "$1/second"); TMPDIR_RUN="$1/run"',
                    'say(){ printf "%s\\n" "$*"; }',
                    'finish_primary_output(){ return "$write_error"; }',
                    'kill_module_pgroups(){ :; }',
                    'ubs_remove_temp(){ local path; for path; do :; done; printf "%s\\0" "$path" >> "$calls"; return 73; }',
                    definitions, on_err, "trap on_err ERR", trap_line,
                    term if handler == "term" else ":",
                    'printf \'%s\\n\' \'{"status":"ok"}\'',
                    "exec 2>&-" if closed else ":",
                    'kill -TERM "$$"' if handler == "term" else 'exit "$2"',
                ])
                result = run_helper(["bash", "-c", script, "cleanup-test", str(self.root),
                                     str(status), str(calls), str(write_error)], text=True)
                (self.root / (label + ".stdout.log")).write_text(result.stdout, encoding="utf-8")
                (self.root / (label + ".stderr.log")).write_text(result.stderr, encoding="utf-8")
                expected = -signal.SIGTERM if handler == "term" else (2 if write_error else status)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertEqual(result.stdout, '{"status":"ok"}\n')
                self.assertEqual(calls.read_bytes().split(b"\0")[:-1],
                                 [os.fsencode(path) for path in (run, first, second)])
                if not closed:
                    self.assertEqual(result.stderr.count("Could not remove scanner temporary path"), 3)
                self.assertTrue(all(path.exists() for path in (run, first, second)))


if __name__ == "__main__":
    unittest.main()


class CachedHelperAllocationTest(unittest.TestCase):
    def test_failed_batch_allocation_keeps_per_file_verification(self):
        script = "\n".join([
            "set -Euo pipefail",
            "TMPDIR_RUN=; EARLY_TMP_PATHS=(); UPDATE_MODULES=0",
            "HELPER_ASSETS=(contract.json)",
            "declare -A HELPER_CHECKSUMS=([contract.json]=test-digest)",
            "mktemp(){ return 1; }",
            "need_cmd(){ return 0; }",
            "ensure_helper_asset(){ printf 'verified:%s\\n' \"$1\"; }",
            # Stop before any redirection if a regression attempts a batch
            # after allocation failed, even when the test runs as root.
            "set -T",
            "trap 'case $BASH_COMMAND in \"sha256sum --zero\"*) exit 97;; esac' DEBUG",
            bash_function("ensure_tmpdir_run"),
            bash_function("ensure_cached_helpers"),
            "ensure_cached_helpers scan || exit $?",
            "[[ $HELPERS_READY == 1 && -z $TMPDIR_RUN ]]",
        ])
        env = dict(os.environ, MODULE_DIR=str(REPO_ROOT / "modules"))
        result = run_helper(["bash", "-c", script], env=env, check=False, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "verified:contract.json")
        self.assertEqual(result.stderr, "")


class SizeGuardExcludeTest(unittest.TestCase):
    """The size guard must measure what the scan will actually select.

    `dir_size_mb_filtered` is the fourth reader of the ignore spec, behind the
    two listing paths and the git filter. It had the same fnmatch mismatch, so
    a root-anchored exclude left the excluded bytes in the total and a project
    could be refused as "directory too large" over a directory the user had
    excluded (issue #114).
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ubs-size-guard-")
        self.root = Path(self._tmp.name) / "project"
        (self.root / "ignored").mkdir(parents=True)
        (self.root / "nested" / "ignored").mkdir(parents=True)
        (self.root / "keep.py").write_text("x = 1\n", encoding="utf-8")
        (self.root / "nested" / "ignored" / "keep.py").write_text("y = 2\n", encoding="utf-8")
        # Large enough that including or excluding it is unambiguous in whole MB.
        (self.root / "ignored" / "big.py").write_text("x = 1\n" * 900_000, encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def measure(self, spec: str) -> int:
        script = "".join([
            "set -uo pipefail\nTMPDIR_RUN=\nIGNORE_MATCHER_DIR=\nEARLY_TMP_PATHS=()\n",
            bash_function("ensure_tmpdir_run"),
            bash_function("need_cmd"),
            bash_function("ensure_ignore_matcher"),
            bash_function("dir_size_mb_filtered"),
            f'\ndir_size_mb_filtered "{self.root}" "{spec}"\n',
        ])
        out = run_helper(["bash", "-c", script], check=True, text=True).stdout
        return int(out.strip().splitlines()[-1])

    def test_root_anchored_exclude_removes_those_bytes_from_the_total(self) -> None:
        unfiltered = self.measure("")
        self.assertGreaterEqual(unfiltered, 5,
                                "fixture should be large enough to measure")
        # `/ignored/**` is root-anchored: the big file goes, the same-named
        # directory one level down stays (and is tiny either way).
        self.assertLess(self.measure("/ignored/**"), unfiltered - 4)
        # A bare name excludes that component at any depth.
        self.assertLess(self.measure("ignored"), unfiltered - 4)
        # An unrelated exclude must not remove the big file.
        self.assertGreaterEqual(self.measure("/nested/**"), unfiltered - 1)

    def test_sparse_file_counts_readable_bytes_in_every_size_path(self) -> None:
        sparse = self.root / "sparse.py"
        with sparse.open("wb") as stream:
            stream.truncate(9 * 1024 * 1024)
        self.assertGreaterEqual(self.measure(""), 14)
        self.assertGreaterEqual(self.measure("ignored"), 9)
        self.assertGreaterEqual(self.measure("/ignored/**"), 9)
        self.assertGreaterEqual(self.measure("sparse.py"), 5)


class ReadOnlyTargetedScanTest(unittest.TestCase):
    """GH #228: targeted multi-file scan of a read-only tree must keep source
    permissions intact, clean its shadow workspace completely, and exit 0."""

    def test_readonly_multifile_scan_cleans_shadow_and_preserves_exit_zero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs-ro228-") as tmp:
            base = Path(tmp)
            ro = base / "ro"
            (ro / "src" / "sub").mkdir(parents=True)
            a_rs = ro / "src" / "sub" / "a.rs"
            b_rs = ro / "src" / "sub" / "b.rs"
            a_rs.write_text("pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n", encoding="utf-8")
            b_rs.write_text("pub fn mul(a: i32, b: i32) -> i32 {\n    a * b\n}\n", encoding="utf-8")
            os.chmod(a_rs, 0o444)
            os.chmod(b_rs, 0o444)
            os.chmod(ro / "src" / "sub", 0o555)
            os.chmod(ro / "src", 0o555)
            os.chmod(ro, 0o555)
            try:
                for fmt in ("json", "text"):
                    with self.subTest(fmt=fmt):
                        scan_tmp = base / f"tmp-{fmt}"
                        scan_tmp.mkdir()
                        env = os.environ.copy()
                        env["UBS_NO_AUTO_UPDATE"] = "1"
                        env["UBS_NO_CACHE"] = "1"
                        env["NO_COLOR"] = "1"
                        env["TMPDIR"] = str(scan_tmp)
                        res = subprocess.run(  # ubs:ignore[py.security.command-injection] Fixed repo script and test-owned paths.
                            [str(UBS), "--no-auto-update", "--no-cache", "--no-color",
                             "--only=rust", "--no-cargo", f"--format={fmt}",
                             "src/sub/a.rs", "src/sub/b.rs"],
                            cwd=str(ro),
                            env=env,
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=120,
                        )
                        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                        if fmt == "json":
                            doc = json.loads(res.stdout)
                            self.assertEqual(doc["status"], "ok")
                            self.assertEqual(doc["totals"]["critical"], 0)
                            self.assertEqual(doc["totals"]["files"], 2)
                        else:
                            self.assertNotIn("Error (exit", res.stdout + res.stderr)
                        self.assertEqual(list(scan_tmp.rglob("*")), [])
                        self.assertEqual(os.stat(ro).st_mode & 0o777, 0o555)
                        self.assertEqual(os.stat(ro / "src" / "sub").st_mode & 0o777, 0o555)
                        self.assertEqual(os.stat(a_rs).st_mode & 0o777, 0o444)
            finally:
                for p in (ro, ro / "src", ro / "src" / "sub", a_rs, b_rs):
                    if p.exists():
                        os.chmod(p, 0o755 if p.is_dir() else 0o644)
