#!/usr/bin/env python3
"""Every embedded ubs_core self-test runs in the gate.

Each analyzer ships SELF_TESTS next to its code, and ubs_core.selftest
collects them with the core library checks, but no gate ran the collection:
only five analyzers' tests ran, in one workflow. spec_hooks.run_record_shape
had been failing unnoticed since absolute finding paths landed (516a189).
"""
from __future__ import annotations

import json
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

HELPERS_DIR = Path(__file__).resolve().parents[2] / "modules" / "helpers"
if str(HELPERS_DIR) not in sys.path:
    sys.path.insert(0, str(HELPERS_DIR))

from ubs_core.registry import LANGS, all_analyzers  # noqa: E402
from ubs_core.selftest import _core_lib_tests  # noqa: E402


def registry_probe(lang: str = "all", extension: Path | None = None) -> dict:
    """Query a fresh interpreter so previous discovery cannot hide omissions."""
    code = textwrap.dedent("""
        import json, sys
        sys.path.insert(0, sys.argv[1])
        from ubs_core import analyzers
        from ubs_core.registry import all_analyzers, analyzers_for_lang, get
        if sys.argv[3]:
            analyzers.__path__.append(sys.argv[3])
        def identity(a):
            return [a.layer, a.lang, a.name, a.run.__module__, a.run.__qualname__,
                    [[name, fn.__module__, fn.__qualname__] for name, fn in a.selftests]]
        lang = sys.argv[2]
        selected = None if lang == 'all' else analyzers_for_lang(lang)
        selected_ids = None if selected is None else [identity(a) for a in selected]
        by_layer = {} if selected is None else {
            layer: [identity(a) for a in get(layer, lang)]
            for layer in sorted({a.layer for a in selected})}
        loaded = sorted(n for n in sys.modules if n.startswith('ubs_core.analyzers.'))
        complete = [identity(a) for a in all_analyzers()]
        repeated = None if selected is None else [identity(a) for a in analyzers_for_lang(lang)]
        print(json.dumps(dict(selected=selected_ids, by_layer=by_layer,
                              complete=complete, repeated=repeated, loaded=loaded)))
    """)
    result = subprocess.run(
        [sys.executable, "-c", code, str(HELPERS_DIR), lang, str(extension or "")],
        capture_output=True, text=True, check=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    return json.loads(result.stdout)


class RegistryDiscoveryTests(unittest.TestCase):
    def test_language_first_matches_complete_discovery(self) -> None:
        complete = registry_probe()["complete"]
        self.assertEqual({a[1] for a in complete}, set(LANGS))
        self.assertGreaterEqual(len([a for a in complete if a[1] == "javascript"]), 45)
        for lang in LANGS:
            with self.subTest(lang=lang):
                result = registry_probe(lang)
                expected = [a for a in complete if a[1] == lang]
                self.assertEqual(result["selected"], expected)
                self.assertEqual(result["repeated"], expected)
                self.assertEqual(result["complete"], complete)
                self.assertEqual(result["by_layer"], {
                    layer: [a for a in expected if a[0] == layer]
                    for layer in {a[0] for a in expected}})
                if lang == "javascript":
                    self.assertNotIn("ubs_core.analyzers.taint_rust", result["loaded"])
                    self.assertNotIn("ubs_core.analyzers.taint_swift_traversal", result["loaded"])

    def test_unlisted_module_dependency_and_reentrant_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "extension_probe.py").write_text(textwrap.dedent("""
                from ubs_core.registry import Analyzer, register, all_analyzers, analyzers_for_lang, get
                from ubs_core.analyzers.taint_cpp_traversal import run
                for lang in ('javascript', 'python'):
                    register(Analyzer(layer='taint', lang=lang,
                                      name='extension_' + lang, run=run))
                assert sum(a.name.startswith('extension_') for a in all_analyzers()) == 2
                for lang in ('javascript', 'python'):
                    assert any(a.name == 'extension_' + lang for a in analyzers_for_lang(lang))
                    assert any(a.name == 'extension_' + lang for a in get('taint', lang))
            """), encoding="utf-8")
            for lang in ("javascript", "python"):
                with self.subTest(lang=lang):
                    result = registry_probe(lang, directory)
                    self.assertIn("extension_" + lang, [a[2] for a in result["selected"]])
                    self.assertIn("ubs_core.analyzers.taint_cpp_traversal", result["loaded"])
                    self.assertEqual(sum(a[2].startswith("extension_") for a in result["complete"]), 2)

    def test_unlisted_module_import_error_is_not_suppressed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "broken_extension.py").write_text(
                "raise RuntimeError('extension import failed')\n", encoding="utf-8")
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                registry_probe("javascript", directory)
            self.assertIn("RuntimeError: extension import failed", caught.exception.stderr)


class RegistryFailureIsolationTests(unittest.TestCase):
    """Real private-package imports; these are controlled loader faults, not tool failures."""

    def setUp(self) -> None:
        artifacts = Path(__file__).resolve().parents[1] / "artifacts" / "registry-failures"
        artifacts.mkdir(parents=True, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix=self._testMethodName + "-", dir=artifacts))
        self.helpers = self.root / "helpers"
        self.package = self.helpers / "ubs_core"
        shutil.copytree(HELPERS_DIR / "ubs_core", self.package,
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.source = self.root / "source.py"
        self.source.write_text("payload = input()\neval(payload)\n", encoding="utf-8")
        self.files = self.root / "files.nul"
        self.files.write_bytes(os.fsencode(self.source) + b"\0")
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("UBS_", "PYTHON"))}
        self.env.update(PYTHONPATH=str(self.helpers), PYTHONDONTWRITEBYTECODE="1",
                        UBS_KEEP_TEMP="1", UBS_NO_CACHE="1", UBS_NO_AUTO_UPDATE="1",
                        UBS_CACHE_DIR=str(self.root / "cache"), ENABLE_UV_TOOLS="0")
        self.calls = 0

    def run(self, result=None):
        started = time.monotonic()
        print(f"[{self.id()}] RUN", flush=True)
        outcome = super().run(result)
        observed = result if result is not None else outcome
        failed = any(test is self or getattr(test, "test_case", None) is self
                     for test, _ in observed.failures + observed.errors)
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} "
              f"({time.monotonic() - started:.3f}s)", flush=True)
        return outcome

    def install(self, name: str, source: str) -> None:
        (self.package / "analyzers" / (name + ".py")).write_text(
            textwrap.dedent(source), encoding="utf-8")

    def invoke(self, *arguments: str, env=None):
        self.calls += 1
        command = [sys.executable, *map(str, arguments)]
        started = time.monotonic()
        process = subprocess.run(command, cwd=self.root, env={**self.env, **(env or {})},
                                 capture_output=True, text=True, timeout=30,
                                 stdin=subprocess.DEVNULL, check=False)
        prefix = self.root / f"command-{self.calls:02d}"
        prefix.with_suffix(".stdout").write_text(process.stdout, encoding="utf-8")
        prefix.with_suffix(".stderr").write_text(process.stderr, encoding="utf-8")
        prefix.with_suffix(".receipt.json").write_text(json.dumps({
            "command": command, "exit_code": process.returncode,
            "elapsed": time.monotonic() - started,
            "source_sha256": {str(path.relative_to(self.package)): hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in (self.package / "registry.py", self.package / "cli.py",
                                           self.package / "analyzers" / "__init__.py")},
        }, indent=2) + "\n", encoding="utf-8")
        return process

    def decoded(self, text: str):
        try:
            return json.loads(text)
        except ValueError as exc:
            self.fail(f"invalid JSON: {exc}\n{text}")

    def records(self, process):
        return [self.decoded(line) for line in process.stdout.splitlines()]

    def test_cli_scan_retains_healthy_native_findings_on_discovery_failure(self) -> None:
        self.install("aaa_failed_import", "raise RuntimeError('selected import fault')\n")
        for layer in ("taint", "scan"):
            with self.subTest(layer=layer):
                result = self.invoke("-m", "ubs_core", layer, "--lang", "python",
                                     "--files-from", self.files)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("selected import fault", result.stderr)
                self.assertEqual([(row["rule"], row["path"], row["line"], row["severity"])
                                  for row in self.records(result)],
                                 [("python.taint.eval", str(self.source), 2, "critical")],
                                 result.stdout + result.stderr)

    def test_native_python_report_and_sarif_keep_findings_and_partial_status(self) -> None:
        self.install("aaa_failed_import", "raise RuntimeError('selected import fault')\n")
        sink, summary = self.root / "findings.jsonl", self.root / "summary.json"
        result = self.invoke("-m", "ubs_core.py_scan", "--files-from", self.files,
                             "--sink", sink, "--json-out", summary,
                             "--project-dir", self.root)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        report = self.decoded(summary.read_text(encoding="utf-8"))
        self.assertEqual((report["status"], report["module_error"]), ("partial", "ANALYZER_ERROR"))
        self.assertIn("selected import fault", report["message"])
        rows = [self.decoded(line) for line in sink.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([(row["path"], row["line"], row["severity"])
                          for row in rows if row["rule"] == "python.taint.eval"],
                         [(str(self.source), 2, "critical")])
        rendered = self.invoke("-m", "ubs_core", "findings-sarif", "--combined", summary,
                               "--findings", sink)
        self.assertEqual(rendered.returncode, 0, rendered.stdout + rendered.stderr)
        sarif = self.decoded(rendered.stdout)
        findings = [finding for run in sarif["runs"] for finding in run["results"]]
        self.assertEqual([(finding["ruleId"], finding["level"],
                           finding["locations"][0]["physicalLocation"]["region"]["startLine"])
                          for finding in findings if finding["ruleId"] == "python.taint.eval"],
                         [("python.taint.eval", "error", 2)])
        self.assertTrue(all(not run["invocations"][0]["executionSuccessful"] for run in sarif["runs"]))

    def dependency(self) -> None:
        self.install("zzz_dependency", """
            from ubs_core.registry import Analyzer, register
            def run(ctx):
                yield {'rule': 'probe.dependency', 'path': str(ctx.files[0]), 'line': 1}
            register(Analyzer('taint', 'python', 'dependency_probe', run))
        """)

    def test_nested_failed_registrations_rollback_but_successful_dependencies_survive(self) -> None:
        self.dependency()
        self.install("aaa_failed_import", """
            from ubs_core.registry import Analyzer, register
            from ubs_core.analyzers.zzz_dependency import run
            register(Analyzer('taint', 'python', 'outer_probe', run))
            from ubs_core.analyzers import bbb_failed_dependency
        """)
        self.install("bbb_failed_dependency", """
            import os
            from ubs_core.registry import Analyzer, register
            from ubs_core.analyzers.zzz_dependency import run
            register(Analyzer('taint', 'python', 'inner_probe', run))
            if os.environ.get('UBS_PROBE_IMPORT_READY') != '1':
                raise RuntimeError('nested import fault')
        """)
        result = self.invoke("-c", textwrap.dedent("""
            import json, os, sys
            from pathlib import Path
            from ubs_core.registry import RunContext, run_scan, all_analyzers
            ctx = RunContext('python', files=[Path(sys.argv[1])])
            phases = []
            for phase in ('failed', 'failed-again', 'recovered', 'recovered-again'):
                if phase.startswith('recovered'):
                    os.environ['UBS_PROBE_IMPORT_READY'] = '1'
                errors = []
                records = list(run_scan(ctx, errors=errors))
                phases.append({'phase': phase, 'errors': errors,
                               'rules': [r['rule'] for r in records]})
            print(json.dumps({'phases': phases, 'names': [a.name for a in all_analyzers()
                                                        if a.name.endswith('_probe')]}))
        """), self.source)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = self.decoded(result.stdout)
        self.assertCountEqual(report["names"], ["dependency_probe", "outer_probe", "inner_probe"])
        for phase in report["phases"]:
            failed = phase["phase"].startswith("failed")
            self.assertEqual(phase["rules"].count("probe.dependency"), 1 if failed else 3, phase)
            self.assertEqual(phase["rules"].count("python.taint.eval"), 1, phase)
            self.assertEqual(bool(phase["errors"]), failed, phase)
            if failed:
                self.assertTrue(all("nested import fault" in message for message in phase["errors"]), phase)

    def test_caught_failed_dependency_cannot_publish_its_registration(self) -> None:
        self.dependency()
        self.install("aaa_surviving_parent", """
            from ubs_core.registry import Analyzer, register
            from ubs_core.analyzers.zzz_dependency import run
            try:
                from ubs_core.analyzers import bbb_failed_dependency
            except RuntimeError:
                pass
            register(Analyzer('taint', 'python', 'parent_probe', run))
        """)
        self.install("bbb_failed_dependency", """
            from ubs_core.registry import Analyzer, register
            from ubs_core.analyzers.zzz_dependency import run
            register(Analyzer('taint', 'python', 'invalid_probe', run))
            raise RuntimeError('caught dependency fault')
        """)
        for _ in range(2):
            result = self.invoke("-m", "ubs_core", "taint", "--lang", "python",
                                 "--files-from", self.files)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("caught dependency fault", result.stderr)
            self.assertNotIn("duplicate analyzer", result.stderr)
            self.assertCountEqual([row["rule"] for row in self.records(result)],
                                  ["probe.dependency", "probe.dependency", "python.taint.eval"])

    def test_direct_import_and_reentrant_discovery_do_not_invert_import_locks(self) -> None:
        (self.helpers / "registry_thread_control.py").write_text(
            "from threading import Event\n"
            "entered = Event()\nrelease = Event()\nquery_entered = Event()\n",
            encoding="utf-8")
        self.install("aaa_threaded_import", """
            import registry_thread_control as control
            from ubs_core.registry import Analyzer, register, get
            def run(ctx):
                return ()
            register(Analyzer('taint', 'python', 'threaded_probe', run))
            control.entered.set()
            if not control.release.wait(5):
                raise RuntimeError('threaded import release timed out')
            assert sum(a.name == 'threaded_probe' for a in get('taint', 'python')) == 1
        """)
        result = self.invoke("-c", textwrap.dedent("""
            import importlib, json, threading
            import registry_thread_control as control
            from ubs_core import analyzers
            from ubs_core.registry import analyzers_for_lang
            name = 'ubs_core.analyzers.aaa_threaded_import'
            real_import = importlib.import_module
            failures, selected = [], []
            def observed_import(module, package=None):
                if module == name and threading.current_thread().name == 'registry-query':
                    control.query_entered.set()
                return real_import(module, package)
            analyzers.importlib.import_module = observed_import
            def direct_import():
                try:
                    real_import(name)
                except BaseException as exc:
                    failures.append('direct: ' + type(exc).__name__ + ': ' + str(exc))
            def query():
                try:
                    selected.extend(a.name for a in analyzers_for_lang('python'))
                except BaseException as exc:
                    failures.append('query: ' + type(exc).__name__ + ': ' + str(exc))
            direct = threading.Thread(target=direct_import, name='direct-import', daemon=True)
            reader = threading.Thread(target=query, name='registry-query', daemon=True)
            direct.start()
            assert control.entered.wait(5), 'direct import did not enter its module body'
            reader.start()
            assert control.query_entered.wait(5), 'registry did not query the pending module'
            control.release.set()
            direct.join(5)
            reader.join(5)
            print(json.dumps({'alive': [t.name for t in (direct, reader) if t.is_alive()],
                              'failures': failures, 'selected': selected}))
        """))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = self.decoded(result.stdout)
        self.assertEqual(report["alive"], [], report)
        self.assertEqual(report["failures"], [], report)
        self.assertEqual(report["selected"].count("threaded_probe"), 1, report)

    def test_strict_queries_and_selftests_still_reject_failed_discovery(self) -> None:
        self.install("aaa_failed_import", "raise RuntimeError('strict import fault')\n")
        for query in ("get('taint', 'python')", "analyzers_for_lang('python')", "list(all_analyzers())"):
            with self.subTest(query=query):
                result = self.invoke("-c", "from ubs_core.registry import *\n" + query)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("strict import fault", result.stderr)
        result = self.invoke("-m", "ubs_core", "--self-test")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("strict import fault", result.stderr)

    def test_system_exit_is_partial_but_keyboard_interrupt_is_not_swallowed(self) -> None:
        self.install("aaa_failed_import", """
            import os
            if os.environ.get('UBS_PROBE_INTERRUPT') == '1':
                raise KeyboardInterrupt('interrupt probe')
            raise SystemExit('exit probe')
        """)
        exited = self.invoke("-m", "ubs_core", "scan", "--lang", "python", "--files-from", self.files)
        self.assertEqual(exited.returncode, 2, exited.stdout + exited.stderr)
        self.assertIn("SystemExit: exit probe", exited.stderr)
        self.assertEqual([row["rule"] for row in self.records(exited)], ["python.taint.eval"])
        interrupted = self.invoke("-m", "ubs_core", "scan", "--lang", "python", "--files-from", self.files,
                                  env={"UBS_PROBE_INTERRUPT": "1"})
        self.assertNotEqual(interrupted.returncode, 0)
        self.assertNotEqual(interrupted.returncode, 2)
        self.assertEqual(interrupted.stdout, "")
        self.assertIn("KeyboardInterrupt: interrupt probe", interrupted.stderr)


class EmbeddedSelfTests(unittest.TestCase):
    def test_every_embedded_selftest_passes(self) -> None:
        tests = list(_core_lib_tests())
        for analyzer in all_analyzers():
            tests.extend((f"{analyzer.name}.{name}", fn) for name, fn in analyzer.selftests)
        # A registry that silently lost its analyzers would pass vacuously.
        self.assertGreater(len(tests), 400)
        for name, fn in tests:
            with self.subTest(selftest=name):
                fn()


if __name__ == "__main__":
    unittest.main()
