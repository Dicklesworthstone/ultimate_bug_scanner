#!/usr/bin/env python3
"""Run-status invariants across the matrix of module outcomes (issues #103-#106).

One rule, checked for every outcome a scanner module can have:

    the human status line, the machine `status` field, and the process exit
    code must all say the same thing about whether the scan completed.

Before this guard each of those three was computed on its own path, and they
disagreed in every direction: a module that exited 2 produced a minimal error
envelope with no status line and no results at all; a module that exited 7
produced `status: partial` with the results intact; `--new-only` rewrote
`status` to "ok" while `failed_modules` still named the module that crashed;
and an analyzer that failed inside the module was folded in as a clean pass.

The matrix is driven by a stub `ubs-python` on PATH (the meta-runner resolves
modules from PATH first), so the outcome is chosen exactly and the REAL bash
scanner runs alongside it — every "partial" case therefore also proves that the
healthy scanner's findings survived.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
UBS_BIN = REPO_ROOT / "ubs"

FAILURES: list[str] = []
CHECKS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global CHECKS
    CHECKS += 1
    if ok:
        print(f"[status-invariants] PASS {name}")
    else:
        print(f"[status-invariants] FAIL {name}: {detail}")
        FAILURES.append(f"{name}: {detail}")


STUB = r"""#!/usr/bin/env bash
if [ "$1" = "--help" ]; then
  echo "contract: v2"
  exit 0
fi
mode="${STUB_MODE:-clean}"
rc="${STUB_EXIT:-0}"
fmt=text
report=""
for arg in "$@"; do
  case "$arg" in
    --format=*) fmt="${arg#*=}" ;;
    --report-json=*) report="${arg#*=}" ;;
  esac
done
if [ "$mode" = "sleep" ]; then sleep 30; fi
if [ "$mode" = "garbage" ]; then
  echo "Garbage text with Critical issues: 42 and Warning issues: 99"
  exit "$rc"
fi
if [ -n "${STUB_STDERR:-}" ]; then
  printf '%s\n' "$STUB_STDERR" >&2
fi
[ -n "$report" ] && : > "$report"
if [ "$fmt" = "json" ] || [ "$fmt" = "sarif" ]; then
  printf '{"language":"python","project":"%s","files":1,"critical":0,"warning":0,"info":0,"timestamp":"2026-01-01T00:00:00Z","status":"ok","findings":[]}\n' "${STUB_PROJECT:-.}"
else
  echo "UBS module: python (contract v2)"
  echo ""
  echo "Summary Statistics:"
  echo "Files scanned: 1"
  echo "Critical issues: 0"
  echo "Warning issues: 0"
  echo "Info items: 0"
fi
exit "$rc"
"""


def make_workspace(tmpdir: Path) -> tuple[Path, Path]:
    """A scan target with one real bash critical, plus the stub module dir."""
    target = tmpdir / "project"
    target.mkdir(parents=True, exist_ok=True)
    (target / "clean.py").write_text("value = 1\n", encoding="utf-8")
    (target / "bad.sh").write_text('#!/bin/bash\neval "$1"\n', encoding="utf-8")

    bin_dir = tmpdir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / "ubs-python"
    stub.write_text(STUB, encoding="utf-8")
    stub.chmod(0o755)
    return target, bin_dir


def run_scan(target: Path, bin_dir: Path, args: list[str], env: dict[str, str],
             only: str = "python,bash") -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged.update({
        "NO_COLOR": "1",
        "CI": "1",
        "UBS_NO_AUTO_UPDATE": "1",
        "UBS_ENABLE_AUTO_UPDATE": "0",
        "UBS_NO_CACHE": "1",
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
    })
    merged.update(env)
    return subprocess.run(
        [str(UBS_BIN), f"--only={only}", *args, str(target)],
        cwd=REPO_ROOT, capture_output=True, text=True, env=merged, check=False,
        timeout=180,
    )


# (case id, stub env, expected status, expected exit). The real bash scanner
# runs in every case and always finds its one critical, so every row also
# proves the healthy scanner's evidence survived. Text mode is asserted for
# every row: it used to be skipped for `garbage-output`, because that module
# exits 0 and so falls outside "a module that exits non-zero must never be
# folded in as success", and the text path had no other way to tell. It does
# now (#110): a contract-v2 module announces itself with a `UBS module: <lang>
# (contract v2)` line, and text without that marker is an incomplete module
# rather than a source of counts — the same treatment the JSON path has given
# a non-conforming document since bead B10.
MATRIX = [
    ("clean-module", {"STUB_MODE": "clean", "STUB_EXIT": "0"}, "ok", 1),
    ("findings-exit-1", {"STUB_MODE": "clean", "STUB_EXIT": "1"}, "ok", 1),
    ("module-exit-2", {"STUB_MODE": "clean", "STUB_EXIT": "2"}, "partial", 2),
    ("module-exit-7", {"STUB_MODE": "clean", "STUB_EXIT": "7"}, "partial", 2),
    ("garbage-output", {"STUB_MODE": "garbage", "STUB_EXIT": "0"}, "partial", 2),
    # The stub sleeps far longer than the budget, so only it can time out; the
    # budget is still generous enough that the real bash scanner never does.
    ("module-timeout", {"STUB_MODE": "sleep", "STUB_EXIT": "0",
                        "UBS_MODULE_TIMEOUT": "5", "UBS_MODULE_TIMEOUT_GRACE": "1"},
     "partial", 2),
]


def check_matrix(tmpdir: Path) -> None:
    target, bin_dir = make_workspace(tmpdir)
    out_dir = tmpdir / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)

    for case_id, stub_env, expected_status, expected_exit in MATRIX:
        report = out_dir / f"{case_id}.report.json"
        proc = run_scan(target, bin_dir, ["--format=json", f"--report-json={report}"], stub_env)
        blob = proc.stdout + proc.stderr

        try:
            doc = json.loads(proc.stdout)
        except ValueError:
            check(f"{case_id}/json-parses", False, f"stdout is not JSON: {proc.stdout[:200]}")
            continue

        status = str(doc.get("status", "<missing>"))
        check(f"{case_id}/exit-code", proc.returncode == expected_exit,
              f"expected {expected_exit}, got {proc.returncode}\n{blob[-600:]}")
        check(f"{case_id}/report-status", status == expected_status,
              f"expected {expected_status!r}, got {status!r}")

        # The invariant itself: a non-"ok" status and a non-2 exit cannot coexist,
        # and neither can an "ok" status with exit 2.
        incomplete_status = status != "ok"
        incomplete_exit = proc.returncode == 2
        check(f"{case_id}/status-agrees-with-exit", incomplete_status == incomplete_exit,
              f"status={status!r} exit={proc.returncode}")

        failed = doc.get("failed_modules") or []
        check(f"{case_id}/failed-modules-agree", bool(failed) == incomplete_status,
              f"status={status!r} failed_modules={failed}")

        # The bash scanner completed in every case: its critical finding is what
        # "healthy evidence survives" means.
        check(f"{case_id}/healthy-findings-kept",
              int(doc.get("totals", {}).get("critical", 0)) >= 1,
              f"totals={doc.get('totals')}")
        check(f"{case_id}/requested-report-written", report.is_file(),
              f"{report} was requested but not written")

        # Fabricated counts scraped from module text must never reach the report.
        if case_id == "garbage-output":
            check("garbage-output/no-fabricated-counts",
                  "42" not in json.dumps(doc.get("totals", {})) and "99" not in json.dumps(doc.get("totals", {})),
                  f"totals={doc.get('totals')}")

        # Text mode must tell a human the same thing.
        text_proc = run_scan(target, bin_dir, [], stub_env)
        text_blob = text_proc.stdout + text_proc.stderr
        if case_id == "garbage-output":
            # The counts the stub printed must not reach the human summary
            # either: the Combined Summary used to read Critical: 100 (42
            # scraped from the stub plus the bash scanner's real 1).
            check("garbage-output/no-fabricated-counts-in-text",
                  "Critical: 100" not in text_blob and "Warning: 99" not in text_blob,
                  f"fabricated counts reached the text summary\n{text_blob[-600:]}")
        check(f"{case_id}/text-exit-code", text_proc.returncode == expected_exit,
              f"expected {expected_exit}, got {text_proc.returncode}")
        if incomplete_status:
            check(f"{case_id}/text-status-line", f"Status: {expected_status}" in text_blob,
                  f"no 'Status: {expected_status}' line in text output")
        else:
            check(f"{case_id}/text-no-status-line", "Status: partial" not in text_blob
                  and "Status: error" not in text_blob,
                  "a complete run must not print an incomplete status line")


def check_failed_module_diagnostics(tmpdir: Path) -> None:
    """A failed module's initially valid report must not hide its failure.

    A module can write its summary before a later tool or report step fails.
    The runner must attach the actual failure code to that final status and
    show stderr in text mode, even when the module omitted a Partial marker.
    Accepting partial results must still refuse this unusable sole scanner.
    """
    target, bin_dir = make_workspace(tmpdir / "failed-diagnostics")
    diagnostic = "fixture analyzer failed: dependency database is unreadable"
    for code in (2, 7):
        for accept in ("0", "1"):
            env = {"STUB_EXIT": str(code), "STUB_STDERR": diagnostic,
                   "UBS_ALLOW_PARTIAL": accept}
            name = f"diagnostics/exit-{code}/accept-{accept}"
            proc = run_scan(target, bin_dir, ["--format=json"], env, only="python")
            try:
                doc = json.loads(proc.stdout)
            except ValueError:
                check(f"{name}/json-parses", False, proc.stdout[:300])
                continue
            failed = doc.get("failed_modules") or []
            check(f"{name}/machine-failure-code",
                  len(failed) == 1 and failed[0].get("status") == "error"
                  and failed[0].get("module_error") == f"MODULE_EXIT_{code}",
                  repr(failed))
            check(f"{name}/machine-failure-message",
                  len(failed) == 1 and f"status {code}" in (failed[0].get("message") or ""),
                  repr(failed))
            check(f"{name}/machine-fails-closed", proc.returncode == 2,
                  f"exit={proc.returncode} stderr={proc.stderr[-400:]}")
            text_proc = run_scan(target, bin_dir, [], env, only="python")
            text_output = text_proc.stdout + text_proc.stderr
            check(f"{name}/text-failure-visible", diagnostic in text_output,
                  text_output[-800:])
            check(f"{name}/text-fails-closed", text_proc.returncode == 2,
                  f"exit={text_proc.returncode} output={text_output[-400:]}")


def check_allow_partial_exits_on_findings(tmpdir: Path) -> None:
    """UBS_ALLOW_PARTIAL=1 makes a partial run exit on findings (issue #186).

    The wait loop folds each module's own exit code into the run's status, so
    a partial module left it at 2 (or 7 for a crash), and accepting the
    partial run only changed the message: a run whose completed scanners found
    nothing critical still exited 2. Every partial row of the matrix is run
    twice, once with the real bash critical (exit 1) and once with a clean
    shell file (exit 0), in JSON and text. The envelope keeps `status:
    partial` and must not carry an `exit_code` the process does not return.
    """
    work = tmpdir / "allow-partial"
    target, bin_dir = make_workspace(work)
    clean_target = work / "clean-project"
    clean_target.mkdir(parents=True, exist_ok=True)
    (clean_target / "clean.py").write_text("value = 1\n", encoding="utf-8")
    (clean_target / "ok.sh").write_text('#!/bin/bash\nprintf "%s\\n" "ok"\n', encoding="utf-8")
    allow = {"UBS_ALLOW_PARTIAL": "1"}

    for case_id, stub_env, expected_status, _ in MATRIX:
        if expected_status != "partial":
            continue
        for label, tree, expected_exit in (("findings", target, 1), ("clean", clean_target, 0)):
            name = f"allow-partial/{case_id}/{label}"
            proc = run_scan(tree, bin_dir, ["--format=json"], {**stub_env, **allow})
            try:
                doc = json.loads(proc.stdout)
            except ValueError:
                check(f"{name}/json-parses", False, f"stdout is not JSON: {proc.stdout[:200]}")
                continue
            check(f"{name}/exit-code", proc.returncode == expected_exit,
                  f"expected {expected_exit}, got {proc.returncode}\n{(proc.stdout + proc.stderr)[-600:]}")
            check(f"{name}/status-still-partial", doc.get("status") == "partial",
                  f"status={doc.get('status')!r}")
            check(f"{name}/no-exit-code-claim", "exit_code" not in doc,
                  f"exit_code={doc.get('exit_code')!r} but the process returned {proc.returncode}")
            check(f"{name}/acceptance-reported", "Partial run accepted" in proc.stderr,
                  proc.stderr[-400:])

            text_proc = run_scan(tree, bin_dir, [], {**stub_env, **allow})
            text_blob = text_proc.stdout + text_proc.stderr
            check(f"{name}/text-exit-code", text_proc.returncode == expected_exit,
                  f"expected {expected_exit}, got {text_proc.returncode}\n{text_blob[-600:]}")
            check(f"{name}/text-status-line", "Status: partial" in text_blob,
                  "no 'Status: partial' line in text output")

    # Nothing completed either when the only requested module timed out,
    # crashed or printed no usable report. The run is "partial", but no
    # scanner has findings to exit on, so accepting it would exit 0 for a
    # file that was never scanned. It exits 2, and the envelope says so.
    for case_id, stub_env, expected_status, _ in MATRIX:
        if expected_status != "partial":
            continue
        name = f"allow-partial/only-module-failed/{case_id}"
        proc = run_scan(clean_target, bin_dir, ["--format=json"], {**stub_env, **allow}, only="python")
        try:
            doc = json.loads(proc.stdout)
        except ValueError:
            check(f"{name}/json-parses", False, f"stdout is not JSON: {proc.stdout[:200]}")
            continue
        check(f"{name}/exit-2", proc.returncode == 2,
              f"expected 2, got {proc.returncode}\n{(proc.stdout + proc.stderr)[-600:]}")
        check(f"{name}/exit-code-claim", doc.get("exit_code") == 2,
              f"exit_code={doc.get('exit_code')!r} but the process returned {proc.returncode}")
        check(f"{name}/not-accepted", "Partial run accepted" not in proc.stderr, proc.stderr[-400:])

        text_proc = run_scan(clean_target, bin_dir, [], {**stub_env, **allow}, only="python")
        check(f"{name}/text-exit-2", text_proc.returncode == 2,
              f"expected 2, got {text_proc.returncode}\n{(text_proc.stdout + text_proc.stderr)[-600:]}")

    # Nothing completed: the only requested module could not run. There are no
    # findings to exit on, so the run stays an error with exit 2, and the
    # envelope says so.
    merged = os.environ.copy()
    merged.update({
        "NO_COLOR": "1", "CI": "1", "UBS_NO_AUTO_UPDATE": "1", "UBS_ENABLE_AUTO_UPDATE": "0",
        "UBS_NO_CACHE": "1", "STUB_MODE": "clean", "STUB_EXIT": "2", **allow,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
    })
    proc = subprocess.run(
        [str(UBS_BIN), "--only=python", "--format=json", str(clean_target)],
        cwd=REPO_ROOT, capture_output=True, text=True, env=merged, check=False, timeout=180,
    )
    try:
        doc = json.loads(proc.stdout)
    except ValueError:
        check("allow-partial/error-run/json-parses", False, f"stdout is not JSON: {proc.stdout[:200]}")
        return
    check("allow-partial/error-run/exit-2", proc.returncode == 2,
          f"expected 2, got {proc.returncode}\n{proc.stderr[-400:]}")
    check("allow-partial/error-run/status", doc.get("status") == "error",
          f"status={doc.get('status')!r}")
    check("allow-partial/error-run/exit-code-claim", doc.get("exit_code") == 2,
          f"exit_code={doc.get('exit_code')!r} but the process returned {proc.returncode}")


def check_final_line_names_run_status(tmpdir: Path) -> None:
    """The last line tells an error run from a partial one (issue #253).

    CI logs often show only that line. Both runs below fail the same python
    module the same way ("python: error") and exit 2: in the partial run the
    real bash scanner completes, in the error run python is the only module
    requested. A module that timed out alone leaves a partial run with
    nothing completed. The line may suggest UBS_ALLOW_PARTIAL=1 only where
    setting it changes the exit, which each case also runs to confirm.
    """
    target, bin_dir = make_workspace(tmpdir / "final-line")
    failed = {"STUB_MODE": "clean", "STUB_EXIT": "2"}
    timed_out = {"STUB_MODE": "sleep", "STUB_EXIT": "0",
                 "UBS_MODULE_TIMEOUT": "5", "UBS_MODULE_TIMEOUT_GRACE": "1"}
    hint = "Set UBS_ALLOW_PARTIAL=1 to accept partial results."
    for case_id, stub_env, only, prefix, offers_hint in (
            ("partial", failed, "python,bash", "✗ Partial run: python: error.", True),
            ("error", failed, "python", "✗ Run error: python: error.", False),
            ("partial-nothing-completed", timed_out, "python", "✗ Partial run: python:", False)):
        for fmt_args in ([], ["--format=json"]):
            name = f"final-line/{case_id}/{'json' if fmt_args else 'text'}"
            proc = run_scan(target, bin_dir, fmt_args, stub_env, only=only)
            lines = [line for line in proc.stderr.splitlines() if line.strip()]
            last = lines[-1] if lines else ""
            check(f"{name}/exit-2", proc.returncode == 2,
                  f"expected 2, got {proc.returncode}\n{proc.stderr[-400:]}")
            check(f"{name}/names-status", last.startswith(prefix), f"last line: {last!r}")
            check(f"{name}/accept-hint", (hint in last) == offers_hint, f"last line: {last!r}")
        accepted = run_scan(target, bin_dir, ["--format=json"], {**stub_env, "UBS_ALLOW_PARTIAL": "1"}, only=only)
        check(f"final-line/{case_id}/hint-matches-behaviour", (accepted.returncode != 2) == offers_hint,
              f"UBS_ALLOW_PARTIAL=1 exited {accepted.returncode}\n{accepted.stderr[-400:]}")


def check_new_only_preserves_execution_state(tmpdir: Path) -> None:
    """--new-only filters findings; it must not filter the failure."""
    target, bin_dir = make_workspace(tmpdir / "new-only")
    baseline = tmpdir / "new-only" / "baseline.json"
    baseline.parent.mkdir(parents=True, exist_ok=True)

    good = run_scan(target, bin_dir, ["--format=json"], {"STUB_MODE": "clean", "STUB_EXIT": "0"})
    baseline.write_text(good.stdout, encoding="utf-8")

    proc = run_scan(target, bin_dir, ["--format=json", f"--baseline={baseline}", "--new-only"],
                    {"STUB_MODE": "clean", "STUB_EXIT": "7"})
    try:
        doc = json.loads(proc.stdout)
    except ValueError:
        check("new-only/json-parses", False, proc.stdout[:200])
        return
    check("new-only/status-not-relabelled-ok", str(doc.get("status")) != "ok",
          f"status={doc.get('status')!r} with failed_modules={doc.get('failed_modules')}")
    check("new-only/exit-code", proc.returncode == 2, f"got {proc.returncode}")


def check_incomplete_scan_refuses_baseline(tmpdir: Path) -> None:
    """A partial scan must not overwrite a saved baseline, and a comparison
    against an incomplete observation must be reported unavailable rather than
    as an improvement (issue #104)."""
    target, bin_dir = make_workspace(tmpdir / "baseline")
    work = tmpdir / "baseline"
    good_baseline = work / "complete-baseline.json"

    ok_proc = run_scan(target, bin_dir, ["--format=json", f"--save-baseline={good_baseline}"],
                       {"STUB_MODE": "clean", "STUB_EXIT": "0"})
    check("baseline/complete-scan-saves-baseline", good_baseline.is_file(),
          f"exit={ok_proc.returncode} stderr={ok_proc.stderr[-300:]}")
    before = good_baseline.read_bytes() if good_baseline.is_file() else b""

    report = work / "partial-report.json"
    html = work / "partial.html"
    partial = run_scan(
        target, bin_dir,
        ["--format=json", f"--comparison={good_baseline}", f"--report-json={report}",
         f"--html-report={html}", f"--save-baseline={good_baseline}"],
        {"STUB_MODE": "clean", "STUB_EXIT": "7"},
    )
    check("baseline/partial-scan-exits-2", partial.returncode == 2, f"got {partial.returncode}")
    check("baseline/complete-baseline-not-overwritten",
          good_baseline.read_bytes() == before,
          "an incomplete scan overwrote a complete saved baseline")

    if report.is_file():
        try:
            doc = json.loads(report.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise AssertionError(f"Partial scan wrote invalid JSON to {report}: {exc}") from exc
        comparison = doc.get("comparison") or {}
        check("baseline/comparison-unavailable",
              comparison.get("status") == "unavailable",
              f"comparison={comparison}")
        check("baseline/no-unqualified-delta", "delta" not in comparison,
              f"comparison={comparison}")
    else:
        check("baseline/partial-report-written", False, f"{report} missing")

    if html.is_file():
        markup = html.read_text(encoding="utf-8")
        check("baseline/html-marks-incompleteness",
              "Incomplete scan" in markup, "HTML report has no incompleteness marker")
    else:
        check("baseline/partial-html-written", False, f"{html} missing")

    # A baseline recorded from an incomplete scan must not be usable either.
    hand_made = work / "partial-baseline.json"
    hand_made.write_text(json.dumps({
        "project": str(target), "status": "partial",
        "failed_modules": [{"language": "python", "status": "timeout"}],
        "totals": {"critical": 0, "warning": 0, "info": 0, "files": 1},
        "scanners": [], "findings": [],
    }), encoding="utf-8")
    report2 = work / "compare-partial.json"
    run_scan(target, bin_dir, ["--format=json", f"--comparison={hand_made}",
                               f"--report-json={report2}"],
             {"STUB_MODE": "clean", "STUB_EXIT": "0"})
    if report2.is_file():
        try:
            comparison = (json.loads(report2.read_text(encoding="utf-8")).get("comparison") or {})
        except json.JSONDecodeError as exc:
            raise AssertionError(f"Baseline comparison wrote invalid JSON to {report2}: {exc}") from exc
        check("baseline/incomplete-baseline-rejected",
              comparison.get("status") == "unavailable"
              and comparison.get("reason") == "baseline_incomplete",
              f"comparison={comparison}")
    else:
        check("baseline/compare-partial-written", False, f"{report2} missing")


AST_GREP_FAILING_STUB = r"""#!/usr/bin/env bash
# Version/help probes succeed, so a module still decides its AST layer is
# available and runs it; the scan itself exits 2 — a failed invocation
# (unreadable config, bad path, internal error). A module that reports "ok"
# after this is reporting a scan that ran and found nothing, when it never ran.
case "${1:-}" in
  --version|-V|version|--help|-h|help)
    echo "ast-grep 0.0.0-stub"
    exit 0
    ;;
esac
echo "ast-grep: simulated internal error" >&2
exit 2
"""

# (module, fixture dir under test-suite/). Every scanner that spawns ast-grep:
# python (whose #103 fix is the template), the eight *_ast.py helpers of issue
# #111, and bash, whose ast-grep layer is inline in bash_scan.py and so was in
# neither issue's file list. cpp has no ast-grep layer (documented in
# cpp_scan.py) and kotlin's rule pack only feeds the prefilter index — neither
# one ever spawns the binary, so neither can swallow its failure.
AST_GREP_MODULES = (
    ("python", "python/buggy"),
    ("java", "java/buggy"),
    ("csharp", "csharp/buggy"),
    ("elixir", "elixir/buggy"),
    ("swift", "swift/buggy"),
    ("golang", "golang/buggy"),
    ("rust", "rust/buggy"),
    ("js", "js/buggy"),
    ("ruby", "ruby/buggy"),
    ("bash", "bash/buggy"),
)


def check_analyzer_failure_is_never_a_clean_module(tmpdir: Path) -> None:
    """An ast-grep layer that failed must make its own module report an
    incomplete scan (issues #103 and #111).

    The run-level half of this is check_matrix above, driven by a stub module.
    This is the per-module half: the REAL scanner runs against a stub
    `ast-grep` that exits 2, which is what a broken rule pack, an unreadable
    config or an internal ast-grep error looks like. Before the fix each
    module's AST layer swallowed that and contributed zero findings, so a rule
    pack that never ran was indistinguishable from one that ran and matched
    nothing — and the finding recount then relabelled the failure as the
    ordinary "found criticals" exit 1.

    Three things are asserted per language: the process exits 2, the module's
    own JSON says it did not complete, and the findings from the layers that
    DID run survive (a failure must not throw away evidence).
    """
    work = tmpdir / "analyzer"
    bin_dir = work / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / "ast-grep"
    stub.write_text(AST_GREP_FAILING_STUB, encoding="utf-8")
    stub.chmod(0o755)

    merged = os.environ.copy()
    merged.update({
        "NO_COLOR": "1",
        "CI": "1",
        # The cache must not answer for a scan that failed, and a previous
        # complete run must not answer for this one either.
        "UBS_NO_CACHE": "1",
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
    })

    for module, fixture in AST_GREP_MODULES:
        script = REPO_ROOT / "modules" / f"ubs-{module}.sh"
        target = REPO_ROOT / "test-suite" / fixture
        if not script.is_file() or not target.is_dir():
            check(f"analyzer/{module}-present", False, f"missing {script} or {target}")
            continue
        proc = subprocess.run(
            [str(script), str(target), "--format=json"],
            cwd=work, capture_output=True, text=True, env=merged, check=False,
            # Generous: these are real scans of a buggy fixture tree, and the
            # box may be loaded. A fixed short cap here would be a false red.
            timeout=600,
        )
        check(f"analyzer/{module}-exits-2", proc.returncode == 2,
              f"expected 2, got {proc.returncode}; stderr={proc.stderr[-300:]}")
        try:
            doc = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            check(f"analyzer/{module}-json", False,
                  f"module JSON was unparseable: {exc}; stdout={proc.stdout[:300]}")
            continue
        check(f"analyzer/{module}-status-not-ok", doc.get("status") != "ok",
              f"status={doc.get('status')!r} after a failed ast-grep")
        check(f"analyzer/{module}-names-the-failure",
              doc.get("module_error") == "ANALYZER_ERROR",
              f"module_error={doc.get('module_error')!r} message={str(doc.get('message'))[:200]!r}")
        surviving = sum(int(doc.get(key) or 0) for key in ("critical", "warning", "info"))
        check(f"analyzer/{module}-keeps-other-layers", surviving > 0,
              "a failed AST layer discarded the findings of every other layer")


def check_undeliverable_artifact_fails(tmpdir: Path) -> None:
    """A requested artifact that could not be written must fail the run (#106)."""
    target, bin_dir = make_workspace(tmpdir / "delivery")
    work = tmpdir / "delivery"
    blocker = work / "blocker"
    blocker.write_text("not a directory\n", encoding="utf-8")

    for label, flag in (("report-json", "--report-json"),
                        ("html-report", "--html-report"),
                        ("save-baseline", "--save-baseline")):
        dest = blocker / f"{label}.out"
        proc = run_scan(target, bin_dir, ["--format=json", f"{flag}={dest}"],
                        {"STUB_MODE": "clean", "STUB_EXIT": "0"})
        check(f"delivery/{label}-exit-2", proc.returncode == 2,
              f"expected 2, got {proc.returncode}\n{proc.stderr[-400:]}")
        check(f"delivery/{label}-not-written", not dest.exists(), f"{dest} should not exist")

    # A stale artifact must survive a failed rewrite rather than be truncated.
    # A valid basename at NAME_MAX leaves no room for the sibling staging
    # file's prefix/suffix. That real filesystem failure also applies to root,
    # which can write into chmod(0555) directories.
    staging_limit = work / "staging-limit"
    staging_limit.mkdir(parents=True, exist_ok=True)
    try:
        name_max = os.pathconf(staging_limit, "PC_NAME_MAX")
    except (AttributeError, OSError, ValueError) as exc:
        raise AssertionError(f"Cannot determine filesystem NAME_MAX for {staging_limit}: {exc}") from exc
    suffix = ".json"
    assert name_max > len(suffix), f"Unsupported filesystem NAME_MAX: {name_max}"
    stale = staging_limit / ("r" * (name_max - len(suffix)) + suffix)
    original = '{"kept":true,"note":"previous run"}\n'
    stale.write_text(original, encoding="utf-8")
    proc = run_scan(target, bin_dir, ["--format=json", f"--report-json={stale}"],
                    {"STUB_MODE": "clean", "STUB_EXIT": "0"})
    check("delivery/staging-failure-exit-2", proc.returncode == 2,
          f"expected 2, got {proc.returncode}\n{proc.stderr[-400:]}")
    check("delivery/staging-failure-reported",
          "could not write requested artifact: report JSON" in proc.stderr
          and str(stale) in proc.stderr, proc.stderr)
    check("delivery/stale-artifact-preserved",
          stale.read_text(encoding="utf-8") == original,
          "a failed rewrite truncated or replaced the previous artifact")

    # Retain the permission failure where the OS enforces it for this user.
    # Root's skip is not a pass; the staging failure above is mandatory.
    readonly = work / "readonly"
    readonly.mkdir(parents=True, exist_ok=True)
    stale = readonly / "report.json"
    stale.write_text(original, encoding="utf-8")
    readonly.chmod(0o555)
    try:
        if os.access(readonly, os.W_OK):
            print("[status-invariants] SKIP delivery/readonly-dir "
                  "(this user can write into chmod(0555) directories)")
        else:
            proc = run_scan(target, bin_dir, ["--format=json", f"--report-json={stale}"],
                            {"STUB_MODE": "clean", "STUB_EXIT": "0"})
            check("delivery/readonly-dir-exit-2", proc.returncode == 2,
                  f"expected 2, got {proc.returncode}\n{proc.stderr[-400:]}")
            check("delivery/readonly-dir-failure-reported",
                  "could not write requested artifact: report JSON" in proc.stderr
                  and str(stale) in proc.stderr, proc.stderr)
            check("delivery/readonly-stale-artifact-preserved",
                  stale.read_text(encoding="utf-8") == original,
                  "a failed rewrite truncated or replaced the previous artifact")
    finally:
        readonly.chmod(0o755)


def main() -> int:
    tmpdir = Path(tempfile.mkdtemp(prefix="ubs-status-invariants-"))
    try:
        check_matrix(tmpdir)
        check_failed_module_diagnostics(tmpdir)
        check_allow_partial_exits_on_findings(tmpdir)
        check_final_line_names_run_status(tmpdir)
        check_new_only_preserves_execution_state(tmpdir)
        check_incomplete_scan_refuses_baseline(tmpdir)
        check_analyzer_failure_is_never_a_clean_module(tmpdir)
        check_undeliverable_artifact_fails(tmpdir)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    print(f"\n[status-invariants] {CHECKS - len(FAILURES)}/{CHECKS} checks passed")
    if FAILURES:
        for item in FAILURES:
            print(f"  ✗ {item}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
