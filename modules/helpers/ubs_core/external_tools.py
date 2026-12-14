"""Optional analyzer execution and findings adapters (issue #128).

These results are invocation-local, never stored in the source-content cache:
configuration, dependency databases, tool versions and availability can change
without a source edit. A missing tool is optional; an attempted, incomplete
analysis is not a clean pass. Keep valid diagnostics even on an abnormal exit.

Exit contracts: RuboCop CLI Reference (0/1 complete, 2 error), Brakeman's
lib/brakeman.rb (3 warnings, 7 errors), Reek CLI::Status (2 smells, 1 error),
and rubysec/bundler-audit CLI#check (1 for vulnerabilities OR execution errors;
only a valid nonempty results document establishes the former). Fasterer's CLI
uses 1 for offenses; its statistics also expose otherwise-successful parse
failures. See the upstream CLI/report implementations, not stderr heuristics.
"""
from __future__ import annotations

import json
import math
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from io import BytesIO, StringIO
from pathlib import Path
from typing import BinaryIO, Iterator, Sequence, TextIO

from ubs_core.io import temporary_directory, temporary_file
from ubs_core.suppression import SourceSuppressions

OUTPUT_LIMIT = 16 * 1024 * 1024
# Streaming tools have no total-output ceiling. Bound a single encoded record
# so corrupt or runaway output cannot turn readline() into an unbounded slurp.
OUTPUT_RECORD_LIMIT = 16 * 1024 * 1024
_PROCESS_CLEANUP_GRACE = 1.0
RUBY_TOOLS = {
    "rubocop": "rubocop", "brakeman": "brakeman",
    "bundler-audit": "bundle-audit", "reek": "reek", "fasterer": "fasterer",
}
RUBY_SOURCE_EXTENSIONS = {".rb", ".rake", ".ru", ".gemspec", ".rbi", ".jbuilder"}
RUBY_SOURCE_NAMES = {"Gemfile", "Rakefile", "Guardfile", "Vagrantfile", "Capfile"}


@dataclass(frozen=True)
class ToolOutput:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class ToolStreamOutput:
    returncode: int
    stdout: BinaryIO
    stderr: str
    stderr_stream: BinaryIO | None = None


def _process_group_running(pgid: int) -> bool:
    """Check for unfinished group members, excluding Linux zombies.

    Reaping the command itself does not close descriptors inherited by its
    children. A zombie, however, has already closed all its descriptors and
    cannot contribute more output. Inspect /proc only for groups that survive
    their leader; normal invocations need just the inexpensive killpg probe.
    Without reliable process state, conservatively treat the group as live.
    """
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Darwin can report EPERM while a killed group contains unreaped
        # zombies. It can also mean a real signal denial. Keep polling until
        # the group is gone; neither case proves that writers have stopped.
        return True
    if sys.platform != "linux":
        return True
    try:
        with open("/proc/self/stat", "rb") as stat:
            if stat.read(4096).partition(b" ")[0] != str(os.getpid()).encode("ascii"):
                # A host-mounted procfs can expose different PID numbers from
                # killpg(). Never inspect an unrelated group's state there.
                return True
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdecimal():
                    continue
                try:
                    with open(f"/proc/{entry.name}/stat", "rb") as stat:
                        # The command name may contain spaces and parentheses.
                        fields = stat.read(4096).rpartition(b")")[2].split()
                except FileNotFoundError:
                    continue  # the process finished while being inspected
                if len(fields) < 3:
                    return True
                if fields[2] == str(pgid).encode("ascii") and fields[0] not in (b"Z", b"X"):
                    return True
    except OSError:
        return True
    return False


@contextmanager
def run_command_stream(tool: str, argv: Sequence[str], root: Path, timeout: float,
                       errors: list[str], *, env: dict[str, str] | None = None,
                       merge_stderr: bool = False) -> Iterator[ToolStreamOutput | None]:
    """Spool complete output to disk with bounded execution and memory.

    The stream is valid only inside the context. Consumers must read it in
    bounded records or chunks. Timeouts and cancellation retain the same
    process-group cleanup as whole-document capture; completed output remains
    readable after an analyzer fails or times out. The eager stderr preview
    is limited to 4 KiB; its full stream uses the same bounded readers as
    stdout. Spooling also avoids pipe deadlocks on noisy analyzers.
    """
    if not math.isfinite(timeout) or timeout <= 0:
        errors.append(f"{tool}: timeout must be a positive finite number")
        yield None
        return
    if os.name == "posix" and signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
        # POSIX auto-reaps children under SIG_IGN. Popen then substitutes exit
        # 0 when waitpid cannot obtain the actual status, even if the tool
        # failed. Keep the caller's signal policy and any output, but never
        # treat that unverifiable status as complete analysis.
        errors.append(f"{tool}: cannot verify analyzer exit status while SIGCHLD is ignored")
    stdout = stderr = None
    try:
        try:
            stdout = temporary_file(prefix="ubs-tool-stdout-")
            stderr = temporary_file(prefix="ubs-tool-stderr-")
            # The only tainted argv reaching here is the operator's
            # UBS_AST_GREP_BIN override (scan_ast_config); argv is a list, no shell.
            proc = subprocess.Popen(  # ubs:ignore[python.taint.command] - executable comes from operator configuration, not request input.
                list(argv), cwd=root, stdin=subprocess.DEVNULL, stdout=stdout,
                stderr=stdout if merge_stderr else stderr, env=env,
                start_new_session=os.name == "posix",
            )

            def stop() -> bool:
                try:
                    if os.name == "posix":
                        os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()
                except (ProcessLookupError, PermissionError):
                    # EPERM is not success: wait/recheck below must still
                    # prove the leader and group stopped within the grace.
                    pass
                # Killing the group is asynchronous. Do not read through a
                # live writer's shared file offset or wait indefinitely for an
                # uninterruptible process. Cleanup has its own small grace,
                # never another full analyzer timeout.
                deadline = time.monotonic() + _PROCESS_CLEANUP_GRACE
                try:
                    proc.wait(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    errors.append(f"{tool}: could not stop analyzer during cleanup")
                    return False
                while os.name == "posix" and _process_group_running(proc.pid):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        errors.append(f"{tool}: could not confirm process group stopped during cleanup")
                        return False
                    time.sleep(min(0.01, remaining))
                return True

            def cancel(signum, _frame) -> None:
                # GNU timeout signals the module group, but the analyzer is
                # isolated from it. Unwind through stop() before exiting.
                raise SystemExit(128 + signum)

            previous_handlers = {}
            capture_ready = True
            try:
                if os.name == "posix" and threading.current_thread() is threading.main_thread():
                    for signum in (signal.SIGTERM, signal.SIGHUP):
                        previous = signal.getsignal(signum)
                        if previous == signal.SIG_DFL:
                            previous_handlers[signum] = previous
                            signal.signal(signum, cancel)
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    errors.append(f"{tool}: timed out after {timeout:g}s")
                    capture_ready = stop()
                else:
                    if os.name == "posix" and _process_group_running(proc.pid):
                        errors.append(f"{tool}: analyzer exited before its process group completed")
                        capture_ready = stop()
            except BaseException:
                # KeyboardInterrupt, parent deadlines and caller cancellation
                # must not leave the isolated analyzer (or its children) alive.
                stop()
                raise
            finally:
                for signum, previous in previous_handlers.items():
                    signal.signal(signum, previous)
            if capture_ready:
                stdout.seek(0)
                stderr_preview = ""
                stderr_stream = stderr
                try:
                    stderr.seek(0)
                    stderr_preview = stderr.read(4096).decode("utf-8", "replace")
                    stderr.seek(0)
                except OSError as exc:
                    # Losing stderr does not erase independently captured
                    # stdout findings. The missing evidence still fails the
                    # completeness gate, and both handles remain owned here.
                    errors.append(f"{tool}: could not read captured stderr: {exc}")
                    stderr_stream = None
                output = ToolStreamOutput(proc.returncode, stdout, stderr_preview, stderr_stream)
            else:
                output = None  # output cannot be frozen while writers survive
        except OSError as exc:
            errors.append(f"{tool}: could not launch or capture output: {exc}")
            output = None
        # Keep caller exceptions outside the capture handler: an OSError in a
        # consumer must never make this context manager attempt a second yield.
        yield output
    finally:
        for stream in (stderr, stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError as exc:
                    # Preserve a consumer exception and still close the other
                    # handle. Cleanup failures must reach the coverage gate.
                    errors.append(f"{tool}: could not close captured output: {exc}")


def run_command(tool: str, argv: Sequence[str], root: Path, timeout: float,
                errors: list[str], *, env: dict[str, str] | None = None,
                merge_stderr: bool = False, strict_utf8: bool = False) -> ToolOutput | None:
    """Capture a bounded whole document for analyzers without a record stream."""
    with run_command_stream(tool, argv, root, timeout, errors,
                            env=env, merge_stderr=merge_stderr) as output:
        if output is None:
            return None
        try:
            raw = output.stdout.read(OUTPUT_LIMIT + 1)
        except OSError as exc:
            errors.append(f"{tool}: could not capture output: {exc}")
            return None
        if len(raw) > OUTPUT_LIMIT:
            errors.append(f"{tool}: output exceeds {OUTPUT_LIMIT} bytes")
        data = raw[:OUTPUT_LIMIT]
        if strict_utf8:
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                errors.append(f"{tool}: output is not valid UTF-8")
        return ToolOutput(output.returncode, data.decode("utf-8", "replace"), output.stderr)


def iter_output_lines(stream: BinaryIO, errors: list[str], *, context: str) -> Iterator[tuple[int, str]]:
    """Read every LF-delimited record, bounding memory and error detail.

    Oversized or non-UTF-8 rows are rejected as incomplete evidence, then the
    next record is still read. An arbitrarily long malformed row is drained in
    fixed chunks without accumulating it or discarding later diagnostics.
    """
    failures = 0
    details: list[str] = []
    failure_index = None
    number = 0
    while True:
        try:
            raw = stream.readline(OUTPUT_RECORD_LIMIT + 1)
            if not raw:
                break
            number += 1
            oversized = len(raw) > OUTPUT_RECORD_LIMIT
            if oversized:
                while raw and not raw.endswith(b"\n"):
                    raw = stream.readline(64 * 1024)
        except OSError as exc:
            errors.append(f"{context}: could not read captured output: {exc}")
            break
        if oversized:
            problem = f"record output exceeds {OUTPUT_RECORD_LIMIT} bytes"
        else:
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                problem = "output is not valid UTF-8"
            else:
                yield number, line
                continue
        failures += 1
        if len(details) < 4:
            details.append(f"row {number}: {problem}")
        if failure_index is None:
            failure_index = len(errors)
            errors.append("")
        # Update one bounded entry immediately: an early consumer exit must
        # not erase corruption that has already been observed.
        errors[failure_index] = f"{context}: {failures} unreadable output record(s) ({'; '.join(details)})"


def report_ast_stderr(output: ToolStreamOutput, errors: list[str], *, context: str) -> None:
    """Retain native ast-grep input errors even when its exit status is zero.

    ast-grep prints unreadable/missing-source errors as ``ERROR: ...`` on
    stderr but can still exit zero and emit findings from readable siblings.
    Check the full captured stream, not only the diagnostic preview. Ordinary
    warnings are not an input failure; Ruby/Go tools retain their own exit and
    report contracts instead of using this ast-grep-specific boundary.
    """
    lines = (iter_output_lines(output.stderr_stream, errors, context=f"{context} stderr")
             if output.stderr_stream is not None else enumerate(StringIO(output.stderr), 1))
    failures = 0
    details: list[str] = []
    for _number, line in lines:
        line = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        if output.returncode == 1 and re.fullmatch(r"Error: [1-9][0-9]* error\(s\) found in code\.", line):
            # The native scan CLI prints this summary for ordinary error-level
            # findings. The adapter separately requires valid stdout evidence
            # for exit 1; an empty/truncated report still fails that gate.
            continue
        if not re.match(r"(?:error|fatal):", line, re.IGNORECASE):
            continue
        failures += 1
        if len(details) < 4:
            details.append(line[:160])
    if failures:
        errors.append(f"{context}: {failures} analyzer error(s) on stderr ({'; '.join(details)})")


def _text(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected a nonempty string")
    return value


def _positive(value: object) -> int:
    if type(value) is not int or value < 1:
        raise ValueError("expected a positive integer location")
    return value


def _array(doc: object, key: str) -> list:
    if not isinstance(doc, dict) or not isinstance(doc.get(key), list):
        raise ValueError(f"expected {key!r} array")
    return doc[key]


def _audit_toml(path: Path) -> dict:
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    with path.open("rb") as source:
        raw = source.read(OUTPUT_RECORD_LIMIT + 1)
    if len(raw) > OUTPUT_RECORD_LIMIT:
        raise ValueError(f"{path.name} exceeds the manifest size limit")
    return tomllib.loads(raw.decode("utf-8"))


def _audit_package_name(value: object) -> str:
    name = _text(value)
    if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", name) is None:
        raise ValueError("invalid package name")
    return re.sub(r"[-_.]+", "-", name).lower()


def _audit_version(value: object) -> str:
    version = _text(value)
    # Only literal version tokens may enter the generated requirements file.
    # pip-audit remains authoritative for PEP 440 validity.
    if re.fullmatch(r"[A-Za-z0-9]+(?:[.!+_-][A-Za-z0-9]+)*", version) is None:
        raise ValueError("invalid locked version")
    return version


def _pipenv_audit_inventory(manifest: Path, errors: list[str]) -> set[tuple[str, str]]:
    """Read Pipenv spec 6 package pins across every locked category."""
    def unique_keys(pairs: list) -> dict:
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON key")
            obj[key] = value
        return obj

    with manifest.open("rb") as source:
        raw = source.read(OUTPUT_RECORD_LIMIT + 1)
    if len(raw) > OUTPUT_RECORD_LIMIT:
        raise ValueError("Pipfile.lock exceeds the manifest size limit")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    meta = doc.get("_meta") if isinstance(doc, dict) else None
    if not isinstance(meta, dict) or type(meta.get("pipfile-spec")) is not int or meta["pipfile-spec"] != 6:
        raise ValueError("unsupported Pipfile.lock schema (expected pipfile-spec 6)")

    registries = {}
    for source in _array(meta, "sources"):
        if not isinstance(source, dict):
            raise ValueError("invalid index record")
        name = _text(source.get("name"))
        if name in registries:
            raise ValueError("duplicate index name")
        url = _text(source.get("url"))
        registries[name] = url.rstrip("/") == "https://pypi.org/simple" and source.get("verify_ssl") is True

    pins = set()
    if "default" not in doc:
        errors.append("pip-audit: Pipfile.lock is missing the default category")
    for category, packages in doc.items():
        if category == "_meta":
            continue
        if not isinstance(packages, dict):
            errors.append(f"pip-audit: Pipfile.lock {category} is not a package table")
            continue
        for key, package in packages.items():
            try:
                name = _audit_package_name(key)
                if not isinstance(package, dict) or package.keys() - {"version", "index", "hashes", "markers", "extras"}:
                    raise ValueError("unsupported package source or metadata")
                # Multiple configured indexes and no explicit package index do
                # not establish origin. Never query a private name on PyPI.
                if "index" in package:
                    pypi = registries.get(_text(package["index"]), False)
                else:
                    pypi = bool(registries) and all(registries.values())
                if not pypi:
                    raise ValueError("package index is not verified as PyPI")
                version = _text(package.get("version"))
                if not version.startswith("=="):
                    raise ValueError("expected exact locked version")
                pins.add((name, _audit_version(version[2:])))
            except ValueError as exc:
                errors.append(f"pip-audit: Pipfile.lock {category}.{key}: {exc}")
    return pins


def _poetry_audit_inventory(manifest: Path, errors: list[str]) -> set[tuple[str, str]]:
    """Collect the package rows Poetry locked across groups and environments."""
    doc = _audit_toml(manifest)
    meta = doc.get("metadata")
    if not isinstance(meta, dict) or meta.get("lock-version") not in ("1.1", "2.0", "2.1"):
        raise ValueError("unsupported poetry.lock schema (expected 1.1, 2.0 or 2.1)")
    pins = set()
    for index, package in enumerate(_array(doc, "package"), 1):
        try:
            if not isinstance(package, dict):
                raise ValueError("invalid package record")
            # Poetry omits source for its built-in PyPI repository. Other
            # sources carry a table even when the package name matches PyPI.
            if "source" in package:
                source = package["source"]
                if (not isinstance(source, dict) or source.get("type") != "legacy"
                        or source.get("url") not in ("https://pypi.org/simple", "https://pypi.org/simple/")):
                    raise ValueError("package origin is not verified as PyPI")
            pins.add((_audit_package_name(package.get("name")), _audit_version(package.get("version"))))
        except ValueError as exc:
            errors.append(f"pip-audit: poetry.lock package {index}: {exc}")
    return pins


def _uv_audit_inventory(manifest: Path, errors: list[str]) -> tuple[set[tuple[str, str]], list[str]]:
    """Collect all locked PyPI identities without resolving or building code.

    uv's lock format is private and versioned. This adapter intentionally
    handles only the observed v1/revision 0–5 package graph. Revisions 4–5
    alter declaration/default-group metadata, not this all-pins inventory.
    Unsupported
    origins and graph obligations retain a partial verdict while independent
    PyPI pins can still contribute vulnerability findings. Manifest freshness
    and environment/marker selection are outside this all-pins audit.
    """
    doc = _audit_toml(manifest)
    if type(doc.get("version")) is not int or doc["version"] != 1:
        raise ValueError("unsupported uv.lock schema version (expected 1)")
    revision = doc.get("revision", 0)
    if type(revision) is not int or revision not in range(6):
        raise ValueError("unsupported uv.lock schema revision (expected 0–5)")
    packages = _array(doc, "package")
    if not packages:
        raise ValueError("empty uv.lock package inventory")
    metadata = doc.get("manifest", {})
    if not isinstance(metadata, dict):
        raise ValueError("invalid uv.lock manifest table")
    members = metadata.get("members", [])
    if not isinstance(members, list):
        raise ValueError("invalid uv.lock manifest.members list")
    member_names = {_audit_package_name(name) for name in members}
    # Non-project workspaces place PEP 508 requirements here, rather than
    # resolved package edges. Do not mistake auditing the surviving package
    # rows for proof that those group requirements have been represented.
    groups = metadata.get("dependency-groups", {})
    if not isinstance(groups, dict) or groups:
        errors.append("pip-audit: uv.lock manifest.dependency-groups coverage is unsupported")
    requirements = metadata.get("requirements", [])
    if not isinstance(requirements, list) or requirements:
        errors.append("pip-audit: uv.lock manifest.requirements coverage is unsupported")
    root = manifest.parent.resolve()
    pins: set[tuple[str, str]] = set()
    projects: set[str] = set()
    inventory: list[tuple[str, str, dict, dict]] = []
    for index, package in enumerate(packages, 1):
        try:
            if not isinstance(package, dict):
                raise ValueError("invalid package record")
            name = _audit_package_name(package.get("name"))
            version = _audit_version(package.get("version"))
            source = package.get("source")
            if (not isinstance(source, dict) or len(source) != 1
                    or any(not isinstance(value, str) or not value for value in source.values())):
                raise ValueError("invalid package source")
            inventory.append((name, version, source, package))
            if source.get("registry", "").rstrip("/") == "https://pypi.org/simple":
                if (name, version) in pins:
                    raise ValueError("duplicate locked PyPI identity")
                pins.add((name, version))
            elif "editable" in source or "virtual" in source:
                directory = (root / next(iter(source.values()))).resolve()
                project_path = (directory / "pyproject.toml").resolve()
                if (root not in (directory, *directory.parents)
                        or root not in project_path.parents):
                    raise ValueError("workspace path escapes the selected project")
                if directory != root and name not in member_names:
                    raise ValueError("local package is not a declared workspace member")
                project = _audit_toml(project_path).get("project")
                if not isinstance(project, dict) or _audit_package_name(project.get("name")) != name:
                    raise ValueError("workspace package identity does not match pyproject.toml")
                projects.add(str(project_path))
            else:
                raise ValueError("unsupported package origin (only PyPI registry and workspace projects are supported)")
        except (OSError, ValueError, UnicodeError, RuntimeError) as exc:
            errors.append(f"pip-audit: uv.lock package {index}: {exc}")

    for member in sorted(member_names):
        if not any(name == member for name, _version, _source, _package in inventory):
            errors.append(f"pip-audit: uv.lock workspace member {member} is missing from the package inventory")

    by_name: dict[str, list[tuple[str, str, dict, dict]]] = {}
    for item in inventory:
        by_name.setdefault(item[0], []).append(item)

    def check_edges(edges: object, context: str) -> None:
        if not isinstance(edges, list):
            errors.append(f"pip-audit: uv.lock {context} is not a dependency list")
            return
        for edge in edges:
            try:
                if not isinstance(edge, dict):
                    raise ValueError("invalid dependency record")
                name = _audit_package_name(edge.get("name"))
                if "version" in edge:
                    _text(edge["version"])
                if "source" in edge and not isinstance(edge["source"], dict):
                    raise ValueError("invalid dependency source selector")
                matches = [item for item in by_name.get(name, [])
                           if ("version" not in edge or item[1] == edge["version"])
                           and ("source" not in edge or item[2] == edge["source"])]
                if len(matches) != 1:
                    raise ValueError(f"dependency {name} does not identify one locked package")
            except (TypeError, ValueError) as exc:
                errors.append(f"pip-audit: uv.lock {context}: {exc}")

    for name, _version, _source, package in inventory:
        check_edges(package.get("dependencies", []), f"{name}.dependencies")
        for field in ("optional-dependencies", "dev-dependencies"):
            groups = package.get(field, {})
            if not isinstance(groups, dict):
                errors.append(f"pip-audit: uv.lock {name}.{field} is not a group table")
                continue
            for group, edges in groups.items():
                check_edges(edges, f"{name}.{field}.{group}")
    return pins, sorted(projects)


def parse_ruff_report(output: str | BinaryIO, files: Sequence[Path], root: Path,
                      sink: TextIO, errors: list[str]) -> dict[str, int]:
    """Stream located Ruff diagnostics and retain evidence before a bad tail.

    Lint diagnostics are UBS warnings. Parse and input errors also mark
    coverage incomplete. Count valid rows before selection and suppression so
    hiding a finding cannot turn exit 1 into a tool failure.
    """
    selected = {path.resolve(): str(path) for path in files}
    suppressions = SourceSuppressions("python")
    reader = _JSONReportReader(output)
    problems = _ReportErrors(errors, "ruff")
    counts = {"reported": 0, "findings": 0}
    try:
        for _ in reader.elements():
            row = reader.value()
            try:
                path = Path(_text(row["filename"]))
                path = (path if path.is_absolute() else root / path).resolve()
                # Preview diagnostics may have a name without a legacy code.
                # Older reports also used null for syntax errors, so missing
                # both identities cannot certify completed source analysis.
                code = row.get("code")
                if code is None:
                    code = row.get("name")
                code = "unclassified" if code is None else _text(code)
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", code) is None:
                    raise ValueError("invalid Ruff rule code")
                message = _text(row["message"])
                line = _positive(row["location"]["row"])
                column = _positive(row["location"]["column"])
                if row.get("cell") is not None:
                    raise ValueError("cell-relative locations require notebook mapping")
                end = row.get("end_location")
                if end is not None and (_positive(end["row"]), _positive(end["column"])) < (line, column):
                    raise ValueError("reversed Ruff location")
            except (KeyError, TypeError, ValueError, OSError, RuntimeError):
                problems.append("ruff: malformed or unsupported finding")
                continue
            counts["reported"] += 1
            if code in {"invalid-syntax", "E999", "E902", "io-error", "unclassified"}:
                problems.append(f"ruff: {path}: {message}; source analysis is incomplete")
            rule = "py.ruff." + code
            if path not in selected or suppressions.is_suppressed(path, line, rule):
                continue
            extras = {"tool": "ruff", "code": code}
            for field in ("url", "name", "severity"):
                if isinstance(row.get(field), str):
                    extras[field] = row[field]
            if end is not None:
                extras["end_line"], extras["end_col"] = end["row"], end["column"]
            sink.write(json.dumps({
                "rule": rule, "category_id": "python.uv-tools", "path": selected[path],
                "line": line, "col": column, "severity": "warning",
                "message": f"Ruff {code}: {message}", "suppressed": False, "extras": extras,
            }, ensure_ascii=False) + "\n")
            counts["findings"] += 1
        if reader.token():
            raise reader.error("unexpected data after Ruff report")
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        problems.append(f"ruff: invalid or incomplete report: {exc}")
    return counts


def scan_python_ruff(files: Sequence[Path], project_dir: str, sink: TextIO,
                     timeout: float, errors: list[str], *, command: Sequence[str] = (),
                     diagnostics: TextIO | None = None) -> dict:
    """Collect fresh, read-only lint evidence for selected Python source files."""
    sources = list(dict.fromkeys(path.resolve() for path in files
                                if path.suffix in {".py", ".pyi", ".pyw"}))
    project = Path(project_dir or ".").resolve()
    root = project.parent if project.is_file() else project
    outcome = {"tool": "ruff", "status": "skipped", "scope": "files",
               "selected_files": len(sources), "reported": 0, "findings": 0}
    if not sources:
        outcome["reason"] = "no selected Python source files"
        return outcome
    if not command:
        outcome["reason"] = "ruff not available; lint coverage not collected"
        return outcome
    before = len(errors)
    if os.environ.get("UBS_KEEP_TEMP") == "1":
        errors.append("ruff refused: UBS_KEEP_TEMP=1 cannot retain external analyzer scratch")
        outcome["status"] = "partial"
        return outcome
    if not math.isfinite(timeout) or timeout <= 0:
        errors.append("ruff: timeout must be a positive finite number")
        outcome["status"] = "partial"
        return outcome
    environment = dict(os.environ, NO_COLOR="1", PYTHON_COLORS="0")
    for key in ("FORCE_COLOR", "CLICOLOR_FORCE", "RUFF_OUTPUT_FILE"):
        environment.pop(key, None)
    # A project can enable fixing or fix-only in its configuration. A scan
    # must neither rewrite sources nor hide unfixed diagnostics. Keep normal
    # per-file configuration discovery, but do not reuse Ruff's source cache.
    argv = [*command, "check", "--no-fix", "--no-fix-only", "--no-cache", "--output-format=json"]
    if project.is_dir():
        # Explicit batches otherwise bypass the exclusions honored by the
        # former recursive project invocation. UBS selection is still an
        # upper bound: Ruff never receives an unselected sibling or directory.
        argv.append("--force-exclude")
    deadline = time.monotonic() + timeout
    exit_codes: list[int] = []
    for start in range(0, len(sources), 50):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            errors.append("ruff: shared scan deadline exhausted before all selected files were scanned")
            break
        batch = sources[start:start + 50]
        batch_before = len(errors)
        with run_command_stream("ruff", [*argv, "--", *(str(path) for path in batch)],
                                root, remaining, errors, env=environment) as output:
            if output is None:
                continue
            collected = parse_ruff_report(output.stdout, batch, root, sink, errors)
            for key, value in collected.items():
                outcome[key] += value
            exit_codes.append(output.returncode)
            if output.returncode not in (0, 1):
                errors.append(f"ruff exited {output.returncode}")
            elif (output.returncode == 1) != bool(collected["reported"]):
                errors.append(f"ruff: exit {output.returncode} contradicts {collected['reported']} diagnostic(s)")
            if output.stderr.strip():
                outcome["stderr_preview"] = (outcome.get("stderr_preview", "") + output.stderr)[:4096]
                if len(errors) != batch_before:
                    errors.append("ruff stderr: " + output.stderr.strip()[:400])
            if diagnostics is not None:
                streams = [("stdout (incomplete report)", output.stdout)] if len(errors) != batch_before else []
                if output.stderr_stream is not None:
                    streams.append(("stderr", output.stderr_stream))
                elif output.stderr:
                    diagnostics.write("ruff stderr:\n" + output.stderr + "\n")
                for label, stream in streams:
                    stream.seek(0)
                    first = stream.read(64 * 1024)
                    if first:
                        diagnostics.write(f"ruff {label}:\n" + first.decode("utf-8", "replace"))
                        for chunk in iter(lambda: stream.read(64 * 1024), b""):
                            diagnostics.write(chunk.decode("utf-8", "replace"))
                        diagnostics.write("\n")
    if exit_codes:
        outcome["exit_code"] = next((code for code in exit_codes if code not in (0, 1)), max(exit_codes))
        if len(exit_codes) > 1:
            outcome["exit_codes"] = exit_codes
    outcome["status"] = "partial" if len(errors) != before else "ok"
    return outcome


def parse_bandit_report(output: str | BinaryIO, files: Sequence[Path], root: Path,
                        sink: TextIO, errors: list[str]) -> dict[str, int]:
    """Normalize selected Bandit diagnostics without treating stderr as results.

    Bandit's JSON formatter emits results and errors arrays even with -q.
    Keep complete finding records before malformed tails or skipped-file errors.
    Count valid reported findings before source filtering and UBS suppression:
    exit 1 still means a completed finding-bearing scan when policy hides them.
    """
    selected = {path.resolve(): str(path) for path in files}
    suppressions = SourceSuppressions("python")
    reader = _JSONReportReader(output)
    problems = _ReportErrors(errors, "bandit")
    counts = {"reported": 0, "findings": 0}
    seen: set[str] = set()
    try:
        for field in reader.members():
            if field not in {"results", "errors"}:
                reader.skip_value()
                continue
            if field in seen:
                raise reader.error(f"duplicate Bandit field {field!r}")
            seen.add(field)
            if reader.token() != b"[":
                reader.skip_value()
                problems.append(f"bandit: expected {field!r} array")
                continue
            for _ in reader.elements():
                row = reader.value()
                if field == "errors":
                    try:
                        path, reason = _text(row["filename"]), _text(row["reason"])
                    except (KeyError, TypeError, ValueError):
                        problems.append("bandit: malformed skipped-file error")
                    else:
                        problems.append(f"bandit: {path}: {reason}")
                    continue
                try:
                    path = Path(_text(row["filename"]))
                    path = (path if path.is_absolute() else root / path).resolve()
                    test = _text(row["test_id"])
                    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", test) is None:
                        raise ValueError("invalid Bandit test ID")
                    message = _text(row["issue_text"])
                    severity = {"HIGH": "critical", "MEDIUM": "warning", "LOW": "info",
                                "UNDEFINED": "info"}[row["issue_severity"]]
                    confidence = _text(row["issue_confidence"])
                    if confidence not in {"HIGH", "MEDIUM", "LOW", "UNDEFINED"}:
                        raise ValueError("invalid Bandit confidence")
                    line = _positive(row["line_number"])
                    offset = row.get("col_offset", -1)
                    if type(offset) is not int or offset < -1:
                        raise ValueError("invalid Bandit column")
                    column = max(offset, 0) + 1
                except (KeyError, TypeError, ValueError, OSError, RuntimeError):
                    problems.append("bandit: malformed finding")
                    continue
                counts["reported"] += 1
                rule = "py.bandit." + test
                if path not in selected or suppressions.is_suppressed(path, line, rule):
                    continue
                extras = {"tool": "bandit", "test_id": test, "confidence": confidence}
                for field_name in ("test_name", "more_info"):
                    if isinstance(row.get(field_name), str):
                        extras[field_name] = row[field_name]
                if isinstance(row.get("issue_cwe"), dict):
                    extras["cwe"] = row["issue_cwe"]
                sink.write(json.dumps({
                    "rule": rule, "category_id": "python.uv-tools", "path": selected[path],
                    "line": line, "col": column, "severity": severity,
                    "message": f"Bandit {test}: {message}", "suppressed": False,
                    "extras": extras,
                }, ensure_ascii=False) + "\n")
                counts["findings"] += 1
        for missing in sorted({"results", "errors"} - seen):
            problems.append(f"bandit: missing {missing!r} array")
        if reader.token():
            raise reader.error("unexpected data after Bandit report")
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        problems.append(f"bandit: invalid or incomplete report: {exc}")
    return counts


def scan_python_bandit(files: Sequence[Path], project_dir: str, sink: TextIO,
                       timeout: float, errors: list[str], *, command: Sequence[str] = (),
                       excludes: str = "", diagnostics: TextIO | None = None) -> dict:
    """Collect fresh Bandit evidence for the exact selected Python sources.

    Explicit file batches avoid recursive scope expansion and oversized argv.
    All batches share the original tool deadline. Configuration and tool state
    are invocation-local, so native source-cache hits never reuse this outcome.
    """
    sources = list(dict.fromkeys(path.resolve() for path in files
                                if path.suffix in {".py", ".pyi", ".pyw"}))
    project = Path(project_dir or ".").resolve()
    root = project.parent if project.is_file() else project
    outcome = {"tool": "bandit", "status": "skipped", "scope": "files",
               "selected_files": len(sources), "reported": 0, "findings": 0}
    if not sources:
        outcome["reason"] = "no selected Python source files"
        return outcome
    if not command:
        outcome["reason"] = "bandit not available; security coverage not collected"
        return outcome
    before = len(errors)
    if os.environ.get("UBS_KEEP_TEMP") == "1":
        errors.append("bandit refused: UBS_KEEP_TEMP=1 cannot retain external analyzer scratch")
        outcome["status"] = "partial"
        return outcome
    if not math.isfinite(timeout) or timeout <= 0:
        errors.append("bandit: timeout must be a positive finite number")
        outcome["status"] = "partial"
        return outcome
    environment = dict(os.environ, NO_COLOR="1", PYTHON_COLORS="0")
    environment.pop("FORCE_COLOR", None)
    environment.pop("CLICOLOR_FORCE", None)
    argv = [*command, "-q", "-f", "json", "-x", excludes]
    deadline = time.monotonic() + timeout
    # Native recursive Bandit discovers a unique .bandit anywhere under its
    # directory target, including excluded subdirectories. Preserve that policy
    # discovery while keeping the actual analyzer inputs strictly selected.
    # An explicit file target does not borrow policy from its parent directory.
    if project.is_dir():
        configurations: list[Path] = []

        def unreadable_configuration(error: OSError) -> None:
            raise error

        try:
            for directory, _subdirectories, filenames in os.walk(
                    project, onerror=unreadable_configuration):
                if time.monotonic() >= deadline:
                    raise TimeoutError("shared scan deadline exhausted during configuration discovery")
                if ".bandit" in filenames:
                    configurations.append(Path(directory) / ".bandit")
                    if len(configurations) > 1:
                        raise ValueError("multiple .bandit configuration files in the selected project")
        except (OSError, ValueError) as exc:
            errors.append(f"bandit: configuration discovery failed: {exc}")
            outcome["status"] = "partial"
            return outcome
        if configurations:
            argv.extend(("--ini", str(configurations[0])))
    exit_codes: list[int] = []
    for start in range(0, len(sources), 50):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            errors.append("bandit: shared scan deadline exhausted before all selected files were scanned")
            break
        batch = sources[start:start + 50]
        batch_before = len(errors)
        with run_command_stream("bandit", [*argv, "--", *(str(path) for path in batch)],
                                root, remaining, errors, env=environment) as output:
            if output is None:
                continue
            collected = parse_bandit_report(output.stdout, batch, root, sink, errors)
            for key, value in collected.items():
                outcome[key] += value
            exit_codes.append(output.returncode)
            if output.returncode not in (0, 1):
                errors.append(f"bandit exited {output.returncode}")
            elif output.returncode == 1 and not collected["reported"]:
                errors.append("bandit: exit 1 without valid finding diagnostics")
            # Exit zero with findings is legitimate under Bandit's exit-zero
            # configuration. UBS still applies its own finding severity policy.
            if output.stderr.strip():
                # The meta-runner keeps successful module stderr off its own
                # output. Preserve bounded diagnostic context in the public
                # outcome as well as the complete direct diagnostic stream.
                outcome["stderr_preview"] = (outcome.get("stderr_preview", "") + output.stderr)[:4096]
            if len(errors) != batch_before and output.stderr.strip():
                errors.append("bandit stderr: " + output.stderr.strip()[:400])
            if diagnostics is not None:
                if len(errors) != batch_before:
                    output.stdout.seek(0)
                    diagnostics.write("bandit stdout (incomplete report):\n")
                    for chunk in iter(lambda: output.stdout.read(64 * 1024), b""):
                        diagnostics.write(chunk.decode("utf-8", "replace"))
                    diagnostics.write("\n")
                if output.stderr_stream is not None:
                    output.stderr_stream.seek(0)
                    first = output.stderr_stream.read(64 * 1024)
                    if first:
                        diagnostics.write("bandit stderr:\n" + first.decode("utf-8", "replace"))
                        for chunk in iter(lambda: output.stderr_stream.read(64 * 1024), b""):
                            diagnostics.write(chunk.decode("utf-8", "replace"))
                        diagnostics.write("\n")
                elif output.stderr:
                    diagnostics.write("bandit stderr:\n" + output.stderr + "\n")
    if exit_codes:
        outcome["exit_code"] = next((code for code in exit_codes if code not in (0, 1)), max(exit_codes))
        if len(exit_codes) > 1:
            outcome["exit_codes"] = exit_codes
    outcome["status"] = "partial" if len(errors) != before else "ok"
    return outcome


def parse_pip_audit_report(output: str | BinaryIO, manifest: Path, sink: TextIO,
                           errors: list[str], *,
                           expected: set[tuple[str, str]] | None = None) -> dict[str, int]:
    """Keep audited inventory and advisories separate from collection failures.

    pip-audit uses exit 1 for both advisories and fatal errors. Only its JSON
    report establishes which occurred; a skipped dependency is not audited.
    Stream the inventory so a truncated tail cannot erase earlier advisories.
    """
    reader = _JSONReportReader(output)
    problems = _ReportErrors(errors, "pip-audit")
    counts = {"dependencies": 0, "vulnerabilities": 0, "skipped": 0}
    seen_fields: set[str] = set()
    seen_findings: set[tuple[str, str, str]] = set()
    audited: set[tuple[str, str]] = set()
    try:
        for field in reader.members():
            if field not in {"dependencies", "fixes"}:
                reader.skip_value()
                continue
            if field in seen_fields:
                raise reader.error(f"duplicate pip-audit field {field!r}")
            seen_fields.add(field)
            for _ in reader.elements():
                row = reader.value()
                if field == "fixes":
                    problems.append("pip-audit: unexpected package modification in a read-only audit")
                    continue
                try:
                    name = _text(row["name"])
                    if "skip_reason" in row:
                        reason = _text(row["skip_reason"])
                        counts["skipped"] += 1
                        problems.append(f"pip-audit: dependency {name} was not audited: {reason}")
                        continue
                    version = _text(row["version"])
                    vulnerabilities = _array(row, "vulns")
                except (KeyError, TypeError, ValueError):
                    problems.append("pip-audit: malformed dependency record")
                    continue
                counts["dependencies"] += 1
                package = re.sub(r"[-_.]+", "-", name).lower()
                identity = (package, version)
                if expected is not None:
                    if identity in audited:
                        problems.append(f"pip-audit: duplicate audited identity {package}=={version}")
                    if identity not in expected:
                        problems.append(f"pip-audit: unexpected audited identity {package}=={version}")
                audited.add(identity)
                for vulnerability in vulnerabilities:
                    try:
                        advisory = _text(vulnerability["id"])
                        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", advisory) is None:
                            raise ValueError("invalid advisory ID")
                        fixed = _array(vulnerability, "fix_versions")
                        aliases = vulnerability.get("aliases", [])
                        if not isinstance(aliases, list):
                            raise ValueError("invalid advisory aliases")
                        for value in [*fixed, *aliases]:
                            _text(value)
                        if not isinstance(vulnerability.get("description", ""), str):
                            raise ValueError("invalid advisory description")
                    except (KeyError, TypeError, ValueError):
                        problems.append(f"pip-audit: malformed advisory for {name}")
                        continue
                    identity = (package, version, advisory)
                    if identity in seen_findings:
                        continue
                    seen_findings.add(identity)
                    counts["vulnerabilities"] += 1
                    fix = "fixed in " + ", ".join(fixed) if fixed else "no fixed version reported"
                    sink.write(json.dumps({
                        # Every advisory is located at the manifest's first
                        # line. Include its canonical package identity so a
                        # baseline for one dependency cannot hide another.
                        "rule": "py.pip-audit." + advisory + "." + package,
                        "category_id": "python.uv-tools", "path": str(manifest),
                        "line": 1, "col": 1, "severity": "critical",
                        "message": f"{name} {version}: {advisory} ({fix})",
                        "suppressed": False,
                        "extras": {"tool": "pip-audit", "scope": "project",
                                   "package": name, "version": version,
                                   "advisory": advisory, "fix_versions": fixed,
                                   "aliases": aliases},
                    }, ensure_ascii=False) + "\n")
        if "dependencies" not in seen_fields:
            problems.append("pip-audit: missing dependencies array")
        if reader.token():
            raise reader.error("unexpected data after pip-audit report")
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        problems.append(f"pip-audit: invalid or incomplete report: {exc}")
    if expected is not None:
        for name, version in sorted(expected - audited):
            problems.append(f"pip-audit: locked dependency {name}=={version} was not audited")
    return counts


def scan_python_audit(project_dir: str, sink: TextIO, timeout: float,
                      errors: list[str], *, command: Sequence[str] = (),
                      diagnostics: TextIO | None = None) -> dict:
    """Audit selected project dependencies, never the tool's own environment.

    Requirements have precedence over PEP 751, uv, Pipenv and Poetry locks, then PEP 621
    runtime dependencies. ``--path`` is intentionally absent: pip-audit reserves it
    for installed distributions, and a manifest passed there audits nothing.
    Missing tools/inputs are explicit skips; empty or failed audits are partial.
    """
    root = Path(project_dir or ".").resolve()
    outcome = {"tool": "pip-audit", "status": "skipped", "scope": "project"}
    if not root.is_dir():
        outcome["reason"] = "selected-file scan has no dependency manifest"
        return outcome
    requirements, pyproject = root / "requirements.txt", root / "pyproject.toml"
    uv_lock, pipenv_lock = root / "uv.lock", root / "Pipfile.lock"
    locks = sorted(path for path in root.glob("pylock.*.toml") if path.is_file())
    if (root / "pylock.toml").is_file():
        locks.insert(0, root / "pylock.toml")
    poetry_lock = root / "poetry.lock"
    unsupported_projects = [root / name for name in ("setup.py", "setup.cfg", "Pipfile")
                            if (root / name).is_file()]
    input_error = ""
    if requirements.is_file():
        manifest, arguments = requirements, ["-r", str(requirements)]
        outcome["input_kind"] = "requirements"
    elif locks:
        # pip-audit --locked audits every pylock[.*].toml in the directory.
        # Record the entire input set; the first path anchors project findings.
        manifest, arguments = locks[0], ["--locked", str(root)]
        outcome.update(input_kind="pylock", inputs=[str(path) for path in locks])
    elif uv_lock.is_file():
        manifest, arguments = uv_lock, []
        outcome.update(input_kind="uv-lock", inputs=[str(uv_lock)],
                       coverage="all-locked-registry-packages", lock_freshness="not-checked")
    elif pipenv_lock.is_file() and not poetry_lock.is_file():
        manifest, arguments = pipenv_lock, []
        outcome.update(input_kind="pipenv-lock", inputs=[str(manifest)],
                       coverage="all-locked-registry-packages", lock_freshness="not-checked")
    elif poetry_lock.is_file() and not pipenv_lock.is_file():
        manifest, arguments = poetry_lock, []
        outcome.update(input_kind="poetry-lock", inputs=[str(manifest)],
                       coverage="all-locked-registry-packages", lock_freshness="not-checked")
    elif poetry_lock.is_file():
        manifest, arguments = poetry_lock, []
        locks_present = [path for path in (poetry_lock, pipenv_lock) if path.is_file()]
        outcome.update(input_kind="unsupported-lock", inputs=[str(path) for path in locks_present])
        # Resolving a broad pyproject constraint here could select a newer,
        # unaffected version instead of the vulnerable version actually locked.
        input_error = ("unsupported lockfile selection: " + ", ".join(path.name for path in locks_present)
                       + "; export resolved requirements.txt or PEP 751 pylock.toml")
    elif pyproject.is_file():
        manifest, arguments = pyproject, [str(root)]
        outcome["input_kind"] = "project-runtime-dependencies"
    elif unsupported_projects:
        manifest, arguments = unsupported_projects[0], []
        outcome["input_kind"] = "unsupported-project"
        input_error = ("unsupported project metadata: " + ", ".join(path.name for path in unsupported_projects)
                       + "; export resolved requirements.txt or PEP 751 pylock.toml")
    else:
        outcome["reason"] = ("no requirements.txt or pyproject.toml or supported lockfile; "
                             "dependency coverage not collected")
        return outcome
    outcome["input"] = str(manifest)
    if not command:
        outcome["reason"] = "pip-audit not available; dependency coverage not collected"
        return outcome
    before = len(errors)
    if input_error:
        errors.append("pip-audit: " + input_error)
        outcome["status"] = "partial"
        return outcome
    pins: set[tuple[str, str]] | None = None
    if manifest in (uv_lock, pipenv_lock, poetry_lock):
        try:
            if manifest == uv_lock:
                pins, projects = _uv_audit_inventory(manifest, errors)
                outcome.update(workspace_projects=projects)
                outcome["inputs"].extend(projects)
            elif manifest == poetry_lock:
                pins = _poetry_audit_inventory(manifest, errors)
            else:
                pins = _pipenv_audit_inventory(manifest, errors)
            outcome["locked_dependencies"] = len(pins)
            if not pins:
                raise ValueError("empty dependency inventory; no locked PyPI packages were collected")
        except ImportError:
            errors.append(f"pip-audit: validating {manifest.name} requires Python 3.11+ or tomli; "
                          "export resolved requirements.txt")
            outcome["status"] = "partial"
            return outcome
        except (OSError, ValueError, UnicodeError, RuntimeError) as exc:
            errors.append(f"pip-audit: cannot collect {manifest.name} dependencies: {exc}")
            outcome["status"] = "partial"
            return outcome
    if manifest == pyproject:
        # pip-audit 2.x treats a missing dependencies array as empty even if
        # the project declares dynamic dependencies. Reject that hollow pass.
        # TOML parsing is optional for core scans, including the Python 3.9
        # helper floor; older runtimes can supply tomli or requirements.txt.
        try:
            project = _audit_toml(manifest).get("project")
            if not isinstance(project, dict):
                raise ValueError("no PEP 621 project section; export resolved requirements.txt")
            dynamic = project.get("dynamic", [])
            if not isinstance(dynamic, list) or any(not isinstance(item, str) for item in dynamic):
                raise ValueError("invalid project.dynamic list")
            if "dependencies" in dynamic:
                raise ValueError("dynamic project dependencies require resolved requirements.txt")
            dependencies = project.get("dependencies", [])
            if not isinstance(dependencies, list) or any(not isinstance(dep, str) or not dep.strip()
                                                       for dep in dependencies):
                raise ValueError("invalid project.dependencies list")
            if not dependencies:
                outcome.update(dependencies=0, vulnerabilities=0, skipped=0,
                               reason="pyproject.toml declares no runtime dependencies")
                return outcome
        except ImportError:
            errors.append("pip-audit: validating pyproject.toml requires Python 3.11+ or tomli; "
                          "export resolved requirements.txt")
        except (OSError, ValueError, UnicodeError) as exc:
            errors.append(f"pip-audit: cannot collect project dependencies: {exc}")
        if len(errors) != before:
            outcome["status"] = "partial"
            return outcome
    if os.environ.get("UBS_KEEP_TEMP") == "1":
        errors.append("pip-audit refused: UBS_KEEP_TEMP=1 cannot retain external analyzer scratch")
        outcome["status"] = "partial"
        return outcome
    environment = dict(os.environ, NO_COLOR="1", PYTHON_COLORS="0")
    environment.pop("FORCE_COLOR", None)
    environment.pop("CLICOLOR_FORCE", None)
    # Explicit options prevent a user's output/format defaults from redirecting
    # audit evidence out of the scanner or changing its machine-readable shape.
    base_argv = [*command, "--format=json", "--progress-spinner=off", "--desc=off",
                 "--aliases=on", "--output", "stdout"]
    counts = {"dependencies": 0, "vulnerabilities": 0, "skipped": 0}
    batches: list[set[tuple[str, str]] | None] = [None]
    if pins is not None:
        # pip-audit's no-resolver requirements source rejects two versions of
        # one name, even when they are valid disjoint uv resolution branches.
        # Audit every identity in nonconflicting batches under one deadline.
        batches = []
        offsets: dict[str, int] = {}
        for name, version in sorted(pins):
            offset = offsets.get(name, 0)
            if offset == len(batches):
                batches.append(set())
            batches[offset].add((name, version))
            offsets[name] = offset + 1
        outcome["audit_batches"] = len(batches)
    deadline = time.monotonic() + timeout
    exit_codes: list[int] = []
    for batch in batches:
        remaining = timeout if batch is None else deadline - time.monotonic()
        if batch is not None and remaining <= 0:
            errors.append("pip-audit: shared audit deadline exhausted before all locked packages were audited")
            break
        with ExitStack() as stack:
            if batch is not None:
                scratch = Path(stack.enter_context(temporary_directory(prefix="ubs-pip-audit-")))
                resolved = scratch / "requirements.txt"
                resolved.write_text("".join(f"{name}=={version}\n" for name, version in sorted(batch)),
                                    encoding="utf-8")
                arguments = ["--no-deps", "--disable-pip", "-r", str(resolved)]
            output = stack.enter_context(run_command_stream(
                "pip-audit", [*base_argv, *arguments], root, remaining, errors, env=environment))
            if output is not None:
                collected = parse_pip_audit_report(output.stdout, manifest, sink, errors, expected=batch)
                for key, value in collected.items():
                    counts[key] += value
                exit_codes.append(output.returncode)
                if collected["dependencies"] == 0:
                    errors.append("pip-audit: empty dependency inventory; no packages were audited")
                if output.returncode not in (0, 1):
                    errors.append(f"pip-audit exited {output.returncode}")
                elif (output.returncode == 1) != bool(collected["vulnerabilities"]):
                    errors.append(f"pip-audit exit {output.returncode} contradicts "
                                  f"{collected['vulnerabilities']} valid advisory findings")
                if diagnostics is not None:
                    # Retain complete failure evidence, including advisories
                    # received before timeout or a malformed report tail.
                    streams = [output.stderr_stream]
                    if len(errors) != before:
                        output.stdout.seek(0)
                        streams.insert(0, output.stdout)
                    for stream in streams:
                        if stream is not None:
                            for chunk in iter(lambda: stream.read(64 * 1024), b""):
                                diagnostics.write(chunk.decode("utf-8", "replace"))
    if exit_codes:
        outcome["exit_code"] = next((code for code in exit_codes if code not in (0, 1)), max(exit_codes))
        if len(batches) > 1:
            outcome["exit_codes"] = exit_codes
    outcome.update(counts)
    outcome["status"] = "partial" if len(errors) != before else "ok"
    return outcome


def ast_rule_configs(rule_dir: Path, paths: Sequence[Path],
                     errors: list[str] | None = None, *,
                     prefix: str = "sgconfig-") -> list[Path]:
    """Find a requested AST pack without mistaking its absence for a clean scan."""
    if not paths:
        return []
    try:
        # iterdir raises for a missing/unreadable directory; glob may hide it.
        configs = sorted(p for p in Path(rule_dir).iterdir()
                         if p.name.startswith(prefix) and p.suffix in {".yml", ".yaml"})
        if configs:
            return configs
        detail = f"no {prefix} rule configurations"
    except OSError as exc:
        detail = str(exc)
    message = f"ast-grep: cannot load requested rule pack {rule_dir}: {detail}"
    if errors is None:
        raise RuntimeError(message)
    errors.append(message)
    return []


def parse_ast_diagnostics(text: str | BinaryIO, errors: list[str] | None = None,
                          *, context: str = "ast-grep",
                          run_rule_id: str | None = None) -> Iterator[dict]:
    """Yield validated NDJSON evidence; report corruption instead of skipping it.

    A malformed row does not erase earlier or later valid findings. Limit the
    diagnostic detail, not the validation: every row is checked, even when a
    caller will subsequently filter its rule or category. Without an error
    accumulator, incomplete analysis raises rather than becoming a clean API
    result. Field aliases are normalized once for all language adapters.
    ``run --pattern`` has no diagnostic rule/severity fields: only that mode
    supplies ``run_rule_id`` from the caller's known pattern definition.
    """
    problems = errors if errors is not None else []
    failures = 0
    details: list[str] = []
    failure_index = None
    # NDJSON is delimited by LF, not by Unicode line separators that may
    # legitimately occur inside a JSON string (including a source filename).
    lines = (enumerate(StringIO(text), 1) if isinstance(text, str)
             else iter_output_lines(text, problems, context=context))
    for number, line in lines:
        if not line.strip():
            continue
        try:
            match = json.loads(line)
            if not isinstance(match, dict):
                raise ValueError("expected a diagnostic object")
            if run_rule_id is not None:
                match["ruleId"], match["severity"] = run_rule_id, "warning"
            rule = match.get("ruleId") or match.get("rule_id") or match.get("id")
            file = match.get("file") or match.get("path")
            for field, value in (("ruleId", rule), ("file", file)):
                if not isinstance(value, str) or not value.strip() or "\0" in value:
                    raise ValueError(f"invalid {field}")
                value.encode("utf-8")
            location = match.get("range")
            start = location.get("start") if isinstance(location, dict) else None
            if not isinstance(start, dict):
                raise ValueError("missing diagnostic location")
            for field in ("line", "column"):
                if type(start.get(field)) is not int or start[field] < 0:
                    raise ValueError(f"invalid location {field}")
            if "end" in location:
                end = location["end"]
                if not isinstance(end, dict) or any(
                    type(end.get(field)) is not int or end[field] < 0
                    for field in ("line", "column")
                ):
                    raise ValueError("invalid end location")
                if (end["line"], end["column"]) < (start["line"], start["column"]):
                    raise ValueError("reversed diagnostic range")
            if match.get("severity") not in (
                "error", "warning", "info", "hint", "off", "critical", "fatal", "warn", "note",
            ):
                raise ValueError("invalid diagnostic severity")
            for field in ("message", "text", "snippet", "lines"):
                if field in match:
                    value = match[field]
                    if not isinstance(value, str):
                        raise ValueError(f"invalid {field}")
                    value.encode("utf-8")
            # Swift's correlation layer consumes the optional METHOD capture.
            # Check its container types before it can erase other valid rows.
            if "metaVariables" in match:
                meta = match["metaVariables"]
                if not isinstance(meta, dict):
                    raise ValueError("invalid metaVariables")
                single = meta.get("single", {})
                if not isinstance(single, dict) or any(not isinstance(v, dict) for v in single.values()):
                    raise ValueError("invalid single capture")
            match["ruleId"], match["file"] = rule, file
        except (ValueError, UnicodeError, RecursionError) as exc:
            failures += 1
            if len(details) < 4:
                details.append(f"row {number}: {str(exc)[:160]}")
            if failure_index is None:
                failure_index = len(problems)
                problems.append("")
            problems[failure_index] = f"{context}: {failures} malformed AST diagnostic(s) ({'; '.join(details)})"
            continue
        yield match
    if errors is None and problems:
        raise RuntimeError("; ".join(problems))


def scan_ast_config(config: Path, paths: Sequence[Path],
                    errors: list[str] | None = None, *, ast_grep_bin: str = "ast-grep",
                    batch_size: int = 400, timeout: float = 600.0) -> Iterator[dict]:
    """Execute a pack with bounded capture, cancellation cleanup and strict input.

    The verified executable exported by the runner is authoritative. A broken
    explicit override must fail, not fall back to another installation. Valid
    output from failed/timed-out batches survives, and later batches still run.
    """
    if not paths:
        return
    if type(batch_size) is not int or batch_size <= 0:
        raise ValueError("AST batch size must be a positive integer")
    failures = errors if errors is not None else []
    config = Path(config)
    if not config.is_file():
        failures.append(f"ast-grep: missing or nonregular rule configuration: {config}")
    else:
        executable = os.environ.get("UBS_AST_GREP_BIN") or ast_grep_bin
        for start in range(0, len(paths), batch_size):
            batch = [str(p) for p in paths[start:start + batch_size]]
            with run_command_stream(
                "ast-grep", [executable, "scan", "-c", str(config.resolve()),
                             "--json=stream", "--", *batch],
                Path.cwd(), timeout, failures,
            ) as output:
                if output is None:
                    continue
                report_ast_stderr(output, failures, context=f"ast-grep ({config.name})")
                if output.returncode not in (0, 1):
                    detail = output.stderr.strip().splitlines()
                    failures.append(
                        f"ast-grep exited {output.returncode} on {config.name}"
                        + (f": {detail[0][:160]}" if detail else "")
                    )
                valid = False
                for diagnostic in parse_ast_diagnostics(output.stdout, failures, context=f"ast-grep ({config.name})"):
                    valid = True
                    yield diagnostic
                if output.returncode == 1 and not valid:
                    failures.append(f"ast-grep ({config.name}): findings exit without valid diagnostics")
    if errors is None and failures:
        raise RuntimeError("; ".join(failures))


_CUSTOM_SEVERITY = {
    "error": "critical", "critical": "critical", "fatal": "critical",
    "warning": "warning", "warn": "warning",
    "info": "info", "hint": "info", "note": "info",
}


def custom_rule_files(rules_dir: str | Path) -> list[Path]:
    """Every .yml/.yaml policy below ``rules_dir``; hidden paths are not rules."""
    root = Path(rules_dir)
    found = []
    for directory, subdirs, names in os.walk(root):
        subdirs[:] = sorted(d for d in subdirs if not d.startswith("."))
        found.extend(Path(directory) / name for name in sorted(names)
                     if not name.startswith(".") and Path(name).suffix in {".yml", ".yaml"})
    return found


def scan_custom_rules(rules_dir: str | Path, paths: Sequence[Path], sink: TextIO,
                      lang: str, errors: list[str], *, ast_grep_bin: str = "ast-grep") -> int:
    """Run the project's ``--rules`` policy over ``paths`` as its own layer.

    Built-in rule packs recalibrate severities and keep only the ids their
    legacy reports counted; a project policy is not a built-in rule and gets
    neither treatment. Every match keeps its rule id and its authored
    severity (ast-grep ``error`` is critical). ast-grep applies each rule only
    to files of the rule's language, so a module sees only its own matches.
    Source ``ubs:ignore`` markers apply as for any other finding. A policy
    that cannot be loaded or run is an incomplete scan, never a clean one.
    Returns the number of findings written.
    """
    if not paths:
        return 0
    rules = custom_rule_files(rules_dir)
    if not rules:
        errors.append(f"custom rules: no .yml or .yaml rules in {rules_dir}")
        return 0
    suppressions = SourceSuppressions(lang)
    written = 0
    with temporary_directory(prefix="ubs-custom-rules-") as tmp:
        config = Path(tmp) / "sgconfig.yml"
        # JSON strings are valid YAML scalars for any path spelling.
        config.write_text("ruleDirs: " + json.dumps([str(p.resolve()) for p in rules]) + "\n",
                          encoding="utf-8")
        for match in scan_ast_config(config, list(paths), errors, ast_grep_bin=ast_grep_bin):
            severity = _CUSTOM_SEVERITY.get(match["severity"])
            if severity is None:
                continue  # severity: off
            rule = match["ruleId"]
            start = match["range"]["start"]
            line = start["line"] + 1
            if suppressions.is_suppressed(match["file"], line, rule):
                continue
            message = (match.get("message") or "").strip() or rule
            sink.write(json.dumps({
                "rule": rule, "category_id": "custom", "path": match["file"],
                "line": line, "col": start["column"] + 1, "severity": severity,
                "message": f"{rule}: {message}"[:300], "suppressed": False,
            }, ensure_ascii=False) + "\n")
            written += 1
    return written


class RubyFindings:
    def __init__(self, files: Sequence[Path], root: Path, sink: TextIO) -> None:
        self.root, self.sink = root, sink
        self.selected = {p.resolve(): str(p) for p in files}
        self.suppressions = SourceSuppressions("ruby")

    def emit(self, tool: str, rule: str, path: str, line: int, col: int,
             severity: str, message: str, *, project: bool = False,
             extras: dict | None = None) -> None:
        file = Path(path)
        file = (file if file.is_absolute() else self.root / file).resolve()
        if not project and file not in self.selected:
            return  # project analyzers must not re-admit excluded source files
        rule = "rb." + tool + "." + re.sub(r"[^A-Za-z0-9_.-]", "-", rule)
        if not project and self.suppressions.is_suppressed(file, line, rule):
            return
        record = {
            "rule": rule, "category_id": "ruby.bundler", "path": self.selected.get(file, str(file)),
            "line": line, "col": col, "severity": severity, "message": message[:500],
            "suppressed": False, "extras": {"tool": tool, **(extras or {})},
        }
        if project:
            record["extras"]["scope"] = "project"
        self.sink.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _rubocop_records(self, reader, errors):
        """Yield offenses with their file identity, regardless of key order.

        Captured stdout is seekable. If offenses precede the path, validate
        their framing now and replay that array once its path is known. Two
        reader checkpoints retain at most two input chunks, never the file's
        entire offense list or a second disk copy of the report.
        """
        if reader.token() != b"{":
            reader.skip_value()
            errors.append("rubocop: malformed file record")
            return
        seen, path, deferred = set(), None, None
        for key in reader.members():
            if key not in {"path", "offenses"}:
                reader.skip_value()
                continue
            if key in seen:
                raise reader.error(f"duplicate RuboCop file field {key!r}")
            seen.add(key)
            if key == "path":
                value = reader.value()
                try:
                    path = _text(value)
                except (TypeError, ValueError):
                    errors.append("rubocop: malformed file path")
                if deferred is not None and path is not None:
                    resume = reader.checkpoint()
                    try:
                        reader.restore(deferred)
                        for _ in reader.elements():
                            yield path, reader.value()
                    finally:
                        reader.restore(resume)
                    deferred = None
            elif reader.token() != b"[":
                reader.skip_value()
                errors.append("rubocop: malformed offense array")
            elif path is not None:
                for _ in reader.elements():
                    yield path, reader.value()
            else:
                if "path" not in seen:
                    deferred = reader.checkpoint()
                reader.skip_value()
        if seen != {"path", "offenses"}:
            errors.append("rubocop: malformed file record")

    def json_report(self, tool: str, output: BinaryIO, errors: list[str]) -> int:
        """Validate one report, retaining every complete diagnostic prefix.

        These adapters reuse the same record validators as complete reports.
        Only a diagnostic is decoded at once; large report/file containers
        and unused metadata are traversed without materializing them.
        """
        reader = _JSONReportReader(output)
        problems = _ReportErrors(errors, tool)
        count = 0
        required = {"rubocop": {"files"}, "brakeman": {"warnings", "errors"},
                    "bundler-audit": {"results"}, "reek": set()}[tool]
        seen = set()
        try:
            if tool == "reek":
                for _ in reader.elements():
                    count += self.reek([reader.value()], problems)
            else:
                for field in reader.members():
                    if field not in required:
                        reader.skip_value()
                        continue
                    if field in seen:
                        raise reader.error(f"duplicate report field {field!r}")
                    seen.add(field)
                    if reader.token() != b"[":
                        reader.skip_value()
                        problems.append(f"{tool}: expected {field!r} array")
                        continue
                    for _ in reader.elements():
                        if tool == "rubocop":
                            for path, row in self._rubocop_records(reader, problems):
                                count += self.rubocop({"files": [{"path": path, "offenses": [row]}]}, problems)
                        elif tool == "brakeman":
                            row = reader.value()
                            count += self.brakeman({"warnings": [row] if field == "warnings" else [],
                                                   "errors": [row] if field == "errors" else []}, problems)
                        else:
                            count += self.audit({"results": [reader.value()]}, problems)
                for missing in sorted(required - seen):
                    problems.append(f"{tool}: missing {missing!r} array")
            if reader.token():
                raise reader.error("unexpected data after JSON report")
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            problems.append(f"{tool}: invalid or incomplete report: {exc}")
        return count

    def rubocop(self, doc: object, errors: list[str]) -> int:
        count = 0
        for file in _array(doc, "files"):
            try:
                path = _text(file["path"])
                offenses = _array(file, "offenses")
            except (TypeError, KeyError, ValueError):
                errors.append("rubocop: malformed file record")
                continue
            count += len(offenses)
            for row in offenses:
                try:
                    rule, message = _text(row["cop_name"]), _text(row["message"])
                    severity = {"fatal": "critical", "error": "critical", "warning": "warning",
                                "convention": "info", "refactor": "info", "info": "info"}[row["severity"]]
                    loc = row["location"]
                    self.emit("rubocop", rule, path, _positive(loc["start_line"]),
                              _positive(loc["start_column"]), severity, message)
                except (KeyError, TypeError, ValueError):
                    errors.append("rubocop: malformed offense")
        return count

    def brakeman(self, doc: object, errors: list[str]) -> int:
        warnings = _array(doc, "warnings")
        for problem in _array(doc, "errors"):
            detail = problem.get("error", "analysis error") if isinstance(problem, dict) else str(problem)
            errors.append(f"brakeman: {str(detail)[:200]}")
        for row in warnings:
            try:
                code = row["warning_code"]
                if type(code) is not int or code < 0:
                    raise ValueError("invalid warning code")
                message = _text(row["message"])
                confidence = _text(row["confidence"]).lower()
                severity = {"high": "critical", "medium": "warning", "weak": "info"}[confidence]
                # Some dependency/configuration warnings have no source location.
                project = row.get("file") is None
                path = "Gemfile.lock" if project else _text(row["file"])
                line = 1 if row.get("line") is None else _positive(row["line"])
                self.emit("brakeman", str(code), path, line, 1, severity, message,
                          project=project, extras={"confidence": confidence})
            except (KeyError, TypeError, ValueError):
                errors.append("brakeman: malformed warning")
        return len(warnings)

    def audit(self, doc: object, errors: list[str]) -> int:
        rows = _array(doc, "results")
        for row in rows:
            try:
                if row["type"] == "unpatched_gem":
                    gem, advisory = row["gem"], row["advisory"]
                    name, version = _text(gem["name"]), _text(gem["version"])
                    rule, title = _text(advisory["id"]), _text(advisory["title"])
                    self.emit("bundler-audit", rule, "Gemfile.lock", 1, 1, "critical",
                              f"{name} {version}: {title} ({rule})", project=True,
                              extras={"gem": name, "advisory": advisory})
                elif row["type"] == "insecure_source":
                    source = _text(row["source"])
                    self.emit("bundler-audit", "insecure-source", "Gemfile.lock", 1, 1,
                              "warning", f"Insecure gem source: {source}", project=True)
                else:
                    raise ValueError("unknown audit result type")
            except (KeyError, TypeError, ValueError):
                errors.append("bundler-audit: malformed audit result")
        return len(rows)

    def reek(self, doc: object, errors: list[str]) -> int:
        if not isinstance(doc, list):
            raise ValueError("expected diagnostic array")
        for row in doc:
            try:
                lines = _array(row, "lines")
                if not lines:
                    raise ValueError("missing smell location")
                self.emit("reek", _text(row["smell_type"]), _text(row["source"]),
                          min(_positive(line) for line in lines), 1, "info", _text(row["message"]))
            except (KeyError, TypeError, ValueError):
                errors.append("reek: malformed smell")
        return len(doc)

    def fasterer(self, output: str, errors: list[str]) -> int:
        # Fasterer has no JSON formatter. Require its completion footer rather
        # than interpreting arbitrary stdout or a parser crash as a clean run.
        output = re.sub(r"\x1b\[[0-9;]*m", "", output)
        footer = re.search(r"(?m)^\d+ files? inspected, (\d+) offenses? detected(?:, (\d+) unparsable files? found)?\s*$", output)
        if not footer:
            errors.append("fasterer: missing completion statistics")
        elif footer[2] and int(footer[2]):
            errors.append(f"fasterer: {footer[2]} file(s) could not be parsed")
        count = 0
        for path, line, message in re.findall(r"(?m)^(.+):(\d+) (.+)$", output):
            count += 1
            self.emit("fasterer", "performance", path, _positive(int(line)), 1, "info", message)
        if footer and int(footer[1]) and not count:
            errors.append("fasterer: offenses reported without readable locations")
        return count


# Query the selected bundle, not the installer's/current shell's bundle. A
# missing gem is optional; a broken Bundler environment must not look absent.
_BUNDLE_PROBE = r'''
require "json"
result = {}
ARGV.each_slice(2) do |name, executable|
  spec = Gem.loaded_specs[name]
  result[name] = !!(spec && spec.executables.include?(executable))
end
STDOUT.write(JSON.generate(result))
'''


def scan_ruby_tools(files: Sequence[Path], sink: TextIO, project_dir: str,
                    tools: str, timeout: float, errors: list[str]) -> list[dict]:
    """Append fresh optional findings and return per-tool coverage metadata."""
    if not files or not tools.strip():
        return []
    project = Path(project_dir or ".").resolve()
    root = project.parent if project.is_file() else project
    requested = list(dict.fromkeys(part.strip() for part in tools.split(",") if part.strip()))
    findings = RubyFindings(files, root, sink)
    sources = [str(path) for path in findings.selected
               if path.suffix in RUBY_SOURCE_EXTENSIONS or path.name in RUBY_SOURCE_NAMES]
    env = dict(os.environ, NO_COLOR="1")
    bundle = shutil.which("bundle") if (root / "Gemfile").is_file() else None
    bundled: dict = {}
    outcomes = []
    candidates = []
    for tool in requested:
        reason = ""
        if tool not in RUBY_TOOLS:
            errors.append(f"{tool}: unknown Ruby analyzer")
            outcomes.append({"tool": tool, "status": "partial"})
            continue
        if tool in ("rubocop", "reek", "fasterer") and not sources:
            reason = "no selected Ruby source files"
        elif tool == "brakeman" and not ((root / "config/application.rb").is_file()
                                         or (root / "config/environment.rb").is_file()):
            reason = "not a Rails application"
        elif tool == "bundler-audit" and not (root / "Gemfile.lock").is_file():
            reason = "no Gemfile.lock"
        if reason:
            outcomes.append({"tool": tool, "status": "skipped", "reason": reason})
        else:
            candidates.append(tool)
    if bundle and candidates and os.environ.get("UBS_KEEP_TEMP") == "1":
        errors.append("bundler refused: UBS_KEEP_TEMP=1 cannot retain external Ruby analyzer scratch")
        return outcomes + [{"tool": tool, "status": "partial"} for tool in candidates]
    if bundle and candidates:
        env["BUNDLE_GEMFILE"] = str(root / "Gemfile")
        args = [item for tool in candidates for item in (tool, RUBY_TOOLS[tool])]
        before = len(errors)
        probe = run_command("bundler", [bundle, "exec", "ruby", "-e", _BUNDLE_PROBE, *args],
                            root, timeout, errors, env=env)
        try:
            if probe is None or probe.returncode != 0 or len(errors) != before:
                raise ValueError("bundle could not resolve optional analyzers")
            bundled = json.loads(probe.stdout)
            if not isinstance(bundled, dict) or any(type(bundled.get(t)) is not bool for t in candidates):
                raise ValueError("invalid Bundler executable map")
        except (ValueError, TypeError) as exc:
            detail = (probe.stderr.strip()[:160] if probe else "")
            errors.append(f"bundler ({', '.join(candidates)}): {exc}; {detail}")
            return outcomes + [{"tool": tool, "status": "partial"} for tool in candidates]
    for tool in candidates:
        before = len(errors)
        executable = RUBY_TOOLS[tool]
        if bundle and bundled.get(tool):
            command = [bundle, "exec", executable]
        elif tool == "bundler-audit":
            installed = shutil.which(executable) or shutil.which(tool)
            command = [installed] if installed else []
        elif not bundle:
            installed = shutil.which(executable)
            command = [installed] if installed else []
        else:
            command = []
        if not command:
            outcomes.append({"tool": tool, "status": "skipped", "reason": "not installed"})
            continue
        if os.environ.get("UBS_KEEP_TEMP") == "1":
            errors.append(f"{tool} refused: UBS_KEEP_TEMP=1 cannot retain external Ruby analyzer scratch")
            outcomes.append({"tool": tool, "status": "partial"})
            continue
        if tool == "rubocop":
            batches = [["--format", "json", "--no-parallel", "--force-exclusion", "--", *sources[i:i+50]]
                       for i in range(0, len(sources), 50)]
            accepted, finding_exit = (0, 1), 1
        elif tool == "brakeman":
            batches = [["--quiet", "--format", "json", "--exit-on-warn", "--exit-on-error", "--path", str(root)]]
            accepted, finding_exit = (0, 3), 3
        elif tool == "bundler-audit":
            batches = [["check", "--update", "--quiet", "--format", "json"]]
            accepted, finding_exit = (0, 1), 1
        elif tool == "reek":
            batches = [["--format", "json", *sources[i:i+50]] for i in range(0, len(sources), 50)]
            accepted, finding_exit = (0, 2), 2
        else:
            # Fasterer consumes only ARGV[0]; passing the complete list would
            # silently inspect just its first file.
            batches = [[source] for source in sources]
            accepted, finding_exit = (0, 1), 1
        for args in batches:
            if tool != "fasterer":
                with run_command_stream(tool, [*command, *args], root, timeout, errors, env=env) as result:
                    if result is None:
                        continue
                    if result.returncode not in accepted:
                        errors.append(f"{tool}: exited {result.returncode}: {result.stderr.strip()[:160]}")
                    count = findings.json_report(tool, result.stdout, errors)
                    if result.returncode == finding_exit and not count:
                        errors.append(f"{tool}: finding exit without diagnostics")
                continue
            # Fasterer has a text-only report for one selected file. Its
            # completion footer still uses the bounded document contract.
            result = run_command(tool, [*command, *args], root, timeout, errors, env=env)
            if result is None:
                continue
            if result.returncode not in accepted:
                errors.append(f"{tool}: exited {result.returncode}: {result.stderr.strip()[:160]}")
            try:
                count = findings.fasterer(result.stdout, errors)
                if result.returncode == finding_exit and not count:
                    errors.append(f"{tool}: finding exit without diagnostics")
            except (ValueError, TypeError, KeyError, OSError, RuntimeError) as exc:
                errors.append(f"{tool}: invalid or incomplete report: {exc}")
        outcomes.append({"tool": tool, "status": "partial" if len(errors) != before else "ok"})
    return outcomes


class _ReportErrors:
    """Keep coverage failures visible without retaining every malformed row."""
    def __init__(self, errors: list[str], tool: str):
        self.errors, self.tool = errors, tool
        self.count = 0
        self.overflow: int | None = None

    def append(self, message: str) -> None:
        self.count += 1
        if self.count <= 4:
            self.errors.append(message[:400])
            return
        if self.overflow is None:
            self.overflow = len(self.errors)
            self.errors.append("")
        self.errors[self.overflow] = f"{self.tool}: {self.count - 4} additional report error(s)"


class _JSONReportReader:
    """Read JSON containers incrementally, bounding each decoded value.

    A vet package or diagnostic array may be arbitrarily large. Traverse
    those containers without materializing them; only keys and individual
    diagnostics (or govulncheck messages) use value(). Binary framing keeps
    a corrupt UTF-8 tail from erasing valid values earlier in the same read.
    """
    _CHUNK = 64 * 1024
    _DEPTH = 128
    _STRING_TOKEN = re.compile(rb'["\\]')
    _CONTAINER_TOKEN = re.compile(rb'[{}\[\]"]')
    _SCALAR_END = re.compile(rb'[\[\]{},:" \t\r\n]')
    _NON_SPACE = re.compile(rb'[^ \t\r\n]')

    def __init__(self, output: str | BinaryIO):
        self.source = BytesIO(output.encode("utf-8")) if isinstance(output, str) else output
        self.buffer = b""
        self.position = 0
        self.offset = 0
        self.eof = False

    def peek(self) -> bytes:
        if self.position == len(self.buffer) and not self.eof:
            self.offset += self.position
            self.buffer = self.source.read(self._CHUNK)
            self.position = 0
            self.eof = not self.buffer
        return self.buffer[self.position:self.position + 1]

    def token(self) -> bytes:
        while self.peek():
            match = self._NON_SPACE.search(self.buffer, self.position)
            self.position = match.start() if match else len(self.buffer)
            if match:
                return self.peek()
        return b""

    def error(self, message: str) -> ValueError:
        return ValueError(f"{message} at byte {self.offset + self.position}")

    def checkpoint(self):
        """Save a bounded reader position in an already captured report."""
        return self.source.tell(), self.buffer, self.position, self.offset, self.eof

    def restore(self, checkpoint) -> None:
        position, buffer, cursor, offset, eof = checkpoint
        self.source.seek(position)
        self.buffer, self.position, self.offset, self.eof = buffer, cursor, offset, eof

    def skip_value(self, depth: int = 0) -> None:
        """Validate unused JSON without retaining arbitrarily large containers."""
        if depth > self._DEPTH:
            raise self.error(f"JSON value nesting exceeds {self._DEPTH}")
        token = self.token()
        if token == b"{":
            for _ in self.members():
                self.skip_value(depth + 1)
        elif token == b"[":
            for _ in self.elements():
                self.skip_value(depth + 1)
        else:
            self.value()

    def expect(self, token: bytes) -> None:
        if self.token() != token:
            raise self.error(f"expected {token.decode('ascii')!r}")
        self.position += 1

    @staticmethod
    def invalid_constant(name: str):
        raise ValueError(f"non-JSON numeric constant {name}")

    def value(self):
        first = self.token()
        if not first or first in (b",", b":", b"}", b"]"):
            raise self.error("expected JSON value")
        raw = bytearray()

        def take(end: int) -> None:
            if len(raw) + end - self.position > OUTPUT_RECORD_LIMIT:
                raise self.error(f"JSON value exceeds {OUTPUT_RECORD_LIMIT} bytes")
            raw.extend(self.buffer[self.position:end])
            self.position = end

        stack = [b"}" if first == b"{" else b"]"] if first in (b"{", b"[") else []
        quoted, escaped = first == b'"', False
        if stack or quoted:
            take(self.position + 1)
            while True:
                if not self.peek():
                    raise self.error("unterminated JSON value")
                if quoted:
                    if escaped:
                        take(self.position + 1)
                        escaped = False
                        continue
                    match = self._STRING_TOKEN.search(self.buffer, self.position)
                    take(match.end() if match else len(self.buffer))
                    if match:
                        if match.group() == b"\\":
                            escaped = True
                        else:
                            quoted = False
                            if not stack:
                                break
                else:
                    match = self._CONTAINER_TOKEN.search(self.buffer, self.position)
                    take(match.end() if match else len(self.buffer))
                    if not match:
                        continue
                    token = match.group()
                    if token == b'"':
                        quoted = True
                    elif token in (b"{", b"["):
                        stack.append(b"}" if token == b"{" else b"]")
                        if len(stack) > self._DEPTH:
                            raise self.error(f"JSON value nesting exceeds {self._DEPTH}")
                    else:
                        if token != stack.pop():
                            raise self.error("mismatched JSON delimiters")
                        if not stack:
                            break
        else:
            while self.peek():
                match = self._SCALAR_END.search(self.buffer, self.position)
                take(match.start() if match else len(self.buffer))
                if match:
                    break
        # Decode only after framing: a later invalid byte never prevents
        # earlier, independently complete diagnostics from being delivered.
        return json.loads(raw.decode("utf-8"), parse_constant=self.invalid_constant)  # ubs:ignore[py.parsing.json-loads-no-try] - _json_stream and GoFindings.vet catch and report decoding errors.

    def members(self) -> Iterator[str]:
        self.expect(b"{")
        if self.token() == b"}":
            self.position += 1
            return
        while True:
            if self.token() != b'"':
                raise self.error("expected JSON object key")
            name = self.value()
            self.expect(b":")
            yield name
            if self.token() == b"}":
                self.position += 1
                return
            self.expect(b",")

    def elements(self) -> Iterator[None]:
        self.expect(b"[")
        if self.token() == b"]":
            self.position += 1
            return
        while True:
            yield None
            if self.token() == b"]":
                self.position += 1
                return
            self.expect(b",")

    def documents(self, *, vet: bool = False) -> Iterator[None]:
        while self.token():
            if vet and self.peek() in (b"#", b"g"):
                # These are the only non-JSON records emitted by Go's vet
                # driver. Never search through arbitrary error text for JSON.
                prefix = b"# " if self.peek() == b"#" else b"go: downloading "
                for byte in prefix:
                    if self.peek() != bytes((byte,)):
                        raise self.error("unexpected text before JSON report")
                    self.position += 1
                size = len(prefix)
                while self.peek():
                    end = self.buffer.find(b"\n", self.position)
                    limit = end + 1 if end >= 0 else len(self.buffer)
                    size += limit - self.position
                    if size > OUTPUT_RECORD_LIMIT:
                        raise self.error(f"package heading exceeds {OUTPUT_RECORD_LIMIT} bytes")
                    self.position = limit
                    if end >= 0:
                        break
                continue
            yield None


def _json_stream(output: str | BinaryIO, tool: str, errors: _ReportErrors):
    """Decode every bounded stream message and retain a valid prefix."""
    try:
        reader = _JSONReportReader(output)
        for _ in reader.documents():
            yield reader.value()
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        errors.append(f"{tool}: invalid or truncated JSON report: {exc}")


class GoFindings:
    """Adapters for gofmt, go vet JSON and govulncheck's v1 message stream."""
    def __init__(self, files: Sequence[Path], root: Path, sink: TextIO) -> None:
        self.root, self.sink = root, sink
        self.selected = {p.resolve(): str(p) for p in files}
        self.suppressions = SourceSuppressions("go")
        self.seen: set[tuple] = set()
        self.module = ""
        try:
            for line in (root / "go.mod").read_text(encoding="utf-8").splitlines():
                fields = shlex.split(line, comments=True)
                if len(fields) >= 2 and fields[0] == "module":
                    self.module = fields[1]
                    break
        except (OSError, ValueError):
            pass  # the actual tools report an invalid or unavailable module

    def path(self, path: str) -> Path:
        file = Path(path)
        return (file if file.is_absolute() else self.root / file).resolve()

    def emit(self, tool: str, rule: str, path: str, line: int, col: int,
             severity: str, message: str, *, project: bool = False,
             extras: dict | None = None) -> None:
        file = self.path(path)
        rule = "go." + tool + "." + re.sub(r"[^A-Za-z0-9_.-]", "-", rule)
        if not project and file not in self.selected:
            return
        if not project and self.suppressions.is_suppressed(file, line, rule):
            return
        key = (rule, str(file), line, col, message)
        if key in self.seen:
            return
        self.seen.add(key)
        metadata = {"tool": tool, **(extras or {})}
        if project:
            metadata["scope"] = "project"
        self.sink.write(json.dumps({
            "rule": rule, "category_id": "golang.tooling", "path": self.selected.get(file, str(file)),
            "line": line, "col": col, "severity": severity, "message": message[:500],
            "suppressed": False, "extras": metadata,
        }, ensure_ascii=False) + "\n")

    def vet(self, output: str | BinaryIO, errors: list[str]) -> None:
        # In JSON mode even analysis errors may exit 0. Inspect both the
        # package/analyzer error objects and the actual diagnostic arrays.
        # See Go's analysis/unitchecker and analysis/internal/analysisflags.
        documents = 0
        problems = _ReportErrors(errors, "go vet")
        try:
            reader = _JSONReportReader(output)
            for _ in reader.documents(vet=True):
                documents += 1
                if reader.token() != b"{":
                    reader.value()
                    problems.append("go vet: expected package object")
                    continue
                for package in reader.members():
                    if reader.token() != b"{":
                        reader.value()
                        problems.append(f"go vet: malformed package {package[:120]!r}")
                        continue
                    for analyzer in reader.members():
                        if reader.token() != b"[":
                            rows = reader.value()
                            if isinstance(rows, dict) and "error" in rows:
                                problems.append(f"go vet ({analyzer[:120]}): {str(rows['error'])[:200]}")
                            else:
                                problems.append(f"go vet ({analyzer[:120]}): expected diagnostic array")
                            continue
                        for _ in reader.elements():
                            row = reader.value()
                            try:
                                match = re.fullmatch(r"(.+):(\d+):(\d+)", _text(row["posn"]), re.S)
                                if not match:
                                    raise ValueError("invalid source position")
                                self.emit("vet", _text(analyzer), match[1], _positive(int(match[2])),
                                          _positive(int(match[3])), "warning", _text(row["message"]),
                                          extras={"package": package})
                            except (KeyError, TypeError, ValueError, OSError):
                                problems.append(f"go vet ({analyzer[:120]}): malformed diagnostic")
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            problems.append(f"go vet: invalid or truncated JSON report: {exc}")
        if not documents:
            problems.append("go vet: no JSON analysis report")

    def govulncheck(self, output: str | BinaryIO, errors: list[str]) -> None:
        # JSON mode exits 0 even with vulnerabilities. OSV messages are NOT
        # findings: they include advisories not affecting the loaded version.
        # Lower-precision module/package messages precede symbol findings.
        # https://pkg.go.dev/golang.org/x/vuln/internal/govulncheck
        advisories: dict[str, dict] = {}
        groups: dict[tuple[str, str], list[tuple[int, dict]]] = {}
        config = False
        problems = _ReportErrors(errors, "govulncheck")
        for index, doc in enumerate(_json_stream(output, "govulncheck", problems)):
            try:
                if not isinstance(doc, dict) or len(doc) != 1:
                    raise ValueError("expected one message field")
                kind, value = next(iter(doc.items()))
                if not isinstance(value, dict):
                    raise ValueError(f"invalid {kind} message")
                if index == 0 and kind != "config":
                    problems.append("govulncheck: missing initial configuration")
                if kind == "config":
                    if config or value.get("protocol_version") != "v1.0.0":
                        raise ValueError("duplicate or unsupported protocol configuration")
                    config = True
                    if value.get("scan_level", "symbol") != "symbol":
                        raise ValueError("symbol-level analysis did not run")
                elif kind == "osv":
                    advisories[_text(value["id"])] = value
                elif kind == "finding":
                    osv, trace = _text(value["osv"]), _array(value, "trace")
                    if not trace or any(not isinstance(frame, dict) for frame in trace):
                        raise ValueError("invalid finding trace")
                    first = trace[0]
                    module = _text(first["module"])
                    if any(not isinstance(first.get(k, ""), str) for k in ("package", "function", "version")):
                        raise ValueError("invalid vulnerable frame")
                    if not isinstance(value.get("fixed_version", ""), str):
                        raise ValueError("invalid fixed version")
                    level = 2 if first.get("function") else 1 if first.get("package") else 0
                    groups.setdefault((osv, module), []).append((level, value))
                elif kind not in ("progress", "SBOM"):
                    raise ValueError(f"unknown message {kind!r}")
            except (ValueError, KeyError, TypeError):
                problems.append("govulncheck: malformed or unsupported stream message")
        if not config:
            problems.append("govulncheck: no valid configuration message")
        for (osv, module), rows in sorted(groups.items()):
            strongest = max(level for level, _ in rows)
            for level, row in rows:
                if level != strongest:
                    continue
                trace = row["trace"]
                path, line, col, project = "go.mod", 1, 1, True
                local_positions = False
                invalid = False
                for frame in trace:
                    # Positions belong to the frame's MODULE, not the cwd.
                    # Never attribute a dependency's main.go to ours.
                    if not self.module or frame.get("module") != self.module:
                        continue
                    pos = frame.get("position")
                    if pos is None:
                        continue
                    try:
                        name = _text(pos["filename"])
                        loc_line, loc_col = _positive(pos["line"]), _positive(pos["column"])
                        local_positions = True
                        if self.path(name) in self.selected:
                            path, line, col, project = name, loc_line, loc_col, False
                            break
                    except (ValueError, KeyError, TypeError, OSError):
                        invalid = True
                        problems.append("govulncheck: malformed source location")
                if invalid or (local_positions and project):
                    continue  # a trace into unselected source is not a selected-file finding
                reachability = ("module", "package", "symbol")[level]
                advisory = advisories.get(osv, {})
                title = advisory.get("summary") or advisory.get("details") or "Known vulnerability"
                title = str(title).splitlines()[0][:240]
                version, fixed = trace[0].get("version", ""), row.get("fixed_version", "")
                detail = "vulnerable symbol called" if level == 2 else "no vulnerable call found"
                message = f"{osv}: {title}; {module}@{version} ({detail})"
                message += f"; fixed in {fixed}" if fixed else "; no fixed version reported"
                self.emit("govulncheck", osv, path, line, col,
                          "critical" if level == 2 else "info", message, project=project,
                          extras={"osv": osv, "module": module, "found_version": version,
                                  "fixed_version": fixed, "reachability": reachability, "trace": trace})


def scan_go_tools(files: Sequence[Path], sink: TextIO, project_dir: str,
                  packages: str, timeout: float, errors: list[str]) -> list[dict]:
    """Run opt-in Go tools, preserving selected source and project context.

    gofmt is read-only. go vet/govulncheck load whole packages to resolve types
    and calls, but source diagnostics cannot re-admit excluded files. Multiple
    selected modules are analyzed independently; tools never use the caller's
    unrelated working directory or a source-only cached tool report.
    """
    sources = list(dict.fromkeys(p.resolve() for p in files if p.suffix == ".go"))
    if not sources:
        return [{"tool": t, "status": "skipped", "reason": "no selected Go source files"}
                for t in ("gofmt", "go vet", "govulncheck")]
    try:
        patterns = shlex.split(packages)
        if not patterns or any(p.startswith("-") for p in patterns):
            raise ValueError("expected package patterns, not tool options")
    except ValueError as exc:
        errors.append(f"go tools: invalid --test-pkgs: {exc}")
        return [{"tool": "go tools", "status": "partial"}]
    project = Path(project_dir or ".").resolve()
    project = project.parent if project.is_file() else project
    roots: dict[Path, list[Path]] = {}
    for file in sources:
        root = next((p for p in file.parents if (p / "go.mod").is_file()), project)
        roots.setdefault(root, []).append(file)
    outcomes = []
    env = dict(os.environ, NO_COLOR="1")
    for root, selected in sorted(roots.items()):
        findings = GoFindings(selected, root, sink)
        for tool, executable in (("gofmt", "gofmt"), ("go vet", "go"), ("govulncheck", "govulncheck")):
            installed = shutil.which(executable)
            outcome = {"tool": tool, "root": str(root)}
            if not installed:
                outcomes.append({**outcome, "status": "skipped", "reason": "not installed"})
                continue
            if tool != "gofmt" and os.environ.get("UBS_KEEP_TEMP") == "1":
                reason = f"{tool} refused: UBS_KEEP_TEMP=1 cannot retain external Go analyzer scratch"
                errors.append(reason)
                outcomes.append({**outcome, "status": "partial", "reason": reason})
                continue
            before = len(errors)
            # One gofmt input makes its filename-only output unambiguous even
            # for names containing newlines. No -w: scanning never formats code.
            batches = [["-s", "-l", "--", str(p)] for p in selected] if tool == "gofmt" else [
                ["vet", "-json", "--", *patterns] if tool == "go vet"
                else ["-format=json", "-scan=symbol", *patterns]]
            for args in batches:
                if tool != "gofmt":
                    with run_command_stream(tool, [installed, *args], root, timeout, errors,
                                            env=env, merge_stderr=tool == "go vet") as result:
                        if result is None:
                            continue
                        # EOF establishes JSON framing, not native success.
                        # Both tools can leave useful findings on a bad exit;
                        # vet JSON analysis-error objects may even exit zero.
                        if result.returncode != 0:
                            errors.append(f"{tool}: exited {result.returncode}: {result.stderr.strip()[:160]}")
                        if tool == "go vet":
                            findings.vet(result.stdout, errors)
                        else:
                            findings.govulncheck(result.stdout, errors)
                    continue
                # A single filename cannot grow with the project's findings;
                # keep gofmt's existing bounded, exact-name report contract.
                result = run_command(tool, [installed, *args], root, timeout, errors, env=env)
                if result is None:
                    continue
                if result.returncode != 0:
                    errors.append(f"{tool}: exited {result.returncode}: {result.stderr.strip()[:160]}")
                if result.stdout == args[-1] + "\n":
                    findings.emit("gofmt", "format", args[-1], 1, 1, "info",
                                  "File differs from gofmt -s formatting")
                elif result.stdout:
                    errors.append("gofmt: unexpected filename report")
            outcomes.append({**outcome, "status": "partial" if len(errors) != before else "ok"})
    return outcomes


class ElixirFindings:
    """Normalize Mix analyzer reports without admitting excluded source files."""
    def __init__(self, files: Sequence[Path], root: Path, sink: TextIO) -> None:
        self.root, self.sink = root, sink
        self.selected = {p.resolve(): str(p) for p in files}
        self.suppressions = SourceSuppressions("elixir")

    def emit(self, tool: str, rule: str, path: str, line: int, col: int,
             severity: str, message: str, *, project: bool = False,
             extras: dict | None = None) -> None:
        file = Path(path)
        file = (file if file.is_absolute() else self.root / file).resolve()
        if not project and file not in self.selected:
            return
        rule = "ex." + tool + "." + re.sub(r"[^A-Za-z0-9_.-]", "-", rule)
        if self.suppressions.is_suppressed(file, line, rule):
            return
        detail = {"tool": tool, **(extras or {})}
        if project:
            detail["scope"] = "project"
        self.sink.write(json.dumps({
            "rule": rule, "category_id": "elixir.analyzers",
            "path": self.selected.get(file, str(file)), "line": line, "col": col,
            "severity": severity, "message": message[:500],
            "suppressed": False, "extras": detail,
        }, ensure_ascii=False) + "\n")

    @staticmethod
    def position(value: object) -> int:
        # Credo permits nil locations; Sobelow uses zero for project config.
        if value is None or type(value) is int and value == 0:
            return 1
        return _positive(value)

    def json_report(self, tool: str, output: BinaryIO, errors: list[str]) -> int:
        problems = _ReportErrors(errors, tool)
        # Mix may compile the project before Inch produces its JSON. Accept
        # its documented build progress, but mark other preamble as partial.
        # Do not slurp the report or discard valid findings after such noise.
        try:
            while True:
                offset = output.tell()
                prefix = output.read(4096)
                if not prefix:
                    break
                trimmed = prefix.lstrip()
                if not trimmed:
                    continue
                if trimmed.startswith(b"{"):
                    # A compact document can be arbitrarily long. Do not
                    # read its first line before the streaming JSON parser.
                    output.seek(offset + len(prefix) - len(trimmed))
                    break
                output.seek(offset)
                raw = output.readline(OUTPUT_RECORD_LIMIT + 1)
                if len(raw) > OUTPUT_RECORD_LIMIT:
                    while raw and not raw.endswith(b"\n"):
                        raw = output.readline(64 * 1024)
                    problems.append(f"{tool}: preamble line exceeds output limit")
                    continue
                text = re.sub(r"\x1b\[[0-9;]*m", "", raw.decode("utf-8")).strip()
                if text and not re.fullmatch(r"==> \S+|Compiling \d+ files? \([^)]+\)|Generated \S+ app", text):
                    problems.append(f"{tool}: unexpected output before JSON report: {text[:100]}")
        except (OSError, UnicodeError) as exc:
            problems.append(f"{tool}: invalid report preamble: {exc}")
        reader = _JSONReportReader(output)
        required = {"credo": {"issues"}, "sobelow": {"findings", "total_findings"},
                    "inch": {"results"}, "mix_audit": {"vulnerabilities", "pass"}}[tool]
        seen, count, total, passed = set(), 0, None, None
        inch_pending: list[tuple] = []

        def record(row, confidence=""):
            nonlocal count
            try:
                if tool == "credo":
                    rule, message = _text(row["check"]), _text(row["message"])
                    path = _text(row["filename"])
                    line, col = self.position(row["line_no"]), self.position(row["column"])
                    count += 1
                    self.emit(tool, rule, path, line, col, "info", message)
                elif tool == "sobelow":
                    message, path = _text(row["type"]), _text(row["file"])
                    line = self.position(row["line"])
                    count += 1
                    self.emit(tool, message.split(":", 1)[0], path, line, 1, "warning", message,
                              extras={"confidence": confidence})
                elif tool == "inch":
                    grade, name = _text(row["grade"]), _text(row["name"])
                    path, separator, line = _text(row["location"]).rpartition(":")
                    if not separator or not path or grade not in {"A", "B", "C", "U"}:
                        raise ValueError("invalid documentation grade/location")
                    line = _positive(int(line))
                    if grade in {"C", "U"}:
                        count += 1
                        finding = (tool, "documentation", path, line, 1, "info",
                                   f"{name[:300]}: documentation grade {grade}")
                        # Retain the existing >5 threshold, keeping at most
                        # five small descriptors before it is reached.
                        if count <= 5:
                            inch_pending.append(finding)
                        else:
                            for pending in inch_pending:
                                self.emit(*pending)
                            inch_pending.clear()
                            self.emit(*finding)
                else:
                    dependency, advisory = row["dependency"], row["advisory"]
                    package, version = _text(dependency["package"]), _text(dependency["version"])
                    rule, title = _text(advisory["id"]), _text(advisory["title"])
                    count += 1
                    self.emit(tool, rule, "mix.lock", 1, 1, "critical",
                              f"{package} {version}: {title} ({rule})", project=True,
                              extras={"package": package, "version": version, "advisory": rule})
            except (KeyError, TypeError, ValueError, OSError) as exc:
                problems.append(f"{tool}: malformed diagnostic: {exc}")

        try:
            for field in reader.members():
                if field not in required:
                    reader.skip_value()
                    continue
                if field in seen:
                    raise reader.error(f"duplicate report field {field!r}")
                seen.add(field)
                if field == "pass":
                    passed = reader.value()
                    if type(passed) is not bool:
                        raise reader.error("expected boolean pass status")
                elif field == "total_findings":
                    total = reader.value()
                    if type(total) is not int or total < 0:
                        raise reader.error("expected nonnegative findings count")
                elif tool == "sobelow":
                    groups = set()
                    expected = {"high_confidence", "medium_confidence", "low_confidence"}
                    for confidence in reader.members():
                        if confidence not in expected:
                            reader.skip_value()
                            continue
                        if confidence in groups:
                            raise reader.error(f"duplicate confidence field {confidence!r}")
                        groups.add(confidence)
                        for _ in reader.elements():
                            record(reader.value(), confidence.removesuffix("_confidence"))
                    if groups != expected:
                        problems.append("sobelow: incomplete confidence groups")
                else:
                    for _ in reader.elements():
                        record(reader.value())
            for missing in sorted(required - seen):
                problems.append(f"{tool}: missing {missing!r} field")
            if tool == "sobelow" and total != count:
                problems.append("sobelow: findings count does not match diagnostics")
            if tool == "mix_audit" and passed is not (count == 0):
                problems.append("mix_audit: pass status does not match diagnostics")
            if reader.token():
                raise reader.error("unexpected data after JSON report")
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            problems.append(f"{tool}: invalid or incomplete report: {exc}")
        return count

    def text_report(self, tool: str, output: BinaryIO, errors: list[str]) -> int:
        problems = _ReportErrors(errors, tool)
        count, finished, failed_modules = 0, False, None
        for _, raw in iter_output_lines(output, errors, context=tool):
            line = re.sub(r"\x1b\[[0-9;]*m", "", raw).strip()
            if tool == "dialyzer":
                match = re.fullmatch(r"(.+?):(\d+)(?::(\d+))?:([\w-]+) (.+)", line)
                if match:
                    try:
                        self.emit(tool, match[4], match[1], _positive(int(match[2])),
                                  _positive(int(match[3] or 1)), "warning", match[5])
                        count += 1
                    except (OSError, ValueError) as exc:
                        problems.append(f"dialyzer: malformed diagnostic: {exc}")
                elif line in {"done (passed successfully)", "done (warnings were emitted)"}:
                    finished = True
            else:
                match = re.fullmatch(r"Failed Modules:\s*(\d+)", line)
                if match:
                    failed_modules = int(match[1])
                elif line in {"Doctor validation has passed!", "Doctor validation has failed!"}:
                    finished = True
                    if "failed" in line:
                        count += 1
                        self.emit(tool, "documentation", "mix.exs", 1, 1, "info",
                                  "Doctor documentation/typespec validation failed", project=True,
                                  extras={"failed_modules": failed_modules})
        if not finished or tool == "doctor" and failed_modules is None:
            problems.append(f"{tool}: missing completion statistics")
        return count


def scan_elixir_tools(files: Sequence[Path], sink: TextIO, project_dir: str,
                      tools: str, timeout: float, errors: list[str]) -> list[dict]:
    """Run Mix analyzers outside the native cache; missing tasks are optional.

    Exit semantics come from each upstream CLI: Dialyxir warnings=2, Credo
    issue bitmasks=1..127 (>=128 is failure), Doctor/Sobelow/MixAudit issues=1.
    A nonzero finding exit is complete only with a valid nonempty report.
    Actual deadlines are recorded by run_command_stream, independently of
    the exit number (Credo can legitimately return 124).
    """
    if not files or not tools.strip():
        return []
    root = Path(project_dir or ".").resolve()
    requested = list(dict.fromkeys(part.strip() for part in tools.split(",") if part.strip()))
    commands = {"dialyzer": ["dialyzer", "--format", "short"],
                "credo": ["credo", "--strict", "--format", "json"],
                "sobelow": ["sobelow", "--config", "--format", "json"],
                "doctor": ["doctor", "--summary"], "inch": ["inch", "--format", "json"],
                "mix_audit": ["deps.audit", "--format", "json"]}
    mix = shutil.which("mix")
    findings, outcomes = ElixirFindings(files, root, sink), []
    env = dict(os.environ, NO_COLOR="1")
    for tool in requested:
        before = len(errors)
        if tool not in commands:
            errors.append(f"{tool}: unknown Elixir analyzer")
            outcomes.append({"tool": tool, "status": "partial"})
            continue
        reason = ""
        if not root.is_dir() or not (root / "mix.exs").is_file():
            reason = "no Mix project at scan root"
        elif not mix:
            reason = "mix not installed"
        elif tool == "sobelow":
            try:
                if ":phoenix" not in (root / "mix.exs").read_text(encoding="utf-8"):
                    reason = "not a Phoenix project"
            except (OSError, UnicodeError) as exc:
                errors.append(f"sobelow: cannot read Mix project: {exc}")
                outcomes.append({"tool": tool, "status": "partial"})
                continue
        if reason:
            outcomes.append({"tool": tool, "status": "skipped", "reason": reason})
            continue
        if os.environ.get("UBS_KEEP_TEMP") == "1":
            reason = f"{tool} refused: UBS_KEEP_TEMP=1 cannot retain external Mix analyzer scratch"
            errors.append(reason)
            outcomes.append({"tool": tool, "status": "partial", "reason": reason})
            continue
        task = commands[tool][0]
        probe = run_command(tool, [mix, "help", task], root, timeout, errors, env=env)
        command = [mix, *commands[tool]]
        if probe is None or len(errors) != before:
            outcomes.append({"tool": tool, "status": "partial"})
            continue
        if probe.returncode != 0:
            missing = probe.returncode == 1 and f'The task "{task}" could not be found' in (probe.stdout + probe.stderr)
            standalone = shutil.which("mix_audit") if missing and tool == "mix_audit" else None
            if standalone:
                command = [standalone, "--format", "json"]
            elif missing:
                outcomes.append({"tool": tool, "status": "skipped", "reason": "Mix task not installed"})
                continue
            else:
                errors.append(f"{tool}: availability check exited {probe.returncode}: {probe.stderr.strip()[:160]}")
                outcomes.append({"tool": tool, "status": "partial"})
                continue
        with run_command_stream(tool, command, root, timeout, errors, env=env) as result:
            if result is not None:
                if tool in {"dialyzer", "doctor"}:
                    count = findings.text_report(tool, result.stdout, errors)
                else:
                    count = findings.json_report(tool, result.stdout, errors)
                accepted = (0, 2) if tool == "dialyzer" else range(128) if tool == "credo" else (0,) if tool == "inch" else (0, 1)
                if result.returncode not in accepted:
                    errors.append(f"{tool}: exited {result.returncode}: {result.stderr.strip()[:160]}")
                elif result.returncode and not count:
                    errors.append(f"{tool}: finding exit without diagnostics")
        outcomes.append({"tool": tool, "status": "partial" if len(errors) != before else "ok"})
    return outcomes


# NuGet audits remain outside the native source cache. The SDK resolves
# dependency identities; this adapter never restores or builds a project.
_DOTNET_PACKAGE_TOOL = "dotnet list package"
_DOTNET_MANAGED_PROJECTS = {".csproj", ".fsproj", ".vbproj"}


def _dotnet_project_members(target: Path) -> set[Path]:
    """Read the explicit project scope without evaluating build targets."""
    if target.suffix.lower() == ".csproj":
        return {target.resolve()}
    if target.suffix.lower() != ".sln":
        raise ValueError("expected a .csproj or .sln target; .slnx is not yet supported")
    with target.open(encoding="utf-8-sig") as stream:
        source = stream.read(OUTPUT_RECORD_LIMIT + 1)
    if len(source) > OUTPUT_RECORD_LIMIT:
        raise ValueError("solution exceeds the project-discovery input limit")
    if not source.lstrip().startswith(
        "Microsoft Visual Studio Solution File, Format Version "
    ):
        raise ValueError("unrecognized solution header")
    projects: set[Path] = set()
    pattern = re.compile(
        r'^\s*Project\("([^"]+)"\)\s*=\s*"[^"]*",\s*"([^"]+)",\s*"[^"]*"\s*$'
    )
    folders = {
        "{2150e333-8fdc-42a3-9474-1a3956d46de8}",
        "{66a26720-8fb5-11d2-aa7e-00c04f688dde}",
    }
    for line in source.splitlines():
        if not re.match(r"\s*Project\s*\(", line):
            continue
        match = pattern.fullmatch(line)
        if match is None:
            raise ValueError("unsupported solution project declaration")
        if match[1].casefold() in folders:
            continue
        project = Path(match[2].replace("\\", os.sep))
        if project.suffix.lower() not in _DOTNET_MANAGED_PROJECTS:
            raise ValueError("solution contains an unsupported project type")
        project = (
            project if project.is_absolute() else target.parent / project
        ).resolve()
        if not project.is_file():
            raise ValueError(f"solution project is unavailable: {project}")
        projects.add(project)
    if not projects:
        raise ValueError("solution contains no supported managed projects")
    return projects


class _DotnetPackageReport:
    def __init__(
        self, projects: Sequence[Path], root: Path, sink: TextIO, errors: list[str],
    ) -> None:
        self.expected = {path.resolve() for path in projects}
        self.root, self.sink = root, sink
        self.problems = _ReportErrors(errors, _DOTNET_PACKAGE_TOOL)
        self.seen_projects: set[Path] = set()
        self.seen_frameworks: set[tuple[Path, str]] = set()
        self.seen_findings: dict[tuple, tuple[str, str]] = {}
        self.counts = {"projects": 0, "packages": 0, "vulnerabilities": 0}

    def problem_rows(self, reader: _JSONReportReader) -> None:
        if reader.token() != b"[":
            reader.skip_value()
            self.problems.append("dotnet list package: malformed problems array")
            return
        for _ in reader.elements():
            row = reader.value()
            try:
                level = _text(row["level"]).lower()
                message = _text(row["text"])
                if level not in {
                    "error", "warning", "information", "minimal", "verbose", "debug"
                }:
                    raise ValueError("unknown log level")
                # Older SDKs emit this cosmetic warning for implicit packages.
                cosmetic = (
                    level == "warning"
                    and message.strip() == "(A) : Auto-referenced package."
                )
                if (
                    level in {"error", "warning"} and not cosmetic
                ) or re.search(r"\bNU190[05]\b", message):
                    self.problems.append(
                        f"dotnet list package: {level}: {message}"
                    )
            except (KeyError, TypeError, ValueError):
                self.problems.append("dotnet list package: malformed problem record")

    def named_arrays(self, reader, name_key, array_keys, identify, consume) -> None:
        """Stream child arrays, replaying them if their identity comes later."""
        if reader.token() != b"{":
            reader.skip_value()
            self.problems.append(f"dotnet list package: expected object with {name_key}")
            return
        identity = None
        seen: set[str] = set()
        deferred = {}

        def children(key):
            if reader.token() != b"[":
                reader.skip_value()
                self.problems.append(f"dotnet list package: malformed {key} array")
                return
            for _ in reader.elements():
                if identity is None:
                    reader.skip_value()
                else:
                    consume(identity, key, reader)

        for key in reader.members():
            if key not in {name_key, *array_keys, "problems"}:
                reader.skip_value()
                continue
            if key in seen:
                raise reader.error(f"duplicate dotnet report field {key!r}")
            seen.add(key)
            if key == "problems":
                self.problem_rows(reader)
            elif key == name_key:
                value = reader.value()
                try:
                    identity = identify(_text(value))
                except (ValueError, TypeError, OSError, RuntimeError) as exc:
                    self.problems.append(f"dotnet list package: invalid {name_key}: {exc}")
                for field, checkpoint in deferred.items():
                    resume = reader.checkpoint()
                    try:
                        reader.restore(checkpoint)
                        children(field)
                    finally:
                        reader.restore(resume)
                deferred.clear()
            elif identity is not None or name_key in seen:
                children(key)
            else:
                # A checkpoint retains a bounded chunk, not the whole array.
                deferred[key] = reader.checkpoint()
                reader.skip_value()
        if name_key not in seen:
            self.problems.append(f"dotnet list package: missing {name_key}")
        # Schema 1 omits frameworks/package arrays when no matches exist.

    def package(self, project: Path, framework: str, kind: str, row) -> None:
        try:
            name = _text(row["id"])
            version = _text(row["resolvedVersion"])
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) is None:
                raise ValueError("invalid NuGet package ID")
            vulnerabilities = _array(row, "vulnerabilities")
        except (KeyError, TypeError, ValueError):
            self.problems.append("dotnet list package: malformed vulnerable package")
            return
        self.counts["packages"] += 1
        for advisory in vulnerabilities:
            try:
                level = _text(advisory["severity"]).lower()
                severity = {
                    "critical": "critical", "high": "critical",
                    "moderate": "warning", "low": "warning",
                }[level]
                url = _text(advisory["advisoryurl"])
                from urllib.parse import urlsplit
                parsed = urlsplit(url)
                if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                    raise ValueError("invalid advisory URL")
            except (KeyError, TypeError, ValueError):
                self.problems.append(f"dotnet list package: malformed advisory for {name}")
                continue
            key = (project, framework, name.casefold(), version, url)
            detail = (level, kind)
            if key in self.seen_findings:
                if self.seen_findings[key] != detail:
                    self.problems.append("dotnet list package: contradictory duplicate advisory")
                continue
            self.seen_findings[key] = detail
            # Distinct package/version/framework/advisory identities need
            # distinct rules because all records share the manifest's line 1.
            import hashlib
            identity = json.dumps(
                [name.casefold(), version, framework, url],
                ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
            rule = "csharp.nuget.vulnerable-package." + hashlib.sha256(identity).hexdigest()
            self.sink.write(json.dumps({
                "rule": rule, "category_id": "csharp.dependencies",
                "path": str(project), "line": 1, "col": 1,
                "severity": severity, "suppressed": False,
                "message": (
                    f"NuGet {name} {version} ({framework}): "
                    f"{level} vulnerability; {url}"
                ),
                "extras": {
                    "tool": _DOTNET_PACKAGE_TOOL, "scope": "project",
                    "package": name, "version": version, "framework": framework,
                    "dependency_type": "direct" if kind == "topLevelPackages" else "transitive",
                    "advisory_severity": level, "advisoryurl": url,
                },
            }, ensure_ascii=False) + "\n")
            self.counts["vulnerabilities"] += 1

    def framework(self, project: Path, reader) -> None:
        def identify(name):
            identity = (project, name)
            if identity in self.seen_frameworks:
                self.problems.append("dotnet list package: duplicate project framework")
            self.seen_frameworks.add(identity)
            return name

        def consume(name, kind, source):
            self.package(project, name, kind, source.value())

        self.named_arrays(
            reader, "framework", {"topLevelPackages", "transitivePackages"},
            identify, consume,
        )

    def project(self, reader) -> None:
        def identify(name):
            path = Path(name)
            path = (path if path.is_absolute() else self.root / path).resolve()
            if path not in self.expected:
                raise ValueError(f"project is outside the selected target: {path}")
            if path in self.seen_projects:
                self.problems.append("dotnet list package: duplicate project")
            else:
                self.seen_projects.add(path)
                self.counts["projects"] += 1
            return path

        def consume(path, _kind, source):
            self.framework(path, source)

        self.named_arrays(reader, "path", {"frameworks"}, identify, consume)

    def parse(self, output: str | BinaryIO) -> dict[str, int]:
        reader = _JSONReportReader(output)
        seen: set[str] = set()
        try:
            for key in reader.members():
                if key not in {"version", "parameters", "sources", "projects", "problems"}:
                    reader.skip_value()
                    continue
                if key in seen:
                    raise reader.error(f"duplicate dotnet report field {key!r}")
                seen.add(key)
                if key == "version":
                    version = reader.value()
                    if type(version) is not int or version != 1:
                        self.problems.append("dotnet list package: unsupported report version")
                elif key == "parameters":
                    parameters = reader.value()
                    if not isinstance(parameters, str) or not {
                        "--vulnerable", "--include-transitive"
                    }.issubset(parameters.split()):
                        self.problems.append("dotnet list package: incomplete audit parameters")
                elif key == "sources":
                    for _ in reader.elements():
                        try:
                            _text(reader.value())
                        except (ValueError, TypeError):
                            self.problems.append("dotnet list package: malformed source")
                elif key == "problems":
                    self.problem_rows(reader)
                else:
                    for _ in reader.elements():
                        self.project(reader)
            for field in sorted({"version", "parameters", "projects"} - seen):
                self.problems.append(f"dotnet list package: missing {field}")
            if reader.token():
                raise reader.error("unexpected data after dotnet package report")
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            self.problems.append(f"dotnet list package: invalid or incomplete report: {exc}")
        for path in sorted(self.expected - self.seen_projects):
            self.problems.append(f"dotnet list package: selected project was not reported: {path}")
        return self.counts


def parse_dotnet_package_report(
    output: str | BinaryIO, projects: Sequence[Path], root: Path,
    sink: TextIO, errors: list[str],
) -> dict[str, int]:
    """Normalize schema-1 NuGet advisories, preserving valid package prefixes."""
    return _DotnetPackageReport(projects, root, sink, errors).parse(output)


def scan_dotnet_packages(
    files: Sequence[Path], sink: TextIO, project_dir: str,
    target: str, timeout: float, errors: list[str],
) -> list[dict]:
    """Collect fresh dependency evidence without implicit restore or build."""
    outcome = {
        "tool": _DOTNET_PACKAGE_TOOL, "scope": "project", "status": "skipped",
        "selected_files": len(files), "projects": 0, "packages": 0,
        "vulnerabilities": 0,
    }
    before = len(errors)
    installed = shutil.which("dotnet")
    if not installed:
        outcome["reason"] = "dotnet SDK is not installed"
        return [outcome]
    # Preserve executable resolution when a relative PATH entry was used.
    installed = os.path.abspath(installed)
    try:
        project = Path(project_dir or ".").resolve()
        root = project.parent if project.is_file() else project
        if target:
            candidate = Path(target)
            candidate = (
                candidate if candidate.is_absolute() else root / candidate
            ).resolve()
        elif project.is_file():
            if project.suffix.lower() not in {".csproj", ".sln", ".slnx"}:
                outcome["reason"] = "single-source scan has no explicit dependency target"
                return [outcome]
            candidate = project
        else:
            # Do not search ancestors or recursively guess a project.
            entries = [
                path for path in root.iterdir()
                if path.suffix.lower() in {".csproj", ".sln", ".slnx"}
            ]
            solutions = [
                path for path in entries
                if path.suffix.lower() in {".sln", ".slnx"}
            ]
            candidates = solutions if solutions else entries
            if not candidates:
                outcome["reason"] = "no root project or solution; pass --dotnet-target"
                return [outcome]
            if len(candidates) != 1:
                raise ValueError("ambiguous dependency target; pass --dotnet-target")
            candidate = candidates[0].resolve()
        if not candidate.is_file():
            raise ValueError(f"dependency target is not a file: {candidate}")
        if candidate.suffix.lower() not in {".csproj", ".sln"}:
            raise ValueError("unsupported dependency target; use .csproj or .sln")
        outcome["target"] = str(candidate)
        expected = _dotnet_project_members(candidate)
        if os.environ.get("UBS_KEEP_TEMP") == "1":
            raise ValueError("UBS_KEEP_TEMP=1 cannot retain external .NET analyzer scratch")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive finite number")
    except (OSError, ValueError, RuntimeError) as exc:
        errors.append(f"dotnet list package: {exc}")
        outcome.update(status="partial", reason=str(exc))
        return [outcome]

    deadline = time.monotonic() + timeout
    environment = dict(
        os.environ, NO_COLOR="1", DOTNET_NOLOGO="1",
        DOTNET_CLI_TELEMETRY_OPTOUT="1",
        DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1",
        DOTNET_CLI_UI_LANGUAGE="en-US",
    )
    # Both calls use the target directory so global.json selects the same SDK.
    root = candidate.parent
    version = run_command(
        "dotnet SDK", [installed, "--version"], root,
        max(0, deadline - time.monotonic()), errors,
        env=environment, strict_utf8=True,
    )
    sdk = None
    if version is not None:
        match = re.fullmatch(
            r"(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.+-]+)?",
            version.stdout.strip(),
        )
        if version.returncode != 0 or match is None:
            errors.append(
                "dotnet list package: SDK version probe failed "
                f"(exit {version.returncode})"
            )
        else:
            sdk = tuple(int(part) for part in match.groups())
            outcome["sdk_version"] = version.stdout.strip()
            if sdk < (7, 0, 200):
                errors.append(
                    "dotnet list package: SDK 7.0.200 or newer "
                    "is required for JSON reports"
                )
    if sdk is None or len(errors) != before:
        outcome["status"] = "partial"
        return [outcome]
    arguments = [
        "--vulnerable", "--include-transitive",
        "--format", "json", "--output-version", "1",
    ]
    if sdk[0] >= 10:
        command = [
            installed, "package", "list", "--project", str(candidate),
            *arguments, "--no-restore",
        ]
    else:
        command = [installed, "list", str(candidate), "package", *arguments]
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        errors.append(
            "dotnet list package: shared deadline exhausted "
            "before the dependency audit"
        )
    else:
        with run_command_stream(
            _DOTNET_PACKAGE_TOOL, command, root, remaining,
            errors, env=environment,
        ) as output:
            if output is not None:
                outcome.update(parse_dotnet_package_report(
                    output.stdout, tuple(expected), root, sink, errors
                ))
                outcome["exit_code"] = output.returncode
                if output.returncode != 0:
                    errors.append(f"dotnet list package: exited {output.returncode}")
                if output.stderr.strip():
                    outcome["stderr_preview"] = output.stderr[:4096]
                    # JSON-mode diagnostics belong in the problems array.
                    # Preserve unclassified stderr as incomplete evidence.
                    errors.append(
                        "dotnet list package: unexpected stderr: "
                        + output.stderr.strip()[:400]
                    )
    outcome["status"] = "partial" if len(errors) != before else "ok"
    return [outcome]


def parse_swiftlint_report(
    output: str | BinaryIO, files: Sequence[Path], root: Path,
    sink: TextIO, errors: list[str],
) -> dict[str, int]:
    """Stream native JSONReporter diagnostics for the selected Swift files.

    Native Location fields are nullable and its printable representation uses
    one for missing coordinates. Count valid diagnostics before selection and
    suppression: hiding a finding must not turn a finding exit into a failure.
    """
    selected = {path.resolve(): str(path) for path in files if path.suffix == ".swift"}
    suppressions = SourceSuppressions("swift")
    reader = _JSONReportReader(output)
    problems = _ReportErrors(errors, "SwiftLint")
    counts = {"reported": 0, "reported_errors": 0, "findings": 0}
    try:
        for _ in reader.elements():
            row = reader.value()
            try:
                code = _text(row["rule_id"])
                if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", code) is None:
                    raise ValueError("unsupported SwiftLint rule identifier")
                reason = _text(row["reason"])
                native_severity = _text(row["severity"])
                severity = {"error": "critical", "warning": "warning"}[native_severity.lower()]
                title = _text(row["type"]) if "type" in row else None
                native_line, native_column = row["line"], row["character"]
                if row["file"] is None:
                    # warning_threshold is a native project diagnostic with
                    # no file and zero coordinates. Never invent a source
                    # attribution for it or another unlocated diagnostic.
                    for coordinate in (native_line, native_column):
                        if coordinate is not None and (type(coordinate) is not int or coordinate < 0):
                            raise ValueError("invalid unlocated SwiftLint coordinate")
                    path = None
                    line = column = 1
                else:
                    path = Path(_text(row["file"]))
                    path = (path if path.is_absolute() else root / path).resolve()
                    line = 1 if native_line is None else _positive(native_line)
                    column = 1 if native_column is None else _positive(native_column)
            except (KeyError, TypeError, ValueError, OSError, RuntimeError):
                problems.append("SwiftLint: malformed or unsupported finding")
                continue
            counts["reported"] += 1
            counts["reported_errors"] += severity == "critical"
            if path is None:
                problems.append(f"SwiftLint {code}: {reason}; diagnostic has no selected source location")
                continue
            rule = "swift.swiftlint." + code
            if path not in selected or suppressions.is_suppressed(path, line, rule):
                continue
            extras = {
                "tool": "swiftlint", "rule_id": code, "severity": native_severity,
                "native_line": native_line, "native_character": native_column,
            }
            if title is not None:
                extras["type"] = title
            sink.write(json.dumps({
                "rule": rule, "category_id": "swift.code-quality", "category": 15,
                "path": selected[path], "line": line, "col": column,
                "severity": severity, "message": f"SwiftLint {code}: {reason}",
                "suppressed": False, "extras": extras,
            }, ensure_ascii=False) + "\n")
            counts["findings"] += 1
        if reader.token():
            raise reader.error("unexpected data after SwiftLint report")
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        problems.append(f"SwiftLint: invalid or incomplete report: {exc}")
    return counts


def _swiftlint_file_batches(files: Sequence[Path], budget: int) -> list[list[Path]]:
    """Bound script-input environment entries, including names and pointers."""
    batches: list[list[Path]] = []
    batch: list[Path] = []
    used = 64
    for path in files:
        size = len(os.fsencode(path)) + 40
        if size + 64 > budget:
            raise ValueError(f"selected Swift path exceeds the script-input environment budget: {path}")
        if batch and used + size > budget:
            batches.append(batch)
            batch, used = [], 64
        batch.append(path)
        used += size
    if batch:
        batches.append(batch)
    return batches


def scan_swiftlint(
    files: Sequence[Path], sink: TextIO, project_dir: str,
    timeout: float, errors: list[str],
) -> list[dict]:
    """Collect fresh SwiftLint findings without expanding the source selection.

    SwiftLint's LintOrAnalyzeCommand exits 0 for clean/warning reports and 2
    for error-level findings. Configuration failures also use 2, so that exit
    requires independently valid error diagnostics. Native caches are disabled.
    """
    candidates = [path for path in files if path.suffix == ".swift"]
    outcome = {
        "tool": "swiftlint", "scope": "files", "status": "skipped",
        "selected_files": len(candidates), "reported": 0,
        "reported_errors": 0, "findings": 0,
    }
    if not candidates:
        outcome["reason"] = "no selected Swift source files"
        return [outcome]
    installed = shutil.which("swiftlint")
    if not installed:
        outcome["reason"] = "SwiftLint is not installed"
        return [outcome]
    before = len(errors)
    if os.environ.get("UBS_KEEP_TEMP") == "1":
        reason = "SwiftLint refused: UBS_KEEP_TEMP=1 cannot retain external Swift analyzer scratch"
        errors.append(reason)
        outcome.update(status="partial", reason=reason)
        return [outcome]
    if not math.isfinite(timeout) or timeout <= 0:
        reason = "SwiftLint: timeout must be a positive finite number"
        errors.append(reason)
        outcome.update(status="partial", reason=reason)
        return [outcome]
    deadline = time.monotonic() + timeout
    problems = _ReportErrors(errors, "SwiftLint")
    try:
        project = Path(project_dir or ".").resolve()
        root = project.parent if project.is_file() else project
        if not root.is_dir():
            raise ValueError(f"analysis root is not a directory: {root}")
        # Keep an explicitly selected .swift symlink's spelling for native
        # extension/config discovery, while deduplicating its physical file.
        sources, seen = [], set()
        for candidate in candidates:
            try:
                path = Path(os.path.abspath(candidate))
                identity = path.resolve()
                if identity in seen:
                    continue
                seen.add(identity)
                if not path.is_file():
                    raise ValueError("selected source is not a regular file")
                str(path).encode("utf-8")
                with path.open("rb") as source:
                    source.read(0)
                sources.append(path)
            except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
                problems.append(f"SwiftLint: cannot read selected source {candidate}: {exc}")
        if not sources:
            outcome["status"] = "partial"
            outcome["reason"] = "no readable selected Swift source files"
            return [outcome]
        if len(errors) == before:
            outcome["selected_files"] = len(sources)

        environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("SCRIPT_INPUT_FILE")
            and key not in {"BUILD_WORKSPACE_DIRECTORY", "FORCE_COLOR", "CLICOLOR_FORCE"}
        }
        environment.update(NO_COLOR="1", CLICOLOR="0")
        try:
            argument_limit = os.sysconf("SC_ARG_MAX")
        except (AttributeError, OSError, ValueError):
            argument_limit = 128 * 1024
        if argument_limit <= 0:
            argument_limit = 128 * 1024
        environment_size = sum(len(os.fsencode(key)) + len(os.fsencode(value)) + 16
                               for key, value in environment.items())
        budget = min(48 * 1024, argument_limit // 2 - environment_size - 8192)
        if budget < 1024:
            raise ValueError("environment is too large for bounded script-input execution")
        input_size = 64 + sum(len(os.fsencode(path)) + 40 for path in sources)
        use_file_list = input_size > budget and all(
            not any(character in str(path) for character in "\r\n\v\f\x85\u2028\u2029")
            for path in sources
        )
        # A file list retains one native lint context for large selections,
        # including cross-file rules and configured warning thresholds.
        batches = [sources] if use_file_list else _swiftlint_file_batches(sources, budget)
        outcome["input_mode"] = "script-input-file-lists" if use_file_list else "script-input-files"
        if len(batches) > 1:
            # xcfilelist cannot encode line breaks in filenames. Keep their
            # findings via bounded environment batches, but do not certify
            # the cross-file context that separate processes cannot share.
            problems.append("SwiftLint: newline-containing paths require multiple input batches; "
                            "cross-file rules and warning thresholds have incomplete coverage")
        installed = os.path.abspath(installed)
    except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
        reason = f"SwiftLint: could not prepare selected inputs: {exc}"
        errors.append(reason)
        outcome.update(status="partial", reason=reason)
        return [outcome]

    exit_codes: list[int] = []
    try:
        with temporary_directory(prefix="ubs-swiftlint-") as scratch:
            for index, batch in enumerate(batches):
                batch_environment = dict(environment)
                if use_file_list:
                    input_list = Path(scratch) / "selected.xcfilelist"
                    with input_list.open("w", encoding="utf-8", newline="\n") as stream:
                        for path in batch:
                            stream.write(str(path) + "\n")
                    batch_environment.update(SCRIPT_INPUT_FILE_LIST_COUNT="1",
                                             SCRIPT_INPUT_FILE_LIST_0=str(input_list))
                    input_argument = "--use-script-input-file-lists"
                else:
                    batch_environment["SCRIPT_INPUT_FILE_COUNT"] = str(len(batch))
                    batch_environment.update({f"SCRIPT_INPUT_FILE_{number}": str(path)
                                              for number, path in enumerate(batch)})
                    input_argument = "--use-script-input-files"
                # write_baseline in the user's config otherwise modifies a
                # project file even in lint mode. Override only its output
                # destination; preserve configured baseline filtering/rules.
                command = [
                    installed, "lint", "--quiet", "--no-cache", "--reporter", "json",
                    "--force-exclude", input_argument,
                    "--write-baseline", str(Path(scratch) / f"baseline-{index}.json"),
                ]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    problems.append("SwiftLint: shared scan deadline exhausted before all selected files were scanned")
                    break
                with run_command_stream("SwiftLint", command, root, remaining,
                                        errors, env=batch_environment) as output:
                    if output is None:
                        problems.append("SwiftLint: analyzer did not provide a captured report")
                        continue
                    collected = parse_swiftlint_report(output.stdout, batch, root, sink, errors)
                    for key, value in collected.items():
                        outcome[key] += value
                    exit_codes.append(output.returncode)
                    if output.returncode not in (0, 2):
                        problems.append(f"SwiftLint: exit {output.returncode}")
                    elif (output.returncode == 2) != bool(collected["reported_errors"]):
                        problems.append(f"SwiftLint: exit {output.returncode} contradicts "
                                        f"{collected['reported_errors']} error diagnostic(s)")
                    if output.stderr:
                        outcome["stderr_preview"] = (outcome.get("stderr_preview", "") + output.stderr)[:4096]
                    stderr_lines = (
                        iter_output_lines(output.stderr_stream, errors, context="SwiftLint stderr")
                        if output.stderr_stream is not None
                        else enumerate(StringIO(output.stderr), 1)
                    )
                    for _number, text in stderr_lines:
                        text = re.sub(r"\x1b\[[0-9;]*m", "", text).strip()
                        if text:
                            # --quiet removes ordinary progress. SwiftLint
                            # can warn and fall back to default configuration
                            # or skip unreadable source while still exiting 0.
                            problems.append("SwiftLint stderr: " + text)
    except (OSError, UnicodeError, ValueError) as exc:
        problems.append(f"SwiftLint: could not prepare or retain analyzer scratch: {exc}")
    if exit_codes:
        outcome["exit_code"] = next((code for code in exit_codes if code not in (0, 2)), max(exit_codes))
        if len(exit_codes) > 1:
            outcome["exit_codes"] = exit_codes
    outcome["status"] = "partial" if len(errors) != before else "ok"
    return [outcome]
