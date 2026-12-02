"""ubs_core.rust_scan — contract-v2 orchestrator for the Rust module (bead 0xjg.7).

ONE process replacing the legacy module's ~250-400 spawns: the rg-pipeline
checks run as in-process line scans over ONE in-memory read of the
authoritative file list, the ~140 ad-hoc ``ast-grep run --pattern`` counts
come from the consolidated ubs_core.rust_ast bridge (one ``scan -c`` per
400-path batch), the heredoc detectors are the ubs_core.rust_detectors
(narrowing_rust via the guard-JSON pipeline, ctcompare_rust instead of the
constant-time-compare heredoc, cfg_test_only_rust for the --exclude-tests
prefilter). Findings land in the K2 NDJSON sink; the legacy text report is
rendered from the same check results; categories 12/13/14 (cargo phases),
17 (rule pack passthrough) and 18 (inventory) stay as legacy-parity bridges
in modules/ubs-rust.sh.

Parity contract: per-check counts reproduce the legacy print_finding buckets
exactly — distinct matching lines for rg checks (with the legacy
``grep -Ev`` post-filters), per-pattern distinct (file, line, col) matches
for ast checks (summed across a check's patterns), heredoc counts for the
detector ports — under the same marker/test-line filtering the legacy
``count_lines`` stage applied (``grep -v ubs:ignore`` then
``filter_test_lines``).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from ubs_core.io import keep_temp_enabled, temporary_file
from ubs_core.lexer import strip_comments_and_strings
from ubs_core.suppression import SourceSuppressions

# Meta-runner category_slug_for rust (ubs ~4961) and the module's
# CATEGORY_NAME table (ubs-rust.sh 520-543). Category 17 has a slug
# ("ast-grep") but its passthrough never produces records.
_CATEGORY_SLUGS: dict[int, str] = {
    1: "ownership", 2: "unsafe-memory", 3: "async", 4: "numeric",
    5: "collections", 6: "allocation", 7: "filesystem", 8: "security",
    9: "code-quality", 10: "modules", 11: "tests", 12: "lints",
    13: "build", 14: "dependencies", 15: "api-misuse", 16: "domain",
    17: "ast-grep", 18: "inventory", 19: "resource-lifecycle",
    20: "async-locking", 21: "panic", 22: "casts", 23: "parsing",
    24: "perf",
}

_SLUG_TO_CATEGORY: dict[str, int] = {slug: cat for cat, slug in _CATEGORY_SLUGS.items()}

_CATEGORY_HEADERS: dict[int, str] = {
    1: "1. OWNERSHIP & ERROR HANDLING MACROS",
    2: "2. UNSAFE & MEMORY OPERATIONS",
    3: "3. CONCURRENCY & ASYNC PITFALLS",
    4: "4. NUMERIC & FLOATING-POINT",
    5: "5. COLLECTIONS & ITERATORS",
    6: "6. STRING & ALLOCATION SMELLS",
    7: "7. FILESYSTEM & PROCESS",
    8: "8. SECURITY FINDINGS",
    9: "9. CODE QUALITY MARKERS",
    10: "10. MODULE & VISIBILITY ISSUES",
    11: "11. TESTS & BENCHES HYGIENE",
    15: "15. API MISUSE (COMMON)",
    16: "16. DOMAIN-SPECIFIC HEURISTICS",
    19: "19. RESOURCE LIFECYCLE CORRELATION",
    20: "20. ASYNC LOCKING ACROSS AWAIT",
    21: "21. PANIC SURFACES & UNWINDING",
    22: "22. SUSPICIOUS CASTS & TRUNCATION",
    23: "23. PARSING & VALIDATION ROBUSTNESS",
    24: "24. PERF/DoS HOTSPOTS",
}

_CATEGORY_PRINTS: dict[int, tuple[str, str]] = {
    1: ("Detects: unwrap/expect, panic/unreachable/todo/unimplemented, dbg/println",
        "Panic-prone and debug macros frequently leak into production and cause crashes"),
    2: ("Detects: unsafe blocks, transmute/uninitialized/zeroed/forget, raw ffi hazards",
        "These patterns may introduce UB, memory leaks, or hard-to-debug crashes"),
    3: ("Detects: Arc<Mutex>, Rc<RefCell>, blocking ops in async, await-in-loop, spawn misuse",
        "Concurrency misuse leads to deadlocks, head-of-line blocking, and performance issues"),
    4: ("Detects: float equality, division/modulo by variable, potential overflow hints",
        "Numeric bugs cause subtle logic errors or panics in debug builds (overflow)"),
    5: ("Detects: clone in loops, collect then iterate, nth(0), length checks",
        "Iterator misuse often leads to unnecessary allocations or slow paths"),
    6: ("Detects: needless allocations, format!(literal), to_owned().to_string()",
        "Unnecessary allocations and conversions reduce performance"),
    7: ("Detects: blocking std::fs in async, process::Command usage heuristics",
        "I/O misuse or command construction from untrusted input can be risky"),
    8: ("Detects: TLS verification disabled, weak hash algos, security-sensitive non-crypto randomness, timing-unsafe secret comparisons, JWT verification bypasses, shell command injection, request-derived response headers/open redirects/host-header absolute URLs/outbound URLs/SQL/regex, unbounded request body reads, credentialed CORS, HTTP URLs, secrets",
        "Security misconfigurations can lead to credential leaks, command injection, and MITM attacks"),
    9: ("Detects: TODO, FIXME, HACK, NOTE",
        "Technical debt markers indicate incomplete or problematic code"),
    10: ("Detects: pub use wildcards, glob imports, re-exports",
         "Overly broad visibility complicates API stability and encapsulation"),
    11: ("Detects: ignored tests, todo! in tests, println!/dbg! in tests",
         "Ensure tests do not hide failures or produce noisy output"),
    15: ("Detects: nth(0), DefaultHasher, expect_err/unwrap_err, Option::unwrap_or_default in hot paths",
         "Common footguns and readability hazards"),
    16: ("Detects: reqwest builder, SQL string concatenation (heuristic), serde_json::from_str without context",
         "Domain patterns that often hint at bugs"),
    19: ("Detects: std::thread::spawn without join, tokio::spawn without await, TcpStream without shutdown",
         "Rust relies on explicit joins/shutdowns even with RAII—leaks create zombie work"),
    20: ("Detects: locks acquired in async fns and potentially held across await",
         "Holding locks across await can deadlock, starve tasks, and cause latency spikes; std::sync locks can block executor threads"),
    21: ("Detects: assert macros, direct indexing, unreachable_unchecked/unwrap_unchecked, panic/unwrap inside Drop",
         "Panics in destructors or UB hints can crash/abort in subtle ways; these can slip past linting depending on cfg/features"),
    22: ("Detects: pervasive `as` casts, try_into().unwrap, numeric narrowing patterns",
         "`as` casts can silently truncate or change sign; conversion panics may be missed in uncommon input paths"),
    23: ("Detects: parse/from_str/env-var unwraps, decode unwraps, missing error context",
         "Parsing and decoding failures often happen in prod on edge inputs; unwrap/expect turns them into panics"),
    24: ("Detects: regex compilation in loops, chars().nth(n), format!/allocations in loops",
         "Some perf pitfalls become DoS risks on large inputs or hot paths; these often evade linting in non-bench builds"),
}

# ─────────────────────────────────────────────────────────────────────────────
# Legacy display fragments (print_header / print_category / print_subheader /
# print_finding / print_code_sample, ubs-rust.sh 896-951).
# ─────────────────────────────────────────────────────────────────────────────
RED = "\033[0;31m"; GREEN = "\033[0;32m"; YELLOW = "\033[1;33m"; BLUE = "\033[0;34m"
MAGENTA = "\033[0;35m"; CYAN = "\033[0;36m"; WHITE = "\033[1;37m"; GRAY = "\033[0;90m"
BOLD = "\033[1m"; DIM = "\033[2m"; RESET = "\033[0m"
CHECK = "✓"; WARN = "⚠"; INFO = "ℹ"; BULLET = "•"; FIRE = "🔥"

_RULE_RE = re.compile(r"[A-Za-z0-9_]")


def _alnum_class(pattern: str) -> str:
    """Translate the POSIX classes the legacy rg pipelines used."""
    return pattern.replace("[:alnum:]_", "0-9A-Za-z_").replace("[:alnum:]", "0-9A-Za-z").replace("[:space:]", r"\s")


def compile_legacy(pattern: str, ignore_case: bool = False) -> re.Pattern:
    flags = re.IGNORECASE if ignore_case else 0
    return re.compile(_alnum_class(pattern), flags)


# ─────────────────────────────────────────────────────────────────────────────
# Scan state
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class Hit:
    path: str
    line: int
    col: int
    text: str


def merge_ast_and_line_hits(ast_hits: list[Hit], line_hits: list[Hit]) -> list[Hit]:
    """Keep syntax sites, adding line fallbacks only where AST found no site.

    A line detector cannot distinguish two syntax sites on the same line.
    Preserve both AST sites while preventing the fallback from counting that
    line again. Unmatched lines and files retain their fallback evidence.
    """
    covered = {(hit.path, hit.line) for hit in ast_hits}
    return ast_hits + [hit for hit in line_hits if (hit.path, hit.line) not in covered]


def cargo_integration_test_root(path: Path) -> bool:
    """Recognize only default Cargo tests/name.rs roots, not arbitrary tests/ paths.

    This is manifest-backed context, not whole-program reachability analysis.
    Custom test targets, helpers, missing/invalid metadata and symlinked sources
    remain production/unknown. In particular this must not reuse the permissive
    --exclude-tests boundary heuristic, which can encompass later production code.
    """
    if path.suffix != ".rs" or path.parent.name != "tests":
        return False
    try:
        import tomllib
    except ImportError:
        # Older supported interpreters cannot prove the context; do not weaken it.
        return False

    def read_manifest(manifest: Path) -> dict:
        if manifest.resolve(strict=True) != manifest:
            raise ValueError("symlinked manifest")
        with manifest.open("rb") as source:
            data = source.read(1_048_577)
        if len(data) > 1_048_576:
            raise ValueError("manifest too large")
        return tomllib.loads(data.decode("utf-8"))

    try:
        path = path.absolute()
        if path.resolve(strict=True) != path:
            return False
        root = path.parent.parent
        metadata = read_manifest(root / "Cargo.toml")
        package = metadata.get("package")
        if (not isinstance(package, dict) or not isinstance(package.get("name"), str)
                or not package["name"] or package.get("autotests", True) is not True):
            return False
        # Explicit test configuration can replace autodiscovery or disable the
        # harness. Leave custom target interpretation to a future qualified slice.
        if "test" in metadata:
            return False
        # Cargo's 2015 default disables autodiscovery when ANY target is
        # explicit. Inherited editions need the actual workspace metadata.
        if "autotests" not in package and any(k in metadata for k in ("lib", "bin", "example", "bench")):
            edition = package.get("edition", "2015")
            if edition == {"workspace": True}:
                edition = None
                workspace_path = package.get("workspace")
                if workspace_path is not None and not isinstance(workspace_path, str):
                    return False
                roots = [(root / workspace_path).resolve()] if workspace_path is not None else [root, *root.parents]
                for parent in roots:
                    candidate = parent / "Cargo.toml"
                    if not candidate.exists():
                        continue
                    workspace = read_manifest(candidate).get("workspace")
                    if workspace is None:
                        continue
                    if not isinstance(workspace, dict) or not isinstance(workspace.get("package"), dict):
                        return False
                    edition = workspace["package"].get("edition")
                    break
            if edition not in ("2018", "2021", "2024"):
                return False
        production_paths = ["src/lib.rs", "src/main.rs", "build.rs"]
        build = package.get("build", False)
        if isinstance(build, str):
            production_paths.append(build)
        elif not isinstance(build, bool):
            return False
        library = metadata.get("lib", {})
        if not isinstance(library, dict):
            return False
        targets = [library]
        for kind in ("bin", "example", "bench"):
            entries = metadata.get(kind, [])
            if not isinstance(entries, list) or any(not isinstance(t, dict) for t in entries):
                return False
            targets.extend(entries)
        for target in targets:
            if "path" in target:
                if not isinstance(target["path"], str):
                    return False
                production_paths.append(target["path"])
        return not any((root / entry).resolve() == path for entry in production_paths)
    except (OSError, ValueError, RuntimeError):
        return False


def _shadow_mirror_pairs(mirror_map: str) -> list[tuple[str, str]]:
    """(workspace path, real path) pairs the meta-runner recorded, longest first."""
    try:
        fields = Path(mirror_map).read_text(encoding="utf-8", errors="surrogateescape").split("\0")
    except OSError:
        return []
    pairs = [(fields[i], fields[i + 1]) for i in range(0, len(fields) - 1, 2)
             if fields[i] and fields[i + 1]]
    pairs.sort(key=lambda pair: len(pair[0]), reverse=True)
    return pairs


def shadow_source_path(path: Path, environ=None) -> Path | None:
    """Map a shadow-workspace copy back to the source path it was copied from.

    Targeted multi-file and git-mode scans copy the named files into a shadow
    workspace that deliberately has no Cargo.toml (so cargo phases skip it).
    Manifest-backed context such as ``cargo_integration_test_root`` must be
    judged at the file's real location, or the same file is classified
    differently depending on how many files were passed (GH #152). The
    meta-runner exports the workspace root, the directory it mirrors and the
    map of targets mirrored from outside that directory.
    """
    env = os.environ if environ is None else environ
    workspace = env.get("UBS_SHADOW_WORKSPACE_DIR", "")
    source = env.get("UBS_SHADOW_SOURCE_DIR", "")
    if not workspace or not source:
        return None
    candidate = os.path.abspath(path)
    roots: list[tuple[str, str]] = []
    mirror_map = env.get("UBS_WORKSPACE_MIRROR_MAP", "")
    if mirror_map:
        roots.extend(_shadow_mirror_pairs(mirror_map))
    roots.append((workspace, source))
    for shadow, real in roots:
        # A symlinked TMPDIR (macOS /var -> /private/var) can reach the
        # workspace under either spelling.
        for spelling in dict.fromkeys((os.path.abspath(shadow), os.path.realpath(shadow))):
            if candidate.startswith(spelling.rstrip(os.sep) + os.sep):
                relative = candidate[len(spelling.rstrip(os.sep)) + 1:]
                if not relative or any(part in ("", ".", "..") for part in relative.split(os.sep)):
                    return None
                return Path(real) / relative
    return None


def integration_test_root_in_context(path: Path, environ=None) -> bool:
    """``cargo_integration_test_root`` at the file's real location (GH #152)."""
    if cargo_integration_test_root(path):
        return True
    source = shadow_source_path(path, environ)
    return source is not None and cargo_integration_test_root(source)


def cargo_project_in_context(project: Path, environ=None) -> Path:
    """Keep explicitly selected Cargo manifests in their complete source tree.

    Static checks still inspect only the selected copies. Cargo requires the
    source context's member manifests, configuration and modules. Staged scans
    map that context to an immutable index snapshot. Refuse an incomplete context
    or a stale/unmapped manifest/lock instead of running against another input.
    Callers retain their existing skip when no Cargo.toml was selected.
    """
    env = os.environ if environ is None else environ
    if env.get("UBS_INDEX_CONTEXT_ERROR"):
        raise ValueError(env["UBS_INDEX_CONTEXT_ERROR"])
    if not env.get("UBS_SHADOW_WORKSPACE_DIR") and not env.get("UBS_SHADOW_SOURCE_DIR"):
        return project
    source = shadow_source_path(project / "Cargo.toml", env)
    if source is None:
        raise ValueError("selected Cargo.toml has no original source mapping")
    for name in ("Cargo.toml", "Cargo.lock"):
        selected = project / name
        if name == "Cargo.lock" and not selected.exists() and not selected.is_symlink():
            continue
        original = shadow_source_path(selected, env)
        if original is None or original.parent.resolve() != source.parent.resolve():
            raise ValueError(f"selected {name} maps outside its Cargo project")
        if selected.read_bytes() != original.read_bytes():
            raise ValueError(f"selected {name} differs from its original source")
    return source.parent


def cargo_diagnostic_counts(text: str, native_exit: int | None) -> tuple[int, int]:
    """Count native Cargo diagnostics without turning successful discovery into failure.

    Cargo can print an uncoded manifest error while discovering packages in a
    Git dependency and still successfully build the selected package. Keep
    that output visible as a warning only when its exit status is known to be
    zero. Coded compiler errors remain critical even with a contradictory
    zero exit; nonzero or unknown exits retain the original error counts.
    """
    visible = re.sub(r"\x1b\[[0-9;]*m", "", text)
    warnings = errors = 0
    for line in visible.splitlines():
        if re.search(r"^warning(\[[^]]+\])?: |: warning:", line):
            warnings += 1
        if re.search(r"^error(\[[^]]+\])?: |: error:", line):
            if native_exit == 0 and not re.search(r"^error\[[^]]+\]: ", line):
                warnings += 1
            else:
                errors += 1
    return warnings, errors


def cargo_audit_counts(report: object) -> dict:
    """Classify the native audit report, preserving informational notices.

    Advisory identifiers and URLs are presentation, not vulnerability counts.
    Unsoundness remains critical even when Cargo calls it informational.
    Unknown, contradictory or ignored results cannot establish a clean audit.
    """
    if not isinstance(report, dict):
        raise ValueError("cargo-audit report is not an object")
    settings = report.get("settings")
    vulnerabilities = report.get("vulnerabilities")
    warnings = report.get("warnings")
    if not isinstance(settings, dict) or not isinstance(vulnerabilities, dict) or not isinstance(warnings, dict):
        raise ValueError("cargo-audit report lacks settings, vulnerabilities or warnings")
    ignored = settings.get("ignore")
    if not isinstance(ignored, list) or ignored:
        raise ValueError("cargo-audit report has unknown or ignored advisory coverage")
    informational = settings.get("informational_warnings")
    if (set(settings) != {"target_arch", "target_os", "severity", "ignore", "informational_warnings"}
            or settings["target_arch"] != [] or settings["target_os"] != [] or settings["severity"] is not None
            or not isinstance(informational, list) or any(not isinstance(kind, str) for kind in informational)
            or len(informational) != 3 or set(informational) != {"unmaintained", "unsound", "notice"}):
        raise ValueError("cargo-audit report has filtered or unknown advisory coverage")
    found = vulnerabilities.get("found")
    count = vulnerabilities.get("count")
    entries = vulnerabilities.get("list")
    if (type(found) is not bool or type(count) is not int or count < 0
            or not isinstance(entries, list) or count != len(entries) or found != (count > 0)):
        raise ValueError("cargo-audit vulnerability count is inconsistent")
    critical, warning = count, 0
    details = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("advisory"), dict):
            raise ValueError("cargo-audit vulnerability entry is invalid")
        identity = entry["advisory"].get("id")
        if not isinstance(identity, str) or not identity:
            raise ValueError("cargo-audit vulnerability identity is invalid")
        details.append("vulnerability: " + identity)
    for kind, notices in warnings.items():
        if kind not in {"unmaintained", "notice", "yanked", "unsound"} or not isinstance(notices, list):
            raise ValueError("cargo-audit warning category is unknown or invalid")
        for notice in notices:
            if not isinstance(notice, dict) or notice.get("kind") != kind:
                raise ValueError("cargo-audit warning kind is inconsistent")
            package = notice.get("package")
            if (not isinstance(package, dict) or not isinstance(package.get("name"), str)
                    or not package["name"] or not isinstance(package.get("version"), str) or not package["version"]):
                raise ValueError("cargo-audit warning package is invalid")
            advisory = notice.get("advisory")
            if kind == "yanked":
                if advisory is not None:
                    raise ValueError("cargo-audit yanked notice has an unexpected advisory")
                identity = ""
            else:
                if (not isinstance(advisory, dict) or advisory.get("informational") != kind
                        or not isinstance(advisory.get("id"), str) or not advisory["id"]):
                    raise ValueError("cargo-audit informational advisory is inconsistent")
                identity = " (" + advisory["id"] + ")"
            if kind == "unsound":
                critical += 1
            else:
                warning += 1
            details.append(kind + ": " + package["name"] + " " + package["version"] + identity)
    return {"critical": critical, "warning": warning, "details": "; ".join(details)}


# ─────────────────────────────────────────────────────────────────────────────
# Conservative three-valued cfg evaluation (test=False)
# ─────────────────────────────────────────────────────────────────────────────
_CFG_FALSE = 0
_CFG_UNKNOWN = 1
_CFG_TRUE = 2

_MAX_CFG_TOKENS = 256
_MAX_CFG_DEPTH = 32


def _tokenize_cfg(text: str) -> list[tuple[str, str]] | None:
    """Tokenize cfg predicate string strictly. Return None on any invalid syntax."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            if text[i + 1] == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if text[i + 1] == "*":
                depth = 1
                i += 2
                while i < n and depth > 0:
                    if i + 1 < n and text[i:i+2] == "/*":
                        depth += 1
                        i += 2
                    elif i + 1 < n and text[i:i+2] == "*/":
                        depth -= 1
                        i += 2
                    else:
                        i += 1
                if depth > 0:
                    return None  # unclosed block comment
                continue
        if len(tokens) >= _MAX_CFG_TOKENS:
            return None
        if ch in "(),=":
            tokens.append((ch, ch))
            i += 1
            continue
        if ch == '"':
            j = i + 1
            escaped = False
            while j < n:
                if escaped:
                    escaped = False
                elif text[j] == "\\":
                    escaped = True
                elif text[j] == '"':
                    break
                j += 1
            if j >= n or text[j] != '"':
                return None  # unclosed string
            tokens.append(("STRING", text[i:j+1]))
            i = j + 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append(("IDENT", text[i:j]))
            i = j
            continue
        return None  # invalid character
    return tokens


def _parse_and_eval_cfg(tokens: list[tuple[str, str]]) -> int | None:
    """Parse cfg predicate tokens and evaluate under three-valued logic with test=False.

    Requires strict complete grammar consumption, valid arity, matching parens,
    and handles key-value unknown atoms (e.g. test = "not-a-test-build").
    Returns _CFG_FALSE, _CFG_UNKNOWN, or _CFG_TRUE if valid, or None on parse error.
    """
    pos = 0
    n = len(tokens)

    def peek() -> tuple[str, str] | None:
        return tokens[pos] if pos < n else None

    def consume(expected_type: str | None = None) -> tuple[str, str] | None:
        nonlocal pos
        if pos >= n:
            return None
        tok = tokens[pos]
        if expected_type is not None and tok[0] != expected_type:
            return None
        pos += 1
        return tok

    def parse_predicate(depth: int = 0) -> int | None:
        if depth > _MAX_CFG_DEPTH:
            return None
        nonlocal pos
        tok = consume()
        if tok is None:
            return None
        tok_type, tok_val = tok

        if tok_type == "IDENT":
            ident = tok_val
            nxt = peek()

            if ident == "not" and nxt is not None and nxt[0] == "(":
                consume("(")
                arg = parse_predicate(depth + 1)
                if arg is None:
                    return None
                # not(...) takes EXACTLY ONE predicate!
                # Optional trailing comma allowed
                if peek() is not None and peek()[0] == ",":
                    consume(",")
                if not consume(")"):
                    return None
                if arg == _CFG_FALSE:
                    return _CFG_TRUE
                elif arg == _CFG_TRUE:
                    return _CFG_FALSE
                else:
                    return _CFG_UNKNOWN

            elif ident == "all" and nxt is not None and nxt[0] == "(":
                consume("(")
                if peek() is not None and peek()[0] == ")":
                    consume(")")
                    return _CFG_TRUE  # empty all() is True
                args: list[int] = []
                while True:
                    arg = parse_predicate(depth + 1)
                    if arg is None:
                        return None
                    args.append(arg)
                    if peek() is not None and peek()[0] == ",":
                        consume(",")
                        if peek() is not None and peek()[0] == ")":
                            consume(")")
                            break
                    elif peek() is not None and peek()[0] == ")":
                        consume(")")
                        break
                    else:
                        return None
                if any(a == _CFG_FALSE for a in args):
                    return _CFG_FALSE
                elif all(a == _CFG_TRUE for a in args):
                    return _CFG_TRUE
                else:
                    return _CFG_UNKNOWN

            elif ident == "any" and nxt is not None and nxt[0] == "(":
                consume("(")
                if peek() is not None and peek()[0] == ")":
                    consume(")")
                    return _CFG_FALSE  # empty any() is False
                args = []
                while True:
                    arg = parse_predicate(depth + 1)
                    if arg is None:
                        return None
                    args.append(arg)
                    if peek() is not None and peek()[0] == ",":
                        consume(",")
                        if peek() is not None and peek()[0] == ")":
                            consume(")")
                            break
                    elif peek() is not None and peek()[0] == ")":
                        consume(")")
                        break
                    else:
                        return None
                if any(a == _CFG_TRUE for a in args):
                    return _CFG_TRUE
                elif all(a == _CFG_FALSE for a in args):
                    return _CFG_FALSE
                else:
                    return _CFG_UNKNOWN

            elif nxt is not None and nxt[0] == "=":
                # Key-value unknown atom: ident = "string_literal"
                consume("=")
                str_tok = consume("STRING")
                if str_tok is None:
                    return None
                # Custom key-value atom (even if key is "test", e.g. test = "foo")
                # is not the Boolean test predicate; unknown in production.
                return _CFG_UNKNOWN

            else:
                # Bare identifier atom
                if ident == "test":
                    return _CFG_FALSE
                return _CFG_UNKNOWN

        return None

    res = parse_predicate(0)
    if res is None:
        return None
    # Strict complete grammar consumption: no trailing unparsed tokens
    if pos < n:
        return None
    return res


def cfg_implies_test(cfg_text: str) -> bool:
    """Return True iff cfg_text provably forces test=True (evaluates to False whenever test=False).

    Evaluates under conservative three-valued logic where test=False and all unknown
    predicates (os, arch, features, and key-value atoms like test="...") are UNKNOWN.
    Requires strict complete grammar consumption, arity validation, and matching parens.
    """
    if not cfg_text or not cfg_text.strip():
        return False
    tokens = _tokenize_cfg(cfg_text)
    if tokens is None or not tokens:
        return False
    val = _parse_and_eval_cfg(tokens)
    return val == _CFG_FALSE


def is_test_attr(attr_text: str) -> bool:
    """Return True iff attribute text denotes provable test-only scope.

    Restricted strictly to proven test gating and known runners:
    - `cfg(...)` that provably implies `test`
    - `#[test]`
    - `#[tokio::test]`
    - `#[asupersync::test]`
    Arbitrary foo::test/criterion/rstest attributes are not treated as test-only authority.
    """
    if not attr_text.startswith("#[") or not attr_text.endswith("]"):
        return False
    clean = strip_comments_and_strings(attr_text, lang="rust", strip_strings=False)
    m = re.match(r"^#\[\s*(.+?)\s*\]$", clean, re.DOTALL)
    if not m:
        return False
    inner = m.group(1).strip()

    if inner in ("test", "tokio::test", "asupersync::test"):
        return True
    if inner.startswith("test(") or inner.startswith("tokio::test(") or inner.startswith("asupersync::test("):
        return True
    cfg = re.fullmatch(r"(?:r#)?cfg\s*\((.*)\)", inner, re.DOTALL)
    if cfg:
        return cfg_implies_test(cfg.group(1))
    return False


@dataclass
class TestScopeIndex:
    """Index for test-only scopes using conservative line intervals.

    Boundary lines containing any external production code are strictly retained
    outside line_intervals and remain visible to avoid column unit guessing.
    """
    line_intervals: list[tuple[int, int]] = field(default_factory=list)
    _line_starts_bisect: list[int] = field(init=False, repr=False)
    _line_ends_bisect: list[int] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._line_starts_bisect = [s for s, _ in self.line_intervals]
        self._line_ends_bisect = [e for _, e in self.line_intervals]

    def contains_line(self, line_no: int) -> bool:
        if not self.line_intervals:
            return False
        idx = bisect_right(self._line_starts_bisect, line_no) - 1
        if idx < 0:
            return False
        return line_no <= self._line_ends_bisect[idx]

    def contains(self, line_no: int, col: int | None = None) -> bool:
        # Conservative full-line exclusion: boundary lines with any production
        # code are strictly retained outside line_intervals and remain visible.
        # Avoids column unit guessing between byte columns and character offsets.
        return self.contains_line(line_no)


def build_test_scope_index(text: str) -> TestScopeIndex:
    """Build TestScopeIndex for Rust source text.

    - Rejects name-only authority (no bare mod tests/test matching).
    - Checks boolean implication of cfg(test).
    - Emits conservative line intervals [safe_start, safe_end] that strictly retain boundary
      lines containing any external production code.
    - Fails conservatively on unclosed braces without blinding to EOF.
    """
    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    if total_lines == 0:
        return TestScopeIndex()

    line_starts = [0]
    for line in lines:
        line_starts.append(line_starts[-1] + len(line))

    def get_line(offset: int) -> int:
        return bisect_right(line_starts, offset)

    stripped = strip_comments_and_strings(text, lang="rust")
    n = len(stripped)

    # Check for root inner attribute #![cfg(...)]
    k = 0
    while k < n and stripped[k].isspace():
        k += 1
    while k + 3 <= n and stripped[k:k+3] == "#![":
        attr_start = k
        bracket_depth = 0
        j = k + 2
        while j < n:
            if stripped[j] == "[":
                bracket_depth += 1
            elif stripped[j] == "]":
                bracket_depth -= 1
                if bracket_depth == 0:
                    j += 1
                    break
            j += 1
        if bracket_depth != 0:
            break
        test_form = "#[" + text[attr_start + 3 : j]
        if is_test_attr(test_form):
            return TestScopeIndex(line_intervals=[(1, total_lines)])
        k = j
        while k < n and stripped[k].isspace():
            k += 1

    line_intervals: list[tuple[int, int]] = []
    i = 0

    while i < n:
        if stripped[i:i+2] == "#[":
            attr_start = i
            bracket_depth = 0
            j = i
            while j < n:
                if stripped[j] == "[":
                    bracket_depth += 1
                elif stripped[j] == "]":
                    bracket_depth -= 1
                    if bracket_depth == 0:
                        j += 1
                        break
                j += 1
            attr_text = text[i:j]
            if is_test_attr(attr_text):
                curr = j
                while curr < n:
                    while curr < n and stripped[curr].isspace():
                        curr += 1
                    if stripped[curr:curr+2] == "#[":
                        b_depth = 0
                        while curr < n:
                            if stripped[curr] == "[":
                                b_depth += 1
                            elif stripped[curr] == "]":
                                b_depth -= 1
                                if b_depth == 0:
                                    curr += 1
                                    break
                            curr += 1
                    else:
                        break

                p_depth = 0
                b_depth = 0
                found_block = False
                found_semi = False
                brace_depth = 0
                k = curr
                while k < n:
                    ch = stripped[k]
                    if ch == "(":
                        p_depth += 1
                    elif ch == ")":
                        p_depth = max(0, p_depth - 1)
                    elif ch == "[":
                        b_depth += 1
                    elif ch == "]":
                        b_depth = max(0, b_depth - 1)
                    elif p_depth == 0 and b_depth == 0:
                        if ch == "{":
                            found_block = True
                            brace_depth = 1
                            k += 1
                            while k < n and brace_depth > 0:
                                if stripped[k] == "{":
                                    brace_depth += 1
                                elif stripped[k] == "}":
                                    brace_depth -= 1
                                k += 1
                            m = k
                            while m < n and stripped[m].isspace():
                                m += 1
                            if m < n and stripped[m] == ";":
                                k = m + 1
                            break
                        elif ch == ";":
                            found_semi = True
                            k += 1
                            break
                    k += 1

                if (found_block and brace_depth == 0) or found_semi:
                    item_end = k

                    start_line = get_line(attr_start)
                    end_line = get_line(item_end - 1)

                    # line_starts[0] == 0 <= attr_start, so start_line >= 1 — ubs:ignore[py.collections.index-arithmetic]
                    line_start_char = line_starts[start_line - 1]
                    line_end_char = line_starts[end_line] if end_line < len(line_starts) else len(text)

                    prefix = stripped[line_start_char : attr_start]
                    suffix = stripped[item_end : line_end_char]

                    safe_start = start_line + 1 if prefix.strip() else start_line
                    safe_end = end_line - 1 if suffix.strip() else end_line
                    if safe_start <= safe_end:
                        line_intervals.append((safe_start, safe_end))

                    i = item_end
                    continue
                else:
                    i = j
                    continue
        i += 1

    merged_lines: list[tuple[int, int]] = []
    if line_intervals:
        line_intervals.sort()
        merged_lines = [line_intervals[0]]
        for s, e in line_intervals[1:]:
            last_s, last_e = merged_lines[-1]
            if s <= last_e + 1:
                merged_lines[-1] = (last_s, max(last_e, e))
            else:
                merged_lines.append((s, e))

    return TestScopeIndex(line_intervals=merged_lines)


def compute_test_intervals(text: str) -> list[tuple[int, int]]:
    """Legacy helper: return conservative line intervals for test items."""
    return build_test_scope_index(text).line_intervals


class Scan:
    def __init__(self, files: Sequence[Path], project_dir: Path, exclude_tests: bool,
                 skip: set[int], detail_limit: int, jobs: int = 1) -> None:
        self.project_dir = project_dir
        self.exclude_tests = exclude_tests
        self.skip = skip
        self.detail_limit = detail_limit
        self.all_occurrences = os.environ.get("UBS_ALL_OCCURRENCES") == "1"
        self.jobs = max(1, int(jobs))
        self.files: list[Path] = [Path(f) for f in files]
        # Authoritative-file-set membership under BOTH spellings — the legacy
        # _ubs_allowed_key_add/_ubs_file_allowed pair also matched resolved
        # paths (readlink -f), and several detector ports resolve() entries.
        self.allowed: set[str] = set()
        self.texts: dict[Path, str] = {}
        self.lines_map: dict[Path, list[str]] = {}
        self.suppressions = SourceSuppressions("rust")
        # Every analysis layer that could not complete appends here, so a scan
        # that did not finish is never reported as a finished one (#111).
        self.scan_errors: list[str] = []

        def _read_entry(p: Path) -> tuple[Path, str, list[str]]:
            try:
                t = p.read_text(encoding="utf-8", errors="ignore")
                return p, t, t.splitlines()
            except OSError:
                return p, "", []

        for path in list(self.files):
            self.allowed.add(str(path))
            try:
                self.allowed.add(str(path.resolve()))
            except OSError:
                pass

        if self.jobs > 1 and len(self.files) > 1:
            from ubs_core.shards import run_work_stealing

            entries = run_work_stealing(self.files, lambda shard: [_read_entry(p) for p in shard], num_workers=self.jobs)
            for p, t, lines in entries:
                if t:
                    self.texts[p] = t
                    self.lines_map[p] = lines
        else:
            for path in list(self.files):
                p, t, lines = _read_entry(path)
                if t:
                    self.texts[p] = t
                    self.lines_map[p] = lines

        for path, text in self.texts.items():
            self.suppressions.index(path, text)
        self.test_only: set[str] = set()
        self.integration_test_roots = {
            str(path) for path in self.files if integration_test_root_in_context(path)
        }
        self.boundary_cache: dict[str, int] = {}
        self.test_scope_cache: dict[str, TestScopeIndex] = {}
        self.counters: Counter = Counter()
        self.records: list[dict] = []
        self.checks: list[dict] = []
        self.ast_matches: dict[str, list[dict]] = {}
        self._detector_cache: dict[tuple, list[Hit]] = {}

    # ── filter_test_lines / test scope index ───────────────────────────────
    def test_scope_index(self, path_str: str) -> TestScopeIndex:
        if path_str in self.test_scope_cache:
            return self.test_scope_cache[path_str]
        path = Path(path_str)
        text = self.texts.get(path)
        if text is None:
            try:
                resolved = path.resolve()
                text = self.texts.get(resolved)
            except OSError:
                text = None
        if text is None:
            lines = self.lines_map.get(path)
            if lines is not None:
                text = "\n".join(lines)
            else:
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    text = ""
        index = build_test_scope_index(text)
        self.test_scope_cache[path_str] = index
        return index

    def test_boundary(self, path_str: str) -> int:
        """Legacy helper retained for compatibility."""
        if path_str in self.boundary_cache:
            return self.boundary_cache[path_str]
        idx = self.test_scope_index(path_str)
        boundary = idx.line_intervals[0][0] if idx.line_intervals else 0
        self.boundary_cache[path_str] = boundary
        return boundary

    def _is_test_line(self, path_str: str, line_no: int, col: int | None = None) -> bool:
        if not self.exclude_tests:
            return False
        norm = path_str.replace("\\", "/")
        parts = norm.split("/")
        for i in range(len(parts) - 1):
            if parts[i] in ("tests", "benches"):
                return True
        if path_str in self.test_only or str(Path(path_str).resolve()) in self.test_only:
            return True
        return self.test_scope_index(path_str).contains(line_no, col)

    # ── legacy count_lines stage (grep -v marker | filter_test_lines) ──────
    def stream_line_allowed(self, path_str: str, line_no: int, code: str,
                            rule_id: str | None = None, col: int | None = None) -> bool:
        if self.suppressions.is_suppressed(path_str, line_no, rule_id):
            return False
        return not self._is_test_line(path_str, line_no, col)

    # ── rg pipeline equivalent: distinct matching lines ────────────────────
    def rg_lines(self, pattern: str, ignore_case: bool = False,
                 exclude_pattern: str | None = None,
                 word_boundary: bool = False, rule_id: str | None = None) -> list[Hit]:
        regex = compile_legacy(pattern, ignore_case)
        exclude = compile_legacy(exclude_pattern) if exclude_pattern else None
        hits: list[Hit] = []
        for path, lines in self.lines_map.items():
            path_str = str(path)
            for line_no, line in enumerate(lines, start=1):
                m = regex.search(line)
                if not m:
                    continue
                col = m.start() + 1
                stream = f"{path_str}:{line_no}:{line}"
                if exclude is not None and exclude.search(stream):
                    continue
                if self.suppressions.is_suppressed(path_str, line_no, rule_id):
                    continue
                if self._is_test_line(path_str, line_no, col):
                    continue
                hits.append(Hit(path_str, line_no, col, line))
        return hits

    # legacy rust_code_match_lines (1034-1047): strip `//`-comments from the
    # code fragment, then re-match the pattern on the fragment.
    def code_match_lines(self, pattern: str, files: Iterable[Path] | None = None,
                         rule_id: str | None = None) -> list[Hit]:
        regex = compile_legacy(pattern)
        hits: list[Hit] = []
        targets = list(files) if files is not None else self.files
        for path in targets:
            lines = self.lines_map.get(path)
            if lines is None:
                continue
            path_str = str(path)
            for line_no, line in enumerate(lines, start=1):
                m = regex.search(line)
                if not m:
                    continue
                col = m.start() + 1
                if self.suppressions.is_suppressed(path_str, line_no, rule_id) or self._is_test_line(path_str, line_no, col):
                    continue
                code = line.split("//", 1)[0]
                if not regex.search(code):
                    continue
                hits.append(Hit(path_str, line_no, col, line))
        return hits

    # ── ast layer ──────────────────────────────────────────────────────────
    def load_ast_matches(self, rule_dir: Path | None, ast_files: Sequence[Path] | None = None) -> None:
        if rule_dir is None:
            return
        from ubs_core import rust_ast

        targets = ast_files if ast_files is not None else self.files
        _, matches = rust_ast.scan_all(rule_dir, targets, errors=self.scan_errors)
        allowed = self.allowed
        for rule_id, entries in matches.items():
            kept: list[dict] = []
            seen: set[tuple] = set()
            for entry in entries:
                key = (entry["path"], entry["line"], entry["col"], entry.get("text", ""))
                if key in seen:
                    continue  # exact duplicates, not distinct nested expressions
                seen.add(key)
                if entry["path"] not in allowed:
                    continue  # GH #70 authoritative-file-set enforcement
                if not self.stream_line_allowed(entry["path"], entry["line"], self._source_line(entry["path"], entry["line"]), col=entry.get("col")):
                    continue
                kept.append(entry)
            if kept:
                self.ast_matches.setdefault(rule_id, []).extend(kept)

    def _source_line(self, path_str: str, line_no: int) -> str:
        path = Path(path_str)
        lines = self.lines_map.get(path)
        if lines is None:
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                return ""
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1]
        return ""

    def ast_hits(self, slugs: Sequence[str]) -> list[Hit]:
        hits: list[Hit] = []
        for slug in slugs:
            for entry in self.ast_matches.get(f"rust.ast.{slug}", []):
                hits.append(Hit(entry["path"], entry["line"], entry["col"], entry.get("text", "")))
        return hits

    def unsuppressed_hits(self, hits: Sequence[Hit], rule_id: str) -> list[Hit]:
        """Qualify concrete sites before counting, rendering, or caching them.

        Internal AST IDs can feed several public checks. Keep their hits until
        the owning public rule is known, retaining each original source site.
        Full source intervals preserve multiline markers without treating
        an unrelated rule's annotation or a string literal as a bare marker.
        """
        return [hit for hit in hits if not self.suppressions.is_suppressed(
            hit.path, hit.line, rule_id,
        )]

    # ── detectors (heredoc ports) ──────────────────────────────────────────
    def detector_hits(self, module_name: str, *args) -> list[Hit]:
        key = (module_name,) + args
        if key in self._detector_cache:
            return self._detector_cache[key]
        import importlib

        hits: list[Hit] = []
        try:
            module = importlib.import_module(f"ubs_core.rust_detectors.{module_name}")
        except Exception as exc:
            self.scan_errors.append(f"detector {module_name} could not load: {exc}")
            sys.stderr.write(f"[ubs_core.rust_scan] detector {module_name} failed: {exc}\n")
            self._detector_cache[key] = hits
            return hits
        find = getattr(module, "find", None)
        if not callable(find):
            self.scan_errors.append(f"detector {module_name} has no callable find entrypoint")
            self._detector_cache[key] = hits
            return hits
        detector_base = Path.cwd()
        if module_name in ("hardcoded_secrets", "tls_indirect"):
            # These two legacy producers deliberately return root-relative
            # paths. Supply and retain that exact root; an existing cwd shadow
            # file must never decide which source owns their finding.
            root = Path(args[0] if args and args[0] is not None else self.project_dir).resolve()
            args = (root,)
            detector_base = root if root.is_dir() else root.parent
        try:
            for hit in find(self.files, *args):
                path_str, line_no, col, code = hit[0], hit[1], hit[2], hit[3]
                path_str = str((detector_base / Path(path_str)).resolve())
                # legacy: heredoc stdout -> count_lines (marker + test filter)
                if self.suppressions.is_suppressed(path_str, int(line_no), None) or self._is_test_line(path_str, int(line_no), int(col)):
                    continue
                hits.append(Hit(path_str, int(line_no), int(col), code))
        except Exception as exc:
            # Keep earlier findings if a generator fails, continue other
            # detectors, and mark the scan partial. main() returns 2 and never
            # caches this result as a completed scan.
            self.scan_errors.append(f"detector {module_name} did not complete: {exc}")
            sys.stderr.write(f"[ubs_core.rust_scan] detector {module_name} failed: {exc}\n")
        self._detector_cache[key] = hits
        return hits

    # ── recording ──────────────────────────────────────────────────────────
    def emit(self, rule_id: str, category: int, severity: str, count: int,
             title: str, hits: Sequence[Hit] | None = None,
             bucket_count: int | None = None, desc: str = "",
             sample_limit: int = 0, path: str = "", line: int = 1, col: int = 1,
             subheader: str = "", aggregate: bool = False) -> None:
        slug = _CATEGORY_SLUGS[category]
        if bucket_count is None:
            bucket_count = count
        self.counters[severity] += bucket_count
        samples = [f"{h.path}:{h.line}:{h.text}" for h in (hits or [])[:sample_limit or 5]]
        self.checks.append({
            "severity": severity,
            "count": bucket_count,
            "category": _CATEGORY_NAME[category],
            "title": title,
            "description": desc,
            "samples": samples,
        })
        subh = subheader or _RULE_TO_SUBHEADER.get(rule_id, "")
        if self.all_occurrences and aggregate:
            # Arithmetic correlations cannot identify the unmatched source
            # sites. Keep their full weight without presenting a convenient
            # first line as a proved occurrence, even when the weight is one.
            record = {
                "rule": rule_id,
                "category_id": f"rust.{slug}",
                "category": category,
                "title": title,
                "desc": desc,
                "subheader": subh,
                "scope": "project_aggregate",
                "path": "", "line": 0, "col": 1,
                "severity": severity,
                "message": title,
                "suppressed": False,
                "count": bucket_count,
                "sample_limit": sample_limit,
            }
            source = path or (hits[0].path if hits else "")
            if source:
                record["extras"] = {"aggregate_source": source}
            self.records.append(record)
            return
        if hits:
            for hit in hits:
                record = {
                    "rule": rule_id,
                    "category_id": f"rust.{slug}",
                    "category": category,
                    "title": title,
                    "desc": desc,
                    "subheader": subh,
                    "text": hit.text,
                    "path": hit.path,
                    "line": hit.line,
                    "col": hit.col,
                    "severity": severity,
                    "message": f"{title} — {hit.text.strip()[:240]}" if hit.text else title,
                    "suppressed": False,
                    "sample_limit": sample_limit,
                }
                # A file aggregate can use one representative location for
                # several findings. Preserve its weight for report/cache
                # consumers; ordinary concrete locations still count once.
                if len(hits) == 1 and bucket_count != 1:
                    record["count"] = bucket_count
                self.records.append(record)
        else:
            if not path and self.files:
                path = str(self.files[0])
            self.records.append({
                "rule": rule_id,
                "category_id": f"rust.{slug}",
                "category": category,
                "title": title,
                "desc": desc,
                "subheader": subh,
                "text": "",
                "path": path,
                "line": line,
                "col": col,
                "severity": severity,
                "message": title,
                "suppressed": False,
                "count": bucket_count,
                "title": title,
                "category_name": _CATEGORY_NAME[category],
                "sample_limit": sample_limit,
            })



_CATEGORY_NAME = {
    1: "Ownership & Error Handling", 2: "Unsafe & Memory Operations",
    3: "Concurrency & Async Pitfalls", 4: "Numeric & Floating-Point",
    5: "Collections & Iterators", 6: "String & Allocation Smells",
    7: "Filesystem & Process", 8: "Security Findings",
    9: "Code Quality Markers", 10: "Module & Visibility Issues",
    11: "Tests & Benches Hygiene", 12: "Lints & Style (fmt/clippy)",
    13: "Build Health (check/test)", 14: "Dependency Hygiene",
    15: "API Misuse (Common)", 16: "Domain-Specific Heuristics",
    17: "AST-Grep Rule Pack Findings", 18: "Meta Statistics & Inventory",
    19: "Resource Lifecycle Correlation", 20: "Async Locking Across Await",
    21: "Panic Surfaces & Unwinding", 22: "Suspicious Casts & Truncation",
    23: "Parsing & Validation Robustness", 24: "Perf/DoS Hotspots",
}

_RULE_TO_SUBHEADER: dict[str, str] = {
    "rust.ownership.unwrap-expect": "unwrap()/expect() usage",
    "rust.ownership.panic-macro": "panic!/unreachable!/todo!/unimplemented!",
    "rust.ownership.unreachable-macro": "panic!/unreachable!/todo!/unimplemented!",
    "rust.ownership.todo-macro": "panic!/unreachable!/todo!/unimplemented!",
    "rust.ownership.unimplemented-macro": "panic!/unreachable!/todo!/unimplemented!",
    "rust.ownership.dbg-macro": "dbg!/println!/eprintln!",
    "rust.ownership.println-macro": "dbg!/println!/eprintln!",
    "rust.ownership.eprintln-macro": "dbg!/println!/eprintln!",
    "rust.ownership.guarded-later-unwrap": "Guard clauses that still unwrap later",
    "rust.resource-lifecycle.thread_join": "Resource lifecycle correlation",
    "rust.resource-lifecycle.tokio_spawn": "Resource lifecycle correlation",
    "rust.resource-lifecycle.tcp_shutdown": "Resource lifecycle correlation",
    "rust.async-locking.std-lock-async": "std::sync lock usage inside async fn (blocking risk)",
    "rust.async-locking.std-guard-await": "Potential std::sync guard held across await (heuristic)",
    "rust.async-locking.tokio-guard-await": "Potential async lock guard held across await (tokio/async locks heuristic)",
    "rust.async.tokio-task-no-await": "Async error path coverage",
    "rust.async.spawn-handle-heuristic": "tokio::spawn usage (heuristic for detached tasks)",
}


def _sub(scan: Scan, r: Renderer, hits: Sequence[Hit], rule_id: str, category: int,
         severity: str, title: str, desc: str = "", sample_limit: int = 0,
         good: str | None = None) -> int:
    hits = scan.unsuppressed_hits(hits, rule_id)
    if hits:
        r.finding(severity, len(hits), title, desc, hits, sample_limit, rule_id=rule_id)
        scan.emit(rule_id, category, severity, len(hits), title, hits,
                  desc=desc, sample_limit=sample_limit or scan.detail_limit or 3)
        return len(hits)
    if good is not None:
        r.finding("good", 0, good)
    return 0


class Renderer:
    """Legacy print_header/print_category/print_subheader/print_finding formats."""

    def __init__(self, scan: Scan, quiet: bool = False) -> None:
        self.scan = scan
        self.quiet = quiet
        self.lines: list[str] = []
        self._emitted_headers: set[int] = set()
        self._emitted_categories: set[int] = set()

    def say(self, line: str = "") -> None:
        if not self.quiet:
            self.lines.append(line)

    def header(self, category: int) -> None:
        if category in self._emitted_headers:
            return
        self._emitted_headers.add(category)
        title = _CATEGORY_HEADERS[category]
        bar = "━" * 64
        self.say("")
        self.say(f"{CYAN}{BOLD}{bar}{RESET}")
        self.say(f"{WHITE}{BOLD}{title}{RESET}")
        self.say(f"{CYAN}{bar}{RESET}")

    def category(self, category: int) -> None:
        if category in self._emitted_categories:
            return
        self._emitted_categories.add(category)
        detects, remediation = _CATEGORY_PRINTS[category]
        self.say("")
        self.say(f"{MAGENTA}{BOLD}▓▓▓ {detects}{RESET}")
        self.say(f"{DIM}{remediation}{RESET}")

    def subheader(self, text: str) -> None:
        self.say("")
        self.say(f"{YELLOW}{BOLD}{BULLET} {text}{RESET}")

    def finding(self, severity: str, count: int, title: str, desc: str = "",
                samples: Sequence[Hit] | None = None, sample_limit: int = 0,
                *, rule_id: str = "") -> None:
        if samples and not rule_id:
            raise ValueError("source samples require their public rule ID")
        narrowing = rule_id == "rust.ownership.guarded-later-unwrap"
        if narrowing and samples:
            # Keep the structured description intact, but emit every preview
            # on its own suppressible line in both cold and cached reports.
            desc = "Examples:"
        if severity == "good":
            self.say(f"  {GREEN}{CHECK} OK{RESET} {DIM}{title}{RESET}")
            return
        if severity == "critical":
            self.say(f"  {RED}{BOLD}{FIRE} CRITICAL{RESET} {WHITE}({count} found){RESET}")
            self.say(f"    {RED}{BOLD}{title}{RESET}")
            if desc:
                self.say(f"    {DIM}{desc}{RESET}")
        elif severity == "warning":
            self.say(f"  {YELLOW}{WARN} Warning{RESET} {WHITE}({count} found){RESET}")
            self.say(f"    {YELLOW}{title}{RESET}")
            if desc:
                self.say(f"    {DIM}{desc}{RESET}")
        else:
            self.say(f"  {BLUE}{INFO} Info{RESET} {WHITE}({count} found){RESET}")
            self.say(f"    {BLUE}{title}{RESET}")
            if desc:
                self.say(f"    {DIM}{desc}{RESET}")
        for hit in (samples or [])[:sample_limit or self.scan.detail_limit]:
            self.say(f"{GRAY}      {hit.path}:{hit.line}:{hit.col} [rule:{rule_id}]{RESET}")
            self.say(f"{WHITE}      {hit.text}{RESET}")
        if narrowing and samples and count > 3:
            self.say(f"    (and {count - 3} more)")

    def text(self) -> str:
        return "\n".join(self.lines) + ("\n" if self.lines else "")


def _record_category(record: dict) -> int:
    """Category number of a record, from `category` or its category slug."""
    category = record.get("category")
    if isinstance(category, int):
        return category
    return _SLUG_TO_CATEGORY.get(record.get("category_id", "").replace("rust.", ""), 8)


def replay_findings(scan: Scan, r: Renderer, cached_records: Sequence[dict]) -> None:
    if not cached_records:
        return
    scan.records.extend(cached_records)
    for rec in cached_records:
        sev = rec.get("severity", "info")
        scan.counters[sev] += int(rec.get("count", 1) or 1)

    by_cat: dict[int, dict[tuple[str, str, str, str], list[dict]]] = {}
    for rec in cached_records:
        cat = rec.get("category")
        if cat is None:
            slug = rec.get("category_id", "").replace("rust.", "")
            cat = _SLUG_TO_CATEGORY.get(slug, 8)
        rule = rec.get("rule", "")
        sev = rec.get("severity", "info")
        title = rec.get("title")
        if not title:
            msg = rec.get("message", "Finding")
            title = msg.split(" — ", 1)[0] if " — " in msg else msg
        desc = rec.get("desc") or rec.get("description", "")
        by_cat.setdefault(cat, {}).setdefault((rule, sev, title, desc), []).append(rec)

    emitted_subheaders: set[str] = set()
    for cat in sorted(by_cat):
        if cat in scan.skip:
            continue
        if cat in _CATEGORY_HEADERS:
            r.header(cat)
        if cat in _CATEGORY_PRINTS:
            r.category(cat)
        for (rule, sev, title, desc), recs in by_cat[cat].items():
            subh = recs[0].get("subheader") or _RULE_TO_SUBHEADER.get(rule, "")
            if subh and subh not in emitted_subheaders:
                r.subheader(subh)
                emitted_subheaders.add(subh)
            total_count = sum(int(rec.get("count", 1) or 1) for rec in recs)
            hits: list[Hit] = []
            for rec in recs:
                p = rec.get("path", "")
                if p:
                    text = rec.get("text")
                    if text is None:
                        msg = rec.get("message", "")
                        text = msg.split(" — ", 1)[1] if " — " in msg else ""
                    hits.append(Hit(p, int(rec.get("line", 1) or 1), int(rec.get("col", 1) or 1), text or ""))
            sample_limit = recs[0].get("sample_limit", 0)
            if sample_limit > 0 and hits:
                r.finding(sev, total_count, title, desc, hits, sample_limit=sample_limit, rule_id=rule)
            else:
                r.finding(sev, total_count, title, desc)
            samples = [f"{h.path}:{h.line}:{h.text}" for h in hits[:5]]
            scan.checks.append({
                "severity": sev,
                "count": total_count,
                "category": _CATEGORY_NAME.get(cat, f"Category {cat}"),
                "title": title,
                "description": desc,
                "samples": samples,
            })


# ─────────────────────────────────────────────────────────────────────────────
# Analyzers (legacy invocations, in process)
# ─────────────────────────────────────────────────────────────────────────────
def run_narrowing(scan: Scan, skip_type_narrowing: bool) -> list[Hit]:
    """Analyze guard matches and fallback source from the selected file set."""
    if skip_type_narrowing:
        return []
    from ubs_core.analyzers import narrowing_rust

    guard_json, guard_incomplete = _emit_guard_matches(scan.files)
    try:
        if guard_json is not None and not guard_incomplete:
            issues = narrowing_rust.analyze_with_ast_json(scan.project_dir, guard_json)
            if not issues:
                issues = _narrowing_regex_over_list(scan)
        else:
            # A guard scan that could not finish is treated exactly like an
            # absent ast-grep: the regex walk covers the whole file list on its
            # own, so this keeps coverage complete instead of reporting a
            # narrower result as a finished one (#111).
            issues = _narrowing_regex_over_list(scan)
    finally:
        if guard_json is not None and not keep_temp_enabled():
            guard_json.unlink(missing_ok=True)
    hits: list[Hit] = []
    # Only files being analyzed now may report: a cache hit's findings come
    # back through replay_findings, and emitting them here too duplicates them
    # (GH #150). Keep this boundary even for external analyzer diagnostics.
    current: set[str] = set()
    for path in scan.files:
        current.add(str(path))
        try:
            current.add(str(path.resolve()))
        except OSError:
            pass
    for path, line, col, message in issues:
        path_str = str(path)
        if path_str not in current:
            continue
        if not scan.stream_line_allowed(path_str, line, scan._source_line(path_str, line)):
            continue
        hits.append(Hit(path_str, line, col, message))
    return hits


def _narrowing_regex_over_list(scan: Scan):
    from ubs_core.analyzers.narrowing_rust import analyze_file_regex

    issues = []
    for path in scan.files:
        try:
            issues.extend((path, line, col, msg) for line, col, msg in analyze_file_regex(path))
        except OSError:
            continue
    return issues


def _emit_guard_matches(paths: Sequence[Path]) -> tuple[Path | None, bool]:
    """Spool validated guard matches with bounded memory over selected paths.

    Returns (path, incomplete). The path is None when ast-grep is unavailable;
    ``incomplete`` is True when a spawn was attempted and did not succeed. The
    caller uses the regex analyzer in either case: a spawn that fails after the
    other one succeeded leaves a *partial* match file, which still yields some
    issues, so the caller's "empty means fall back" test would not fire and
    narrowing would silently cover less than the whole tree (#111).
    """
    import tempfile
    from ubs_core.external_tools import parse_ast_diagnostics, report_ast_stderr, run_command_stream

    ast_grep = _ast_grep_bin()
    if ast_grep is None or not paths:
        return None, False
    if keep_temp_enabled():
        with temporary_file(prefix="ubs-v2-rust-guards-", suffix=".jsonl") as scratch:
            tmp = Path(scratch.name)
    else:
        fd, tmp_path = tempfile.mkstemp(prefix="ubs-v2-rust-guards-", suffix=".jsonl")
        os.close(fd)
        tmp = Path(tmp_path)
    patterns = (
        "if let Some($BIND) = $SOURCE { $BODY }",
        "if let Ok($BIND) = $SOURCE { $BODY }",
    )
    failures: list[str] = []
    with tmp.open("w", encoding="utf-8") as fh:
        for pattern in patterns:
            for start in range(0, len(paths), 400):
                context = f"ast-grep (Rust guard {pattern})"
                with run_command_stream(
                    "ast-grep", [ast_grep, "run", "--pattern", pattern, "-l", "rust",
                                 "--json=stream", "--", *(str(p) for p in paths[start:start + 400])],
                    Path.cwd(), 300, failures,
                ) as output:
                    if output is None:
                        continue
                    report_ast_stderr(output, failures, context=context)
                    if output.returncode not in (0, 1):
                        failures.append(f"{context}: exited {output.returncode}")
                    valid = False
                    malformed_guards = 0
                    for diagnostic in parse_ast_diagnostics(
                        output.stdout, failures, context=context, run_rule_id="rust.narrowing.guard",
                    ):
                        valid = True
                        # The shared boundary validates locations; the narrowing
                        # adapter also requires the source capture and byte span.
                        # Dropping either silently can hide a later unsafe unwrap
                        # when another valid guard already produced a finding.
                        single = diagnostic.get("metaVariables", {}).get("single", {})
                        source = single.get("SOURCE") or single.get("S")
                        offsets = diagnostic["range"].get("byteOffset")
                        if (not isinstance(source, dict) or not isinstance(source.get("text"), str)
                                or not isinstance(offsets, dict)
                                or type(offsets.get("start")) is not int or offsets["start"] < 0
                                or type(offsets.get("end")) is not int or offsets["end"] < offsets["start"]):
                            malformed_guards += 1
                            continue
                        fh.write(json.dumps(diagnostic, ensure_ascii=True) + "\n")
                    if malformed_guards:
                        failures.append(f"{context}: {malformed_guards} malformed guard record(s)")
                    # Pattern mode: 0 means matches, 1 means no matches.
                    if output.returncode in (0, 1) and valid != (output.returncode == 0):
                        failures.append(f"{context}: exit {output.returncode} is inconsistent with match output")
    return tmp, bool(failures)


_AST_GREP_CACHE: str | None = None


def _probe(binary: str, flag: str) -> str:
    """Run `binary flag` with no stdin and a short timeout; '' on any failure."""
    import subprocess

    try:
        completed = subprocess.run(
            [binary, flag],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout or ""


def _ast_grep_bin() -> str | None:
    """Legacy check_ast_grep (7040-7062): ast-grep, or an ast-grep `sg`."""
    global _AST_GREP_CACHE
    # The launcher supplies the verified executable; do not replace a broken
    # explicit choice with an unrelated ambient binary or a cached probe.
    configured = os.environ.get("UBS_AST_GREP_BIN")
    if configured:
        return configured
    if _AST_GREP_CACHE is not None:
        return _AST_GREP_CACHE or None
    import shutil

    import subprocess

    if shutil.which("ast-grep"):
        _AST_GREP_CACHE = "ast-grep"
        return _AST_GREP_CACHE
    sg = shutil.which("sg")
    if sg:
        # `sg` is also the name of util-linux's setgid launcher, which reads
        # from stdin and never exits on its own. Probe it with a bounded
        # timeout and closed stdin so a wrong `sg` cannot hang the scan.
        out = _probe(sg, "--version")
        if "ast-grep" not in out.lower():
            out = _probe(sg, "--help")
        if "ast-grep" in out.lower():
            _AST_GREP_CACHE = sg
            return _AST_GREP_CACHE
    _AST_GREP_CACHE = ""
    return None


def run_ctcompare(scan: Scan) -> dict[str, list[Hit]]:
    """Retain the analyzer's secret-versus-ambiguous comparison severity."""
    from ubs_core.analyzers import ctcompare_rust
    from ubs_core.registry import RunContext

    ctx = RunContext(lang="rust", files=list(scan.files))
    hits: dict[str, list[Hit]] = {"critical": [], "warning": []}
    for finding in ctcompare_rust.run(ctx):
        path_str = str(finding.get("path", ""))
        line = int(finding.get("line", 1))
        if not scan.stream_line_allowed(path_str, line, scan._source_line(path_str, line)):
            continue
        hits[finding["severity"]].append(
            Hit(path_str, line, int(finding.get("col", 1)), scan._source_line(path_str, line)))
    return hits


# ─────────────────────────────────────────────────────────────────────────────
# Computed checks (legacy bash/python hybrids)
# ─────────────────────────────────────────────────────────────────────────────
def async_error_files(scan: Scan) -> list[tuple[str, str]]:
    """Legacy run_async_error_checks (1090-1139). Returns per-file dropped
    handle lists as (path_str, missing_csv); empty list = no spawn files."""
    spawn_files = sorted({h.path for h in scan.rg_lines(r"tokio::spawn\(")})
    results: list[tuple[str, str]] = []
    name_re = re.compile(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*tokio::spawn")
    for path in scan.files:
        if str(path) not in spawn_files:
            continue
        text = scan.texts.get(path)
        if text is None:
            continue
        missing = []
        for match in name_re.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            if not scan.stream_line_allowed(str(path), line, scan._source_line(str(path), line),
                                            "rust.async.tokio-task-no-await"):
                continue
            name = match.group(1)
            if re.search(rf"\b{name}\.await", text) or re.search(rf"\b{name}\.abort", text):
                continue
            missing.append(name)
        if missing:
            results.append((str(path), ",".join(missing)))
    return results


def resource_lifecycle(scan: Scan) -> list[dict]:
    """Legacy run_resource_lifecycle_checks (1049-1088)."""
    spec = (
        ("thread_join", "critical", "std::thread::spawn", r"\.join\(",
         "std::thread::spawn without join()",
         "Store the JoinHandle and call join() or detach intentionally"),
        ("tokio_spawn", "warning", "tokio::spawn", r"\.await",
         "tokio::spawn tasks not awaited/cancelled",
         "Await the JoinHandle result or abort/cancel the task explicitly"),
        ("tcp_shutdown", "warning", "TcpStream::connect", r"\.shutdown\(",
         "TcpStream without shutdown()",
         "Call shutdown() or drop connections explicitly when done"),
    )
    out: list[dict] = []
    for rid, severity, acquire, release, summary, remediation in spec:
        rule_id = f"rust.resource-lifecycle.{rid}"
        files = sorted({h.path for h in scan.code_match_lines(acquire, rule_id=rule_id)})
        for file_str in files:
            acquire_hits = len(scan.code_match_lines(acquire, [Path(file_str)], rule_id=rule_id))
            release_hits = len(scan.code_match_lines(release, [Path(file_str)], rule_id=rule_id))
            if acquire_hits > release_hits:
                relpath = file_str
                prefix = f"{scan.project_dir}/"
                if relpath.startswith(prefix):
                    relpath = relpath[len(prefix):]
                out.append({
                    "rid": rid, "severity": severity, "file": file_str,
                    "delta": acquire_hits - release_hits,
                    "title": f"{summary} [{relpath}]",
                    "desc": f"{remediation} (acquire={acquire_hits}, release={release_hits})",
                })
    return out


def _ladder(count: int, *tiers: tuple[int, str]) -> str | None:
    for min_count, severity in tiers:
        if count >= min_count:
            return severity
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Category flows — ubs-rust.sh 8352-9778 in legacy order
# ─────────────────────────────────────────────────────────────────────────────
def cat_1(scan: Scan, r: Renderer, narrowing: list[Hit], narrowing_skip_note: str | None) -> None:
    r.header(1); r.category(1)
    u = scan.unsuppressed_hits(scan.ast_hits(["unwrap"]), "rust.ownership.unwrap-expect")
    e = scan.unsuppressed_hits(scan.ast_hits(["expect"]), "rust.ownership.unwrap-expect")
    r.subheader("unwrap()/expect() usage")
    if u or e:
        r.finding("warning", len(u) + len(e), "Potential panics via unwrap/expect",
                  "Prefer `?` or match to propagate/handle errors", u + e, 5,
                  rule_id="rust.ownership.unwrap-expect")
        scan.emit("rust.ownership.unwrap-expect", 1, "warning", len(u) + len(e),
                  "Potential panics via unwrap/expect", u + e, sample_limit=5)
    else:
        r.finding("good", 0, "No unwrap/expect detected")
    r.subheader("panic!/unreachable!/todo!/unimplemented!")
    panics = scan.ast_hits(["panic"])
    test_panics = [hit for hit in panics if hit.path in scan.integration_test_roots
                   or scan.test_scope_index(hit.path).contains(hit.line, hit.col)]
    production_panics = [hit for hit in panics if hit not in test_panics]
    _sub(scan, r, production_panics, "rust.ownership.panic-macro", 1,
         "critical", "panic! macro(s) present", "Avoid panic! in library code", 5)
    _sub(scan, r, test_panics, "rust.ownership.panic-macro", 1,
         "warning", "panic! in provably test-only source",
         "Retained test failure path; review test intent and ensure the source is not reused in production", 5)
    if not panics:
        r.finding("good", 0, "No panic! macros")
    _sub(scan, r, scan.ast_hits(["unreachable"]), "rust.ownership.unreachable-macro", 1,
         "warning", "unreachable! may panic if reached", "Double-check logic", 3)
    _sub(scan, r, scan.ast_hits(["todo"]), "rust.ownership.todo-macro", 1,
         "warning", "todo! placeholders present", "Implement or gate with cfg(test)", 3)
    _sub(scan, r, scan.ast_hits(["unimplemented"]), "rust.ownership.unimplemented-macro", 1,
         "warning", "unimplemented! placeholders present", "Implement or remove", 3)
    r.subheader("dbg!/println!/eprintln!")
    _sub(scan, r, scan.ast_hits(["dbg"]), "rust.ownership.dbg-macro", 1,
         "info", "dbg! macros present", "", 3)
    _sub(scan, r, scan.ast_hits(["println"]), "rust.ownership.println-macro", 1,
         "info", "println! found - prefer logging", "", 3)
    _sub(scan, r, scan.ast_hits(["eprintln"]), "rust.ownership.eprintln-macro", 1,
         "info", "eprintln! found - prefer logging", "", 3)
    r.subheader("Guard clauses that still unwrap later")
    if narrowing_skip_note is not None:
        r.finding("info", 0, "Rust type narrowing heuristics skipped",
                  "Set UBS_SKIP_TYPE_NARROWING=0 or remove --skip-type-narrowing to re-enable")
        return
    narrowing = scan.unsuppressed_hits(narrowing, "rust.ownership.guarded-later-unwrap")
    if narrowing:
        previews = [f"{h.path}:{h.line}:{h.col} → {h.text}" for h in narrowing[:3]]
        desc = "Examples: " + " ".join(previews)
        if len(narrowing) > len(previews):
            desc += f" (and {len(narrowing) - len(previews)} more)"
        r.finding("warning", len(narrowing), "Guarded Option/Result later unwrap", desc,
                  narrowing, 3, rule_id="rust.ownership.guarded-later-unwrap")
        scan.emit("rust.ownership.guarded-later-unwrap", 1, "warning", len(narrowing),
                  "Guarded Option/Result later unwrap", narrowing, desc=desc,
                  subheader="Guard clauses that still unwrap later", sample_limit=3)
    else:
        r.finding("good", 0, "No guard/unwrap mismatches detected")


def cat_2(scan: Scan, r: Renderer) -> None:
    r.header(2); r.category(2)
    r.subheader("unsafe { ... } blocks")
    _sub(scan, r, scan.ast_hits(["unsafe_block"]), "rust.unsafe-memory.unsafe-blocks", 2,
         "info", "unsafe blocks present", "Ensure invariants and narrow scope", 3,
         "No unsafe blocks detected")
    r.subheader("transmute, uninitialized, zeroed, assume_init, forget")
    _sub(scan, r, scan.ast_hits(["transmute_std", "transmute_mem", "transmute_bare"]),
         "rust.unsafe-memory.transmute", 2, "critical", "mem::transmute usage", "", 3)
    _sub(scan, r, scan.ast_hits(["uninit_std", "uninit_mem"]),
         "rust.unsafe-memory.uninitialized", 2, "critical", "mem::uninitialized usage", "", 3)
    _sub(scan, r, scan.ast_hits(["zeroed_std_t", "zeroed_mem_t", "zeroed_std", "zeroed_mem", "zeroed_bare"]),
         "rust.unsafe-memory.zeroed", 2, "critical", "mem::zeroed usage", "", 3)
    _sub(scan, r, scan.ast_hits(["assume_init"]), "rust.unsafe-memory.assume-init", 2,
         "critical", "MaybeUninit::assume_init usage",
         "Only call after every byte is initialized; prefer safe constructors or write() before assume_init", 3)
    _sub(scan, r, scan.ast_hits(["forget_std", "forget_mem"]),
         "rust.unsafe-memory.forget", 2, "warning", "mem::forget leaks memory", "", 3)
    r.subheader("CStr::from_bytes_with_nul_unchecked")
    _sub(scan, r, scan.ast_hits(["cstr_std", "cstr_bare"]),
         "rust.unsafe-memory.cstr-unchecked", 2, "warning", "CStr unchecked conversion used", "", 3)
    r.subheader("get_unchecked / from_utf8_unchecked / from_raw_parts")
    _sub(scan, r, scan.ast_hits(["get_unchecked", "get_unchecked_mut"]),
         "rust.unsafe-memory.unchecked-indexing", 2, "warning", "Unchecked indexing APIs in use", "", 3)
    _sub(scan, r, scan.ast_hits(["utf8_std", "utf8_str", "utf8_string_std", "utf8_string"]),
         "rust.unsafe-memory.utf8-unchecked", 2, "warning", "UTF-8 unchecked conversion APIs", "", 3)
    _sub(scan, r, scan.ast_hits(["raw_parts_std", "raw_parts_std_mut", "raw_parts_slice", "raw_parts_slice_mut"]),
         "rust.unsafe-memory.from-raw-parts", 2, "warning", "slice::from_raw_parts(_mut) usage", "", 3)
    r.subheader("Unsafe Send/Sync impls")
    _sub(scan, r, scan.ast_hits(["unsafe_impl_send", "unsafe_impl_sync"]),
         "rust.unsafe-memory.unsafe-impl-send-sync", 2, "warning", "Unsafe Send/Sync implementations", "", 3)


def cat_3(scan: Scan, r: Renderer) -> None:
    r.header(3); r.category(3)
    r.subheader("Arc<Mutex<..>> / Rc<RefCell<..>> / RwLock")
    arc = scan.rg_lines(r"Arc<\s*Mutex<", rule_id="rust.async.arc-mutex")
    if arc:
        r.finding("info", len(arc), "Arc<Mutex<..>> detected - verify contention")
        scan.emit("rust.async.arc-mutex", 3, "info", len(arc), "Arc<Mutex<..>> detected - verify contention", arc)
    rc = scan.rg_lines(r"Rc<\s*RefCell<", rule_id="rust.async.rc-refcell")
    # Documentation and string literals describe types without instantiating
    # them. Mask whole sources so multiline comments/raw strings cannot leak
    # into this type-use check; retain original locations and finding text.
    rc_code = {
        path: strip_comments_and_strings(scan.texts[Path(path)], lang="rust").splitlines()
        for path in {hit.path for hit in rc}
    }
    rc = [hit for hit in rc if re.search(r"Rc<\s*RefCell<", rc_code[hit.path][hit.line - 1])]
    if rc:
        r.finding("warning", len(rc), "Rc<RefCell<..>> borrow panics possible")
        scan.emit("rust.async.rc-refcell", 3, "warning", len(rc), "Rc<RefCell<..>> borrow panics possible", rc)
    rw = scan.rg_lines(r"RwLock<", rule_id="rust.async.rwlock")
    if rw:
        r.finding("info", len(rw), "RwLock in use - verify read/write patterns")
        scan.emit("rust.async.rwlock", 3, "info", len(rw), "RwLock in use - verify read/write patterns", rw)
    r.subheader("Mutex::lock().unwrap()/expect()")
    mu = scan.ast_hits(["lock_unwrap", "lock_expect"]) + scan.rg_lines(r"\.lock\(\)\.(unwrap|expect)\(")
    mu = scan.unsuppressed_hits(mu, "rust.async.lock-unwrap")
    if mu:
        r.finding("warning", len(mu), "Poisoned lock handling via unwrap/expect", "", mu[:5], 5,
                  rule_id="rust.async.lock-unwrap")
        scan.emit("rust.async.lock-unwrap", 3, "warning", len(mu), "Poisoned lock handling via unwrap/expect", mu,
                  sample_limit=5)
    r.subheader("await inside loops (sequentialism)")
    al = scan.ast_hits(["await_in_for"]) + scan.rg_lines(r"for[^(]*\{[^}]*\.[0-9A-Za-z_]+\.await")
    al = scan.unsuppressed_hits(al, "rust.async.await-in-loop")
    if al:
        r.finding("info", len(al), "await inside loop; consider batched concurrency")
        scan.emit("rust.async.await-in-loop", 3, "info", len(al), "await inside loop; consider batched concurrency", al)
    r.subheader("Blocking ops inside async (thread::sleep, std::fs)")
    _sub(scan, r, scan.detector_hits("async_context", "sleep"), "rust.async.sleep-in-async", 3,
         "warning", "thread::sleep in async", "", 3)
    _sub(scan, r, scan.detector_hits("async_context", "fs"), "rust.async.fs-in-async", 3,
         "info", "Blocking std::fs in async code", "", 3)
    r.subheader("block_on within async context")
    _sub(scan, r, scan.detector_hits("async_context", "block_on"), "rust.async.block-on-in-async", 3,
         "warning", "block_on within async function", "", 3)
    r.subheader("std::thread::spawn within async")
    _sub(scan, r, scan.detector_hits("async_context", "thread_spawn"), "rust.async.thread-spawn-in-async", 3,
         "warning", "std::thread::spawn inside async fn", "", 3)
    if not scan.all_occurrences:
        emit_spawn_handle_heuristic(scan, r)
    r.subheader("Async error path coverage")
    dropped = async_error_files(scan)
    if not dropped:
        r.finding("good", 0, "No tokio::spawn usage detected")
    else:
        for path_str, missing in dropped:
            relpath = path_str
            prefix = f"{scan.project_dir}/"
            if relpath.startswith(prefix):
                relpath = relpath[len(prefix):]
            desc = f"Await or abort JoinHandles returned by tokio::spawn ({relpath})"
            hit = Hit(path_str, 1, 1, f"tokio::spawn handles dropped: {missing}")
            r.finding("warning", 1, "tokio::spawn JoinHandle dropped", desc)
            scan.emit("rust.async.tokio-task-no-await", 3, "warning", 1,
                      "tokio::spawn JoinHandle dropped", [hit], aggregate=True)


def emit_spawn_handle_heuristic(scan: Scan, r: Renderer) -> None:
    """The difference depends on the whole selection, including cache hits."""
    r.subheader("tokio::spawn usage (heuristic for detached tasks)")
    spawn = scan.rg_lines(r"tokio::spawn\(", rule_id="rust.async.spawn-handle-heuristic")
    handles = scan.rg_lines(r"JoinHandle<|\.await", rule_id="rust.async.spawn-handle-heuristic")
    if spawn and len(handles) < len(spawn):
        diff = len(spawn) - len(handles)
        desc = "Ensure detached tasks handle errors appropriately"
        r.finding("info", diff, "spawn without awaiting JoinHandle (heuristic)", desc)
        first = spawn[0]
        scan.emit("rust.async.spawn-handle-heuristic", 3, "info", diff,
                  "spawn without awaiting JoinHandle (heuristic)", bucket_count=diff,
                  desc=desc, path=first.path, line=first.line, col=first.col, aggregate=True)


def cat_4(scan: Scan, r: Renderer) -> None:
    r.header(4); r.category(4)
    r.subheader("Floating-point equality comparisons")
    fp = scan.rg_lines(r"([0-9A-Za-z_]\s*(==|!=)\s*[0-9A-Za-z_]*\.[0-9A-Za-z_]+)|((==|!=)[\s]*[0-9]+\.[0-9]+)")
    fp = scan.unsuppressed_hits(fp, "rust.numeric.float-equality")
    if fp:
        r.finding("info", len(fp), "Float equality/inequality check", "Consider epsilon comparisons", fp[:3], 3,
                  rule_id="rust.numeric.float-equality")
        scan.emit("rust.numeric.float-equality", 4, "info", len(fp),
                  "Float equality/inequality check", fp, sample_limit=3)
    else:
        r.finding("good", 0, "No direct float equality checks detected")
    r.subheader("Division/modulo by variable (verify non-zero)")
    div = scan.rg_lines(r"/[\s]*[a-zA-Z_][a-zA-Z0-9_]*", exclude_pattern=r"https?://|//|/\*", rule_id="rust.numeric.division-by-var")
    if div:
        r.finding("info", len(div), "Division by variables - guard zero divisors")
        scan.emit("rust.numeric.division-by-var", 4, "info", len(div),
                  "Division by variables - guard zero divisors", div)
    mod = scan.rg_lines(r"%[\s]*[a-zA-Z_][a-zA-Z0-9_]*", exclude_pattern=r"//|/\*", rule_id="rust.numeric.modulo-by-var")
    if mod:
        r.finding("info", len(mod), "Modulo by variables - guard zero divisors")
        scan.emit("rust.numeric.modulo-by-var", 4, "info", len(mod),
                  "Modulo by variables - guard zero divisors", mod)


def cat_5(scan: Scan, r: Renderer) -> None:
    r.header(5); r.category(5)
    r.subheader("clone() occurrences & clone() in loops")
    clone = scan.unsuppressed_hits(scan.ast_hits(["clone"]), "rust.collections.clone-any")
    if clone:
        r.finding("info", len(clone), "clone() usages - audit for necessity", "", clone[:3], 3,
                  rule_id="rust.collections.clone-any")
        scan.emit("rust.collections.clone-any", 5, "info", len(clone),
                  "clone() usages - audit for necessity", clone, sample_limit=3)
    clone_loop = scan.unsuppressed_hits(scan.detector_hits("loop_context", "clone"), "rust.collections.clone-in-loop")
    if clone_loop:
        r.finding("warning", len(clone_loop), "clone() inside loops - potential perf hit", "", clone_loop[:3], 3,
                  rule_id="rust.collections.clone-in-loop")
        scan.emit("rust.collections.clone-in-loop", 5, "warning", len(clone_loop),
                  "clone() inside loops - potential perf hit", clone_loop, sample_limit=3)
    r.subheader("collect::<Vec<_>>() then for")
    _sub(scan, r, scan.ast_hits(["collect_vec"]), "rust.collections.collect-vec", 5,
         "info", "collect::<Vec<_>>() usage - consider streaming", "", 3)
    r.subheader("nth(0) → next()")
    _sub(scan, r, scan.ast_hits(["nth0"]), "rust.collections.nth0", 5,
         "info", "nth(0) detected - prefer next()", "", 3)


def cat_6(scan: Scan, r: Renderer) -> None:
    r.header(6); r.category(6)
    r.subheader("to_owned().to_string() chain")
    _sub(scan, r, scan.ast_hits(["to_owned_to_string"]), "rust.allocation.to-owned-to-string", 6,
         "info", "to_owned().to_string() chain - simplify", "", 3)
    r.subheader("format!(\"literal\") with no placeholders")
    _sub(scan, r, scan.detector_hits("format_literal"), "rust.allocation.format-literal", 6,
         "info", "format!(literal) allocates - use .to_string()", "", 3)


def cat_7(scan: Scan, r: Renderer) -> None:
    r.header(7); r.category(7)
    r.subheader("std::fs usage (general inventory)")
    fs = scan.rg_lines(r"std::fs::", rule_id="rust.filesystem.fs-usage")
    if fs:
        r.finding("info", len(fs), "std::fs operations present - consider async equivalents where applicable")
        scan.emit("rust.filesystem.fs-usage", 7, "info", len(fs),
                  "std::fs operations present - consider async equivalents where applicable", fs)
    r.subheader("std::process::Command usage")
    cmd = scan.rg_lines(r"std::process::Command::new\(", rule_id="rust.filesystem.command-new")
    if cmd:
        r.finding("info", len(cmd), "Command::new detected - ensure args are sanitized and errors handled", "", cmd[:3], 3,
                  rule_id="rust.filesystem.command-new")
        scan.emit("rust.filesystem.command-new", 7, "info", len(cmd),
                  "Command::new detected - ensure args are sanitized and errors handled", cmd, sample_limit=3)


def cat_8(scan: Scan, r: Renderer) -> None:
    r.header(8); r.category(8)
    r.subheader("Weak hash algorithms (MD5/SHA1)")
    weak = scan.ast_hits(["md5", "sha1"]) + scan.rg_lines(
        r"SHA1_FOR_LEGACY_USE_ONLY|MessageDigest::(md5|sha1)\(")
    weak = scan.unsuppressed_hits(weak, "rust.security.weak-hash")
    if weak:
        r.finding("warning", len(weak), "Weak hash algorithm usage (MD5/SHA1)", "", weak[:5], 5,
                  rule_id="rust.security.weak-hash")
        scan.emit("rust.security.weak-hash", 8, "warning", len(weak), "Weak hash algorithm usage (MD5/SHA1)", weak,
                  sample_limit=5)
    else:
        r.finding("good", 0, "No MD5/SHA1 found")
    r.subheader("TLS verification disabled")
    tls = (scan.ast_hits(["tls_certs", "tls_hostnames"])
           + scan.rg_lines(r"danger_accept_invalid_certs\(\s*true\s*\)")
           + scan.rg_lines(r"danger_accept_invalid_hostnames\(\s*true\s*\)")
           + scan.detector_hits("tls_indirect", scan.project_dir)
           + scan.rg_lines(r"SslVerifyMode::NONE")
           + scan.rg_lines(r"TlsConnector::builder\(\)\.danger_accept_invalid_certs\(true\)"))
    tls = scan.unsuppressed_hits(tls, "rust.security.tls-verification")
    if tls:
        r.finding("critical", len(tls), "TLS certificate or hostname verification disabled")
        scan.emit("rust.security.tls-verification", 8, "critical", len(tls),
                  "TLS certificate or hostname verification disabled", tls)
    r.subheader("Security-sensitive non-crypto randomness")
    _sub(scan, r, scan.detector_hits("security_randomness"), "rust.security.non-crypto-random", 8,
         "critical", "Security token generated with non-cryptographic randomness",
         "Use OsRng/getrandom/ring::rand/openssl::rand or a framework helper backed by OS cryptographic randomness for tokens, sessions, CSRF nonces, OTPs, salts, API keys, and secrets",
         3, "No security-sensitive non-crypto randomness detected")
    r.subheader("Secret/token comparisons without timing-safe equality")
    comparisons = run_ctcompare(scan)
    critical_comparisons = _sub(scan, r, comparisons["critical"], "rust.security.constant-time-compare", 8,
         "critical", "Secret, signature, or token compared with ==/!=",
         "Use subtle::ConstantTimeEq, ring::constant_time::verify_slices_are_equal, crypto_memcmp, or a reviewed constant-time helper for bearer tokens, HMACs, CSRF values, reset secrets, API keys, and signatures",
         3)
    review_comparisons = _sub(scan, r, comparisons["warning"], "rust.security.constant-time-compare", 8,
         "warning", "Signature map value compared with ==/!=; review authentication context",
         "A bare sig/signature map key may hold authentication material or a public transaction identifier. Use constant-time comparison for authentication material; the key alone does not establish a secret.",
         3)
    if not critical_comparisons and not review_comparisons:
        r.finding("good", 0, "No secret comparisons using ==/!= detected")
    r.subheader("JWT decode, validation bypass, or missing claim binding")
    _sub(scan, r, scan.detector_hits("jwt_verification"), "rust.security.jwt-verification", 8,
         "critical", "JWT decode/validation bypass risk",
         "Use jsonwebtoken::decode with a real DecodingKey and Validation that keeps signature, expiration, issuer, and audience checks enabled and required; avoid dangerous::insecure_decode, dangerous_unsafe_decode, insecure_disable_signature_validation(), validate_exp=false, and validate_aud=false",
         3, "No JWT decode/validation bypass patterns detected")
    r.subheader("Shell command execution through -c/-lc")
    shell = (scan.ast_hits([
        "shell_std_arg_c", "shell_arg_c", "shell_std_arg_lc", "shell_arg_lc",
        "shell_std_arg_wc", "shell_arg_wc", "shell_std_arg_wcl", "shell_arg_wcl",
        "shell_std_args_c", "shell_args_c", "shell_std_args_lc", "shell_args_lc",
        "shell_std_args_wc", "shell_args_wc", "shell_std_args_wcl", "shell_args_wcl",
        "shell_std_argsref_c", "shell_argsref_c", "shell_std_argsref_lc", "shell_argsref_lc",
        "shell_std_argsref_wc", "shell_argsref_wc", "shell_std_argsref_wcl", "shell_argsref_wcl",
    ]) or scan.rg_lines(r"(std::process::)?Command::new\([^)]*\)[^;]*\.(arg|args)\([^;]*(\"(-c|-lc|/C|/c)\")"))
    shell = scan.unsuppressed_hits(shell, "rust.security.shell-command")
    if shell:
        r.finding("critical", len(shell), "Shell command execution via -c/-lc",
                  "Avoid shell interpreters; pass argv directly or strictly validate/allowlist input", shell[:5], 5,
                  rule_id="rust.security.shell-command")
        scan.emit("rust.security.shell-command", 8, "critical", len(shell),
                  "Shell command execution via -c/-lc", shell, sample_limit=5)
    else:
        r.finding("good", 0, "No shell -c/-lc Command usage detected")
    r.subheader("Command::new executable from untrusted-looking value")
    _sub(scan, r, scan.detector_hits("command_executable"), "rust.security.command-executable", 8,
         "critical", "Command executable from untrusted-looking value",
         "Use a fixed executable allowlist; pass user data only as argv after validation", 3)
    r.subheader("Path join/push with untrusted-looking segment")
    _sub(scan, r, scan.detector_hits("path_traversal"), "rust.security.path-traversal", 8,
         "warning", "Path join/push with untrusted-looking segment",
         "Reject absolute paths and '..' components; canonicalize and verify the result stays under the intended root", 3)
    r.subheader("Archive entry paths joined into extraction destination")
    _sub(scan, r, scan.detector_hits("archive_entry_path"), "rust.security.archive-entry-path", 8,
         "warning", "Archive entry path traversal risk",
         "Use zip::read::ZipFile::enclosed_name(), tar::Entry::unpack_in(), or canonicalize and verify destination containment before writing", 3)
    r.subheader("Predictable temp-file writes")
    _sub(scan, r, scan.detector_hits("temp_file_race"), "rust.security.temp-file-race", 8,
         "warning", "Predictable temp-file write race",
         "Use tempfile::NamedTempFile/tempfile::Builder or OpenOptions::create_new(true) with unpredictable names", 3)
    r.subheader("Request-derived open redirects")
    _sub(scan, r, scan.detector_hits("open_redirect"), "rust.security.open-redirect", 8,
         "critical", "Unvalidated redirect from request data",
         "Validate redirect targets with same-origin relative paths or explicit scheme and host allow-lists before redirects or Location headers",
         3, "No request-derived open redirect sinks detected")
    r.subheader("Host header used for absolute URL construction")
    _sub(scan, r, scan.detector_hits("host_header_url"), "rust.security.host-header-url", 8,
         "critical", "Request Host header used to build absolute URL",
         "Use a configured canonical origin or validate Host/X-Forwarded-Host against an explicit allow-list before generating links",
         3, "No Host-header-derived absolute URL construction detected")
    r.subheader("Request-derived response headers")
    _sub(scan, r, scan.detector_hits("response_header"), "rust.security.response-header", 8,
         "critical", "Request-controlled value reaches HTTP response header",
         "Reject or strip CR/LF, use HeaderValue::from_str, percent-encode filename fragments, or route through a header-safe helper before writing response headers",
         3, "No request-derived response header values detected")
    r.subheader("Request-derived outbound HTTP URLs")
    _sub(scan, r, scan.detector_hits("request_url"), "rust.security.request-url", 8,
         "critical", "Request-derived URL reaches outbound HTTP client",
         "Validate outbound URLs with explicit scheme and host allow-lists before sending client requests",
         3, "No request-derived outbound HTTP URL sinks detected")
    r.subheader("Request-derived SQL construction")
    _sub(scan, r, scan.detector_hits("sql_injection"), "rust.security.sql-injection", 8,
         "critical", "Interpolated SQL reaches execution sink",
         "Use sqlx query macros, .bind(), rusqlite params!, diesel DSL/bind(), or other parameterized placeholders instead of format!/concat SQL",
         3, "No request-derived SQL construction sinks detected")
    r.subheader("Request-controlled regex patterns")
    _sub(scan, r, scan.detector_hits("request_regex"), "rust.security.request-regex", 8,
         "warning", "Request-controlled regex pattern reaches regex engine",
         "Escape pattern fragments with regex::escape or validate against an allow-list before Regex::new/RegexSet::new",
         3, "No request-controlled regex compilation detected")
    r.subheader("Unbounded request body reads")
    _sub(scan, r, scan.detector_hits("unbounded_request_body"), "rust.security.request-body-limit", 8,
         "warning", "Request body read without explicit byte limit",
         "Use DefaultBodyLimit::max, RequestBodyLimitLayer, http_body_util::Limited, or axum::body::to_bytes(body, limit) before buffering request bodies",
         3, "No unbounded request body reads detected")
    r.subheader("CORS credential policy")
    _sub(scan, r, scan.detector_hits("cors_credential"), "rust.security.cors-credentials", 8,
         "critical", "Credentialed wildcard/reflected CORS",
         "Use an explicit trusted origin allow-list and emit Vary: Origin when Access-Control-Allow-Credentials is true",
         3, "No unsafe CORS credential policy detected")
    r.subheader("Plain http:// URLs")
    http = scan.ast_hits(["http_url"]) + scan.rg_lines(r"http://[A-Za-z0-9]")
    http = scan.unsuppressed_hits(http, "rust.security.http-url")
    if http:
        r.finding("info", len(http), "Plain HTTP URL(s) detected")
        scan.emit("rust.security.http-url", 8, "info", len(http), "Plain HTTP URL(s) detected", http)
    r.subheader("Hardcoded secrets/credentials")
    secrets = scan.detector_hits("hardcoded_secrets", scan.project_dir)
    secrets = scan.unsuppressed_hits(secrets, "rust.security.hardcoded-secrets")
    if secrets:
        r.finding("critical", len(secrets), "Possible hardcoded secrets",
                  "Use secret managers or required environment variables; do not keep literal fallbacks for secret env vars", secrets[:3], 3,
                  rule_id="rust.security.hardcoded-secrets")
        scan.emit("rust.security.hardcoded-secrets", 8, "critical", len(secrets),
                  "Possible hardcoded secrets", secrets,
                  desc="Use secret managers or required environment variables; do not keep literal fallbacks for secret env vars",
                  sample_limit=3)
    else:
        r.finding("good", 0, "No hardcoded secrets detected")


# Findings that describe the whole selection rather than one file: never
# cached per file, never replayed (GH #150).
_SELECTION_WIDE_RULES = frozenset({"rust.code-quality.tech-debt"})
_OCCURRENCE_SELECTION_RULES = frozenset({
    "rust.async.spawn-handle-heuristic", "rust.tests.test-todo",
})


def cat_9(scan: Scan, r: Renderer) -> None:
    r.header(9); r.category(9)
    todo = scan.rg_lines("TODO", ignore_case=True, rule_id="rust.code-quality.tech-debt")
    fixme = scan.rg_lines("FIXME", ignore_case=True, rule_id="rust.code-quality.tech-debt")
    hack = scan.rg_lines("HACK", ignore_case=True, rule_id="rust.code-quality.tech-debt")
    note = scan.rg_lines("NOTE", ignore_case=True, rule_id="rust.code-quality.tech-debt")
    total = len(todo) + len(fixme) + len(hack)
    breakdown = (f"TODO:{len(todo)}, FIXME:{len(fixme)}, HACK:{len(hack)}, NOTE:{len(note)}")
    markers = todo + fixme + hack
    # One record stands for the whole selection; anchor it at the first
    # marker by path so the location does not follow file-list order.
    first = min(markers, key=lambda h: (h.path, h.line, h.col)) if markers else None
    p = first.path if first else (str(scan.files[0]) if scan.files else "")
    l = first.line if first else 1
    c = first.col if first else 1
    if total > 20:
        r.finding("warning", total, "Significant technical debt", breakdown)
        scan.emit("rust.code-quality.tech-debt", 9, "warning", total, "Significant technical debt",
                  hits=markers if scan.all_occurrences else None,
                  bucket_count=total, desc=breakdown, path=p, line=l, col=c)
    elif total > 0:
        r.finding("info", total, "Technical debt markers present", breakdown)
        scan.emit("rust.code-quality.tech-debt", 9, "info", total, "Technical debt markers present",
                  hits=markers if scan.all_occurrences else None,
                  bucket_count=total, desc=breakdown, path=p, line=l, col=c)
    else:
        r.finding("good", 0, "No TODO/FIXME/HACK markers found")


def cat_10(scan: Scan, r: Renderer) -> None:
    r.header(10); r.category(10)
    r.subheader("Wildcard imports (use crate::* or ::*)")
    globs = scan.rg_lines(r"use\s+[a-zA-Z0-9_:]+::\*\s*;", rule_id="rust.modules.wildcard-imports")
    if globs:
        r.finding("info", len(globs), "Wildcard imports found; prefer explicit names", "", globs[:3], 3,
                  rule_id="rust.modules.wildcard-imports")
        scan.emit("rust.modules.wildcard-imports", 10, "info", len(globs),
                  "Wildcard imports found; prefer explicit names", globs, sample_limit=3)
    else:
        r.finding("good", 0, "No wildcard imports detected")
    r.subheader("pub use re-exports (inventory)")
    pub_use = scan.rg_lines(r"pub\s+use\s+", rule_id="rust.modules.pub-use")
    if pub_use:
        r.finding("info", len(pub_use), "pub use re-exports present - verify API surface")
        scan.emit("rust.modules.pub-use", 10, "info", len(pub_use),
                  "pub use re-exports present - verify API surface", pub_use)


def cat_11(scan: Scan, r: Renderer) -> None:
    r.header(11); r.category(11)
    r.subheader("#[ignore] tests")
    ignored = scan.rg_lines(r"#\[ignore\]", rule_id="rust.tests.ignored-tests")
    if ignored:
        r.finding("info", len(ignored), "#[ignore] tests present - verify intent")
        scan.emit("rust.tests.ignored-tests", 11, "info", len(ignored),
                  "#[ignore] tests present - verify intent", ignored)
    if not scan.all_occurrences:
        emit_test_todo(scan, r)


def emit_test_todo(scan: Scan, r: Renderer) -> None:
    """Retain every counted stream entry, including overlapping windows."""
    r.subheader("todo!/unimplemented! in tests")
    todo_hits: list[Hit] | None = [] if scan.all_occurrences else None
    count, p, l = _test_todo_count(scan, todo_hits)
    if count > 0:
        r.finding("info", count, "todo!/unimplemented! seen near #[test]")
        scan.emit("rust.tests.test-todo", 11, "info", count,
                  "todo!/unimplemented! seen near #[test]", bucket_count=count,
                  hits=todo_hits, path=p, line=l)


def _test_todo_count(scan: Scan, hits: list[Hit] | None = None) -> tuple[int, str, int]:
    """Legacy 9259: rg '#\\[test\\]' stream -> grep -A5 -E 'todo!|unimplemented!'
    over the rg OUTPUT lines (i.e. the next 5 '#[test]' stream lines), and
    overlapping blocks count a line twice — reproduce that faithfully."""
    pattern = re.compile(_alnum_class(r"todo!|unimplemented!"))
    stream: list[tuple[str, int, str]] = []
    for path, lines in scan.lines_map.items():
        path_str = str(path)
        for line_no, line in enumerate(lines, start=1):
            if "#[test]" in line:
                stream.append((path_str, line_no, line))
    total = 0
    first_path = str(scan.files[0]) if scan.files else ""
    first_line = 1
    found_first = False
    for idx in range(len(stream)):
        for path_str, line_no, line in stream[idx: idx + 6]:
            match = pattern.search(line)
            if match:
                if scan.stream_line_allowed(path_str, line_no, line, "rust.tests.test-todo"):
                    if not found_first:
                        first_path = path_str
                        first_line = line_no
                        found_first = True
                    total += 1
                    if hits is not None:
                        hits.append(Hit(path_str, line_no, match.start() + 1, line))
    return total, first_path, first_line


def cat_15(scan: Scan, r: Renderer) -> None:
    r.header(15); r.category(15)
    r.subheader("std::collections::hash_map::DefaultHasher")
    hasher = scan.rg_lines(r"DefaultHasher", rule_id="rust.api-misuse.default-hasher")
    if hasher:
        r.finding("info", len(hasher), "DefaultHasher detected - not for cryptographic or stable hashing")
        scan.emit("rust.api-misuse.default-hasher", 15, "info", len(hasher),
                  "DefaultHasher detected - not for cryptographic or stable hashing", hasher)
    r.subheader("unwrap_err()/expect_err() usage inventory")
    errs = scan.rg_lines(r"unwrap_err\(") + scan.rg_lines(r"expect_err\(")
    errs = scan.unsuppressed_hits(errs, "rust.api-misuse.unwrap-err")
    if errs:
        r.finding("info", len(errs), "unwrap_err/expect_err present - ensure test-only or justified")
        scan.emit("rust.api-misuse.unwrap-err", 15, "info", len(errs),
                  "unwrap_err/expect_err present - ensure test-only or justified", errs)
    r.subheader("Option::unwrap_or_default inventory")
    uod = scan.rg_lines(r"\.unwrap_or_default\(", rule_id="rust.api-misuse.unwrap-or-default")
    if uod:
        r.finding("info", len(uod), "unwrap_or_default present - validate default semantics")
        scan.emit("rust.api-misuse.unwrap-or-default", 15, "info", len(uod),
                  "unwrap_or_default present - validate default semantics", uod)


def cat_16(scan: Scan, r: Renderer) -> None:
    r.header(16); r.category(16)
    r.subheader("reqwest::ClientBuilder inventory")
    builder = scan.rg_lines(r"reqwest::ClientBuilder::new\(", rule_id="rust.domain.reqwest-builder")
    if builder:
        r.finding("info", len(builder), "reqwest ClientBuilder usage - review TLS, timeouts, redirects")
        scan.emit("rust.domain.reqwest-builder", 16, "info", len(builder),
                  "reqwest ClientBuilder usage - review TLS, timeouts, redirects", builder)
    r.subheader("serde_json::from_str without error context (heuristic)")
    from_str = scan.rg_lines(r"serde_json::from_str::<", rule_id="rust.domain.from-str")
    if from_str:
        r.finding("info", len(from_str), "serde_json::from_str uses - ensure error context and validation")
        scan.emit("rust.domain.from-str", 16, "info", len(from_str),
                  "serde_json::from_str uses - ensure error context and validation", from_str)
    r.subheader("SQL string concatenation (heuristic)")
    concat = scan.rg_lines(r"(SELECT|INSERT|UPDATE|DELETE)[^;]*\+[\s]*[_a-zA-Z0-9\"]")
    concat = scan.unsuppressed_hits(concat, "rust.domain.sql-concat")
    if concat:
        r.finding("warning", len(concat), "Possible SQL construction via concatenation - prefer parameters")
        scan.emit("rust.domain.sql-concat", 16, "warning", len(concat),
                  "Possible SQL construction via concatenation - prefer parameters", concat)


def cat_19(scan: Scan, r: Renderer) -> None:
    r.header(19); r.category(19)
    entries = resource_lifecycle(scan)
    r.subheader("Resource lifecycle correlation")
    if entries:
        for entry in entries:
            r.finding(entry["severity"], entry["delta"], entry["title"], entry["desc"])
            file_path = entry.get("file", "")
            hit = Hit(file_path, 1, 1, entry["title"]) if file_path else None
            scan.emit(
                f"rust.resource-lifecycle.{entry['rid']}",
                19,
                entry["severity"],
                entry["delta"],
                entry["title"],
                hits=[hit] if hit else None,
                bucket_count=entry["delta"],
                desc=entry["desc"],
                path=file_path,
                aggregate=True,
            )
    else:
        r.finding("good", 0, "All tracked resource acquisitions have matching cleanups")


def cat_20(scan: Scan, r: Renderer) -> None:
    r.header(20); r.category(20)
    r.subheader("std::sync lock usage inside async fn (blocking risk)")
    locks = merge_ast_and_line_hits(
        scan.ast_hits(["std_lock_async_lock", "std_lock_async_read", "std_lock_async_write"]),
        scan.rg_lines(r"async\s+fn[^{]*\{[^}]*\.(lock|read|write)\("),
    )
    locks = scan.unsuppressed_hits(locks, "rust.async-locking.std-lock-async")
    if locks:
        r.finding("warning", len(locks), "Blocking std::sync locks in async functions",
                  "Prefer tokio::sync locks or spawn_blocking; avoid blocking executor threads", locks[:3], 3,
                  rule_id="rust.async-locking.std-lock-async")
        scan.emit("rust.async-locking.std-lock-async", 20, "warning", len(locks),
                  "Blocking std::sync locks in async functions", locks, sample_limit=3)
    else:
        r.finding("good", 0, "No obvious std::sync lock usage inside async fns")
    r.subheader("Potential std::sync guard held across await (heuristic)")
    std_guard = scan.ast_hits(["std_guard_await_unwrap", "std_guard_await_expect"])
    std_guard = scan.unsuppressed_hits(std_guard, "rust.async-locking.std-guard-await")
    if std_guard:
        r.finding("warning", len(std_guard), "Potential lock guard across await (std::sync)",
                  "Drop the guard before awaiting (scoped blocks or drop(guard))")
        scan.emit("rust.async-locking.std-guard-await", 20, "warning", len(std_guard),
                  "Potential lock guard across await (std::sync)", std_guard)
    r.subheader("Potential async lock guard held across await (tokio/async locks heuristic)")
    tokio_guard = merge_ast_and_line_hits(
        scan.ast_hits(["tokio_guard_lock", "tokio_guard_read", "tokio_guard_write"]),
        scan.rg_lines(r"let\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*[^;]*\.(lock|read|write)\(\)\.await"),
    )
    tokio_guard = scan.unsuppressed_hits(tokio_guard, "rust.async-locking.tokio-guard-await")
    if tokio_guard:
        r.finding("warning", len(tokio_guard), "Potential async lock guard across await",
                  "Reduce critical section; prefer copying needed data out; explicit drop() before await")
        scan.emit("rust.async-locking.tokio-guard-await", 20, "warning", len(tokio_guard),
                  "Potential async lock guard across await", tokio_guard)


def cat_21(scan: Scan, r: Renderer) -> None:
    r.header(21); r.category(21)
    r.subheader("assert!/assert_eq!/assert_ne! inventory")
    asserts = merge_ast_and_line_hits(
        scan.ast_hits(["assert", "assert_eq", "assert_ne"]),
        scan.rg_lines(r"\bassert(_eq|_ne)?!\("),
    )
    asserts = scan.unsuppressed_hits(asserts, "rust.panic.assert-macros")
    if asserts:
        r.finding("warning", len(asserts), "assert! macros present (panic surface)",
                  "If these are runtime invariants, consider explicit error handling; ensure not reachable by untrusted input", asserts[:3], 3,
                  rule_id="rust.panic.assert-macros")
        scan.emit("rust.panic.assert-macros", 21, "warning", len(asserts),
                  "assert! macros present (panic surface)", asserts, sample_limit=3)
    else:
        r.finding("good", 0, "No assert! macros detected")
    r.subheader("unreachable_unchecked / unwrap_unchecked")
    _sub(scan, r, scan.ast_hits(["unreachable_unchecked_std", "unreachable_unchecked_core", "unwrap_unchecked"]),
         "rust.panic.unchecked-ub", 21, "critical", "Unchecked UB-adjacent APIs used",
         "unreachable_unchecked is UB if reached; unwrap_unchecked requires strict invariants", 3)
    r.subheader("direct indexing / slicing panic surfaces")
    _sub(scan, r, scan.ast_hits(["direct_index"]), "rust.panic.direct-indexing", 21,
         "warning", "Direct indexing/slicing may panic",
         "Use get()/get_mut(), checked ranges, or prior bounds checks when indexes can come from input", 3)
    r.subheader("panic!/unwrap/expect inside Drop")
    _sub(scan, r, scan.detector_hits("drop_panic"), "rust.panic.drop", 21,
         "warning", "Potential panics inside Drop implementations",
         "Panics during Drop + unwinding can abort; avoid unwrap/expect/panic in destructors", 3)


def cat_22(scan: Scan, r: Renderer) -> None:
    r.header(22); r.category(22)
    r.subheader("`as` cast inventory")
    casts = scan.ast_hits([
        "as_u8", "as_u16", "as_u32", "as_u64", "as_usize", "as_i8", "as_i16",
        "as_i32", "as_i64", "as_isize", "as_f32", "as_f64"])
    casts = scan.unsuppressed_hits(casts, "rust.casts.as-casts")
    if casts:
        r.finding("info", len(casts), "`as` casts present (possible truncation/sign bugs)",
                  "Prefer TryFrom/TryInto for correctness or document invariants", casts[:3], 3,
                  rule_id="rust.casts.as-casts")
        scan.emit("rust.casts.as-casts", 22, "info", len(casts),
                  "`as` casts present (possible truncation/sign bugs)", casts, sample_limit=3)
    else:
        r.finding("good", 0, "No obvious `as` casts detected")
    r.subheader("len()/count() narrowed via `as`")
    _sub(scan, r, scan.ast_hits([
        "len_as_u8", "len_as_u16", "len_as_u32", "len_as_i8", "len_as_i16", "len_as_i32",
        "count_as_u8", "count_as_u16", "count_as_u32", "count_as_i8", "count_as_i16", "count_as_i32"]),
        "rust.casts.len-count-narrow", 22, "warning", "Length/count narrowed with `as` cast",
        "Use TryFrom/TryInto or explicit checked bounds before storing sizes in narrow integer fields", 3)
    r.subheader("try_into().unwrap()/expect() (panic on conversion failure)")
    _sub(scan, r, scan.ast_hits(["try_into_unwrap", "try_into_expect"]),
         "rust.casts.try-into-unwrap", 22, "warning", "try_into().unwrap()/expect() present",
         "Handle conversion errors explicitly; panics can be input-dependent", 3)


def cat_23(scan: Scan, r: Renderer) -> None:
    r.header(23); r.category(23)
    r.subheader("parse::<T>().unwrap()/expect()")
    _sub(scan, r, scan.ast_hits(["parse_tf_unwrap", "parse_tf_expect", "parse_unwrap", "parse_expect"]),
         "rust.parsing.parse-unwrap", 23, "warning", "parse::<T>().unwrap()/expect() present",
         "Validate input or propagate errors with context", 3)
    r.subheader("serde/toml deserialization unwrap()/expect()")
    _sub(scan, r, scan.ast_hits([
        "serde_json_from_str_unwrap", "serde_json_from_str_expect",
        "serde_json_from_slice_unwrap", "serde_json_from_slice_expect",
        "serde_json_from_value_unwrap", "serde_json_from_value_expect",
        "serde_yaml_from_str_unwrap", "serde_yaml_from_str_expect",
        "toml_from_str_unwrap", "toml_from_str_expect"]),
        "rust.parsing.serde-unwrap", 23, "warning", "serde/toml deserialization unwrap/expect",
        "Add context, validation, and schema checks; avoid panics on malformed data", 3)
    r.subheader("env::var(...).unwrap()/expect()")
    _sub(scan, r, scan.ast_hits([
        "env_std_var_unwrap", "env_std_var_expect", "env_var_unwrap", "env_var_expect",
        "env_std_var_os_unwrap", "env_std_var_os_expect", "env_var_os_unwrap", "env_var_os_expect"]),
        "rust.parsing.env-var-unwrap", 23, "warning", "env::var(...).unwrap()/expect()",
        "Handle missing/invalid env vars with defaults or clear error propagation", 3)


def cat_24(scan: Scan, r: Renderer) -> None:
    r.header(24); r.category(24)
    r.subheader("Regex::new occurrences and in-loop compilation")
    regex_in_loop = scan.detector_hits("loop_context", "regex_new")
    regex_new = scan.ast_hits(["regex_new_full", "regex_new_bare"])
    regex_in_loop = scan.unsuppressed_hits(regex_in_loop, "rust.perf.regex-in-loop")
    regex_new = scan.unsuppressed_hits(regex_new, "rust.perf.regex-new")
    if regex_in_loop:
        r.finding("warning", len(regex_in_loop), "Regex::new compiled inside loop",
                  "Precompile regex once (lazy_static/once_cell) to avoid repeated compilation", regex_in_loop[:3], 3,
                  rule_id="rust.perf.regex-in-loop")
        scan.emit("rust.perf.regex-in-loop", 24, "warning", len(regex_in_loop),
                  "Regex::new compiled inside loop", regex_in_loop, sample_limit=3)
    elif regex_new:
        r.finding("info", len(regex_new), "Regex::new present",
                  "Ensure regex is not compiled per request or per iteration", regex_new[:3], 3,
                  rule_id="rust.perf.regex-new")
        scan.emit("rust.perf.regex-new", 24, "info", len(regex_new), "Regex::new present", regex_new,
                  sample_limit=3)
    else:
        r.finding("good", 0, "No regex::Regex::new detected")
    r.subheader("chars().nth(n)/nth_back(n) (O(n))")
    _sub(scan, r, scan.ast_hits(["chars_nth", "chars_nth_back"]), "rust.perf.chars-nth", 24,
         "info", "chars().nth(n)/nth_back(n) used",
         "O(n) indexing; prefer byte indexing where valid or iterators with caching", 3)
    r.subheader("format!/to_string/allocations inside loops (heuristic)")
    _sub(scan, r, scan.detector_hits("loop_context", "string_alloc"), "rust.perf.string-alloc-in-loop", 24,
         "warning", "String allocation inside loop",
         "Consider preallocating buffers, using write!, or restructuring to reduce allocations", 3)


_CAT_FUNCTIONS = {
    1: cat_1, 2: cat_2, 3: cat_3, 4: cat_4, 5: cat_5, 6: cat_6, 7: cat_7,
    8: cat_8, 9: cat_9, 10: cat_10, 11: cat_11, 15: cat_15, 16: cat_16,
    19: cat_19, 20: cat_20, 21: cat_21, 22: cat_22, 23: cat_23, 24: cat_24,
}


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────
def _read_files_list(path: str) -> list[Path]:
    raw = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    entries = [e.decode("utf-8", "replace") for e in raw.split(b"\0") if e.strip()]
    if not entries:  # newline-separated fallback
        entries = [e for e in raw.decode("utf-8", "replace").splitlines() if e.strip()]
    return [Path(e) for e in entries]


def _apply_exclude_tests(scan: Scan) -> None:
    """Legacy build_scan_file_list 762-798: drop tests//benches/ files and the
    #[cfg(test)]-only modules from the scan set; keep the dropped set for the
    match-stream boundary filter."""
    from ubs_core.analyzers.cfg_test_only_rust import compute_test_only

    kept: list[Path] = []
    for path in scan.files:
        norm = str(path).replace("\\", "/")
        parts = norm.split("/")
        if any(part in ("tests", "benches") for part in parts[:-1]):
            continue
        kept.append(path)
    try:
        test_only = compute_test_only([str(p) for p in kept])
    except Exception as exc:
        sys.stderr.write(f"[ubs_core.rust_scan] cfg_test_only prefilter failed: {exc}\n")
        test_only = []
    if test_only:
        drop = set(test_only)
        scan.test_only.update(drop)
        kept = [p for p in kept if str(p) not in drop]
    scan.files = kept


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ubs_core.rust_scan")
    parser.add_argument("--files-from", required=True, help="NUL-separated file list ('-' = stdin)")
    parser.add_argument("--sink", required=True, help="NDJSON findings sink path")
    parser.add_argument("--completion-out", help="Bounded completion receipt, written only after all outputs finish")
    parser.add_argument("--project-dir", default=".")
    parser.add_argument("--skip", default="", help="comma-separated category numbers to skip")
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument("--ast-rule-dir", default="", help="consolidated ast-grep rule dir")
    parser.add_argument("--custom-rules", default="", help="project --rules policy directory, scanned as its own layer")
    parser.add_argument("--text-out", default="", help="render the legacy text report here")
    parser.add_argument("--checks-out", default="",
                        help="legacy findings[] aggregation (severity/count/category/title/description/samples)")
    parser.add_argument("--json-out", default="", help="write the run_lang summary object here")
    parser.add_argument("--project", default="", help="display project dir")
    parser.add_argument("--version", default="2.0.1")
    parser.add_argument("--exclude-tests", action="store_true")
    parser.add_argument("--skip-type-narrowing", action="store_true")
    parser.add_argument("--detail-limit", type=int, default=3)
    parser.add_argument("--files-count", type=int, default=-1,
                        help="authoritative Files-scanned count (base list, pre --exclude-tests)")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--jobs", type=int, default=1, help="parallel worker count for work-stealing file shards")
    args = parser.parse_args(argv)

    files = _read_files_list(args.files_from)
    project_dir = Path(args.project_dir)
    skip = {int(p) for p in args.skip.split(",") if p.strip().isdigit()}
    scan = Scan(files, project_dir, args.exclude_tests, skip, args.detail_limit, jobs=args.jobs)
    selection_wide_rules = (_SELECTION_WIDE_RULES | _OCCURRENCE_SELECTION_RULES
                            if scan.all_occurrences else _SELECTION_WIDE_RULES)
    if args.exclude_tests:
        _apply_exclude_tests(scan)

    from ubs_core.prefilter import build_prefilter_index, run_prefilter

    from ubs_core.cache import ScanCache, hash_rules_dir

    original_files = list(scan.files)
    selected_ast = "ast-grep" if args.ast_rule_dir or args.custom_rules else _ast_grep_bin()
    cache = ScanCache(
        lang="rust",
        project_dir=project_dir,
        skip=args.skip,
        custom_rules=args.ast_rule_dir,
        execution_tools={"UBS_AST_GREP_BIN": selected_ast} if selected_ast else None,
        # A manifest-only change can turn an integration root into production.
        # Never replay a cached warning after its qualifying context disappears.
        extra=(f"exclude_tests={args.exclude_tests};skip_narrowing={args.skip_type_narrowing};"
               f"panic_context_v1={json.dumps(sorted(scan.integration_test_roots))};"
               f"custom_rules={hash_rules_dir(args.custom_rules) if args.custom_rules else ''}"
               + (";all_occurrences=1" if scan.all_occurrences else "")),
    )
    cached_findings, files_to_scan = cache.partition_files(original_files)

    r = Renderer(scan, quiet=args.quiet)
    # Contract-v2 text marker (#110). The meta-runner scrapes counts out of a
    # module's text output, and this line is its proof that the text came from
    # a conforming module rather than from arbitrary output that happens to
    # contain "Critical issues:". Appended directly rather than through say(),
    # because the marker is part of the contract and must survive -q — the
    # runner passes -q straight through to the modules.
    r.lines.append(f"UBS module: rust (contract v2) — {args.project or project_dir}")
    # Category 9 compares a marker total across the whole selection with a
    # threshold. It is never cached per file; when any file is replayed from
    # the cache it runs once, after replay, over every selected file (GH #150).
    full_lines_map = {f: scan.lines_map[f] for f in original_files if f in scan.lines_map}
    full_texts = {f: scan.texts[f] for f in original_files if f in scan.texts}
    defer_selection_wide = len(files_to_scan) < len(original_files) and 9 not in skip
    if files_to_scan:
        scan.files = list(files_to_scan)
        scan.lines_map = {f: scan.lines_map[f] for f in files_to_scan if f in scan.lines_map}
        scan.texts = {f: scan.texts[f] for f in files_to_scan if f in scan.texts}
        ast_rules_input: list[tuple[str, str]] = []
        if args.ast_rule_dir:
            rule_dir_path = Path(args.ast_rule_dir)
            for rf in rule_dir_path.glob("*.yml"):
                if rf.name.startswith(("sgconfig", "sgbase")):
                    continue
                try:
                    text = rf.read_text(encoding="utf-8", errors="ignore")
                    id_m = re.search(r"id:\s*(\S+)", text)
                    rid = id_m.group(1) if id_m else rf.stem
                    ast_rules_input.append((rid, text))
                except OSError:
                    pass
        from ubs_core.rust_rules import RUN_MODE_RULES
        for slug, pat in RUN_MODE_RULES.items():
            ast_rules_input.append((f"rust.ast.{slug}", f"rule:\n  pattern: {json.dumps(pat)}\n"))

        prefilter_index = build_prefilter_index(
            ast_rules=ast_rules_input,
            patterns=[],
            analyzers=[],
            lang="rust",
        )
        prefilter_res = run_prefilter(files_to_scan, prefilter_index)

        ast_files = prefilter_res.ast_files if not prefilter_res.is_bypass else files_to_scan
        scan.load_ast_matches(Path(args.ast_rule_dir) if args.ast_rule_dir else None, ast_files=ast_files)

        narrowing_skip_note = None
        if args.skip_type_narrowing:
            narrowing_skip_note = "skipped"
        narrowing_hits: list[Hit] = []
        try:
            narrowing_hits = run_narrowing(scan, args.skip_type_narrowing)
        except Exception as exc:  # legacy: helper failure -> info-0 finding
            sys.stderr.write(f"[ubs_core.rust_scan] narrowing failed: {exc}\n")
            narrowing_skip_note = None
            narrowing_failed = str(exc)
            if scan.all_occurrences and 1 not in skip and not args.skip_type_narrowing:
                # A full export cannot promise completed analysis when an
                # enabled layer failed. Preserve the legacy default while
                # preventing incomplete occurrence-mode cache entries.
                scan.scan_errors.append(f"type narrowing did not complete: {exc}")
        else:
            narrowing_failed = ""

        from ubs_core.rust_rules import AST_CHECKS

        for category in sorted(_CAT_FUNCTIONS):
            if category in skip or (category == 9 and defer_selection_wide):
                continue
            if category == 1:
                cat_1(scan, r, narrowing_hits, narrowing_skip_note)
                if narrowing_failed:
                    r.finding("info", 0, "Rust type narrowing helper failed", narrowing_failed)
            else:
                _CAT_FUNCTIONS[category](scan, r)
            for check_category, slug, severity, message, _rule in AST_CHECKS:
                if check_category == category:
                    _sub(scan, r, scan.ast_hits([slug]),
                         f"rust.{_CATEGORY_SLUGS[category]}.{slug.replace('_', '-')}",
                         category, severity, message)

        if args.custom_rules:
            # A project policy is its own layer, never filtered through the
            # built-in pack's slugs; its records render like replayed ones.
            from io import StringIO
            from ubs_core.external_tools import scan_custom_rules
            policy = StringIO()
            scan_custom_rules(args.custom_rules, files_to_scan, policy, "rust", scan.scan_errors)
            # scan_custom_rules wrote these lines with json.dumps just above.
            replay_findings(scan, r, [json.loads(line) for line in policy.getvalue().splitlines()])  # ubs:ignore[py.parsing.json-loads-no-try]

        by_file: dict[str, list[dict]] = {}
        for record in scan.records:
            if record.get("rule") in selection_wide_rules:
                continue
            source = record.get("path", "")
            if scan.all_occurrences and record.get("scope") == "project_aggregate":
                source = record.get("extras", {}).get("aggregate_source", "")
            by_file.setdefault(source, []).append(record)
        # An incomplete analysis must never become the cached answer: the next
        # run would hit the cache and report the findings this one could not
        # produce as a clean, finished scan (#111).
        if not scan.scan_errors:
            cache.store_scanned_files(files_to_scan, by_file)
    else:
        from ubs_core.prefilter import PrefilterResult
        prefilter_res = PrefilterResult(
            files_considered=0,
            files_after_prefilter=0,
            prefilter_ms=0,
            is_bypass=False,
        )

    # Replay cached findings (for both partial and full cache hits)
    cached_records = [rec for recs in cached_findings.values() for rec in recs
                      if rec.get("rule") not in selection_wide_rules]
    if cached_records:
        replay_findings(scan, r, cached_records)

    scan.files = original_files
    scan.lines_map, scan.texts = full_lines_map, full_texts
    if defer_selection_wide:
        replayed = len(scan.records)
        cat_9(scan, r)
        # A cold scan emits category 9 between 8 and 10. Put the deferred
        # records there too, so a warm scan's findings keep the cold order.
        added = scan.records[replayed:]
        if added:
            del scan.records[replayed:]
            at = next((index for index, record in enumerate(scan.records)
                       if _record_category(record) > 9), len(scan.records))
            scan.records[at:at] = added

    if scan.all_occurrences:
        # A selected file's cached records cannot prove selection-wide count
        # differences or overlapping test-marker stream windows. Recompute
        # these inexpensive checks once over the complete original selection.
        if 3 not in skip:
            emit_spawn_handle_heuristic(scan, r)
        if 11 not in skip:
            emit_test_todo(scan, r)

    prefilter_file = os.environ.get("UBS_PREFILTER_FILE")
    if prefilter_file:
        try:
            Path(prefilter_file).write_text(json.dumps(prefilter_res.to_dict()), encoding="utf-8")
        except OSError:
            pass

    # K2 sink
    with open(args.sink, "w", encoding="utf-8") as fh:
        for record in scan.records:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    cache_file = os.environ.get("UBS_CACHE_FILE") or (os.path.splitext(args.sink)[0] + ".cache")
    cache.write_stats(cache_file)

    if args.checks_out:
        Path(args.checks_out).write_text(
            json.dumps({"findings": scan.checks}, ensure_ascii=False) + "\n", encoding="utf-8")

    files_n = args.files_count if args.files_count >= 0 else len(scan.files)
    if args.text_out:
        Path(args.text_out).write_text(r.text(), encoding="utf-8")
    if args.json_out:
        profile_data = {
            "files_considered": prefilter_res.files_considered if files_to_scan else len(scan.files),
            "files_after_prefilter": prefilter_res.files_after_prefilter if files_to_scan else 0,
            "prefilter_ms": prefilter_res.prefilter_ms if files_to_scan else 0,
            "cache_hits": cache.stats["hits"],
            "cache_misses": cache.stats["misses"],
            "cache_hit_rate": cache.stats["hit_rate"],
        }
        doc = {
            "language": "rust",
            "status": "partial" if scan.scan_errors else "ok",
            "project": args.project or str(project_dir),
            "files": files_n,
            "critical": scan.counters["critical"],
            "warning": scan.counters["warning"],
            "info": scan.counters["info"],
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "format": "json",
            "version": args.version,
            "findings": scan.records,
            "extras": {"profile": profile_data},
        }
        if scan.scan_errors:
            doc["module_error"] = "ANALYZER_ERROR"
            doc["message"] = (
                "Rust analysis did not complete: " + "; ".join(scan.scan_errors[:5])
            )[:500]
        if os.environ.get("UBS_PROFILE") == "1":
            doc["profile"] = profile_data
        Path(args.json_out).write_text(json.dumps(doc, ensure_ascii=False) + "\n", encoding="utf-8")

    exit_code = 0
    if scan.counters["critical"] > 0:
        exit_code = 1
    if args.fail_on_warning and (scan.counters["critical"] + scan.counters["warning"]) > 0:
        exit_code = 1
    # Incompleteness dominates severity: a scan that could not finish must not
    # be reported as a finished scan, whatever it happened to find (#111).
    if scan.scan_errors:
        exit_code = 2
    if args.completion_out:
        # Text mode needs a completion signal without duplicating its ledger.
        receipt = {"language": "rust", "status": "partial" if scan.scan_errors else "ok",
                   "files": files_n,
                   **{severity: scan.counters[severity] for severity in ("critical", "warning", "info")}}
        if scan.scan_errors:
            receipt["message"] = ("Rust analysis did not complete: " + "; ".join(scan.scan_errors[:5]))[:500]
        Path(args.completion_out).write_text(json.dumps(receipt) + "\n", encoding="utf-8")
    for problem in scan.scan_errors:
        sys.stderr.write(f"ubs-rust: analysis incomplete: {problem}\n")
    sys.stderr.write(json.dumps({
        "counters": dict(scan.counters), "records": len(scan.records),
        "files": len(scan.files),
        "prefilter": prefilter_res.to_dict(),
        "errors": scan.scan_errors,
    }) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
