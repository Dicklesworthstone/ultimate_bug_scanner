"""ubs_core.bash_scan — contract-v2 orchestrator for the Bash / POSIX-sh module (bead 7mga.1).

Integrates:
1. Native regex & heuristic detectors for common Bash traps:
   - ((x++)) post-increment failure under set -e
   - local x=$(cmd) return code masking
   - if ! cmd; then rc=$? (always 0)
   - [ $a && $b ] compound operator syntax error
   - eval of variables
   - curl ... | bash unverified remote execution
   - mktemp -u dry-run TOCTOU race
   - cd without || exit
   - read without -r
   - LC_ALL=C assigned without export
2. ast-grep Bash rule pack (via sgconfig-bash.yml)
3. shellcheck integration (when installed on PATH, de-duplicated against native rules)

Emits standard NDJSON sink records and contract summary JSON.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

from ubs_core.registry import RunContext
from ubs_core.io import read_ndjson
from ubs_core.suppression import SourceSuppressions

_CATEGORY_SLUGS = {
    1: "syntax",
    2: "control-flow",
    3: "security",
    4: "robustness",
    5: "environment",
    6: "shellcheck",
}

_SECTION_HEADERS = {
    1: "1. BASH SYNTAX & ARITHMETIC GOTCHAS",
    2: "2. CONTROL FLOW & EXIT CODES",
    3: "3. SECURITY & DANGEROUS COMMANDS",
    4: "4. DEFENSIVE PROGRAMMING & ROBUSTNESS",
    5: "5. ENVIRONMENT & LOCALE HYGIENE",
    6: "6. SHELLCHECK ANALYSIS",
}

_SUMMARY_TITLES: dict[str, str] = {
    "bash.arithmetic.post_increment_set_e": "Post-increment ((x++)) returns 1 when x=0 (fails under set -e)",
    "bash.syntax.test_compound_operator": "Single brackets [ ... ] used with && or || compound operator",
    "bash.syntax.posix_bashism": "Bashism in script with POSIX sh shebang",
    "bash.variable.local_command_subst": "local x=$(cmd) masks command exit code",
    "bash.control_flow.negated_if_rc": "Capturing $? inside then of negated if ! cmd always yields 0",
    "bash.security.eval_variable": "Dynamic code execution via eval on variable",
    "bash.security.curl_pipe_bash": "Piping curl/wget directly to bash/sh without verification",
    "bash.security.mktemp_dry_run": "mktemp -u creates a TOCTOU race condition",
    "bash.security.rm_unset_var": "rm with potentially unset or empty variable",
    "bash.robustness.cd_without_exit": "cd without || exit / || return",
    "bash.robustness.read_without_r": "read without -r mangles backslashes",
    "bash.locale.unexported_lc_all": "LC_ALL assigned without export",
}

# Only these AST rules duplicate a specific native detector. A shared line
# number alone is not a duplicate: it can carry several independent defects,
# including project-defined policies that must never be hidden (GH #138).
_NATIVE_AST_EQUIVALENTS = {
    "bash.security.eval-variable": "bash.security.eval_variable",
    "bash.variable.local-command-subst": "bash.variable.local_command_subst",
    "bash.security.mktemp-dry-run": "bash.security.mktemp_dry_run",
}

_HEREDOC_HEADER = re.compile(r"(?<!<)<<(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\([a-zA-Z_0-9]+)|([a-zA-Z_0-9]+))")


def _unquoted_heredoc_header(line: str) -> re.Match | None:
    """Find an operator outside literal shell words, not their data.

    Command substitutions have their own quoting context even inside double
    quotes. Arithmetic shifts are not redirections. This remains a physical
    source-line check, not a replacement for the Bash parser.
    """
    quote = ""
    closer = ""
    parentheses = 0
    cases: list[str] = []
    command_start = True
    contexts: list[tuple[str, str, int, list[str], bool]] = []
    offset = 0
    while offset < len(line):
        character = line[offset]
        if character == "\\" and quote != "'":
            offset += 2
            continue
        if quote == "'":
            if character == quote:
                quote = ""
            offset += 1
            continue
        if character == "`":
            if closer == "`":
                quote, closer, parentheses, cases, command_start = contexts.pop()
            else:
                contexts.append((quote, closer, parentheses, cases, False))
                quote, closer, parentheses = "", "`", 0
                cases, command_start = [], True
            offset += 1
            continue
        if line.startswith("$(", offset):
            arithmetic = line.startswith("$((", offset)
            contexts.append((quote, closer, parentheses, cases, False))
            quote, closer, parentheses = "", "))" if arithmetic else ")", 0
            cases, command_start = [], True
            offset += 3 if arithmetic else 2
            continue
        if quote:
            if character == quote:
                quote = ""
            offset += 1
            continue
        if character in {"'", '"'}:
            quote = character
            command_start = False
            offset += 1
            continue
        if closer != "))" and line.startswith("((", offset):
            contexts.append((quote, closer, parentheses, cases, False))
            quote, closer, parentheses = "", "))", 0
            cases, command_start = [], True
            offset += 2
            continue
        if closer != "))" and (word := re.match(r"[A-Za-z_][A-Za-z_0-9]*", line[offset:])):
            token = word.group()
            if token == "case" and command_start:
                cases.append("subject")
            elif cases and token == "in" and cases[-1] == "subject":
                cases[-1] = "pattern"
            elif cases and token == "esac" and (command_start or cases[-1] == "pattern"):
                cases.pop()
            command_start = command_start and token in {"if", "then", "elif", "else", "while", "until", "do"}
            offset += len(token)
            continue
        if character == "(":
            parentheses += 1
            command_start = not cases or cases[-1] != "pattern"
        elif character == ")":
            if parentheses:
                parentheses -= 1
                if cases and cases[-1] == "pattern" and not parentheses:
                    cases[-1] = "body"
                    command_start = True
            elif cases and cases[-1] in {"subject", "pattern"}:
                # A case arm ends with ')', but the surrounding $(...) does not.
                cases[-1] = "body"
                command_start = True
            elif closer == ")" or (closer == "))" and line.startswith("))", offset)):
                offset += len(closer)
                quote, closer, parentheses, cases, command_start = contexts.pop()
                continue
        elif character in ";|&":
            if cases and (line.startswith(";;", offset) or line.startswith(";&", offset)):
                cases[-1] = "pattern"
                command_start = False
                offset += 2
                continue
            command_start = not cases or cases[-1] != "pattern"
        elif not character.isspace():
            command_start = False
        if closer != "))":
            if character == "#" and (offset == 0 or line[offset - 1].isspace()
                                      or line[offset - 1] in ";|&()"):
                break
            match = _HEREDOC_HEADER.match(line, offset)
            if match is not None:
                return match
        offset += 1
    return None


def slug_for_category(category: int) -> str:
    return _CATEGORY_SLUGS.get(category, f"cat-{category}")


def category_for_slug(slug: str) -> int | None:
    cleaned = slug.strip().lower()
    for cat, name in _CATEGORY_SLUGS.items():
        if name == cleaned:
            return cat
    return None


def parse_skip(skip_str: str | None) -> set[int]:
    if not skip_str:
        return set()
    out: set[int] = set()
    for token in skip_str.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            out.add(int(token))
            continue
        except ValueError:
            pass
        cat = category_for_slug(token)
        if cat is not None:
            out.add(cat)
    return out


@dataclass(frozen=True)
class NativeCheck:
    rule_id: str
    category: int
    severity: str
    regex: re.Pattern
    title: str
    remediation: str


_NATIVE_CHECKS: list[NativeCheck] = [
    NativeCheck(
        rule_id="bash.arithmetic.post_increment_set_e",
        category=1,
        severity="warning",
        regex=re.compile(r"\(\(\s*(?:[a-zA-Z_][a-zA-Z0-9_]*\+\+|\+\+[a-zA-Z_][a-zA-Z0-9_]*)\s*\)\)"),
        title="Post-increment ((x++)) returns 1 when x=0 (fails under set -e)",
        remediation="Use x=$((x + 1)) or ((x += 1)) || true",
    ),
    NativeCheck(
        rule_id="bash.syntax.test_compound_operator",
        category=1,
        severity="critical",
        regex=re.compile(r"(?:^|[\s;&|])\[\s+[^\]\n]*(?:&&|\|\|)[^\]\n]*\]"),
        title="Single brackets [ ... ] used with && or || compound operator",
        remediation="Use [[ ... ]] in bash, or [ a ] && [ b ] for POSIX portability",
    ),
    NativeCheck(
        rule_id="bash.variable.local_command_subst",
        category=2,
        severity="warning",
        regex=re.compile(r"^\s*(?:local|declare)\s+[a-zA-Z_][a-zA-Z0-9_]*=[\"'\$\{]*(?:\$\((?!\()[^\n]+\)|`[^\n]+`)"),
        title="local x=$(cmd) masks command exit code",
        remediation="Declare and assign separately: local x; x=$(cmd)",
    ),
    NativeCheck(
        rule_id="bash.control_flow.negated_if_rc",
        category=2,
        severity="warning",
        regex=re.compile(r"if\s+!\s+[^;]+;\s*then\s*(?:\n\s*)?(?:[a-zA-Z_][a-zA-Z0-9_]*=)?\$\?"),
        title="Capturing $? inside then of negated if ! cmd always yields 0",
        remediation="Run command without '!' and check if [[ $? -ne 0 ]], or use if cmd; then ... else rc=$?; fi",
    ),
    NativeCheck(
        rule_id="bash.security.eval_variable",
        category=3,
        severity="critical",
        regex=re.compile(r"^\s*eval\s+.*?\$(?:\{)?[a-zA-Z_]"),
        title="Dynamic code execution via eval on variable",
        remediation="Avoid eval with variable input; use bash arrays, indirect expansion ${!var}, or functions",
    ),
    NativeCheck(
        rule_id="bash.security.curl_pipe_bash",
        category=3,
        severity="critical",
        regex=re.compile(r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
        title="Piping curl/wget directly to bash/sh without verification",
        remediation="Download the script, verify cryptographic checksum/signature, then execute",
    ),
    NativeCheck(
        rule_id="bash.security.mktemp_dry_run",
        category=3,
        severity="critical",
        regex=re.compile(r"\bmktemp\b[^\n;&|]*\s(?:-u\b|--dry-run\b)"),
        title="mktemp -u creates a TOCTOU race condition",
        remediation="Create and open temporary files atomically with mktemp without -u",
    ),
    NativeCheck(
        rule_id="bash.robustness.cd_without_exit",
        category=4,
        severity="warning",
        regex=re.compile(r"^\s*cd\s+([^\n;&|]+?)\s*(?:#.*)?$"),
        title="cd without || exit / || return",
        remediation="Append '|| exit' or '|| return 1' so failures don't run commands in wrong directory",
    ),
    NativeCheck(
        rule_id="bash.robustness.read_without_r",
        category=4,
        severity="warning",
        regex=re.compile(r"^\s*(?:if\s+)?read\b(?![^#\n]*-[a-zA-Z]*r[a-zA-Z]*)[^#\n]*\b[a-zA-Z_]"),
        title="read without -r mangles backslashes",
        remediation="Use 'read -r' to prevent backslash escaping",
    ),
    NativeCheck(
        rule_id="bash.locale.unexported_lc_all",
        category=5,
        severity="warning",
        regex=re.compile(r"^\s*LC_ALL=[^\s;&|\n]+(?:\s*#.*)?$"),
        title="LC_ALL assigned without export",
        remediation="Use 'export LC_ALL=C' so child tools (sort, grep, awk) inherit locale",
    ),
]


_FUNC_START_RE = re.compile(
    r"^[ \t]*(?:function[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*(?:\(\))?|[A-Za-z_][A-Za-z0-9_]*[ \t]*\(\))[ \t]*\{"
)
_FUNC_END_RE = re.compile(r"^\}[ \t]*(?:#.*)?$")
_DECL_LINE_RE = re.compile(r"^[ \t]*(?:local|declare)[ \t]+([^#\n;]+)")
_TRAP_CAPTURE_RE = re.compile(
    r"""^[ \t]*(?:(?:local|declare)[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=["']?\$\([ \t]*trap[ \t]+-p[ \t]+([^)$`"'|;&]+)\)["']?[ \t]*(?:#.*)?$"""
)
_VAR_ASSIGN_RE = re.compile(r"(?:^|[ \t;&|])([A-Za-z_][A-Za-z0-9_]*)\+?=")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SIGNAL_TOK_RE = re.compile(r"^[A-Za-z0-9_]+$")
_EVAL_SINGLE_VAR_RE = re.compile(
    r"""(?:^|[ \t;&|]|then[ \t]+|do[ \t]+)eval[ \t]+(?:--[ \t]+)?(?:"\$(?:\{)?([A-Za-z_][A-Za-z0-9_]*)(?:\})?"|\$(?:\{)?([A-Za-z_][A-Za-z0-9_]*)(?:\})?)[ \t]*(?:#.*)?$"""
)


def _valid_trap_signal_args(raw_args: str) -> bool:
    tokens = raw_args.split()
    if tokens and tokens[0] == "--":
        tokens = tokens[1:]
    if not tokens:
        return False
    for token in tokens:
        if not _SIGNAL_TOK_RE.match(token):
            return False
    return True


def _extract_mutated_vars(line: str) -> list[str]:
    names: list[str] = []
    for match in _VAR_ASSIGN_RE.finditer(line):
        names.append(match.group(1))
    stripped = line.lstrip()
    tokens = stripped.split()
    if not tokens:
        return names
    cmd = tokens[0]
    if cmd in ("unset", "for") and len(tokens) >= 2:
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            if cmd == "for":
                if _IDENT_RE.match(tok):
                    names.append(tok)
                break
            if _IDENT_RE.match(tok):
                names.append(tok)
    elif cmd == "printf":
        for idx, tok in enumerate(tokens[:-1]):
            if tok == "-v":
                nxt = tokens[idx + 1]
                if _IDENT_RE.match(nxt):
                    names.append(nxt)
    elif cmd in ("read", "mapfile", "readarray"):
        for tok in tokens[1:]:
            if tok.startswith("-") or tok.startswith("#"):
                continue
            if _IDENT_RE.match(tok):
                names.append(tok)
    return names


def _trap_restore_eval_lines(content: str) -> set[int]:
    """Return 1-based line numbers of `eval "$var"` restoring a sole `$(trap -p <SIG>)` capture.

    Soundness constraints:
    - Only exempts an `eval` whose sole argument is a single variable expansion.
    - The variable's sole assignment/mutation in scope (and file-wide if not
      declared `local` in the enclosing function) must be `var="$(trap -p <SIG>)"`
      with literal signal name(s) and must precede the `eval` line.
    - Any reassignment, external mutation, or unproven variable keeps `eval` flagged.
    """
    if "eval" not in content or "trap" not in content:
        return set()
    lines = content.splitlines()
    scope = 0
    next_scope = 0
    local_vars: dict[int, set[str]] = {}
    scope_assigns: dict[tuple[int, str], list[tuple[int, bool]]] = {}
    file_assigns: dict[str, list[tuple[int, int, bool]]] = {}
    eval_candidates: list[tuple[int, int, str]] = []
    in_heredoc = False
    heredoc_delimiter = ""
    heredoc_strip_tabs = False

    for lineno, line in enumerate(lines, 1):
        if in_heredoc:
            check_line = line.lstrip("\t") if heredoc_strip_tabs else line
            if check_line.rstrip() == heredoc_delimiter:
                in_heredoc = False
                heredoc_delimiter = ""
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m_hd = _unquoted_heredoc_header(line)
        if m_hd:
            delim = m_hd.group(2) or m_hd.group(3) or m_hd.group(4) or m_hd.group(5)
            if delim:
                in_heredoc = True
                heredoc_delimiter = delim
                heredoc_strip_tabs = (m_hd.group(1) == "-")

        if scope == 0 and _FUNC_START_RE.match(line):
            next_scope += 1
            scope = next_scope
            local_vars.setdefault(scope, set())
            continue
        if scope != 0 and _FUNC_END_RE.match(line):
            scope = 0
            continue

        if scope != 0:
            m_decl = _DECL_LINE_RE.match(line)
            if m_decl:
                for tok in m_decl.group(1).split():
                    if tok.startswith("-"):
                        continue
                    var_name = tok.split("=", 1)[0].rstrip("+")
                    if _IDENT_RE.match(var_name):
                        local_vars.setdefault(scope, set()).add(var_name)

        m_trap = _TRAP_CAPTURE_RE.match(line)
        if m_trap and _valid_trap_signal_args(m_trap.group(2)):
            var_name = m_trap.group(1)
            scope_assigns.setdefault((scope, var_name), []).append((lineno, True))
            file_assigns.setdefault(var_name, []).append((scope, lineno, True))
        else:
            for var_name in _extract_mutated_vars(line):
                scope_assigns.setdefault((scope, var_name), []).append((lineno, False))
                file_assigns.setdefault(var_name, []).append((scope, lineno, False))

        if "eval" in line and line.count("eval") == 1:
            m_eval = _EVAL_SINGLE_VAR_RE.search(line)
            if m_eval:
                var_name = m_eval.group(1) or m_eval.group(2)
                if var_name:
                    eval_candidates.append((lineno, scope, var_name))

    exempt: set[int] = set()
    for eval_line, eval_scope, var_name in eval_candidates:
        if eval_scope != 0 and var_name in local_vars.get(eval_scope, set()):
            assigns = scope_assigns.get((eval_scope, var_name), [])
            if len(assigns) == 1 and assigns[0][1] and assigns[0][0] < eval_line:
                exempt.add(eval_line)
        else:
            all_assigns = file_assigns.get(var_name, [])
            if (
                len(all_assigns) == 1
                and all_assigns[0][2]
                and all_assigns[0][0] in (0, eval_scope)
                and all_assigns[0][1] < eval_line
            ):
                exempt.add(eval_line)
    return exempt


def scan_files_native(
    files: Sequence[Path],
    sink,
    skip: set[int],
    reported_locations: set[tuple[str, int, str]],
    prefilter: Any = None,
) -> dict[str, int]:
    counters = {"critical": 0, "warning": 0, "info": 0}
    suppressions = SourceSuppressions("bash")

    for path in files:
        active_checks = _NATIVE_CHECKS
        cand = None
        if prefilter is not None and not prefilter.is_bypass:
            cand = prefilter.candidate_rules_for(path)
            active_checks = [c for c in _NATIVE_CHECKS if c.rule_id in cand]
            check_bashism = (1 not in skip and "bash.syntax.posix_bashism" in cand)
            if not active_checks and not check_bashism:
                continue

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = content.splitlines()
        suppression = suppressions.index(path, content)
        trap_eval_lines = _trap_restore_eval_lines(content)
        file_str = str(path)

        # Check POSIX sh shebang for bashisms
        is_posix_sh = False
        if lines and lines[0].startswith("#!") and ("bin/sh" in lines[0] or "env sh" in lines[0]):
            is_posix_sh = True

        in_heredoc = False
        heredoc_delimiter = ""
        heredoc_strip_tabs = False

        for lineno, line in enumerate(lines, 1):
            if in_heredoc:
                check_line = line.lstrip("\t") if heredoc_strip_tabs else line
                if check_line.rstrip() == heredoc_delimiter:
                    in_heredoc = False
                    heredoc_delimiter = ""
                continue

            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            is_print_line = bool(re.match(r"^\s*(?:echo|printf|log|warn|warning|info|error|debug)\b", line))
            has_subshell = bool(re.search(r"\$\(|`", line))
            is_static_print = is_print_line and not has_subshell

            # Quoted shell text does not start a heredoc in this script.
            # Keep genuine unquoted redirections, including those following
            # an earlier quoted look-alike on the same output command.
            m_hd = _unquoted_heredoc_header(line)
            if m_hd:
                delim = m_hd.group(2) or m_hd.group(3) or m_hd.group(4) or m_hd.group(5)
                if delim:
                    in_heredoc = True
                    heredoc_delimiter = delim
                    heredoc_strip_tabs = (m_hd.group(1) == "-")

            if is_posix_sh and 1 not in skip and (cand is None or "bash.syntax.posix_bashism" in cand):
                # Check for bashisms in POSIX sh
                if re.search(r"(?:^|[\s;&|])\[\[\s+", line) or re.search(r"^\s*function\s+[a-zA-Z_]", line):
                    rule_id = "bash.syntax.posix_bashism"
                    if not suppression.is_suppressed(lineno, rule_id):
                        key = (file_str, lineno, rule_id)
                        reported_locations.add(key)
                        counters["warning"] += 1
                        sink.write(json.dumps({
                            "rule": rule_id,
                            "category_id": "bash.syntax",
                            "path": file_str,
                            "line": lineno,
                            "col": 1,
                            "severity": "warning",
                            "message": "Bashism detected in POSIX sh script: use #!/usr/bin/env bash or portable syntax",
                            "suppressed": False,
                        }) + "\n")

            for check in active_checks:
                if check.category in skip:
                    continue
                if is_static_print and check.rule_id in (
                    "bash.security.curl_pipe_bash",
                    "bash.security.eval_variable",
                    "bash.security.mktemp_dry_run",
                    "bash.robustness.cd_without_exit",
                    "bash.robustness.read_without_r",
                    "bash.locale.unexported_lc_all",
                    "bash.syntax.test_compound_operator",
                ):
                    continue
                if check.regex.search(line):
                    if check.rule_id == "bash.security.eval_variable" and lineno in trap_eval_lines:
                        continue
                    if suppression.is_suppressed(lineno, check.rule_id):
                        continue
                    key = (file_str, lineno, check.rule_id)
                    reported_locations.add(key)
                    counters[check.severity] += 1
                    sink.write(json.dumps({
                        "rule": check.rule_id,
                        "category_id": f"bash.{slug_for_category(check.category)}",
                        "path": file_str,
                        "line": lineno,
                        "col": 1,
                        "severity": check.severity,
                        "message": f"{check.title}: {line.strip()}"[:300],
                        "suppressed": False,
                    }) + "\n")

    return counters


def _shellcheck_batches(files: Sequence[Path]) -> Iterable[list[str]]:
    """Bound source volume as well as argv count without dropping any input."""
    byte_limit = 128 * 1024
    batch: list[str] = []
    source_bytes = 0
    for path in files:
        try:
            size = path.stat().st_size
        except OSError:
            # Unknown sizes run alone. ShellCheck must still see the path and
            # report any missing/unreadable-file error through its usual JSON.
            size = byte_limit + 1
        if batch and (len(batch) >= 50 or source_bytes + size > byte_limit):
            yield batch
            batch, source_bytes = [], 0
        batch.append(str(path))
        source_bytes += size
        if size > byte_limit:
            yield batch
            batch, source_bytes = [], 0
    if batch:
        yield batch


def scan_shellcheck(
    files: Sequence[Path],
    sink,
    skip: set[int],
    reported_locations: set[tuple[str, int, str]],
    errors: list[str] | None = None,
) -> dict[str, int]:
    """Run ShellCheck over the file list; write sink records.

    A batch that could not run appends to ``errors`` instead of contributing a
    silent zero, and whatever the batch did parse is kept — the same shape the
    ast-grep layer above uses (#103, #111, #128).

    ShellCheck's exit codes, measured rather than assumed:

    ``0``
        clean, stdout ``[]``.
    ``1``
        findings, stdout a valid JSON array. An unexpected shebang is reported
        *here*, as SC1071/SC2148 — not as a failed invocation, so honouring
        exit 2 does not turn a green scan red over an odd interpreter line.
    ``2``
        at least one path could not be opened (missing, unreadable). stdout is
        still valid JSON carrying the findings from the files it *could* read,
        and the per-file reason goes to stderr. That is a genuine coverage gap,
        so it is recorded — while the findings it did produce are kept.

    A missing shellcheck is not an error: it is an optional tool, and the
    ``shutil.which`` guard below skips the layer the way ``--no-shellcheck``
    would.
    """
    counters = {"critical": 0, "warning": 0, "info": 0}
    if 6 in skip or not shutil.which("shellcheck"):
        return counters
    suppressions = SourceSuppressions("bash")

    # Sending many large scripts to one ShellCheck process can exhaust memory.
    # Bound their combined size; oversized individual files still run alone.
    for batch in _shellcheck_batches(files):
        try:
            proc = subprocess.run(
                ["shellcheck", "-f", "json", *batch],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
        except FileNotFoundError:
            if errors is not None:
                errors.append("shellcheck unavailable (shellcheck)")
            continue
        except OSError as exc:
            if errors is not None:
                errors.append(f"shellcheck could not be launched: {exc}")
            continue
        except subprocess.TimeoutExpired:
            if errors is not None:
                errors.append(
                    f"shellcheck timed out on a batch of {len(batch)} file(s)"
                )
            continue

        if proc.returncode not in (0, 1) and errors is not None:
            detail = (proc.stderr or "").strip().splitlines()
            errors.append(
                f"shellcheck exited {proc.returncode} on a batch of {len(batch)} file(s)"
                + (f": {detail[0][:160]}" if detail else "")
            )

        try:
            items = json.loads(proc.stdout)
        except ValueError:
            if errors is not None:
                errors.append(
                    "shellcheck produced output that is not JSON on a batch of "
                    f"{len(batch)} file(s)"
                )
            continue

        if not isinstance(items, list):
            if errors is not None:
                errors.append("shellcheck returned invalid JSON: expected a diagnostic array")
            continue

        invalid_items = 0
        for it in items:
            if (
                not isinstance(it, dict)
                or not isinstance(it.get("file"), str) or not it["file"]
                or any(type(it.get(k)) is not int or it[k] < 1
                       for k in ("line", "column", "code"))
                or not isinstance(it.get("message"), str)
                or it.get("level") not in ("error", "warning", "info", "style")
            ):
                invalid_items += 1
                continue
            file_p = it["file"]
            lineno, col, code = it["line"], it["column"], it["code"]
            msg, level = it["message"], it["level"]

            # A native warning does not attest to unrelated ShellCheck checks
            # on the same line. Suppress only an already reported rule ID.
            if (file_p, lineno, f"bash.shellcheck.SC{code}") in reported_locations:
                continue

            # Skip style/informational checks that produce noise on valid scripts
            if code in (2148, 2034, 2155, 2164, 2162):
                continue

            if level == "error":
                sev = "critical"
            elif level == "warning":
                sev = "warning"
            else:
                sev = "info"

            rule_id = f"bash.shellcheck.SC{code}"
            if suppressions.index(file_p).is_suppressed(lineno, rule_id):
                continue
            counters[sev] += 1
            sink.write(json.dumps({
                "rule": rule_id,
                "category_id": "bash.shellcheck",
                "path": file_p,
                "line": lineno,
                "col": col,
                "severity": sev,
                "message": f"SC{code}: {msg}"[:300],
                "suppressed": False,
            }) + "\n")

        if invalid_items and errors is not None:
            errors.append(f"shellcheck returned {invalid_items} malformed diagnostic(s)")

    return counters


def scan_ast_rules(
    rule_dir: Path,
    files: Sequence[Path],
    sink,
    skip: set[int],
    reported_locations: set[tuple[str, int, str]],
    prefilter: Any = None,
    errors: list[str] | None = None,
) -> dict[str, int]:
    """Run the Bash sgconfig over the file list; write sink records.

    A batch that could not run appends to ``errors`` instead of contributing a
    silent zero, and the records already parsed from a failed batch are kept —
    a partial result is still evidence. Same shape as the nine ``*_ast.py``
    helpers (#103, #111); this layer is inline rather than in its own module,
    which is why it was not in either issue's file list.
    """
    counters = {"critical": 0, "warning": 0, "info": 0}
    config = rule_dir / "sgconfig-bash.yml"
    suppressions = SourceSuppressions("bash")
    trap_eval_cache: dict[str, set[int]] = {}
    if not config.is_file():
        if errors is not None:
            errors.append(f"ast-grep configuration not found: {config}")
        return counters
    ast_bin = os.environ.get("UBS_AST_GREP_BIN") or shutil.which("ast-grep")
    if not ast_bin:
        if errors is not None:
            errors.append(f"ast-grep unavailable for requested rule pack: {config}")
        return counters

    target_files = files
    if prefilter is not None and not prefilter.is_bypass:
        target_files = prefilter.ast_files
    if not target_files:
        return counters

    batch_size = 50
    file_strs = [str(p) for p in target_files]
    for i in range(0, len(file_strs), batch_size):
        batch = file_strs[i:i + batch_size]
        try:
            proc = subprocess.run(  # ubs:ignore[py.security.command-injection,python.taint.command] - UBS_AST_GREP_BIN is the operator's own ast-grep path (the runner verifies and exports it); argv is a list, no shell.
                [ast_bin, "scan", "-c", str(config), "--json=stream", *batch],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
        except FileNotFoundError:
            if errors is not None:
                errors.append("ast-grep unavailable (ast-grep)")
            continue
        except OSError as exc:
            if errors is not None:
                errors.append(f"ast-grep could not be launched: {exc}")
            continue
        except subprocess.TimeoutExpired:
            if errors is not None:
                errors.append(f"ast-grep timed out on {config.name}")
            continue
        # ast-grep exits 0 with no error-level diagnostics and 1 when it found
        # some; anything else (bad config, unreadable path, internal error) is
        # a failed invocation, not a clean one.
        if proc.returncode not in (0, 1) and errors is not None:
            detail = (proc.stderr or "").strip().splitlines()
            errors.append(
                f"ast-grep exited {proc.returncode} on {config.name}"
                + (f": {detail[0][:160]}" if detail else "")
            )

        invalid_records = 0
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                m = json.loads(line)
            except ValueError:
                invalid_records += 1
                continue
            # Bad analyzer output is lost coverage, not a clean result or a
            # traceback that discards other findings. Never invent line 1 for
            # a diagnostic whose required location is absent or malformed.
            if not isinstance(m, dict):
                invalid_records += 1
                continue
            rng = m.get("range")
            start = rng.get("start") if isinstance(rng, dict) else None
            if (
                not isinstance(m.get("ruleId"), str) or not m["ruleId"]
                or not isinstance(m.get("file"), str) or not m["file"]
                or not isinstance(start, dict)
                or any(type(start.get(k)) is not int or start[k] < 0
                       for k in ("line", "column"))
                or not isinstance(m.get("message", ""), str)
                or not isinstance(m.get("severity", "warning"), str)
            ):
                invalid_records += 1
                continue
            rule_id, file_p = m["ruleId"], m["file"]
            lineno, col = start["line"] + 1, start["column"] + 1
            message = m.get("message") or rule_id

            native_rule = _NATIVE_AST_EQUIVALENTS.get(rule_id)
            if native_rule and (file_p, lineno, native_rule) in reported_locations:
                continue

            sev_raw = (m.get("severity") or "warning").lower()
            if sev_raw in ("error", "critical", "fatal"):
                sev = "critical"
            elif sev_raw in ("warning", "warn"):
                sev = "warning"
            else:
                sev = "info"

            cat = 3 if "security" in rule_id else (2 if "variable" in rule_id else 1)
            if cat in skip:
                continue
            if rule_id == "bash.security.eval-variable":
                if file_p not in trap_eval_cache:
                    try:
                        trap_eval_cache[file_p] = _trap_restore_eval_lines(
                            Path(file_p).read_text(encoding="utf-8", errors="replace")
                        )
                    except OSError:
                        trap_eval_cache[file_p] = set()
                if lineno in trap_eval_cache[file_p]:
                    continue
            if suppressions.index(file_p).is_suppressed(lineno, rule_id):
                continue

            counters[sev] += 1
            reported_locations.add((file_p, lineno, rule_id))
            sink.write(json.dumps({
                "rule": rule_id,
                "category_id": f"bash.{slug_for_category(cat)}",
                "path": file_p,
                "line": lineno,
                "col": col,
                "severity": sev,
                "message": f"{rule_id}: {message}"[:300],
                "suppressed": False,
            }) + "\n")

        if invalid_records and errors is not None:
            errors.append(
                f"ast-grep returned {invalid_records} malformed diagnostic(s) on {config.name}"
            )

    return counters


def _render_text(args, files: Sequence[Path], counters: dict[str, int],
                 errors: Sequence[str] = ()) -> None:
    sink_path = Path(args.sink)
    records: list[dict] = []
    if sink_path.is_file():
        for line in sink_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if not rec.get("suppressed"):
                    records.append(rec)
            except ValueError:
                continue

    by_cat: dict[int, list[dict]] = {}
    for r in records:
        cat_slug = r.get("category_id", "").replace("bash.", "")
        cat_num = category_for_slug(cat_slug) or 1
        by_cat.setdefault(cat_num, []).append(r)

    out_lines: list[str] = [
        f"UBS module: Bash (contract v2) — {args.project_dir}",
        f"Files scanned: {len(files)}",
        "",
        "Summary Statistics:",
        f"Files scanned: {len(files)}",
        f"Critical issues: {counters['critical']}",
        f"Warning issues: {counters['warning']}",
        f"Info items: {counters['info']}",
        f"Report generated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
    ]
    if errors:
        out_lines.append("Partial: [ANALYZER_ERROR] " + "; ".join(errors[:5]))

    for cat in sorted(_SECTION_HEADERS.keys()):
        out_lines.append(_SECTION_HEADERS[cat])
        cat_recs = by_cat.get(cat, [])
        if not cat_recs:
            if cat == 6 and any(e.startswith("shellcheck ") for e in errors):
                out_lines.append("Not evaluated: ShellCheck did not complete")
            else:
                out_lines.append("good: clean")
            continue
        for r in cat_recs:
            rule = r.get("rule", "")
            msg = r.get("message", rule)
            p = r.get("path", "")
            ln = r.get("line", 1)
            sev = r.get("severity", "info")
            out_lines.append(f"[{sev}] {rule}: {msg}")
            out_lines.append(f"    {p}:{ln}")

    text_body = "\n".join(out_lines) + "\n"
    if getattr(args, "text_out", None):
        Path(args.text_out).write_text(text_body, encoding="utf-8")
    else:
        sys.stdout.write(text_body)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ubs_core.bash_scan")
    parser.add_argument("--files-from", required=True)
    parser.add_argument("--sink", required=True)
    parser.add_argument("--project-dir", default=".")
    parser.add_argument("--skip", default="")
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument("--text-out")
    parser.add_argument("--json-out")
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--ast-rule-dir")
    parser.add_argument("--no-shellcheck", action="store_true")
    parser.add_argument("--project", default="")
    args = parser.parse_args(argv)

    raw_list = Path(args.files_from).read_bytes()
    files = [
        Path(p.decode("utf-8", errors="replace"))
        for p in raw_list.split(b"\0")
        if p.strip()
    ]
    skip = parse_skip(args.skip)

    sink_path = Path(args.sink)
    sink_path.parent.mkdir(parents=True, exist_ok=True)

    from ubs_core.prefilter import build_prefilter_index, run_prefilter

    ast_rules_input = []
    if args.ast_rule_dir and Path(args.ast_rule_dir).is_dir():
        rules_dir = Path(args.ast_rule_dir) / "rules"
        search_dir = rules_dir if rules_dir.is_dir() else Path(args.ast_rule_dir)
        for rf in sorted(search_dir.glob("*.yml")) + sorted(search_dir.glob("*.yaml")):
            try:
                text = rf.read_text(encoding="utf-8", errors="ignore")
                id_m = re.search(r"id:\s*(\S+)", text)
                rid = id_m.group(1) if id_m else rf.stem
                ast_rules_input.append((rid, text))
            except OSError:
                pass

    all_patterns = list(_NATIVE_CHECKS) + [
        NativeCheck(
            rule_id="bash.syntax.posix_bashism",
            category=1,
            severity="warning",
            regex=re.compile(r"\[\[|\bfunction\b"),
            title="Bashism in script with POSIX sh shebang",
            remediation="Use portable POSIX sh syntax",
        )
    ]

    from ubs_core.cache import CapturingSink, ScanCache

    cache = ScanCache(
        lang="bash",
        project_dir=args.project_dir or args.project or ".",
        skip=args.skip,
        custom_rules=args.ast_rule_dir,
        extra=f"no_shellcheck={args.no_shellcheck}",
        execution_tools={"UBS_AST_GREP_BIN": "ast-grep"} if args.ast_rule_dir else None,
    )
    cached_findings, files_to_scan = cache.partition_files(files)
    suppressions = SourceSuppressions("bash")

    # Every analysis layer that could not complete appends here, so a scan that
    # did not finish is never reported as a finished one (#111).
    scan_errors: list[str] = []
    capturing_sink = None
    if files_to_scan:
        prefilter_index = build_prefilter_index(
            ast_rules=ast_rules_input,
            patterns=all_patterns,
            analyzers=[],
            lang="bash",
        )
        prefilter_res = run_prefilter(files_to_scan, prefilter_index)

        reported_locations: set[tuple[str, int, str]] = set()
        capturing_sink = CapturingSink()
        scan_files_native(files_to_scan, capturing_sink, skip, reported_locations, prefilter=prefilter_res)
        if args.ast_rule_dir:
            scan_ast_rules(Path(args.ast_rule_dir), files_to_scan, capturing_sink, skip,
                           reported_locations, prefilter=prefilter_res, errors=scan_errors)
        # An incomplete analysis must never become the cached answer: the next
        # run would hit the cache and report the findings this one could not
        # produce as a clean, finished scan (#111).
        if not scan_errors:
            cache.store_scanned_files(files_to_scan, {
                path: suppressions.filter(records)
                for path, records in capturing_sink.by_file.items()
            })
    else:
        from ubs_core.prefilter import PrefilterResult
        prefilter_res = PrefilterResult(
            files_considered=0,
            files_after_prefilter=0,
            prefilter_ms=0,
            is_bypass=False,
        )

    prefilter_file = os.environ.get("UBS_PREFILTER_FILE")
    if prefilter_file:
        try:
            Path(prefilter_file).write_text(json.dumps(prefilter_res.to_dict()), encoding="utf-8")
        except OSError:
            pass

    # ShellCheck also depends on .shellcheckrc, sourced files, PATH and options;
    # a source-content cache cannot attest that coverage. Cache the native/AST
    # layers only, and run the optional external layer even on a warm cache.
    # The helper-source cache key invalidates older combined cache entries.
    reported_locations = set()
    with open(sink_path, "w", encoding="utf-8") as sink_file:
        for f in files:
            recs = cached_findings.get(f)
            if recs is None and capturing_sink is not None:
                recs = capturing_sink.get_for_file(f)
            if recs:
                for r in suppressions.filter(recs):
                    sink_file.write(json.dumps(r, ensure_ascii=False) + "\n")
                    reported_locations.add((r.get("path", ""), r.get("line", 1), r.get("rule", "")))
        if not args.no_shellcheck:
            scan_shellcheck(files, sink_file, skip, reported_locations, errors=scan_errors)

    cache_file = os.environ.get("UBS_CACHE_FILE") or (os.path.splitext(sink_path)[0] + ".cache")
    cache.write_stats(cache_file)

    counters = {"critical": 0, "warning": 0, "info": 0}
    # Recount sink records to be 100% accurate
    if Path(sink_path).is_file():
        recount = {"critical": 0, "warning": 0, "info": 0}
        for line in Path(sink_path).read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if not rec.get("suppressed"):
                    sev = rec.get("severity", "info")
                    if sev in recount:
                        recount[sev] += 1
            except ValueError:
                continue
        counters = recount

    exit_code = 1 if counters["critical"] else 0
    if args.fail_on_warning and (counters["critical"] + counters["warning"]) > 0:
        exit_code = 1
    # Incompleteness dominates severity: a scan that could not finish must not
    # be reported as a finished scan, whatever it happened to find (#111).
    if scan_errors:
        exit_code = 2

    if args.json_out:
        records = read_ndjson(sink_path, errors="replace")
        profile_data = {
            "files_considered": prefilter_res.files_considered if files_to_scan else len(files),
            "files_after_prefilter": prefilter_res.files_after_prefilter if files_to_scan else 0,
            "prefilter_ms": prefilter_res.prefilter_ms if files_to_scan else 0,
            "cache_hits": cache.stats["hits"],
            "cache_misses": cache.stats["misses"],
            "cache_hit_rate": cache.stats["hit_rate"],
        }
        summary = {
            "language": "bash",
            "project": args.project or args.project_dir,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files": len(files),
            "critical": counters["critical"],
            "warning": counters["warning"],
            "info": counters["info"],
            "version": args.version,
            "status": "partial" if scan_errors else "ok",
            "findings": records,
            "extras": {"profile": profile_data},
        }
        if scan_errors:
            summary["module_error"] = "ANALYZER_ERROR"
            summary["message"] = (
                "Bash analysis did not complete: " + "; ".join(scan_errors[:5])
            )[:500]
        if os.environ.get("UBS_PROFILE") == "1":
            summary["profile"] = profile_data
        Path(args.json_out).write_text(json.dumps(summary, indent=2), encoding="utf-8")

    if args.text_out:
        _render_text(args, files, counters, scan_errors)

    for problem in scan_errors:
        sys.stderr.write(f"ubs-bash: analysis incomplete: {problem}\n")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
