"""ubs_core.go_scan — contract-v2 orchestrator for the Go module (bead 0xjg.6).

ONE process replacing the legacy ~250-400-spawn scan (modules/ubs-golang.sh,
v7.1.4): pattern tables (ubs_core.go_patterns.*, ports of the rg pipelines),
heredoc detector ports (ubs_core.go_detectors.*), the registered Go analyzers
(taint_go + ctcompare_go + qualified nil_dereference_go; legacy deep-chain and
error-guard heuristics stay gated behind --enable-new-analyzers), the consolidated
ast-grep pack bridge (ubs_core.go_ast over ubs_core.go_rules), the computed
ratio/fallback checks that legacy expressed as multi-count bash comparisons,
and the project-inventory checks (go.mod/go.sum/go.work/test-file presence).

Output contract mirrors js_scan/py_scan: NDJSON findings sink, legacy text
renderer, fd-3/`--json-out` summary object with module-level findings[].
Contract-v2 orchestrator for modules/ubs-golang.sh (beads 0xjg.6 and 0xjg.18).

Analysis notes:
- Grep-pipeline counts are DISTINCT MATCHING LINES across the file list with
  shared statement ownership and exact rule scopes applied before thresholds.
- ast-grep records and tallies use their exact public rule. Raw matches remain
  available to computed checks with distinct IDs; cache and output boundaries
  recheck source policy before emitting or counting findings.
- go.tls-insecure-skip / go.exec-sh-c / go.time-after-in-loop /
  go.http-response-body-not-closed / go.sql.rows-not-closed keep their legacy
  "AST count, else regex fallback" semantics in computed_checks(); the
  multi-count ratio checks (WaitGroup, mutex, Tx, os.Open/Close, DB context,
  Shutdown) and the inventory checks live there too.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

from ubs_core.registry import RunContext
from ubs_core.io import iter_match_lines, iter_ndjson_lines, keep_temp_enabled, read_ndjson, temporary_file
from ubs_core.suppression import SourceSuppressions, build_index, may_have_markers

_CATEGORY_SLUGS = {
    1: "concurrency", 2: "channels", 3: "context", 4: "http",
    5: "resource-lifecycle", 6: "error-handling", 7: "json-encoding",
    8: "filesystem", 9: "security", 10: "reflection-unsafe",
    11: "imports", 12: "build", 13: "testing", 14: "logging",
    15: "style", 16: "panic-time", 17: "lifecycle-correlation",
    18: "tooling", 19: "dependencies", 20: "defer-nil", 21: "database",
    22: "shutdown",
}

# Legacy print_header titles, in category order (rendered before a section).
_SECTION_HEADERS = {
    1: "1. CONCURRENCY & GOROUTINE SAFETY",
    2: "2. CHANNELS & SELECT",
    3: "3. CONTEXT PROPAGATION & CANCELLATION",
    4: "4. HTTP CLIENT/SERVER SAFETY",
    5: "5. RESOURCE LIFECYCLE & DEFER",
    6: "6. ERROR HANDLING & WRAPPING",
    7: "7. JSON & ENCODING",
    8: "8. FILESYSTEM & I/O",
    9: "9. CRYPTOGRAPHY & SECURITY",
    10: "10. REFLECTION & UNSAFE",
    11: "11. IMPORT HYGIENE",
    12: "12. MODULE & BUILD HYGIENE",
    13: "13. TESTING PRACTICES",
    14: "14. LOGGING & PRINTF",
    15: "15. STYLE & MODERNIZATION",
    16: "16. PANIC/RECOVER & TIME PATTERNS (AST Pack)",
    17: "17. RESOURCE LIFECYCLE CORRELATION",
    18: "18. GO TOOLING (OPTIONAL)",
    19: "19. DEPENDENCY & BUILD DRIFT",
    20: "20. NIL DEREFERENCE & DEFER SAFETY",
    21: "21. DATABASE & SQL ROBUSTNESS",
    22: "22. SHUTDOWN & RESOURCE RELEASE (HTTP/NET)",
}

# Legacy print_subheader texts that manifest cases assert, keyed by the rule
# prefix they announce (the taint heredoc prints its own subheader, 736).
_SUBHEADERS = {
    9: {"go.taint.": "Lightweight taint analysis"},
}

# Legacy print_finding "good" notes rendered when a category produced no
# records at all.
_GOOD_NOTES = {
    1: "All goroutines handle errors explicitly",
    17: "All tracked resource acquisitions have matching cleanups",
}

# Rule-id prefix → legacy category (analyzer findings).
_RULE_CATEGORY = (
    ("go.taint.", 9),
    ("go.ctcompare.", 9),
    ("go.narrowing.nil_dereference", 20),
)

# Inventory records consume the selected source/manifest file list.
_INVENTORY_NAMES = ("go.mod", "go.sum", "go.work", "go.work.sum")

_GO_DIRECTIVE_RE = re.compile(r"^[ \t]*go[ \t]+([0-9]+\.[0-9]+)", re.MULTILINE)


def slug_for_category(category: int) -> str:
    return _CATEGORY_SLUGS.get(category, f"cat{category}")


@dataclass(frozen=True)
class Pattern:
    """One legacy rg pipeline: a category-scoped regex with count thresholds.

    thresholds is a descending list of (min_count_exclusive, severity); the
    first entry whose count > min_count wins. exclude_regex drops matching
    lines (legacy `grep -v` post-filters); require_regex keeps only matching
    lines (legacy `grep -E` post-filters). Comment ownership uses the exact
    public rule before threshold selection.
    """

    category: int
    rule_id: str
    title: str
    regex: re.Pattern[str]
    thresholds: tuple[tuple[int, str], ...]
    case_insensitive: bool = False
    exclude_regex: re.Pattern[str] | None = None
    require_regex: re.Pattern[str] | None = None


def iter_matches(pattern: Pattern, text: str) -> Iterable[tuple[int, str]]:
    """Yield (line_number, line_text) for matches, skipping filtered lines."""
    suppression = build_index(text, lang="golang") if may_have_markers(text) else None
    for line_no, _, _, line_text, preview in iter_match_lines(pattern.regex.finditer(text), text):
        if suppression is not None and suppression.is_suppressed(line_no, pattern.rule_id):
            continue
        if pattern.exclude_regex is not None and pattern.exclude_regex.search(line_text):
            continue
        if pattern.require_regex is not None and not pattern.require_regex.search(line_text):
            continue
        yield line_no, preview


def resolve_severity(pattern: Pattern, count: int) -> str | None:
    for min_count, severity in pattern.thresholds:
        if count > min_count:
            return severity
    return None


def scan_patterns(patterns: Sequence[Pattern], files: Sequence[Path], sink, skip: set[int], prefilter: Any = None) -> dict[str, int]:
    """Run every pattern over the file list, writing sink records.

    Legacy parity semantics: counts are DISTINCT MATCHING LINES across the
    whole file list and severity resolves ONCE per pattern from that
    project-wide count. Returns severity counters.
    """
    counters = {"critical": 0, "warning": 0, "info": 0}
    active = [p for p in patterns if p.category not in skip]
    if not active:
        return counters
    texts: dict[Path, str] = {}
    for path in files:
        try:
            texts[path] = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
    for pattern in active:
        flags = re.IGNORECASE if pattern.case_insensitive else 0
        regex = pattern.regex
        if flags and not (regex.flags & re.IGNORECASE):
            regex = re.compile(regex.pattern, flags)
        hits: list[tuple[Path, int, str]] = []
        seen: set[tuple[Path, int]] = set()
        for path, text in texts.items():
            if prefilter is not None and pattern.rule_id not in prefilter.candidate_rules_for(path):
                continue
            for line_no, line_text in iter_matches(pattern, text):
                key = (path, line_no)
                if key in seen:
                    continue
                seen.add(key)
                hits.append((path, line_no, line_text))
        if not hits:
            continue
        severity = resolve_severity(pattern, len(hits))
        if severity is None:
            continue
        counters[severity] = counters.get(severity, 0) + len(hits)
        for path, line_no, line_text in hits:
            sink.write(json.dumps({
                "rule": pattern.rule_id,
                "category_id": f"golang.{slug_for_category(pattern.category)}",
                "path": str(path),
                "line": line_no,
                "col": 1,
                "severity": severity,
                "message": f"{pattern.title} — {line_text}",
                "suppressed": False,
            }, ensure_ascii=False) + "\n")
    return counters


def load_patterns() -> list[Pattern]:
    """Aggregate PATTERNS from every ubs_core.go_patterns.* module."""
    import importlib
    import pkgutil

    from ubs_core import go_patterns

    patterns: list[Pattern] = []
    for module_info in pkgutil.iter_modules(go_patterns.__path__):
        if module_info.name.startswith("_"):
            continue
        module = importlib.import_module(f"ubs_core.go_patterns.{module_info.name}")
        patterns.extend(getattr(module, "PATTERNS", []))
    return patterns


def _record_category(finding: dict) -> int | None:
    """Map an analyzer finding's rule id to its legacy category number."""
    rule = str(finding.get("rule", ""))
    for prefix, category in _RULE_CATEGORY:
        if rule.startswith(prefix):
            return category
    return None


def run_analyzers(files: Sequence[Path], sink, skip: set[int] | None = None,
                  enable_new: bool = False, prefilter: Any = None,
                  errors: list[str] | None = None) -> None:
    """Run registered Go analyzers and the qualified local nil-pointer rule.

    The legacy deep-chain/error-guard heuristics remain opt-in. Only the
    independently qualified nil_dereference_go family gains default coverage.
    """
    from ubs_core import analyzers  # noqa: F401  (populate registry)
    from ubs_core.registry import analyzers_for_lang

    for analyzer in analyzers_for_lang("go", errors=errors):
        if (analyzer.layer in ("guards", "narrowing") and not enable_new
                and analyzer.name != "nil_dereference_go"):
            continue
        if analyzer.name == "nil_dereference_go" and skip and 20 in skip:
            continue
        if prefilter is not None and analyzer.name != "taint_go":
            target_files = prefilter.filter_files_for_analyzer(analyzer.name, files)
        else:
            target_files = list(files)
        if not target_files:
            continue
        ctx = RunContext(lang="go", files=target_files)
        try:
            for finding in analyzer.run(ctx):
                if skip and _record_category(finding) in skip:
                    continue
                sink.write(json.dumps({
                    "rule": finding.get("rule", ""),
                    "category_id": finding.get("category_id", "golang.security"),
                    "path": finding.get("path", ""),
                    "line": int(finding.get("line", 0) or 0),
                    "col": int(finding.get("col", 1) or 1),
                    "severity": finding.get("severity", "warning"),
                    "message": finding.get("message", ""),
                    "suppressed": False,
                }, ensure_ascii=False) + "\n")
        except Exception as exc:
            if errors is None:
                raise
            # Keep completed findings and let sibling analyzers finish, while
            # making an exhausted budget or failed analyzer an explicit partial
            # scan. main never caches an answer with collected scan_errors.
            errors.append(f"{analyzer.name}: {type(exc).__name__}: {str(exc)[:350]}")


def _package_cache_context(files: Sequence[Path]) -> str:
    """Bind cached answers to the selected Go universe, including deletions.

    No directory walks: --files-from/--staged/excludes remain authoritative.
    Contents are already hashed by ScanCache. This additional key prevents a
    file hit from a previous, larger or smaller selection reusing stale calls.
    """
    selected = sorted({str(path.resolve()) for path in files if path.suffix.lower() == '.go'})
    payload = json.dumps(selected, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    return hashlib.blake2b(payload, digest_size=16).hexdigest()


def _expand_package_misses(files, cached_findings, files_to_scan, cache):
    """A changed helper invalidates every selected Go file in its directory.

    Package names may themselves have changed. Invalidating the directory is
    conservative and preserves file-local caching for other directories. The
    analyzer then partitions by the actual package clause before resolving.
    """
    changed = {path.resolve().parent for path in files_to_scan if path.suffix.lower() == '.go'}
    for path in files:
        if path.suffix.lower() == '.go' and path.resolve().parent in changed:
            cached_findings.pop(path, None)
    pending = [path for path in files if path not in cached_findings]
    hits, total = len(cached_findings), len(files)
    cache.stats.update(hits=hits, misses=len(pending), total=total,
                       hit_rate=round(hits / total, 4) if total else 0.0)
    return pending


def run_detectors(files: Sequence[Path], sink, skip: set[int] | None = None) -> None:
    """Run ubs_core.go_detectors.* modules (legacy heredoc detector ports).

    Protocol (mirrors py_detectors): RULE_ID, CATEGORY, TITLE, SEVERITY,
    DESCRIPTION constants and ``find(files)`` yielding
    (path, line, col, detail).
    """
    import importlib
    import pkgutil

    from ubs_core import go_detectors

    for module_info in pkgutil.iter_modules(go_detectors.__path__):
        if module_info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"ubs_core.go_detectors.{module_info.name}")
        except Exception as exc:  # legacy heredoc failures degraded gracefully too
            sys.stderr.write(f"[ubs_core.go_scan] detector module {module_info.name} failed: {exc}\n")
            continue
        find = getattr(module, "find", None)
        if find is None:
            continue
        category = int(getattr(module, "CATEGORY", 9))
        if skip and category in skip:
            continue
        rule_id = str(getattr(module, "RULE_ID", f"go.cat{category}.{module_info.name}"))
        title = str(getattr(module, "TITLE", rule_id))
        severity = str(getattr(module, "SEVERITY", "warning"))
        slug = slug_for_category(category)
        for hit in find(files):
            path, line_no, col, detail = hit
            sink.write(json.dumps({
                "rule": rule_id,
                "category_id": f"golang.{slug}",
                "path": str(path),
                "line": int(line_no),
                "col": int(col),
                "severity": severity,
                "message": f"{title} — {detail}"[:300] if detail else title,
                "suppressed": False,
            }, ensure_ascii=False) + "\n")


# ─────────────────────────────────────────────────────────────────────────────
# Computed checks: legacy bash multi-count ratios, AST-count-gated regex
# fallbacks, and the project inventory. Each returns sink records.
# ─────────────────────────────────────────────────────────────────────────────

def _iter_file_lines(files: Sequence[Path], go_only: bool = True):
    for path in files:
        if go_only and path.suffix != ".go":
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        yield path, lines


def _match_lines(files: Sequence[Path], regex: re.Pattern[str], *, rule: str,
                 suppressions: SourceSuppressions) -> list[tuple[Path, int, str]]:
    """Distinct matching lines across the file list (legacy grep_count_scoped)."""
    hits: list[tuple[Path, int, str]] = []
    seen: set[tuple[str, int]] = set()
    for path, lines in _iter_file_lines(files):
        index = suppressions.index(path, "\n".join(lines))
        for idx, line in enumerate(lines, 1):
            if index.is_suppressed(idx, rule):
                continue
            if regex.search(line):
                key = (str(path), idx)
                if key in seen:
                    continue
                seen.add(key)
                hits.append((path, idx, line.strip()[:240]))
    return hits


def _count(files: Sequence[Path], regex: re.Pattern[str], *, rule: str,
           suppressions: SourceSuppressions) -> int:
    return len(_match_lines(files, regex, rule=rule, suppressions=suppressions))


def _rec(rule_id: str, category: int, severity: str, path, line_no: int,
         message: str) -> dict:
    return {
        "rule": rule_id,
        "category_id": f"golang.{slug_for_category(category)}",
        "path": str(path),
        "line": int(line_no),
        "col": 1,
        "severity": severity,
        "message": message[:300],
        "suppressed": False,
    }


def _ratio_records(rule_id: str, category: int, severity: str, title: str,
                   numerator: list[tuple[Path, int, str]], diff: int) -> list[dict]:
    """Anchor a legacy diff-count finding at the first `diff` numerator lines."""
    return [
        _rec(rule_id, category, severity, path, line_no, f"{title} — {text}")
        for path, line_no, text in numerator[:max(0, diff)]
    ]


def _wg_balance(files: Sequence[Path], suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 4969-4976
    add_re = re.compile(r"(wg|WaitGroup|waitGroup|waitgroup|group)\.Add\(")
    done_re = re.compile(r"(wg|WaitGroup|waitGroup|waitgroup|group)\.Done\(")
    rule = "go.concurrency.waitgroup-imbalance"
    add = _count(files, add_re, rule=rule, suppressions=suppressions)
    done = _count(files, done_re, rule=rule, suppressions=suppressions)
    if add > done + 1:
        return _ratio_records(
            "go.concurrency.waitgroup-imbalance", 1, "warning",
            "WaitGroup Add exceeds Done (heuristic)",
            _match_lines(files, add_re, rule=rule, suppressions=suppressions), add - done,
        )
    return []


def _mutex_pair(files: Sequence[Path], suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 4980-4989
    lock_re = re.compile(r"\.Lock\(")
    defer_unlock_re = re.compile(r"defer[ \t]+.*\.Unlock\(")
    rule = "go.concurrency.mutex-manual-lock"
    locks = _count(files, lock_re, rule=rule, suppressions=suppressions)
    defer_unlock = _count(files, defer_unlock_re, rule=rule, suppressions=suppressions)
    if locks > 0 and defer_unlock * 2 < locks:
        return _ratio_records(
            "go.concurrency.mutex-manual-lock", 1, "warning",
            "Manual Lock without matching defer Unlock (heuristic)",
            _match_lines(files, lock_re, rule=rule, suppressions=suppressions), locks,
        )
    return []


def _time_after(files: Sequence[Path], ast_matches: dict, suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 5014-5027: AST count first, regex window fallback.
    title = "time.After allocations in loops - prefer reusable timer"
    hits = ast_matches.get("go.time-after-in-loop") or []
    if hits:
        return [
            _rec("go.channels.time-after-in-loop", 2, "info", m["path"], m["line"],
                 f"{title}: {m['text']}" if m["text"] else title)
            for m in hits
        ]
    for_re = re.compile(r"for[ \t]*.*\{")
    after_re = re.compile(r"time\.After\(")
    records: list[dict] = []
    for path, lines in _iter_file_lines(files):
        index = suppressions.index(path, "\n".join(lines))
        for idx, line in enumerate(lines):
            if not for_re.search(line):
                continue
            for probe in range(idx + 1, min(len(lines), idx + 9)):
                probe_line = lines[probe]
                if index.is_suppressed(probe + 1, "go.channels.time-after-in-loop"):
                    continue
                if after_re.search(probe_line):
                    records.append(_rec(
                        "go.channels.time-after-in-loop", 2, "info",
                        path, probe + 1, f"{title} — {probe_line.strip()[:240]}",
                    ))
    return records


def _body_close(files: Sequence[Path], ast_matches: dict, suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 5115-5131
    if ast_matches.get("go.http-response-body-not-closed"):
        return [
            _rec("go.http-response-body-not-closed", 4, "warning", m["path"], m["line"],
                 "HTTP response bodies not obviously closed (AST heuristic)")
            for m in ast_matches["go.http-response-body-not-closed"]
        ]
    http_re = re.compile(r"http\.(Get|Post|Head)\(|(client|Client|httpClient|c)\.Do\(")
    close_re = re.compile(r"\.Body\.Close\(")
    rule = "go.http.body-close-regex-fallback"
    http_calls = _match_lines(files, http_re, rule=rule, suppressions=suppressions)
    body_close = _count(files, close_re, rule=rule, suppressions=suppressions)
    if http_calls and body_close < len(http_calls):
        return _ratio_records(
            "go.http.body-close-regex-fallback", 4, "warning",
            "Possible missing resp.Body.Close() (regex heuristic)",
            http_calls, len(http_calls) - body_close,
        )
    return []


def _rows_not_closed(files: Sequence[Path], ast_matches: dict, suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 5172-5184
    if ast_matches.get("go.sql.rows-not-closed"):
        return [
            _rec("go.sql.rows-not-closed", 5, "warning", m["path"], m["line"],
                 "sql.Rows from Query/QueryContext not obviously closed (defer rows.Close())")
            for m in ast_matches["go.sql.rows-not-closed"]
        ]
    query_re = re.compile(r"\.Query(Row|Context)?\(")
    close_re = re.compile(r"\.Close\(\)")
    rule = "go.sql.close-regex-fallback"
    queries = _match_lines(files, query_re, rule=rule, suppressions=suppressions)
    closes = _count(files, close_re, rule=rule, suppressions=suppressions)
    if queries and closes < len(queries):
        return _ratio_records(
            "go.sql.close-regex-fallback", 5, "info",
            "Potential missing Close() calls for rows/files/etc. (broad heuristic)",
            queries, len(queries) - closes,
        )
    return []


def _tx_balance(files: Sequence[Path], suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 5200-5206
    begin_re = re.compile(r"\b(Begin|BeginTx)\(")
    end_re = re.compile(r"\.(Commit|Rollback)\(")
    rule = "go.sql.tx-balance"
    begins = _match_lines(files, begin_re, rule=rule, suppressions=suppressions)
    ends = _count(files, end_re, rule=rule, suppressions=suppressions)
    if begins and ends < len(begins):
        return _ratio_records(
            "go.sql.tx-balance", 5, "warning",
            "Tx started without Commit/Rollback (heuristic)",
            begins, len(begins) - ends,
        )
    return []


def _open_close(files: Sequence[Path], suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 5542-5548
    open_re = re.compile(r"os\.Open(File)?\(")
    close_re = re.compile(r"\.Close\(")
    rule = "go.filesystem.open-close-imbalance"
    opens = _match_lines(files, open_re, rule=rule, suppressions=suppressions)
    closes = _count(files, close_re, rule=rule, suppressions=suppressions)
    if opens and closes < len(opens):
        return _ratio_records(
            "go.filesystem.open-close-imbalance", 8, "warning",
            "Potential missing Close() calls (heuristic)",
            opens, len(opens) - closes,
        )
    return []


def _tls_skip(files: Sequence[Path], ast_matches: dict, suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 7521-7533: AST literal count + rg literal fallback +
    # rg assignment count + the indirect python helper (7427-7489), all
    # summed into ONE "InsecureSkipVerify enabled" finding. Its exact public
    # rule filters candidates, while indirect source facts remain intact.
    rule = "go.crypto.insecureskipverify"
    title = "InsecureSkipVerify enabled"
    records: list[dict] = []
    ast_hits = ast_matches.get("go.tls-insecure-skip") or []
    for m in ast_hits:
        records.append(_rec(rule, 9, "warning", m["path"], m["line"],
                            f"{title}: {m['text']}" if m["text"] else title))
    if not ast_hits:
        # Preserve the AST-first fallback; use the computed public rule scope.
        for path, line_no, text in _match_lines(
            files, re.compile(r"InsecureSkipVerify:[ \t]*true"), rule=rule, suppressions=suppressions
        ):
            records.append(_rec(rule, 9, "warning", path, line_no, f"{title} — {text}"))
    for path, line_no, text in _match_lines(
        files, re.compile(r"\.InsecureSkipVerify[ \t]*=[ \t]*true"), rule=rule, suppressions=suppressions
    ):
        records.append(_rec(rule, 9, "warning", path, line_no, f"{title} — {text}"))
    records.extend(_tls_indirect(files, title, rule))
    return records


def _tls_indirect(files: Sequence[Path], title: str, rule: str) -> list[dict]:
    # Port of count_indirect_tls_insecure_skip (ubs-golang.sh 7427-7489):
    # `InsecureSkipVerify: <var>` / `.InsecureSkipVerify = <var>` where the
    # variable is assigned true anywhere in the same file.
    true_assignment_re = re.compile(
        r"\b(?:const|var)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s+bool)?\s*=\s*true\b"
    )
    short_true_assignment_re = re.compile(r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*:=\s*true\b")
    insecure_field_re = re.compile(
        r"\bInsecureSkipVerify\s*:\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b"
        r"|\.\s*InsecureSkipVerify\s*=\s*(?P<assign>[A-Za-z_][A-Za-z0-9_]*)\b"
    )

    def code_line(line: str) -> str:
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            return ""
        return re.sub(r"//.*", "", line)

    records: list[dict] = []
    for path, lines in _iter_file_lines(files):
        names: set[str] = set()
        for raw in lines:
            line = code_line(raw)
            if not line:
                continue
            for regex in (true_assignment_re, short_true_assignment_re):
                match = regex.search(line)
                if match:
                    names.add(match.group("name"))
        if not names:
            continue
        for idx, raw in enumerate(lines, 1):
            line = code_line(raw)
            if "InsecureSkipVerify" not in line:
                continue
            for match in insecure_field_re.finditer(line):
                name = match.group("name") or match.group("assign")
                if name in names:
                    records.append(_rec(rule, 9, "warning", path, idx, f"{title} — {raw.strip()[:240]}"))
                    break
    return records


def _exec_shell(files: Sequence[Path], ast_matches: dict, suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 7535-7543: AST rule first, regex fallback through
    # count_lines (marker-filtered).
    title = "exec.Command shell interpreter detected"
    hits = ast_matches.get("go.exec-sh-c") or []
    if hits:
        return [
            _rec("go.exec-sh-c", 9, "critical", m["path"], m["line"],
                 f"{title}: {m['text']}" if m["text"] else title)
            for m in hits
        ]
    rule = "go.security.exec-shell"
    fallback_re = re.compile(
        r'exec\.Command(Context)?\(\s*"(sh|bash)"\s*,\s*"-?c"'
        r'|exec\.Command(Context)?\(\s*"cmd"\s*,\s*"/C"'
        r'|exec\.Command(Context)?\(\s*"powershell"\s*,\s*"-Command"'
    )
    return _ratio_records(rule, 9, "critical", title,
                          _match_lines(files, fallback_re, rule=rule, suppressions=suppressions),
                          _count(files, fallback_re, rule=rule, suppressions=suppressions))


def _db_context(files: Sequence[Path], suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 7904-7909
    noctx_re = re.compile(r"\.(Query|Exec|QueryRow)\(")
    ctx_re = re.compile(r"\.(QueryContext|ExecContext|QueryRowContext)\(")
    rule = "go.database.context-less-calls"
    noctx = _match_lines(files, noctx_re, rule=rule, suppressions=suppressions)
    ctx = _count(files, ctx_re, rule=rule, suppressions=suppressions)
    if noctx and ctx == 0:
        return _ratio_records(
            "go.database.context-less-calls", 21, "info",
            "DB calls without context; consider *Context variants",
            noctx, len(noctx),
        )
    return []


def _server_shutdown(files: Sequence[Path], suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 7924-7929
    srv_re = re.compile(r"http\.Server\{")
    sd_re = re.compile(r"\.Shutdown\(")
    rule = "go.shutdown.server-no-shutdown"
    servers = _match_lines(files, srv_re, rule=rule, suppressions=suppressions)
    shutdowns = _count(files, sd_re, rule=rule, suppressions=suppressions)
    if servers and shutdowns == 0:
        return _ratio_records(
            "go.shutdown.server-no-shutdown", 22, "info",
            "http.Server constructed but no Shutdown() call seen; ensure graceful shutdown",
            servers, len(servers),
        )
    return []


def _t_parallel(files: Sequence[Path], suppressions: SourceSuppressions) -> list[dict]:
    # ubs-golang.sh 7665-7668
    test_re = re.compile(r"^func[ \t]+Test[A-Za-z0-9_]*\(t[ \t]+\*testing\.T\)")
    par_re = re.compile(r"t\.Parallel\(\)")
    rule = "go.testing.t-parallel"
    tests = _match_lines(files, test_re, rule=rule, suppressions=suppressions)
    par = _count(files, par_re, rule=rule, suppressions=suppressions)
    if tests and par == 0:
        return _ratio_records(
            "go.testing.t-parallel", 13, "info",
            "Consider t.Parallel() for independent tests",
            tests, len(tests),
        )
    return []


def _inventory_records(files: Sequence[Path], names: dict[str, list[Path]],
                       go_files_count: int, single_file: bool) -> list[dict]:
    """Cats 12/13/19: go.mod/go.sum/go.work/test-file inventory (index_project
    consumers, ubs-golang.sh 7604-7648 + 7653-7669 + 7831-7861)."""
    records: list[dict] = []
    mods = names.get("go.mod", [])
    go_sums = names.get("go.sum", [])
    go_works = names.get("go.work", [])
    project = _inventory_project(files)

    if mods:
        for mod in mods:
            records.append(_rec("go.build.go-mod-present", 12, "info", mod, 1,
                                "go.mod file(s) present"))
        outdated = 0
        for mod in mods:
            try:
                text = mod.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            match = _GO_DIRECTIVE_RE.search(text)
            version = match.group(1) if match else ""
            if version and re.match(r"^1\.(2[3-9]|[3-9][0-9])(\.[0-9]+)?$", version):
                continue
            outdated += 1
            directive_line = 1
            for idx, line in enumerate(text.splitlines(), 1):
                if _GO_DIRECTIVE_RE.match(line):
                    directive_line = idx
                    break
            records.append(_rec(
                "go.build.go-mod-outdated", 12, "warning", mod, directive_line,
                "go.mod with go directive < 1.23 — Set 'go 1.23' (or newer) where appropriate",
            ))
    else:
        if single_file or go_files_count <= 1:
            records.append(_rec(
                "go.build.go-mod-missing", 12, "info", project, 0,
                "No go.mod found for focused scan — Module hygiene requires a project root; "
                "focused file scans skip go.mod enforcement",
            ))
        else:
            records.append(_rec(
                "go.build.go-mod-missing", 12, "warning", project, 0,
                "No go.mod found — Use modules; GOPATH mode is legacy",
            ))

    # Cat 12: go.sum / go.work presence.
    if not go_sums:
        records.append(_rec("go.build.go-sum-missing", 12, "info", project, 0,
                            "go.sum not found"))
    for work in go_works:
        records.append(_rec("go.build.go-work", 12, "info", work, 1,
                            "go.work detected (workspace mode)"))

    # Cat 13: test files.
    test_files = [p for p in files if p.name.endswith("_test.go")]
    for test_file in test_files:
        records.append(_rec("go.testing.test-files", 13, "info", test_file, 1,
                            "Test files detected"))

    # Cat 19: multi-module drift.
    if len(mods) > 1:
        for mod in mods:
            records.append(_rec("go.dependencies.multi-module", 19, "info", mod, 1,
                                "Multiple go.mod; check for monorepo consistency"))
        versions: list[tuple[str, Path]] = []
        for mod in mods:
            try:
                text = mod.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            match = _GO_DIRECTIVE_RE.search(text)
            versions.append((match.group(1) if match else "unknown", mod))
        base_ver = versions[0][0] if versions else "unknown"
        drift = [mod for version, mod in versions[1:] if version != base_ver]
        for mod in drift:
            records.append(_rec(
                "go.dependencies.mixed-go-directive", 19, "info", mod, 1,
                "Mixed module 'go' directives; align to a single baseline",
            ))
    return records


def _inventory_project(files: Sequence[Path]) -> str:
    for path in files:
        parent = path.parent
        if str(parent) not in ("", "."):
            return str(parent)
    return "."


def computed_checks(files: Sequence[Path], ast_matches: dict, skip: set[int],
                    single_file: bool) -> list[dict]:
    """Every legacy bash/computed check, in category order."""
    records: list[dict] = []
    suppressions = SourceSuppressions("golang")
    names: dict[str, list[Path]] = {name: [] for name in _INVENTORY_NAMES}
    go_files_count = 0
    for path in files:
        if path.name in names:
            names[path.name].append(path)
        if path.suffix == ".go":
            go_files_count += 1

    def active(category: int) -> bool:
        return category not in skip

    if active(1):
        records.extend(_wg_balance(files, suppressions))
        records.extend(_mutex_pair(files, suppressions))
    if active(2):
        records.extend(_time_after(files, ast_matches, suppressions))
    if active(4):
        records.extend(_body_close(files, ast_matches, suppressions))
    if active(5):
        records.extend(_rows_not_closed(files, ast_matches, suppressions))
        records.extend(_tx_balance(files, suppressions))
    if active(8):
        records.extend(_open_close(files, suppressions))
    if active(9):
        records.extend(_tls_skip(files, ast_matches, suppressions))
        records.extend(_exec_shell(files, ast_matches, suppressions))
    if active(13):
        records.extend(_t_parallel(files, suppressions))
    if active(19) or active(12):
        records.extend(_inventory_records(files, names, go_files_count, single_file))
    if active(21):
        records.extend(_db_context(files, suppressions))
    if active(22):
        records.extend(_server_shutdown(files, suppressions))
    return suppressions.filter(records)


def _finding_title(rec: dict) -> str:
    return str(rec.get("message", rec.get("rule", "")))


def run_lifecycle(helper: str, files: Sequence[Path], project_dir: str,
                  timeout: float, errors: list[str]) -> list[dict]:
    """Run the native helper before rendering, independently of static caches.

    Go's -work build flag retains compiler scratch on success and failure.
    Ambient build flags can select dry-run mode or replace compiler execution;
    they cannot establish that this standalone analyzer actually ran.
    The helper parses selected source; it never executes the scanned program.

    Selected paths follow the FileSet contract used by every other scan layer:
    relative paths are relative to the caller's working directory. project_dir
    only anchors native report locations, including for a single-file target;
    it is not an input-path base and need not contain every selected file.
    """
    selected = [path for path in files if path.suffix == ".go"]
    if not selected:
        return []
    executable = shutil.which("go")
    if not executable or not helper or not Path(helper).is_file():
        errors.append("Go lifecycle helper unavailable: a Go toolchain and verified helper are required")
        return []
    root = os.path.abspath(project_dir or ".")
    names = {}
    full_paths = []
    for path in selected:
        full = os.path.abspath(path)
        full_paths.append(full)
        names.setdefault(os.path.relpath(full, root), str(path))
    command = [executable, "run"]
    if keep_temp_enabled():
        command.append("-work")
    try:
        with temporary_file(prefix="ubs-go-lifecycle-", named=True) as listing:
            listing.write(b"".join(os.fsencode(path) + b"\0" for path in full_paths))
            listing.flush()
            command.extend((helper, "--files-from", listing.name, root))
            environment = dict(os.environ, GOFLAGS="", GOENV="off")
            result = subprocess.run(command, env=environment, capture_output=True, timeout=timeout)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        errors.append(f"Go lifecycle helper failed: {exc}")
        return []
    diagnostics = result.stderr.decode("utf-8", errors="replace")
    if diagnostics:
        # Retain native compiler diagnostics, including its WORK directory.
        sys.stderr.write(diagnostics)
    if result.returncode:
        errors.append(f"Go lifecycle helper exited {result.returncode}: {diagnostics.strip()[:300]}")

    severity = {"context_cancel": "critical"}
    summaries = {
        "context_cancel": "context.With* without deferred cancel",
        "ticker_stop": "time.NewTicker not stopped",
        "timer_stop": "time.NewTimer not stopped",
        "file_handle": "os.Open/OpenFile without defer Close()",
        "db_handle": "sql.Open without DB.Close()",
        "mutex_lock": "Mutex Lock without Unlock()",
    }
    remediation = {
        "context_cancel": "Store the cancel func and defer cancel() immediately after acquiring the context",
        "ticker_stop": "Keep the ticker handle and call Stop() when finished",
        "timer_stop": "Stop or drain timers to avoid leaks",
        "file_handle": "Call defer f.Close() immediately after Open to avoid FD leaks",
        "db_handle": "Close sql.DB handles when shutting down or prefer context-managed lifecycle",
        "mutex_lock": "Pair Lock() with defer Unlock() to avoid deadlocks when returning early",
    }
    records, pending = [], ""
    # Text-mode subprocess capture translates CR and CRLF even inside paths.
    for line in result.stdout.decode("utf-8", errors="replace").split("\n"):
        # The filename may itself contain tabs/newlines/colons. The helper's
        # two final fields contain only fixed text and Go identifiers.
        parts = (pending + line).rsplit("\t", 2)
        location = re.fullmatch(r"(.+):([0-9]+)", parts[0], re.DOTALL)
        if len(parts) != 3 or location is None:
            pending += line + "\n"
            continue
        pending = ""
        name, line_number = location.group(1), int(location.group(2))
        kind, message = parts[1:]
        if name not in names or line_number < 1 or kind not in {*summaries, "listener_close"}:
            errors.append("Go lifecycle helper produced an invalid or unselected finding")
            continue
        source_path = names[name]
        shown = f"{os.path.basename(source_path) if name == '.' else name}:{line_number}"
        summary = summaries.get(kind, "Resource imbalance")
        advice = remediation.get(kind, "Ensure matching cleanup call")
        description = f"{advice}: {message}" if message else advice
        records.append({
            "rule": f"go.lifecycle.{kind}",
            "category_id": "golang.lifecycle-correlation",
            "path": source_path, "line": line_number, "col": 1,
            "severity": severity.get(kind, "warning"),
            "message": f"{summary} [{shown}] — {description}"[:300],
            "suppressed": False,
        })
    if pending.strip():
        errors.append("Go lifecycle helper produced malformed output")
    return records


def _render_text(args, files: Sequence[Path], counters: dict[str, int],
                 errors: Sequence[str] = (), external_tools: Sequence[dict] = (),
                 lifecycle_complete: bool = False) -> None:
    """Render the legacy-format text report from the NDJSON sink."""
    import datetime

    records = read_ndjson(args.sink)
    by_rule: dict[str, list[dict]] = {}
    for rec in records:
        by_rule.setdefault(rec["rule"], []).append(rec)

    slug_to_category = {slug: num for num, slug in _CATEGORY_SLUGS.items()}

    def category_of(rec: dict) -> int | None:
        category_id = str(rec.get("category_id", ""))
        slug = category_id.rsplit(".", 1)[-1] if "." in category_id else category_id
        if category_id.startswith("golang.") and slug in slug_to_category:
            return slug_to_category[slug]
        return _record_category(rec)

    category_order = {num: i for i, num in enumerate(sorted(_CATEGORY_SLUGS))}
    ordered_rules = sorted(
        by_rule,
        key=lambda rule: (
            category_order.get(category_of(by_rule[rule][0]) or 99, 99),
            rule,
        ),
    )
    lines = [
        f"UBS module: golang (contract v2) — {args.project or args.project_dir}",
        f"Files scanned: {len(files)}",
    ]
    if errors:
        lines.append("Partial: [ANALYZER_ERROR] " + "; ".join(errors[:5])[:500])
    current_section = None
    emitted_subheaders: set[str] = set()
    for rule in ordered_rules:
        recs = by_rule[rule]
        category_num = category_of(recs[0])
        section = _SECTION_HEADERS.get(category_num or 0)
        subheader = None
        if category_num is not None:
            for prefix, text in _SUBHEADERS.get(category_num, {}).items():
                if rule.startswith(prefix):
                    subheader = text
        if section is not None and section != current_section:
            lines.append("")
            lines.append(section)
            current_section = section
        if subheader and subheader not in emitted_subheaders:
            lines.append(subheader)
            emitted_subheaders.add(subheader)
        severity = recs[0]["severity"]
        title = _finding_title(recs[0])
        lines.append(f"[{severity}] {title} ({len(recs)} found) — {rule}")
        for rec in recs[:25]:  # legacy heredoc sample cap (issues[:25])
            lines.append(f"    {rec['path']}:{rec['line']}  {str(rec.get('message', ''))[:180]}")

    # Legacy "good" notes for categories with no records at all.
    categories_with_records = {category_of(rec) for rec in records}
    for num, note in _GOOD_NOTES.items():
        if num == 17 and not lifecycle_complete:
            continue
        if num not in categories_with_records and num not in _skip_set(args):
            lines.append(f"good: {note}")

    if 18 not in _skip_set(args):
        lines += ["", _SECTION_HEADERS[18]]
        if not args.go_tools:
            lines.append("Not evaluated: Go tools disabled (use --go-tools)")
        for outcome in external_tools:
            detail = outcome.get("reason", "analysis completed" if outcome["status"] == "ok" else "analysis incomplete")
            lines.append(f"{outcome['tool']}: {outcome['status']} — {detail}")
    lines += [
        f"Go files: {sum(1 for p in files if p.suffix == '.go')}",
        f"Critical issues: {counters['critical']}",
        f"Warning issues: {counters['warning']}",
        f"Info items: {counters['info']}",
        f"Report generated: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
    ]
    Path(args.text_out).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _skip_set(args) -> set[int]:
    return {int(part) for part in (args.skip or "").split(",") if part.strip().isdigit()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ubs_core.go_scan")
    parser.add_argument("--files-from", default="-", help="NUL-separated file list; relative paths use CWD ('-' = stdin)")
    parser.add_argument("--sink", required=True, help="NDJSON findings sink path")
    parser.add_argument("--project-dir", default="", help="base dir recorded in outputs")
    parser.add_argument("--skip", default="", help="comma-separated category numbers to skip")
    parser.add_argument("--ast-rule-dir", default="", help="consolidated ast-grep rule dir (sgconfig-*.yml + manifest.json)")
    parser.add_argument("--custom-rules", default="", help="project --rules policy directory, scanned as its own layer")
    parser.add_argument("--tally-out", default="", help="write the category-16 rule tally JSON here")
    parser.add_argument("--text-out", default="", help="write the legacy-format text report here")
    parser.add_argument("--json-out", default="", help="write the UBS summary JSON document here")
    parser.add_argument("--project", default="", help="project path recorded in the json summary")
    parser.add_argument("--version", default="", help="module version recorded in the json summary")
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument("--go-tools", action="store_true", help="run optional Go analyzers")
    parser.add_argument("--lifecycle-helper", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--test-pkgs", default="./...", help="Go package patterns per selected module")
    parser.add_argument("--go-timeout", type=float, default=120, help="per-tool timeout in seconds")
    parser.add_argument("--enable-new-analyzers", action="store_true",
                        help="run analyzers with no legacy counterpart (guards_generic/narrowing_go)")
    args = parser.parse_args(argv)

    if args.files_from in ("-", ""):
        data = sys.stdin.buffer.read()
    else:
        data = Path(args.files_from).read_bytes()
    entries = data.split(b"\0") if b"\0" in data else data.splitlines()
    files = [Path(raw.decode("utf-8", "surrogateescape")) for raw in entries if raw.strip()]
    selected_files = list(files)
    skip = _skip_set(args)
    single_file = bool(args.project_dir) and Path(args.project_dir).is_file()

    # The verified contract and the module FileSet already include manifests.
    # Rewalking project_dir would resurrect ignored/unselected go.mod files,
    # changing counts, cache entries and exit decisions outside this scan.

    patterns = load_patterns()

    from ubs_core.cache import CapturingSink, ScanCache, hash_rules_dir

    cache = ScanCache(
        lang="golang",
        project_dir=args.project_dir or args.project or ".",
        skip=args.skip,
        custom_rules=args.ast_rule_dir,
        execution_tools={"UBS_AST_GREP_BIN": "ast-grep"} if args.ast_rule_dir or args.custom_rules else None,
        extra=(f"new_analyzers={args.enable_new_analyzers};package_inputs={_package_cache_context(files)};"
               f"skip_type_narrowing={os.environ.get('UBS_SKIP_TYPE_NARROWING', '')};"
               f"custom_rules={hash_rules_dir(args.custom_rules) if args.custom_rules else ''}"),
    )
    cached_findings, files_to_scan = cache.partition_files(files)
    files_to_scan = _expand_package_misses(files, cached_findings, files_to_scan, cache)

    capturing_sink = None
    suppressions = SourceSuppressions("golang")
    ast_tally: Counter = Counter()
    ast_matches: dict[str, list[dict]] = {}
    # Every analysis layer that could not complete appends here, so a scan that
    # did not finish is never reported as a finished one (#111).
    scan_errors: list[str] = []
    if files_to_scan:
        from ubs_core.prefilter import build_prefilter_index, run_prefilter
        from ubs_core.registry import analyzers_for_lang
        from ubs_core.go_rules import _RULES

        go_analyzers = [a.name for a in analyzers_for_lang("go", errors=scan_errors)]
        ast_rules_input = list(_RULES)
        if args.ast_rule_dir:
            rules_dir = Path(args.ast_rule_dir)
            for rf in rules_dir.glob("*.yml"):
                if rf.name.startswith(("sgconfig", "sgbase")):
                    continue
                try:
                    text = rf.read_text(encoding="utf-8", errors="ignore")
                    id_m = re.search(r"id:\s*(\S+)", text)
                    rid = id_m.group(1) if id_m else rf.stem
                    ast_rules_input.append((rid, text))
                except OSError:
                    pass

        prefilter_index = build_prefilter_index(
            ast_rules=ast_rules_input,
            patterns=patterns,
            analyzers=go_analyzers,
            lang="go",
        )
        prefilter_res = run_prefilter(files_to_scan, prefilter_index)

        capturing_sink = CapturingSink()
        counters = scan_patterns(patterns, files_to_scan, capturing_sink, skip, prefilter=prefilter_res)
        run_detectors(files_to_scan, capturing_sink, skip)
        run_analyzers(files_to_scan, capturing_sink, skip, enable_new=args.enable_new_analyzers,
                      prefilter=prefilter_res, errors=scan_errors)
        if args.ast_rule_dir:
            from ubs_core.go_ast import scan_all

            ast_files = prefilter_res.ast_files if not prefilter_res.is_bypass else files_to_scan
            ast_tally, ast_matches = scan_all(
                Path(args.ast_rule_dir), ast_files, AST_CONSUMPTION, capturing_sink,
                skip=skip, slug_for_category=slug_for_category, errors=scan_errors,
            )
        for record in computed_checks(files_to_scan, ast_matches, skip, single_file):
            capturing_sink.write(json.dumps(record, ensure_ascii=False) + "\n")
        if args.custom_rules:
            from ubs_core.external_tools import scan_custom_rules
            scan_custom_rules(args.custom_rules, files_to_scan, capturing_sink, "go", scan_errors)
        # An incomplete analysis must never become the cached answer: the next
        # run would hit the cache and report the findings this one could not
        # produce as a clean, finished scan (#111).
        if not scan_errors:
            cache.store_scanned_files(files_to_scan, {
                path: suppressions.filter(records) for path, records in capturing_sink.by_file.items()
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

    ast_records: list[dict] = []
    with open(args.sink, "w", encoding="utf-8") as sink_file:
        for f in files:
            recs = cached_findings.get(f)
            if recs is None and capturing_sink is not None:
                recs = capturing_sink.get_for_file(f)
            if recs:
                for cached_record in suppressions.filter(recs):
                    record = dict(cached_record)
                    is_ast = record.pop("_ast_pack", False)
                    report_only = record.pop("_report_only", False)
                    if is_ast:
                        ast_records.append(record)
                    if not report_only:
                        sink_file.write(json.dumps(record, ensure_ascii=False) + "\n")

    cache_file = os.environ.get("UBS_CACHE_FILE") or (os.path.splitext(args.sink)[0] + ".cache")
    cache.write_stats(cache_file)

    lifecycle_complete = False
    if args.lifecycle_helper is not None and 17 not in skip:
        before = len(scan_errors)
        lifecycle_records = run_lifecycle(args.lifecycle_helper, selected_files,
                                          args.project_dir, args.go_timeout, scan_errors)
        lifecycle_complete = len(scan_errors) == before
        with open(args.sink, "a", encoding="utf-8") as sink_file:
            for record in suppressions.filter(lifecycle_records):
                sink_file.write(json.dumps(record, ensure_ascii=False) + "\n")

    external_tools = []
    if args.go_tools and 18 not in skip:
        from ubs_core.external_tools import scan_go_tools
        tool_sink = CapturingSink()
        external_tools = scan_go_tools(selected_files, tool_sink, args.project_dir,
                                      args.test_pkgs, args.go_timeout, scan_errors)
        with open(args.sink, "a", encoding="utf-8") as sink_file:
            for records in tool_sink.by_file.values():
                for record in suppressions.filter(records):
                    sink_file.write(json.dumps(record, ensure_ascii=False) + "\n")

    # The sink is the single source of truth: recount severities from it so
    # every layer (patterns, detectors, analyzers, ast, computed) is
    # reflected in totals.
    counters = {"critical": 0, "warning": 0, "info": 0}
    with Path(args.sink).open(encoding="utf-8") as stream:
        for record in iter_ndjson_lines(stream, args.sink):
            severity = record.get("severity", "info")
            counters[severity] = counters.get(severity, 0) + 1

    exit_code = 1 if counters["critical"] else 0
    if args.fail_on_warning and (counters["critical"] + counters["warning"]) > 0:
        exit_code = 1
    # Incompleteness dominates severity: a scan that could not finish must not
    # be reported as a finished scan, whatever it happened to find (#111).
    if scan_errors:
        exit_code = 2

    if args.json_out:
        records = read_ndjson(args.sink)
        import datetime

        doc = {
            "language": "golang",
            "project": args.project or args.project_dir,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": len(files),
            "critical": counters["critical"],
            "warning": counters["warning"],
            "info": counters["info"],
            "version": args.version,
            "status": "partial" if scan_errors else "ok",
            "findings": records,
        }
        if scan_errors:
            doc["module_error"] = "ANALYZER_ERROR"
            doc["message"] = (
                "Go analysis did not complete: " + "; ".join(scan_errors[:5])
            )[:500]
        profile_data = {
            "files_considered": prefilter_res.files_considered if files_to_scan else len(files),
            "files_after_prefilter": prefilter_res.files_after_prefilter if files_to_scan else 0,
            "prefilter_ms": prefilter_res.prefilter_ms if files_to_scan else 0,
            "cache_hits": cache.stats["hits"],
            "cache_misses": cache.stats["misses"],
            "cache_hit_rate": cache.stats["hit_rate"],
        }
        if os.environ.get("UBS_PROFILE") == "1":
            doc["profile"] = profile_data
        extras = doc.get("extras", {}) if isinstance(doc.get("extras"), dict) else {}
        extras["profile"] = profile_data
        extras["ast_findings"] = ast_records
        extras["external_tools"] = external_tools
        doc["extras"] = extras
        Path(args.json_out).write_text(json.dumps(doc, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.tally_out:
        Path(args.tally_out).write_text(
            json.dumps(dict(sorted(ast_tally.items())), ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if args.text_out:
        _render_text(args, files, counters, scan_errors, external_tools, lifecycle_complete)

    for problem in scan_errors:
        sys.stderr.write(f"ubs-golang: analysis incomplete: {problem}\n")
    sys.stderr.write(json.dumps({"counters": counters, "patterns": len(patterns),
                                 "ast_rules": len(ast_tally),
                                 "prefilter": prefilter_res.to_dict(),
                                 "cache": cache.stats,
                                 "errors": scan_errors}) + "\n")
    return exit_code


# AST consumption table (ubs_core.go_ast): rule id -> [(category, severity,
# legacy print_finding title), …]. Sources are the category blocks
# (ubs-golang.sh 4942-7932). Rules absent here are tally-only (category 16
# inventory, category 20's already-counted rules excepted) or computed.
AST_CONSUMPTION: dict[str, list[tuple[int, str, str]]] = {
    # Cat 1
    "go.goroutine-in-loop": [(1, "info", "goroutine launches inside loops")],
    "go.loop-var-capture": [(1, "warning", "Loop variable captured by goroutine closure")],
    "go.loop-var-capture-for": [(1, "warning", "For-loop variable captured by goroutine closure")],
    "go.waitgroup-add-no-done": [(1, "info", "WaitGroup.Add without nearby Done (AST heuristic)")],
    "go.resource.ticker-no-stop": [(1, "warning", "Ticker created without Stop (AST)")],
    "go.async.goroutine-err-no-check": [(1, "warning", "goroutine body ignores returned error")],
    # Cat 2
    "go.select-no-default": [(2, "info", "select without default (check for intended blocking/timeouts)")],
    # Cat 3
    "go.context.cancel-defer-in-if": [(3, "warning", "cancel() deferred conditionally inside if after context.With* (prefer unconditional defer cancel())")],
    "go.context-without-cancel": [(3, "warning", "context.With* assigns cancel but no defer cancel() in containing scope (AST heuristic)")],
    "go.http-handler-background": [(3, "warning", "Use r.Context() instead of context.Background() in handlers")],
    "go.context-todo": [(3, "info", "context.TODO() present - ensure it\u2019s not shipping to prod")],
    # Cat 4
    "go.http-default-client": [(4, "info", "Default http.Client without Timeout")],
    "go.http-client-without-timeout": [(4, "warning", "http.Client constructed without Timeout")],
    "go.http-client-without-transport": [(4, "info", "http.Client created without explicit Transport")],
    "go.http-transport-missing-timeouts": [(4, "info", "http.Transport missing key timeouts")],
    "go.http-server-no-timeouts": [(4, "info", "http.Server lacks timeouts")],
    "go.http-newrequest-without-context": [(4, "info", "Prefer http.NewRequestWithContext")],
    "go.http.defer-body-close-delayed": [(4, "info", "defer resp.Body.Close() placed late after success (early returns between may leak connections)")],
    "go.http.defer-body-before-err-check": [
        (4, "critical", "defer resp.Body.Close() before checking err"),
        (20, "critical", "defer resp.Body.Close() before checking err"),
    ],
    "go.tls-minversion-missing": [(4, "info", "tls.Config without MinVersion")],
    # Cat 5
    "go.defer-in-loop": [(5, "warning", "defer inside loops")],
    "go.defer-close-before-err-check": [
        (5, "critical", "defer Close() before checking err"),
        (20, "critical", "defer file.Close() before checking err"),
    ],
    "go.sql.defer-rows-close-before-err-check": [
        (5, "critical", "defer rows.Close() before checking err"),
        (20, "critical", "defer rows.Close() before checking err"),
    ],
    "go.sql.defer-rows-close-delayed": [(5, "info", "defer rows.Close() is placed late after a successful Query (early returns between may leak rows/conn)")],
    "go.sql.defer-rollback-before-err-check": [(5, "critical", "defer tx.Rollback() occurs before checking err; tx may be nil/stale")],
    "go.sql.begin-without-defer-rollback": [
        (5, "warning", "Transaction begun without a deferred tx.Rollback()"),
        (21, "info", "Tx begun without deferred rollback"),
    ],
    "go.sql.defer-rollback-delayed": [(5, "warning", "defer tx.Rollback() is placed late after Begin (early returns between may skip rollback)")],
    "go.time-tick": [(5, "warning", "time.Tick leaks; prefer NewTicker")],
    "go.resource.timer-not-drained": [(5, "info", "time.NewTimer channel never drained")],
    # Cat 6
    "go.write-error-ignored": [(6, "info", "Write(...) error ignored via blank identifier (AST)")],
    "go.http.responsewriter-write-ignored": [(6, "info", "http.ResponseWriter.Write(...) return values discarded (AST)")],
    "go.fmt.fprintf-error-ignored": [(6, "info", "fmt.Fprintf return error ignored (AST)")],
    "go.json.encode-error-ignored": [(6, "warning", "json.NewEncoder(...).Encode(...) error ignored (AST)")],
    "go.template.execute-error-ignored": [(6, "warning", "template Execute(...) error ignored (AST)")],
    "go.iferr-empty": [(6, "warning", "Empty if err != nil { } blocks")],
    "go.iferr-return-nil": [(6, "critical", "err checked but dropped (return nil)")],
    "go.err-shadow": [(6, "info", "err shadowed via :=; ensure correct error is checked")],
    "go.panic-call": [(6, "warning", "panic used; prefer errors in libraries")],
    "go.recover-not-in-defer": [(6, "warning", "recover() outside defer is ineffective")],
    # Cat 7
    "go.json-decode-without-disallow": [(7, "info", "Consider Decoder.DisallowUnknownFields()")],
    "go.json.decoder-unbounded-body": [(7, "info", "Request JSON decode without MaxBytesReader (DOS risk)")],
    # Cat 8
    "go.ioutil-deprecated": [(8, "info", "Replace ioutil.* with io/os equivalents")],
    "go.close-error-ignored": [(8, "info", "Deferred Close() without checking error")],
    # Cat 9 (computed: tls-insecure-skip, exec-sh-c)
    "go.exec-command-without-context": [(9, "info", "Prefer exec.CommandContext(ctx, ...)")],
    "go.exec-strings-fields": [(9, "warning", "exec.Command called with strings.Fields(...); verify argument safety")],
    "go.sql-dynamic-string": [(9, "warning", "Potential dynamic SQL strings reaching Exec/Query")],
    # Cat 11
    "go.dot-import": [(11, "warning", "dot-imports found")],
    "go.blank-import": [(11, "info", "blank imports present")],
    # Cat 15
    "go.interface-empty": [(15, "info", "Prefer 'any' over 'interface{}'")],
    # Cat 21
    "go.sql.rows-err-not-checked": [(21, "info", "rows.Next loop without rows.Err() check")],
    # Cat 22
    "go.http-client-close-idle-missing": [(22, "info", "Consider CloseIdleConnections() during shutdown")],
}


if __name__ == "__main__":
    raise SystemExit(main())
