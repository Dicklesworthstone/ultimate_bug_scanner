"""ubs_core.js_scan — contract-v2 orchestrator for the JavaScript/TS module (bead 0xjg.4).

Replaces the legacy module's ~350-400 process spawns with ONE python process:

    python3 -m ubs_core.js_scan --files-from <nul-list> --sink <ndjson> \
        [--project-dir DIR] [--skip 1,2,3] [--ast-rule-dir DIR]

Layers, in order:
1. Pattern layer — regex categories aggregated from ubs_core.js_patterns.*
   (one Pattern per legacy rg pipeline; shared lexical and statement-interval
   suppression applies to the exact pattern rule before threshold counts).
2. Analyzer layer — registered ubs_core analyzers for javascript
   (taint_js, guards_js, ctcompare_js, the 15 async detectors) via run(ctx).
3. ast-grep layer — the consolidated rule packs (≤ 3 `scan -c` invocations)
   via ubs_core.js_ast.scan_all; only SEVERITY_MAP ids are counted (the rest
   of the pack is an informational dump in legacy), async rules downgrade to
   info unless --fail-on-warning (GH #93 / ubs-js.sh 293-296).

Sink record (one JSON object per line, K2 schema):
    {rule, category_id, path, line, col, severity, message, suppressed}
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence

from ubs_core.registry import RunContext
from ubs_core.io import iter_ndjson
from ubs_core.suppression import SourceSuppressions, SuppressionIndex

MARKER = "ubs:ignore"
_PATTERN_CACHE_KIND = "_ubs_js_pattern"
# The file list also carries routed manifests (package-lock.json, yarn.lock,
# pnpm-lock.yaml, .env, ...). The regex code patterns describe JS/TS syntax;
# run over a lockfile they read base64 padding ("sha512-...==") as loose
# equality (GH #149), and manifest text must not gate or suppress rules for
# real source either. Only source files feed the pattern pool.
DEFAULT_SOURCE_EXTS = ("js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts")


def source_suffixes(extra_csv: str = "") -> frozenset[str]:
    """Suffixes treated as JS/TS source: the module defaults plus --include-ext."""
    names = list(DEFAULT_SOURCE_EXTS) + extra_csv.split(",")
    return frozenset("." + name.strip().lstrip(".").lower() for name in names if name.strip().lstrip("."))

_CATEGORY_SLUGS = {
    1: "null-undefined", 2: "equality", 3: "proto-object", 4: "type-coercion",
    5: "async", 6: "error-handling", 7: "security", 8: "function-scope",
    9: "parsing", 10: "control-flow", 11: "debug", 12: "perf",
    13: "vars", 14: "code-quality", 15: "regex", 16: "dom",
    17: "typescript", 18: "node", 19: "resource-lifecycle",
}

# Legacy print_finding "good" notes per category (emitted when the category
# produced no findings at all).
_GOOD_LINES = {
    "null-undefined": "Deep property chains are guarded",
    "async": "All async operations appear protected",
    "error-handling": "Error handling looks solid",
    "resource-lifecycle": "Resource lifecycle appears balanced",
}

# Legacy print_header titles, in category order (rendered before a section).
_SECTION_HEADERS = {
    1: "NULL SAFETY & DEFENSIVE PROGRAMMING",
    2: "MATH & ARITHMETIC PITFALLS",
    3: "ARRAY & COLLECTION SAFETY",
    4: "TYPE COERCION & COMPARISON TRAPS",
    5: "ASYNC/AWAIT & PROMISE PITFALLS",
    6: "ERROR HANDLING ANTI-PATTERNS",
    7: "SECURITY VULNERABILITIES",
    8: "FUNCTION & SCOPE ISSUES",
    9: "PARSING & TYPE CONVERSION BUGS",
    10: "CONTROL FLOW GOTCHAS",
    11: "DEBUGGING & PRODUCTION CODE",
    12: "MEMORY LEAKS & PERFORMANCE",
    13: "VARIABLE & SCOPE ISSUES",
    14: "CODE QUALITY MARKERS",
    15: "REGEX & STRING SAFETY",
    16: "DOM MANIPULATION SAFETY",
    17: "TYPESCRIPT STRICTNESS",
    18: "NODE.JS I/O & MODULES",
    19: "RESOURCE LIFECYCLE CORRELATION",
}

# Legacy print_subheader texts that manifest cases assert.
_SUBHEADERS = {
    5: {"js.hooks.": "React hooks dependency analysis"},
    7: {
        "js.taint.": "Lightweight taint analysis",
        "javascript.taint.": "Lightweight taint analysis",
    },
}


def slug_for_category(category: int) -> str:
    return _CATEGORY_SLUGS.get(category, f"cat{category}")


@dataclass(frozen=True)
class Pattern:
    """One legacy rg pipeline: a category-scoped regex with count thresholds.

    thresholds is a descending list of (min_count_exclusive, severity): the
    first entry whose count > min_count wins; when none match, the category
    reports nothing — mirroring the legacy `warning >15 / info >0` ladders.
    gate_regex expresses legacy project-wide preconditions (e.g. an Express
    import must exist somewhere before req.body patterns count);
    suppress_when_regex expresses count-comparison silences (e.g. parsers
    present anywhere silences the no-parser finding).
    """

    category: int
    rule_id: str
    title: str
    regex: re.Pattern[str]
    thresholds: tuple[tuple[int, str], ...]
    case_insensitive: bool = False
    exclude_regex: re.Pattern[str] | None = None  # legacy `grep -v` post-filters
    # Spans blanked (same-length spaces) before `regex` runs, so an idiom that
    # would otherwise match is invisible while the rest of the line still counts.
    mask_regex: re.Pattern[str] | None = None
    gate_regex: re.Pattern[str] | None = None  # legacy project-wide precondition
    suppress_when_regex: re.Pattern[str] | None = None  # legacy project-wide count-comparison
    # Match against executable code only: comments, string and template text
    # and regex literals are blanked (``${...}`` bodies stay visible), so an
    # operator rule cannot fire on `'pkg==1.0'` or `// a == b` (GH #157).
    # scan_patterns skips the masker for files whose raw text has no match.
    # That is exact unless blanking creates a match, which needs a regex that
    # accepts whitespace where a comment sat: `x == /* c */ 0.5` against
    # `==\s*[0-9]` matches only once the comment is blank. When that is the
    # file's only candidate the file is skipped and the match is missed, as
    # it was before code_only; any other raw match brings the code view in.
    code_only: bool = False

    def __post_init__(self) -> None:
        if self.case_insensitive:
            object.__setattr__(self, "regex", re.compile(
                self.regex.pattern, self.regex.flags | re.IGNORECASE,
            ))


def _mask_spans(text: str, mask: re.Pattern[str]) -> str:
    """Blank every `mask` match with spaces of the same length, so offsets and
    line numbers of the masked text are identical to the original."""
    return mask.sub(lambda m: " " * (m.end() - m.start()), text)


def code_view(text: str) -> str:
    """Offset-preserving copy of JS/TS source with all non-code blanked."""
    from ubs_core.analyzers.spec_division import _mask_non_code
    try:
        masked = _mask_non_code(text)
    except Exception:  # a masker failure must not lose the rule
        return text
    # Every reported line number and sample comes from the raw text at the
    # same offsets; a length change would misplace them, so raw is safer.
    return masked if len(masked) == len(text) else text


def iter_matches(
    pattern: Pattern, text: str, raw_text: str | None = None,
    *, source_index: SuppressionIndex | None = None,
) -> Iterable[tuple[int, str]]:
    """Yield (line_number, line_text) for matches, skipping excluded lines.

    ``text`` is the view the regex and the exclude_regex post-filter run
    against (the code view for code_only patterns, so `// prefer ===` cannot
    drop a real `==` on the same line); ``raw_text`` is the original source
    used for the shared source suppression index and the reported line. Both
    views and any mask_regex blanking share one coordinate system. Callers
    scanning a file across patterns reuse its source index.
    """
    source = raw_text if raw_text is not None else text
    if source_index is None:
        source_index = SourceSuppressions("javascript").index("<inline>", source)
    haystack = text if pattern.mask_regex is None else _mask_spans(text, pattern.mask_regex)
    for match in pattern.regex.finditer(haystack):
        line_no = source.count("\n", 0, match.start()) + 1
        line_start = source.rfind("\n", 0, match.start()) + 1
        line_end = source.find("\n", match.start())
        if line_end == -1:
            line_end = len(source)
        line_text = source[line_start:line_end]
        if source_index.is_suppressed(line_no, pattern.rule_id):
            continue
        if pattern.exclude_regex is not None and pattern.exclude_regex.search(text[line_start:line_end]):
            continue
        yield line_no, line_text.strip()[:240]


def resolve_severity(pattern: Pattern, count: int) -> str | None:
    for min_count, severity in pattern.thresholds:
        if count > min_count:
            return severity
    return None


def scan_patterns(
    patterns: Sequence[Pattern],
    files: Sequence[Path],
    sink,
    skip: set[int],
    prefilter: Any = None,
    *,
    defer_global_checks: bool = False,
) -> dict[str, int]:
    """Run every pattern over the file list, writing sink records.

    Legacy parity semantics: counts are DISTINCT MATCHING LINES across the
    whole file list (rg prints each matching line once), and severity is
    resolved ONCE per pattern from that project-wide count — every record of
    a category carries the same severity, so summed counters equal the
    legacy print_finding buckets. Patterns with gate_regex stay silent unless
    some file in the list satisfies the gate; patterns with
    suppress_when_regex go silent when any file satisfies it.

    Returns severity counters ({"critical": n, "warning": n, "info": n}).
    The cache-backed path retains source-local matches and condition facts
    with ``defer_global_checks``; selected-input reconciliation sets their
    severity only after combining cached and freshly scanned files.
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
    code_views: dict[Path, str] = {}
    suppressions = SourceSuppressions("javascript")
    source_indexes = {path: suppressions.index(path, text) for path, text in texts.items()}
    for pattern in active:
        if defer_global_checks:
            if pattern.gate_regex is not None or pattern.suppress_when_regex is not None:
                # A file with no candidate match can still enable or suppress
                # another file's findings. Retain its context independently.
                for path, text in texts.items():
                    sink.write(json.dumps({
                        "rule": pattern.rule_id,
                        "path": str(path),
                        _PATTERN_CACHE_KIND: "context",
                        "gate": bool(pattern.gate_regex is not None
                                     and pattern.gate_regex.search(text)),
                        "suppress": bool(pattern.suppress_when_regex is not None
                                         and pattern.suppress_when_regex.search(text)),
                    }, ensure_ascii=False) + "\n")
        else:
            if pattern.gate_regex is not None and not any(
                pattern.gate_regex.search(text) for text in texts.values()
            ):
                continue
            if pattern.suppress_when_regex is not None and any(
                pattern.suppress_when_regex.search(text) for text in texts.values()
            ):
                continue
        hits: list[tuple[Path, int, str]] = []
        seen: set[tuple[Path, int]] = set()
        for path, text in texts.items():
            if prefilter is not None and pattern.rule_id not in prefilter.candidate_rules_for(path):
                continue
            scan_text = text
            if pattern.code_only:
                if not pattern.regex.search(text):
                    continue  # no candidate to blank away (see Pattern.code_only)
                if path not in code_views:
                    code_views[path] = code_view(text)
                scan_text = code_views[path]
            for line_no, line_text in iter_matches(
                pattern, scan_text, text, source_index=source_indexes[path],
            ):
                key = (path, line_no)
                if key in seen:
                    continue
                seen.add(key)
                hits.append((path, line_no, line_text))
        if not hits:
            continue
        severity = None if defer_global_checks else resolve_severity(pattern, len(hits))
        if severity is None and not defer_global_checks:
            continue
        if severity is not None:
            counters[severity] = counters.get(severity, 0) + len(hits)
        for path, line_no, line_text in hits:
            record = {
                "rule": pattern.rule_id,
                "category_id": f"js.{slug_for_category(pattern.category)}",
                "path": str(path),
                "line": line_no,
                "col": 1,
                "severity": severity,
                "message": f"{pattern.title} — {line_text}",
                "suppressed": False,
            }
            if defer_global_checks:
                record[_PATTERN_CACHE_KIND] = "match"
            sink.write(json.dumps(record, ensure_ascii=False) + "\n")
    return counters


def reconcile_pattern_records(
    patterns: Sequence[Pattern], records: Callable[[], Iterable[dict]],
) -> Iterable[dict]:
    """Evaluate pattern thresholds and conditions for this complete selection.

    Cache source-local facts, including currently silent matches, rather than
    another invocation's final decision. Other analysis layers pass through.
    """
    pattern_by_id = {pattern.rule_id: pattern for pattern in patterns}
    counts: dict[str, int] = {}
    gates: set[str] = set()
    suppressors: set[str] = set()
    for record in records():
        rule = record.get("rule", "")
        kind = record.get(_PATTERN_CACHE_KIND)
        if kind == "context":
            if record.get("gate"):
                gates.add(rule)
            if record.get("suppress"):
                suppressors.add(rule)
        elif kind == "match":
            counts[rule] = counts.get(rule, 0) + 1

    severities: dict[str, str | None] = {}
    for rule, count in counts.items():
        pattern = pattern_by_id.get(rule)
        if pattern is None:
            continue
        if pattern.gate_regex is not None and rule not in gates:
            continue
        if pattern.suppress_when_regex is not None and rule in suppressors:
            continue
        severities[rule] = resolve_severity(pattern, count)

    for record in records():
        kind = record.get(_PATTERN_CACHE_KIND)
        if kind == "context":
            continue
        if kind == "match":
            severity = severities.get(record.get("rule", ""))
            if severity is None:
                continue
            record = dict(record)
            record.pop(_PATTERN_CACHE_KIND)
            record["severity"] = severity
        yield record


def load_patterns() -> list[Pattern]:
    """Aggregate PATTERNS from every ubs_core.js_patterns.* module."""
    import importlib
    import pkgutil

    from ubs_core import js_patterns

    patterns: list[Pattern] = []
    for module_info in pkgutil.iter_modules(js_patterns.__path__):
        if module_info.name.startswith("_"):
            continue
        module = importlib.import_module(f"ubs_core.js_patterns.{module_info.name}")
        patterns.extend(getattr(module, "PATTERNS", []))
    return patterns


def _write_summary(path: str | Path, doc: dict, records: Iterable[dict]) -> None:
    """Write the complete report without collecting its finding stream."""
    with Path(path).open("w", encoding="utf-8") as stream:
        stream.write("{")
        for index, (key, value) in enumerate(doc.items()):
            if index:
                stream.write(", ")
            stream.write(json.dumps(key) + ": ")
            if key == "findings":
                stream.write("[")
                for record_index, record in enumerate(records):
                    if record_index:
                        stream.write(", ")
                    stream.write(json.dumps(record, ensure_ascii=False))
                stream.write("]")
            else:
                stream.write(json.dumps(value, ensure_ascii=False))
        stream.write("}\n")


def _record_category(finding: dict) -> int | None:
    """Map an analyzer finding's rule id to its legacy category number."""
    rule = str(finding.get("rule", ""))
    if rule.startswith(("js.async.", "javascript.async.")):
        return 5
    if rule.startswith(("js.security.", "javascript.security.", "js.taint.", "javascript.taint.")):
        return 7
    if rule.startswith("javascript.ctcompare."):
        return 7
    if rule.startswith("javascript.guards."):
        return 1
    if rule.startswith("js.hooks."):
        return 5
    for num, slug in _CATEGORY_SLUGS.items():
        if rule.startswith(f"js.{slug}."):
            return num
    if rule.startswith("javascript.control-flow."):
        return 10
    if rule.startswith("javascript.function-scope."):
        return 8
    # An analyzer that states its category outright (js.<slug>) is believed:
    # the number is what --skip and the text renderer work in.
    category_id = str(finding.get("category_id", ""))
    if category_id.startswith("js."):
        slug = category_id[3:]
        for num, known in _CATEGORY_SLUGS.items():
            if known == slug:
                return num
    return None


def run_analyzers(
    files: Sequence[Path],
    sink,
    skip: set[int] | None = None,
    prefilter: Any = None,
    errors: list[str] | None = None,
    semantic_errors: list[str] | None = None,
) -> None:
    """Run registered javascript analyzers (taint, guards, ctcompare, async).

    Every failure is appended to ``errors``. A bounded-analysis limit
    (``AnalysisLimit``) is also appended to ``semantic_errors``, so callers
    can tell a coverage boundary from broken analysis machinery.
    """
    from ubs_core.taint_flow import AnalysisLimit
    from ubs_core import analyzers  # noqa: F401  (populate registry)
    from ubs_core.registry import analyzers_for_lang

    hook_suppressions = SourceSuppressions("javascript")
    for analyzer in analyzers_for_lang("javascript"):
        if prefilter is not None and analyzer.name != 'taint_js':
            target_files = prefilter.filter_files_for_analyzer(analyzer.name, files)
        else:
            target_files = list(files)
        if not target_files:
            continue
        ctx = RunContext(lang="javascript", files=target_files)
        try:
            for finding in analyzer.run(ctx):
                if skip and _record_category(finding) in skip:
                    continue
                # The legacy hook detector returns raw findings. Apply the public
                # rule-scoped comment contract before publishing or caching them;
                # its underlying detector and raw parity checks remain unchanged.
                if analyzer.name == "spec_hooks" and hook_suppressions.is_suppressed(
                    str(finding.get("path", "")),
                    int(finding.get("line", 0) or 0),
                    str(finding.get("rule", "")),
                ):
                    continue
                sink.write(json.dumps({
                    "rule": finding.get("rule", ""),
                    "category_id": finding.get("category_id", "js.security"),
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
            # Preserve findings already emitted and let the other analyzers
            # finish. Every exception, including a programming defect, remains
            # an explicit failed scan; it cannot become a cached clean result.
            problem = f"{analyzer.name}: {type(exc).__name__}: {str(exc)[:350]}"
            errors.append(problem)
            if semantic_errors is not None and isinstance(exc, AnalysisLimit):
                semantic_errors.append(problem)


def execution_status(errors: Sequence[str], semantic_errors: Sequence[str]) -> tuple[str, str]:
    """Module error code and message prefix for an incomplete scan.

    Both kinds are partial and exit 2. Only a run whose every failure is a
    bounded-analysis limit is a coverage boundary (ANALYSIS_INCOMPLETE); any
    crash, AST-tool or infrastructure failure keeps ANALYZER_ERROR.
    """
    if errors and len(semantic_errors) == len(errors):
        return "ANALYSIS_INCOMPLETE", "JavaScript semantic coverage is incomplete: "
    return "ANALYZER_ERROR", "JavaScript analysis did not complete: "


def _expand_module_misses(graph, files, cached_findings, files_to_scan, cache):
    """Reanalyze a selected import component when either endpoint changes.

    A source can live in a caller while the reported sink lives in its helper.
    Invalidation is therefore bidirectional, not just importer -> dependency.
    Unrelated components retain normal per-file and directory-cache hits.
    """
    changed = {path.resolve() for path in files_to_scan}
    invalid = set()
    for component in graph.components():
        members = {module.path for module in component}
        if members & changed:
            invalid.update(members)
    for path in files:
        if path.resolve() in invalid:
            cached_findings.pop(path, None)
    pending = [path for path in files if path not in cached_findings]
    hits, total = len(cached_findings), len(files)
    cache.stats.update(hits=hits, misses=len(pending), total=total,
                       hit_rate=round(hits / total, 4) if total else 0.0)
    return pending


def _render_text(args, files: Sequence[Path], counters: dict[str, int],
                 errors: Sequence[str] = (), semantic_errors: Sequence[str] = ()) -> None:
    """Render the legacy-format text report from the NDJSON sink."""
    import datetime

    try:
        from ubs_core.js_rules import REMEDIATION_MAP, SUMMARY_MAP
    except ImportError:
        SUMMARY_MAP, REMEDIATION_MAP = {}, {}

    by_rule: dict[str, list[dict]] = {}
    rule_counts: dict[str, int] = {}
    categories_with_records: set[str] = set()
    for rec in iter_ndjson(args.sink):
        rule = rec["rule"]
        rule_counts[rule] = rule_counts.get(rule, 0) + 1
        categories_with_records.add(rec.get("category_id", "").rsplit(".", 1)[-1])
        samples = by_rule.setdefault(rule, [])
        cap = 25 if rule.endswith("sql-injection") else 5
        if len(samples) < cap:
            samples.append(rec)

    lines = [
        f"UBS module: js (contract v2) — {args.project or args.project_dir}",
        f"Files scanned: {len(files)}",
    ]
    if errors:
        code, prefix = execution_status(errors, semantic_errors)
        lines.append(f"Partial: [{code}] {prefix}" + "; ".join(errors[:3])[:350])
    ordered_rules = sorted(
        by_rule,
        key=lambda rule: (by_rule[rule][0].get("category_id", ""), rule),
    )
    current_section = None
    emitted_subheaders: set[str] = set()
    for rule in ordered_rules:
        recs = by_rule[rule]
        category_id = recs[0].get("category_id", "")
        section = None
        subheader = None
        category_num = _record_category(recs[0])
        if category_num is not None:
            section = _SECTION_HEADERS.get(category_num)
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
        title = SUMMARY_MAP.get(rule, rule)
        lines.append(f"[{severity}] {title} ({rule_counts[rule]} found) — {rule}")
        remediation = REMEDIATION_MAP.get(rule)
        if remediation:
            lines.append(f"    {remediation}")
        cap = 25 if rule.endswith("sql-injection") else 5
        for rec in recs[:cap]:
            lines.append(f"    {rec['path']}:{rec['line']}  {rec['message'][:180]}")

    # Legacy "good" notes (print_finding "good") for emit groups whose
    # category produced no findings at all.
    for num, slug in _CATEGORY_SLUGS.items():
        good = _GOOD_LINES.get(slug)
        if not errors and good and slug not in categories_with_records:
            lines.append(f"good: {good}")

    lines += [
        f"Critical issues: {counters['critical']}",
        f"Warning issues: {counters['warning']}",
        f"Info items: {counters['info']}",
        f"Report generated: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
    ]
    Path(args.text_out).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ubs_core.js_scan")
    parser.add_argument("--files-from", default="-", help="NUL-separated file list ('-' = stdin)")
    parser.add_argument("--sink", required=True, help="NDJSON findings sink path")
    parser.add_argument("--project-dir", default="", help="base dir for relative sink paths")
    parser.add_argument("--skip", default="", help="comma-separated category numbers to skip")
    parser.add_argument("--ast-rule-dir", default="", help="consolidated ast-grep rule dir (sgconfig-*.yml + manifest.json)")
    parser.add_argument("--text-out", default="", help="write the legacy-format text report here")
    parser.add_argument("--json-out", default="", help="write the UBS summary JSON document here")
    parser.add_argument("--defer-findings", action="store_true",
                        help="write JSON metadata only; the module finalizes findings after its bridges")
    parser.add_argument("--project", default="", help="project path recorded in the json summary")
    parser.add_argument("--version", default="", help="module version recorded in the json summary")
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument("--source-ext", default="",
                        help="extra comma-separated source extensions (the module's --include-ext)")
    args = parser.parse_args(argv)

    if args.files_from in ("-", ""):
        data = sys.stdin.buffer.read()
    else:
        data = Path(args.files_from).read_bytes()
    entries = data.split(b"\0") if b"\0" in data else data.splitlines()
    files = [Path(raw.decode("utf-8", "surrogateescape")) for raw in entries if raw.strip()]
    skip = {int(part) for part in args.skip.split(",") if part.strip().isdigit()}

    patterns = load_patterns()

    from ubs_core.cache import CapturingSink, ScanCache
    from ubs_core.js_modules import ModuleGraph
    module_graph = ModuleGraph(files)

    cache = ScanCache(
        lang="js",
        project_dir=args.project_dir or args.project or ".",
        skip=args.skip,
        custom_rules=args.ast_rule_dir,
        execution_tools={"UBS_AST_GREP_BIN": "ast-grep"} if args.ast_rule_dir else None,
        # Async AST findings are calibrated to info in non-strict mode.
        # Replaying those records in a strict scan would suppress its warning
        # exit; the reverse transition would retain inflated severities.
        extra=f"fail_on_warning={args.fail_on_warning};modules=component",
    )
    # Import topology keys each linked file's entry, not the whole selection:
    # a selection-wide key made every subset, superset or single-file scan
    # miss the cache for unrelated files.
    cache.file_contexts = {str(path): context for path, context in module_graph.file_contexts().items()}
    cached_findings, files_to_scan = cache.partition_files(files)
    files_to_scan = _expand_module_misses(module_graph, files, cached_findings, files_to_scan, cache)
    # Cache keys and invalidation now hold only paths and topology digests.
    # Release the source-bearing graph before the taint layer builds its own.
    del module_graph

    # Every analysis layer that could not complete appends here, so a scan that
    # did not finish is never reported as a finished one (#111).
    scan_errors: list[str] = []
    semantic_errors: list[str] = []  # The AnalysisLimit subset of scan_errors.
    capturing_sink = None
    if files_to_scan:
        from ubs_core.js_rules import _RULES
        from ubs_core.prefilter import build_prefilter_index, run_prefilter
        from ubs_core.registry import analyzers_for_lang
        from ubs_core import analyzers  # noqa: F401

        js_analyzers = [a.name for a in analyzers_for_lang("javascript")]
        ast_rules_input = list(_RULES)
        if args.ast_rule_dir:
            rules_dir = Path(args.ast_rule_dir) / "rules"
            if rules_dir.is_dir():
                for rf in rules_dir.glob("*.yml"):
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
            analyzers=js_analyzers,
            lang="js",
        )
        prefilter_res = run_prefilter(files_to_scan, prefilter_index)

        capturing_sink = CapturingSink()
        suffixes = source_suffixes(args.source_ext)
        source_files = [path for path in files_to_scan if path.suffix.lower() in suffixes]
        counters = scan_patterns(patterns, source_files, capturing_sink, skip,
                                 prefilter=prefilter_res, defer_global_checks=True)
        run_analyzers(files_to_scan, capturing_sink, skip, prefilter=prefilter_res, errors=scan_errors,
                      semantic_errors=semantic_errors)
        if args.ast_rule_dir:
            from ubs_core.js_ast import scan_all
            from ubs_core.js_rules import SEVERITY_MAP

            # Legacy calibration (emit_ast_rule_group): ONLY the ~19 mapped
            # ids are counted — the rest of the rule pack is an informational
            # dump. The declare -A severity map wins over YAML severity, and
            # every ASYNC_ERROR group rule downgrades to info unless
            # --fail-on-warning (ubs-js.sh 293-296 + 755-763).
            overrides: dict[str, str] = dict(SEVERITY_MAP)
            manifest_path = Path(args.ast_rule_dir) / "manifest.json"
            if manifest_path.is_file():
                try:
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    for rid, meta in manifest.items():
                        if isinstance(meta, dict) and meta.get("severity") and rid not in overrides:
                            overrides[rid] = meta["severity"]
                except (ValueError, OSError):
                    pass
            if not args.fail_on_warning:
                for rid, severity in list(overrides.items()):
                    if rid.startswith("js.async."):
                        overrides[rid] = "info"
            count_allowed = set(SEVERITY_MAP)
            rules_dir = Path(args.ast_rule_dir) / "rules"
            if rules_dir.is_dir():
                for rf in rules_dir.glob("*.yml"):
                    try:
                        for rline in rf.read_text(encoding="utf-8", errors="ignore").splitlines():
                            if rline.startswith("id:"):
                                count_allowed.add(rline.split(":", 1)[1].strip())
                                break
                    except OSError:
                        pass
            ast_files = prefilter_res.ast_files if not prefilter_res.is_bypass else files_to_scan
            if (Path(args.ast_rule_dir) / "sgconfig-custom.yml").is_file():
                # Arbitrary policies may be structural, multi-document or use
                # YAML aliases. Built-in literal hints cannot prove that a
                # file is irrelevant to them; let ast-grep select the grammar.
                ast_files = files_to_scan
            scan_all(Path(args.ast_rule_dir), ast_files, capturing_sink, overrides,
                     count_only=count_allowed, skip_categories=skip, errors=scan_errors)
        # An incomplete analysis must never become the cached answer: the next
        # run would hit the cache and report the findings this one could not
        # produce as a clean, finished scan (#111).
        if not scan_errors:
            cache.store_scanned_files(files_to_scan, capturing_sink.by_file)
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

    def selected_records():
        for path in files:
            records = cached_findings.get(path)
            if records is None and capturing_sink is not None:
                records = capturing_sink.by_file.get(str(path.resolve()), ())
            yield from records or ()

    with open(args.sink, "w", encoding="utf-8") as sink_file:
        for r in reconcile_pattern_records(patterns, selected_records):
            sink_file.write(json.dumps(r, ensure_ascii=False) + "\n")
    # Cache writes and global reconciliation are complete. The NDJSON sink
    # supplies counts and reports; their rendering needs no source collections.
    cached_findings.clear()
    capturing_sink = None

    cache_file = os.environ.get("UBS_CACHE_FILE") or (os.path.splitext(args.sink)[0] + ".cache")
    cache.write_stats(cache_file)

    # The sink is the single source of truth: recount severities from it so
    # every layer (patterns, analyzers, ast) is reflected in totals.
    counters = {"critical": 0, "warning": 0, "info": 0}
    for record in iter_ndjson(args.sink):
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
        import datetime

        doc = {
            "language": "js",
            "project": args.project or args.project_dir,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": len(files),
            "critical": counters["critical"],
            "warning": counters["warning"],
            "info": counters["info"],
            "version": args.version,
            "status": "partial" if scan_errors else "ok",
            "findings": None,
        }
        if scan_errors:
            code, prefix = execution_status(scan_errors, semantic_errors)
            doc["module_error"] = code
            doc["message"] = (prefix + "; ".join(scan_errors[:5]))[:500]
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
        doc["extras"] = extras
        _write_summary(args.json_out, doc, () if args.defer_findings else iter_ndjson(args.sink))

    if args.text_out:
        _render_text(args, files, counters, scan_errors, semantic_errors)

    for problem in scan_errors:
        sys.stderr.write(f"ubs-js: analysis incomplete: {problem}\n")
    sys.stderr.write(json.dumps({
        "counters": counters,
        "patterns": len(patterns),
        "prefilter": prefilter_res.to_dict(),
        "cache": cache.stats,
        "errors": scan_errors,
    }) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
