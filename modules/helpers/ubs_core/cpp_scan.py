"""ubs_core.cpp_scan — contract-v2 orchestrator for the C/C++ module (bead 0xjg.9).

Replaces the legacy module's hundreds of process spawns with ONE python
process:

    python3 -m ubs_core.cpp_scan --files-from <nul-list> --sink <ndjson> \
        [--project-dir DIR] [--skip 1,2,3]

Layers, in order:
1. Pattern layer — regex categories aggregated from ubs_core.cpp_patterns.*
   (one Pattern per legacy rg pipeline; exact rule-aware statement suppression
   is applied before threshold counts).
2. Detector layer — ubs_core.cpp_detectors.* ports of the legacy heredoc
   detectors (archive entry, weak randomness, header injection, outbound
   URL, async error coverage, header hygiene, quality markers, perf
   pipelines) and of the count-based CMake checks.
3. Analyzer layer — registered ubs_core analyzers for cpp
   (taint_cpp_traversal, taint_cpp_redirect, lifecycle_cpp).
   ``cpp.narrowing.*`` (bead D4) has no legacy cpp counterpart — it stays
   off unless --enable-new-analyzers, so v2 totals match legacy.
4. No ast-grep layer: the legacy pack's ast_count call sites are dead code
   (run_ast_once runs only in the text-mode tally section, after every
   category block), so legacy totals never include rule-pack hits — and
   neither does v2. See the NOTE in main().

Sink record (one JSON object per line, K2 schema):
    {rule, category_id, path, line, col, severity, message, suppressed}
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

from ubs_core.registry import RunContext
from ubs_core.io import iter_ndjson_lines, read_ndjson
from ubs_core.suppression import SourceSuppressions, build_index, may_have_markers

MARKER = "ubs:ignore"

_CATEGORY_SLUGS = {
    1: "memory-raii", 2: "exceptions", 3: "concurrency", 4: "modernization",
    5: "pointer-lifetime", 6: "numeric", 7: "undefined-behavior", 8: "headers",
    9: "stl", 10: "string-io", 11: "macros", 12: "cmake", 13: "code-quality",
    14: "perf", 15: "debug", 16: "resource-lifecycle",
}

# Legacy print_header titles (rendered before a section). The "N. " prefixes
# are part of the legacy output and manifest assertions key on them.
_SECTION_HEADERS = {
    1: "1. MEMORY & RAII",
    2: "2. EXCEPTIONS & ERROR HANDLING",
    3: "3. CONCURRENCY & ATOMICS",
    4: "4. MODERNIZATION (C++20+)",
    5: "5. POINTER & LIFETIME HAZARDS",
    6: "6. NUMERIC & ARITHMETIC PITFALLS",
    7: "7. UNDEFINED BEHAVIOR RISK ZONE",
    8: "8. HEADER & INCLUDE HYGIENE",
    9: "9. STL & ALGORITHMS",
    10: "10. STRING & I/O SAFETY",
    11: "11. MACROS & PREPROCESSOR TRAPS",
    12: "12. CMAKE & BUILD HYGIENE",
    13: "13. CODE QUALITY MARKERS",
    14: "14. PERFORMANCE & ALLOCATION PRESSURE",
    15: "15. TEST/DEBUG LEFTOVERS",
    16: "16. RESOURCE LIFECYCLE CORRELATION",
}

# Legacy print_subheader texts that manifest cases assert, keyed by the rule
# prefix they announce.
_SUBHEADERS = {
    3: {"cpp.async.": "Async error path coverage"},
    7: {
        "cpp.taint.path_traversal": "Request-derived filesystem paths",
        "cpp.taint.open_redirect": "Request-derived open redirects",
        "cpp.detector.header-injection": "Request-derived response headers",
        "cpp.detector.outbound-url": "Request-derived outbound HTTP URLs",
        "cpp.detector.archive-entry": "Archive extraction path traversal",
        "cpp.detector.weak-random": "Security-sensitive non-crypto randomness",
    },
    16: {"cpp.lifecycle.": "Resource lifecycle correlation"},
}


def slug_for_category(category: int) -> str:
    return _CATEGORY_SLUGS.get(category, f"cat{category}")


@dataclass(frozen=True)
class Pattern:
    """One legacy rg pipeline: a category-scoped regex with count thresholds.

    thresholds is a descending list of (min_count_exclusive, severity): the
    first entry whose count > min_count wins; when none match, the category
    reports nothing — mirroring the legacy `warning >15` ladders.
    file_regex restricts a pattern to matching file paths (legacy header-only
    rg loops). zero_finding reproduces the legacy `if [ "$count" -eq 0 ]`
    info fallbacks: a synthetic single record (no location) when the
    project-wide count is zero. thresholds=() means the pattern never emits
    per-line records (legacy printed only the zero fallback or a good note).
    """

    category: int
    rule_id: str
    title: str
    regex: re.Pattern[str]
    thresholds: tuple[tuple[int, str], ...] = ()
    case_insensitive: bool = False
    exclude_regex: re.Pattern[str] | None = None  # legacy `grep -v` post-filters
    file_regex: re.Pattern[str] | None = None  # legacy per-file-scope loops
    zero_finding: tuple[str, int, str] | None = None  # (severity, count, title)


def iter_matches(pattern: Pattern, text: str) -> Iterable[tuple[int, str]]:
    """Yield (line_number, line_text) for matching lines.

    rg is line-scoped: a match can never span a newline, and every match
    attributes to its own line. Python finditer over the whole text would
    let a leading ``[^A-Za-z0-9_]``-style class consume the newline of the
    previous line and misattribute (or marker-suppress) the hit, so match
    line by line — exact count_lines/rg parity.
    """
    suppression = build_index(text, lang="cpp") if may_have_markers(text) else None
    for line_no, line_text in enumerate(text.splitlines(), start=1):
        if suppression is not None and suppression.is_suppressed(line_no, pattern.rule_id):
            continue
        if pattern.exclude_regex is not None and pattern.exclude_regex.search(line_text):
            continue
        if pattern.regex.search(line_text):
            yield line_no, line_text.strip()[:240]


def resolve_severity(pattern: Pattern, count: int) -> str | None:
    for min_count, severity in pattern.thresholds:
        if count > min_count:
            return severity
    return None


def _pattern_matches(patterns: Sequence[Pattern], files: Sequence[Path], skip: set[int],
                     prefilter: Any, errors: list[str] | None = None) -> Iterable[dict]:
    """Collect source-local evidence before resolving selection-wide thresholds."""
    active = [p for p in patterns if p.category not in skip]
    if not active:
        return
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            if errors is not None:
                errors.append(f"{path}: pattern scan: {exc}")
            continue
        candidates = prefilter.candidate_rules_for(path) if prefilter is not None else None
        for pattern in active:
            if pattern.file_regex is not None and not pattern.file_regex.search(path.name):
                continue
            if candidates is not None and pattern.zero_finding is None and pattern.rule_id not in candidates:
                continue
            for line_no, line_text in iter_matches(pattern, text):
                yield {
                    "_cpp_pattern_match": True,
                    "rule": pattern.rule_id,
                    "category_id": f"cpp.{slug_for_category(pattern.category)}",
                    "path": str(path),
                    "line": line_no,
                    "col": 1,
                    "message": f"{pattern.title} — {line_text}",
                    "suppressed": False,
                }
                if not pattern.thresholds:
                    # For an absence-only rule, one witness in this file suffices.
                    break


def _resolve_patterns(patterns: Sequence[Pattern], records: Sequence[dict], skip: set[int],
                      *, complete: bool = True) -> Iterable[dict]:
    counts = Counter(row["rule"] for row in records if row.get("_cpp_pattern_match"))
    active = [p for p in patterns if p.category not in skip]
    severities = {p.rule_id: resolve_severity(p, counts[p.rule_id]) for p in active}
    for row in records:
        if not row.get("_cpp_pattern_match"):
            yield row
        elif severity := severities.get(row["rule"]):
            finding = dict(row, severity=severity)
            del finding["_cpp_pattern_match"]
            yield finding
    for pattern in active:
        if complete and pattern.zero_finding is not None and not counts[pattern.rule_id]:
            severity, count, title = pattern.zero_finding
            yield {
                "rule": pattern.rule_id, "category_id": f"cpp.{slug_for_category(pattern.category)}",
                "scope": "project_aggregate", "count": count,
                "path": "", "line": 0, "col": 1, "message": title,
                "severity": severity, "suppressed": False,
            }


def scan_patterns(patterns: Sequence[Pattern], files: Sequence[Path], sink, skip: set[int], prefilter: Any = None) -> dict[str, int]:
    """Write findings using distinct matching lines across the selected files."""
    matches = list(_pattern_matches(patterns, list(dict.fromkeys(files)), skip, prefilter))
    counters = {"critical": 0, "warning": 0, "info": 0}
    for record in _resolve_patterns(patterns, matches, skip):
        counters[record["severity"]] += 1
        sink.write(json.dumps(record, ensure_ascii=False) + "\n")
    return counters


def load_patterns() -> list[Pattern]:
    """Aggregate PATTERNS from every ubs_core.cpp_patterns.* module."""
    import importlib
    import pkgutil

    from ubs_core import cpp_patterns

    patterns: list[Pattern] = []
    for module_info in pkgutil.iter_modules(cpp_patterns.__path__):
        if module_info.name.startswith("_"):
            continue
        module = importlib.import_module(f"ubs_core.cpp_patterns.{module_info.name}")
        patterns.extend(getattr(module, "PATTERNS", []))
    return patterns


def _record_category(finding: dict) -> int | None:
    """Map a finding's rule id to its legacy category number."""
    rule = str(finding.get("rule", ""))
    if rule.startswith("cpp.taint."):
        return 7
    if rule.startswith("cpp.lifecycle."):
        return 16
    for num, slug in _CATEGORY_SLUGS.items():
        if rule.startswith(f"cpp.{slug}."):
            return num
    for prefix in ("cpp.async.", "cpp.detector.", "cpp.headers.",
                   "cpp.quality.", "cpp.perf."):
        if rule.startswith(prefix):
            # Detector families with fixed legacy homes.
            return {"cpp.async.": 3, "cpp.detector.": 7, "cpp.headers.": 8,
                    "cpp.quality.": 13, "cpp.perf.": 14}[prefix]
    return None


def run_detectors(files: Sequence[Path], sink, skip: set[int] | None = None,
                  errors: list[str] | None = None) -> None:
    """Run ubs_core.cpp_detectors.* modules (legacy heredoc detector ports).

    Protocol (matches ubs_core.py_detectors): single-rule modules expose
    RULE_ID/CATEGORY/TITLE/SEVERITY/DESCRIPTION + ``find(files)`` yielding
    (path, line, col, detail); multi-rule modules expose ``RULES`` — tuples
    of (rule_id, category, title, severity, description) — and find(files)
    yielding (rule_id, path, line, col, detail).
    """
    import importlib
    import pkgutil

    from ubs_core import cpp_detectors

    for module_info in pkgutil.iter_modules(cpp_detectors.__path__):
        if module_info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"ubs_core.cpp_detectors.{module_info.name}")
        except Exception as exc:
            if errors is None:
                raise
            errors.append(f"detector module {module_info.name}: {type(exc).__name__}: {exc}")
            sys.stderr.write(f"[ubs_core.cpp_scan] detector module {module_info.name} failed: {exc}\n")
            continue
        find = getattr(module, "find", None)
        if find is None:
            continue
        if hasattr(module, "RULES"):
            specs = {
                spec[0]: {"category": int(spec[1]), "title": str(spec[2]),
                          "severity": str(spec[3]), "description": str(spec[4])}
                for spec in module.RULES
            }
        else:
            category = int(getattr(module, "CATEGORY", 7))
            rule_id = str(getattr(module, "RULE_ID", f"cpp.detector.{module_info.name}"))
            specs = {rule_id: {
                "category": category,
                "title": str(getattr(module, "TITLE", rule_id)),
                "severity": str(getattr(module, "SEVERITY", "critical")),
                "description": str(getattr(module, "DESCRIPTION", "")),
            }}
        if skip:
            specs = {rid: spec for rid, spec in specs.items()
                     if spec["category"] not in skip}
            if not specs:
                continue
        batches = ([path] for path in files) if getattr(module, "FILE_SCOPED", False) else (files,)
        for batch in batches:
            try:
                for hit in find(batch):
                    if len(hit) == 5:
                        rule_id, path, line_no, col, detail = hit
                    else:
                        path, line_no, col, detail = hit  # single-rule convenience
                        rule_id = next(iter(specs))
                    spec = specs.get(rule_id)
                    if spec is None:
                        continue
                    slug = slug_for_category(spec["category"])
                    title = spec["title"]
                    sink.write(json.dumps({
                        "rule": rule_id,
                        "category_id": f"cpp.{slug}",
                        "path": str(path),
                        "line": int(line_no),
                        "col": int(col),
                        "severity": spec["severity"],
                        "message": f"{title} — {detail}"[:300] if detail else title,
                        "suppressed": False,
                    }, ensure_ascii=False) + "\n")
            except Exception as exc:
                if errors is None:
                    raise
                source = str(batch[0]) if len(batch) == 1 else "selected files"
                errors.append(f"{source}: detector {module_info.name}: {type(exc).__name__}: {exc}")


def run_analyzers(files: Sequence[Path], sink, skip: set[int] | None = None,
                  enable_new: bool = False, prefilter: Any = None,
                  errors: list[str] | None = None) -> None:
    """Run registered cpp analyzers (taint traversal/redirect, lifecycle).

    ``cpp.narrowing.*`` (bead D4) has no legacy cpp counterpart — it stays
    off unless ``enable_new`` is set, so v2 totals match legacy.
    """
    from ubs_core import analyzers  # noqa: F401  (populate registry)
    from ubs_core.registry import analyzers_for_lang

    for analyzer in analyzers_for_lang("cpp", errors=errors):
        if analyzer.layer == "narrowing" and not enable_new:
            continue
        if skip and ((analyzer.layer == "taint" and 7 in skip) or
                     (analyzer.layer == "lifecycle" and 16 in skip)):
            continue
        if prefilter is not None:
            target_files = prefilter.filter_files_for_analyzer(analyzer.name, files)
        else:
            target_files = list(files)
        if not target_files:
            continue
        for path in target_files:
            ctx = RunContext(lang="cpp", files=[path])
            try:
                for finding in analyzer.run(ctx):
                    if skip and _record_category(finding) in skip:
                        continue
                    sink.write(json.dumps({
                        "rule": finding.get("rule", ""),
                        "category_id": finding.get("category_id", f"cpp.{_CATEGORY_SLUGS.get(_record_category(finding), 'undefined-behavior')}"),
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
                errors.append(f"{path}: {analyzer.name}: {type(exc).__name__}: {exc}")


def _finding_title(rec: dict) -> str:
    return str(rec.get("message", rec.get("rule", "")))


def _render_text(args, files: Sequence[Path], counters: dict[str, int]) -> None:
    """Render the legacy-format text report from the NDJSON sink."""
    import datetime

    records = read_ndjson(args.sink)
    by_rule: dict[str, list[dict]] = {}
    for rec in records:
        by_rule.setdefault(rec["rule"], []).append(rec)

    lines = [
        f"UBS module: cpp (contract v2) — {args.project or args.project_dir}",
        f"Files scanned: {len(files)}",
    ]
    category_order = {num: i for i, num in enumerate(sorted(_CATEGORY_SLUGS))}
    ordered_rules = sorted(
        by_rule,
        key=lambda rule: (
            category_order.get(_record_category(by_rule[rule][0]) or 99, 99),
            rule,
        ),
    )
    current_section = None
    emitted_subheaders: set[str] = set()
    for rule in ordered_rules:
        recs = by_rule[rule]
        category_num = _record_category(recs[0])
        section = _SECTION_HEADERS.get(category_num) if category_num is not None else None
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
        for rec in recs[:5]:
            path = str(rec.get("path", ""))
            line_no = int(rec.get("line", 0) or 0)
            if path and line_no:
                lines.append(f"    {path}:{line_no} [rule:{rule}] {str(rec.get('message', ''))[:180]}")
            else:
                lines.append(f"    {str(rec.get('message', ''))[:180]}")

    # Legacy "good" notes for emit groups whose category produced no findings.
    categories_with_records = {
        _record_category(rec) for rec in records
    }
    good_notes = {
        2: "No throws in destructors",
        3: "No std::async usage detected",
        7: "No request-derived filesystem paths detected",
        16: "All tracked resource acquisitions have matching cleanups",
    }
    for num, note in good_notes.items():
        if num not in categories_with_records and num not in _skip_set(args):
            lines.append(f"good: {note}")

    lines += [
        f"Critical issues: {counters['critical']}",
        f"Warning issues: {counters['warning']}",
        f"Info items: {counters['info']}",
        f"Report generated: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
    ]
    Path(args.text_out).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _skip_set(args) -> set[int]:
    return {int(part) for part in (args.skip or "").split(",") if part.strip().isdigit()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ubs_core.cpp_scan")
    parser.add_argument("--files-from", default="-", help="NUL-separated file list ('-' = stdin)")
    parser.add_argument("--sink", required=True, help="NDJSON findings sink path")
    parser.add_argument("--project-dir", default="", help="base dir for relative sink paths")
    parser.add_argument("--skip", default="", help="comma-separated category numbers to skip")
    parser.add_argument("--custom-rules", default="", help="project --rules policy directory, scanned as its own layer")
    parser.add_argument("--text-out", default="", help="write the legacy-format text report here")
    parser.add_argument("--json-out", default="", help="write the UBS summary JSON document here")
    parser.add_argument("--project", default="", help="project path recorded in the json summary")
    parser.add_argument("--version", default="", help="module version recorded in the json summary")
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument("--enable-new-analyzers", action="store_true",
                        help="run analyzers with no legacy counterpart (cpp.narrowing)")
    args = parser.parse_args(argv)

    if args.files_from in ("-", ""):
        data = sys.stdin.buffer.read()
    else:
        data = Path(args.files_from).read_bytes()
    entries = data.split(b"\0") if b"\0" in data else data.splitlines()
    files = list(dict.fromkeys(Path(raw.decode("utf-8", "surrogateescape")) for raw in entries if raw.strip()))
    skip = _skip_set(args)

    patterns = load_patterns()

    from ubs_core.prefilter import build_prefilter_index, run_prefilter
    from ubs_core.registry import analyzers_for_lang

    from ubs_core.cache import CapturingSink, ScanCache

    cache = ScanCache(
        lang="cpp",
        project_dir=args.project_dir or args.project or ".",
        skip=args.skip,
        custom_rules=args.custom_rules,
        extra=f"pattern_evidence=v1;new_analyzers={args.enable_new_analyzers}",
        execution_tools={"UBS_AST_GREP_BIN": "ast-grep"} if args.custom_rules else None,
    )
    cached_findings, files_to_scan = cache.partition_files(files)
    suppressions = SourceSuppressions("cpp")

    capturing_sink = None
    # A layer that could not complete makes the scan partial, never clean.
    scan_errors: list[str] = []
    if files_to_scan:
        cpp_analyzers = [a.name for a in analyzers_for_lang("cpp", errors=scan_errors)]
        prefilter_index = build_prefilter_index(
            ast_rules=[],
            patterns=patterns,
            analyzers=cpp_analyzers,
            lang="cpp",
        )
        prefilter_res = run_prefilter(files_to_scan, prefilter_index)

        capturing_sink = CapturingSink()
        for match in _pattern_matches(patterns, files_to_scan, skip, prefilter_res, scan_errors):
            capturing_sink.write(json.dumps(match, ensure_ascii=False) + "\n")
        run_detectors(files_to_scan, capturing_sink, skip, errors=scan_errors)
        run_analyzers(files_to_scan, capturing_sink, skip, enable_new=args.enable_new_analyzers,
                      prefilter=prefilter_res, errors=scan_errors)
        if args.custom_rules:
            from ubs_core.external_tools import scan_custom_rules
            scan_custom_rules(args.custom_rules, files_to_scan, capturing_sink, "cpp", scan_errors)
        # An incomplete analysis must never become the cached answer.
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

    selected_records = []
    for f in files:
        recs = cached_findings.get(f)
        if recs is None and capturing_sink is not None:
            recs = capturing_sink.get_for_file(f)
        if recs:
            selected_records.extend(suppressions.filter(recs))
    with open(args.sink, "w", encoding="utf-8") as sink_file:
        for record in _resolve_patterns(patterns, selected_records, skip, complete=bool(files) and not scan_errors):
            sink_file.write(json.dumps(record, ensure_ascii=False) + "\n")

    cache_file = os.environ.get("UBS_CACHE_FILE") or (os.path.splitext(args.sink)[0] + ".cache")
    cache.write_stats(cache_file)

    # The sink is the single source of truth: recount severities from it so
    # every layer (patterns, detectors, analyzers) is reflected in totals.
    counters = {"critical": 0, "warning": 0, "info": 0}
    with Path(args.sink).open(encoding="utf-8") as stream:
        for record in iter_ndjson_lines(stream, args.sink):
            severity = record.get("severity", "info")
            counters[severity] = counters.get(severity, 0) + 1

    exit_code = 1 if counters["critical"] else 0
    if args.fail_on_warning and (counters["critical"] + counters["warning"]) > 0:
        exit_code = 1
    if scan_errors:
        exit_code = 2  # Incompleteness dominates severity (#111).
    for problem in scan_errors:
        sys.stderr.write(f"ubs-cpp: analysis incomplete: {problem}\n")

    if args.json_out:
        records = read_ndjson(args.sink)
        import datetime

        profile_data = {
            "files_considered": prefilter_res.files_considered if files_to_scan else len(files),
            "files_after_prefilter": prefilter_res.files_after_prefilter if files_to_scan else 0,
            "prefilter_ms": prefilter_res.prefilter_ms if files_to_scan else 0,
            "cache_hits": cache.stats["hits"],
            "cache_misses": cache.stats["misses"],
            "cache_hit_rate": cache.stats["hit_rate"],
        }
        doc = {
            "language": "cpp",
            "project": args.project or args.project_dir,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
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
            doc["module_error"] = "ANALYZER_ERROR"
            doc["message"] = ("C/C++ analysis did not complete: " + "; ".join(scan_errors[:5]))[:500]
        if os.environ.get("UBS_PROFILE") == "1":
            doc["profile"] = profile_data
        Path(args.json_out).write_text(json.dumps(doc, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.text_out:
        _render_text(args, files, counters)

    sys.stderr.write(json.dumps({"counters": counters, "patterns": len(patterns),
                                 "prefilter": prefilter_res.to_dict(), "errors": scan_errors}) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
