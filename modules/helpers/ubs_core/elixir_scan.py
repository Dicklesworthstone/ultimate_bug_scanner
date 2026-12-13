r"""ubs_core.elixir_scan — contract-v2 orchestrator for the Elixir module (bead 0xjg.13).

One process replaces the legacy ~200-300 spawn scan in modules/ubs-elixir.sh:

  pattern table   ubs_core.elixir_patterns.*  — the rg pipelines (GREP_RN/RNI +
                  count_lines ladders), line-scoped and marker-filtered the way
                  rg never crosses newlines
  detectors       ubs_core.elixir_detectors.*  — verbatim ports of the module's
                  python heredocs (archive extraction, response header
                  injection, outbound URL SSRF, security randomness, hardcoded
                  secrets) plus the two filesystem checks (config/runtime.exs,
                  mix.lock)
  analyzers       the registered elixir analyzers (taint_elixir_traversal +
                  taint_elixir_redirect = the path-traversal / open-redirect
                  heredocs, bead A2). The guards_generic elixir spec and
                  narrowing_elixir have NO legacy elixir counterpart — both
                  stay off unless --enable-new-analyzers, so v2 totals match
                  legacy.
  ast layer       none: the elixir module has no ast-grep pack (contract.json
                  ships custom rules to "all modules except elixir").

Elixir-specific pattern semantics the shared engine expresses declaratively:
  components          legacy counted SUMS of separate rg pipelines (bare
                      rescue = ``rescue\s*$`` + ``rescue\s+_\s*->``, weak
                      crypto, SQL injection). One record per (component,
                      path, line) so the sink recount equals the legacy sum.
  diff_regexes        remaining legacy NET counts (binary_to_term minus [:safe], unpinned
                      deps, fixed-vs-shell command execution). The record count
                      equals the NET number: the first N main-pattern hits.
  suppress_if         legacy conjunctions (`count > 50 AND guarded < 5`,
                      `async: true > 5 AND no SQL.Sandbox`). The pattern is
                      dropped when the guard regex counts >= cap.
  output filters      legacy `grep -v/-E` ran on rg's OUTPUT LINES (path:line:
                      code), so path-based filters like `test/|_test\.exs` and
                      text filters like `#\s*` are re-applied here against the
                      same `path:line:code` pseudo-line.
  gate                legacy IS_PHOENIX: category-5 patterns run only when a
                      mix.exs in the file list mentions `:phoenix`.
  zero_finding        legacy `if count -eq 0` info fallbacks (force_ssl).

Output contract (identical to py_scan/js_scan/ruby_scan): NDJSON findings sink
records {rule, category_id, path, line, col, severity, message, suppressed};
legacy text renderer for --text-out; UBS summary JSON for --json-out; the sink
is recounted for totals; exit 1 on criticals (or --fail-on-warning).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from ubs_core.registry import RunContext
from ubs_core.io import iter_ndjson_lines, read_ndjson
from ubs_core.suppression import SourceSuppressions

MARKER = "ubs:ignore"

# Meta-runner category_slug_for elixir (ubs ~5138). All 16 categories have
# slugs; there is no ast-pack passthrough category.
_CATEGORY_SLUGS = {
    1: "pattern-matching", 2: "error-handling", 3: "process-otp",
    4: "security", 5: "phoenix", 6: "ecto", 7: "concurrency", 8: "io",
    9: "debug", 10: "perf", 11: "code-quality", 12: "config", 13: "testing",
    14: "mix", 15: "binary-safety", 16: "analyzers",
}

# Legacy print_header titles, in category order (rendered before a section).
# The record-less header bridge on the module side emits the same titles for
# non-skipped categories that produced no records.
_SECTION_HEADERS = {
    1: "1. PATTERN MATCHING & GUARDS",
    2: "2. ERROR HANDLING & EXCEPTIONS",
    3: "3. PROCESS & OTP LIFECYCLE",
    4: "4. SECURITY VULNERABILITIES",
    5: "5. PHOENIX-SPECIFIC ISSUES",
    6: "6. ECTO & DATABASE",
    7: "7. CONCURRENCY & MESSAGING",
    8: "8. I/O & RESOURCE LIFECYCLE",
    9: "9. DEBUGGING & PRODUCTION CODE",
    10: "10. PERFORMANCE & MEMORY",
    11: "11. CODE QUALITY MARKERS",
    12: "12. CONFIGURATION & ENVIRONMENT",
    13: "13. TESTING PATTERNS",
    14: "14. DEPENDENCY & MIX HYGIENE",
    15: "15. STRING & BINARY SAFETY",
    16: "16. MIX-POWERED EXTRA ANALYZERS",
}

# Rule id -> legacy print_finding title for analyzer findings that carry a
# bare message (pattern findings already embed "title — line").
_SUMMARY_TITLES: dict[str, str] = {
    "elixir.taint.request_path_traversal": "Request-derived path reaches file read/write/serve sink",
    "elixir.taint.open_redirect": "Unvalidated redirect from request data",
    "ex.security.sql-interpolation": "Possible SQL injection in Ecto fragments/queries",
}


def slug_for_category(category: int) -> str:
    return _CATEGORY_SLUGS.get(category, f"cat{category}")


@dataclass(frozen=True)
class Pattern:
    """One legacy rg pipeline: a category-scoped regex with count thresholds.

    thresholds is a descending list of (min_count_exclusive, severity): the
    first entry whose count > min_count wins; when none match, the check
    reports nothing — mirroring the legacy `info >15` / elif ladders.
    Ladders with DIFFERENT titles (spawn >5 vs >0, raw >5 vs >0) split into
    sibling patterns sharing a regex; ``max_count`` caps a tier so exactly
    one sibling fires per count, like the legacy if/elif chain.

    components: legacy SUMS of separate pipelines (bare rescue, weak crypto).
    diff_regexes: legacy NET counts; severity resolves against the NET number
    and exactly NET records (a prefix of the main hits) join the sink.
    suppress_if: (regex, cap) — drop the whole check when that regex counts
    >= cap lines (legacy `guarded < 5` conjunctions).
    output_filter_regex / output_keep_regex: legacy `grep -v/-E` applied to
    the rg OUTPUT line `path:line:code` (path-based test/ filters included).
    file_regex: legacy single-file pipelines (mix.exs hygiene).
    gate: (path_regex, content_regex) — run only when a listed file matching
    path_regex has content matching content_regex (legacy IS_PHOENIX).
    zero_finding: (severity, title) synthetic single record when count == 0.
    """

    category: int
    rule_id: str
    title: str
    regex: re.Pattern[str]
    thresholds: tuple[tuple[int, str], ...] = ()
    exclude_regex: re.Pattern[str] | None = None  # legacy `grep -v` on line text
    components: tuple[re.Pattern[str], ...] = ()  # summed sub-counts
    diff_regexes: tuple[re.Pattern[str], ...] = ()  # NET-count subtrahends
    suppress_if: tuple[re.Pattern[str], int] | None = None  # (regex, cap)
    output_filter_regex: re.Pattern[str] | None = None  # `grep -v` on output line
    output_keep_regex: re.Pattern[str] | None = None  # `grep -E` keep filter
    file_regex: re.Pattern[str] | None = None  # legacy per-file-scope pipelines
    gate: tuple[re.Pattern[str], re.Pattern[str]] | None = None  # IS_PHOENIX
    zero_finding: tuple[str, str] | None = None  # (severity, title)
    max_count: int | None = None  # upper tier of a legacy if/elif ladder
    description: str = field(default="", compare=False)


def _source_local(pattern: Pattern) -> bool:
    """A match can be cached on its own only when its file determines the whole result."""
    return (len(pattern.thresholds) == 1 and pattern.thresholds[0][0] == 0
            and pattern.max_count is None and pattern.gate is None
            and not pattern.diff_regexes and pattern.suppress_if is None
            and pattern.zero_finding is None)


def resolve_severity(pattern: Pattern, count: int) -> str | None:
    for min_count, severity in pattern.thresholds:
        if count > min_count:
            return severity
    return None


def active_tier(pattern: Pattern, count: int) -> str | None:
    """Resolve one legacy if/elif ladder tier: this tier's severity, else None."""
    if pattern.max_count is not None and count > pattern.max_count:
        return None
    return resolve_severity(pattern, count)


def output_line(path: Path, line_no: int, line_text: str) -> str:
    """The rg OUTPUT line shape the legacy `grep -v/-E` filters ran against."""
    return f"{path}:{line_no}:{line_text}"


def distinct_lines(regex: re.Pattern[str], texts: dict[Path, str],
                   pattern: Pattern, apply_output_filters: bool,
                   suppressions: SourceSuppressions) -> list[tuple[Path, int, str]]:
    """Distinct matching lines for one regex, rg/count_lines parity.

    Matching stays line-scoped, with legacy output-line filters when requested.
    Shared source suppression uses the owning pattern's exact rule.
    """
    hits: list[tuple[Path, int, str]] = []
    for path, text in texts.items():
        if pattern.file_regex is not None and not pattern.file_regex.search(str(path)):
            continue
        source_index = suppressions.index(path, text)
        for line_no, line_text in enumerate(text.splitlines(), start=1):
            if apply_output_filters:
                out_line = output_line(path, line_no, line_text)
                if pattern.output_filter_regex is not None and pattern.output_filter_regex.search(out_line):
                    continue
                if pattern.output_keep_regex is not None and not pattern.output_keep_regex.search(out_line):
                    continue
            if regex.search(line_text) and not source_index.is_suppressed(line_no, pattern.rule_id):
                hits.append((path, line_no, line_text.strip()[:240]))
    return hits


def count_regex(regex: re.Pattern[str], texts: dict[Path, str], file_regex,
                rule_id: str, suppressions: SourceSuppressions) -> int:
    """Project-wide distinct-line count for guard/diff regexes (no filters)."""
    total = 0
    for path, text in texts.items():
        if file_regex is not None and not file_regex.search(str(path)):
            continue
        source_index = suppressions.index(path, text)
        seen: set[int] = set()
        for line_no, line_text in enumerate(text.splitlines(), start=1):
            if line_no in seen:
                continue
            if regex.search(line_text) and not source_index.is_suppressed(line_no, rule_id):
                seen.add(line_no)
        total += len(seen)
    return total


def pattern_hits(pattern: Pattern, texts: dict[Path, str],
                 suppressions: SourceSuppressions) -> list[tuple[Path, int, str]]:
    """The main-pattern hit list: components sum, plain patterns dedupe."""
    if pattern.rule_id == "ex.security.sql-interpolation":
        # Raw Ecto SQL now uses native query-operand provenance, retaining this
        # public ID. Keep the separate legacy fragment check until its macro
        # semantics are modeled; it must not duplicate raw-query findings.
        return distinct_lines(pattern.regex, texts, pattern, apply_output_filters=True,
                              suppressions=suppressions)
    hits: list[tuple[Path, int, str]] = []
    if pattern.components:
        for component in pattern.components:
            hits.extend(distinct_lines(component, texts, pattern, apply_output_filters=True,
                                       suppressions=suppressions))
    else:
        hits.extend(distinct_lines(pattern.regex, texts, pattern, apply_output_filters=True,
                                   suppressions=suppressions))
    return hits


def scan_patterns(patterns: Sequence[Pattern], files: Sequence[Path], sink,
                  skip: set[int], prefilter: Any = None, *, full_export: bool = False,
                  errors: list[str] | None = None) -> dict[str, int]:
    """Run every pattern over the file list, writing sink records.

    Legacy parity semantics: counts are DISTINCT MATCHING LINES across the
    file list, severity resolves ONCE per pattern from that project-wide
    count, and diff/suppress guards re-run their own pipelines exactly like
    the legacy shell did.
    """
    counters = {"critical": 0, "warning": 0, "info": 0}
    from ubs_core.analyzers.lifecycle_elixir import REPLACED_RULES

    active = [p for p in patterns if p.category not in skip and p.rule_id not in REPLACED_RULES]
    if not active:
        return counters
    texts: dict[Path, str] = {}
    inputs_complete = True
    for path in files:
        try:
            texts[path] = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            inputs_complete = False
            if errors is not None:
                errors.append(f"{path}: could not read Elixir pattern input: {exc}")
    suppressions = SourceSuppressions("elixir")
    for path, text in texts.items():
        suppressions.index(path, text)
    for pattern in active:
        if not inputs_complete and (pattern.max_count is not None or pattern.diff_regexes
                                    or pattern.suppress_if is not None):
            # Unreadable inputs could cap, cancel, or suppress these hits.
            continue
        if pattern.gate is not None:
            gate_path_re, gate_content_re = pattern.gate
            if not any(
                gate_path_re.search(str(path)) and gate_content_re.search(text)
                for path, text in texts.items()
            ):
                continue
        if pattern.suppress_if is not None:
            guard_re, cap = pattern.suppress_if
            if count_regex(guard_re, texts, pattern.file_regex, pattern.rule_id, suppressions) >= cap:
                continue

        target_texts = texts
        if prefilter is not None and not prefilter.is_bypass and pattern.zero_finding is None:
            target_texts = {p: txt for p, txt in texts.items() if pattern.rule_id in prefilter.candidate_rules_for(p)}
            if not target_texts:
                continue

        hits = pattern_hits(pattern, target_texts, suppressions)
        if not hits:
            if pattern.zero_finding is not None and inputs_complete:
                severity, title = pattern.zero_finding
                counters[severity] = counters.get(severity, 0) + 1
                sink.write(json.dumps({
                    "rule": pattern.rule_id,
                    "category_id": f"elixir.{slug_for_category(pattern.category)}",
                    "path": "",
                    "line": 0,
                    "scope": "project_aggregate",
                    "count": 1,
                    "col": 1,
                    "severity": severity,
                    "message": title,
                    "suppressed": False,
                }, ensure_ascii=False) + "\n")
            continue
        count = len(hits)
        if pattern.diff_regexes:
            for diff_re in pattern.diff_regexes:
                count -= count_regex(diff_re, texts, pattern.file_regex, pattern.rule_id, suppressions)
        severity = active_tier(pattern, count)
        if severity is None:
            continue
        counters[severity] = counters.get(severity, 0) + count
        for path, line_no, line_text in hits[:count]:
            record = {
                "rule": pattern.rule_id,
                "category_id": f"elixir.{slug_for_category(pattern.category)}",
                "path": str(path),
                "line": line_no,
                "col": 1,
                "severity": severity,
                "message": f"{pattern.title} — {line_text}",
                "suppressed": False,
            }
            if full_export and pattern.diff_regexes:
                # The legacy NET count keeps a prefix of main hits, without
                # proving which individual sites the subtractions cancel.
                record.update(scope="project_aggregate", count=1, path="", line=0,
                              extras={"aggregate_source": str(path)})
            sink.write(json.dumps(record, ensure_ascii=False) + "\n")
    return counters


def load_patterns() -> tuple[list[Pattern], int]:
    """Aggregate PATTERNS from every ubs_core.elixir_patterns.* module."""
    import importlib
    import pkgutil

    from ubs_core import elixir_patterns

    patterns: list[Pattern] = []
    failures = 0
    for module_info in pkgutil.iter_modules(elixir_patterns.__path__):
        if module_info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"ubs_core.elixir_patterns.{module_info.name}")
        except Exception as exc:  # a broken pattern module must not kill the scan
            failures += 1
            sys.stderr.write(f"[ubs_core.elixir_scan] pattern module {module_info.name} failed: {exc}\n")
            continue
        patterns.extend(getattr(module, "PATTERNS", []))
    return patterns, failures


def _record_category(finding: dict) -> int | None:
    """Map a finding's rule id to its legacy category number."""
    rule = str(finding.get("rule", ""))
    category_id = str(finding.get("category_id", ""))
    # Registry analyzers (A2) — legacy heredocs ran inside category 4.
    if rule.startswith("elixir.taint."):
        return 4
    # category_id is authoritative for pattern/detector records.
    for num, slug in _CATEGORY_SLUGS.items():
        if category_id == f"elixir.{slug}":
            return num
    return None


def run_analyzers(files: Sequence[Path], sink, skip: set[int] | None = None,
                  enable_new: bool = False, prefilter: Any = None,
                  errors: list[str] | None = None) -> None:
    """Run registered elixir analyzers (the two taint heredoc ports).

    ``guards_elixir`` (guards_generic) and ``narrowing_elixir`` have no legacy
    elixir counterpart — they stay off unless ``enable_new`` is set, so v2
    totals match legacy.
    """
    from ubs_core import analyzers  # noqa: F401  (populate registry)
    from ubs_core.registry import analyzers_for_lang

    for analyzer in analyzers_for_lang("elixir", errors=errors):
        if analyzer.layer in ("narrowing", "guards") and not enable_new:
            continue
        if skip and 4 in skip and analyzer.layer == "taint":
            continue
        target_files = files
        if prefilter is not None and not prefilter.is_bypass:
            target_files = prefilter.filter_files_for_analyzer(analyzer.name, files)
        if not target_files:
            continue
        for path in target_files:
            ctx = RunContext(lang="elixir", files=[path])
            try:
                for finding in analyzer.run(ctx):
                    rule = finding.get("rule", "")
                    if skip and _record_category(finding) in skip:
                        continue
                    record = {
                        "rule": rule,
                        "category_id": finding.get("category_id", "elixir.security"),
                        "path": finding.get("path", ""),
                        "line": int(finding.get("line", 0) or 0),
                        "col": int(finding.get("col", 1) or 1),
                        "severity": finding.get("severity", "warning"),
                        "message": finding.get("message", ""),
                        "suppressed": False,
                    }
                    if finding.get("extras"):
                        record["extras"] = finding["extras"]
                    sink.write(json.dumps(record, ensure_ascii=False) + "\n")
            except Exception as exc:
                if errors is None:
                    raise
                errors.append(f"{path}: {analyzer.name}: {type(exc).__name__}: {exc}")


def run_lifecycle(files: Sequence[Path], sink, skip: set[int] | None = None,
                  errors: list[str] | None = None) -> None:
    """Replace aggregate File/Port/Task counts with scoped object obligations."""
    families = set()
    if not skip or 8 not in skip:
        families.update(('file', 'port'))
    if not skip or 3 not in skip:
        families.add('task')
    if not families:
        return
    from ubs_core.analyzers.lifecycle_elixir import scan_file_findings

    for path in files:
        try:
            for finding in scan_file_findings(path, families=frozenset(families)):
                sink.write(json.dumps(finding, ensure_ascii=False) + "\n")
        except Exception as exc:
            if errors is None:
                raise
            errors.append(f"{path}: lifecycle_elixir: {type(exc).__name__}: {exc}")


def run_detectors(files: Sequence[Path], sink, skip: set[int] | None = None,
                  errors: list[str] | None = None) -> None:
    """Run ubs_core.elixir_detectors.* modules (legacy heredoc detector ports).

    Protocol (single-rule modules): RULE_ID, CATEGORY, TITLE, SEVERITY,
    DESCRIPTION and ``find(files)`` yielding (path, line, col, detail).
    """
    import importlib
    import pkgutil

    from ubs_core import elixir_detectors

    for module_info in pkgutil.iter_modules(elixir_detectors.__path__):
        if module_info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"ubs_core.elixir_detectors.{module_info.name}")
        except Exception as exc:  # legacy heredoc failures degraded gracefully too
            if errors is None:
                raise
            errors.append(f"detector module {module_info.name}: {type(exc).__name__}: {exc}")
            sys.stderr.write(f"[ubs_core.elixir_scan] detector module {module_info.name} failed: {exc}\n")
            continue
        find = getattr(module, "find", None)
        if find is None:
            continue
        category = int(getattr(module, "CATEGORY", 4))
        rule_id = str(getattr(module, "RULE_ID", f"elixir.cat{category}.{module_info.name}"))
        spec = {
            "category": category,
            "title": str(getattr(module, "TITLE", rule_id)),
            "severity": str(getattr(module, "SEVERITY", "critical")),
            "description": str(getattr(module, "DESCRIPTION", "")),
        }
        if skip and spec["category"] in skip:
            continue
        try:
            for hit in find(files):
                path, line_no, col, detail = hit[0], hit[1], hit[2], hit[3]
                slug = slug_for_category(spec["category"])
                title = spec["title"]
                sink.write(json.dumps({
                    "rule": rule_id,
                    "category_id": f"elixir.{slug}",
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
            errors.append(f"detector {module_info.name}: {type(exc).__name__}: {exc}")


def _finding_title(rule: str, count: int, message: str) -> str:
    if rule in _SUMMARY_TITLES:
        return _SUMMARY_TITLES[rule]
    if message:
        return message
    return rule


def _sample_code(path: str, line_no: int) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for i, line in enumerate(fh, 1):
                if i == line_no:
                    return line.strip()[:200]
    except OSError:
        pass
    return ""


def _legacy_report(records: list[dict], version: str) -> dict:
    """Legacy --report-json payload shape (#64): per-rule aggregated findings
    with severity/count/title/description and up to 3 code samples."""
    by_rule: dict[str, list[dict]] = {}
    for rec in records:
        by_rule.setdefault(rec.get("rule", ""), []).append(rec)
    findings = []
    for rule, recs in by_rule.items():
        first = recs[0]
        samples = []
        for rec in recs[:3]:
            samples.append({
                "file": rec.get("path", ""),
                "line": int(rec.get("line", 0) or 0),
                "code": _sample_code(rec.get("path", ""), int(rec.get("line", 0) or 0)),
            })
        findings.append({
            "severity": first.get("severity", "info"),
            "count": len(recs),
            "title": _finding_title(rule, len(recs), str(first.get("message", ""))),
            "description": "",
            "samples": samples,
        })
    return {"version": version, "findings": findings}


def _render_text(args, files: Sequence[Path], counters: dict[str, int],
                  errors: list[str] | None = None,
                  external_tools: list[dict] | None = None) -> None:
    """Render the legacy-format text report from the NDJSON sink."""
    import datetime

    records = read_ndjson(args.sink)
    by_rule: dict[str, list[dict]] = {}
    for rec in records:
        by_rule.setdefault(rec["rule"], []).append(rec)

    lines = [
        f"UBS module: elixir (contract v2) — {args.project or args.project_dir}",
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
    for rule in ordered_rules:
        recs = by_rule[rule]
        category_num = _record_category(recs[0])
        section = _SECTION_HEADERS.get(category_num) if category_num is not None else None
        if section is not None and section != current_section:
            lines.append("")
            lines.append(section)
            current_section = section
        severity = recs[0]["severity"]
        title = _finding_title(rule, len(recs), str(recs[0].get("message", "")))
        lines.append(f"[{severity}] {title} ({len(recs)} found) — {rule}")
        for rec in recs[:5]:
            lines.append(f"    {rec['path']}:{rec['line']}  {str(rec.get('message', ''))[:180]}")

    for tool in external_tools or []:
        detail = f" ({tool['reason']})" if tool.get("reason") else ""
        lines.append(f"Optional analyzer {tool['tool']}: {tool['status']}{detail}")
    lines += [
        f"Critical issues: {counters['critical']}",
        f"Warning issues: {counters['warning']}",
        f"Info items: {counters['info']}",
        f"Report generated: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
    ]
    if errors:
        lines.append("Partial: [ANALYZER_ERROR] Elixir analysis did not complete: " + "; ".join(errors[:5]))
    Path(args.text_out).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _skip_set(args) -> set[int]:
    return {int(part) for part in (args.skip or "").split(",") if part.strip().isdigit()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ubs_core.elixir_scan")
    parser.add_argument("--files-from", default="-", help="NUL-separated file list ('-' = stdin)")
    parser.add_argument("--sink", required=True, help="NDJSON findings sink path")
    parser.add_argument("--completion-out", default="", help="Receipt written after all analysis and reports finish")
    parser.add_argument("--project-dir", default="", help="base dir for relative sink paths")
    parser.add_argument("--skip", default="", help="comma-separated category numbers to skip")
    parser.add_argument("--text-out", default="", help="write the legacy-format text report here")
    parser.add_argument("--json-out", default="", help="write the UBS summary JSON document here")
    parser.add_argument("--project", default="", help="project path recorded in the json summary")
    parser.add_argument("--version", default="", help="module version recorded in the json summary")
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument("--enable-new-analyzers", action="store_true",
                        help="run analyzers with no legacy counterpart (guards_elixir, narrowing_elixir)")
    parser.add_argument("--ast-rule-dir", default="", help="directory of ast-grep rules to run")
    parser.add_argument("--ex-tools", default="", help="comma-separated optional Mix analyzers")
    parser.add_argument("--ex-timeout", type=float, default=1200,
                        help="deadline in seconds for each Mix analyzer and availability check")
    args = parser.parse_args(argv)

    if args.files_from in ("-", ""):
        data = sys.stdin.buffer.read()
    else:
        data = Path(args.files_from).read_bytes()
    entries = data.split(b"\0") if b"\0" in data else data.splitlines()
    files = [Path(raw.decode("utf-8", "surrogateescape")) for raw in entries if raw.strip()]
    skip = _skip_set(args)

    patterns, _failures = load_patterns()
    local_patterns = [pattern for pattern in patterns if _source_local(pattern)]
    project_patterns = [pattern for pattern in patterns if not _source_local(pattern)]

    from ubs_core.prefilter import build_prefilter_index, run_prefilter
    from ubs_core.registry import analyzers_for_lang

    from ubs_core.cache import CapturingSink, ScanCache

    cache = ScanCache(
        lang="elixir",
        project_dir=args.project_dir or args.project or ".",
        skip=args.skip,
        custom_rules=args.ast_rule_dir,
        extra=f"source_local_patterns=1;new_analyzers={args.enable_new_analyzers}",
        execution_tools={"UBS_AST_GREP_BIN": "ast-grep"} if args.ast_rule_dir else None,
    )
    cached_findings, files_to_scan = cache.partition_files(files)

    capturing_sink = None
    # Every analysis layer that could not complete appends here, so a scan that
    # did not finish is never reported as a finished one (#111).
    scan_errors: list[str] = ([f"{_failures} pattern modules failed to load"] if _failures else [])
    if files_to_scan:
        elixir_analyzers = [a.name for a in analyzers_for_lang("elixir", errors=scan_errors)]
        ast_rules_input = []
        if args.ast_rule_dir:
            from ubs_core.elixir_rules import _RULES
            ast_rules_input = list(_RULES)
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
            analyzers=elixir_analyzers,
            lang="elixir",
        )
        prefilter_res = run_prefilter(files_to_scan, prefilter_index)

        capturing_sink = CapturingSink()
        scan_patterns(local_patterns, files_to_scan, capturing_sink, skip, prefilter=prefilter_res,
                      errors=scan_errors)
        run_lifecycle(files_to_scan, capturing_sink, skip, errors=scan_errors)
        run_detectors(files_to_scan, capturing_sink, skip, errors=scan_errors)
        run_analyzers(files_to_scan, capturing_sink, skip, enable_new=args.enable_new_analyzers,
                      prefilter=prefilter_res, errors=scan_errors)
        if args.ast_rule_dir:
            from ubs_core.elixir_ast import scan_all
            from ubs_core.elixir_rules import CATEGORY_MAP, SEVERITY_MAP

            ast_files = prefilter_res.ast_files if not prefilter_res.is_bypass else files_to_scan
            base_dir = Path(args.project_dir or args.project or ".")
            scan_all(
                Path(args.ast_rule_dir), ast_files, capturing_sink,
                severity_overrides=dict(SEVERITY_MAP),
                count_only=None,
                skip=skip,
                rule_category=CATEGORY_MAP,
                slug_for_rule=lambda cat: _CATEGORY_SLUGS.get(cat, "ast"),
                base_dir=base_dir,
                errors=scan_errors,
            )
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

    with open(args.sink, "w", encoding="utf-8") as sink_file:
        for f in files:
            recs = cached_findings.get(f)
            if recs is None and capturing_sink is not None:
                recs = capturing_sink.get_for_file(f)
            if recs:
                for r in recs:
                    sink_file.write(json.dumps(r, ensure_ascii=False) + "\n")
        # The current selection decides gates, thresholds, subtractions and
        # absence findings even when every source-local cache entry hits.
        scan_patterns(project_patterns, files, sink_file, skip,
                      full_export=os.environ.get("UBS_ALL_OCCURRENCES") == "1", errors=scan_errors)

    if scan_errors:
        scan_errors = list(dict.fromkeys(scan_errors))
    elif capturing_sink is not None:
        cache.store_scanned_files(files_to_scan, capturing_sink.by_file)

    cache_file = os.environ.get("UBS_CACHE_FILE") or (os.path.splitext(args.sink)[0] + ".cache")
    cache.write_stats(cache_file)

    # Dependency databases, Mix configuration and installed tasks can change
    # without a source edit. Optional findings belong to this invocation and
    # the canonical sink, never to source-content cache entries.
    external_tools = []
    if 16 not in skip and args.ex_tools:
        from ubs_core.external_tools import scan_elixir_tools
        with open(args.sink, "a", encoding="utf-8") as sink_file:
            external_tools = scan_elixir_tools(files, sink_file, args.project_dir,
                                               args.ex_tools, args.ex_timeout, scan_errors)
        scan_errors = list(dict.fromkeys(scan_errors))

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
    # Incompleteness dominates severity: a scan that could not finish must not
    # be reported as a finished scan, whatever it happened to find (#111).
    if scan_errors:
        exit_code = 2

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
            "language": "elixir",
            "project": args.project or args.project_dir,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": len(files),
            "critical": counters["critical"],
            "warning": counters["warning"],
            "info": counters["info"],
            "version": args.version,
            "status": "partial" if scan_errors else "ok",
            "findings": records,
            # Legacy issue-64 payload (title + samples) carried inside the
            # module summary so the combined JSON keeps per-finding samples.
            "report": _legacy_report(records, args.version),
            "extras": {"profile": profile_data, "external_tools": external_tools},
        }
        if scan_errors:
            doc["module_error"] = "ANALYZER_ERROR"
            doc["message"] = (
                "Elixir analysis did not complete: " + "; ".join(scan_errors[:5])
            )[:500]
        if os.environ.get("UBS_PROFILE") == "1":
            doc["profile"] = profile_data
        Path(args.json_out).write_text(json.dumps(doc, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.text_out:
        _render_text(args, files, counters, scan_errors, external_tools)

    for problem in scan_errors:
        sys.stderr.write(f"ubs-elixir: analysis incomplete: {problem}\n")
    sys.stderr.write(json.dumps({"counters": counters, "patterns": len(patterns),
                                 "errors": scan_errors}) + "\n")
    if args.completion_out:
        receipt = {"language": "elixir", "status": "partial" if scan_errors else "ok",
                   "files": len(files), **counters}
        if scan_errors:
            receipt["message"] = ("Elixir analysis did not complete: " + "; ".join(scan_errors[:5]))[:500]
        Path(args.completion_out).write_text(json.dumps(receipt) + "\n", encoding="utf-8")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
