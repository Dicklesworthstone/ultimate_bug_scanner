"""ubs_core.swift_scan — contract-v2 orchestrator for the Swift module (bead 0xjg.11).

One process replaces the legacy multi-spawn scan in modules/ubs-swift.sh:

  pattern layer   ubs_core.swift_patterns.*  — the rg pipelines (GREP_RN/RNI/RNW
                  + count_lines ladders), including the `grep -A<N>` intent
                  windows reproduced as ordered-stream emulations
  derived checks  cross-count ladders the rg layer cannot express (async vs
                  await, FileHandle open/close imbalance, @MainActor presence,
                  the Process info residual, Package.swift pins, storyboards)
  detectors       ubs_core.swift_detectors.*  — ports of the module's python
                  heredocs (archive extraction, shell execution, security
                  randomness, header injection, outbound URL, plist ATS,
                  entitlements, URLSession task correlation)
  analyzers       the registered swift analyzers (taint_swift_traversal +
                  taint_swift_redirect = the path-traversal / open-redirect
                  heredocs; narrowing_swift = helpers/type_narrowing_swift.py;
                  lifecycle_swift = helpers/resource_lifecycle_swift.py;
                  regex_swift has no legacy counter impact and stays off unless
                  --enable-new-analyzers)
  ast layer       ubs_core.swift_rules.generate + swift_ast.scan_all — the ONE
                  generated pack rule (swift.urlsession.task-no-resume) feeds
                  both run_urlsession_task_correlation and the rule-pack
                  summary findings, exactly like the legacy AG stream.
  optional tools  selected-file SwiftLint reports, collected fresh outside
                  the native source cache and appended to the same ledger.

Output contract (identical to py_scan/ruby_scan): NDJSON findings sink records
{rule, category_id, path, line, col, severity, count, message, suppressed};
legacy text renderer for --text-out; UBS summary JSON for --json-out; totals
recounted from the sink (summing per-record ``count``); exit 1 on criticals
(or --fail-on-warning).
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import pkgutil
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from ubs_core.io import iter_ndjson_lines, read_ndjson
from ubs_core.lexer import strip_comments_and_strings
from ubs_core.suppression import SourceSuppressions
from ubs_core.external_tools import scan_swiftlint

MARKER = "ubs:ignore"

# Meta-runner category_slug_for swift (ubs 5110-5136).
_CATEGORY_SLUGS = {
    1: "optionals", 2: "concurrency", 3: "closures", 4: "networking",
    5: "error-handling", 6: "security", 7: "crypto", 8: "filesystem",
    9: "threading", 10: "perf", 11: "debug", 12: "regex", 13: "swiftui",
    14: "memory", 15: "code-quality", 16: "resource-lifecycle",
    17: "info-plist", 18: "deprecations", 19: "build", 20: "packaging",
    21: "ui-safety", 22: "tests", 23: "l10n",
}

# Legacy print_header titles + print_category descriptions, in category order.
_SECTION_HEADERS = {
    1: "1. OPTIONALS / FORCE OPERATIONS",
    2: "2. CONCURRENCY / TASK",
    3: "3. CLOSURES / CAPTURE LISTS",
    4: "4. URLSESSION / NETWORKING",
    5: "5. ERROR HANDLING",
    6: "6. SECURITY",
    7: "7. CRYPTO / HASHING",
    8: "8. FILES & I/O",
    9: "9. THREADING / MAIN",
    10: "10. PERFORMANCE",
    11: "11. DEBUG / PRODUCTION",
    12: "12. REGEX",
    13: "13. SWIFTUI / COMBINE",
    14: "14. MEMORY / RETAIN",
    15: "15. CODE QUALITY MARKERS",
    16: "16. RESOURCE LIFECYCLE",
    17: "17. INFO.PLIST / ATS",
    18: "18. DEPRECATED APIs",
    19: "19. BUILD / SIGNING",
    20: "20. PACKAGING / SPM",
    21: "21. UI/UX SAFETY",
    22: "22. TESTS / HYGIENE",
    23: "23. LOCALIZATION / INTERNATIONALIZATION",
}

_CATEGORY_DETECTED = {
    1: ("Detects: force unwrap (!), try!, as!, IUO declarations, URL(string:)!",
        "Avoid crashes by binding optionals and using safe casts/errors."),
    2: ("Detects: Task launches, detached tasks, unsafe continuations, Sendable footguns",
        "Structured concurrency avoids leaks and deadlocks."),
    3: ("Detects: strong self in long-lived closures, unowned self hazards",
        "Use [weak self] where closures outlive self; prefer guard let self."),
    4: ("Detects: URLSession tasks, http literals, Data(contentsOf:), insecure trust handlers, manual URL queries",
        "Networking bugs cause hangs, security issues, and battery drain."),
    5: ("Detects: empty catches, try? discards, fatalError misuse",
        "Handle errors or propagate with throws."),
    6: ("Detects: trust-all URLSession delegate, hardcoded secrets, request path traversal, request-derived open redirects, request-derived response header injection, request-derived outbound URL/SSRF, insecure unarchiving, unsafe archive extraction, Process misuse",
        "Security bugs expose users and violate policies."),
    7: ("Detects: weak algorithms via CommonCrypto & CryptoKit Insecure.*, ECB mode flags, security-sensitive non-crypto randomness",
        "Prefer SHA-256/512 and authenticated encryption."),
    8: ("Detects: FileHandle leaks, blocking reads, path string concat",
        "Use URL and ensure closing handles."),
    9: ("Detects: sleeps/semaphores on main, missing MainActor hints",
        "UI work must happen on the main actor."),
    10: ("Detects: String += in loops, regex compile in loops, formatter churn",
         "Avoid obvious performance anti-patterns."),
    11: ("Detects: print/NSLog, debug flags, assertions",
         "Ensure debug artifacts are stripped from release."),
    12: ("Detects: nested quantifiers (ReDoS), untrusted predicate formats",
         "Regex bugs cause performance issues."),
    13: ("Detects: sink without store, .onReceive patterns, subscription lifetimes",
         "State management must retain subscriptions and avoid cycles."),
    14: ("Detects: retain cycles via Timer/Notification/closures, resource teardown",
         "Break cycles with weak references or invalidation."),
    15: ("Detects: TODO, FIXME, HACK, XXX",
         "Technical debt markers indicate work remaining."),
    16: ("Detects: Timer/URLSessionTask/Notification tokens/FileHandle/Combine/DispatchSource/CADisplayLink/KVO cleanups",
         "Unreleased resources leak memory, file descriptors, or tasks."),
    17: ("Detects: NSAppTransportSecurity exceptions, arbitrary loads",
         "ATS exceptions require justification; avoid blanket disables."),
    18: ("Detects: UIWebView/NSURLConnection, deprecated status bar APIs, keyWindow",
         "Remove deprecated APIs before submission."),
    19: ("Detects: entitlements anomalies, debug signing in release",
         "Ensure secure build settings."),
    20: ("Detects: unpinned SPM deps, branch deps, local paths, unsafeFlags",
         "Pin dependencies for reproducibility."),
    21: ("Detects: IUO IBOutlets, large storyboards",
         "Prefer safe IBOutlets and modular storyboards."),
    22: ("Detects: XCTFail placeholders, sleeps in tests",
         "Stable tests avoid sleeps and assert properly."),
    23: ("Detects: user-facing strings without NSLocalizedString, locale-sensitive formatting risks",
         "Localize strings and use locale-aware formatters."),
}
_CORRELATION_PREFIX = "ubs.correlation.urlsession."


def slug_for_category(category: int) -> str:
    return _CATEGORY_SLUGS.get(category, f"cat{category}")


@dataclass(frozen=True)
class CheckSpec:
    """Static render metadata for one legacy check, in print order."""

    category: int  # 0 = the AST rule-pack section (legacy, outside 1..23)
    rule_id: str
    subheader: str | None = None
    good: str | None = None
    desc: str | None = None
    # render detailed code samples for this bucket (legacy show_detailed_finding)
    samples: bool = False
    # print the good note only when these sibling buckets are absent too
    # (legacy `elif shell_critical -eq 0` style branches)
    good_suppressed_by: tuple[str, ...] = ()
    order: int = 0


@dataclass(frozen=True)
class Pattern:
    """One legacy rg pipeline: a category-scoped regex with count thresholds.

    thresholds is a descending list of (min_count_exclusive, severity): the
    first entry whose count > min_count wins. Ladders with DIFFERENT titles
    (force unwrap >30 vs >0, print/NSLog >50/>10/>0, tech debt >20/>10/>0)
    split into sibling patterns sharing a regex; ``max_count`` caps a tier so
    exactly one sibling fires per count, like the legacy if/elif chain.

    exclude_regex expresses legacy `grep -v` post-filters; include_regex
    expresses legacy keep-filters (`grep -E` on the pipeline output);
    swift_only restricts a pattern to *.swift files (the legacy
    `| grep "\\.swift:"` post-filter). ``window``/``after_regex`` reproduce
    the `rg | grep -A<N> -e P | grep ...` intent pipelines: the ordered match
    stream is expanded with <N> lines of trailing context before the
    keep/drop filters apply (see grep_after_emulation). ``always`` emits a
    count-0 aggregate record when nothing matched (legacy print_finding with
    a literal 0, e.g. "Task usages").
    """

    category: int
    rule_id: str
    title: str
    regex: str
    thresholds: tuple[tuple[int, str], ...]
    case_insensitive: bool = False
    exclude_regex: str | None = None  # legacy `grep -v` post-filter
    include_regex: str | None = None  # legacy keep-filter `grep -E`
    swift_only: bool = False
    max_count: int | None = None  # upper tier of a legacy if/elif ladder
    components: tuple[str, ...] = ()  # summed sub-counts (cat 15)
    window: int = 0  # legacy `grep -A<N>` context on the rg output stream
    after_regex: str | None = None  # `grep -A<N> -e P` pattern
    show_samples: bool = False  # legacy show_detailed_finding
    always: bool = False  # print the finding even at count 0
    multiline: bool = False  # ^-anchored pipelines (rg is line-anchored)
    executable_swift: bool = False  # Match Swift code, including string interpolation.

    def compiled(self) -> re.Pattern[str]:
        flags = re.IGNORECASE if self.case_insensitive else 0
        if self.multiline:
            flags |= re.MULTILINE
        return re.compile(self.regex, flags)

@dataclass
class ScanContext:
    files: list[Path]
    texts: dict[Path, str] = field(default_factory=dict)
    project_dir: Path = Path(".")
    skip_narrowing: bool = False
    ast_available: bool = False
    ast_records: list[dict] = field(default_factory=list)

    def text_of(self, path: Path) -> str:
        if path not in self.texts:
            try:
                self.texts[path] = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                self.texts[path] = ""
        return self.texts[path]

    def has_swift(self) -> bool:
        return any(p.suffix == ".swift" for p in self.files)


def line_text_of(text: str, pos: int) -> str:
    """The full line containing ``pos`` (used for marker/exclude checks)."""
    line_start = text.rfind("\n", 0, pos) + 1
    line_end = text.find("\n", pos)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end]


def file_match_entries(pattern: re.Pattern[str], path: Path, text: str,
                       match_text: str | None = None) -> list[tuple[Path, int, str, str]]:
    """Ordered rg-style entries [(path, line_no, display, line_text)] for one file.

    ``display`` mirrors the rg output line (path:line:code) so the marker and
    context filters see exactly what the legacy shell pipelines saw.
    """
    entries: list[tuple[Path, int, str, str]] = []
    seen: set[int] = set()
    line_no, previous = 1, 0
    for match in pattern.finditer(text if match_text is None else match_text):
        line_no += text.count("\n", previous, match.start())
        previous = match.start()
        if line_no in seen:
            continue
        seen.add(line_no)
        line_text = line_text_of(text, match.start())
        code = line_text.strip()
        entries.append((path, line_no, f"{path}:{line_no}:{line_text.strip()}", code[:240] if code else line_text[:240]))
    return entries


def grep_after_emulation(
    stream: list[tuple[Path, int, str, str]],
    window: int,
    after_regex: re.Pattern[str],
    include_regex: re.Pattern[str] | None,
    exclude_regex: re.Pattern[str] | None,
    exclude_ci: bool = False,
) -> list[tuple[Path, int, str, str]]:
    """Reproduce `rg | grep -A<N> -e P | [grep -v Q] | [grep -E R] | count_lines`.

    ``stream`` is the ordered rg output for one file (rg walks files one at a
    time, so cross-file adjacency cannot occur in the trees this parity
    targets). GNU grep prints each stream line at most once, restarts the
    context window at every match, and emits a `--` separator only across
    gaps; every emitted line (match, context, separator) then runs through
    the keep/drop filters and the count_lines marker filter.
    """
    match_positions = [i for i, entry in enumerate(stream) if after_regex.search(entry[3])]
    expanded: list[tuple[Path, int, str, str]] = []
    printed_upto = -1
    for pos in match_positions:
        end = min(pos + window, len(stream) - 1)
        if printed_upto >= 0 and pos > printed_upto + 1:
            expanded.append((Path("--"), 0, "--", "--"))
        for j in range(max(pos, printed_upto + 1), end + 1):
            expanded.append(stream[j])
        printed_upto = max(printed_upto, end)

    out = []
    for entry in expanded:
        _path, _line_no, display, line_text = entry
        if include_regex is not None and not include_regex.search(line_text):
            continue
        if exclude_regex is not None:
            hay = line_text.lower() if exclude_ci else line_text
            if exclude_regex.search(hay):
                continue
        out.append(entry)
    return out


def active_tier(pattern: Pattern, count: int) -> str | None:
    """Resolve one legacy if/elif ladder tier: this tier's severity, else None."""
    if pattern.max_count is not None and count > pattern.max_count:
        return None
    for min_count, severity in pattern.thresholds:
        if count > min_count:
            return severity
    return None


def scan_patterns(patterns: Sequence[Pattern], ctx: ScanContext, sink, skip: set[int],
                  prefilter: Any = None, errors: list[str] | None = None) -> None:
    """Run every pattern over the file list, writing sink records.

    Legacy parity semantics: counts are DISTINCT MATCHING LINES across the
    whole file list, severity is resolved ONCE per pattern from that
    project-wide count, and every record of a pattern carries that severity —
    so the sink recount equals the legacy print_finding buckets.
    """
    active = [p for p in patterns if p.category not in skip]
    if not active:
        return
    suppressions = SourceSuppressions("swift")
    executable_sources = {}
    needs_code = any(p.executable_swift for p in active)
    for path in ctx.files:
        text = ctx.text_of(path)
        suppressions.index(path, text)
        if needs_code and path.suffix == ".swift":
            try:
                executable_sources[path] = strip_comments_and_strings(text, "swift")
            except ValueError as exc:
                if errors is None:
                    raise
                errors.append(f"{path}: Swift lexical analysis: {exc}")
    for pattern in active:
        files = ctx.files
        if pattern.swift_only:
            files = [p for p in files if p.suffix == ".swift"]
        regex = pattern.compiled()
        include = re.compile(pattern.include_regex) if pattern.include_regex else None
        exclude = re.compile(pattern.exclude_regex, re.IGNORECASE if False else 0) if pattern.exclude_regex else None
        exclude_ci = False
        after = re.compile(pattern.after_regex) if pattern.after_regex else None
        hits: list[tuple[Path, int, str, str]] = []
        if pattern.components:
            for component in pattern.components:
                cregex = re.compile(component, re.IGNORECASE)
                for path in files:
                    if prefilter is not None and pattern.rule_id not in prefilter.candidate_rules_for(path):
                        continue
                    for entry in file_match_entries(cregex, path, ctx.text_of(path)):
                        hits.append(entry)
        else:
            for path in files:
                if prefilter is not None and pattern.rule_id not in prefilter.candidate_rules_for(path):
                    continue
                if pattern.executable_swift and path not in executable_sources:
                    continue
                code = executable_sources[path] if pattern.executable_swift else None
                file_hits = file_match_entries(regex, path, ctx.text_of(path), code)
                if pattern.window > 0 and after is not None:
                    hits.extend(grep_after_emulation(file_hits, pattern.window, after, include, exclude, exclude_ci))
                else:
                    for entry in file_hits:
                        line_text = entry[3]
                        if include is not None and not include.search(line_text):
                            continue
                        if exclude is not None and exclude.search(line_text):
                            continue
                        hits.append(entry)
        hits = [entry for entry in hits if not suppressions.is_suppressed(
            entry[0], entry[1], pattern.rule_id,
        )]
        count = len(hits)
        if count == 0 and pattern.always:
            # legacy print_finding with a literal 0 (e.g. "Task usages")
            sink.write(json.dumps({
                "rule": pattern.rule_id,
                "category_id": f"swift.{slug_for_category(pattern.category)}",
                "path": "", "line": 0, "col": 1,
                "severity": pattern.thresholds[-1][1],
                "count": 0,
                "scope": "project",
                "title": pattern.title,
                "message": pattern.title,
                "suppressed": False,
            }, ensure_ascii=False) + "\n")
            continue
        severity = active_tier(pattern, count)
        if severity is None:
            continue
        for path, line_no, _display, line_text in hits:
            sink.write(json.dumps({
                "rule": pattern.rule_id,
                "category_id": f"swift.{slug_for_category(pattern.category)}",
                "path": str(path),
                "line": line_no,
                "col": 1,
                "severity": severity,
                "count": 1,
                "title": pattern.title,
                "message": f"{pattern.title} — {line_text}" if line_text else pattern.title,
                "suppressed": False,
            }, ensure_ascii=False) + "\n")


def load_patterns(errors: list[str] | None = None) -> list[Pattern]:
    """Aggregate PATTERNS from every ubs_core.swift_patterns.* module."""
    from ubs_core import swift_patterns

    patterns: list[Pattern] = []
    for module_info in pkgutil.iter_modules(swift_patterns.__path__):
        if module_info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"ubs_core.swift_patterns.{module_info.name}")
        except Exception as exc:  # a broken pattern module must not kill the scan
            if errors is None:
                raise
            errors.append(f"pattern module {module_info.name}: {type(exc).__name__}: {exc}")
            sys.stderr.write(f"[ubs_core.swift_scan] pattern module {module_info.name} failed: {exc}\n")
            continue
        patterns.extend(getattr(module, "PATTERNS", []))
    return patterns


def load_derived(errors: list[str] | None = None) -> list[Callable]:
    """Aggregate DERIVED check callables from every swift_patterns module."""
    from ubs_core import swift_patterns

    derived: list[Callable] = []
    for module_info in pkgutil.iter_modules(swift_patterns.__path__):
        if module_info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"ubs_core.swift_patterns.{module_info.name}")
        except Exception as exc:
            if errors is None:
                raise
            errors.append(f"derived module {module_info.name}: {type(exc).__name__}: {exc}")
            continue
        derived.extend(getattr(module, "DERIVED", []))
    return derived


def rel_for(path: Path, project_dir: Path) -> str:
    """Resolve structured analyzer paths against their process cwd."""
    return str(path.resolve())


def run_derived(ctx: ScanContext, sink, skip: set[int], errors: list[str] | None = None) -> None:
    """Run the cross-count derived checks contributed by pattern modules."""
    # Every derived record belongs to a category. With all of them skipped
    # nothing can be reported, so the selection is not read or lexed here.
    if all(category in skip for category in _CATEGORY_SLUGS):
        return
    suppressions = SourceSuppressions("swift")
    for fn in load_derived(errors):
        try:
            for finding in fn(ctx):
                for record in suppressions.filter([finding]):
                    _write_record(sink, record, skip)
        except Exception as exc:
            if errors is None:
                raise
            errors.append(f"derived check {getattr(fn, '__name__', fn)}: {type(exc).__name__}: {exc}")
            sys.stderr.write(f"[ubs_core.swift_scan] derived check {getattr(fn, '__name__', fn)} failed: {exc}\n")


def run_detectors(ctx: ScanContext, sink, skip: set[int], errors: list[str] | None = None) -> None:
    """Run ubs_core.swift_detectors.* modules (legacy heredoc detector ports).

    Protocol: each module exposes ``scan(ctx) -> Iterable[dict]`` yielding
    final sink-record dicts; the orchestrator validates and writes them.
    """
    from ubs_core import swift_detectors

    for module_info in pkgutil.iter_modules(swift_detectors.__path__):
        if module_info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"ubs_core.swift_detectors.{module_info.name}")
        except Exception as exc:  # legacy heredoc failures degraded gracefully too
            if errors is None:
                raise
            errors.append(f"detector module {module_info.name}: {type(exc).__name__}: {exc}")
            sys.stderr.write(f"[ubs_core.swift_scan] detector module {module_info.name} failed: {exc}\n")
            continue
        scan = getattr(module, "scan", None)
        if scan is None:
            continue
        if getattr(module, "CATEGORY", None) in skip:
            continue
        try:
            for finding in scan(ctx):
                _write_record(sink, finding, skip)
        except Exception as exc:
            if errors is None:
                raise
            errors.append(f"detector {module_info.name}: {type(exc).__name__}: {exc}")
            sys.stderr.write(f"[ubs_core.swift_scan] detector {module_info.name} failed: {exc}\n")


def _write_record(sink, finding: dict, skip: set[int]) -> None:
    category = int(finding.get("category", 0) or 0)
    if category in skip:
        return
    project_scoped = finding.get("scope") in ("project", "project_aggregate")
    record = {
        "rule": str(finding.get("rule", "swift.detector")),
        "category_id": finding.get("category_id")
        or (f"swift.{slug_for_category(category)}" if category else ""),
        "path": str(finding.get("path", "")),
        "line": finding.get("line") if project_scoped else int(finding.get("line", 0) or 0),
        "col": int(finding.get("col", 1) or 1),
        "severity": finding.get("severity", "warning"),
        "count": finding.get("count") if project_scoped else int(finding.get("count", 1) or 0),
        "message": str(finding.get("message", "")),
        "suppressed": False,
    }
    for key in ("title", "description", "samples", "scope", "extras"):
        if finding.get(key) is not None:
            record[key] = finding[key]
    sink.write(json.dumps(record, ensure_ascii=False) + "\n")


def _analyzer_category(rule: str) -> int | None:
    """Registry analyzers ran inside their legacy categories."""
    if rule.startswith("swift.taint."):
        return 6
    if rule.startswith("swift.narrowing.") or rule.startswith("swift.guards."):
        return 1
    if rule.startswith("swift.regex."):
        return 12
    if rule.startswith("swift.lifecycle."):
        return 16
    return None


def run_analyzers(ctx: ScanContext, sink, skip: set[int], enable_new: bool = False,
                  prefilter: Any = None, errors: list[str] | None = None) -> None:
    """Run registered swift analyzers (taint, narrowing, lifecycle).

    ``regex_swift`` (ReDoS deep analysis) and ``guards_swift`` have no legacy
    counter impact — they stay off unless ``enable_new`` is set, keeping v2
    totals at legacy parity. Analyzer record paths retain their complete
    source identity for cache association.
    """
    from ubs_core import analyzers  # noqa: F401  (populate registry)
    from ubs_core.registry import RunContext, analyzers_for_lang

    for analyzer in analyzers_for_lang("swift", errors=errors):
        if analyzer.layer in ("regex", "guards") and not enable_new:
            continue
        category = {"taint": 6, "narrowing": 1, "guards": 1,
                    "lifecycle": 16, "regex": 12}.get(analyzer.layer)
        if category in skip:
            continue
        if analyzer.layer == "narrowing":
            # legacy run_swift_type_narrowing_checks degradation branches
            if ctx.skip_narrowing:
                _write_record(sink, {
                    "rule": "swift.narrowing", "category": 1,
                    "severity": "info", "count": 0,
                    "title": "Swift type narrowing checks skipped",
                    "message": "Swift type narrowing checks skipped",
                    "description": "Set UBS_SKIP_TYPE_NARROWING=0 to re-enable",
                    "degraded": True,
                }, skip)
                continue
            if not ctx.has_swift():
                _write_record(sink, {
                    "rule": "swift.narrowing", "category": 1,
                    "severity": "info", "count": 0,
                    "title": "No Swift sources detected",
                    "message": "No Swift sources detected",
                    "description": "Place .swift files in the project root to enable guard analysis",
                    "degraded": True,
                }, skip)
                continue
        if prefilter is not None:
            target_files = prefilter.filter_files_for_analyzer(analyzer.name, ctx.files)
        else:
            target_files = list(ctx.files)
        if not target_files:
            continue
        for path in target_files:
            run_ctx = RunContext(lang="swift", files=[path])
            try:
                for finding in analyzer.run(run_ctx):
                    rule = str(finding.get("rule", ""))
                    category = _analyzer_category(rule)
                    if category is None or category in skip:
                        continue
                    path_raw = str(finding.get("path", "") or "")
                    rel = rel_for(Path(path_raw), ctx.project_dir) if path_raw else ""
                    _write_record(sink, {
                        "rule": rule,
                        "category": category,
                        "path": rel,
                        "line": finding.get("line", 0),
                        "col": finding.get("col", 1),
                        "severity": finding.get("severity", "warning"),
                        "count": 1,
                        "message": finding.get("message", ""),
                        "extras": finding.get("extras"),
                    }, skip)
            except Exception as exc:
                if errors is None:
                    raise
                errors.append(f"{path}: {analyzer.name}: {type(exc).__name__}: {exc}")


# ─────────────────────────────────────────────────────────────────────────────
# Static check catalog: the renderer walks these in legacy print order, so the
# v2 text output announces every non-skipped check (subheader + finding bucket
# or good note) exactly like the legacy module — including checks that found
# nothing. Buckets aggregate sink records by rule id.
# ─────────────────────────────────────────────────────────────────────────────
CHECK_SPECS: tuple[CheckSpec, ...] = (
    # 1. OPTIONALS / FORCE OPERATIONS
    CheckSpec(1, "swift.optionals.force-heavy", "Force unwrap (!) occurrences", samples=True, order=10),
    CheckSpec(1, "swift.optionals.force-some", None,
              good="No obvious force unwraps detected by heuristic",
              good_suppressed_by=("swift.optionals.force-heavy",), order=11),
    CheckSpec(1, "swift.optionals.try-bang", "try! and as! occurrences",
              good="No try!", samples=True, order=20),
    CheckSpec(1, "swift.optionals.as-bang", None, good="No as!", samples=True, order=21),
    CheckSpec(1, "swift.optionals.iuo", "Implicitly unwrapped optionals (T!)",
              good="No IUO types", samples=True, order=30),
    CheckSpec(1, "swift.optionals.url-bang", "URL(string:) force unwrap (URL(...)!)",
              good="No URL(string:) force unwraps detected", samples=True, order=40),
    CheckSpec(1, "swift.narrowing", "Swift guard let validation",
              good="Swift guard clauses exit before force unwraps", order=50),
    # 2. CONCURRENCY / TASK
    CheckSpec(2, "swift.concurrency.task-usages", order=10),
    CheckSpec(2, "swift.concurrency.unawaited-async", order=20),
    CheckSpec(2, "swift.concurrency.escape-hatches", "@unchecked Sendable / nonisolated(unsafe)",
              good="No @unchecked Sendable / nonisolated(unsafe) detected",
              desc="Review for thread-safety and actor isolation correctness", order=30),
    CheckSpec(2, "swift.concurrency.async-rules", "Async concurrency coverage (ast-grep)", order=40),
    # 3. CLOSURES / CAPTURE LISTS
    CheckSpec(3, "swift.closures.strong-self", "Long-lived closures without [weak self] (heuristic)",
              # legacy: the rg pattern in this pipeline has an unmatched ")" and
              # never compiles, so the check ALWAYS reports the good note
              good="No obvious long-lived closure sites lacking [weak self] by heuristic",
              order=10),
    CheckSpec(3, "swift.closures.unowned-self", "[unowned self] captures",
              good="No [unowned self] captures detected",
              desc="Unowned capture can crash if self deallocates; prefer weak + guard",
              samples=True, order=20),
    # 4. URLSESSION / NETWORKING
    CheckSpec(4, "swift.networking.task-sites", "URLSession task creation sites (review resume/cancel)",
              good="No URLSession task creation detected", order=10),
    CheckSpec(4, "swift.networking.correlation", "URLSession task correlation (resume/cancel) [AST-guided]", order=20),
    CheckSpec(4, "swift.networking.http-literals", "http:// literals",
              good="No http:// literals", samples=True, order=30),
    CheckSpec(4, "swift.networking.data-contents", "Blocking Data(contentsOf:)",
              good="No Data(contentsOf:) usage detected", samples=True, order=40),
    CheckSpec(4, "swift.networking.manual-query", "Manual query string building (prefer URLComponents)",
              good="No obvious manual query URLs detected", samples=True, order=50),
    # 5. ERROR HANDLING
    CheckSpec(5, "swift.errors.empty-catch", "Empty catch blocks",
              good="No empty catch blocks", samples=True, order=10),
    CheckSpec(5, "swift.errors.try-question", "try? discarding errors",
              good="try? usage not excessive by heuristic", order=20),
    CheckSpec(5, "swift.errors.crash-sites", "fatalError/preconditionFailure presence",
              good="No fatalError/preconditionFailure detected", samples=True, order=30),
    # 6. SECURITY
    CheckSpec(6, "swift.security.trust-all", "Trust-all server trust delegates",
              good="No obvious trust-all delegate patterns", samples=True, order=10),
    CheckSpec(6, "swift.security.secrets", "Hardcoded secrets",
              good="No obvious hardcoded secrets", samples=True, order=20),
    CheckSpec(6, "swift.security.unarchiving", "Insecure unarchiving (NSKeyedUnarchiver)",
              good="No obvious insecure unarchiving", samples=True, order=30),
    CheckSpec(6, "swift.security.archive-extraction", "Archive extraction path traversal",
              good="No unvalidated archive extraction path construction detected",
              desc="Expand/canonicalize archive entry destinations and reject paths outside the extraction root.", order=40),
    CheckSpec(6, "swift.taint.request_path_traversal", "Request-derived filesystem paths",
              good="No request-derived file path sinks detected",
              desc="Reduce request/query/url/upload filenames to a basename or canonicalize and prove the final URL stays under the allowed root.", order=50),
    CheckSpec(6, "swift.taint.request_open_redirect", "Request-derived open redirects",
              good="No request-derived redirect sinks detected",
              desc="Validate redirect targets as local URLs or parse and allow-list their scheme and host before redirects or Location headers.", order=60),
    CheckSpec(6, "swift.taint.header-injection", "Request-derived response headers",
              good="No request-derived response header sinks detected",
              desc="Reject or strip CR/LF before writing request data to response headers; encode Content-Disposition filenames or use a header-safe helper.", order=70),
    CheckSpec(6, "swift.taint.outbound-url", "Request-derived outbound HTTP URLs",
              good="No request-derived outbound HTTP URL sinks detected",
              desc="Validate outbound URLs with URL parsing plus explicit https scheme and host allow-list checks before URLSession, URLRequest, Data(contentsOf:), or HTTP client calls.", order=80),
    CheckSpec(6, "swift.taint.analysis-limited", "Swift flow analysis requires local review", order=85),
    CheckSpec(6, "swift.security.shell-exec", "Process/posix shell usage", order=90),
    CheckSpec(6, "swift.security.process-other", None,
              good="No Process/system invocations detected",
              good_suppressed_by=("swift.security.shell-exec",), samples=True, order=91),
    # 7. CRYPTO / HASHING
    CheckSpec(7, "swift.crypto.commoncrypto", "CommonCrypto MD5/SHA1",
              good="No CommonCrypto MD5/SHA1", samples=True, order=10),
    CheckSpec(7, "swift.crypto.insecure", "CryptoKit Insecure.*",
              good="No CryptoKit Insecure algorithms", samples=True, order=20),
    CheckSpec(7, "swift.crypto.ecb", "ECB mode flags (CommonCrypto)",
              good="No ECB mode flags", samples=True, order=30),
    CheckSpec(7, "swift.crypto.weak-randomness", "Security-sensitive non-crypto randomness",
              good="No security-sensitive non-crypto randomness detected",
              desc="Use SecRandomCopyBytes, CryptoKit SymmetricKey/Nonce generation, or a cryptographic helper for tokens, sessions, CSRF nonces, OTPs, salts, API keys, and secrets", order=40),
    # 8. FILES & I/O
    CheckSpec(8, "swift.files.filehandle", "FileHandle open without close in file",
              good="No FileHandle close imbalance by heuristic", order=10),
    CheckSpec(8, "swift.files.string-contents", "String(contentsOf:) usage",
              good="No String(contentsOf:)", samples=True, order=20),
    CheckSpec(8, "swift.files.path-concat", "Path string concatenation",
              good="No significant string path concatenation", order=30),
    # 9. THREADING / MAIN
    CheckSpec(9, "swift.threading.main-actor", "UI frameworks used but no @MainActor annotations found (heuristic)",
              good="MainActor annotation presence not obviously missing", order=10),
    CheckSpec(9, "swift.threading.sleep-main", "sleep/usleep on main queue",
              good="No sleep/usleep on main queue", samples=True, order=20),
    CheckSpec(9, "swift.threading.main-sync", "DispatchQueue.main.sync usage",
              good="No DispatchQueue.main.sync", samples=True, order=30),
    # 10. PERFORMANCE
    CheckSpec(10, "swift.perf.string-loops", "String concatenation in loops (heuristic)",
              good="No obvious string += loop patterns", order=10),
    CheckSpec(10, "swift.perf.regex-loops", "NSRegularExpression init near loops (heuristic)",
              good="No NSRegularExpression-in-loop patterns", order=20),
    CheckSpec(10, "swift.perf.formatter-churn", "DateFormatter/JSONDecoder churn",
              good="No excessive formatter/decoder churn by heuristic", order=30),
    # 11. DEBUG / PRODUCTION
    CheckSpec(11, "swift.debug.print-many", "print/NSLog occurrences", order=10),
    CheckSpec(11, "swift.debug.print-some", None, order=11),
    CheckSpec(11, "swift.debug.print-minimal", None, good="No print/NSLog",
              good_suppressed_by=("swift.debug.print-many", "swift.debug.print-some"), order=12),
    CheckSpec(11, "swift.debug.ifdebug", "#if DEBUG blocks",
              good="No #if DEBUG blocks detected", order=20),
    CheckSpec(11, "swift.debug.failing-asserts", "assert(false) or assertionFailure()",
              good="No always-failing assertions detected", samples=True, order=30),
    # 12. REGEX
    CheckSpec(12, "swift.regex_cat.nested-quantifiers", "Nested quantifiers (potential catastrophic backtracking)",
              good="No obvious nested-quantifier patterns", samples=True, order=10),
    CheckSpec(12, "swift.regex_cat.nspredicate", "NSPredicate(format:) usage",
              good="No NSPredicate(format:) usage detected", samples=True, order=20),
    # 13. SWIFTUI / COMBINE
    CheckSpec(13, "swift.swiftui.sink-unstored", "Combine .sink without obvious .store(in:) nearby (heuristic)",
              good="No obvious unstored sink calls", samples=True, order=10),
    CheckSpec(13, "swift.swiftui.onreceive", "SwiftUI onReceive usage",
              good="No .onReceive usage detected", samples=True, order=20),
    # 14. MEMORY / RETAIN
    CheckSpec(14, "swift.memory.timers", "Timer scheduled (review invalidation & capture lists)",
              good="No Timer.scheduledTimer usage", samples=True, order=10),
    CheckSpec(14, "swift.memory.block-observers", "NotificationCenter block-based observers",
              good="No block-based NotificationCenter observers", samples=True, order=20),
    CheckSpec(14, "swift.memory.cadisplaylink", "CADisplayLink created (ensure invalidate)",
              good="No CADisplayLink usage detected", samples=True, order=30),
    # 15. CODE QUALITY MARKERS (no subheader in legacy)
    CheckSpec(15, "swift.quality.debt-heavy", order=10),
    CheckSpec(15, "swift.quality.debt-moderate", order=11),
    CheckSpec(15, "swift.quality.debt-minimal", good="No technical debt markers",
              good_suppressed_by=("swift.quality.debt-heavy", "swift.quality.debt-moderate"), order=12),
    # 16. RESOURCE LIFECYCLE
    CheckSpec(16, "swift.lifecycle", "Resource lifecycle correlation (Swift)",
              good="All tracked resource acquisitions show matching cleanup or usage",
              good_suppressed_by=("swift.lifecycle.analysis-limited",), order=10),
    CheckSpec(16, "swift.lifecycle.analysis-limited", "Swift resource analysis requires local review", order=20),
    # 17. INFO.PLIST / ATS
    CheckSpec(17, "swift.infoplist.ats-parse", "Info.plist ATS precise parsing",
              good="No problematic ATS settings found via plist parsing", order=10),
    CheckSpec(17, "swift.infoplist.ats-regex", "ATS allows arbitrary loads (regex heuristic)",
              good="No obvious ATS arbitrary-loads strings", order=20),
    CheckSpec(17, "swift.infoplist.web-content", "NSAllowsArbitraryLoadsInWebContent",
              good="No NSAllowsArbitraryLoadsInWebContent=true found", order=30),
    # 18. DEPRECATED APIs
    CheckSpec(18, "swift.deprecations.webview", "UIWebView/NSURLConnection",
              good="No UIWebView/NSURLConnection detected", samples=True, order=10),
    CheckSpec(18, "swift.deprecations.statusbar", "Deprecated status bar APIs / keyWindow",
              good="No obvious deprecated status bar/keyWindow usage", samples=True, order=20),
    # 19. BUILD / SIGNING
    CheckSpec(19, "swift.build.entitlements", "Entitlements parsing (.entitlements)",
              good="No suspicious entitlements detected (heuristic set)", order=10),
    CheckSpec(19, "swift.build.debug-signing", "Debug signing identifiers in Release configs (heuristic)",
              good="No obvious debug signing strings", order=20),
    # 20. PACKAGING / SPM
    CheckSpec(20, "swift.packaging.branch-pins", "Package.swift branch/revision/unsafeFlags",
              good="No branch/revision SPM pins detected",
              good_suppressed_by=("swift.packaging.no-manifest",), order=10),
    CheckSpec(20, "swift.packaging.unsafe-flags", None, good="No SPM unsafeFlags detected",
              good_suppressed_by=("swift.packaging.no-manifest",), order=20),
    CheckSpec(20, "swift.packaging.no-manifest", None, order=30),
    # 21. UI/UX SAFETY
    CheckSpec(21, "swift.uisafety.iboutlet-iuo", "IBOutlet IUO (T!)",
              good="No IUO IBOutlets detected", samples=True, order=10),
    CheckSpec(21, "swift.uisafety.storyboards", "Many storyboards (heuristic)",
              good="Storyboard count not high", order=20),
    # 22. TESTS / HYGIENE
    CheckSpec(22, "swift.tests.xctfail-todo", 'XCTFail("TODO")',
              good='No placeholder XCTFail("TODO")', samples=True, order=10),
    CheckSpec(22, "swift.tests.sleeps", "sleep/usleep in tests",
              good="No sleep/usleep patterns in tests by heuristic", order=20),
    # 23. LOCALIZATION
    CheckSpec(23, "swift.l10n.ui-strings", "Hard-coded user-facing strings (heuristic)",
              good="No obvious unlocalized UI strings", order=10),
    CheckSpec(23, "swift.l10n.string-format", "String(format:) without explicit locale (heuristic)",
              good="No String(format:) without locale found", order=20),
)
_BAR = "━" * 64

_SPEC_BY_RULE = {spec.rule_id: spec for spec in CHECK_SPECS}
_LIFECYCLE_SUMMARY = {
    "timer": "Timer scheduled but never invalidated",
    "urlsession_task": "URLSession task created but not resumed/cancelled",
    "notification_token": "NotificationCenter observer token not removed",
    "file_handle": "FileHandle opened without close()",
    "combine_sink": "Combine sink not stored, may be dropped immediately",
    "dispatch_source": "DispatchSource created but not cancelled/resumed",
    "cadisplaylink": "CADisplayLink created but not invalidated",
    "kvo_observer": "KVO addObserver without removeObserver",
}


class _Renderer:
    def __init__(self, args, records: list[dict]):
        self.args = args
        self.records = records
        self.buckets: dict[str, list[dict]] = {}
        for rec in records:
            self.buckets.setdefault(str(rec.get("rule", "")), []).append(rec)
        # Contract-v2 text marker (#110): the meta-runner scrapes counts out of
        # a module's text output, and this line is its proof that the text came
        # from a conforming module rather than from arbitrary output that
        # happens to contain "Critical issues:".
        self.lines: list[str] = [
            f"UBS module: swift (contract v2) — {args.project or args.project_dir}"
        ]
        self.detailed = 0
        self.complete = True
        self._line_cache: dict[str, list[str]] = {}

    # ── legacy print primitives (colors stripped: the meta runner captures
    # module output with NO_COLOR=1 in every manifest/CI context) ──
    def header(self, title: str) -> None:
        self.lines += ["", _BAR, title, _BAR]

    def category(self, cat: int) -> None:
        detects, prefer = _CATEGORY_DETECTED[cat]
        self.lines += ["", f"▓▓▓ {detects}", prefer]

    def subheader(self, text: str) -> None:
        self.lines += ["", f"• {text}"]

    def finding(self, sev: str, count: int, title: str, desc: str | None) -> None:
        if sev == "good" and not self.complete:
            return
        label = {"critical": "🔥 CRITICAL", "warning": "⚠ Warning", "good": "✓ OK"}.get(sev, "ℹ Info")
        if sev == "good":
            self.lines.append(f" ✓ OK {title}")
            return
        self.lines.append(f" {label} ({count} found)")
        self.lines.append(f" {title}")
        if desc:
            self.lines.append(f" {desc}")

    def _code(self, path: str, line_no: int) -> str:
        if path not in self._line_cache:
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    self._line_cache[path] = fh.readlines()
            except OSError:
                self._line_cache[path] = []
        lines = self._line_cache[path]
        idx = line_no - 1
        return lines[idx].rstrip("\n") if 0 <= idx < len(lines) else ""

    def samples(self, items: list[tuple[str, int, str]]) -> None:
        for path, line_no, rule in items:
            if self.detailed >= self.args.max_detailed:
                self.lines.append("(max detailed samples reached; increase --max-detailed to see more)")
                return
            self.detailed += 1
            self.lines.append(f" {path}:{line_no} [rule:{rule}]")
            code = self._code(path, line_no)
            if code:
                self.lines.append(f" {code}")

    def embedded_samples(self, recs: list[dict], limit: int = 5) -> None:
        items: list[tuple[str, int, str]] = []
        for rec in recs:
            for s in rec.get("samples") or []:
                items.append((str(s.get("path", "")), int(s.get("line", 0) or 0), rec["rule"]))
        self.samples(items[:limit])

    # ── bucket accessors ──
    def count(self, rule: str) -> int:
        return sum(int(rec.get("count", 1) or 0) for rec in self.buckets.get(rule, []))

    def severity(self, rule: str) -> str:
        recs = self.buckets.get(rule) or [{}]
        return str(recs[0].get("severity", "info"))

    def title(self, rule: str) -> str:
        recs = self.buckets.get(rule) or []
        for rec in recs:
            if rec.get("title"):
                return str(rec["title"])
        if recs and recs[0].get("message"):
            return str(recs[0]["message"])
        return rule

    def desc(self, rule: str, spec: CheckSpec | None) -> str | None:
        for rec in self.buckets.get(rule, []):
            if rec.get("description"):
                return str(rec["description"])
        return spec.desc if spec else None

    def per_line_samples(self, rule: str, limit: int = 5) -> list[tuple[str, int, str]]:
        return [
            (str(rec.get("path", "")), int(rec.get("line", 0) or 0), rec["rule"])
            for rec in self.buckets.get(rule, [])
            if rec.get("path") and int(rec.get("line", 0) or 0) > 0
        ][:limit]

    def render(self, skip: set[int], complete: bool = True,
               external_tools: Sequence[dict] = ()) -> None:
        self.complete = complete
        for cat in range(1, 24):
            if cat in skip:
                continue
            self.header(_SECTION_HEADERS[cat])
            self.category(cat)
            for spec in sorted([s for s in CHECK_SPECS if s.category == cat], key=lambda s: s.order):
                if spec.subheader:
                    self.subheader(spec.subheader)
                self.render_spec(spec)
            if cat == 15:
                self.render_swiftlint(external_tools)
        self.render_ast_section()

    def render_swiftlint(self, external_tools: Sequence[dict]) -> None:
        groups: dict[tuple[str, str], list[dict]] = {}
        for rule, bucket in self.buckets.items():
            if rule.startswith("swift.swiftlint."):
                for record in bucket:
                    key = (rule, str(record.get("severity", "warning")))
                    groups.setdefault(key, []).append(record)
        outcomes = [row for row in external_tools if row.get("tool") == "swiftlint"]
        if not groups and not outcomes:
            return
        self.subheader("SwiftLint")
        for (rule, severity), records in sorted(groups.items()):
            self.finding(severity, sum(int(row.get("count", 1) or 0) for row in records),
                         "SwiftLint: " + rule.removeprefix("swift.swiftlint."), None)
            limit = min(max(0, self.args.detail_limit),
                        max(0, self.args.max_detailed - self.detailed))
            for record in records[:limit]:
                self.detailed += 1
                self.lines.append(
                    f" {record.get('path', '')}:{record.get('line', 1)}:{record.get('col', 1)} "
                    f"[rule:{rule}] → {record.get('message', '')}"
                )
            if len(records) > limit:
                self.lines.append(f" (and {len(records) - limit} more)")
        for outcome in outcomes:
            if outcome.get("status") == "skipped":
                self.lines.append(" SwiftLint skipped: " + str(outcome.get("reason", "not requested")))
            elif outcome.get("status") == "partial":
                self.lines.append(" SwiftLint did not complete; see analysis diagnostics.")
            elif not groups:
                self.finding("good", 0, "No SwiftLint findings", None)

    def render_spec(self, spec: CheckSpec) -> None:
        if spec.rule_id in {"swift.taint.analysis-limited", "swift.lifecycle.analysis-limited"}:
            recs = self.buckets.get(spec.rule_id, [])
            if recs:
                self.finding("warning", self.count(spec.rule_id), spec.subheader or spec.rule_id,
                             "The listed scopes retain conservative unknown effects; review these limitations.")
                for rec in recs[:self.args.detail_limit]:
                    self.lines.append(
                        f" {rec.get('path', '')}:{rec.get('line', 0)}:{rec.get('col', 1)} "
                        f"[rule:{rec['rule']}] → {rec.get('message', '')}"
                    )
            return
        if spec.rule_id == "swift.lifecycle":
            # The check is an overview; registered analyzers emit one rule
            # per resource kind. Keep distinct reasons and severities visible
            # instead of treating the absent overview bucket as proof of cleanup.
            groups: dict[tuple[str, str, str], list[dict]] = {}
            for rule, bucket in self.buckets.items():
                if (rule != "swift.lifecycle" and not rule.startswith("swift.lifecycle.")) or rule == "swift.lifecycle.analysis-limited":
                    continue
                for rec in bucket:
                    reason = str(rec.get("message") or rec.get("title") or "Resource cleanup requires review")
                    key = (rule, str(rec.get("severity", "warning")), reason)
                    groups.setdefault(key, []).append(rec)
            if groups:
                for (rule, severity, reason), recs in groups.items():
                    self.finding(severity, sum(int(rec.get("count", 1) or 0) for rec in recs), reason, None)
                    limit = max(0, self.args.detail_limit)
                    for rec in recs[:limit]:
                        if rec.get("path"):
                            self.lines.append(
                                f" {rec['path']}:{rec.get('line', 0)}:{rec.get('col', 1)} [rule:{rule}]"
                            )
                    if len(recs) > limit:
                        self.lines.append(f" (and {len(recs) - limit} more)")
            elif spec.good and not self.buckets.get("swift.lifecycle.analysis-limited"):
                self.finding("good", 0, spec.good, None)
            return
        if spec.rule_id == "swift.networking.correlation":
            # degradation/good records land under the check's own rule id;
            # per-finding buckets use the legacy ubs.correlation.* ids
            for rec in self.buckets.get("swift.networking.correlation", []):
                self.finding(str(rec.get("severity", "info")), int(rec.get("count", 0) or 0),
                             str(rec.get("title") or rec.get("message", "")), rec.get("description"))
            correlation = [r for r in self.buckets if r.startswith(_CORRELATION_PREFIX)]
            if correlation:
                for rule in correlation:
                    self.finding(self.severity(rule), self.count(rule),
                                 self.title(rule), self.desc(rule, None))
                    self.embedded_samples(self.buckets[rule], limit=3)
            elif not self.buckets.get("swift.networking.correlation") and spec.good:
                self.finding("good", 0, spec.good, None)
            return
        if spec.rule_id == "swift.narrowing":
            recs = [rec for rule, bucket in self.buckets.items()
                    if rule.startswith("swift.narrowing") for rec in bucket]
            findings = [r for r in recs if not r.get("degraded")]
            degraded = [r for r in recs if r.get("degraded")]
            if findings:
                count = sum(int(r.get("count", 1) or 0) for r in findings)
                self.finding(str(findings[0].get("severity", "warning")), count,
                             "Swift guard let else-block may continue", "Examples:")
                for rec in findings[:3]:
                    self.lines.append(
                        f" {rec.get('path', '')}:{rec.get('line', 0)}:{rec.get('col', 1)} "
                        f"[rule:{rec['rule']}] → {rec.get('message', '')}"
                    )
                if count > 3:
                    self.lines.append(f" (and {count - 3} more)")
            elif degraded:
                for rec in degraded:
                    self.finding(str(rec.get("severity", "info")), int(rec.get("count", 0) or 0),
                                 str(rec.get("title") or rec.get("message", "")), rec.get("description"))
            elif spec.good:
                self.finding("good", 0, spec.good, None)
            return
        rule = spec.rule_id
        if rule in self.buckets:
            count = self.count(rule)
            severity = self.severity(rule)
            self.finding(severity, count, self.title(rule), self.desc(rule, spec))
            if _SPEC_BY_RULE[rule].samples:
                if rule == "swift.security.process-other":
                    self.embedded_samples(self.buckets[rule], limit=5)
                else:
                    self.samples(self.per_line_samples(rule))
            return
        if spec.good and not any(s in self.buckets for s in spec.good_suppressed_by):
            self.finding("good", 0, spec.good, None)

    def render_ast_section(self) -> None:
        self.header("AST-GREP RULE PACK FINDINGS")
        if not self.args.ast_available:
            self.lines.append(" ⚠ ast-grep not available; rule pack skipped.")
            return
        pack = [
            rule for rule in self.buckets
            if any(rec.get("source") == "ast-grep" for rec in self.buckets[rule])
        ]
        if not pack:
            return
        self.subheader("ast-grep rule-pack summary")
        for rule in sorted(pack):
            count = self.count(rule)
            if count <= 0:
                continue
            self.finding(self.severity(rule), count, self.title(rule), None)
            self.embedded_samples(self.buckets[rule], limit=self.args.detail_limit)

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _skip_set(args) -> set[int]:
    return {int(part) for part in (args.skip or "").split(",") if part.strip().isdigit()}


def _legacy_report(records: list[dict], version: str) -> dict:
    """Legacy issue-64 payload: per-rule aggregated findings with samples."""
    by_rule: dict[tuple[str, str], list[dict]] = {}
    for rec in records:
        rule = str(rec.get("rule", ""))
        severity = str(rec.get("severity", "info")) if rule.startswith("swift.swiftlint.") else ""
        by_rule.setdefault((rule, severity), []).append(rec)
    findings = []
    for rule, recs in by_rule.items():
        first = recs[0]
        samples = []
        for rec in recs:
            samples.extend(rec.get("samples") or ([{
                "path": rec["path"], "line": int(rec.get("line", 0) or 0),
            }] if rec.get("path") else []))
        findings.append({
            "severity": first.get("severity", "info"),
            "count": sum(int(rec.get("count", 1) or 0) for rec in recs),
            "title": str(first.get("title") or first.get("message", ""))[:200],
            "description": str(first.get("description", "")),
            "samples": samples[:3],
        })
    return {"version": version, "findings": findings}


def _swift_taint_source_drops(files):
    """Aggregate ubs:ignore[taint-source] drops/warnings across the swift files
    via the one engine-shared computation, so an applied drop is always listed.
    Nothing is swallowed: a read/parse failure fails the scan closed (see main()).
    """
    from pathlib import Path
    from ubs_core.analyzers.taint_swift_traversal import swift_taint_source_drops
    drops, warnings = [], []
    for path in files:
        text = Path(path).read_text(encoding='utf-8', errors='replace')
        _offsets, file_drops, file_warnings = swift_taint_source_drops(path, text)
        drops.extend(file_drops)
        warnings.extend(file_warnings)
    return drops, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ubs_core.swift_scan")
    parser.add_argument("--files-from", default="-", help="NUL-separated file list ('-' = stdin)")
    parser.add_argument("--sink", required=True, help="NDJSON findings sink path")
    parser.add_argument("--completion-out", default="", help="Receipt written after all analysis and reports finish")
    parser.add_argument("--project-dir", default="", help="scan root for rel-path parity")
    parser.add_argument("--no-swiftlint", action="store_true",
                        default=os.environ.get("UBS_SKIP_EXTRA_TOOLS") == "1",
                        help="disable optional SwiftLint inspection")
    parser.add_argument("--external-timeout", type=float, default=120.0,
                        help="seconds allowed for the optional SwiftLint analyzer")
    parser.add_argument("--skip", default="", help="comma-separated category numbers to skip")
    parser.add_argument("--ast-rule-dir", default="", help="consolidated ast-grep rule dir")
    parser.add_argument("--ast-available", action="store_true",
                        help="ast-grep was available to the module (degradation parity)")
    parser.add_argument("--skip-type-narrowing", action="store_true",
                        help="UBS_SKIP_TYPE_NARROWING=1 (legacy env escape)")
    parser.add_argument("--text-out", default="", help="write the legacy-format text report here")
    parser.add_argument("--json-out", default="", help="write the UBS summary JSON document here")
    parser.add_argument("--project", default="", help="project path recorded in the json summary")
    parser.add_argument("--version", default="", help="module version recorded in the json summary")
    parser.add_argument("--max-detailed", type=int, default=250)
    parser.add_argument("--detail-limit", type=int, default=3)
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument("--enable-new-analyzers", action="store_true",
                        help="run analyzers with no legacy counter impact (regex_swift)")
    args = parser.parse_args(argv)

    if args.files_from in ("-", ""):
        data = sys.stdin.buffer.read()
    else:
        data = Path(args.files_from).read_bytes()
    entries = data.split(b"\0") if b"\0" in data else data.splitlines()
    files = [Path(raw.decode("utf-8", "surrogateescape")) for raw in entries if raw.strip()]
    skip = _skip_set(args)
    project_dir = Path(args.project_dir) if args.project_dir else Path(".")
    ctx = ScanContext(files=files, project_dir=project_dir,
                      skip_narrowing=args.skip_type_narrowing,
                      ast_available=args.ast_available)
    # Collect failures from every contributing layer before deciding whether
    # this invocation may publish a successful completion receipt.
    scan_errors: list[str] = []
    patterns = load_patterns(scan_errors)
    # A file whose comment/literal structure cannot be lexed has no provable
    # marker ownership. It is excluded and the scan is partial, while other
    # selected files still contribute their findings.
    suppressions = SourceSuppressions("swift")
    if any(category not in skip for category in _CATEGORY_SLUGS):
        eligible_files = []
        for path in files:
            try:
                suppressions.index(path, ctx.text_of(path))
            except ValueError as exc:
                scan_errors.append(f"{path}: Swift lexical analysis: {type(exc).__name__}: {exc}")
            else:
                eligible_files.append(path)
        ctx.files = eligible_files

    from ubs_core.cache import CapturingSink, ScanCache

    cache = ScanCache(
        lang="swift",
        project_dir=project_dir,
        skip=args.skip,
        custom_rules=args.ast_rule_dir,
        extra=f"ast_available={args.ast_available};skip_narrowing={args.skip_type_narrowing};new_analyzers={args.enable_new_analyzers}",
        execution_tools={"UBS_AST_GREP_BIN": "ast-grep"} if args.ast_rule_dir else None,
    )
    cached_findings, files_to_scan = cache.partition_files(ctx.files)

    capturing_sink = None
    if files_to_scan:
        from ubs_core.prefilter import build_prefilter_index, run_prefilter
        from ubs_core.registry import analyzers_for_lang
        from ubs_core.swift_rules import _RULES

        swift_analyzers = [a.name for a in analyzers_for_lang("swift", errors=scan_errors)]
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
            analyzers=swift_analyzers,
            lang="swift",
        )
        prefilter_res = run_prefilter(files_to_scan, prefilter_index)

        scan_ctx = ScanContext(
            files=files_to_scan,
            texts=ctx.texts,
            project_dir=project_dir,
            skip_narrowing=args.skip_type_narrowing,
            ast_available=args.ast_available,
        )
        capturing_sink = CapturingSink()
        if args.ast_rule_dir:
            from ubs_core.swift_ast import scan_all

            ast_files = prefilter_res.ast_files if not prefilter_res.is_bypass else files_to_scan
            scan_all(Path(args.ast_rule_dir), ast_files, scan_ctx, capturing_sink, skip=skip,
                     detail_limit=args.detail_limit, errors=scan_errors)
        if args.ast_available and not scan_ctx.ast_stream_ok:
            _write_record(capturing_sink, {
                "rule": "swift.concurrency.async-rules",
                "category": 2,
                "severity": "info",
                "count": 0,
                "title": "ast-grep stream unavailable",
                "message": "ast-grep stream unavailable",
                "description": "Concurrency summary requires ast-grep JSON stream output",
                "degraded": True,
            }, skip)
        run_detectors(scan_ctx, capturing_sink, skip, errors=scan_errors)
        run_analyzers(scan_ctx, capturing_sink, skip, enable_new=args.enable_new_analyzers,
                      prefilter=prefilter_res, errors=scan_errors)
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
        # Thresholds and derived checks depend on the complete selected input,
        # including cache hits. Recompute these inexpensive report-level facts
        # here; only source-local AST/detector/analyzer records enter the cache.
        # Direct emission also preserves genuine pathless aggregate findings.
        scan_patterns(patterns, ctx, sink_file, skip, errors=scan_errors)
        run_derived(ctx, sink_file, skip, errors=scan_errors)
        for f in files:
            recs = cached_findings.get(f)
            if recs is None and capturing_sink is not None:
                recs = capturing_sink.get_for_file(f)
            if recs:
                # Conservative recovery preserves findings from the rest of
                # the file; it does not prove that the unsupported construct
                # was analyzed. Keep that coverage failure separate from
                # finding severity and suppression, and out of the reusable
                # cache. A warning-only or suppressed limitation must never
                # publish a successful scan receipt (#204).
                for record in recs:
                    if record.get("rule") in {
                        "swift.taint.analysis-limited", "swift.lifecycle.analysis-limited"
                    }:
                        reason = record.get("extras", {}).get("reason") or record.get("message", "")
                        problem = (f"{f}:{record.get('line', 0)}:{record.get('col', 1)}: "
                                   f"{record['rule']}: {reason}; analysis is incomplete")
                        if problem not in scan_errors:
                            scan_errors.append(problem)
                for r in suppressions.filter(recs):
                    sink_file.write(json.dumps(r, ensure_ascii=False) + "\n")

    # Derived checks run after the source-local passes. Wait for them too:
    # no incomplete invocation may populate the reusable file cache.
    if not scan_errors and files_to_scan and capturing_sink is not None:
        cache.store_scanned_files(files_to_scan, {
            path: suppressions.filter(records) for path, records in capturing_sink.by_file.items()
        })
    cache_file = os.environ.get("UBS_CACHE_FILE") or (os.path.splitext(args.sink)[0] + ".cache")
    cache.write_stats(cache_file)

    # Tool availability and SwiftLint configuration can change without any
    # selected source edit. Keep this evidence out of the native file cache.
    external_errors: list[str] = []
    tool_outcomes: list[dict] = []
    if 15 not in skip and not args.no_swiftlint:
        with Path(args.sink).open("a", encoding="utf-8") as sink_file:
            tool_outcomes = scan_swiftlint(
                ctx.files, sink_file, args.project_dir, args.external_timeout, external_errors,
            )
    metrics_dir = os.environ.get("UBS_METRICS_DIR")
    if metrics_dir:
        try:
            Path(metrics_dir, "external-tools.json").write_text(
                json.dumps({"external_tools": tool_outcomes}, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            external_errors.append(f"Could not deliver SwiftLint analyzer outcomes: {exc}")

    # The sink is the single source of truth: recount severities from it so
    # every layer, including optional tools, is reflected.
    counters = {"critical": 0, "warning": 0, "info": 0}
    with Path(args.sink).open(encoding="utf-8") as stream:
        for record in iter_ndjson_lines(stream, args.sink):
            severity = record.get("severity", "info")
            if severity in counters:
                counters[severity] += int(record.get("count", 1) or 0)

    try:
        taint_drops, taint_warn = _swift_taint_source_drops(files)
    except Exception as exc:
        scan_errors.append("taint-source drop listing failed: %s: %s" % (type(exc).__name__, exc))
        taint_drops, taint_warn = [], []
    for warning in taint_warn:
        sys.stderr.write("ubs-swift: ubs:ignore[taint-source] ignored at %s:%s (needs exactly [taint-source] + a non-empty reason)\n" % (warning['path'], warning['line']))
    native_complete = not scan_errors
    scan_errors.extend(external_errors)
    exit_code = 1 if counters["critical"] else 0
    if args.fail_on_warning and (counters["critical"] + counters["warning"]) > 0:
        exit_code = 1
    # Incompleteness dominates severity: a scan that could not finish must not
    # be reported as a finished scan, whatever it happened to find (#111).
    if scan_errors:
        exit_code = 2

    if args.json_out:
        import datetime

        records = read_ndjson(args.sink)
        profile_data = {
            "files_considered": prefilter_res.files_considered if files_to_scan else len(files),
            "files_after_prefilter": prefilter_res.files_after_prefilter if files_to_scan else 0,
            "prefilter_ms": prefilter_res.prefilter_ms if files_to_scan else 0,
            "cache_hits": cache.stats["hits"],
            "cache_misses": cache.stats["misses"],
            "cache_hit_rate": cache.stats["hit_rate"],
        }
        doc = {
            "language": "swift",
            "project": args.project or args.project_dir,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": len(files),
            "critical": counters["critical"],
            "warning": counters["warning"],
            "info": counters["info"],
            "version": args.version,
            "status": "partial" if scan_errors else "ok",
            "findings": records,
            "report": _legacy_report(records, args.version),
            "extras": {"profile": profile_data, "external_tools": tool_outcomes},
        }
        doc["taint_source_drops"] = taint_drops
        if taint_warn:
            doc["taint_source_drop_warnings"] = taint_warn
        if scan_errors:
            doc["module_error"] = "ANALYZER_ERROR"
            doc["message"] = (
                "Swift analysis did not complete: " + "; ".join(scan_errors[:5])
            )[:500]
        if os.environ.get("UBS_PROFILE") == "1":
            doc["profile"] = profile_data
        Path(args.json_out).write_text(json.dumps(doc, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.text_out:
        records = read_ndjson(args.sink)
        renderer = _Renderer(args, records)
        renderer.render(skip, complete=not scan_errors, external_tools=tool_outcomes)
        if taint_drops or taint_warn:
            renderer.lines.append("taint-source drops: %d" % len(taint_drops))
            for drop in taint_drops:
                renderer.lines.append("  %s:%s  %s" % (drop['path'], drop['line'], drop['reason']))
            for warning in taint_warn:
                renderer.lines.append("  [warn] %s:%s ubs:ignore[taint-source] ignored (needs exactly [taint-source] + a reason)" % (warning['path'], warning['line']))
        if scan_errors:
            renderer.lines.append("Partial: [ANALYZER_ERROR] Swift analysis did not complete: "
                                  + "; ".join(scan_errors[:5]))
        Path(args.text_out).write_text(renderer.text(), encoding="utf-8")

    for problem in scan_errors:
        sys.stderr.write(f"ubs-swift: analysis incomplete: {problem}\n")
    sys.stderr.write(json.dumps({"counters": counters, "patterns": len(patterns),
                                 "prefilter": prefilter_res.to_dict(),
                                 "external_tools": tool_outcomes,
                                 "errors": scan_errors}) + "\n")
    if args.completion_out:
        receipt = {"language": "swift", "status": "partial" if scan_errors else "ok",
                   "native_complete": native_complete, "files": len(files), **counters}
        if scan_errors:
            receipt["message"] = ("Swift analysis did not complete: " + "; ".join(scan_errors[:5]))[:500]
        Path(args.completion_out).write_text(json.dumps(receipt) + "\n", encoding="utf-8")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
