"""ubs_core.suppression — statement-interval suppression index (bead A7, GH #91).

One suppression implementation for every language. For each source file we
build an index of statement/block intervals and `ubs:ignore` marker lines, then
answer `is_suppressed(line, rule)`.

Semantics: a finding at line L is suppressed when a marker's anchor line
- lies inside the statement interval containing L (covers trailing markers and
  markers on any physical line of a multi-line statement),
- is on the line immediately preceding that interval's first line, or
- is a formatter-relocated marker on the first line inside a block whose
  opening line is L.

`ubs:ignore[rule-a,rule-b]` suppresses only the listed rule ids; a bare
`ubs:ignore` suppresses every rule. Bare comment aliases `nolint`, `noqa`,
and `ubs: disable` have the same ownership. Qualified aliases are not broad
suppressions. Marker detection uses actual comments, never string literals
or ordinary source tokens.
"""
from __future__ import annotations

import re
import sys
from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
from heapq import heappop, heappush
from pathlib import Path
from threading import RLock

from ubs_core.lexer import (
    NESTED_BLOCK_COMMENT_LANGS, javascript_lexical_views, strip_comments_and_strings,
)

# An explicit empty scope is bare; a malformed scope must not backtrack to bare.
MARKER_RE = re.compile(r"ubs:ignore(?:\[([A-Za-z0-9_.,\- ]*)\])?(?!\[)")
BARE_ALIAS_RE = re.compile(
    r"(?<![\w:])(?:nolint|noqa|ubs:\s*disable)(?![\w.:/\-]|\s*[\[(:])",
    re.IGNORECASE,
)
_QUALIFIED_MARKER_RE = re.compile(
    r"(?:ubs:ignore|nolint|noqa|ubs:\s*disable)\s*"
    r"(?:\[[^\]\n]*(?:\]|$)|\([^\)\n]*(?:\)|$)|:[^\n]*)",
    re.IGNORECASE,
)
_COMMENT_START_RE = re.compile(r"/\*|//|#")
_NESTED_BLOCK_BOUNDARY_RE = re.compile(r"/\*|\*/")

_HASH_LANGS = frozenset({"python", "ruby", "elixir"})
_JAVASCRIPT_LANGS = frozenset({"javascript", "js", "typescript", "ts", "jsx", "tsx", "mjs", "cjs", "mts", "cts"})
_BLOCK_KEYWORDS = {"ruby": ("def ", "end"), "elixir": ("do", "end")}
_C_CONTINUATION = ("\\", "(", "[", ",", "&&", "||", "=>", "=", "+", "-", "*", "/", "?", "|", "&", "<", ">", ".")
_PY_CONTINUATION = ("\\", "(", "[", "{", ",", "&", "|", "+", ".", "->", "do", "then", "else")
# Ruby/Elixir keywords that leave a statement open. They continue a statement
# only as whole words: `x = todo` or `pseudo` must not swallow the next line.
_KEYWORD_CONTINUATION = re.compile(r"(?<![\w?!@$])(?:do|then|else)$")


def may_have_markers(text: str) -> bool:
    """Cheap candidate check only; ``build_index`` decides lexical ownership."""
    return "ubs:ignore" in text or BARE_ALIAS_RE.search(text) is not None


def has_suppression_marker(text: str, rule: str | None = None) -> bool:
    """Classify marker scope at an existing caller-selected source anchor.

    This checks syntax only; callers retain their existing string masking and
    line/statement boundaries. An unknown rule accepts only bare markers (and
    empty scopes, as in ``parse_markers``), so collecting taint cannot discard
    a source merely because one particular finding was annotated.
    """
    for match in MARKER_RE.finditer(text):
        rules_blob = match.group(1)
        rules = frozenset(p.strip() for p in (rules_blob or "").split(",") if p.strip())
        if not rules or (rule is not None and rule in rules):
            return True
    return False


@dataclass(frozen=True)
class Interval:
    """A physical line interval [start_line, end_line], both inclusive."""

    start_line: int
    end_line: int

    def contains(self, line: int) -> bool:
        return self.start_line <= line <= self.end_line


@dataclass(frozen=True)
class Marker:
    line: int
    rules: frozenset[str] | None  # None = bare marker (suppresses every rule)
    standalone: bool = False
    reason: str = ''


@dataclass(frozen=True)
class _IntervalLookup:
    intervals: tuple[Interval, ...]
    statements: tuple[Interval, ...]
    boundaries: tuple[int, ...]
    winners: tuple[Interval | None, ...]
    statement_set: frozenset[Interval]
    block_openings: frozenset[int]


@dataclass
class SuppressionIndex:
    intervals: list[Interval] | tuple[Interval, ...] = field(default_factory=list)
    markers: list[Marker] = field(default_factory=list)
    statements: list[Interval] | tuple[Interval, ...] = field(default_factory=list)
    formatter_headers: dict[int, Interval] = field(default_factory=dict)
    _lookup: _IntervalLookup | None = field(default=None, init=False, repr=False, compare=False)

    def _finalize(self) -> None:
        """Freeze parsed intervals and index their exact first-shortest winner.

        Sweep only interval endpoints, not every source line. Original ordinal
        breaks equal-span ties just as the linear lookup does. Generic mutable
        indexes remain supported; replacing either tuple invalidates this view.
        """
        intervals = tuple(self.intervals)
        statements = tuple(self.statements)
        events: dict[int, list[int]] = {}
        for ordinal, interval in enumerate(intervals):
            if interval.end_line < interval.start_line:
                continue
            events.setdefault(interval.start_line, []).append(ordinal)
            events.setdefault(interval.end_line + 1, [])
        boundaries = tuple(sorted(events))
        heap: list[tuple[int, int, int]] = []
        winners: list[Interval | None] = []
        for line in boundaries:
            for ordinal in events[line]:
                interval = intervals[ordinal]
                heappush(heap, (interval.end_line - interval.start_line, ordinal, interval.end_line))
            while heap and heap[0][2] < line:
                heappop(heap)
            winners.append(intervals[heap[0][1]] if heap else None)
        statement_set = frozenset(statements)
        self.intervals = intervals
        self.statements = statements
        self._lookup = _IntervalLookup(
            intervals, statements, boundaries, tuple(winners), statement_set,
            frozenset(interval.start_line for interval in intervals
                      if interval.end_line > interval.start_line and interval not in statement_set),
        )

    def _current_lookup(self) -> _IntervalLookup | None:
        lookup = self._lookup
        if (lookup is not None and self.intervals is lookup.intervals
                and self.statements is lookup.statements):
            return lookup
        return None

    def _interval_for(self, line: int) -> Interval | None:
        lookup = self._current_lookup()
        if lookup is not None:
            position = bisect_right(lookup.boundaries, line) - 1
            return lookup.winners[position] if position >= 0 else None
        best: Interval | None = None
        for interval in self.intervals:
            if interval.contains(line):
                span = interval.end_line - interval.start_line
                if best is None or span < (best.end_line - best.start_line):
                    best = interval
        return best

    def is_suppressed(self, line: int, rule: str) -> bool:
        interval = self._interval_for(line)
        lookup = self._current_lookup()
        statements = lookup.statement_set if lookup is not None else self.statements
        statement = interval if interval in statements else None
        return any(
            (marker.rules is None or rule in marker.rules) and (
                marker.line == line
                or (statement is not None and statement.contains(marker.line))
                or (marker.line in self.formatter_headers
                    and self.formatter_headers[marker.line].contains(line))
                or (marker.standalone and interval is not None and (
                    marker.line == interval.start_line - 1
                    or (marker.line == line + 1 and (line in lookup.block_openings
                        if lookup is not None else any(
                        block.start_line == line and block.contains(marker.line)
                        and block not in self.statements
                        for block in self.intervals
                    )))
                ))
            )
            for marker in self.markers
        )

    def taint_source_drops(self):
        """({line: reason}, [warning line]) for ubs:ignore[taint-source] markers.

        Only an exactly [taint-source] scope with a non-empty reason drops the
        line's taint sources; a multi-id list or an empty reason warns and
        drops nothing; a bare marker or any other id is not a source directive.
        """
        drops, warnings = {}, []
        for marker in self.markers:
            if not marker.rules or 'taint-source' not in marker.rules:
                continue
            reason = marker.reason.strip()
            if marker.rules == frozenset({'taint-source'}) and reason:
                drops[marker.line] = reason
            else:
                warnings.append(marker.line)
        return drops, warnings


@dataclass(frozen=True)
class _ParsedIndex:
    """Immutable parse data; callers never share the mutable public index."""

    intervals: tuple[Interval, ...]
    markers: tuple[Marker, ...]
    statements: tuple[Interval, ...]
    formatter_headers: tuple[tuple[int, Interval], ...]
    lookup: _IntervalLookup | None

    @classmethod
    def capture(cls, index: SuppressionIndex) -> _ParsedIndex:
        return cls(tuple(index.intervals), tuple(index.markers), tuple(index.statements),
                   tuple(index.formatter_headers.items()), index._lookup)

    def materialize(self) -> SuppressionIndex:
        index = SuppressionIndex(self.intervals, list(self.markers), self.statements,
                                 dict(self.formatter_headers))
        index._lookup = self.lookup
        return index


def _retained_size(value, seen: set[int] | None = None) -> int:
    """Estimate the owned Python object graph, counting shared immutable nodes once."""
    if seen is None:
        seen = set()
    identity = id(value)
    if identity in seen:
        return 0
    seen.add(identity)
    size = sys.getsizeof(value)
    if isinstance(value, dict):
        return size + sum(_retained_size(key, seen) + _retained_size(item, seen)
                          for key, item in value.items())
    if isinstance(value, (tuple, frozenset)):
        return size + sum(_retained_size(item, seen) for item in value)
    if isinstance(value, (_ParsedIndex, _IntervalLookup, Interval, Marker)):
        return size + _retained_size(vars(value), seen)
    return size


class _ParseCache:
    """Bound exact content reuse by entries, UTF-8 input size and retained objects.

    Detector instances may read the same source independently. Paths, timestamps
    and language aliases cannot establish identical parser input, so none is used
    as a replacement for the exact (language, text) key. Oversized inputs are
    parsed normally but never retained. The object budget also bounds short-line
    sources whose interval tables are much larger than their input text.
    """

    def __init__(self, max_entries: int = 256, max_source_bytes: int = 8 * 1024 * 1024,
                 max_retained_bytes: int = 32 * 1024 * 1024) -> None:
        self.max_entries = max_entries
        self.max_source_bytes = max_source_bytes
        self.max_retained_bytes = max_retained_bytes
        self.source_bytes = 0
        self.retained_bytes = 0
        self.entries: OrderedDict[tuple[str, str], tuple[int, int, _ParsedIndex]] = OrderedDict()
        self.lock = RLock()

    def get(self, key: tuple[str, str]) -> _ParsedIndex | None:
        with self.lock:
            entry = self.entries.get(key)
            if entry is None:
                return None
            self.entries.move_to_end(key)
            return entry[2]

    def put(self, key: tuple[str, str], payload: _ParsedIndex) -> None:
        if self.max_entries <= 0:
            return
        source_bytes = len(key[1].encode('utf-8', errors='surrogatepass'))
        if source_bytes > self.max_source_bytes:
            return
        # Include a conservative allowance for the OrderedDict node, entry
        # tuple and accounting integers, beyond the measured key/payload graph.
        retained_bytes = _retained_size((key, payload)) + 256
        if retained_bytes > self.max_retained_bytes:
            return
        with self.lock:
            previous = self.entries.pop(key, None)
            if previous is not None:
                self.source_bytes -= previous[0]
                self.retained_bytes -= previous[1]
            self.entries[key] = (source_bytes, retained_bytes, payload)
            self.source_bytes += source_bytes
            self.retained_bytes += retained_bytes
            while (len(self.entries) > self.max_entries
                   or self.source_bytes > self.max_source_bytes
                   or self.retained_bytes > self.max_retained_bytes):
                _, oldest = self.entries.popitem(last=False)
                self.source_bytes -= oldest[0]
                self.retained_bytes -= oldest[1]


_PARSE_CACHE = _ParseCache()


class SourceSuppressions:
    """Invocation-local source indexes for canonical finding records.

    Keep records without a concrete source location: project aggregates cannot
    be assigned an arbitrary source's marker. Unreadable sources likewise give
    no permission to suppress a finding. Nothing here is persisted in ScanCache.
    """

    def __init__(self, lang: str) -> None:
        self.lang = lang
        self.indexes: dict[Path, SuppressionIndex] = {}

    def index(self, path: str | Path, text: str | None = None) -> SuppressionIndex:
        try:
            source = Path(path).resolve()
        except (OSError, RuntimeError):
            return SuppressionIndex()
        if source not in self.indexes:
            if text is None:
                try:
                    text = source.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
            self.indexes[source] = (
                build_index(text, lang=self.lang) if may_have_markers(text) else SuppressionIndex()
            )
        return self.indexes[source]

    def is_suppressed(self, path: str | Path, line: int, rule: str | None) -> bool:
        return bool(path) and line > 0 and self.index(path).is_suppressed(line, rule or "")

    def filter(self, records: list[dict]) -> list[dict]:
        return [record for record in records if not self.is_suppressed(
            record.get("path", ""), int(record.get("line", 0) or 0), record.get("rule"),
        )]


def _comment_body_lines(comments: str, text: str, lang: str):
    """Yield physical-line fragments owned by one lexical comment body.

    The offset-preserving mask has already proved which tokens are comments.
    Delimiters end a reason; they cannot supply one, nor can a later comment.
    Nested comment bodies have separate ownership, while delimiter-like text
    in a line comment or a non-nesting block remains ordinary reason text.
    """
    nested = lang in NESTED_BLOCK_COMMENT_LANGS
    source_lines = text.splitlines() if lang in {"php", "phtml"} else ()
    depth = 0
    for lineno, line in enumerate(comments.splitlines(), start=1):
        position = 0
        while position < len(line):
            if depth:
                if nested:
                    boundary = _NESTED_BLOCK_BOUNDARY_RE.search(line, position)
                    end = boundary.start() if boundary else -1
                else:
                    end = line.find("*/", position)
                if end < 0:
                    yield lineno, line[position:]
                    break
                yield lineno, line[position:end]
                depth += 1 if nested and line.startswith("/*", end) else -1
                position = end + 2
                continue
            opening = _COMMENT_START_RE.search(line, position)
            if opening is None:
                break
            position = opening.end()
            if opening.group() == "/*":
                depth = 1
                continue
            end = len(line)
            if source_lines:
                # PHP can return to HTML before a line comment reaches EOL.
                closing_tag = source_lines[lineno - 1].find("?>", position)
                if closing_tag >= 0:
                    end = closing_tag
            yield lineno, line[position:end]
            position = end


def parse_markers(text: str, lang: str = "python") -> list[Marker]:
    """Return scoped markers and bare aliases from actual comments only.

    Comments survive the mask (preserve_comments=True) because markers naturally
    live in comments; string contents are blanked so documented examples like
    `use "ubs:ignore" carefully` never suppress anything. Comment detection
    stays active, so an apostrophe in a comment ("don't") cannot open a
    phantom string and hide later markers. Each reason stays on its marker's
    physical line and inside that comment body.
    """
    lang = lang.lower().strip()
    if lang in _JAVASCRIPT_LANGS:
        code, _ = javascript_lexical_views(text)
        masked = text
    else:
        masked = strip_comments_and_strings(
            text, lang=lang, strip_strings=True, strip_comments=True, preserve_comments=True
        )
        code = strip_comments_and_strings(
            text, lang=lang, strip_strings=False, strip_comments=True
        )
    code_lines = code.splitlines()
    # Both views preserve offsets. Only comments survive the first mask while
    # disappearing in the second; ordinary code and preserved strings cannot
    # contribute markers. Retain newlines for physical source ownership.
    comments = "".join(
        char if char == "\n" or (char != code_char and code_char == " ") else " "
        for char, code_char in zip(masked, code)
    )
    markers: list[Marker] = []
    for lineno, line in _comment_body_lines(comments, text, lang):
        standalone = lineno <= len(code_lines) and not code_lines[lineno - 1].strip()
        for match in MARKER_RE.finditer(line):
            rules_blob = match.group(1)
            if rules_blob is None:
                rules = None
            else:
                rules = frozenset(p.strip() for p in rules_blob.split(",") if p.strip()) or None
            markers.append(Marker(line=lineno, rules=rules, standalone=standalone, reason=line[match.end():].strip()))
        qualified_spans = [match.span() for match in _QUALIFIED_MARKER_RE.finditer(line)]
        for match in BARE_ALIAS_RE.finditer(line):
            # An alias word inside an unknown or malformed scope is not a
            # second, bare directive (for example `ubs:ignore[noqa]`).
            for qualified_start, qualified_end in qualified_spans:
                if qualified_start <= match.start() < qualified_end:
                    break
            else:
                markers.append(Marker(line=lineno, rules=None, standalone=standalone))
    return markers


def _paren_depths(lines: list[str]) -> tuple[list[int], list[int]]:
    """Per-line paren/bracket depth before and after each physical line.

    `{`/`}` are block delimiters and are deliberately excluded: a block opens
    a NEW interval rather than continuing the statement.
    """
    n = len(lines)
    before = [0] * (n + 2)
    after = [0] * (n + 2)
    depth = 0
    for lineno, line in enumerate(lines, start=1):
        before[lineno] = depth
        for ch in line:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth = max(0, depth - 1)
        after[lineno] = depth
    return before, after


def _brace_blocks(lines: list[str]) -> list[Interval]:
    """Balanced `{...}` intervals (nested pairs included)."""
    blocks: list[Interval] = []
    stack: list[int] = []
    for lineno, line in enumerate(lines, start=1):
        for ch in line:
            if ch == "{":
                stack.append(lineno)
            elif ch == "}":
                if stack:
                    start = stack.pop()
                    if start != lineno:
                        blocks.append(Interval(start, lineno))
    return blocks


def _keyword_blocks(lines: list[str], lang: str) -> list[Interval]:
    """`do..end` / `def .. end` intervals for ruby and elixir."""
    spec = _BLOCK_KEYWORDS.get(lang)
    if spec is None:
        return []
    open_kw, close_kw = spec
    blocks: list[Interval] = []
    stack: list[int] = []
    for lineno, line in enumerate(lines, start=1):
        code = line.strip()
        if code.startswith(open_kw) or code.endswith(" do"):
            stack.append(lineno)
        elif code == close_kw and stack:
            start = stack.pop()
            if start != lineno:
                blocks.append(Interval(start, lineno))
    return blocks


def _python_indent_blocks(lines: list[str]) -> list[Interval]:
    """Header (`...:`) line plus its indented body, for python-style code."""
    blocks: list[Interval] = []
    headers: list[tuple[int, int]] = []
    last_code = 0
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        while headers and indent <= headers[-1][1]:
            header, _header_indent = headers.pop()
            if last_code >= header:
                blocks.append(Interval(header, last_code))
        if line.rstrip().endswith(":"):
            # Retain nested headers as well as their enclosing function/class.
            # Otherwise a formatter marker immediately inside an inner `if`
            # has no block opening to own, despite the source indentation.
            headers.append((lineno, indent))
        last_code = lineno
    for header, _header_indent in headers:
        if last_code >= header:
            blocks.append(Interval(header, last_code))
    return blocks


def _continues(code: str, paren_open: bool, lang: str) -> bool:
    if paren_open:
        return True
    if lang in _HASH_LANGS:
        if code.endswith(("do", "then", "else")):
            return bool(_KEYWORD_CONTINUATION.search(code))
        return code.endswith(_PY_CONTINUATION)
    # A postfix increment/decrement completes a statement (Go, Swift, JS
    # without semicolons); it is not a dangling binary `+`/`-`.
    if code.endswith(("++", "--")):
        return False
    return code.endswith(_C_CONTINUATION)


def build_index(text: str, lang: str = "python") -> SuppressionIndex:
    """Return an independent index, reusing only immutable exact-content parses."""
    key = (lang, text)
    payload = _PARSE_CACHE.get(key)
    if payload is not None:
        return payload.materialize()
    index = _build_index(text, lang)
    _PARSE_CACHE.put(key, _ParsedIndex.capture(index))
    return index


def _build_index(text: str, lang: str = "python") -> SuppressionIndex:
    """Parse every interval and marker without consulting the reuse cache."""
    if lang.lower().strip() in _JAVASCRIPT_LANGS:
        # The JavaScript lexer already leaves a completed literal as an opaque
        # operand ("0"), so `value = request ?? "/"` keeps no dangling operator.
        _, masked = javascript_lexical_views(text)
    else:
        masked = strip_comments_and_strings(
            text,
            lang=lang,
            strip_strings=True,
            strip_comments=True,
        )
        # Literals are opaque operands, not absent operands. Erasing a completed
        # literal in value = request ?? "/" leaves a dangling ?? and wrongly
        # joins the next statement to an inline suppression. A second lexical view
        # distinguishes literal bytes from comments without exposing literal
        # parentheses, braces, keywords, or comment-like text to the interval parser.
        literal_view = strip_comments_and_strings(
            text, lang=lang, strip_strings=False, strip_comments=True,
        )
        masked = "".join(
            "x" if char == " " and literal_char not in " \t\r\n" else char
            for char, literal_char in zip(masked, literal_view)
        )
    lines = masked.splitlines()
    index = SuppressionIndex()
    index.markers = parse_markers(text, lang=lang)

    paren_before, paren_after = _paren_depths(lines)
    brace_blocks = _brace_blocks(lines)
    index.intervals.extend(brace_blocks)
    index.intervals.extend(_keyword_blocks(lines, lang))
    if lang == "python":
        index.intervals.extend(_python_indent_blocks(lines))

    # Leaf statement intervals: group physical lines linked by open parens or
    # an explicit continuation suffix. A block brace ends the leaf statement.
    start = 0
    for lineno, line in enumerate(lines, start=1):
        code = line.strip()
        if not code:
            if start and paren_after[lineno] > 0:
                continue  # blank line inside open parens: statement continues
            if start:
                index.statements.append(Interval(start, lineno - 1))
                start = 0
            continue
        if start == 0:
            start = lineno
        if _continues(code, paren_after[lineno] > 0, lang):
            continue
        index.statements.append(Interval(start, lineno))
        start = 0
    if start:
        index.statements.append(Interval(start, len(lines)))

    index.intervals.extend(index.statements)

    # A formatter can move the opening brace itself onto the next line:
    # `using (var item = acquire())` followed by `{ // ubs:ignore`.
    # Associate a marker on that brace-only line with its control header,
    # never with an ordinary preceding call or every statement in the block.
    for block in brace_blocks:
        if lines[block.start_line - 1].strip() != "{":
            continue
        header = None
        for statement in index.statements:
            if statement.end_line == block.start_line - 1:
                header = statement
                break
        if header is None:
            continue
        header_code = " ".join(lines[header.start_line - 1:header.end_line]).strip()
        if re.match(r"^(?:await\s+)?(?:if|else|for|while|switch|catch|using|lock|synchronized|try|do|finally|unsafe)\b",
                    header_code) and not header_code.endswith(";"):
            index.formatter_headers[block.start_line] = header

    index._finalize()
    return index
