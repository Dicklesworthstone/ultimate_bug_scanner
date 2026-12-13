"""ubs_core.analyzers.narrowing_swift — Swift guard let / optional binding narrowing analysis (bead A2).

The standalone helper remains a thin entrypoint. Also exposes a structured `run(ctx)` for the
`python3 -m ubs_core` CLI.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from ubs_core.io import line_col
from ubs_core.lexer import strip_comments_and_strings
from ubs_core.registry import Analyzer, RunContext, register
from ubs_core.taint_flow import AnalysisLimit, Budget

SKIP_DIRS = {".git", ".hg", ".svn", "build", "DerivedData", ".swiftpm", ".idea", "node_modules"}
GUARD_PATTERN = re.compile(r"\bguard\s+let\s+([A-Za-z_]\w*)\s*=\s*[^\n]+?\s+else\s*\{")
NEGATIVE_NIL_GUARD = re.compile(r"\bif\b\s*\(?\s*([A-Za-z_]\w*)\s*==\s*nil\b[^{};]*\{")
POSITIVE_NIL_GUARD = re.compile(r"\bif\b\s*\(?\s*([A-Za-z_]\w*)\s*!=\s*nil\b[^{};]*\{")
_NIL_FIRST = r"\bif\b\s*\(?\s*nil\s*{}\s*([A-Za-z_]\w*)\b(?=\s*(?:\)|&&|\|\||,|\{{))[^{{}};]*\{{"
OPTIONAL_CHAIN_GUARD = re.compile(r"\bif\b\s*\(?\s*([A-Za-z_]\w*)\s*\?\.[^{};]*\{")
EXIT_PATTERN = re.compile(
    r"\b(?:return|throw|break|continue)\b|\b(?:fatalError|preconditionFailure)\b",
)

# (kind, pattern, message template, skip_on_exit) — messages must stay byte-identical
# with the original helper's main() stdout.
_GUARD_SPECS = (
    ("negative_nil_guard", NEGATIVE_NIL_GUARD, "{name}! used after == nil guard without exit", True),
    ("positive_nil_guard", POSITIVE_NIL_GUARD, "{name}! used after '!= nil' guard without exit", False),
    ("negative_nil_guard", re.compile(_NIL_FIRST.format("==")), "{name}! used after == nil guard without exit", True),
    ("positive_nil_guard", re.compile(_NIL_FIRST.format("!=")), "{name}! used after '!= nil' guard without exit", False),
    ("optional_chain_guard", OPTIONAL_CHAIN_GUARD, "{name}! forced after ?. guard without exit", False),
)
_GUARD_LET_KIND = "guard_let_no_exit"
_GUARD_LET_TEMPLATE = "guard let '{name}' else-block does not exit before continuing"


def iter_swift_files(root: Path):
    if root.is_file():
        if root.suffix == ".swift" and not any(part in SKIP_DIRS for part in root.parts):
            yield root
        return
    for path in root.rglob("*.swift"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file():
            yield path


def brace_scopes(code: str):
    """Index each block and its parent once, at original source offsets."""
    stack = []
    parents = {}
    ends = {None: len(code)}
    for brace in re.finditer(r"[{}]", code):
        pos = brace.start()
        if code[pos] == "{":
            parents[pos] = stack[-1] if stack else None
            ends[pos] = len(code)
            stack.append(pos)
        elif stack:
            ends[stack.pop()] = pos
    return parents, ends


def unwrap_after_guard(code: str, start: int, end: int, name: str) -> int | None:
    # A selected member of another object does not write or unwrap this
    # unqualified binding, even across whitespace or comments after the dot.
    operation = re.compile(rf"\b{re.escape(name)}(?:!(?!=)|\s*=(?!=))")
    for match in operation.finditer(code, start, end):
        previous = match.start() - 1
        while previous >= 0 and code[previous].isspace():
            previous -= 1
        if previous >= 0 and code[previous] == ".":
            continue
        return match.start() if match[0].endswith("!") else None
    return None


def expression_unwrap(tokens, name: str, budget: Budget) -> int | None:
    """Read arguments and interpolations, respecting nested callback parameters."""
    from ubs_core.analyzers.taint_swift_traversal import SwiftParser, swift_close

    cursor, previous = 0, None
    while cursor < len(tokens):
        budget.spend()
        token = tokens[cursor]
        cursor += 1
        if token.kind == 'code' and token.value == '\n':
            continue
        if token.kind == 'code' and token.value == '{':
            finish = swift_close(tokens, cursor - 1)
            captures, parameters, body, _ = SwiftParser.closure_signature(tokens[cursor:finish])
            for _, source in captures:
                site = expression_unwrap(source, name, budget)
                if site is not None:
                    return site
            # A capture initializer reads the outer scope even if the
            # resulting capture shadows the selected name in the body.
            rebound = any(bound.value == name for bound, _ in parameters) or any(
                bound.value == name and not (len(source) == 1 and source[0].value == name
                                            and source[0].kind == 'code')
                for bound, source in captures)
            if not rebound and any(t.value == '!' or t.parts for t in body):
                callback = NilPaths(SwiftParser('', tokens=body, recover=True), budget)
                site = callback.walk(name, callback.entry, None)
                if site is not None:
                    return site
            cursor = finish + 1
        elif (token.kind == 'code' and token.value == name and previous != '.'
              and cursor < len(tokens) and tokens[cursor].kind == 'code'
              and tokens[cursor].value == '!' and token.end == tokens[cursor].start):
            return token.start
        for part in token.parts:
            site = expression_unwrap(part, name, budget)
            if site is not None:
                return site
        previous = token.value if token.kind == 'code' else None
    return None


class NilPaths:
    """Follow the original nil value across the shared Swift control-flow graph.

    Each guard asks a reachability question about a single binding. A write
    ends that path only, and a shadow hides the binding until scope exit.
    """

    def __init__(self, parser, budget: Budget):
        from ubs_core.analyzers.taint_swift_traversal import SwiftEngine

        self.budget = budget
        engine = SwiftEngine('.', '', parser=parser)
        self.entry, self.actions, self.edges = engine.graph(parser.functions[-1])
        self.checks = {}
        self.nil_writes = set()
        for key, (kind, tokens, _, _, reads) in self.actions.items():
            if kind == 'eval' and tokens:
                self.checks[tokens[0].start] = (key, reads.get(tokens[0].value))
                if (len(tokens) >= 3 and tokens[0].value == 'nil'
                        and tokens[1].value in {'==', '!='}):
                    self.checks[tokens[2].start] = (key, reads.get(tokens[2].value))
            elif kind == 'simple' and any(t.kind == 'code' and t.value == 'nil' for t in tokens):
                assignment = parser.assignment(tokens)
                if assignment:
                    self.nil_writes.add(assignment[0])

    def walk(self, name, first, binding, *, condition='', minimum=0) -> int | None:
        from ubs_core.analyzers.taint_swift_traversal import SwiftParser, swift_ungroup

        pending, seen, earliest = [(first, True)], set(), None
        # A non-nil path can become dangerous again after an explicit nil
        # assignment. Skip the second traversal when no such write exists.
        if name in self.nil_writes:
            pending.append((first, False))
        while pending:
            key, nil = pending.pop()
            if (key, nil) in seen:
                continue
            seen.add((key, nil))
            self.budget.spend()
            kind, tokens, writes, _, reads = self.actions[key]
            targets = self.edges[key]
            if tokens and reads.get(name) == binding:
                site = expression_unwrap(tokens, name, self.budget) if nil else None
                if site is not None and site >= minimum:
                    earliest = site if earliest is None else min(earliest, site)
                    continue
                assignment = SwiftParser.assignment(tokens) if kind in {'simple', 'optional'} else None
                if assignment:
                    source = tuple(token.value if token.kind == 'code' else None
                                   for token in swift_ungroup(assignment[2]))
                    if (kind == 'simple' and assignment[0] == name and writes.get(name) == binding
                            and source != (name,)):
                        if targets and name in self.nil_writes:
                            pending.append((targets[0], source == ('nil',)))
                        # A throwing RHS can bypass the write.
                        targets = targets[1:]
                    elif nil and kind == 'optional' and source == (name,):
                        targets = targets[1:]
                elif nil and kind == 'optional-shorthand' and tokens[-1].value == name:
                    targets = targets[1:]
                elif (kind == 'eval' and len(targets) >= 2 and len(tokens) == 3
                        and all(token.kind == 'code' for token in tokens)
                        and tokens[1].value in {'==', '!='}
                        and {tokens[0].value, tokens[2].value} == {name, 'nil'}
                        and not (key == first and '?' in condition)):
                    # Swift's ternary binds less tightly than ||, so the
                    # leading comparison alone need not select a body.
                    truth = (tokens[1].value == '==') == nil
                    targets = (targets[0 if truth else 1], *targets[2:])
            pending.extend((target, nil) for target in targets)
        return earliest


def nil_enters_guard(condition: str, name: str) -> bool:
    """Prove that nil alone selects the exiting arm of a leading nil check."""
    from ubs_core.analyzers.taint_swift_traversal import (
        swift_parts, swift_ungroup, swift_validated_tokens,
    )

    try:
        tokens = swift_ungroup(swift_validated_tokens(condition))
        # A condition list or ternary can reject nil even when the first
        # comparison is true. Calls and subscripts hide their own separators.
        if len(swift_parts(tokens, {",", "?"})) != 1:
            return False
        first = swift_ungroup(swift_parts(tokens, {"||"})[0])
    except AnalysisLimit:
        raise
    except ValueError:
        return False
    return tuple(token.value for token in first) in {(name, "==", "nil"), ("nil", "==", name)}


def guard_body_exits(text: str, code: str, start: int, end: int) -> bool:
    """A return from a callback or only one branch leaves a fall-through path."""
    if not EXIT_PATTERN.search(code, start, end):
        return False
    if code[start:end].strip() in {"return", "break", "continue"}:
        return True
    # Even a flat body can mention an exit function as a value or member.
    # Use the same statement check for both flat and nested guard bodies.
    from ubs_core.analyzers.taint_swift_traversal import SwiftEngine

    try:
        return SwiftEngine.guard_body_exits(text[start:end])
    except AnalysisLimit:
        raise
    except ValueError:
        return False


def scan_text(path: Path, text: str) -> list[tuple[str, Path, int, int, str]]:
    """Return (kind, path, line, col, message) findings for one file's text."""
    issues: list[tuple[str, Path, int, int, str]] = []
    code = strip_comments_and_strings(text, "swift")
    parents, ends = brace_scopes(code)
    scopes = {}
    for kind, pattern, template, skip_on_exit in _GUARD_SPECS:
        for match in pattern.finditer(code):
            brace = match.end() - 1
            name = match.group(1)
            parent = parents[brace]
            minimum = ends[brace] + 1 if kind == 'optional_chain_guard' else brace + 1
            if code.find(name + '!', minimum, ends[parent]) < 0:
                continue
            scopes.setdefault(parent, []).append((match, kind, template, skip_on_exit, minimum))
    budget = Budget()
    reported = set()
    for parent, guards in scopes.items():
        from ubs_core.analyzers.taint_swift_traversal import SwiftLexer, SwiftParser, swift_validate_structure

        try:
            start = min(item[0].start() for item in guards)
            tokens = SwiftLexer(text).scan(start, ends[parent])
            swift_validate_structure(tokens)
            graph = NilPaths(SwiftParser(text, tokens=tokens, recover=True), budget)
        except AnalysisLimit:
            raise
        except ValueError:
            # Keep the lexical check for unsupported Swift syntax, including
            # incomplete editor buffers and nonlocal jumps out of the fragment.
            graph = None
        for match, kind, template, skip_on_exit, minimum in guards:
            brace = match.end() - 1
            name = match.group(1)
            condition = code[match.start() + len("if"):brace]
            try:
                if graph is None or match.start(1) not in graph.checks:
                    raise ValueError('No corresponding Swift condition')
                pos = graph.walk(name, *graph.checks[match.start(1)], condition=condition, minimum=minimum)
            except AnalysisLimit:
                raise
            except ValueError:
                if (skip_on_exit and guard_body_exits(text, code, brace + 1, ends[brace])
                        and nil_enters_guard(text[match.start() + len("if"):brace], name)):
                    continue
                pos = unwrap_after_guard(code, ends[brace] + 1, ends[parent], name)
            if pos is not None and (kind, pos) not in reported:
                reported.add((kind, pos))
                line, col = line_col(text, pos)
                issues.append((kind, path, line, col, template.format(name=name)))
    for match in GUARD_PATTERN.finditer(code):
        name = match.group(1)
        brace = match.end() - 1
        if guard_body_exits(text, code, brace + 1, ends[brace]):
            continue
        line, col = line_col(text, match.start())
        message = _GUARD_LET_TEMPLATE.format(name=name)
        issues.append((_GUARD_LET_KIND, path, line, col, message))
    return issues


def collect_issues(root: Path) -> list[tuple[str, Path, int, int, str]]:
    issues: list[tuple[str, Path, int, int, str]] = []
    for path in iter_swift_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        issues.extend(scan_text(path, text))
    return issues


def main() -> int:
    import sys

    if len(sys.argv) < 2:
        print("Usage: type_narrowing_swift.py <project_dir>", file=sys.stderr)
        return 1
    root = Path(sys.argv[1]).resolve()
    if not root.exists():
        return 0
    for path in iter_swift_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for _kind, fpath, line, col, message in scan_text(path, text):
            print(f"{fpath}:{line}:{col}\t{message}")
    return 0


def run(ctx: RunContext) -> Iterable[dict]:
    cwd = Path.cwd()
    for path in ctx.files:
        if path.suffix != ".swift":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for kind, _fpath, line, col, message in scan_text(path, text):
            rel = str(path.relative_to(cwd)) if path.is_relative_to(cwd) else str(path)
            yield {
                "rule": f"swift.narrowing.{kind}",
                "path": rel,
                "line": line,
                "col": col,
                "layer": "narrowing",
                "lang": "swift",
                "severity": "warning",
                "message": message,
            }


def _selftest_guard_let_detects_missing_exit() -> None:
    code = (
        "func f(raw: String?) {\n"
        "    guard let name = raw else {\n"
        "        print(\"missing\")\n"
        "    }\n"
        "    print(name)\n"
        "}\n"
    )
    issues = scan_text(Path("F.swift"), code)
    assert len(issues) == 1, issues
    kind, _path, line, _col, message = issues[0]
    assert kind == "guard_let_no_exit"
    assert line == 2, line
    assert message == "guard let 'name' else-block does not exit before continuing"


def _selftest_guard_let_suppressed_by_return() -> None:
    code = (
        "func f(raw: String?) {\n"
        "    guard let name = raw else {\n"
        "        return\n"
        "    }\n"
        "    print(name)\n"
        "}\n"
    )
    assert scan_text(Path("F.swift"), code) == []


def _selftest_nil_guard_suppression() -> None:
    escaped = (
        "func f(x: String?) {\n"
        "    if x == nil {\n"
        "        return\n"
        "    }\n"
        "    print(x!.count)\n"
        "}\n"
    )
    assert scan_text(Path("F.swift"), escaped) == []
    unsafe = (
        "func f(x: String?) {\n"
        "    if x != nil {\n"
        "        NSLog(\"might exist\")\n"
        "    }\n"
        "    NSLog(\"length \\(x!.count)\")\n"
        "}\n"
    )
    issues = scan_text(Path("F.swift"), unsafe)
    assert len(issues) == 1, issues
    kind, _path, line, _col, _message = issues[0]
    assert kind == "positive_nil_guard"
    assert line == 5, line


def _selftest_run(tmp_prefix: str = "ubs_core_narrowing_swift_") -> None:
    import tempfile

    code = (
        "func f(raw: String?) {\n"
        "    guard let name = raw else {\n"
        "        print(\"missing\")\n"
        "    }\n"
        "    print(name)\n"
        "}\n"
    )
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmp:
        target = Path(tmp) / "F.swift"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="swift", files=[target])))
    assert len(findings) == 1, findings
    assert findings[0]["rule"] == "swift.narrowing.guard_let_no_exit"
    assert findings[0]["line"] == 2
    assert findings[0]["col"] == 5
    assert findings[0]["lang"] == "swift"


SELF_TESTS: tuple[tuple[str, callable], ...] = (
    ("guard_let_detects_missing_exit", _selftest_guard_let_detects_missing_exit),
    ("guard_let_suppressed_by_return", _selftest_guard_let_suppressed_by_return),
    ("nil_guard_suppression", _selftest_nil_guard_suppression),
    ("run_finds_guard_let", _selftest_run),
)

register(Analyzer(layer="narrowing", lang="swift", name="narrowing_swift", run=run, selftests=SELF_TESTS))
