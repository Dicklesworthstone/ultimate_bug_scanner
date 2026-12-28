"""JavaScript/TypeScript taint analysis with sink-specific sanitizer effects.

Executable-expression masks retain template interpolation and source offsets.
Local functions use finite return/sink summaries and ordered assignment state.
Selected relative ES modules and static CommonJS interfaces share call summaries
without sharing lexical locals. Heap identities and mutations propagate through
local/imported helpers; require snapshots retain shared export object identity.
Package resolution, dynamic loaders/dispatch and the full grammar are not modeled.

Emit dialects:
- main(argv) preserves the legacy output dialect: one
  `rule_id<TAB>count<TAB>sample,sample,...` row per rule with hits
  (rule ids `js.taint.*`, at most 3 comma-joined samples per rule).
- run(ctx) yields one NDJSON finding per detection with rule ids
  `javascript.taint.{kind}` (registry lang prefix).
"""
from __future__ import annotations

import re
import sys
from bisect import bisect_right
from collections import defaultdict, deque
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from os.path import commonpath
from typing import Iterable

from ubs_core.lexer import javascript_lexical_views as lexical_views
from ubs_core.registry import Analyzer, RunContext, register
from ubs_core.taint_flow import AnalysisLimit, Budget

ROOT: Path = Path()
BASE_DIR: Path = Path()
SKIP_DIRS = {'.git', '.hg', '.svn', '.venv', 'node_modules', '.next', '.nuxt', '.cache', 'dist', 'build', 'coverage', 'tmp', '.turbo'}
EXTS = {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts'}
PATH_LIMIT = 5
# Marks the call-site set of an allocation that came back through a widened
# summary (_Engine.heap_call): one weak object per allocation site and context
# into a recursion, instead of one per subset of call sites.
WIDENED = '<widened>'
# Metadata for objects whose property writes can invoke opaque protocols.
# It survives heap joins/summaries but is never copied as a JavaScript property.
_ARRAY_WRITE_CONTRACT = ('array-write-contract',)
_METHOD_LOOKUP_CONTRACT = ('method-lookup-contract',)
_OBJECT_READ_CONTRACT = ('object-read-contract',)
_HEAP_CONTRACTS = {_ARRAY_WRITE_CONTRACT, _METHOD_LOOKUP_CONTRACT, _OBJECT_READ_CONTRACT}
_MAP_DATA = ('map-data',)
_MAP_ITERATING = ('map-iteration',)
_HEAP_METADATA = {*_HEAP_CONTRACTS, _MAP_DATA, _MAP_ITERATING}
_OPAQUE_CALLABLE = ('builtin', 'opaque-callable')
_ARRAY_FROM = ('builtin', 'Array.from')
_ARRAY_AT = ('builtin', 'Array.prototype.at')
_ARRAY_FILL = ('builtin', 'Array.prototype.fill')
_REFLECT_SET = ('builtin', 'Reflect.set')
_MAP = ('builtin', 'Map')
_MAP_METHODS = {('builtin', 'Map.prototype.' + name): name
                for name in ('set', 'get', 'has', 'delete', 'clear', 'forEach')}
_OBJECT_PROJECTION_NAMES = ('keys', 'values', 'entries', 'fromEntries', 'groupBy')
_OBJECT_CALLABLES = {('builtin', 'Object.' + name): name
                     for name in (*_OBJECT_PROJECTION_NAMES, 'assign')}
_INHERIT_KEY = object()
_KEY_UPDATE = re.compile(r'(?:\+\+|--|(?:\*\*|<<|>>>|>>|\|\||&&|\?\?|[-+*/%&|^])=|(?<![=<>!])=(?!=|>)|\bdelete\b)')


def _collapsed(ref):
    return (len(ref) > 2 and isinstance(ref[-1], frozenset)
            and any(isinstance(site, tuple) and site[:1] == (WIDENED,) for site in ref[-1]))
ROUTE_PARAM_FIELDS = r"(?:id|slug|user|username|email|name|status|tenant|account|role|filter|search|sort|limit|offset|where|order|table|column)"
# Each whitespace run has exactly one owner: `\s*\(?\s*` split a run of N
# blanks N ways on every failed match, and callers pass expressions whose
# calls are blanked, so a large describe() body cost seconds per call (GH #156).
ROUTE_PARAM_OBJECT = re.compile(r"^\s*(?:\(\s*)?(?:await\s+)?((?:context\.)?params)\s*(?:\)\s*)?$", re.IGNORECASE)

SOURCE_PATTERNS = [
    (re.compile(r"\b(?:req|request|ctx\.request|context\.req)\.(?:body|query|params)[\w\.\[\]'\"]*", re.IGNORECASE), 'HTTP request payload'),
    (re.compile(rf"\b(?:context\.)?params\s*(?:\.\s*{ROUTE_PARAM_FIELDS}\b|\[\s*['\"]{ROUTE_PARAM_FIELDS}['\"]\s*\])", re.IGNORECASE), 'Route params'),
    (re.compile(r"\b(?:req|request)\.files?\b", re.IGNORECASE), 'Uploaded file'),
    (re.compile(r"\b(?:event|e)\.target\.value\b", re.IGNORECASE), 'DOM event value'),
    (re.compile(r"\blocation\.(?:search|hash|href)\b", re.IGNORECASE), 'window.location data'),
    (re.compile(r"\bwindow\.location\b", re.IGNORECASE), 'window.location data'),
    (re.compile(r"\bdocument\.cookie\b", re.IGNORECASE), 'document.cookie'),
    (re.compile(r"\b(?:localStorage|sessionStorage)\.getItem\s*\([^)]*\)", re.IGNORECASE), 'Web storage read'),
    (re.compile(r"\b(?:new\s+)?FormData\s*\([^)]*\)", re.IGNORECASE), 'FormData payload'),
    (re.compile(r"\bURLSearchParams\s*\([^)]*\)", re.IGNORECASE), 'URLSearchParams payload'),
]

# Escaping for one interpreter is not escaping for another. Unknown helpers,
# URL encoders and tag strippers are deliberately not universal sanitizers.
SANITIZERS_BY_RULE = {
    'js.taint.xss': re.compile(
        r'(?<![\w$.])(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|'
        r'he\.escape|(?:lodash|_)\.escape|validator\.escape)\s*\('
    ),
    'js.taint.command': re.compile(r'(?<![\w$.])shellescape\s*\('),
    'js.taint.sql': re.compile(
        r'(?<![\w$.])(?:db|pool|connection|mysql|sqlstring)\.escape\s*\('
    ),
}

# A number carries no markup, SQL or shell syntax. Calls to these globals
# (not a local or relatively imported function of the same name) return
# untainted values.
NUMERIC_CONVERSIONS = re.compile(
    r'(?:parseInt|parseFloat|Number(?:\.(?:parseInt|parseFloat))?|Math\.[A-Za-z_$][\w$]*)'
)

CHILD_PROCESS_APIS = ('execFileSync', 'execFile', 'execSync', 'spawnSync', 'spawn', 'exec')
CHILD_PROCESS_API_RE = r"(?:execFileSync|execFile|execSync|spawnSync|spawn|exec)"
CHILD_PROCESS_MODULE_RE = r"['\"](?:node:)?child_process['\"]"

SINKS = [
    (re.compile(r"\.innerHTML\s*=(?!=)"), 'js.taint.xss', 'innerHTML write', False),
    (re.compile(r"\.outerHTML\s*=(?!=)"), 'js.taint.xss', 'outerHTML write', False),
    (re.compile(r"\bdangerouslySetInnerHTML\s*=(?!=)"), 'js.taint.xss', 'dangerouslySetInnerHTML', False),
    (re.compile(r"\binsertAdjacentHTML\s*\("), 'js.taint.xss', 'insertAdjacentHTML', True),
    (re.compile(r"\bdocument\.write\s*\("), 'js.taint.xss', 'document.write', True),
    (re.compile(r"\bres(?:ponse)?\.send\s*\("), 'js.taint.xss', 'HTTP send', True),
    (re.compile(r"\beval\s*\("), 'js.taint.eval', 'eval', True),
    (re.compile(r"\bnew\s+Function\s*\("), 'js.taint.eval', 'Function constructor', True),
    (re.compile(r"\bshell\.exec\s*\("), 'js.taint.command', 'shell.exec', True),
    (re.compile(r"\b(?:db|pool|connection|client|knex|sequelize|prisma)\.(?:query|execute|raw)\s*\("), 'js.taint.sql', 'SQL execution', True),
]

PROPERTY_WRITE_SINKS = {
    'innerHTML': ('js.taint.xss', 'innerHTML write'),
    'outerHTML': ('js.taint.xss', 'outerHTML write'),
    'dangerouslySetInnerHTML': ('js.taint.xss', 'dangerouslySetInnerHTML'),
}
BINDING_WRITE_TARGET = re.compile(
    r'\.\s*(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\b'
    r'|\[\s*([\'"])(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\1\s*\]'
)

ASSIGN_DECL = re.compile(r"^(?:const|let|var)\s+(.+?)\s*=\s*(.+)")
ASSIGN_SIMPLE = re.compile(r"^([A-Za-z_$][\w$]*)\s*=\s*(?![=])(.+)")
DESTRUCT_OBJECT = re.compile(r"^(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(.+)")
DESTRUCT_ARRAY = re.compile(r"^(?:const|let|var)\s*\[([^]]*)\]\s*=\s*(.+)")

KIND_BY_RULE = {rule: rule.rsplit('.', 1)[-1] for _regex, rule, _label, _call in SINKS}


def should_skip(path: Path) -> bool:
    try:
        parts = path.relative_to(BASE_DIR).parts
    except ValueError:
        parts = path.parts
    return any(part in SKIP_DIRS for part in parts)


def iter_js_files(root: Path):
    if root.is_file():
        if root.suffix.lower() in EXTS:
            yield root
        return
    for path in root.rglob('*'):
        if not path.is_file():
            continue
        if should_skip(path):
            continue
        if path.suffix.lower() in EXTS:
            yield path


def strip_comments(text: str) -> str:
    return lexical_views(text)[0]


def expression_end(code: str, start: int, *, call: bool = False) -> int:
    """Find a balanced call argument list or assignment expression boundary."""
    stack = []
    closing = {')': '(', ']': '[', '}': '{'}
    previous = ''
    for index in range(start, len(code)):
        char = code[index]
        if char in '([{':
            stack.append(char)
        elif char in closing:
            if not stack:
                return index
            if stack[-1] == closing[char]:
                stack.pop()
        elif char == ';' and not stack:
            return index
        elif char == '\n' and not call and not stack and previous not in '=+-,.?:*/&|':
            return index
        if not char.isspace():
            previous = char
    return len(code)


def split_statements(line: str):
    if ';' not in line:
        return [line]
    parts, buf, depth = [], [], 0
    code = lexical_views(line)[1]
    for index, ch in enumerate(code):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth = max(depth - 1, 0)
        if ch == ';' and depth == 0:
            token = ''.join(buf).strip()
            if token:
                parts.append(token)
            buf = []
            continue
        buf.append(line[index])
    token = ''.join(buf).strip()
    if token:
        parts.append(token)
    return parts


def normalize_target(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ''
    raw = raw.split('=')[0].strip()
    raw = raw.split(':')[-1].strip()
    if raw.startswith('...'):
        raw = raw[3:]
    return raw


def parse_targets(blob: str):
    targets = []
    for chunk in blob.split(','):
        name = normalize_target(chunk)
        if name and re.match(r"[A-Za-z_$][\w$]*", name):
            targets.append(name)
    return targets


def parse_child_process_members(blob: str):
    members = set()
    for chunk in blob.split(','):
        chunk = chunk.strip()
        if not chunk:
            continue
        chunk = chunk.split('=')[0].strip()
        if ':' in chunk:
            exported, local = chunk.split(':', 1)
        elif re.search(r"\s+as\s+", chunk):
            exported, local = re.split(r"\s+as\s+", chunk, maxsplit=1)
        else:
            exported, local = chunk, chunk
        exported = exported.strip()
        local = normalize_target(local)
        if exported in CHILD_PROCESS_APIS and re.match(r"^[A-Za-z_$][\w$]*$", local):
            members.add(local)
    return members


def source_line(raw: str) -> str:
    line = raw.strip()
    if line.startswith('//') or line.startswith('*'):
        return ''
    return line


def child_process_bindings(lines):
    text, code = lexical_views('\n'.join(lines))
    module_aliases = {'child_process', 'cp'}
    function_aliases = set()
    api_group = CHILD_PROCESS_API_RE

    def bindings(pattern):
        for match in re.finditer(pattern, text):
            if code[match.start()] == text[match.start()]:
                yield match.group(1)

    for pattern in (
        rf"\b(?:const|let|var)\s*\{{([^}}]+)\}}\s*=\s*require\s*\(\s*{CHILD_PROCESS_MODULE_RE}\s*\)",
        rf"\bimport\s*\{{([^}}]+)\}}\s*from\s+{CHILD_PROCESS_MODULE_RE}",
    ):
        for members in bindings(pattern):
            function_aliases.update(parse_child_process_members(members))
    for pattern in (
        rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*{CHILD_PROCESS_MODULE_RE}\s*\)",
        rf"\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+{CHILD_PROCESS_MODULE_RE}",
        rf"\bimport\s+([A-Za-z_$][\w$]*)\s+from\s+{CHILD_PROCESS_MODULE_RE}",
    ):
        module_aliases.update(bindings(pattern))
    function_aliases.update(bindings(
        rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*{CHILD_PROCESS_MODULE_RE}\s*\)\.{api_group}\b"
    ))

    alias_group = '|'.join(re.escape(alias) for alias in sorted(module_aliases, key=len, reverse=True))
    if alias_group:
        function_aliases.update(bindings(
            rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:{alias_group})\.{api_group}\b"
        ))

    return module_aliases, function_aliases


def parse_assignments(lines):
    text, code = lexical_views('\n'.join(lines))
    assignments = []
    seen = set()
    line_starts = [0] + [m.end() for m in re.finditer('\n', text)]
    for boundary in re.finditer(r'(?:^|[;\n{}])\s*', code):
        start = boundary.end()
        statement = text[start:]
        match = None
        for pattern in (DESTRUCT_OBJECT, DESTRUCT_ARRAY, ASSIGN_DECL, ASSIGN_SIMPLE):
            match = pattern.match(statement)
            if match:
                break
        if match is None:
            continue
        expr_start = start + match.start(2)
        if expr_start in seen:
            continue
        seen.add(expr_start)
        raw_target = match.group(1)
        # A declaration's colon is a TypeScript annotation, whereas an object
        # destructuring colon introduces the local binding name.
        if pattern is ASSIGN_DECL:
            raw_target = raw_target.split(':', 1)[0]
        targets = parse_targets(raw_target)
        end = expression_end(code, expr_start)
        expr = text[expr_start:end].strip()
        for target in targets:
            assignments.append((bisect_right(line_starts, start), target, expr))
    return assignments


def find_sources(expr: str):
    matches = []
    code = lexical_views(expr)[1]
    for regex, label in SOURCE_PATTERNS:
        for match in regex.finditer(expr):
            if code[match.start():match.start() + 1] != expr[match.start():match.start() + 1]:
                continue
            snippet = match.group(0).strip()
            if snippet:
                matches.append((snippet, label))
    return matches


def assignment_sources(expr: str):
    sources = find_sources(expr)
    if sources:
        return sources
    route_params = ROUTE_PARAM_OBJECT.match(expr)
    if route_params:
        return [(route_params.group(1), 'Route params')]
    return []


def unsanitized_expression(expr: str, sink_rule: str | None) -> str:
    """Mask only complete sanitizer call results, not their unsafe siblings.

    Replacing complete calls with spaces preserves offsets and cannot join
    identifiers. Delimiters in strings and comments do not close calls.
    An incomplete call is not evidence of sanitization.
    """
    regex = SANITIZERS_BY_RULE.get(sink_rule)
    if regex is None:
        return expr
    code = lexical_views(expr)[1]
    out = list(expr)
    stack, closes = [], {}
    for index, char in enumerate(code):
        if char == '(':
            stack.append(index)
        elif char == ')' and stack:
            closes[stack.pop()] = index
    covered_until = 0
    for match in regex.finditer(code):
        if match.start() < covered_until:
            continue
        previous = match.start() - 1
        while previous >= 0 and code[previous].isspace():
            previous -= 1
        if previous >= 0 and code[previous] == '.':
            continue
        end = closes.get(match.end() - 1)
        if end is None:
            continue
        following = end + 1
        while following < len(code) and code[following].isspace():
            following += 1
        if following < len(code) and code[following] in '.[':
            # Slicing SQL quotes or reversing HTML escaping invalidates the
            # sanitizer guarantee. Unknown chained transformations stay tainted.
            continue
        covered_until = end + 1
        out[match.start():covered_until] = [
            '\n' if char == '\n' else ' ' for char in expr[match.start():covered_until]
        ]
    return ''.join(out)


def query_argument(expr: str) -> str:
    """Isolate SQL text: bound data never makes a dynamic query safe."""
    stack = []
    closing = {')': '(', ']': '[', '}': '{'}
    for index, char in enumerate(lexical_views(expr)[1]):
        if char in '([{':
            stack.append(char)
        elif char in closing:
            if not stack or stack[-1] != closing[char]:
                # Malformed syntax is not evidence for excluding the rest.
                return expr
            stack.pop()
        elif char == ',' and not stack:
            return expr[:index]
    return expr


def expr_has_tainted(expr: str, tainted):
    expr = lexical_views(expr)[1]
    for name, meta in tainted.items():
        if re.search(rf"(?<![A-Za-z0-9_$]){re.escape(name)}(?![A-Za-z0-9_$])", expr):
            return name, meta
    return None, None


def child_process_sinks(text: str, code: str, module_aliases, function_aliases):
    patterns = [rf"\brequire\s*\(\s*{CHILD_PROCESS_MODULE_RE}\s*\)\.{CHILD_PROCESS_API_RE}\s*\("]
    alias_group = '|'.join(re.escape(alias) for alias in sorted(module_aliases, key=len, reverse=True))
    if alias_group:
        patterns.append(rf"(?<![A-Za-z0-9_$])(?:{alias_group})\.{CHILD_PROCESS_API_RE}\s*\(")
    function_group = '|'.join(re.escape(name) for name in sorted(function_aliases, key=len, reverse=True))
    if function_group:
        patterns.append(rf"(?<![A-Za-z0-9_$])(?:{function_group})\s*\(")
    seen = set()
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            if code[match.start()] != text[match.start()] or match.end() in seen:
                continue
            seen.add(match.end())
            yield match.start(), match.end(), 'js.taint.command', 'child_process exec', True


def extend_path(meta, new_node):
    clone = deepcopy(meta)
    path = list(clone.get('path') or [clone.get('source', new_node)])
    if len(path) >= PATH_LIMIT:
        path = path[-(PATH_LIMIT-1):]
    path.append(new_node)
    clone['path'] = path
    return clone


def record_taint(assignments, sink_rule: str | None = None):
    assignments = [(line, target, unsanitized_expression(expr, sink_rule))
                   for line, target, expr in assignments]
    tainted = {}
    dependents = defaultdict(list)
    for line_no, target, expr in assignments:
        code = lexical_views(expr)[1]
        for name in set(re.findall(r'[A-Za-z_$][\w$]*', code)):
            dependents[name].append((line_no, target))
        sources = assignment_sources(expr)
        if sources:
            snippet, label = sources[0]
            tainted[target] = {
                'source': snippet,
                'source_label': label,
                'line': line_no,
                'path': [snippet.strip(), target]
            }
    # A monotone worklist visits each newly tainted binding once. Unlike a
    # whole-file rescan loop this handles long reverse-ordered chains without
    # either a hop cutoff or quadratic numbers of assignment visits.
    pending = deque(tainted)
    while pending:
        ref = pending.popleft()
        for line_no, target in dependents[ref]:
            if target not in tainted:
                clone = extend_path(tainted[ref], target)
                clone['line'] = line_no
                tainted[target] = clone
                pending.append(target)
    return tainted


def format_path(path, sink_label):
    seq = list(path)
    if len(seq) >= PATH_LIMIT:
        seq = [seq[0], *seq[-(PATH_LIMIT-2):]]
    seq.append(sink_label)
    return ' -> '.join(seq)


@dataclass(frozen=True)
class _Trace:
    origin: tuple
    # Evidence is deliberately outside equality: recursive calls cannot grow
    # the finite fact lattice by repeatedly appending their names to a path.
    path: tuple[str, ...] = field(default=(), compare=False)
    # SQL binding is a transfer, not a spelling-based sanitizer. A summary's
    # bound formal can receive a raw SQL wrapper at a concrete call site.
    # Keep this finite state in equality so a raw alternative cannot disappear
    # behind a shorter evidence path for the same request origin.
    sql_state: str = ''


class _Fact(frozenset):
    """Immutable taint origins plus references to finite allocation sites.

    References are not taint: a clean object is still a value, and two names
    can refer to it before a later property write introduces any source.
    """

    def __new__(cls, traces=(), refs=(), *, absent=False, non_array=None, scalar_alternative=None,
                key_value=_INHERIT_KEY, key_type=_INHERIT_KEY):
        value = super().__new__(cls, traces)
        object.__setattr__(value, 'refs', frozenset(refs))
        object.__setattr__(value, 'absent', absent)
        object.__setattr__(value, 'non_array', getattr(traces, 'non_array', False)
                           if non_array is None else non_array)
        object.__setattr__(value, 'scalar_alternative', getattr(traces, 'scalar_alternative', False)
                           if scalar_alternative is None else scalar_alternative)
        # A finite literal property-key proof is independent of taint and heap
        # identity. Generic expressions erase it when they materialize facts;
        # aliases and selected heap slots keep it without rereading old source.
        object.__setattr__(value, 'key_value', getattr(traces, 'key_value', None)
                           if key_value is _INHERIT_KEY else key_value)
        # Keyed collections compare primitive types before their values; a
        # numeric key and its string spelling are different Map entries.
        object.__setattr__(value, 'key_type', (getattr(traces, 'key_type', None)
                           if key_type is _INHERIT_KEY else key_type)
                           if value.key_value is not None else None)
        return value

    def __setattr__(self, name, value):
        raise AttributeError('taint facts are immutable')

    def __bool__(self):
        return bool(len(self) or self.refs or self.absent)

    def __eq__(self, other):
        return (isinstance(other, frozenset) and frozenset.__eq__(self, other)
                and self.refs == getattr(other, 'refs', frozenset())
                and self.absent == getattr(other, 'absent', False)
                and self.non_array == getattr(other, 'non_array', False)
                and self.scalar_alternative == getattr(other, 'scalar_alternative', False)
                and self.key_value == getattr(other, 'key_value', None)
                and self.key_type == getattr(other, 'key_type', None))

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        # Retain the frozenset hash for ordinary scalar facts.
        return (hash((frozenset(self), self.refs, self.absent, self.non_array, self.scalar_alternative,
                      self.key_value, self.key_type))
                if self.refs or self.absent or self.non_array or self.scalar_alternative or self.key_value is not None
                else frozenset.__hash__(self))


# A missing property is not a present property whose value happens to be clean.
# Preserve this bit through branch joins and shallow copies, never as taint.
_ABSENT = _Fact(absent=True)


def _refs(fact):
    return getattr(fact, 'refs', frozenset())


def _map_ref(ref):
    return len(ref) > 2 and ref[2] == 'map'


def _function_scope(ref):
    return ref[0] if len(ref) > 2 and ref[2] == 'function' else None


def _function_target(fact):
    refs = _refs(fact)
    scopes = {_function_scope(ref) for ref in refs}
    if refs and not frozenset(fact) and not getattr(fact, 'absent', False) and len(scopes) == 1:
        return next(iter(scopes))
    return None


def _sql_object_ref(ref):
    return isinstance(ref, tuple) and len(ref) > 2 and ref[2] == 'drizzle-sql'


def _sql_name_ref(ref):
    return isinstance(ref, tuple) and len(ref) > 2 and ref[2] == 'drizzle-name'


def _sql_builtin_ref(ref):
    return (isinstance(ref, tuple) and len(ref) > 1 and ref[0] == 'builtin'
            and isinstance(ref[1], str) and ref[1].startswith('drizzle.'))


_SQL_FACTORIES = frozenset({'raw', 'empty', 'join', 'fromList', 'identifier'})
_SQL_PROOF_PREFIX = '__drizzle_sql_call__:'
_SQL_UNPROVEN = _Trace(('sql-unproven', None, None), ())


def _materialize(fact, heap, seen=frozenset(), *, budget=None, array_lengths=None, incomplete=None):
    """Snapshot taint using the current SQL chunks, including borrowed arrays.

    Drizzle binds scalar chunks when it renders them. The same scalar remains
    ordinary taint when consumed outside SQL; raw and opaque SQL provenance
    must survive either route. Track the rendering context with each visited
    reference so sharing does not collapse these alternatives.
    """
    result = frozenset()
    pending, visited, active = [('fact', fact, '', False)], set(), set(seen)
    array_lengths = {} if array_lengths is None else array_lengths

    def unsupported(reason):
        if incomplete is not None:
            incomplete.add(reason)

    while pending:
        action, current, context, opaque = pending.pop()
        if action == 'exit':
            active.remove(current)
            continue
        if action == 'fact':
            if budget is not None:
                budget.spend(1 + len(current) + len(_refs(current)))
            scalar = frozenset(current)
            result = _join(result, _sql_transfer(scalar, 'opaque' if opaque else 'bound' if context else ''))
            pending.extend(('ref', ref, context, opaque) for ref in _refs(current))
            continue
        ref = current
        if ref in active:
            if context:
                unsupported('Drizzle SQL chunk cycle requires unsupported rendering semantics')
            continue
        key = (ref, context, opaque)
        if key in visited:
            continue
        visited.add(key)
        active.add(ref)
        pending.append(('exit', ref, context, opaque))
        slots = heap.get(ref, {})
        if budget is not None:
            budget.spend(1 + len(slots))
        if _sql_object_ref(ref):
            chunks = slots.get('queryChunks', _ABSENT)
            if not _refs(chunks) or frozenset(chunks) or getattr(chunks, 'absent', False):
                unsupported('Drizzle SQL rendering requires known query chunk lists')
            pending.append(('fact', chunks, 'list', opaque))
            pending.extend(('fact', value, '', True) for name, value in slots.items() if name != 'queryChunks')
        elif _sql_name_ref(ref):
            # A Name's escaping depends on the selected dialect. Only literal
            # strings are proven at construction; retain source-bearing values.
            pending.extend(('fact', value, '', True) for value in slots.values())
        elif context and ref in array_lengths:
            length = array_lengths[ref]
            protocol = 'map' if context == 'list' else 'entries'
            prototype = heap.get(('builtin', 'Array.prototype'), {})
            if protocol in slots or protocol in prototype or None in prototype:
                unsupported('Drizzle SQL chunk array uses an unsupported rendering protocol')
            if length is None and not (isinstance(ref, tuple) and len(ref) > 2 and ref[2] == 'drizzle-chunks'):
                unsupported('Drizzle SQL chunk array has an unknown extent')
            for name, value in slots.items():
                numeric = (isinstance(name, str) and len(name) <= 10
                           and re.fullmatch(r'0|[1-9][0-9]*', name) and int(name) < 4294967295)
                if name is None or (numeric and (length is None or int(name) < length)):
                    pending.append(('fact', value, 'chunk', opaque))
        else:
            if context:
                unsupported('Drizzle SQL chunk requires unsupported wrapper semantics')
            pending.extend(('fact', value, '', opaque or bool(context))
                           for name, value in slots.items() if name not in _HEAP_METADATA)
    return result


def _heap_work(heap):
    """Charge reachable fields and facts, not just the number of call sites."""
    return sum(1 + sum(1 + len(value) + len(_refs(value)) for value in slots.values())
               for slots in heap.values())


def _join(*facts):
    nonempty = [fact for fact in facts if fact or getattr(fact, 'non_array', False)
                or getattr(fact, 'scalar_alternative', False)]
    if not nonempty:
        return _Fact()
    first = nonempty[0]
    if all(fact is first for fact in nonempty):
        # Facts and traces are immutable. Identity also preserves the exact
        # evidence path; equality alone would miss shorter paths to one origin.
        return first
    traces = {}
    for fact in nonempty:
        for trace in fact:
            previous = traces.get(trace)
            if previous is None or (len(trace.path), trace.path) < (len(previous.path), previous.path):
                traces[trace] = trace
    return _Fact(traces.values(), frozenset().union(*(_refs(fact) for fact in nonempty)),
                 absent=any(getattr(fact, 'absent', False) for fact in nonempty),
                 non_array=all(getattr(fact, 'non_array', False) for fact in nonempty),
                 scalar_alternative=any(getattr(fact, 'scalar_alternative', False) for fact in nonempty),
                 key_value=(getattr(first, 'key_value', None) if all(
                     getattr(fact, 'key_value', None) == getattr(first, 'key_value', None) for fact in nonempty)
                     else None),
                 key_type=(getattr(first, 'key_type', None) if all(
                     getattr(fact, 'key_type', None) == getattr(first, 'key_type', None) for fact in nonempty)
                     else None))


def _step(fact, name):
    traces = []
    for trace in fact:
        path = (*trace.path, name)
        if len(path) > PATH_LIMIT:
            path = (path[0], *path[-(PATH_LIMIT - 1):])
        traces.append(_Trace(trace.origin, path, trace.sql_state))
    return _Fact(traces, _refs(fact), absent=getattr(fact, 'absent', False),
                 non_array=getattr(fact, 'non_array', False),
                 scalar_alternative=getattr(fact, 'scalar_alternative', False),
                 key_value=getattr(fact, 'key_value', None), key_type=getattr(fact, 'key_type', None))


def _alternatives(*facts):
    """Join possible values without erasing an unknown callable alternative."""
    result = _join(*facts)
    if (any(_function_scope(ref) is not None for ref in _refs(result))
            and any(not _refs(fact) for fact in facts)):
        result = _join(result, _Fact(refs=(_OPAQUE_CALLABLE,)))
    # A clean scalar alternative must not disappear beside an array identity:
    # flattening [] versus "fixed" has different output widths. Keep that
    # finite uncertainty outside both source provenance and heap references.
    return _Fact(result, _refs(result), absent=getattr(result, 'absent', False),
                 non_array=bool(facts) and all(getattr(fact, 'non_array', False) for fact in facts),
                 key_value=(getattr(facts[0], 'key_value', None) if facts and all(
                     getattr(fact, 'key_value', None) == getattr(facts[0], 'key_value', None) for fact in facts)
                     else None),
                 key_type=(getattr(facts[0], 'key_type', None) if facts and all(
                     getattr(fact, 'key_type', None) == getattr(facts[0], 'key_type', None) for fact in facts)
                     else None),
                 scalar_alternative=(getattr(result, 'scalar_alternative', False)
                     or bool(_refs(result)) and any(not _refs(fact) and not getattr(fact, 'absent', False)
                                                   for fact in facts)))


def _sql_transfer(fact, state):
    """Defer parameter binding through summaries; opaque SQL stays opaque."""
    if not state:
        return fact
    return _Fact((_Trace(trace.origin, trace.path,
                         'opaque' if state == 'opaque' or trace.sql_state == 'opaque' else state)
                  for trace in fact), _refs(fact), absent=getattr(fact, 'absent', False),
                 non_array=getattr(fact, 'non_array', False),
                 scalar_alternative=getattr(fact, 'scalar_alternative', False),
                 key_value=getattr(fact, 'key_value', None), key_type=getattr(fact, 'key_type', None))


class _State(dict):
    def __init__(self, values=(), bindings=None, *, budget=None):
        self.budget = budget if budget is not None else getattr(values, 'budget', None)
        if self.budget is not None:
            self.budget.spend(1 + len(values) + len(getattr(values, 'cells', {}))
                              + len(getattr(values, 'binding_kinds', {}))
                              + _heap_work(getattr(values, 'heap', {})))
        super().__init__(values)
        self.bindings = dict(bindings if bindings is not None else getattr(values, 'bindings', {}))
        # Visible names and captured cells are separate: a caller's shadowing
        # local must never redirect a callee's write into its lexical parent.
        self.owners = dict(getattr(values, 'owners', {}))
        self.cells = dict(getattr(values, 'cells', {}))
        self.heap = {ref: dict(slots) for ref, slots in getattr(values, 'heap', {}).items()}
        self.weak_refs = set(getattr(values, 'weak_refs', ()))
        self.array_lengths = dict(getattr(values, 'array_lengths', {}))
        # Named own properties enumerate in insertion order, independently of
        # the heap dictionary's order after joins and summary translation.
        # None records uncertainty; numeric indices are sorted separately.
        self.own_orders = dict(getattr(values, 'own_orders', {}))
        self.written_cells = set(getattr(values, 'written_cells', ()))
        self.binding_kinds = dict(getattr(values, 'binding_kinds', {}))

    def copy(self):
        return _State(self)

    def __eq__(self, other):
        return (isinstance(other, _State) and dict.__eq__(self, other)
                and self.bindings == other.bindings and self.owners == other.owners
                and self.cells == other.cells and self.heap == other.heap
                and self.weak_refs == other.weak_refs and self.array_lengths == other.array_lengths
                and self.own_orders == other.own_orders
                and self.written_cells == other.written_cells
                and self.binding_kinds == other.binding_kinds)

    def __ne__(self, other):
        return not self == other


def _cell_input(key):
    return frozenset({_Trace(('capture', key), (key[2],))})


def _cell_value(key, state):
    if state.owners.get(key[2]) == key and key[2] in state:
        return state[key[2]]
    return state.cells.get(key, _cell_input(key))


def _evidence(fact):
    """A fact's traces with their evidence paths, which fact equality ignores."""
    return frozenset((trace, trace.path) for trace in fact) if isinstance(fact, frozenset) else fact


def _same_exit_state(left, right):
    """Whether two exit states are identical, evidence paths included."""
    if left is right:
        return True
    if left != right:
        return False
    return (all(_evidence(value) == _evidence(right[name]) for name, value in left.items())
            and all(_evidence(value) == _evidence(right.cells[key]) for key, value in left.cells.items())
            and all(_evidence(value) == _evidence(right.heap[ref][slot])
                    for ref, slots in left.heap.items() for slot, value in slots.items()))


def _completion_digest(value, exit_state):
    """A hash that identical completions share, or None if a part is unhashable."""
    try:
        return hash((_evidence(value),
                     frozenset((name, _evidence(fact)) for name, fact in exit_state.items()),
                     frozenset((key, _evidence(fact)) for key, fact in exit_state.cells.items()),
                     frozenset((ref, slot, _evidence(fact)) for ref, slots in exit_state.heap.items()
                               for slot, fact in slots.items())))
    except TypeError:
        return None


def _distinct_completions(pending, budget, *, valued=True):
    """Keep the first of identical pending completions, in order (#252).

    Replaying a finalizer for an identical completion repeats identical work
    and yields an identical completion, which a later join absorbs. Without
    this, every nested finalizer multiplied the throws pending inside it.
    Completions are compared only with earlier ones of the same digest, so
    many distinct completions cost linear work, not a comparison per pair.
    """
    distinct = []
    groups = {}
    for completion in pending:
        value, exit_state = completion if valued else (None, completion)
        if budget is not None:
            budget.spend(1 + len(exit_state) + len(exit_state.cells) + _heap_work(exit_state.heap))
        group = groups.setdefault(_completion_digest(value, exit_state), [])
        for seen_value, seen_state in group:
            if budget is not None:
                budget.spend(1 + len(exit_state))
            if ((value is seen_value or value == seen_value and _evidence(value) == _evidence(seen_value))
                    and _same_exit_state(exit_state, seen_state)):
                break
        else:
            group.append((value, exit_state))
            distinct.append(completion)
    return distinct


def _join_states(*states):
    states = [state for state in states if state is not None]
    if not states:
        return None
    budget = states[0].budget
    if budget is not None:
        budget.spend(sum(1 + len(state) + len(state.cells) + len(state.binding_kinds) + _heap_work(state.heap)
                         for state in states))
    names = set().union(*(state.keys() for state in states))
    bindings = {}
    for name in set().union(*(state.bindings.keys() for state in states)):
        candidates = [state.bindings.get(name) for state in states]
        bindings[name] = candidates[0] if all(value is candidates[0] for value in candidates) else None
    result = _State({name: _alternatives(*(state.get(name, frozenset()) for state in states)) for name in names},
                    bindings, budget=budget)
    for state in states:
        result.owners.update(state.owners)
    for name, key in result.owners.items():
        if name in names:
            result[name] = _alternatives(*(state[name] if name in state else _cell_value(key, state) for state in states))
    for key in set().union(*(state.cells.keys() for state in states)):
        # A branch without a write preserves the incoming cell, not bottom.
        # This also permits a definitely executed clean setter to kill taint.
        result.cells[key] = _alternatives(*(_cell_value(key, state) for state in states))
    for ref in set().union(*(state.heap.keys() for state in states)):
        # Allocation sites can be absent on one branch; only paths on which
        # the object exists contribute its property values.
        objects = [state.heap[ref] for state in states if ref in state.heap]
        keys = set().union(*(slots.keys() for slots in objects))
        result.heap[ref] = {key: _alternatives(*(slots.get(key, slots.get(None, _ABSENT)) for slots in objects)) for key in keys}
        for key in _HEAP_CONTRACTS & keys:
            result.heap[ref][key] = frozenset()
    result.weak_refs = set().union(*(state.weak_refs for state in states))
    result.written_cells = set().union(*(state.written_cells for state in states))
    for key in set().union(*(state.binding_kinds.keys() for state in states)):
        kinds = [state.binding_kinds.get(key) for state in states]
        result.binding_kinds[key] = kinds[0] if all(kind == kinds[0] for kind in kinds) else None
    for ref in set().union(*(state.array_lengths.keys() for state in states)):
        lengths = [state.array_lengths[ref] for state in states if ref in state.array_lengths]
        result.array_lengths[ref] = lengths[0] if all(length == lengths[0] for length in lengths) else None
    for ref in set().union(*(state.own_orders.keys() for state in states)):
        orders = [state.own_orders.get(ref) for state in states if ref in state.heap]
        result.own_orders[ref] = orders[0] if all(order == orders[0] for order in orders) else None
    return result


class _ComponentCode:
    """A masked module over shared component code, using component offsets.

    Function masks only change their own module. Concatenating the unchanged
    component prefix/suffix into every scope retained one component-sized
    string per module with children; slices can assemble just the requested
    range instead.
    """

    def __init__(self, component, masked, offset):
        self.component = component
        self.masked = masked
        self.offset = offset

    def __len__(self):
        return len(self.component)

    def __getitem__(self, key):
        if isinstance(key, slice):
            start, end, step = key.indices(len(self))
            if step != 1:
                return ''.join(self[index] for index in range(start, end, step))
            if start >= end:
                return ''
            left = max(start, self.offset)
            right = min(end, self.offset + len(self.masked))
            if left >= right:
                return self.component[start:end]
            return (self.component[start:left]
                    + self.masked[left - self.offset:right - self.offset]
                    + self.component[right:end])
        index = key + len(self) if key < 0 else key
        if not 0 <= index < len(self):
            raise IndexError('component code index out of range')
        if self.offset <= index < self.offset + len(self.masked):
            return self.masked[index - self.offset]
        return self.component[index]

    def find(self, value, start=0, end=None):
        if start is not None and start > len(self):
            return -1
        start, stop, _ = slice(start, end).indices(len(self))
        if start > stop:
            return -1
        found = self[start:stop].find(value)
        return start + found if found >= 0 else -1


@dataclass(eq=False)
class _Scope:
    start: int
    end: int
    body_start: int
    body_end: int
    name: str = ''
    params: tuple = ()
    declaration: bool = False
    concise: bool = False
    parent: object = None
    children: list = field(default_factory=list)
    code: str | _ComponentCode = ''
    statements: list | None = None
    parameter_sources: dict = field(default_factory=dict)
    asynchronous: bool = False
    generator: bool = False
    method: bool = False
    arrow: bool = False


# Slots reduce the retained statement graph on runtimes whose dataclasses
# support them; Python 3.9 uses the same generated behavior without slots.
@dataclass(**({'slots': True} if sys.version_info >= (3, 10) else {}))
class _Statement:
    kind: str
    start: int
    end: int
    body: list | tuple = ()
    alternate: list | tuple = ()
    extra: object = None
    catch_names: tuple = ()
    catch_range: tuple | None = None


class _NoNormalCompletion(Exception):
    """Internal analysis control: this expression has no returning path.

    Exceptional facts are recorded separately by the flow. This is never an
    exception raised by executing the scanned program (which is not run).
    """


class _BoundValues(dict):
    """Actual binding kinds travel to an existing bounded call context."""

    def __init__(self):
        super().__init__()
        self.kinds = {}


@dataclass(eq=False)
class _HeapCall:
    """A reusable transfer summary for one abstract heap input, not an inline AST.

    The worklist evaluates callees separately. Inputs retain alias equivalence
    and exact property facts; different actual inputs never share mutable state.
    """

    scope: _Scope
    rule: str
    location: int
    bound: dict
    incoming: _State
    ancestors: frozenset
    result: object = None
    widened: bool = False
    superseded: bool = False
    root: object = None
    widened_parent: object = None
    # New or grown input that no solve has seen yet (widened summaries).
    dirty: bool = False
    # Insertion-ordered: requeue order, and with it the work a component
    # spends, must not depend on object addresses or the hash seed.
    readers: dict = field(default_factory=dict)


@dataclass(**({'slots': True} if sys.version_info >= (3, 10) else {}))
class _HeapOutput:
    heap: dict
    weak_refs: set
    array_lengths: dict
    binding_kinds: dict = field(default_factory=dict)
    own_orders: dict = field(default_factory=dict)


def _pairs(code, start=0, end=None):
    stack, pairs = [], {}
    if end is not None and start >= end:
        return pairs
    close_to_open = {')': '(', ']': '[', '}': '{'}
    # Materialize this span once; masked component views otherwise dispatch
    # every character through Python while retaining shared component storage.
    for index, char in enumerate(code[start:end], start):
        if char in '([{':
            stack.append((char, index))
        elif char in close_to_open and stack and stack[-1][0] == close_to_open[char]:
            _, start = stack.pop()
            pairs[start] = index
            pairs[index] = start
    return pairs


def _chunks(code, start, end, separator=','):
    """Split balanced lists without splitting strings or template expressions."""
    if start >= end:
        yield start, end
        return
    fragment = code[start:end]
    pairs = _pairs(fragment)
    cursor = part = 0
    while cursor < len(fragment):
        if fragment[cursor] in '([{' and cursor in pairs:
            cursor = pairs[cursor] + 1
            continue
        if fragment[cursor] == separator:
            # Operators can cross the requested span's boundary. Check the
            # original code, then keep yielded coordinates component-relative.
            absolute = start + cursor
            if separator == '=' and (code[absolute:absolute + 2] in {'=>', '=='}
                                     or code[absolute - 1:absolute] in {'=', '!', '<', '>'}):
                cursor += 1
                continue
            yield start + part, absolute
            part = cursor + 1
        cursor += 1
    yield start + part, end


def _parameters(text, code, start, end):
    result = []
    for left, right in _chunks(code, start, end):
        parameter = text[left:right].strip()
        if not parameter:
            continue
        rest = parameter.startswith('...')
        _, equals = next(_chunks(code, left, right, '='))
        declaration = text[left:equals].strip().removeprefix('...')
        targets = _binding_names(declaration)
        default = (equals + 1, right) if equals < right else None
        pattern_start = left + len(text[left:equals]) - len(text[left:equals].lstrip())
        if rest:
            pattern_start += 3
        result.append((tuple(targets), rest, default, (pattern_start, equals)))
    return tuple(result)


def _binding_paths(target, prefix=()):
    """Keep destructured property names separate from their local aliases."""
    target = target.strip()
    if target.startswith(('{', '[')):
        bindings = []
        code = lexical_views(target)[1]
        end = _pairs(code).get(0)
        if end is None:
            return []
        for index, (left, right) in enumerate(_chunks(code, 1, end)):
            _, equals = next(_chunks(code, left, right, '='))
            component = str(index)
            if target[0] == '{':
                _, colon = next(_chunks(code, left, equals, ':'))
                component = target[left:colon].strip().strip('\'"')
                if colon < equals:
                    left = colon + 1
            bindings.extend(_binding_paths(target[left:equals], (*prefix, component)))
        return bindings
    name = target.removeprefix('...').split(':', 1)[0].rstrip('?').strip()
    return [(name, prefix)] if re.fullmatch(r'[A-Za-z_$][\w$]*', name) else []


def _binding_names(target):
    return [name for name, _ in _binding_paths(target)]


def _parameter_sources(text, code, start, end):
    sources = {}
    for left, right in _chunks(code, start, end):
        _, equals = next(_chunks(code, left, right, '='))
        for name, path in _binding_paths(text[left:equals]):
            if not path or not all(re.fullmatch(r'[A-Za-z_$][\w$]*', part) for part in path):
                continue
            matches = assignment_sources('.'.join(path))
            if matches:
                sources[name] = matches[0][0]
    return sources


def _declaration_entries(text, code, start, end):
    head = re.match(r'\s*(const|let|var)\b\s*', text[start:end])
    if head is None:
        return []
    entries = []
    for left, right in _chunks(code, start + head.end(), end):
        _, equals = next(_chunks(code, left, right, '='))
        entries.append((head.group(1), _binding_names(text[left:equals]), left,
                        equals + 1 if equals < right else None, right))
    return entries


def _signature_body(code, pairs, closing):
    """Find the implementation body, not a brace inside a TS return type."""
    cursor = closing + 1
    while cursor < len(code) and code[cursor].isspace():
        cursor += 1
    if code[cursor:cursor + 1] == '{':
        return cursor
    if code[cursor:cursor + 1] != ':':
        return None
    start, angle = cursor + 1, 0
    cursor = start
    while cursor < len(code):
        char = code[cursor]
        if char == ';' and not angle:
            return None
        if char in '([' and cursor in pairs:
            cursor = pairs[cursor] + 1
            continue
        if char == '<':
            angle += 1
        elif char == '>' and code[cursor - 1:cursor] != '=':
            angle = max(0, angle - 1)
        elif char == '{':
            before = code[start:cursor].rstrip()
            if angle or not before or before[-1:] in {'|', '&', '?', ':'} or before.endswith('=>'):
                if cursor not in pairs:
                    return None
                cursor = pairs[cursor] + 1
                continue
            return cursor
        cursor += 1
    return None


def _type_parameters_end(code, pairs, opening):
    """Return the end of a balanced generic parameter list, if complete."""
    depth, cursor = 1, opening + 1
    while cursor < len(code):
        char = code[cursor]
        if char in '([{' and cursor in pairs:
            cursor = pairs[cursor] + 1
            continue
        if char == '<':
            depth += 1
        elif char == '>' and code[cursor - 1:cursor] != '=':
            depth -= 1
            if depth == 0:
                return cursor + 1
        elif char == ';' and depth == 1:
            return None
        cursor += 1
    return None


def _signature_arrow(code, pairs, closing):
    cursor = closing + 1
    while cursor < len(code) and code[cursor].isspace():
        cursor += 1
    if code[cursor:cursor + 2] == '=>':
        return cursor
    if code[cursor:cursor + 1] != ':':
        return None
    cursor += 1
    while cursor < len(code):
        char = code[cursor]
        if char in '([{' and cursor in pairs:
            cursor = pairs[cursor] + 1
            continue
        if char == '<':
            after = _type_parameters_end(code, pairs, cursor)
            if after is None:
                return None
            cursor = after
            continue
        if code[cursor:cursor + 2] == '=>':
            return cursor
        if char in ';=' or (char == '}' and cursor not in pairs):
            return None
        cursor += 1
    return None


def _function_scopes(text, code):
    """Recognize bounded lexical function forms; never import scanned code."""
    pairs = _pairs(code)
    scopes, body_starts = [], set()
    type_ranges = []
    arrow_parameters = {}

    def parameter_types(start, end):
        for left, right in _chunks(code, start, end):
            _, equals = next(_chunks(code, left, right, '='))
            _, colon = next(_chunks(code, left, equals, ':'))
            if colon < equals:
                type_ranges.append((colon + 1, equals))

    for match in re.finditer(r'\b(?:const|let|var)\s+[A-Za-z_$][\w$]*', code):
        end = expression_end(code, match.start())
        _, equals = next(_chunks(code, match.end(), end, '='))
        if code[match.end():equals].lstrip().startswith(':'):
            type_ranges.append((match.end(), equals))
    # Callback parameter types must be known before visiting any arrow in
    # their enclosing signature; they are not executable nested functions.
    for opening, closing in pairs.items():
        if opening < closing and code[opening] == '(':
            if any(left <= opening < right for left, right in type_ranges):
                continue
            body = _signature_body(code, pairs, closing)
            arrow = _signature_arrow(code, pairs, closing)
            if body is not None or arrow is not None:
                parameter_types(opening + 1, closing)
            if body is not None:
                type_ranges.append((closing + 1, body))
            elif arrow is not None:
                type_ranges.append((closing + 1, arrow))
                arrow_parameters[arrow] = (opening, closing)

    # a nested helper recording one function's start, parameter span and body with four syntax flags; a parameter record is bead ultimate_bug_scanner-8tqg — ubs:ignore[py.functions.high-param-count]
    def add(start, parameter_span, body, name='', declaration=False, concise=False, method=False, arrow=False):
        params_start, params_end = parameter_span
        if body in body_starts:
            return
        if concise:
            end = expression_end(code, body)
            for left, right in _chunks(code, body, end):
                end = right
                break
            body_end = end
        elif code[body:body + 1] == '{' and body in pairs:
            body_end, end = pairs[body], pairs[body] + 1
            body += 1
        else:
            return
        body_starts.add(body if concise else body - 1)
        async_prefix = re.search(r'\basync[ \t]*$', code[:start])
        generator = bool(re.match(r'function\s*\*', code[start:]))
        if async_prefix is not None:
            start = async_prefix.start()
        scope = _Scope(start, end, body, body_end, name,
                       _parameters(text, code, params_start, params_end), declaration, concise)
        scope.parameter_sources = _parameter_sources(text, code, params_start, params_end)
        scope.asynchronous = async_prefix is not None
        scope.generator = generator
        scope.method = method
        scope.arrow = arrow
        scopes.append(scope)

    for match in re.finditer(r'\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)?', code):
        opening = match.end()
        while opening < len(code) and code[opening].isspace():
            opening += 1
        if code[opening:opening + 1] == '<':
            after = _type_parameters_end(code, pairs, opening)
            if after is None:
                continue
            type_ranges.append((opening, after))
            opening = after
            while opening < len(code) and code[opening].isspace():
                opening += 1
        if code[opening:opening + 1] != '(':
            continue
        closing = pairs.get(opening)
        if closing is None:
            continue
        body = _signature_body(code, pairs, closing)
        if body is None:
            continue
        type_ranges.append((closing + 1, body))
        prefix = code[:match.start()].rstrip()
        declaration = not prefix or prefix[-1] in ';{}' or bool(re.search(r'\b(?:export|default|async)\s*$', prefix))
        if '\n' in code[max(prefix.rfind(';'), prefix.rfind('}')) + 1:match.start()] and not re.search(r'=\s*$', prefix):
            declaration = True
        add(match.start(), (opening + 1, closing), body, match.group(1) or '', declaration)

    for match in re.finditer(r'=>', code):
        if any(left <= match.start() < right for left, right in type_ranges):
            continue
        before = code[:match.start()].rstrip()
        end = len(before)
        if match.start() in arrow_parameters:
            opening, closing = arrow_parameters[match.start()]
            start, params_start, params_end = opening, opening + 1, closing
        elif before.endswith(')') and end - 1 in pairs:
            # pairs is a dict and the key was just tested — ubs:ignore[py.collections.index-arithmetic]
            opening = pairs[end - 1]
            start, params_start, params_end = opening, opening + 1, end - 1
        else:
            typed = re.search(r'\)\s*:\s*[A-Za-z_$][\w$<>\[\]| &.?]*$', before)
            if typed and typed.start() in pairs:
                opening = pairs[typed.start()]
                start, params_start, params_end = opening, opening + 1, typed.start()
            else:
                parameter = re.search(r'[A-Za-z_$][\w$]*$', before)
                if not parameter:
                    continue
                start = params_start = parameter.start()
                params_end = parameter.end()
        # A generic arrow's type-parameter prefix belongs to the function
        # value, not to its enclosing declaration or a comma-separated RHS.
        generic = re.search(r'<[^;={}]*>\s*$', code[:start])
        if generic:
            start = generic.start()
        body = match.end()
        while body < len(code) and code[body].isspace():
            body += 1
        name_match = re.search(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:[^=;\n]+)?\s*=\s*(?:async\s+)?$', code[:start])
        add(start, (params_start, params_end), body, name_match.group(1) if name_match else '',
            concise=code[body:body + 1] != '{', arrow=True)

    # Methods are analyzed as isolated scopes even when dynamic receiver
    # dispatch cannot be resolved to a local summary.
    for match in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(', code):
        if match.group(1) in {'if', 'for', 'while', 'switch', 'catch', 'with', 'function'}:
            continue
        closing = pairs.get(match.end() - 1)
        if closing is None:
            continue
        body = _signature_body(code, pairs, closing)
        if body is not None and body not in body_starts:
            add(match.start(), (match.end(), closing), body, method=True)

    root = _Scope(0, len(text), 0, len(text), '<module>')
    for scope in sorted(scopes, key=lambda item: (item.start, -item.end)):
        containers = [parent for parent in scopes if parent is not scope
                      and parent.body_start <= scope.start < scope.end <= parent.body_end]
        scope.parent = min(containers, key=lambda item: item.end - item.start) if containers else root
        scope.parent.children.append(scope)
    for scope in [root, *scopes]:
        if not scope.children:
            scope.code = code
            continue
        masked = list(code)
        for child in scope.children:
            masked[child.start:child.end] = ['\n' if char == '\n' else ' ' for char in code[child.start:child.end]]
        scope.code = ''.join(masked)
    return root, scopes


class _Parser:
    def __init__(self, scope):
        self.code = scope.code
        self.pairs = _pairs(self.code, scope.body_start, scope.body_end)

    def skip(self, start, end, *, semicolons=True):
        while start < end and (self.code[start].isspace() or (semicolons and self.code[start] == ';')):
            start += 1
        return start

    def sequence(self, start, end):
        statements = []
        while (start := self.skip(start, end)) < end:
            statement, after = self.statement(start, end)
            statements.append(statement)
            start = max(start + 1, after)
        return statements

    def statement(self, start, end):
        code = self.code
        if code[start] == ';':
            return _Statement('block', start, start + 1), start + 1
        if code[start] == '{' and start in self.pairs:
            closing = self.pairs[start]
            return _Statement('block', start, closing + 1, self.sequence(start + 1, closing)), closing + 1
        keyword = re.match(r'(if|while|for|do|try|switch|return|throw|break|continue)\b', code[start:end])
        if keyword and keyword.group(1) == 'try':
            body_start = self.skip(start + keyword.end(), end)
            if code[body_start:body_start + 1] == '{':
                body, after = self.statement(body_start, end)
                handlers, final, catch_names, catch_range = [], [], (), None
                lookahead = self.skip(after, end)
                if re.match(r'catch\b', code[lookahead:end]):
                    handler_start = self.skip(lookahead + 5, end)
                    if code[handler_start:handler_start + 1] == '(' and handler_start in self.pairs:
                        catch_range = (handler_start + 1, self.pairs[handler_start])
                        catch_names = tuple(_binding_names(code[handler_start + 1:self.pairs[handler_start]]))
                        handler_start = self.skip(self.pairs[handler_start] + 1, end)
                    if code[handler_start:handler_start + 1] == '{':
                        handler, after = self.statement(handler_start, end)
                        handlers = [handler]
                    lookahead = self.skip(after, end)
                if re.match(r'finally\b', code[lookahead:end]):
                    final_start = self.skip(lookahead + 7, end)
                    if code[final_start:final_start + 1] == '{':
                        tail, after = self.statement(final_start, end)
                        final = [tail]
                return _Statement('try', start, after, [body], handlers, final, catch_names, catch_range), after
        if keyword and keyword.group(1) == 'do':
            body_start = self.skip(start + keyword.end(), end, semicolons=False)
            if body_start < end:
                body, after = self.statement(body_start, end)
                lookahead = self.skip(after, end)
                if re.match(r'while\b', code[lookahead:end]):
                    opening = self.skip(lookahead + 5, end)
                    if code[opening:opening + 1] == '(' and opening in self.pairs:
                        closing = self.pairs[opening]
                        return _Statement('do', opening + 1, closing, [body]), closing + 1
        if keyword and keyword.group(1) == 'switch':
            opening = self.skip(start + keyword.end(), end)
            if code[opening:opening + 1] == '(' and opening in self.pairs:
                closing = self.pairs[opening]
                body_start = self.skip(closing + 1, end)
                if code[body_start:body_start + 1] == '{' and body_start in self.pairs:
                    body_end = self.pairs[body_start]
                    arms, cursor, default = [], body_start + 1, False
                    while cursor < body_end:
                        label = re.search(r'\b(case|default)\b', code[cursor:body_end])
                        if label is None:
                            break
                        left = cursor + label.start()
                        colon = code.find(':', cursor + label.end(), body_end)
                        if colon < 0:
                            break
                        default |= label.group(1) == 'default'
                        if arms:
                            arms[-1].end = left
                            arms[-1].body = self.sequence(arms[-1].start, left)
                        arms.append(_Statement('case', colon + 1, body_end))
                        cursor = colon + 1
                        while cursor < body_end:
                            if code[cursor] in '([{' and cursor in self.pairs:
                                cursor = self.pairs[cursor] + 1
                            elif re.match(r'(case|default)\b', code[cursor:body_end]):
                                break
                            else:
                                cursor += 1
                    if arms:
                        arms[-1].body = self.sequence(arms[-1].start, body_end)
                    return _Statement('switch', opening + 1, closing, arms, extra=default), body_end + 1
        if keyword and keyword.group(1) in {'if', 'while', 'for'}:
            opening = self.skip(start + keyword.end(), end)
            if code[opening:opening + 1] == '(' and opening in self.pairs:
                closing = self.pairs[opening]
                # A required body can be the empty statement. Consuming its
                # semicolon here would move the following statement into the
                # loop/branch and suppress it on a zero-iteration path.
                body_start = self.skip(closing + 1, end, semicolons=False)
                if body_start < end:
                    body, after = self.statement(body_start, end)
                    alternate = []
                    lookahead = self.skip(after, end)
                    if keyword.group(1) == 'if' and re.match(r'else\b', code[lookahead:end]):
                        other_start = self.skip(lookahead + 4, end, semicolons=False)
                        if other_start < end:
                            other, after = self.statement(other_start, end)
                            alternate = [other]
                    return _Statement(keyword.group(1), opening + 1, closing, [body], alternate), after
        finish = min(expression_end(code, start), end)
        if finish <= start:
            finish = start + 1
        kind = keyword.group(1) if keyword else 'expression'
        expression_start = start + keyword.end() if keyword else start
        return _Statement(kind, expression_start, finish), finish + (code[finish:finish + 1] == ';')


class _Flow:
    def __init__(self, engine, scope, rule):
        self.engine, self.scope, self.rule = engine, scope, rule
        self.effects = {}
        self.incomplete = set()
        # Completion value and store travel together. A finalizer can replace
        # one without retroactively reevaluating the other.
        self.returns, self.throws = [], []
        self.parameter_context = False
        self.breaks, self.continues = [], []
        self.pairs = _pairs(scope.code, scope.body_start, scope.body_end)

    def branch_value(self, start, end, state):
        try:
            return self.value(start, end, state), state
        except _NoNormalCompletion:
            return frozenset(), None

    @staticmethod
    def replace_state(state, incoming):
        state.clear()
        state.update(incoming)
        state.bindings = dict(incoming.bindings)
        state.owners, state.cells = dict(incoming.owners), dict(incoming.cells)
        state.heap = incoming.heap
        state.weak_refs = incoming.weak_refs
        state.array_lengths = incoming.array_lengths
        state.own_orders = incoming.own_orders
        state.written_cells = incoming.written_cells
        state.binding_kinds = dict(incoming.binding_kinds)

    def effect(self, start, label, fact, state=None):
        if state is not None:
            fact = self.materialize(fact, state)
        if fact or label.startswith(_SQL_PROOF_PREFIX):
            key = (start, label)
            self.effects[key] = _join(self.effects.get(key, frozenset()), fact)

    def materialize(self, fact, state):
        if self.engine.tracks_map_keys:
            # Native Map entries do not participate in ordinary serialization.
            # A custom hook can read them (including through a captured cell);
            # excluding that storage is safe only without such a protocol.
            pending, seen = list(_refs(fact)), set()
            while pending:
                ref = pending.pop()
                if ref in seen:
                    continue
                seen.add(ref)
                slots = state.heap.get(ref, {})
                owners = [slots, state.heap.get(('builtin', 'Object.prototype'), {})]
                if _map_ref(ref):
                    owners.append(state.heap.get(('builtin', 'Map.prototype'), {}))
                if ref in state.array_lengths:
                    owners.append(state.heap.get(('builtin', 'Array.prototype'), {}))
                if _function_scope(ref) is not None or ref in _MAP_METHODS or ref == _MAP:
                    owners.append(state.heap.get(('builtin', 'Function.prototype'), {}))
                self.engine.budget.spend(1 + sum(len(owner) for owner in owners))
                hooks = [value for owner in owners for name, value in owner.items()
                         if name in {'toJSON', 'toString', 'valueOf', None, '__proto__', *_HEAP_CONTRACTS}]
                if hooks and (self.map_reachable(_Fact(refs=(ref,)), state)
                              or any(self.map_reachable(value, state) for value in hooks)):
                    self.incomplete.add('Map materialization requires supported serialization and coercion protocols')
                    break
                for name, value in slots.items():
                    if name not in _HEAP_METADATA:
                        pending.extend(_refs(value) - seen)
        return _materialize(fact, state.heap, budget=self.engine.budget,
                            array_lengths=state.array_lengths, incomplete=self.incomplete)

    def sql_call_proof(self, start, end, role, value, state):
        """Optional companion-detector evidence, carried by normal summaries.

        A clean context must not erase an unknown callee or value seen at the
        same source span in another context. These private observations never
        become user findings; they certify exact calls only after convergence.
        """
        if not self.engine.collect_sql_proofs or self.rule != 'js.taint.sql':
            return
        proven = (role in {'factory', 'execute'} and value is not None
                  and _refs(value) and not frozenset(value) and not getattr(value, 'absent', False)
                  and all(_sql_object_ref(ref) or (role == 'factory' and _sql_name_ref(ref))
                          for ref in _refs(value)))
        fact = self.materialize(value, state) if proven else frozenset({_SQL_UNPROVEN})
        self.effect(start, f'{_SQL_PROOF_PREFIX}{end}:{role}', fact)

    def reference(self, name, state):
        if name in state:
            return state[name]
        if isinstance(state.bindings.get(name), _Scope):
            return self.function_value(state.bindings[name], state)
        key = self.engine.binding(self.scope, name)
        captured_require = ((key[0], name) in self.engine.commonjs_locals
                            and self.scope is not key[0])
        imported = self.engine.import_value(key, state, self.rule,
                                           captured_require=captured_require)
        if imported is not None:
            return imported
        if self.rule == 'js.taint.sql' and name not in state.bindings and key not in state.written_cells:
            provider = ('sql' if (key[0], name) in self.engine.drizzle_imports else
                        'SQL' if (key[0], name) in self.engine.drizzle_constructors else None)
            if provider is not None:
                ref = ('builtin', 'drizzle.' + provider)
                state.heap.setdefault(ref, {})
                return _Fact(refs=(ref,))
        if name in {'Object', 'Array', 'Reflect', 'Function', 'Map'} and not any(
                local == name and begin == key[1]
                for begin, _end, local in self.engine.binding_regions[key[0]]):
            # These identities are shared by aliases. A spelling-based check
            # cannot notice writes through `const ctor = Object`.
            ref, prototype = ('builtin', name), ('builtin', name + '.prototype')
            state.heap.setdefault(ref, {'prototype': _Fact(refs=(prototype,))})
            state.heap.setdefault(prototype, {})
            return _Fact(refs=(ref,))
        if self.scope.parent is not None:
            scope = self.scope.parent if self.parameter_context else self.scope
            position = self.scope.start if self.parameter_context else None
            return _cell_value(self.engine.binding(scope, name, position), state)
        return frozenset()

    def binding_context(self, name, position):
        scope = self.scope
        if self.parameter_context:
            if name == 'this' and not scope.arrow:
                return scope, scope.body_start
            # All formals exist in the parameter environment; body declarations
            # do not. A default's assignment follows the same lookup as a read.
            if any(name in names for names, _, _, _ in scope.params):
                position = scope.body_start
            elif scope.parent is not None:
                position, scope = scope.start, scope.parent
        return scope, position

    def global_undefined(self, position):
        scope, position = self.binding_context('undefined', position)
        owner, begin, _ = self.engine.lexical_binding(scope, 'undefined', position)
        return not any(name == 'undefined' and left == begin
                       for left, _right, name in self.engine.binding_regions[owner])

    def assign(self, name, fact, state, position, binding=None, input_kind=None):
        if name == 'undefined' and self.global_undefined(position):
            # The global property is nonwritable. The caller already evaluated
            # the RHS, including its writes and its assignment-expression value.
            # Strict PutValue throws with precisely that post-RHS store.
            strict = self.engine.strict_mode(self.scope)
            if strict is None:
                raise AnalysisLimit('global undefined assignment has unsupported strictness context')
            if strict:
                self.throws.append((frozenset(), state.copy()))
                raise _NoNormalCompletion
            return
        if input_kind == 'undefined':
            fact = frozenset()
        state[name] = _step(fact, name)
        state.bindings[name] = binding
        if re.fullmatch(r'[A-Za-z_$][\w$]*', name):
            key = state.owners.get(name, self.engine.binding(self.scope, name, position))
            state.owners[name] = key
            state.cells[key] = state[name]
            state.written_cells.add(key)
            state.binding_kinds[key] = (input_kind or
                ('present' if isinstance(binding, _Scope) or (_refs(fact) and not frozenset(fact)) else None))

    @staticmethod
    def property_key(raw):
        raw = raw.strip()
        if re.fullmatch(r'[A-Za-z_$][\w$]*|(?:0|[1-9][0-9]*)', raw):
            return raw
        if len(raw) >= 2 and raw[0] in '\'"' and raw[-1] == raw[0] and '\\' not in raw[1:-1]:
            return raw[1:-1]
        return None

    @staticmethod
    def array_index(key):
        if isinstance(key, str) and re.fullmatch(r'0|[1-9][0-9]*', key):
            # Other numeric-looking names are ordinary properties, not indices.
            return int(key) if len(key) <= 10 and int(key) < 4294967295 else None
        return None

    def own_property_keys(self, ref, state):
        """Prove ordinary enumerable own keys without expanding sparse holes."""
        slots = state.heap.get(ref)
        if slots is None or ref[0] == 'builtin' or _function_scope(ref) is not None:
            return None
        self.engine.budget.spend(1 + len(slots))
        if ref in state.array_lengths and state.array_lengths[ref] is None:
            return None
        if any(key in slots for key in (None, '__proto__', *_HEAP_CONTRACTS)):
            return None
        keys = [key for key in slots if key not in _HEAP_METADATA
                and not (ref in state.array_lengths and key == 'length')]
        if any(not isinstance(key, str) or getattr(slots[key], 'absent', False)
               or _OPAQUE_CALLABLE in _refs(slots[key]) for key in keys):
            return None
        indices = sorted((key for key in keys if self.array_index(key) is not None), key=int)
        named = {key for key in keys if self.array_index(key) is None}
        order = state.own_orders.get(ref, () if not named else None)
        if order is None or set(order) != named:
            return None
        return (*indices, *order)

    def access(self, start, end):
        """A variable and balanced dot/bracket selectors, at real offsets."""
        code, text = self.scope.code, self.engine.text
        root = re.match(r'[A-Za-z_$][\w$]*', code[start:end])
        if root is None:
            return None
        selectors, cursor = self.selectors(start + root.end(), end)
        return root.group(), selectors, cursor

    def grouped_access(self, start, end):
        """Retain reference identity through grouping and following selectors."""
        code, openings, cursor = self.scope.code, [], start
        while code[cursor:cursor + 1] == '(' and self.engine.text[cursor:cursor + 1] == '(':
            closing = self.pairs.get(cursor)
            if closing is None or closing >= end:
                return None
            self.engine.budget.spend()
            openings.append(closing)
            cursor += 1
            while cursor < end and code[cursor].isspace():
                cursor += 1
        parsed = self.access(cursor, end)
        if parsed is None:
            return None
        root, selectors, cursor = parsed
        for closing in reversed(openings):
            while cursor < end and code[cursor].isspace():
                cursor += 1
            if cursor != closing:
                return None
            following, cursor = self.selectors(closing + 1, end)
            selectors.extend(following)
        return root, selectors, cursor

    def selectors(self, cursor, end, stop_at_call=False):
        code, text = self.scope.code, self.engine.text
        selectors = []
        while cursor < end:
            before = cursor
            while cursor < end and code[cursor].isspace():
                cursor += 1
            member = re.match(r'\?*\.\s*([A-Za-z_$][\w$]*)', code[cursor:end])
            if member:
                if stop_at_call and code[cursor + member.end():end].lstrip().startswith('('):
                    cursor = before
                    break
                selectors.append((member.group(1), None))
                cursor += member.end()
            elif code[cursor:cursor + 1] == '[' and self.pairs.get(cursor, end) < end:
                closing = self.pairs[cursor]
                raw = text[cursor + 1:closing].strip()
                key = self.property_key(raw) if raw.startswith(('"', "'")) or raw.isdecimal() else None
                selectors.append((key, (cursor + 1, closing) if key is None else None))
                cursor = closing + 1
            else:
                cursor = before
                break
        return selectors, cursor

    def property(self, fact, key, state):
        # Unknown objects retain the original conservative parameter/source
        # fact. Known allocations allow unrelated clean fields to stay clean.
        result = frozenset(fact)
        selected = []
        for ref in _refs(fact):
            slots = state.heap.get(ref, {})
            if _map_ref(ref) or ref == ('builtin', 'Map.prototype'):
                prototype = state.heap.get(('builtin', 'Map.prototype'), {})
                if any(marker in slots or marker in prototype for marker in _HEAP_CONTRACTS):
                    self.incomplete.add('Map property access requires ordinary member lookup')
                if key is None:
                    self.incomplete.add('Map member lookup requires a known property')
                elif key == 'constructor':
                    self.incomplete.add('Map constructor member lookup requires supported native identity')
                elif key not in slots and ref != ('builtin', 'Map.prototype') and key in prototype:
                    selected.append(prototype[key])
                    continue
                elif (key in {*_MAP_METHODS.values(), 'size'} and key not in slots
                      and not any(name in slots or name in prototype
                                  for name in (None, '__proto__', *_HEAP_CONTRACTS))):
                    if key == 'size' and _map_ref(ref):
                        selected.append(_Fact(non_array=True))
                    elif key != 'size':
                        native = ('builtin', 'Map.prototype.' + key)
                        state.heap.setdefault(native, {})
                        selected.append(_Fact(refs=(native,)))
                    else:
                        self.incomplete.add('Map.size requires a native Map receiver')
                    continue
            if ref == ('builtin', 'Object'):
                if key is None:
                    # Implicit native members are absent from slots. A
                    # dynamic read, including an extracted alias, cannot be
                    # treated as a known clean non-native function.
                    self.incomplete.add('Object dynamic member projection requires a known native callable')
                native = ('builtin', 'Object.' + key) if isinstance(key, str) else None
                if native in _OBJECT_CALLABLES and not any(name in slots for name in (
                        key, None, _ARRAY_WRITE_CONTRACT, _METHOD_LOOKUP_CONTRACT, '__proto__')):
                    state.heap.setdefault(native, {})
                    selected.append(_Fact(refs=(native,)))
                    continue
            if ref == ('builtin', 'Reflect') and key == 'set' and not any(
                    name in slots for name in ('set', None, '__proto__', *_HEAP_METADATA)):
                state.heap.setdefault(_REFLECT_SET, {})
                selected.append(_Fact(refs=(_REFLECT_SET,)))
                continue
            if key in {'at', 'fill'} and (ref in state.array_lengths or ref == ('builtin', 'Array.prototype')):
                prototype = state.heap.get(('builtin', 'Array.prototype'), {})
                if key == 'fill' and ('__proto__' in slots or any(
                        name in prototype for name in (None, _METHOD_LOOKUP_CONTRACT, '__proto__'))):
                    # Losing the native identity is uncertainty, not evidence
                    # of a clean callable. Borrowed and reflective calls need
                    # this limit even when no native dispatch remains. A
                    # write-only restriction still permits a proven empty fill.
                    self.incomplete.add('Array.fill property access requires ordinary member lookup')
                if not any(name in slots or name in prototype for name in (
                        key, None, _ARRAY_WRITE_CONTRACT, _METHOD_LOOKUP_CONTRACT, '__proto__')):
                    builtin_ref = _ARRAY_AT if key == 'at' else _ARRAY_FILL
                    state.heap.setdefault(builtin_ref, {})
                    selected.append(_Fact(refs=(builtin_ref,)))
                    continue
            if (ref == ('builtin', 'Array') and key == 'from'
                    and not any(name in slots for name in (
                        'from', None, _ARRAY_WRITE_CONTRACT, _METHOD_LOOKUP_CONTRACT, '__proto__'))):
                # Capture the original function, not a spelling that could be
                # rebound before an alias, helper or later argument calls it.
                state.heap.setdefault(_ARRAY_FROM, {})
                selected.append(_Fact(refs=(_ARRAY_FROM,)))
                continue
            if self.rule == 'js.taint.sql':
                if _sql_object_ref(ref) or _sql_name_ref(ref):
                    self.incomplete.add('Drizzle SQL object property access requires unsupported wrapper semantics')
                elif _sql_builtin_ref(ref) and key not in slots and None not in slots:
                    native = ('drizzle.' + key if ref == ('builtin', 'drizzle.sql') and key in _SQL_FACTORIES else
                              'drizzle.SQL.prototype' if ref == ('builtin', 'drizzle.SQL') and key == 'prototype' else None)
                    if native is not None:
                        target = ('builtin', native)
                        state.heap.setdefault(target, {})
                        result = _join(result, _Fact(refs=(target,)))
                        continue
            if key == 'length' and ref in state.array_lengths:
                continue  # array length is a count, not attacker-provided text
            index, length = self.array_index(key), state.array_lengths.get(ref)
            if index is not None and length is not None and index >= length:
                continue  # truncated elements and out-of-bounds reads are undefined
            if key is None:
                value = _alternatives(*(value for name, value in slots.items() if name not in _HEAP_METADATA))
                if any(_function_scope(child) is not None for child in _refs(value)):
                    # An unresolved key can select no property, even when
                    # every stored value names the same function. Preserve
                    # that possibility through extracted callable aliases.
                    value = _alternatives(value, _ABSENT)
            else:
                value = slots.get(key, slots.get(None, _ABSENT))
            if (_ARRAY_WRITE_CONTRACT in slots
                    and any(_function_scope(child) is not None for child in _refs(value))):
                value = _join(value, _Fact(refs=(_OPAQUE_CALLABLE,)))
            selected.append(value)
        return _join(result, _alternatives(*selected))

    def read_access(self, parsed, state, evaluate_keys=True):
        root, selectors, _end = parsed
        exported, consumed = None, 0
        local = self.engine.lexical_binding(self.scope, root)
        if root not in state.bindings and (local[0], root) not in self.engine.commonjs_locals:
            names = [root]
            for key, _expression in selectors:
                if key is None:
                    break
                names.append(key)
                candidate = self.engine.import_path(self.scope, names)
                if candidate is None:
                    break
                consumed += 1
                if candidate[2] != '@namespace':
                    exported = candidate
                    break
        if exported is not None:
            fact = self.engine.import_value(exported, state, self.rule)
            fact = frozenset() if fact is None else fact
            selectors = selectors[consumed:]
        else:
            fact = self.reference(root, state)
        path = root
        for key, expression in selectors:
            selected = frozenset()
            if expression is not None:
                # Computed keys have effects. Unknown/external maps also keep
                # conservative selector flow; their unseen stored values are
                # not evidence of safety. Known allocations use their slots.
                selected = (self.value(*expression, state) if evaluate_keys
                            else self.operand_snapshot(*expression, state))
            unknown = not _refs(fact) or bool(frozenset(fact))
            fact = self.property(fact, key, state)
            if unknown:
                fact = _join(fact, selected)
            path = path + '.' + key if path is not None and key is not None else None
            if unknown and path in state:
                fact = state[path]
        return fact

    def write_property(self, fact, key, value, state, *, initialize_export=False, optional=False):
        refs = _refs(fact)
        if self.rule == 'js.taint.sql' and any(
                _sql_object_ref(ref) or _sql_name_ref(ref) or _sql_builtin_ref(ref) for ref in refs):
            self.incomplete.add('Drizzle SQL object or provider property mutation requires unsupported wrapper semantics')
        strong = (len(refs) == 1 and key is not None and not frozenset(fact)
                  and not getattr(fact, 'scalar_alternative', False)
                  and not refs & state.weak_refs)
        for ref in refs:
            slots = state.heap.setdefault(ref, {})
            old = slots.get(key, slots.get(None, _ABSENT))
            if self.engine.has_object_projections:
                order = state.own_orders.get(ref)
                if key is None or optional or (getattr(old, 'absent', False) and not strong):
                    state.own_orders[ref] = None
                elif (order is not None and isinstance(key, str) and self.array_index(key) is None
                      and not (ref in state.array_lengths and key == 'length') and key not in order):
                    state.own_orders[ref] = (*order, key)
            present = _Fact(value, _refs(value))
            if key is None:
                # An unknown property may override every currently named key.
                # A later definite write can still replace that key precisely.
                for known in tuple(slots):
                    if known is not None and known not in _HEAP_METADATA:
                        prior = slots[known]
                        joined = _alternatives(prior, present)
                        slots[known] = _Fact(joined, _refs(joined), absent=getattr(prior, 'absent', False))
            joined = present if strong and not optional else _alternatives(old, present)
            slots[key] = _Fact(joined, _refs(joined), absent=(key is None or
                (not (strong and not optional) and getattr(old, 'absent', False))))
            owner = self.engine.commonjs_namespace_refs.get(ref)
            if owner is not None and not initialize_export:
                # A namespace export is a property of a shared ordinary
                # object, not an immutable ESM binding. Every spelling and
                # borrowed helper must observe writes through that identity.
                module = self.engine.module_roots[owner]
                names = [name for name in module.exports if key is None or name == key]
                for name in names:
                    exported = self.engine.export_key(module, name)
                    if exported is not None:
                        state.cells[exported] = self.property(_Fact(refs=(ref,)), name, state)
                        state.binding_kinds[exported] = None
                        state.written_cells.add(exported)
                        state.bindings[exported[2]] = None
            if ref in state.array_lengths:
                length = state.array_lengths[ref]
                if key is None or key == 'length':
                    state.array_lengths[ref] = None
                    if key is None:
                        # A computed property write can replace a method.
                        # Element spreads use the wildcard slot directly and
                        # must not be mistaken for prototype/method writes.
                        for method in ('push', 'unshift', 'pop', 'shift', 'reverse', 'join', 'fill',
                                       'splice', 'copyWithin', 'slice', 'concat', 'sort', 'toSorted', 'toReversed',
                                       'toSpliced', 'with', 'at', 'entries', 'flat', 'map', 'flatMap', 'forEach',
                                       'reduce', 'reduceRight', 'some', 'every', 'filter',
                                       'find', 'findIndex', 'findLast', 'findLastIndex'):
                            slots[method] = _alternatives(slots.get(method, _ABSENT), present)
                elif self.array_index(key) is not None and length is not None:
                    state.array_lengths[ref] = max(length, int(key) + 1)

    def binding_reference(self, start, end, state):
        """Evaluate an assignment target before reading its selected value."""
        text, code = self.engine.text, self.scope.code
        _, end = next(_chunks(code, start, end, '='))
        _, end = next(_chunks(code, start, end, ':'))
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        while code[start:start + 1] == '(' and self.pairs.get(start) == end - 1:
            start, end = start + 1, end - 1
            while start < end and text[start].isspace():
                start += 1
            while end > start and text[end - 1].isspace():
                end -= 1
        target = self.access(start, end)
        if target is not None and target[2] == end and not target[1]:
            return None
        if target is not None and target[2] == end and target[1]:
            receiver = self.read_access((target[0], target[1][:-1], target[2]), state)
            key, computed = target[1][-1]
        else:
            # The receiver can itself be a call or a parenthesized expression.
            # Retain its evaluated identity before a computed key/default can
            # mutate or rebind it; GetValue of the selected source follows.
            member = re.search(r'\.\s*([A-Za-z_$][\w$]*)\s*$', code[start:end])
            opening = self.pairs.get(end - 1) if code[end - 1:end] == ']' else None
            if opening is not None and opening <= start:
                opening = None
            if member is not None:
                receiver = self.value(start, start + member.start(), state)
                key, computed = member.group(1), None
            elif opening is not None:
                receiver = self.value(start, opening, state)
                raw = text[opening + 1:end - 1].strip()
                key = self.property_key(raw) if raw.startswith(('"', "'")) or raw.isdecimal() else None
                computed = (opening + 1, end - 1) if key is None else None
            else:
                return None
        if computed is not None:
            self.value(*computed, state)
        return start, end, receiver, key

    def binding_input(self, start, end, state):
        """Recognize definite entry values without guessing scalar types.

        `void` consumes one unary expression. A following binary/comma
        operator belongs to a larger value and must not activate a default.
        """
        code = self.engine.code

        def skip(position):
            while position < end and code[position].isspace():
                position += 1
            return position

        start = skip(start)
        while end > start and code[end - 1].isspace():
            end -= 1
        while code[start:start + 1] == '(' and self.pairs.get(start) == end - 1:
            if self.engine.text[start:start + 1] == '`':
                # Template delimiters also become parentheses in the lexical
                # code view. Keep their string identity after outer parens;
                # their interpolation's null/void value is not the input.
                return 'present'
            start, end = skip(start + 1), end - 1
            while end > start and code[end - 1].isspace():
                end -= 1
        raw = code[start:end]
        if raw == 'null':
            return 'null'
        if re.fullmatch(r'[A-Za-z_$][\w$]*', raw) and raw not in {'true', 'false', 'null'}:
            scope, position = self.binding_context(raw, start)
            lexical = self.engine.lexical_binding(scope, raw, position)
            shadowed = any(name == raw and left == lexical[1]
                           for left, _right, name in self.engine.binding_regions[lexical[0]])
            if raw == 'undefined' and not shadowed:
                return 'undefined'
            return state.binding_kinds.get(self.engine.binding(scope, raw, position))
        if re.fullmatch(r'(?:true|false|(?:0[xX][\da-fA-F]+|0[bB][01]+|0[oO][0-7]+'
                        r'|[0-9][\d_]*(?:\.[\d_]*)?(?:[eE][+-]?[\d_]+)?)n?)', raw):
            return 'present' if self.engine.text[start:start + 1] in {'"', "'"} else 'noniterable'
        head = re.match(r'void\b', raw)
        if head is None:
            return None
        cursor = skip(start + head.end())
        while cursor < end:
            self.engine.budget.spend()
            prefix = re.match(r'(?:void|typeof|delete|await|new)\b|\+\+|--|[!~+-]', code[cursor:end])
            if prefix is None:
                break
            cursor = skip(cursor + prefix.end())
        function = next((child for child in self.scope.children if child.start == cursor and child.end <= end), None)
        if function is not None:
            cursor = function.end
        elif code[cursor:cursor + 1] in {'(', '[', '{'} and cursor in self.pairs:
            cursor = self.pairs[cursor] + 1
        else:
            primary = re.match(r'[A-Za-z_$][\w$]*|(?:0[xX][\da-fA-F]+|0[bB][01]+|0[oO][0-7]+'
                               r'|[0-9][\d_]*(?:\.[\d_]*)?(?:[eE][+-]?[\d_]+)?)n?', code[cursor:end])
            if primary is None:
                return None
            cursor += primary.end()
        while (cursor := skip(cursor)) < end:
            self.engine.budget.spend()
            member = re.match(r'(?:\?\.)?\.\s*[A-Za-z_$][\w$]*|\?\.\s*[A-Za-z_$][\w$]*', code[cursor:end])
            if member:
                cursor += member.end()
            elif code[cursor:cursor + 2] == '?.' and code[skip(cursor + 2):skip(cursor + 2) + 1] in {'(', '['}:
                opening = skip(cursor + 2)
                cursor = self.pairs.get(opening, end) + 1
            elif code[cursor:cursor + 1] in {'(', '['} and cursor in self.pairs:
                cursor = self.pairs[cursor] + 1
            elif code[cursor:cursor + 2] in {'++', '--'}:
                cursor += 2
            else:
                break
        return 'undefined' if skip(cursor) == end else None

    def call_property_reference(self, start, end, state):
        """Recognize a call-result lvalue before executing its receiver once.

        The ordinary access parser stops at calls. Reuse the destructuring
        reference evaluator, but do not mistake an assignment nested in a
        conditional or binary expression for the complete expression's target.
        """
        code = self.scope.code
        if '=' not in code[start:end]:
            return None
        _, equals = next(_chunks(code, start, end, '='))
        if equals == end or code[equals + 1:equals + 2] in {'=', '>'}:
            return None
        operator = re.search(r'(?:\+=|\|\|=|&&=|\?\?=|=)$', code[start:equals + 1])
        if operator is None:
            return None
        left_end = start + operator.start()
        if '(' not in code[start:left_end]:
            return None
        cursor = start
        while cursor < left_end:
            if code[cursor] in '([{' and cursor in self.pairs:
                cursor = self.pairs[cursor] + 1
            elif code[cursor].isalnum() or code[cursor] in '_$. \t\r\n':
                cursor += 1
            else:
                return None
        reference = self.binding_reference(start, left_end, state)
        return (left_end, reference) if reference is not None else None

    def condition_truth(self, start, end, state):
        """Prove only literal booleans and strict undefined comparisons.

        Conditions have already run for effects. Use lexical value kinds,
        never a variable's spelling or lack of taint, to select a branch.
        Object/scalar joins and ordinary clean scalars remain unknown.
        """
        code = self.scope.code
        while start < end and code[start].isspace():
            start += 1
        while end > start and code[end - 1].isspace():
            end -= 1
        while code[start:start + 1] == '(' and self.pairs.get(start) == end - 1:
            if self.engine.text[start:start + 1] == '`':
                return None
            start, end = start + 1, end - 1
            while start < end and code[start].isspace():
                start += 1
            while end > start and code[end - 1].isspace():
                end -= 1
        raw = code[start:end]
        if raw in {'true', 'false'}:
            return raw == 'true'
        match = re.fullmatch(r'([A-Za-z_$][\w$]*)\s*(===|!==)\s*([A-Za-z_$][\w$]*)', raw)
        if match is None:
            return None
        kinds = [self.binding_input(start + match.start(index), start + match.end(index), state)
                 for index in (1, 3)]
        if 'undefined' not in kinds or any(kind not in {'undefined', 'null', 'noniterable'} for kind in kinds):
            return None
        equal = kinds[0] == kinds[1]
        return equal if match.group(2) == '===' else not equal

    def binding_entry_failure(self, fact, state, array, missing=False, input_kind=None):
        """Snapshot possible pattern-entry failures before binding effects."""
        unusable = (missing or input_kind in {'null', 'undefined'}
                    or (array and input_kind == 'noniterable'))
        unknown_scalar = (input_kind not in {'present', 'noniterable'}
                          and (not _refs(fact) or frozenset(fact)))
        unknown_iterator = array and any(ref not in state.array_lengths for ref in _refs(fact))
        if array and any(_map_ref(ref) for ref in _refs(fact)):
            self.incomplete.add('Map destructuring requires supported iterator semantics')
        if unusable or unknown_scalar or unknown_iterator:
            self.throws.append((frozenset(), state.copy()))
        return unusable

    # binds one destructuring pattern over a span with its fact, state and position; the keywords carry nested-pattern context; a parameter record is bead ultimate_bug_scanner-8tqg — ubs:ignore[py.functions.high-param-count]
    def bind_pattern(self, start, end, fact, state, position, missing=False, binding=None,
                     reference=None, input_kind=None, entry_checked=False):
        """Bind a pattern, preserving field identity and initializer order.

        Scalar facts do not distinguish undefined from another clean scalar,
        so an uncertain default joins both stores; it cannot prove cleanup.
        A definitely absent own slot executes its initializer, while a known
        object value cannot be undefined. Getters and custom iterators remain
        outside this lexical heap model.
        """
        text, code = self.engine.text, self.scope.code
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        if start == end:
            return
        if reference is None:
            reference = self.binding_reference(start, end, state)
        _, equals = next(_chunks(code, start, end, '='))
        if equals < end:
            if missing:
                fact = self.value(equals + 1, end, state)
                input_kind = self.binding_input(equals + 1, end, state)
                missing = input_kind == 'undefined'
                if missing:
                    fact = frozenset()
            elif input_kind is None and (not _refs(fact) or frozenset(fact)):
                # The bypass can be null, while the default has its own
                # result and effects. Check each entry store before joining:
                # the null branch never executes the default initializer.
                nested = code[start:start + 1] in {'{', '['}
                if nested:
                    self.binding_entry_failure(fact, state, code[start] == '[')
                fallback, branch = self.branch_value(equals + 1, end, state.copy())
                fallback_kind = (self.binding_input(equals + 1, end, branch)
                                 if branch is not None else None)
                if fallback_kind == 'undefined':
                    fallback = frozenset()
                if nested and branch is not None:
                    self.binding_entry_failure(fallback, branch, code[start] == '[',
                                               input_kind=fallback_kind)
                entry_checked |= nested
                self.replace_state(state, _join_states(state, branch))
                fact = _join(fact, fallback)
                input_kind = None
            end = equals
            while end > start and text[end - 1].isspace():
                end -= 1
        # A TypeScript annotation describes the value, not another pattern.
        # Inspect only the binding, after separating its initializer; a
        # ternary default's colon is part of its executable expression.
        _, annotation = next(_chunks(code, start, end, ':'))
        if annotation < end:
            end = annotation
            while end > start and text[end - 1].isspace():
                end -= 1
        if code[start:start + 1] in {'{', '['} and self.pairs.get(start) == end - 1:
            # RequireObjectCoercible/GetIterator happens before any selected
            # property's target, default or body. Unknown scalar facts retain
            # that exceptional path; a proven nullish input cannot continue.
            array, excluded = code[start] == '[', set()
            if (not entry_checked and
                    self.binding_entry_failure(fact, state, array, missing, input_kind)):
                raise _NoNormalCompletion
            for index, (left, right) in enumerate(_chunks(code, start + 1, end - 1)):
                while left < right and text[left].isspace():
                    left += 1
                if left == right:
                    continue
                if code[left:left + 3] == '...':
                    target_reference = self.binding_reference(left + 3, right, state)
                    ref, slots = (self.scope, left, 'binding-rest'), {}
                    for parent in _refs(fact):
                        for key, value in state.heap.get(parent, {}).items():
                            if key in _HEAP_METADATA:
                                continue
                            if array:
                                numeric = self.array_index(key)
                                if key is not None and (numeric is None or numeric < index):
                                    continue
                                key = str(numeric - index) if numeric is not None else None
                            elif key in excluded:
                                continue
                            slots[key] = _join(slots.get(key, frozenset()), value)
                    if self.engine.has_object_projections:
                        orders = [self.own_property_keys(parent, state) for parent in _refs(fact)]
                        order = (tuple(key for key in orders[0] if self.array_index(key) is None
                                       and key not in excluded) if not array and orders
                                 and orders[0] is not None and not frozenset(fact)
                                 and not getattr(fact, 'scalar_alternative', False)
                                 and all(order == orders[0] for order in orders) else () if array else None)
                        if ref in state.heap and state.own_orders.get(ref) != order:
                            order = None
                        state.own_orders[ref] = order
                    if ref in state.heap:
                        previous = state.heap[ref]
                        slots = {key: _join(previous.get(key, frozenset()), slots.get(key, frozenset()))
                                 for key in previous.keys() | slots.keys()}
                        state.weak_refs.add(ref)
                    state.heap[ref] = slots
                    if array:
                        lengths = [state.array_lengths.get(parent) for parent in _refs(fact)]
                        state.array_lengths[ref] = (max(0, lengths[0] - index) if lengths and
                            lengths[0] is not None and all(length == lengths[0] for length in lengths) else None)
                    rest = _Fact(frozenset(fact), refs=(ref,))
                    self.bind_pattern(left + 3, right, rest, state, position,
                                      binding=binding, reference=target_reference)
                    continue
                selected = frozenset()
                if array:
                    key, begin = str(index), left
                else:
                    _, default = next(_chunks(code, left, right, '='))
                    _, colon = next(_chunks(code, left, default, ':'))
                    raw_key = text[left:colon].strip()
                    key = self.property_key(raw_key)
                    if code[left:left + 1] == '[' and left in self.pairs:
                        close = self.pairs[left]
                        literal = text[left + 1:close].strip()
                        key = self.property_key(literal) if literal.startswith(('"', "'")) or literal.isdecimal() else None
                        if key is None:
                            selected = self.value(left + 1, close, state)
                    begin = colon + 1 if colon < default else left
                    if key is not None:
                        excluded.add(key)
                # Get the target reference before GetV/IteratorStep and its
                # default. A computed target can mutate the source or throw;
                # retain its receiver so later effects cannot rebind it.
                target_reference = self.binding_reference(begin, right, state)
                value = self.property(fact, key, state)
                if not _refs(fact) or frozenset(fact):
                    value = _join(value, selected)
                # Builtin properties can have a proven native value without
                # an own slot in the modeled heap (for example Array.from).
                absent = (bool(_refs(fact)) and not frozenset(fact) and not _refs(value) and key is not None
                          and all(key not in state.heap.get(parent, {}) and None not in state.heap.get(parent, {})
                                  for parent in _refs(fact)))
                self.bind_pattern(begin, right, value, state, position, absent, binding, target_reference)
            return
        if reference is not None:
            start, end, receiver, key = reference
            name = re.sub(r'\s+', '', text[start:end])
            sink = PROPERTY_WRITE_SINKS.get(key)
            if sink is not None and sink[0] == self.rule:
                candidates = list(BINDING_WRITE_TARGET.finditer(text, start, end))
                location = candidates[-1].start() if candidates else start
                self.effect(location, sink[1], fact, state)
            if _refs(receiver):
                self.write_property(receiver, key, _step(fact, name), state)
            else:
                self.assign(name, fact, state, position)
            return
        for name in _binding_names(text[start:end]):
            state.owners[name] = self.engine.binding(self.scope, name, position)
            self.assign(name, fact, state, position, binding,
                        'undefined' if missing else input_kind)

    def allocate(self, start, end, state):
        text, code = self.engine.text, self.scope.code
        ref = (self.scope, start)
        slots = {}
        array = code[start] == '['
        unknown_offset = False
        known_order = True
        length = 0
        for left, right in _chunks(code, start + 1, end - 1):
            raw = text[left:right].strip()
            if not raw:
                if array and right < end - 1:
                    length += 1  # an interior hole contributes to array length
                continue
            length += 1
            method = next((child for child in self.scope.children
                           if child.method and left <= child.start and child.end <= right
                           and not text[child.end:right].strip()), None) if not array else None
            if method is not None:
                spelling = text[left:method.body_start]
                named = re.match(r'\s*(?:(get|set|async)\s+)?([A-Za-z_$][\w$]*)\s*\(', spelling)
                if named is not None:
                    key = named.group(2)
                    slots[key] = (self.function_value(method, state) if named.group(1) not in {'get', 'set'}
                                  else _Fact(refs=(_OPAQUE_CALLABLE,)))
                    continue
            if raw.startswith('...'):
                begin = left + text[left:right].index('...') + 3
                spread = self.value(begin, right, state)
                if array:
                    refs = _refs(spread)
                    if any(_map_ref(ref) for ref in refs):
                        self.incomplete.add('Map array spread requires supported iterator semantics')
                    lengths = [state.array_lengths.get(parent) for parent in refs]
                    if (not unknown_offset and refs and not frozenset(spread)
                            and lengths[0] is not None
                            and all(size == lengths[0] for size in lengths)):
                        # Spread copies element values, including borrowed
                        # object identities, into new outer array slots.
                        self.engine.budget.spend(lengths[0])
                        offset = length - 1
                        for position in range(lengths[0]):
                            slots[str(offset + position)] = self.property(spread, str(position), state)
                        length += lengths[0] - 1
                    else:
                        unknown_offset = True
                        # Even an unknown-length array yields its elements,
                        # not a materialized scalar that loses their aliases.
                        values = (self.property(spread, None, state)
                                  if refs and all(parent in state.array_lengths for parent in refs)
                                  else self.materialize(spread, state))
                        slots[None] = _join(slots.get(None, frozenset()), values)
                else:
                    refs = _refs(spread)
                    objects = [state.heap.get(parent, {}) for parent in refs]
                    wildcard = _join(frozenset(spread), *(obj.get(None, frozenset()) for obj in objects))
                    if wildcard:
                        for key, old in tuple(slots.items()):
                            merged = _alternatives(old, wildcard)
                            slots[key] = _Fact(merged, _refs(merged), absent=getattr(old, 'absent', False))
                        slots[None] = _Fact(_join(slots.get(None, frozenset()), wildcard),
                                            _refs(_join(slots.get(None, frozenset()), wildcard)), absent=True)
                    keys = set().union(*(obj.keys() for obj in objects)) - {None} - _HEAP_METADATA
                    if self.engine.has_object_projections:
                        orders = [self.own_property_keys(parent, state) for parent in refs]
                        if (orders and orders[0] is not None and not frozenset(spread)
                                and not getattr(spread, 'scalar_alternative', False)
                                and all(order == orders[0] for order in orders)):
                            keys = orders[0]
                        else:
                            known_order = False
                    for key in keys:
                        incoming = self.property(spread, key, state)
                        definite = not frozenset(spread) and all(
                            key in obj and not getattr(obj[key], 'absent', False) for obj in objects)
                        old = slots.get(key, slots.get(None, _ABSENT))
                        merged = incoming if definite else _alternatives(old, incoming)
                        slots[key] = _Fact(merged, _refs(merged),
                                           absent=not definite and getattr(old, 'absent', False))
                continue
            if array:
                key, begin = (None if unknown_offset else str(length - 1)), left
            else:
                _, colon = next(_chunks(code, left, right, ':'))
                key = self.property_key(text[left:colon])
                if text[left:colon].strip().startswith('['):
                    opening = left + text[left:colon].index('[')
                    closing = self.pairs.get(opening)
                    if closing is not None:
                        raw_key = text[opening + 1:closing].strip()
                        key = self.property_key(raw_key) if raw_key.startswith(('"', "'")) or raw_key.isdecimal() else None
                        if key is None:
                            self.value(opening + 1, closing, state)
                begin = colon + 1 if colon < right else left
            value = self.value(begin, right, state)
            if key is None and not array:
                for known, old in tuple(slots.items()):
                    merged = _alternatives(old, value)
                    slots[known] = _Fact(merged, _refs(merged), absent=getattr(old, 'absent', False))
            merged = _join(slots.get(key, frozenset()), value) if key is None else value
            slots[key] = _Fact(merged, _refs(merged), absent=key is None)
        # Repeated visits to a loop allocation site summarize all its objects;
        # do not discard earlier aliases when the site is evaluated again.
        previous = state.heap.get(ref)
        if self.engine.has_object_projections:
            order = (tuple(key for key in slots if isinstance(key, str) and self.array_index(key) is None)
                     if known_order and None not in slots else None)
            if previous is not None and state.own_orders.get(ref) != order:
                order = None
            state.own_orders[ref] = order
        if previous is not None:
            state.weak_refs.add(ref)
            slots = {key: _alternatives(previous.get(key, _ABSENT), slots.get(key, _ABSENT))
                     for key in previous.keys() | slots.keys()}
        state.heap[ref] = slots
        if array:
            state.array_lengths[ref] = None if unknown_offset or previous is not None else length
        return _Fact(refs=(ref,))

    def sql_reachable(self, fact, state):
        """Find genuine SQL identities through borrowed arrays and objects."""
        if self.rule != 'js.taint.sql':
            return False
        pending, seen = list(_refs(fact)), set()
        while pending:
            ref = pending.pop()
            if ref in seen:
                continue
            seen.add(ref)
            self.engine.budget.spend()
            if _sql_object_ref(ref) or _sql_name_ref(ref) or _sql_builtin_ref(ref):
                return True
            for value in state.heap.get(ref, {}).values():
                pending.extend(_refs(value) - seen)
        return False

    def invalidate_sql_arrays(self, fact, state):
        """Retain uncertainty on arrays that unknown code can mutate later.

        An empty array can become a borrowed SQL chunk list after it escapes.
        Record the uncertainty on that identity, rather than marking an old
        join copy incomplete when only its former source array changes.
        """
        if self.rule != 'js.taint.sql' or not self.engine.drizzle_imports:
            return
        pending, seen = list(_refs(fact)), set()
        while pending:
            ref = pending.pop()
            if ref in seen:
                continue
            seen.add(ref)
            slots = state.heap.get(ref, {})
            self.engine.budget.spend(1 + len(slots))
            for value in slots.values():
                pending.extend(_refs(value) - seen)
            if ref in state.array_lengths:
                self.write_property(_Fact(refs=(ref,)), None, frozenset(), state)

    def sql_object(self, location, chunks, state, *, borrowed=None):
        """Allocate SQL and its chunk list with the ordinary finite heap rules."""
        ref, array = (self.scope, location, 'drizzle-sql'), (self.scope, location, 'drizzle-chunks')
        if borrowed is None:
            slots = {str(index): value for index, value in enumerate(chunks)}
            previous = state.heap.get(array)
            if previous is not None:
                state.weak_refs.update((ref, array))
                slots = {key: _join(previous.get(key, _ABSENT), slots.get(key, _ABSENT))
                         for key in previous.keys() | slots.keys()}
            state.heap[array] = slots
            state.array_lengths[array] = len(chunks) if previous is None else None
            borrowed = _Fact(refs=(array,))
        previous = state.heap.get(ref, {}).get('queryChunks')
        if previous is not None:
            state.weak_refs.add(ref)
            borrowed = _join(previous, borrowed)
        state.heap.setdefault(ref, {})['queryChunks'] = borrowed
        state.heap.setdefault(('builtin', 'drizzle.SQL.prototype'), {})
        return _Fact(refs=(ref,))

    def sql_array_input(self, fact, state, protocol):
        """Prove the standard array operation without invoking arbitrary code."""
        refs = _refs(fact)
        known = bool(refs) and not frozenset(fact) and not getattr(fact, 'absent', False)
        known = known and all(ref in state.array_lengths for ref in refs)
        if not known:
            self.incomplete.add('Drizzle SQL composition requires a known chunk array')
            return False
        if not self.sql_array_protocol(fact, state, protocol):
            self.incomplete.add('Drizzle SQL composition uses an unsupported array protocol')
        if any(state.array_lengths[ref] is None for ref in refs):
            self.incomplete.add('Drizzle SQL chunk array has an unknown extent')
        return True

    @staticmethod
    def sql_array_protocol(fact, state, protocol):
        prototype = state.heap.get(('builtin', 'Array.prototype'), {})
        return (protocol not in prototype and None not in prototype
                and all(protocol not in state.heap.get(ref, {}) for ref in _refs(fact)))

    def sql_composition(self, method, values, uncertain, state, location):
        """Copy join's outer entries; retain fromList's original mutable list."""
        first = _join(*values) if uncertain == 0 else values[0] if values else _ABSENT
        known = self.sql_array_input(first, state, 'entries' if method == 'join' else None)
        if uncertain == 0 or (method == 'join' and uncertain == 1):
            self.incomplete.add('Drizzle SQL composition has uncertain argument positions')
        if method == 'fromList':
            return self.sql_object(location, [], state,
                                   borrowed=first if known else _sql_transfer(first, 'opaque'))
        if not self.sql_array_protocol(frozenset(), state, 'push'):
            self.incomplete.add('Drizzle SQL join uses an unsupported chunk push protocol')

        separator = (_join(*values[uncertain:]) if uncertain is not None and uncertain < 2 else
                     values[1] if len(values) > 1 else frozenset())
        refs = _refs(first)
        lengths = [state.array_lengths.get(ref) for ref in refs]
        if known and all(length is not None for length in lengths):
            size = max(lengths)
            self.engine.budget.spend(size)
            chunks = []
            for index in range(size):
                if index:
                    chunks.append(separator)
                chunks.append(self.property(first, str(index), state))
        else:
            # Unknown extent still retains every established raw chunk. The
            # original outer array must not remain reachable from join's copy.
            chunks = [_sql_transfer(frozenset(first), 'opaque')]
            for ref in refs:
                if ref in state.array_lengths:
                    chunks.extend(value for key, value in state.heap.get(ref, {}).items()
                                  if key is None or self.array_index(key) is not None)
                else:
                    chunks.append(_sql_transfer(self.materialize(_Fact(refs=(ref,)), state), 'opaque'))
            chunks.append(separator)
        return self.sql_object(location, chunks, state)

    def sql_literal_argument(self, arguments, values, uncertain):
        first = _join(*values) if uncertain == 0 else values[0] if values else _ABSENT
        literal = (self.engine.text[slice(*arguments[0])].strip() if arguments else '')
        proven = (uncertain != 0 and not first and re.fullmatch(
            r''''(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*"|`(?:\\[\s\S]|[^`$\\])*`''', literal))
        return bool(proven)

    def sql_identifier(self, arguments, values, uncertain, state, location):
        first = _join(*values) if uncertain == 0 else values[0] if values else _ABSENT
        if not self.sql_literal_argument(arguments, values, uncertain):
            self.incomplete.add('Drizzle SQL identifier escaping requires a proven literal string')
        ref = (self.scope, location, 'drizzle-name')
        previous = state.heap.get(ref)
        value = _sql_transfer(first, 'opaque')
        if previous is not None:
            state.weak_refs.add(ref)
            value = _join(previous.get('value', _ABSENT), value)
        state.heap[ref] = {'value': value}
        return _Fact(refs=(ref,))

    def sql_chunk_arrays(self, fact, state):
        refs = _refs(fact)
        if not refs or frozenset(fact) or not all(_sql_object_ref(ref) for ref in refs):
            return None
        arrays = _join(*(state.heap.get(ref, {}).get('queryChunks', frozenset()) for ref in refs))
        if (not _refs(arrays) or frozenset(arrays)
                or not all(ref in state.array_lengths for ref in _refs(arrays))):
            return None
        return arrays

    def sql_method(self, receiver, method, state):
        refs = _refs(receiver)
        prototype = state.heap.get(('builtin', 'drizzle.SQL.prototype'), {})
        if (method == 'append' and refs and not frozenset(receiver)
                and all(_sql_object_ref(ref) and method not in state.heap.get(ref, {})
                        and None not in state.heap.get(ref, {}) for ref in refs)
                and method not in prototype and None not in prototype):
            return 'sql-append', receiver, method
        return 'sql-unknown', receiver, method

    def mark_array_write_contracts(self, fact, state, *, recursive=False, objects=False):
        """Keep opaque descriptors/escapes on object identity, not user keys."""
        pending, seen = list(_refs(fact)), set()
        callable_value = False
        prototypes = {('builtin', 'Array.prototype'), ('builtin', 'Object.prototype')}
        while pending:
            ref = pending.pop()
            if ref in seen:
                continue
            seen.add(ref)
            callable_value = callable_value or _function_scope(ref) is not None or ref == _OPAQUE_CALLABLE
            slots = state.heap.get(ref, {})
            self.engine.budget.spend(1 + len(slots))
            if recursive:
                for value in slots.values():
                    pending.extend(_refs(value) - seen)
            if ref in state.array_lengths or ref in prototypes or (objects and ref in state.heap):
                state.heap.setdefault(ref, {})[_ARRAY_WRITE_CONTRACT] = frozenset()
        return callable_value

    def ordinary_heap_object(self, fact, state):
        """Recognize literal/rest/CommonJS allocations, excluding opaque returns."""
        refs = _refs(fact)
        self.engine.budget.spend(1 + len(refs))
        return bool(refs) and not frozenset(fact) and all(
            ref in state.heap and isinstance(ref[0], _Scope)
            and (len(ref) == 2 or isinstance(ref[2], frozenset)
                 or ref[2] in {'binding-rest', 'arguments-rest', 'commonjs', 'array-splice', 'array-copy',
                              'array-flat', 'array-concat'})
            for ref in refs)

    def plain_data_descriptor_call(self, method, arguments, prepared, state):
        """Prove fresh literal data descriptors before native protocol reads."""
        actual, uncertain, _missing, kinds = prepared
        required = 2 if method == 'defineProperties' else 3
        text, code = self.engine.text, self.scope.code
        if (uncertain is not None or len(actual) != required or len(arguments) != required
                or any(text[left:right].lstrip().startswith('...') for left, right in arguments)
                or state.heap.get(('builtin', 'Object.prototype'))):
            return False
        target = actual[0][0]
        ordinary = self.ordinary_heap_object(target, state)
        if (not ordinary and not _refs(target) and not frozenset(target)
                and text[slice(*arguments[0])].strip() == 'exports' and 'exports' not in state):
            # The initial CommonJS wrapper binding is an ordinary object even
            # before a named export has caused namespace allocation. A shadow
            # or reassignment cannot borrow this host-identity proof.
            scope, position = self.binding_context('exports', arguments[0][0])
            key = self.engine.lexical_binding(scope, 'exports', position)
            ordinary = (key[0].parent is None and self.engine.module_kind(key[0]) == 'commonjs'
                        and key not in state.written_cells and not any(
                            name == 'exports' and begin == key[1]
                            for begin, _end, name in self.engine.binding_regions[key[0]]))
        if not ordinary:
            return False
        targets = _refs(target)
        array_target = any(ref in state.array_lengths for ref in targets)

        def bounds(left, right):
            while left < right and text[left].isspace():
                left += 1
            while right > left and text[right - 1].isspace():
                right -= 1
            while (code[left:left + 1] == '(' and text[left:left + 1] == '('
                   and self.pairs.get(left) == right - 1):
                self.engine.budget.spend()
                left, right = left + 1, right - 1
                while left < right and text[left].isspace():
                    left += 1
                while right > left and text[right - 1].isspace():
                    right -= 1
            return left, right

        def literal(left, right, mapping=False):
            left, right = bounds(left, right)
            if code[left:left + 1] != '{' or self.pairs.get(left) != right - 1:
                return False
            for begin, finish in _chunks(code, left + 1, right - 1):
                self.engine.budget.spend()
                if not code[begin:finish].strip():
                    # Scope masks also blank method bodies and their names.
                    # A descriptor's get()/set() method is executable even
                    # though its masked slice resembles an empty member.
                    if any(begin <= child.start < finish for child in self.scope.children):
                        return False
                    continue
                _, colon = next(_chunks(code, begin, finish, ':'))
                key = self.property_key(text[begin:colon])
                if (colon == finish or key is None or key == '__proto__'
                        or (not mapping and key in {'get', 'set'})
                        or (mapping and array_target and key == 'length')):
                    return False
                if mapping and not literal(colon + 1, finish):
                    return False
            return True

        if method == 'defineProperties':
            return literal(*arguments[1], mapping=True)
        key_start, key_end = bounds(*arguments[1])
        raw = text[key_start:key_end]
        primitive_key = (kinds.get(1) in {'undefined', 'null', 'noniterable'}
                         or re.fullmatch(r"'(?:\\[\s\S]|[^'\\])*'", raw) is not None
                         or re.fullmatch(r'"(?:\\[\s\S]|[^"\\])*"', raw) is not None)
        # Array length descriptors perform another observable numeric conversion.
        if array_target and self.property_key(raw) in {None, 'length'}:
            return False
        return primitive_key and literal(*arguments[2])

    def object_assign_target_contract(self, target, state):
        """Prove target writes independently of readonly source objects."""
        refs = _refs(target)
        for ref in refs:
            slots = state.heap.get(ref, {})
            self.engine.budget.spend(1 + len(slots))
            if (any(key in slots for key in (_ARRAY_WRITE_CONTRACT, '__proto__'))
                    or any(_OPAQUE_CALLABLE in _refs(value) for value in slots.values())):
                return False
        prototypes = [('builtin', 'Object.prototype')]
        if any(ref in state.array_lengths for ref in refs):
            prototypes.append(('builtin', 'Array.prototype'))
        return not any(any(key in state.heap.get(ref, {})
                           for key in (_ARRAY_WRITE_CONTRACT, '__proto__', None))
                       for ref in prototypes)

    def reflective_set(self, prepared, state, location, *, certain=True):
        """Apply native [[Set]] to a proven ordinary receiver, returning a Boolean.

        The target chooses the property descriptor; an explicit fourth operand
        chooses the object that receives the data write. Accessors, proxies and
        coercion protocols remain incomplete instead of certifying an overwrite.
        """
        actual, uncertain, _missing, kinds = prepared
        values = [value for value, _absent in actual]
        boolean = _Fact(non_array=True)
        if ((uncertain is None and not values)
                or kinds.get(0) in {'null', 'undefined', 'noniterable'}
                or location is not None and re.match(r'new\s+', self.engine.text[location:])):
            self.throws.append((frozenset(), state.copy()))
            if certain:
                raise _NoNormalCompletion
            return boolean
        if uncertain is not None:
            self.incomplete.add('Reflect.set requires known argument positions')
            self.mark_array_write_contracts(_join(*values), state, recursive=True, objects=True)
            self.throws.append((frozenset(), state.copy()))
            return boolean
        target = values[0]
        if getattr(target, 'non_array', False) and not _refs(target):
            # Reflect.set rejects primitives, unlike Object.assign's boxing.
            self.throws.append((frozenset(), state.copy()))
            if certain:
                raise _NoNormalCompletion
            return boolean
        key_fact = values[1] if len(values) > 1 else _Fact(non_array=True, key_value='undefined')
        key = getattr(key_fact, 'key_value', None)
        value = values[2] if len(values) > 2 else _ABSENT
        receiver = values[3] if len(values) > 3 else target

        def ordinary(fact):
            return (self.ordinary_heap_object(fact, state)
                    and not getattr(fact, 'absent', False)
                    and not getattr(fact, 'scalar_alternative', False)
                    and self.object_assign_target_contract(fact, state)
                    and all(not any(marker in state.heap[ref] for marker in (
                        None, '__proto__', *_HEAP_METADATA)) for ref in _refs(fact)))

        target_plain = ordinary(target)
        key_plain = (key is not None and not frozenset(key_fact) and not _refs(key_fact)
                     and not getattr(key_fact, 'absent', False) and key != '__proto__')
        # Without a setter on the target/prototype, a primitive receiver merely
        # returns false. The already-evaluated value operand has no write effect.
        if target_plain and key_plain and len(values) > 3 and (
                kinds.get(3) in {'null', 'undefined', 'noniterable'}
                or getattr(receiver, 'non_array', False) and not _refs(receiver)):
            return boolean
        receiver_plain = ordinary(receiver)
        length_write = key == 'length' and any(ref in state.array_lengths for ref in _refs(receiver))
        proven = certain and target_plain and receiver_plain and key_plain and not length_write
        if not proven:
            self.incomplete.add('Reflect.set requires ordinary writable data properties and a primitive property key')
            self.throws.append((frozenset(), state.copy()))
        # An uncertain key or descriptor can leave the old slot untouched. Use
        # the common weak-write path so aliases, summaries and sibling fields
        # retain their existing evidence; only a proven exact write can kill it.
        self.write_property(receiver, key, value, state, optional=not proven)
        if not proven:
            self.mark_array_write_contracts(_join(target, receiver, key_fact), state, objects=True)
            self.throws.append((frozenset(), state.copy()))
        return boolean

    def descriptor_preserves_enumeration(self, method, arguments, prepared, state):
        """Prove a literal data descriptor retains enumerable own properties.

        Newly defined properties default to non-enumerable. Existing ordinary
        data properties retain their flag when a descriptor omits it. Other
        descriptor protocols stay explicitly incomplete when used as sources;
        this is not a general property-descriptor model.
        """
        if method != 'defineProperty' or len(arguments) != 3:
            return False
        text, code = self.engine.text, self.scope.code
        key_text = text[slice(*arguments[1])].strip()
        if not key_text.startswith(('"', "'")) and not key_text.isdecimal():
            return False
        key = self.property_key(key_text)
        left, right = arguments[2]
        while left < right and text[left].isspace():
            left += 1
        while right > left and text[right - 1].isspace():
            right -= 1
        while code[left:left + 1] == '(' and self.pairs.get(left) == right - 1:
            left, right = left + 1, right - 1
            while left < right and text[left].isspace():
                left += 1
            while right > left and text[right - 1].isspace():
                right -= 1
        if code[left:left + 1] != '{' or self.pairs.get(left) != right - 1:
            return False
        enumerable = None
        for begin, finish in _chunks(code, left + 1, right - 1):
            self.engine.budget.spend()
            _, colon = next(_chunks(code, begin, finish, ':'))
            if colon != finish and self.property_key(text[begin:colon]) == 'enumerable':
                enumerable = code[colon + 1:finish].strip()
        if enumerable is not None:
            return enumerable == 'true'
        target = prepared[0][0][0]
        return key is not None and all(
            key in state.heap[ref] and not getattr(state.heap[ref][key], 'absent', False)
            and _OBJECT_READ_CONTRACT not in state.heap[ref]
            for ref in _refs(target))

    def plain_object_assign(self, arguments, prepared, state):
        """Require ordinary targets and known own data slots for native copies."""
        actual, uncertain, _missing, kinds = prepared
        if (uncertain is not None or not actual or len(actual) != len(arguments)
                or not self.ordinary_heap_object(actual[0][0], state)
                or any(state.heap.get(('builtin', name))
                       for name in ('Array.prototype', 'Object.prototype'))):
            return False
        for ref in _refs(actual[0][0]):
            if (any(key in state.heap[ref] for key in (None, '__proto__', _ARRAY_WRITE_CONTRACT))
                    or any(_OPAQUE_CALLABLE in _refs(value) for value in state.heap[ref].values())):
                return False
        for index, (source, _absent) in enumerate(actual[1:], 1):
            if kinds.get(index) in {'null', 'undefined', 'noniterable'}:
                continue
            if not self.ordinary_heap_object(source, state):
                return False
            if any(None in state.heap[ref] or '__proto__' in state.heap[ref]
                   or any(_OPAQUE_CALLABLE in _refs(value) for value in state.heap[ref].values())
                   for ref in _refs(source)):
                return False
        return True

    def array_integer_argument(self, arguments, prepared, index, default):
        """Resolve pure ToIntegerOrInfinity inputs without executing coercions."""
        actual, uncertain, maybe_missing, kinds = prepared
        if uncertain is not None and index >= uncertain:
            return None, False
        if (index >= len(actual) or kinds.get(index) == 'undefined'
                or (actual[index][1] and index not in maybe_missing)):
            return default, True
        if kinds.get(index) == 'null':
            return 0, True
        if index >= len(arguments) or arguments[index] is None:
            return None, kinds.get(index) == 'noniterable'
        left, right = arguments[index]
        text, code = self.engine.text, self.scope.code
        while left < right and text[left].isspace():
            left += 1
        while right > left and text[right - 1].isspace():
            right -= 1
        while code[left:left + 1] == '(' and text[left:left + 1] == '(' and self.pairs.get(left) == right - 1:
            left, right = left + 1, right - 1
            while left < right and text[left].isspace():
                left += 1
            while right > left and text[right - 1].isspace():
                right -= 1
        raw = text[left:right]
        number = None
        if raw in {'true', 'false', 'null'}:
            number = 1.0 if raw == 'true' else 0.0
        elif re.fullmatch(r'[+-]?\s*(?:(?:0|[1-9][0-9]*)(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?', raw):
            number = float(re.sub(r'\s+', '', raw))
        else:
            special = re.fullmatch(r'([+-]?)\s*(NaN|Infinity)', raw)
            if special:
                name = special.group(2)
                scope, position = self.binding_context(name, left)
                owner, begin, _ = self.engine.lexical_binding(scope, name, position)
                if not any(local == name and start == begin
                           for start, _end, local in self.engine.binding_regions[owner]):
                    number = (0.0 if name == 'NaN' else
                              float('-inf') if special.group(1) == '-' else float('inf'))
        if number is None:
            if re.fullmatch(r'[+-]?\s*(?:0[xX][\da-fA-F]+|0[bB][01]+|0[oO][0-7]+|[0-9][\d_]*)n', raw):
                return None, False  # BigInt conversion throws; no normal mutation proof.
            quoted = (re.fullmatch(r"'(?:\\[\s\S]|[^'\\])*'", raw) is not None
                      or re.fullmatch(r'"(?:\\[\s\S]|[^"\\])*"', raw) is not None)
            return None, quoted or kinds.get(index) == 'noniterable'
        return number, True

    @staticmethod
    def array_relative_index(number, length):
        if number is None or length is None:
            return None
        # Clamp before int(): infinities and huge finite numbers need no
        # allocation or exceptional numeric conversion.
        if number >= length:
            return length
        if number <= -length:
            return 0
        number = int(number)
        return max(length + number, 0) if number < 0 else number

    def array_fill_bound(self, arguments, prepared, index, length):
        # fill snapshots length before converting its bounds. Undefined end
        # uses that length, while null converts to zero. Unknown primitive
        # values allow weak writes; unknown objects can run arbitrary code.
        number, pure = self.array_integer_argument(
            arguments, prepared, index, 0 if index == 1 else length)
        return self.array_relative_index(number, length), pure

    def array_mutation_contract(self, ref, state, *, species=False):
        """Require ordinary indexed properties and, for splice, native species."""
        slots = state.heap[ref]
        prototypes = [state.heap.get(('builtin', name), {})
                      for name in ('Array.prototype', 'Object.prototype')]
        constrained = any(key in slots for key in (_ARRAY_WRITE_CONTRACT, '__proto__'))
        constrained = constrained or any(
            any(key in prototype for key in (_ARRAY_WRITE_CONTRACT, '__proto__', None))
            or any(self.array_index(key) is not None for key in prototype)
            for prototype in prototypes)
        if species:
            constructor = state.heap.get(('builtin', 'Array'), {})
            constrained = constrained or 'constructor' in slots or any(
                'constructor' in prototype for prototype in prototypes) or any(
                    key != 'prototype' for key in constructor)
        return not constrained

    def merge_array_mutation(self, ref, slots, length, state, *, definite):
        """A joined receiver may be unchanged; only one proven target can kill."""
        previous = state.heap[ref]
        if not definite:
            slots = {key: _alternatives(previous.get(key, previous.get(None, _ABSENT)),
                                        slots.get(key, slots.get(None, _ABSENT)))
                     for key in previous.keys() | slots.keys()}
            if state.array_lengths[ref] != length:
                length = None
        state.heap[ref], state.array_lengths[ref] = slots, length

    def array_copy_within(self, receiver, arguments, prepared, state):
        refs = _refs(receiver)
        for ref in refs:
            slots, length = state.heap[ref], state.array_lengths[ref]
            bounds = [self.array_integer_argument(arguments, prepared, index, default)
                      for index, default in enumerate((0, 0, length))]
            pure = all(valid for _number, valid in bounds)
            target, start, end = (self.array_relative_index(number, length) for number, _pure in bounds)
            if not pure:
                self.incomplete.add('Array.copyWithin bound coercion requires unsupported value semantics')
            count = (max(0, min(end - start, length - target))
                     if None not in (target, start, end, length) else None)
            if count == 0:
                continue
            ordinary = self.array_mutation_contract(ref, state)
            if not ordinary:
                self.incomplete.add('Array.copyWithin requires ordinary writable indexed properties')
            numeric = {key: value for key, value in slots.items() if self.array_index(key) is not None}
            self.engine.budget.spend(1 + len(numeric))
            copied = dict(slots)
            if count is not None and pure and ordinary:
                # Snapshot the source before writing: both overlap directions
                # preserve scalar values and shared object identities. A hole
                # deletes the corresponding destination, rather than tainting it.
                for key in numeric:
                    if target <= int(key) < target + count:
                        copied.pop(key)
                for key, value in numeric.items():
                    if start <= int(key) < start + count:
                        copied[str(target + int(key) - start)] = value
            else:
                possible = _join(*numeric.values(), slots.get(None, frozenset()))
                for key, value in numeric.items():
                    copied[key] = _alternatives(value, possible)
                copied[None] = _alternatives(slots.get(None, _ABSENT), possible)
                if not pure or not ordinary:
                    length = None
            definite = len(refs) == 1 and ref not in state.weak_refs and pure and ordinary
            self.merge_array_mutation(ref, copied, length, state, definite=definite)
        return receiver

    def array_sort(self, receiver, arguments, prepared, state, callback=None):
        """Permute finite indexed values in place without materializing holes.

        The exact scalar ordering is not part of the taint lattice. Each
        occupied result slot therefore receives every possible input value;
        named properties and borrowed object identities remain separate.
        Only ordinary default comparisons prove that trailing holes survive.
        """
        actual, uncertain, maybe_missing, kinds = prepared
        default = (uncertain != 0 and (not actual or kinds.get(0) == 'undefined'
                   or (actual[0][1] and 0 not in maybe_missing)))
        comparator = (_function_target(actual[0][0]) or callback) if actual and uncertain != 0 else None
        if not default and comparator is None:
            # IsCallable runs even with no elements. An unproven or invalid
            # comparator cannot borrow the no-comparison fast path.
            self.incomplete.add('Array.sort comparator requires a selected callable or undefined')
        if (comparator is not None and arguments and comparator.parent is self.scope
                and arguments[0][0] <= comparator.start < comparator.end <= arguments[0][1]):
            self.engine.modeled_callbacks.add(comparator)
            if callback is not comparator:
                self.engine.escaped_callbacks.add(comparator)
        refs = _refs(receiver)
        for ref in refs:
            slots, length = state.heap[ref], state.array_lengths[ref]
            numeric = {key: value for key, value in slots.items()
                       if self.array_index(key) is not None and (length is None or int(key) < length)}
            self.engine.budget.spend(1 + len(slots))
            ordinary = self.array_mutation_contract(ref, state)
            if not ordinary:
                self.incomplete.add('Array.sort requires ordinary writable indexed properties')
            # An optional clean value has the same empty provenance as a
            # hole. Count both toward the possible prefix, then use presence
            # below only to prove its minimum occupied length.
            present = list(numeric.values())
            known = length is not None and None not in slots
            if not known:
                self.incomplete.add('Array.sort requires known indexed presence and extent')
            compare = not known or len(present) > 1
            pure = default or comparator is not None
            if compare and not default:
                pure = False
                self.incomplete.add('Array.sort comparator effects require unsupported invocation semantics')
                if comparator is not None:
                    self.engine.escaped_callbacks.add(comparator)
            if compare and default and any(_refs(value) for value in present):
                pure = False
                self.incomplete.add('Array.sort element coercion requires unsupported value semantics')
            possible = _alternatives(*present, slots.get(None, frozenset()))
            changed = {key: value for key, value in slots.items() if self.array_index(key) is None}
            if known:
                # Optional elements contribute an upper bound. Every concrete
                # execution still compacts its present values into a prefix.
                minimum = sum(not getattr(value, 'absent', False) for value in present)
                self.engine.budget.spend(len(present))
                for index in range(len(present)):
                    changed[str(index)] = _Fact(possible, _refs(possible), absent=index >= minimum)
            else:
                changed.update({key: _alternatives(value, possible) for key, value in numeric.items()})
                changed[None] = _alternatives(slots.get(None, _ABSENT), possible)
            definite = known and ordinary and pure and len(refs) == 1 and ref not in state.weak_refs
            self.merge_array_mutation(ref, changed, length, state, definite=definite)
        return receiver

    def array_at(self, receiver, arguments, prepared, state):
        """Read one live native element without flattening its borrowed identity.

        Arguments have already executed against the captured receiver. Unlike
        slice's clamped bounds, at returns undefined for an out-of-range index;
        finite fractional indices truncate toward zero before a negative offset
        is resolved. Only unknown indices need to traverse the sparse slots.
        """
        number, pure = self.array_integer_argument(arguments, prepared, 0, 0)
        if not pure:
            self.incomplete.add('Array.at index coercion requires unsupported value semantics')
        elif number is None:
            self.incomplete.add('Array.at requires a known native integer index')
        selected = []
        for ref in _refs(receiver):
            self.engine.budget.spend()
            slots, length = state.heap[ref], state.array_lengths[ref]
            ordinary = self.array_mutation_contract(ref, state)
            if not ordinary:
                self.incomplete.add('Array.at requires ordinary indexed properties')
            if length is None:
                self.incomplete.add('Array.at requires a known array extent')
            if number is not None and pure and ordinary and length is not None:
                # Reject infinities/huge bounds before int(), but retain -0.9
                # and -length-0.9: ToIntegerOrInfinity truncates toward zero.
                if number >= length or number <= -length - 1:
                    selected.append(_ABSENT)
                    continue
                index = int(number)
                index = length + index if index < 0 else index
                selected.append(slots.get(str(index), slots.get(None, _ABSENT))
                                if 0 <= index < length else _ABSENT)
            else:
                self.engine.budget.spend(len(slots))
                selected.append(_alternatives(_ABSENT, *(value for key, value in slots.items()
                    if key is None or self.array_index(key) is not None)))
        return _alternatives(*selected)

    def array_copy(self, receiver, method, arguments, prepared, state, location, callback=None):
        """Copy native indexed values into a fresh array.

        Only the outer container is copied: object elements retain their heap
        identities. Slice preserves holes; the change-by-copy methods make
        them present undefined values. Named properties are not copied, and
        neither source slots nor its length are changed.
        """
        actual, uncertain, maybe_missing, kinds = prepared
        variants, lengths = [], []
        default = (uncertain != 0 and (not actual or kinds.get(0) == 'undefined'
                   or (actual[0][1] and 0 not in maybe_missing)))
        comparator = ((_function_target(actual[0][0]) or callback)
                      if actual and uncertain != 0 and method == 'toSorted' else None)
        if method == 'toSorted':
            if not default and comparator is None:
                self.incomplete.add('Array.toSorted comparator requires a selected callable or undefined')
            if (comparator is not None and arguments and comparator.parent is self.scope
                    and arguments[0][0] <= comparator.start < comparator.end <= arguments[0][1]):
                self.engine.modeled_callbacks.add(comparator)
                if callback is not comparator:
                    self.engine.escaped_callbacks.add(comparator)
        for ref in _refs(receiver):
            source, length = state.heap[ref], state.array_lengths[ref]
            numeric = {key: value for key, value in source.items()
                       if self.array_index(key) is not None and (length is None or int(key) < length)}
            self.engine.budget.spend(1 + len(source))
            ordinary = self.array_mutation_contract(ref, state, species=method == 'slice')
            known = length is not None and None not in source and ordinary
            if not known:
                self.incomplete.add(f'Array.{method} requires finite ordinary indexed properties')
            start = count = None
            inserted = []
            if method == 'slice':
                first, start_pure = self.array_integer_argument(arguments, prepared, 0, 0)
                last, end_pure = self.array_integer_argument(arguments, prepared, 1, length)
                start = self.array_relative_index(first, length)
                stop = self.array_relative_index(last, length)
                count = max(0, stop - start) if start is not None and stop is not None else None
                if not start_pure or not end_pure or uncertain is not None or count is None:
                    known = False
                    self.incomplete.add('Array.slice bounds or spread require unsupported value semantics')
            elif method in {'with', 'toSpliced'}:
                first, pure = self.array_integer_argument(arguments, prepared, 0, 0)
                if method == 'with':
                    inserted = [actual[1][0] if len(actual) > 1 else frozenset()]
                    if first is not None and length is not None:
                        if first >= length or first <= -length - 1:
                            pure = False
                            self.incomplete.add('Array.with index is outside the selected array extent')
                        else:
                            index = int(first)
                            start = length + index if index < 0 else index
                            if not 0 <= start < length:
                                pure = False
                                self.incomplete.add('Array.with index is outside the selected array extent')
                    count = 1
                else:
                    start = self.array_relative_index(first, length)
                    inserted = [value for value, _absent in actual[2:]]
                    if uncertain is None and len(actual) < 2:
                        count = (0 if not actual else length - start
                                 if length is not None and start is not None else None)
                    else:
                        raw_count, count_pure = self.array_integer_argument(arguments, prepared, 1, 0)
                        pure = pure and count_pure
                        count = (0 if raw_count <= 0 else length - start if raw_count >= length - start
                                 else int(raw_count)) if None not in (raw_count, start, length) else None
                if uncertain is not None:
                    inserted = [value for value, _absent in actual]
                if not pure or uncertain is not None or start is None or count is None:
                    known = False
                    self.incomplete.add(f'Array.{method} bounds or spread require unsupported value semantics')
            new_length = (count if known and method == 'slice' else length + len(inserted) - count
                          if known and method == 'toSpliced' else length if known else None)
            if new_length is not None and new_length > 4294967295:
                known, new_length = False, None
                self.incomplete.add(f'Array.{method} result length exceeds the native array limit')
            if method == 'toSorted':
                compare = not known or len(numeric) > 1
                if compare and not default:
                    self.incomplete.add('Array.toSorted comparator effects require unsupported invocation semantics')
                    if comparator is not None:
                        self.engine.escaped_callbacks.add(comparator)
                if compare and default and any(_refs(value) for value in numeric.values()):
                    self.incomplete.add('Array.toSorted element coercion requires unsupported value semantics')
            if known and method == 'slice':
                # HasProperty skips holes without changing their offsets.
                # Traverse stored slots, not the possibly enormous extent;
                # optional properties retain their absence alternatives.
                copied = {str(int(key) - start): value for key, value in numeric.items()
                          if start <= int(key) < start + count}
            elif known:
                # Charge before expansion: sparse maximum-length arrays must
                # fail the existing work budget without allocating their holes.
                self.engine.budget.spend(new_length)
                copied = {}
                possible = _alternatives(*numeric.values()) if method == 'toSorted' else None
                for index in range(new_length):
                    if method == 'toSorted':
                        value = possible if index < len(numeric) else frozenset()
                    elif method == 'toReversed':
                        value = source.get(str(length - index - 1), _ABSENT)
                    elif start <= index < start + len(inserted):
                        value = inserted[index - start]
                    else:
                        old = index if index < start else index + count - len(inserted)
                        value = source.get(str(old), _ABSENT)
                    copied[str(index)] = _Fact(value, _refs(value))
            else:
                possible = _alternatives(*numeric.values(), source.get(None, _ABSENT), *inserted)
                copied = {None: _Fact(possible, _refs(possible), absent=True)}
            variants.append(copied)
            lengths.append(new_length)
        result = (self.scope, location, 'array-copy')
        previous = state.heap.get(result)
        if previous is not None:
            variants.append(previous)
            lengths.append(state.array_lengths.get(result))
            state.weak_refs.add(result)
        keys = set().union(*(slots.keys() for slots in variants))
        state.heap[result] = {key: _alternatives(*(slots.get(key, slots.get(None, _ABSENT))
                                                 for slots in variants)) for key in keys}
        state.array_lengths[result] = (lengths[0] if lengths
            and all(length == lengths[0] for length in lengths) else None)
        return _Fact(refs=(result,))

    def array_concat(self, receiver, prepared, state, location):
        """Copy each native array's slots once, preserving holes and aliases.

        Argument evaluation has already captured each value, but the arrays'
        contents are read now, after all argument effects. Scalars and ordinary
        nonarray objects occupy one slot. Unknown spreadability or extents keep
        borrowed identities and force an explicit incomplete result instead of
        inventing a safe offset for a later argument.
        """
        actual, uncertain, maybe_missing, kinds = prepared
        pieces = [(receiver, False)]
        for index, (value, missing) in enumerate(actual):
            if (kinds.get(index) in {'undefined', 'null', 'noniterable'}
                    or missing and index not in maybe_missing):
                value = _Fact(value, _refs(value), non_array=True)
            pieces.append((value, uncertain is not None and index >= uncertain))
        copied, offset = {}, 0
        for position, (value, uncertain_argument) in enumerate(pieces):
            refs = _refs(value)
            arrays = {ref for ref in refs if ref in state.array_lengths}
            unknown = (uncertain_argument or getattr(value, 'scalar_alternative', False)
                       or bool(frozenset(value)) and not getattr(value, 'non_array', False))
            variants = []
            for ref in refs:
                slots = state.heap.get(ref, {})
                self.engine.budget.spend(1 + len(slots))
                ordinary = (ref in state.heap and None not in slots
                            and self.array_mutation_contract(ref, state, species=position == 0))
                if ref in arrays:
                    length = state.array_lengths[ref]
                    numeric = {key: item for key, item in slots.items()
                               if self.array_index(key) is not None and (length is None or int(key) < length)}
                    if ordinary and length is not None:
                        variants.append((numeric, length))
                    else:
                        unknown = True
                        # An opaque spreadability getter can append the array
                        # itself; otherwise only its indexed values are copied.
                        possible = _join(*numeric.values(), slots.get(None, _ABSENT),
                                         _Fact(refs=(ref,)) if not ordinary else frozenset())
                        variants.append(({None: possible}, None))
                elif ordinary and self.ordinary_heap_object(_Fact(refs=(ref,)), state):
                    variants.append(({'0': _Fact(refs=(ref,))}, 1))
                else:
                    unknown = True
                    possible = _join(_Fact(refs=(ref,)), *(item for key, item in slots.items()
                                      if key is None or self.array_index(key) is not None))
                    variants.append(({None: possible}, None))
            missing = getattr(value, 'absent', False)
            if position and missing and refs:
                # A possibly absent property argument becomes a present
                # undefined element; it is not necessarily an empty array.
                variants.append(({'0': _Fact(non_array=True)}, 1))
            if not refs or frozenset(value) or getattr(value, 'scalar_alternative', False):
                known_scalar = (not refs and (getattr(value, 'non_array', False)
                                or missing and not frozenset(value)))
                scalar = _Fact(value, non_array=known_scalar)
                variants.append(({'0': scalar}, 1) if known_scalar else ({None: scalar}, None))
                unknown = unknown or not known_scalar
            lengths = [length for _slots, length in variants]
            length = lengths[0] if lengths and all(size == lengths[0] for size in lengths) else None
            if unknown or length is None:
                self.incomplete.add('Array.concat requires known argument extents, ordinary spreadability and native species')
            if not unknown and length is not None and offset is not None:
                if offset + length > 4294967295:
                    self.incomplete.add('Array.concat result length exceeds the native array limit')
                    unknown = True
                else:
                    keys = set().union(*(slots.keys() for slots, _length in variants))
                    self.engine.budget.spend(len(keys))
                    for key in keys:
                        copied[str(offset + int(key))] = _alternatives(*(
                            slots.get(key, _ABSENT) for slots, _length in variants))
                    offset += length
                    continue
            possible = _alternatives(*copied.values(), *(item for slots, _length in variants for item in slots.values()))
            copied, offset = {None: _Fact(possible, _refs(possible), absent=True)}, None
        result = (self.scope, location, 'array-concat')
        if result in state.heap:
            previous = state.heap[result]
            copied = {key: _alternatives(previous.get(key, previous.get(None, _ABSENT)),
                                         copied.get(key, copied.get(None, _ABSENT)))
                      for key in previous.keys() | copied.keys()}
            if state.array_lengths.get(result) != offset:
                offset = None
            state.weak_refs.add(result)
        state.heap[result], state.array_lengths[result] = copied, offset
        return _Fact(refs=(result,))

    def array_flat(self, receiver, arguments, prepared, state, location):
        """Flatten proven native arrays without erasing positional uncertainty.

        Only indexed values are read; holes compact at each visited level.
        The explicit stack charges nested visits and keeps active paths, not
        a global visited set, so shared arrays are expanded per occurrence.
        Nonarray leaves retain their identities and the outer result is fresh.
        """
        depth, pure = self.array_integer_argument(arguments, prepared, 0, 1)
        if depth is not None:
            depth = 0 if depth <= 0 else depth if depth == float('inf') else int(depth)
        if depth is None or not pure:
            self.incomplete.add('Array.flat depth coercion requires a known native integer value')

        def uncertain_values(value):
            pending, seen, retained = list(_refs(value)), set(), [value]
            while pending:
                ref = pending.pop()
                if ref in seen:
                    continue
                seen.add(ref)
                slots = state.heap.get(ref, {})
                self.engine.budget.spend(1 + len(slots))
                if ref not in state.array_lengths:
                    continue
                for key, item in slots.items():
                    if key is None or self.array_index(key) is not None:
                        retained.append(item)
                        pending.extend(_refs(item) - seen)
            return [_join(*retained)], False

        variants = []
        for root in _refs(receiver):
            pending, outputs, active = [('array', root, depth, True)], [], defaultdict(int)
            while pending:
                self.engine.budget.spend()
                action, value, level, extra = pending.pop()
                if action in {'finish', 'merge'}:
                    count = level
                    children = outputs[-count:] if count else []
                    if count:
                        del outputs[-count:]
                    exact = extra and all(known for _items, known in children)
                    if action == 'finish':
                        active[value] -= 1
                        items = [item for values, _known in children for item in values]
                    else:
                        sizes = {len(items) for items, _known in children}
                        exact = exact and len(sizes) == 1
                        if exact:
                            items = [_alternatives(*(values[index] for values, _known in children))
                                     for index in range(next(iter(sizes), 0))]
                        else:
                            self.incomplete.add('Array.flat value shapes have uncertain output positions')
                            items = [item for values, _known in children for item in values]
                    self.engine.budget.spend(len(items))
                    outputs.append((items, exact))
                    continue
                if action == 'value':
                    if level == 0:
                        outputs.append(([value], True))
                        continue
                    refs = _refs(value)
                    arrays = {ref for ref in refs if ref in state.array_lengths}
                    unknown = (getattr(value, 'scalar_alternative', False)
                               or bool(frozenset(value)) and not getattr(value, 'non_array', False))
                    if not arrays:
                        known = (getattr(value, 'non_array', False)
                                 or bool(refs) and all(ref in state.heap for ref in refs)) and not unknown
                        if not known:
                            self.incomplete.add('Array.flat element has an unknown scalar or array shape')
                        outputs.append(([value], known))
                        continue
                    count = len(arrays)
                    other = refs - arrays
                    if other or unknown:
                        outputs.append(([_Fact(value, other)], not unknown))
                        count += 1
                    pending.append(('merge', None, count, not unknown))
                    pending.extend(('array', ref, level - 1, False) for ref in arrays)
                    continue
                ref = value
                slots, length = state.heap[ref], state.array_lengths[ref]
                self.engine.budget.spend(1 + len(slots))
                if level == float('inf') and active[ref]:
                    self.incomplete.add('Array.flat array cycle at infinite depth requires unsupported traversal')
                    outputs.append(uncertain_values(_Fact(refs=(ref,))))
                    continue
                ordinary = self.array_mutation_contract(ref, state, species=extra)
                if level is None or not pure or not ordinary or length is None or None in slots:
                    self.incomplete.add('Array.flat requires known extents, ordinary indexed properties and native species')
                    outputs.append(uncertain_values(_Fact(refs=(ref,))))
                    continue
                indexed = sorted((int(key), item) for key, item in slots.items()
                                 if self.array_index(key) is not None and int(key) < length)
                exact = not any(getattr(item, 'absent', False) for _index, item in indexed)
                if not exact:
                    self.incomplete.add('Array.flat optional element shapes have uncertain output positions')
                active[ref] += 1
                pending.append(('finish', ref, len(indexed), exact))
                pending.extend(('value', item, level, None) for _index, item in reversed(indexed))
            items, exact = outputs[0]
            variants.append(({str(index): item for index, item in enumerate(items)}, len(items))
                            if exact else ({None: _join(*items)}, None))
        result = (self.scope, location, 'array-flat')
        if result in state.heap:
            variants.append((state.heap[result], state.array_lengths.get(result)))
            state.weak_refs.add(result)
        keys = set().union(*(slots.keys() for slots, _length in variants))
        state.heap[result] = {key: _alternatives(*(slots.get(key, slots.get(None, _ABSENT))
                                                  for slots, _length in variants)) for key in keys}
        lengths = [length for _slots, length in variants]
        state.array_lengths[result] = lengths[0] if lengths and all(size == lengths[0] for size in lengths) else None
        return _Fact(refs=(result,))

    def array_splice(self, receiver, arguments, prepared, state, location):
        """Transform selected slots and return a fresh, sparse removed array."""
        actual, uncertain, _missing, _kinds = prepared
        inserted = [value for value, _absent in actual[2:]]
        if uncertain is not None:
            inserted = [value for value, _absent in actual[min(2, uncertain):]]
        refs = _refs(receiver)
        removed_variants, removed_lengths = [], []
        for ref in refs:
            slots, length = state.heap[ref], state.array_lengths[ref]
            first, first_pure = self.array_integer_argument(arguments, prepared, 0, 0)
            start = self.array_relative_index(first, length)
            if uncertain is None and len(actual) < 2:
                count = 0 if not actual else length - start if length is not None and start is not None else None
                count_pure = True
            else:
                raw_count, count_pure = self.array_integer_argument(arguments, prepared, 1, 0)
                count = (0 if raw_count <= 0 else length - start if raw_count >= length - start
                         else int(raw_count)) if None not in (raw_count, start, length) else None
            pure = first_pure and count_pure and uncertain is None
            if not pure:
                self.incomplete.add('Array.splice bounds or spread require unsupported value semantics')
            ordinary = self.array_mutation_contract(ref, state, species=True)
            if not ordinary:
                self.incomplete.add('Array.splice requires ordinary indexed properties and native array species')
            numeric = {key: value for key, value in slots.items() if self.array_index(key) is not None}
            self.engine.budget.spend(1 + len(numeric) + len(inserted))
            changed, removed = dict(slots), {}
            exact = None not in (length, start, count) and pure and ordinary
            new_length = length + len(inserted) - count if exact else None
            if new_length is not None and new_length > 4294967295:
                self.incomplete.add('Array.splice result length exceeds the native array limit')
                exact, new_length = False, None
            if exact:
                # Remove old positions before populating moved ones. Copy from
                # the snapshot so overlapping shifts cannot overwrite a source.
                for key in numeric:
                    if int(key) >= start:
                        changed.pop(key)
                for key, value in numeric.items():
                    index = int(key)
                    if start <= index < start + count:
                        removed[str(index - start)] = value
                    elif start + count <= index < length:
                        changed[str(index - count + len(inserted))] = value
                changed.update({str(start + offset): value for offset, value in enumerate(inserted)})
                if None in slots:
                    removed[None] = slots[None]
            else:
                old_values = _join(*numeric.values(), slots.get(None, frozenset()))
                possible = _join(old_values, *inserted)
                for key, value in numeric.items():
                    changed[key] = _alternatives(value, possible)
                changed[None] = _alternatives(slots.get(None, _ABSENT), possible)
                removed[None] = _Fact(old_values, _refs(old_values), absent=True)
            removed_variants.append(removed)
            removed_lengths.append(count if exact else None)
            definite = exact and len(refs) == 1 and ref not in state.weak_refs
            self.merge_array_mutation(ref, changed, new_length, state, definite=definite)
        result = (self.scope, location, 'array-splice')
        previous = state.heap.get(result)
        if previous is not None:
            removed_variants.append(previous)
            removed_lengths.append(None)
            state.weak_refs.add(result)
        keys = set().union(*(slots.keys() for slots in removed_variants))
        state.heap[result] = {key: _alternatives(*(slots.get(key, slots.get(None, _ABSENT))
                                                 for slots in removed_variants)) for key in keys}
        state.array_lengths[result] = (removed_lengths[0]
            if removed_lengths and all(length == removed_lengths[0] for length in removed_lengths) else None)
        return _Fact(refs=(result,))

    def array_fill(self, receiver, arguments, prepared, state):
        """Fill indexed slots without changing length or losing aliases."""
        actual, uncertain, _missing, _kinds = prepared
        values = [value for value, _missing in actual]
        value = _join(*values) if uncertain == 0 else values[0] if values else frozenset()
        refs = _refs(receiver)
        prototypes = (state.heap.get(('builtin', name), {})
                      for name in ('Array.prototype', 'Object.prototype'))
        inherited = any(_ARRAY_WRITE_CONTRACT in slots or None in slots
                        or '__proto__' in slots or any(self.array_index(key) is not None for key in slots)
                        for slots in prototypes)
        for ref in refs:
            slots = state.heap[ref]
            length = state.array_lengths[ref]
            start, start_pure = self.array_fill_bound(arguments, prepared, 1, length)
            end, end_pure = self.array_fill_bound(arguments, prepared, 2, length)
            pure = start_pure and end_pure
            if not pure:
                self.incomplete.add('Array.fill bound coercion requires unsupported value semantics')
            # Coercions above still happen for an empty array/range.
            if length == 0 or (start is not None and end is not None and end <= start):
                continue
            constrained = inherited or _ARRAY_WRITE_CONTRACT in slots or '__proto__' in slots
            if constrained:
                self.incomplete.add('Array.fill requires ordinary writable indexed properties')
            definite = (pure and not constrained and len(refs) == 1 and ref not in state.weak_refs
                        and start is not None and end is not None)
            if length is not None:
                first, last = start if start is not None else 0, end if end is not None else length
                self.engine.budget.spend(max(0, last - first))
                for index in range(first, last):
                    self.write_property(_Fact(refs=(ref,)), str(index), value, state, optional=not definite)
            else:
                numeric = [key for key in slots if self.array_index(key) is not None]
                self.engine.budget.spend(1 + len(numeric))
                present = _Fact(value, _refs(value))
                for key in numeric:
                    old = slots[key]
                    joined = _join(old, present)
                    slots[key] = _Fact(joined, _refs(joined), absent=getattr(old, 'absent', False))
                joined = _join(slots.get(None, _ABSENT), present)
                slots[None] = _Fact(joined, _refs(joined), absent=True)
        return receiver

    def fill_argument_spans(self, arguments, index, ref, state):
        """Keep literal bounds only for an unescaped, fresh argument array.

        Heap scalars do not retain numeric values. Reusing an earlier array
        initializer after alias writes would turn stale syntax into a false
        cleanup proof; only the actual literal passed at this call is exact.
        """
        if index >= len(arguments) or arguments[index] is None:
            return []
        left, right = arguments[index]
        text, code = self.engine.text, self.scope.code
        while left < right and text[left].isspace():
            left += 1
        while right > left and text[right - 1].isspace():
            right -= 1
        while code[left:left + 1] == '(' and self.pairs.get(left) == right - 1:
            left, right = left + 1, right - 1
            while left < right and text[left].isspace():
                left += 1
            while right > left and text[right - 1].isspace():
                right -= 1
        if (code[left:left + 1] != '[' or self.pairs.get(left) != right - 1
                or ref != (self.scope, left) or ref in state.weak_refs):
            return []
        spans = []
        for begin, finish in _chunks(code, left + 1, right - 1):
            raw = text[begin:finish].strip()
            if raw.startswith('...'):
                return []
            if raw or finish < right - 1:
                spans.append((begin, finish) if raw else None)
        return spans

    def applied_array_fill(self, arguments, prepared, state, *, reflective, location):
        """Read ordinary apply argument arrays after all outer effects ran."""
        if location is not None and re.match(r'new\s+', self.engine.text[location:]):
            # Neither Function.prototype.apply nor Reflect.apply constructs.
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        actual, uncertain, _missing, kinds = prepared
        values = [value for value, _absent in actual]
        target_index = 1 if reflective else 0
        list_index = target_index + 1
        if uncertain is not None or len(values) <= target_index:
            self.incomplete.add('Array.fill apply requires known adapter argument positions')
            return self.materialize(_join(*values), state)
        target = values[target_index]
        refs = _refs(target)
        if (not refs or frozenset(target) or getattr(target, 'absent', False)
                or getattr(target, 'scalar_alternative', False)
                or any(ref not in state.array_lengths for ref in refs)):
            self.incomplete.add('Array.fill apply requires a known native array receiver')
            return self.materialize(_join(*values), state)
        if len(values) <= list_index or kinds.get(list_index) in {'null', 'undefined'}:
            # Function.prototype.apply permits omitted/nullish lists. Reflect
            # always performs CreateListFromArrayLike, which rejects them.
            if reflective:
                self.throws.append((frozenset(), state.copy()))
                raise _NoNormalCompletion
            return self.array_fill(target, [], ([], None, set(), {}), state)
        arglist = values[list_index]
        arrays = _refs(arglist)
        if (not arrays or frozenset(arglist) or getattr(arglist, 'absent', False)
                or getattr(arglist, 'scalar_alternative', False)
                or not self.ordinary_spread_iterator(arrays, state)
                or any(state.array_lengths.get(ref) is None or state.array_lengths[ref] > 1024
                       for ref in arrays)):
            self.incomplete.add('Array.fill apply requires a bounded ordinary argument array')
            self.throws.append((frozenset(), state.copy()))
            return self.materialize(_join(*values), state)
        branches = []
        for ref in arrays:
            length = state.array_lengths[ref]
            self.engine.budget.spend(1 + length)
            # All indexed reads precede the native fill, including arguments
            # it ignores. The ordinary-property proof excludes later getters
            # that could mutate an earlier value or the destination array.
            spans = self.fill_argument_spans(arguments, list_index, ref, state)
            slots, supplied, supplied_kinds = state.heap[ref], [], {}
            for index in range(min(length, 3)):
                value = slots.get(str(index), _ABSENT)
                absent = value is _ABSENT
                if absent:
                    value = frozenset()
                    supplied_kinds[index] = 'undefined'
                elif index < len(spans) and spans[index] is not None:
                    left, right = spans[index]
                    raw = self.engine.text[left:right].strip().strip('() \t\r\n')
                    if raw == 'null':
                        supplied_kinds[index] = 'null'
                    elif raw == 'undefined' and self.global_undefined(left):
                        supplied_kinds[index] = 'undefined'
                supplied.append((value, absent))
            branch = state.copy() if len(arrays) > 1 else state
            self.array_fill(target, spans, (supplied, None, set(), supplied_kinds), branch)
            branches.append(branch)
        if len(branches) > 1:
            self.replace_state(state, _join_states(*branches))
        return target

    def array_callback(self, callee, element, receiver, this_arg, state, location, method,
                       accumulator=None, *, element_undefined=False, element_index=None):
        """Use ordinary call summaries for a synchronous native callback."""
        self.engine.import_captures(callee, state, self.rule)
        self.engine.dependents[(callee, self.rule)][self.scope] = None
        # Heap scalars do not carry a definite undefined/value distinction.
        # Keep default effects conditional rather than treating every clean
        # value as a missing argument. The index and source are supplied.
        values = [('element', element)] if accumulator is None else [
            ('accumulator', accumulator), ('element', element)]
        actual, missing = [], set()
        for index, (label, value) in enumerate(values):
            undefined = label == 'element' and element_undefined
            if undefined:
                value = frozenset()
            # Unlike the other visitors, find calls the predicate for absent
            # slots too: an optional object can therefore supply undefined.
            scalar = (undefined or not _refs(value) or bool(frozenset(value))
                      or (method in {'from', 'groupBy', 'find', 'findIndex', 'findLast', 'findLastIndex'}
                          and getattr(value, 'absent', False)))
            actual.append((value, scalar))
            if scalar and not undefined:
                missing.add(index)
                if index < len(callee.params) and callee.params[index][2] is not None:
                    self.incomplete.add(f'Array.{method} {label} default requires a known undefined or present value')
        index_value = (_Fact(non_array=True, key_value=str(element_index))
                       if method == 'groupBy' and element_index is not None else frozenset())
        actual.append((index_value, False))
        kinds = {len(values): 'present'}
        if method not in {'from', 'groupBy'}:
            actual.append((receiver, False))
            kinds[len(values) + 1] = 'present'
        prepared = (actual, None, missing, kinds)
        bound = self.bind(callee, prepared, state, location, receiver=this_arg)
        returned, effects, normal, thrown, exceptional, incomplete = self.engine.heap_call(
            callee, self.rule, location, bound, state)
        self.incomplete.update(incomplete)
        for (position, label), fact in effects.items():
            self.effect(position, label, fact)
        if exceptional is not None:
            self.throws.append((thrown, exceptional))
        if not normal:
            raise _NoNormalCompletion
        return returned

    def escape_callbacks(self, facts, state):
        """Opaque calls can retain callable arguments, including nested aliases."""
        if not self.engine.has_array_callbacks:
            return
        pending = [ref for fact in facts for ref in _refs(fact)]
        seen = set()
        while pending:
            ref = pending.pop()
            if ref in seen:
                continue
            seen.add(ref)
            slots = state.heap.get(ref, {})
            self.engine.budget.spend(1 + len(slots))
            callee = _function_scope(ref)
            if callee is not None:
                self.engine.escaped_callbacks.add(callee)
            for value in slots.values():
                pending.extend(_refs(value) - seen)

    def flatmap_result_kind(self, callee):
        """Prove callback result cardinality without assuming every value is scalar.

        Taint facts deliberately forget clean scalar values at joins. A branch
        returning an array and another returning a string must not therefore
        become a guaranteed array. Keep this syntactic proof separate from
        source facts and from their context-cache keys.
        """
        cached = self.engine.flatmap_result_kinds
        if callee in cached:
            return cached[callee]
        code, text = callee.code, self.engine.text
        pairs = _pairs(code, callee.body_start, callee.body_end)

        def expression_kind(start, end):
            while start < end and text[start].isspace():
                start += 1
            while start < end and text[end - 1].isspace():
                end -= 1
            while start < end and code[start] == '(' and pairs.get(start) == end - 1:
                if text[start] == '`':
                    return 'scalar'
                start, end = start + 1, end - 1
                while start < end and text[start].isspace():
                    start += 1
                while start < end and text[end - 1].isspace():
                    end -= 1
            raw = code[start:end]
            if re.fullmatch(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)''',
                            text[start:end], re.S):
                return 'scalar'
            if start == end or re.fullmatch(r'(?:null|true|false|[0-9][\w.]*)', raw):
                return 'scalar'
            if raw[:1] in {'[', '{'} and pairs.get(start) == end - 1:
                return 'array' if raw[0] == '[' else 'scalar'
            return None

        def returns(statements):
            kinds, live = set(), True
            for node in statements:
                if not live:
                    break
                self.engine.budget.spend()
                if node.kind == 'return':
                    kinds.add(expression_kind(node.start, node.end))
                    live = False
                elif node.kind == 'throw':
                    live = False
                elif node.kind == 'block':
                    nested, live = returns(node.body)
                    kinds.update(nested)
                elif node.kind == 'if':
                    left, left_live = returns(node.body)
                    right, right_live = returns(node.alternate)
                    kinds.update(left | right)
                    live = left_live or right_live
                elif node.body or node.alternate or node.kind == 'try':
                    # Loops/finalizers can return or replace prior completion;
                    # their exact runtime transfer still runs in the heap engine.
                    kinds.add(None)
            return kinds, live

        try:
            if callee.concise:
                kind = expression_kind(callee.body_start, callee.body_end)
            else:
                kinds, live = returns(self.engine.scope_statements(callee))
                if live:
                    kinds.add('scalar')  # falling off the body returns undefined
                kind = next(iter(kinds)) if len(kinds) == 1 else None
        finally:
            returns = None  # Do not retain the flow through a recursive closure.
        cached[callee] = kind
        return kind

    def predicate_result_truth(self, callee):
        """Prove a fixed Boolean conversion of normal callback returns.

        Source facts do not retain scalar values. In particular, clean is not
        false and a tainted value is not necessarily true. Only an independent
        syntactic proof can remove the stop or continue path; other results
        retain both paths after executing the ordinary callback summary.
        """
        cached = self.engine.predicate_result_truths
        if callee in cached:
            return cached[callee]
        code, text = callee.code, self.engine.text
        pairs = _pairs(code, callee.body_start, callee.body_end)

        def expression_truth(start, end):
            while start < end and text[start].isspace():
                start += 1
            while start < end and text[end - 1].isspace():
                end -= 1
            while start < end and code[start] == '(' and pairs.get(start) == end - 1:
                if text[start] == '`':
                    return None
                start, end = start + 1, end - 1
                while start < end and text[start].isspace():
                    start += 1
                while start < end and text[end - 1].isspace():
                    end -= 1
            if start == end:
                return False  # a bare return supplies undefined
            raw, literal = code[start:end], text[start:end]
            if re.fullmatch(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')''', literal, re.S):
                # An escaped line continuation contributes no string content.
                return bool(re.sub(r'\\(?:\r\n|[\r\n\u2028\u2029])', '', literal[1:-1]))
            if raw == 'true':
                return True
            if raw in {'false', 'null'}:
                return False
            if re.fullmatch(r'[+-]?[0-9]+|\-?[0-9]+n', raw):
                return any(char in '123456789' for char in raw)
            if raw[:1] in {'[', '{'} and pairs.get(start) == end - 1:
                return True  # ToBoolean never calls an object's coercion hooks.
            return None

        def returns(statements):
            truths, live = set(), True
            for node in statements:
                if not live:
                    break
                self.engine.budget.spend()
                if node.kind == 'return':
                    truths.add(expression_truth(node.start, node.end))
                    live = False
                elif node.kind == 'throw':
                    live = False
                elif node.kind == 'block':
                    nested, live = returns(node.body)
                    truths.update(nested)
                elif node.kind == 'if':
                    condition = code[node.start:node.end].strip()
                    left, left_live = returns(node.body) if condition != 'false' else (set(), False)
                    right, right_live = returns(node.alternate) if condition != 'true' else (set(), False)
                    truths.update(left | right)
                    live = left_live or right_live
                elif node.body or node.alternate or node.kind == 'try':
                    # Loops and finalizers may replace completion. Their heap
                    # effects still execute, but this proof does not choose a
                    # short-circuit outcome for them.
                    truths.add(None)
            return truths, live

        try:
            if callee.concise:
                truth = expression_truth(callee.body_start, callee.body_end)
            else:
                truths, live = returns(self.engine.scope_statements(callee))
                if live:
                    truths.add(False)  # falling off the body returns undefined
                truth = next(iter(truths)) if len(truths) == 1 else None
        finally:
            returns = None
        cached[callee] = truth
        return truth

    def flatmap_values(self, value, state, result_kind):
        """Flatten actual arrays once; ordinary objects remain single values.

        Holes are skipped, including holes in a returned array. Differing
        extents or optional slots retain all element identities but cannot
        promise the next output offset.
        """
        refs = _refs(value)
        arrays = {ref for ref in refs if ref in state.array_lengths}
        if not arrays:
            if not refs and result_kind != 'scalar':
                self.incomplete.add('Array.flatMap callback result has an unknown scalar or array shape')
                return [value], False
            return [value], True
        variants = []
        exact = result_kind == 'array'
        if not exact:
            self.incomplete.add('Array.flatMap callback result may combine array and scalar alternatives')
        for ref in arrays:
            slots, length = state.heap[ref], state.array_lengths[ref]
            self.engine.budget.spend(1 + len(slots))
            if not self.array_mutation_contract(ref, state):
                self.incomplete.add('Array.flatMap returned array requires ordinary indexed properties')
                exact = False
            if length is None or None in slots:
                self.incomplete.add('Array.flatMap returned array has an unknown extent')
                exact = False
            indexed = sorted((int(key), item) for key, item in slots.items()
                             if self.array_index(key) is not None
                             and (length is None or int(key) < length))
            if any(getattr(item, 'absent', False) for _index, item in indexed):
                exact = False
            items = [item for _index, item in indexed]
            if None in slots:
                items.append(slots[None])
            variants.append(items)
        if refs - arrays or frozenset(value):
            variants.append([_Fact(value, refs - arrays)])
        sizes = {len(items) for items in variants}
        if exact and len(sizes) == 1:
            return [_alternatives(*(items[index] for items in variants))
                    for index in range(next(iter(sizes)))], True
        return [_join(*(item for items in variants for item in items))], False

    def array_from(self, arguments, prepared, state, location, callback):
        """Copy native array iterators through the shared callback transfer.

        Array-like objects, custom iterators and constructor receivers need
        separate protocol proofs. A known array uses its iterator's live
        length and yields undefined for holes; source species is irrelevant.
        """
        actual, uncertain, missing, kinds = prepared
        if uncertain is not None:
            self.escape_callbacks((value for value, _missing in actual), state)
            self.incomplete.add('Array.from requires known argument positions')
            return self.materialize(_join(*(value for value, _missing in actual)), state)
        if ((len(actual) > 1 and kinds.get(1) in {'null', 'noniterable'})
                or not actual or kinds.get(0) in {'null', 'undefined'}
                or re.match(r'new\s+', self.engine.text[location:])):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        receiver = actual[0][0]
        refs = _refs(receiver)
        if (not refs or frozenset(receiver) or getattr(receiver, 'absent', False)
                or getattr(receiver, 'scalar_alternative', False)
                or any(ref not in state.array_lengths for ref in refs)):
            self.escape_callbacks((value for value, _missing in actual[1:]), state)
            self.incomplete.add('Array.from requires a proven native array iterator; array-like and custom iterable inputs are unsupported')
            return self.materialize(receiver, state)
        if len(actual) > 1 and kinds.get(1) != 'undefined':
            mapper_value = actual[1][0]
            # A possible undefined mapper copies the input without calling
            # anything. Neither that path nor an opaque callable may inherit
            # a selected mapper's definite cleanup of captured objects.
            # Resolve the evaluated value: an earlier argument can replace a
            # callable that was visible during the initial syntax lookup.
            if (_function_target(mapper_value) is None
                    or getattr(mapper_value, 'scalar_alternative', False)
                    or getattr(mapper_value, 'absent', False)):
                self.escape_callbacks((mapper_value,), state)
                self.incomplete.add('Array.from mapper requires known undefined or an unambiguous selected callable')
                return self.materialize(receiver, state)
        mapper = (actual[1:], None, {index - 1 for index in missing if index > 0},
                  {index - 1: kind for index, kind in kinds.items() if index > 0})
        return self.array_iteration(receiver, 'from', arguments[1:], mapper, state, location, callback)

    def array_iteration(self, receiver, method, arguments, prepared, state, location, callback=None):
        """Execute native callbacks over live finite array slots.

        Array.from reads the iterator's live length; other methods capture it
        once. Elements are read immediately before each callback.
        Methods that skip holes visit only present slots;
        Find variants visit every index, charged against the shared work budget.
        Callback writes, throws and borrowed object identities use the same
        bounded heap summaries as ordinary local calls. Map preserves source
        indices and holes; flatMap flattens once; forEach discards return values.
        Reductions carry the returned accumulator in either traversal direction.
        Some/every return clean booleans and retain early-stop states separately
        from subsequent iterations so later writes cannot clean stopped paths.
        Filter compacts selected input values, preserving their pre-callback
        snapshots and shallow identities independently of predicate results.
        Find and findLast return that snapshot from the first match in traversal
        order; index variants return clean indices. Missing and deleted slots
        still execute their predicates in either direction.
        """
        actual, uncertain, _missing, kinds = prepared
        collecting = method == 'from'
        mapping = not collecting or bool(actual and kinds.get(0) != 'undefined')
        callee = (_function_target(actual[0][0]) or callback) if actual else None
        reducing = method in {'reduce', 'reduceRight'}
        searching = method in {'find', 'findIndex', 'findLast', 'findLastIndex'}
        value_search = method in {'find', 'findLast'}
        testing = method in {'some', 'every'} or searching
        filtering = method == 'filter'
        reverse = method in {'reduceRight', 'findLast', 'findLastIndex'}
        produces_array = method in {'from', 'map', 'flatMap', 'filter'}
        result = (self.scope, location, 'array-' + method)
        returned = (_Fact(refs=(result,)) if produces_array else
                    actual[1][0] if reducing and len(actual) > 1 else frozenset())
        previous = state.heap.get(result) if produces_array else None
        previous_length = state.array_lengths.get(result) if produces_array else None
        refs = _refs(receiver)
        if (uncertain is not None or (mapping and (
                callee is None or callee.generator or callee.asynchronous or self.escaped_callable(callee)))):
            if callee is not None:
                self.engine.escaped_callbacks.add(callee)
            self.incomplete.add(f'Array.{method} requires a selected synchronous callback')
            if produces_array:
                state.heap[result] = dict(previous or {})
                state.array_lengths[result] = None
            return returned
        if any(not self.array_mutation_contract(ref, state, species=produces_array and not collecting)
               or state.array_lengths[ref] is None or None in state.heap[ref] for ref in refs):
            if callee is not None:
                self.engine.escaped_callbacks.add(callee)
            requirement = ('finite ordinary arrays and native array species'
                           if produces_array and not collecting else 'finite ordinary arrays')
            self.incomplete.add(f'Array.{method} requires {requirement}')
            if produces_array:
                state.heap[result] = dict(previous or {})
                state.array_lengths[result] = None
            return returned
        this_arg = actual[1][0] if not reducing and len(actual) > 1 else frozenset()
        result_kind = self.flatmap_result_kind(callee) if method == 'flatMap' else None
        predicate_truth = self.predicate_result_truth(callee) if testing or filtering else None
        if (mapping and not callee.arrow
                and (not _refs(this_arg) or collecting and (
                    frozenset(this_arg) or getattr(this_arg, 'absent', False)
                    or getattr(this_arg, 'scalar_alternative', False)))
                and re.search(r'\bthis\b', callee.code[callee.body_start:callee.body_end])):
            self.incomplete.add(f'Array.{method} callback requires a known this receiver')
            if produces_array:
                state.heap[result] = dict(previous or {})
                state.array_lengths[result] = None
            return returned
        if mapping and callee.name and not callee.declaration and not callee.arrow:
            # The general binding model does not create a function
            # expression's private immutable self-name environment. A
            # callback that exposes that name can outlive this invocation;
            # retain its entry evidence and disclose the unsupported binding.
            self_name = re.compile(r'(?<![\w$.])' + re.escape(callee.name) + r'\b')
            if any(self.engine.lexical_binding(callee, callee.name, callee.body_start + match.start())[0]
                   is not callee for match in self_name.finditer(
                       callee.code[callee.body_start:callee.body_end])):
                self.incomplete.add(f'Array.{method} named callback self-reference requires unsupported lexical binding semantics')
                self.engine.escaped_callbacks.add(callee)
        if mapping:
            self.engine.dependents[(callee, self.rule)][self.scope] = None
        if (mapping and arguments and callee.parent is self.scope
                and arguments[0][0] <= callee.start < callee.end <= arguments[0][1]):
            # A literal callback is not an independent entrypoint. In
            # particular an empty/sparse array cannot execute its sink body.
            self.engine.modeled_callbacks.add(callee)
            if callback is not callee:
                # Assignments/containers around a literal can publish it as
                # another entrypoint, even when this native call is empty.
                self.engine.escaped_callbacks.add(callee)
        branches, accumulators, matches = [], [], []
        for ref in refs:
            branch = state.copy()
            selected = _Fact(refs=(ref,))
            limit = branch.array_lengths[ref]
            cursor, size, slots = limit - 1 if reverse else 0, limit if method == 'map' else 0, {}
            minimum_size = maximum_size = 0
            initialized = reducing and len(actual) > 1
            uninitialized = reducing and not initialized
            accumulator = actual[1][0] if initialized else frozenset()
            seed_state = branch.copy() if uninitialized else None
            stopped = None
            while collecting or 0 <= cursor < limit:
                source = branch.heap[ref]
                self.engine.budget.spend(1 + len(source))
                if not self.array_mutation_contract(ref, branch) or None in source:
                    self.incomplete.add(f'Array.{method} callback changed the indexed property protocol')
                    size = None
                    break
                length = branch.array_lengths[ref]
                if length is None:
                    self.incomplete.add(f'Array.{method} callback changed the source to an unknown length')
                    size = None
                    break
                if collecting and cursor >= length:
                    break
                if collecting or searching:
                    # FindViaPredicate uses Get without HasProperty. Even a
                    # hole, or an index removed by an earlier callback, is a
                    # definite visit within the original length snapshot.
                    index = cursor
                else:
                    positions = [int(key) for key in source if self.array_index(key) is not None
                                 and int(key) < min(length, limit)
                                 and (int(key) <= cursor if reverse else int(key) >= cursor)]
                    if not positions:
                        break
                    index = max(positions) if reverse else min(positions)
                value = self.property(selected, str(index), branch)
                definite = collecting or searching or (ref not in branch.weak_refs and not getattr(value, 'absent', False))
                next_cursor = index - 1 if reverse else index + 1
                if reducing and not initialized:
                    # Without an initial value, the first present element is
                    # the accumulator and does not execute the callback.
                    accumulator = _Fact(value, _refs(value))
                    initialized = True
                    uninitialized = not definite
                    cursor = next_cursor
                    continue
                # If earlier slots were optional, this element may itself be
                # the initial accumulator. That path skips the callback even
                # when the current slot definitely exists.
                seed = _Fact(value, _refs(value)) if uninitialized else frozenset()
                retained = accumulator if reducing and not definite else frozenset()
                bypass = None if definite and not uninitialized else branch.copy()
                try:
                    mapped = self.array_callback(callee, value, selected, this_arg, branch,
                                                 (location, method + '-index', index), method,
                                                 accumulator if reducing else None,
                                                 element_undefined=(collecting or searching) and (
                                                     index >= length or str(index) not in source)) if mapping else value
                except _NoNormalCompletion:
                    if bypass is None:
                        branch = None
                        break
                    branch = bypass
                    if reducing:
                        accumulator = _join(retained, seed)
                else:
                    if testing:
                        stop_when = method != 'every'
                        if predicate_truth is None or predicate_truth == stop_when:
                            stopped = _join_states(stopped, branch)
                            if value_search:
                                matches.append(value)
                        if predicate_truth is not None and predicate_truth == stop_when:
                            # An optional hole still continues without calling
                            # the predicate, even when every actual call stops.
                            branch = bypass
                            if branch is None:
                                break
                        elif bypass is not None:
                            branch = _join_states(branch, bypass)
                        remaining_visits = next_cursor + 1 if reverse else limit - next_cursor
                        if searching and remaining_visits > self.engine.budget.remaining:
                            # Every remaining index is a real predicate visit,
                            # including holes. Disclose an impossible traversal
                            # before it consumes the component's whole budget,
                            # retaining established sinks and callback effects.
                            # The first call still gets to stop or throw above.
                            self.incomplete.add(f'Array.{method} remaining index visits exceed the taint work limit')
                            break
                        cursor = next_cursor
                        continue
                    values, exact = (self.flatmap_values(mapped, branch, result_kind)
                                     if method == 'flatMap' else ([], True))
                    if bypass is not None:
                        branch = _join_states(branch, bypass)
                    if reducing:
                        accumulator = _join(mapped, retained, seed)
                    elif collecting or method == 'map':
                        slots[str(index)] = _Fact(mapped, _refs(mapped), absent=not definite)
                        if collecting:
                            size = next_cursor
                    elif filtering and predicate_truth is not False:
                        # The predicate chooses the original value; its return
                        # fact is never the output element. Unknown choices and
                        # optional input slots can shift every later element.
                        # Keep all feasible compacted offsets, rather than a
                        # wildcard that would taint names and out-of-range reads.
                        following_minimum = minimum_size + int(definite and predicate_truth is True)
                        self.engine.budget.spend(1 + maximum_size - minimum_size)
                        for offset in range(minimum_size, maximum_size + 1):
                            key = str(offset)
                            present = _Fact(value, _refs(value))
                            joined = _alternatives(slots.get(key, _ABSENT), present)
                            slots[key] = _Fact(joined, _refs(joined), absent=offset >= following_minimum)
                        minimum_size, maximum_size = following_minimum, maximum_size + 1
                        size = minimum_size if minimum_size == maximum_size else None
                    elif method == 'flatMap':
                        if size is not None and exact and definite:
                            slots.update({str(size + offset): item for offset, item in enumerate(values)})
                            size += len(values)
                        else:
                            possible = _join(*values)
                            for key, old in tuple(slots.items()):
                                if getattr(old, 'absent', False):
                                    slots[key] = _alternatives(old, possible)
                            slots[None] = _alternatives(slots.get(None, _ABSENT), possible)
                            size = None
                uninitialized = uninitialized and not definite
                cursor = next_cursor
                if collecting:
                    remaining = branch.array_lengths[ref]
                    if remaining is not None and remaining - cursor > self.engine.budget.remaining:
                        self.incomplete.add('Array.from remaining index visits exceed the taint work limit')
                        size = None
                        break
            if testing:
                if value_search and branch is not None:
                    # A completed nonmatching path returns undefined. Keep it
                    # as an alternative so a possible function match never
                    # becomes an unconditionally selected callable.
                    matches.append(frozenset())
                branch = _join_states(stopped, branch)
            if uninitialized:
                # No callback runs on the path where every indexed property
                # is absent. Native reduce/reduceRight throw a clean TypeError.
                self.throws.append((frozenset(), seed_state))
                if not initialized:
                    branch = None
            if branch is not None:
                if previous is not None:
                    slots = {key: _alternatives(previous.get(key, previous.get(None, _ABSENT)),
                                                 slots.get(key, slots.get(None, _ABSENT)))
                             for key in previous.keys() | slots.keys()}
                    branch.weak_refs.add(result)
                    size = size if size == previous_length else None
                if produces_array:
                    branch.heap[result] = slots
                    branch.array_lengths[result] = size
                elif reducing:
                    accumulators.append(accumulator)
                branches.append(branch)
        merged = _join_states(*branches)
        if merged is None:
            raise _NoNormalCompletion
        self.replace_state(state, merged)
        return (_join(*accumulators) if reducing else
                _alternatives(*matches) if value_search else returned)

    def native_array_target(self, receiver, method, state):
        refs = _refs(receiver)
        prototype = state.heap.get(('builtin', 'Array.prototype'), {})
        if (method in {'push', 'unshift', 'pop', 'shift', 'reverse', 'join', 'fill', 'splice', 'copyWithin', 'slice', 'concat',
                       'sort', 'toSorted', 'toReversed', 'toSpliced', 'with', 'at', 'flat', 'flatMap', 'map', 'forEach',
                       'reduce', 'reduceRight', 'some', 'every', 'filter',
                       'find', 'findIndex', 'findLast', 'findLastIndex'}
                and refs and not frozenset(receiver) and method not in prototype and None not in prototype
                and not (method in {'flat', 'slice', 'concat', 'at'} and getattr(receiver, 'scalar_alternative', False))
                and all(ref in state.array_lengths and method not in state.heap[ref] for ref in refs)):
            return 'array', receiver, method
        return None

    def native_fill_adapter(self, receiver, method, state):
        """Capture the native call/apply adapter before argument evaluation."""
        owners = (_ARRAY_FILL, ('builtin', 'Function.prototype'), ('builtin', 'Object.prototype'))
        proven = (method in {'call', 'apply'} and _refs(receiver) == {_ARRAY_FILL}
                  and not frozenset(receiver) and not getattr(receiver, 'absent', False)
                  and not getattr(receiver, 'scalar_alternative', False)
                  and _METHOD_LOOKUP_CONTRACT not in state.heap.get(('builtin', 'Array.prototype'), {})
                  and not any(key in state.heap.get(owner, {}) for owner in owners
                              for key in (method, None, '__proto__', *_HEAP_METADATA)))
        return ('array-fill-' + method if proven else 'array-fill-unknown'), receiver, method

    def array_postfix(self, fact, cursor, end, state, *, update_prefix=False):
        """Retain evaluated receivers through native array calls and selectors."""
        code = self.scope.code
        while cursor < end:
            selectors, selected_end = self.selectors(cursor, end, stop_at_call=True)
            receiver = None
            for key, computed in selectors:
                selected = self.value(*computed, state) if computed is not None else frozenset()
                unknown = not _refs(fact) or bool(frozenset(fact))
                receiver = fact
                fact = self.property(fact, key, state)
                if unknown:
                    fact = _join(fact, selected)
            cursor = selected_end
            if (self.engine.has_property_key_updates and receiver is not None
                    and (_KEY_UPDATE.match(code[cursor:end].lstrip())
                         or update_prefix and not code[cursor:end].strip(' \t\r\n;'))
                    and (getattr(fact, 'key_value', None) is not None or key is None)):
                # The receiver has already run exactly once. Keep its actual
                # identity when a following update invalidates a scalar key.
                self.write_property(receiver, key, _Fact(fact, _refs(fact), key_value=None), state)
            if _ARRAY_FILL in _refs(fact):
                borrowed = re.match(r'\s*\.\s*(call|apply|bind)\s*\(', code[cursor:end])
                if borrowed is not None:
                    opening = cursor + borrowed.end() - 1
                    closing = self.pairs.get(opening)
                    if closing is None or closing >= end:
                        self.incomplete.add('Array.fill borrowed callable is incomplete')
                        break
                    bmethod = borrowed.group(1)
                    arguments = [(left, right) for left, right in _chunks(code, opening + 1, closing)
                                 if self.engine.code[left:right].strip()]
                    native = self.native_fill_adapter(fact, bmethod, state)
                    values, prepared, ranges = self.evaluate_call_arguments(native, arguments, state)
                    fact = self.mutation_call(native, ranges, values, state, prepared, location=cursor)
                    cursor = closing + 1
                    continue
            map_call = re.match(r'\s*\.\s*([A-Za-z_$][\w$]*)\s*\(', code[cursor:end])
            if map_call is not None and any(_map_ref(ref) for ref in _refs(fact)):
                opening = cursor + map_call.end() - 1
                closing = self.pairs.get(opening)
                if closing is None or closing >= end:
                    self.incomplete.add('Map postfix call is incomplete')
                    break
                method = map_call.group(1)
                native = self.map_method_target(fact, method, state)
                arguments = [(left, right) for left, right in _chunks(code, opening + 1, closing)
                             if self.engine.code[left:right].strip()]
                callback = (self.callable(*arguments[0], state)
                            if method == 'forEach' and arguments else None)
                values, prepared, ranges = self.evaluate_call_arguments(native, arguments, state)
                if native is None:
                    self.incomplete.add('Map postfix requires a known native method')
                    self.mark_array_write_contracts(fact, state, recursive=True, objects=True)
                    fact = self.materialize(_join(fact, *values), state)
                else:
                    fact = self.mutation_call(native, ranges, values, state, prepared,
                                              location=cursor, callback=callback)
                cursor = closing + 1
                continue
            match = re.match(r'\s*\.\s*(splice|copyWithin|flat|flatMap|map|forEach|reduce|reduceRight|some|every|filter|find|findIndex|findLast|findLastIndex|slice|concat|sort|toSorted|toReversed|toSpliced|with|at|fill)\s*\(', code[cursor:end])
            if match is None:
                break
            opening = cursor + match.end() - 1
            closing = self.pairs.get(opening)
            if closing is None or closing >= end:
                self.incomplete.add(f'Array.{match.group(1)} postfix call is incomplete')
                break
            method = match.group(1)
            native = self.native_array_target(fact, method, state)
            arguments = [(left, right) for left, right in _chunks(code, opening + 1, closing)
                         if self.engine.code[left:right].strip()]
            callback = self.callable(*arguments[0], state) if arguments else None
            values, prepared, ranges = self.evaluate_call_arguments(native, arguments, state)
            if native is None:
                if callback is not None:
                    self.engine.escaped_callbacks.add(callback)
                self.incomplete.add(f'Array.{method} postfix requires a known native receiver method')
                fact = self.materialize(_join(fact, *values), state)
            else:
                fact = self.mutation_call(native, ranges, values, state, prepared,
                                          location=cursor, callback=callback)
            cursor = closing + 1
        return fact, cursor

    def object_projection(self, method, prepared, state, location, *, arguments=()):
        """Copy finite own properties, retaining value aliases and clean keys."""
        if method == 'assign':
            # Captured and borrowed native identities share the ordinary
            # mutation transfer, including target aliases and write contracts.
            return self.mutation_call(('object', frozenset(), method), arguments, [],
                                      state, prepared, location=location)
        if method == 'fromEntries':
            return self.object_from_entries(prepared, state, location)
        if method == 'groupBy':
            return self.object_group_by(arguments, prepared, state, location)
        actual, uncertain, _missing, kinds = prepared
        if uncertain is not None:
            self.incomplete.add(f'Object.{method} requires known argument positions')
            return self.materialize(_join(*(value for value, _ in actual)), state)
        if not actual or kinds.get(0) in {'null', 'undefined'} or re.match(r'new\s+', self.engine.text[location:]):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        source = actual[0][0]
        refs = _refs(source)
        orders = {ref: self.own_property_keys(ref, state) for ref in refs}
        if (not refs or frozenset(source) or getattr(source, 'absent', False)
                or getattr(source, 'scalar_alternative', False) or any(keys is None for keys in orders.values())):
            if method == 'keys':
                # A computed or descriptor-defined property can introduce an
                # attacker-controlled name even when every value is clean.
                if any(any(key in state.heap.get(ref, {}) for key in (
                           None, '__proto__', _METHOD_LOOKUP_CONTRACT)) for ref in refs):
                    self.incomplete.add('Object.keys requires known ordinary enumerable own properties')
                # Carry the input's provenance without certifying clean keys
                # or creating a precise array. The captured native does not
                # expose the global Object constructor to an opaque callee.
                return self.materialize(source, state)
            self.incomplete.add(f'Object.{method} requires known ordinary enumerable own properties and order')
            return self.materialize(source, state)

        def install(ref, items, branch):
            self.engine.budget.spend(1 + len(items))
            slots, length = {str(index): value for index, value in enumerate(items)}, len(items)
            previous = branch.heap.get(ref)
            order = ()
            if previous is not None:
                slots = {key: _alternatives(previous.get(key, _ABSENT), slots.get(key, _ABSENT))
                         for key in previous.keys() | slots.keys()}
                branch.weak_refs.add(ref)
                if branch.array_lengths.get(ref) != length:
                    length = None
                if branch.own_orders.get(ref) != order:
                    order = None
            branch.heap[ref], branch.array_lengths[ref] = slots, length
            branch.own_orders[ref] = order
            return _Fact(refs=(ref,))

        result = (self.scope, location, 'object-' + method)
        branches = []
        for parent, keys in orders.items():
            branch, items = state.copy(), []
            for index, key in enumerate(keys):
                name = (_Fact(non_array=True, key_value=key) if self.engine.tracks_property_keys
                        else frozenset())
                value = name if method == 'keys' else branch.heap[parent][key]
                if method == 'entries':
                    value = install((self.scope, location, 'object-entry', index), [name, value], branch)
                items.append(value)
            install(result, items, branch)
            branches.append(branch)
        self.replace_state(state, _join_states(*branches))
        return _Fact(refs=(result,))

    def map_reachable(self, fact, state):
        """Recognize native storage or callables hidden in an escaping value."""
        pending, seen = list(_refs(fact)), set()
        while pending:
            ref = pending.pop()
            if ref in seen:
                continue
            seen.add(ref)
            slots = state.heap.get(ref, {})
            target = _function_scope(ref)
            captures = self.engine.capture_keys.get(target, ()) if target is not None else ()
            self.engine.budget.spend(1 + len(slots) + len(captures))
            if _map_ref(ref) or ref == _MAP or ref in _MAP_METHODS:
                return True
            for value in (*slots.values(), *(_cell_value(key, state) for key in captures)):
                pending.extend(_refs(value) - seen)
        return False

    @staticmethod
    def map_key(value, kind=None):
        """Prove a finite primitive SameValueZero key without coercion."""
        if value is _ABSENT or kind in {'null', 'undefined'} and not _refs(value):
            return ('undefined', 'undefined') if value is _ABSENT else (kind, kind)
        key, key_type = getattr(value, 'key_value', None), getattr(value, 'key_type', None)
        if (key is not None and key_type is not None and not frozenset(value) and not _refs(value)
                and not getattr(value, 'absent', False) and not getattr(value, 'scalar_alternative', False)):
            return key_type, key
        return None

    def write_map_entry(self, data, key, value, state, *, optional=False):
        """Keep Map insertion order separate from ordinary property order."""
        orders = {}
        refs = _refs(data)
        strong = len(refs) == 1 and not refs & state.weak_refs and not optional
        for ref in refs:
            slots = state.heap.get(ref, {})
            order = state.own_orders.get(ref)
            prior = slots.get(key, slots.get(None, _ABSENT))
            if key is None or not strong or getattr(prior, 'absent', False) and prior is not _ABSENT:
                order = None
            elif order is not None and key not in order:
                order = (*order, key)
            orders[ref] = order
            if _MAP_ITERATING in slots and (key is None or getattr(prior, 'absent', False)):
                slots[_MAP_ITERATING] = _Fact(non_array=True, key_value='changed')
                self.incomplete.add('Map.forEach structural mutation requires live entry iteration semantics')
        self.write_property(data, key, value, state, optional=optional)
        state.own_orders.update(orders)

    def map_construct(self, prepared, state, location):
        """Allocate native entry storage separately from ordinary properties.

        Finite native array inputs are consumed after all call arguments.
        Entries retain shallow values; key type and last-write order remain
        distinct from JavaScript property enumeration and string coercion.
        """
        actual, uncertain, _missing, kinds = prepared
        values = [value for value, _absent in actual]
        if location is None or not re.match(r'new\s+', self.engine.text[location:]):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        result, data = (self.scope, location, 'map'), (self.scope, location, 'map-data')
        previous = state.heap.get(data)
        state.heap[data] = {} if previous is None else dict(previous)
        if previous is None:
            state.own_orders[data] = ()
        if previous is not None:
            state.weak_refs.update((result, data))
        state.heap.setdefault(result, {})[_MAP_DATA] = _Fact(refs=(data,))
        state.own_orders.setdefault(result, ())
        receiver = _Fact(refs=(result,))
        constructor = state.heap.get(_MAP, {})
        if (_refs(constructor.get('prototype', _ABSENT)) != {('builtin', 'Map.prototype')}
                or any(key in constructor for key in (None, '__proto__', *_HEAP_CONTRACTS))):
            self.incomplete.add('Map construction requires a proven native prototype')
        first = values[0] if values else _ABSENT
        if uncertain is None and (not values or kinds.get(0) in {'null', 'undefined'}):
            return receiver
        if uncertain is None and kinds.get(0) == 'noniterable' and not _refs(first):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        adder = self.property(receiver, 'set', state)
        refs = _refs(first)
        if (uncertain is not None or _refs(adder) != {('builtin', 'Map.prototype.set')}
                or frozenset(adder) or getattr(adder, 'absent', False)
                or not refs or frozenset(first) or getattr(first, 'absent', False)
                or getattr(first, 'scalar_alternative', False)
                or any(state.array_lengths.get(ref) is None for ref in refs)
                or not self.ordinary_spread_iterator(refs, state)):
            self.incomplete.add('Map construction requires a finite native iterable and native set adder')
            self.write_map_entry(_Fact(refs=(data,)), None, self.materialize(first, state), state)
            self.throws.append((frozenset(), state.copy()))
            return receiver
        branches = []
        for parent in refs:
            branch, throws = state.copy(), False
            length = branch.array_lengths[parent]
            self.engine.budget.spend(1 + length)
            for index in range(length):
                entry = branch.heap[parent].get(str(index), _ABSENT)
                entries = _refs(entry)
                if not entries and (entry is _ABSENT or getattr(entry, 'non_array', False)):
                    self.throws.append((frozenset(), branch.copy()))
                    throws = True
                    break
                if (not entries or frozenset(entry) or getattr(entry, 'absent', False)
                        or getattr(entry, 'scalar_alternative', False)
                        or not self.ordinary_heap_object(entry, branch)
                        or not self.ordinary_spread_iterator(entries, branch)
                        or any(_OPAQUE_CALLABLE in _refs(branch.heap[ref].get(key, _ABSENT))
                               for ref in entries for key in ('0', '1'))):
                    self.incomplete.add('Map entries require ordinary readable key and value properties')
                    self.write_map_entry(_Fact(refs=(data,)), None, self.materialize(entry, branch), branch)
                    self.throws.append((frozenset(), branch.copy()))
                    break
                keys = [self.map_key(branch.heap[ref].get('0', _ABSENT)) for ref in entries]
                key = keys[0] if keys and all(key == keys[0] for key in keys) else None
                value = _alternatives(*(branch.heap[ref].get('1', frozenset()) for ref in entries))
                if key is None:
                    self.incomplete.add('Map key equality requires a proven finite primitive key')
                self.write_map_entry(_Fact(refs=(data,)), key, value, branch)
            if not throws:
                branches.append(branch)
        if not branches:
            raise _NoNormalCompletion
        self.replace_state(state, _join_states(*branches))
        return receiver

    def map_method_target(self, receiver, method, state):
        target = self.property(receiver, method, state)
        natives = _refs(target) & _MAP_METHODS.keys()
        if natives:
            proven = (len(natives) == 1 and _refs(target) == natives and not frozenset(target)
                      and not getattr(target, 'absent', False)
                      and not getattr(target, 'scalar_alternative', False))
            return ('map' if proven else 'map-unknown'), receiver, (
                _MAP_METHODS[next(iter(natives))] if len(natives) == 1 else method)
        if (any(_map_ref(ref) for ref in _refs(receiver))
                and not any(_function_scope(ref) is not None for ref in _refs(target))):
            return 'map-unknown', receiver, method
        return None

    def map_for_each(self, receiver, arguments, prepared, state, location, callback):
        """Visit finite native entries using ordinary local call summaries.

        Values are read immediately before each call and keys keep their
        primitive type. Nested object writes and replacement of existing
        values are supported. Adding/removing entries during a callback has
        explicit incomplete status; a snapshot must not claim native live
        iteration or erase already established callback effects.
        """
        actual, uncertain, _missing, kinds = prepared
        values = [value for value, _absent in actual]
        if (not actual or kinds.get(0) in {'null', 'undefined', 'noniterable'}
                or getattr(values[0], 'non_array', False)):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        callee = _function_target(values[0])
        refs = _refs(receiver)
        if (uncertain is not None or callee is None or callee.generator or callee.asynchronous
                or self.escaped_callable(callee) or getattr(values[0], 'absent', False)
                or getattr(values[0], 'scalar_alternative', False)):
            self.escape_callbacks(values, state)
            self.incomplete.add('Map.forEach requires a selected synchronous callback')
            return _Fact(non_array=True, key_value='undefined', key_type='undefined')
        if (not refs or any(not _map_ref(ref) for ref in refs) or frozenset(receiver)
                or getattr(receiver, 'absent', False) or getattr(receiver, 'scalar_alternative', False)):
            self.escape_callbacks(values, state)
            self.incomplete.add('Map.forEach requires known native storage')
            return _Fact(non_array=True, key_value='undefined', key_type='undefined')
        this_arg = values[1] if len(values) > 1 else frozenset()
        unknown_this = (not callee.arrow and (not _refs(this_arg) or frozenset(this_arg)
                or getattr(this_arg, 'absent', False) or getattr(this_arg, 'scalar_alternative', False))
                and any(re.search(r'\bthis\b', callee.code[left:right]) for left, right in (
                    (callee.body_start, callee.body_end),
                    *(default for _, _, default, _ in callee.params if default is not None))))
        if callee.name and not callee.declaration and not callee.arrow:
            self_name = re.compile(r'(?<![\w$.])' + re.escape(callee.name) + r'\b')
            if any(self.engine.lexical_binding(callee, callee.name, callee.body_start + match.start())[0]
                   is not callee for match in self_name.finditer(callee.code[callee.body_start:callee.body_end])):
                self.engine.escaped_callbacks.add(callee)
                self.incomplete.add('Map.forEach named callback self-reference requires supported lexical binding')
        self.engine.dependents[(callee, self.rule)][self.scope] = None
        if (arguments and arguments[0] is not None and callee.parent is self.scope
                and arguments[0][0] <= callee.start < callee.end <= arguments[0][1]):
            self.engine.modeled_callbacks.add(callee)
            if callback is not callee:
                self.engine.escaped_callbacks.add(callee)

        def release_marker(branch, data, previous):
            slots = branch.heap.get(data, {})
            changed = getattr(slots.get(_MAP_ITERATING), 'key_value', None) != 'active'
            if previous is None:
                slots.pop(_MAP_ITERATING, None)
            else:
                slots[_MAP_ITERATING] = _Fact(non_array=True, key_value='changed') if changed else previous

        branches = []
        for ref in refs:
            branch = state.copy()
            storage = _refs(branch.heap.get(ref, {}).get(_MAP_DATA, frozenset()))
            data = next(iter(storage)) if len(storage) == 1 else None
            slots = branch.heap.get(data, {})
            order = branch.own_orders.get(data)
            if (data is None or order is None or None in slots or data in branch.weak_refs
                    or any(marker in slots for marker in _HEAP_CONTRACTS)
                    or any(getattr(slots.get(key, _ABSENT), 'absent', False) for key in order)):
                self.engine.escaped_callbacks.add(callee)
                self.incomplete.add('Map.forEach requires finite entries with known insertion order')
                branches.append(branch)
                continue
            if order and unknown_this:
                self.engine.escaped_callbacks.add(callee)
                self.incomplete.add('Map.forEach callback requires a known this receiver')
                branches.append(branch)
                continue
            marker = slots.get(_MAP_ITERATING)
            slots[_MAP_ITERATING] = _Fact(non_array=True, key_value='active')
            selected = _Fact(refs=(ref,))
            for index, key in enumerate(order):
                self.engine.budget.spend(1 + len(branch.heap[data]))
                value = branch.heap[data].get(key, _ABSENT)
                if value is _ABSENT:
                    continue
                key_value = _Fact(non_array=True, key_value=key[1], key_type=key[0])
                supplied, missing, input_kinds = [], set(), {2: 'present'}
                for position, item in enumerate((value, key_value)):
                    undefined = getattr(item, 'key_type', None) == 'undefined'
                    unknown = not _refs(item) and getattr(item, 'key_value', None) is None
                    supplied.append((item, undefined or unknown))
                    if undefined:
                        input_kinds[position] = 'undefined'
                    elif unknown:
                        missing.add(position)
                        if position < len(callee.params) and callee.params[position][2] is not None:
                            self.incomplete.add('Map.forEach value default requires a known undefined or present value')
                    else:
                        input_kinds[position] = 'present'
                supplied.append((selected, False))
                self.engine.import_captures(callee, branch, self.rule)
                call_site = (location, 'map-forEach-entry', index)
                bound = self.bind(callee, (supplied, None, missing, input_kinds),
                                  branch, call_site, receiver=this_arg)
                _returned, effects, normal, thrown, exceptional, incomplete = self.engine.heap_call(
                    callee, self.rule, call_site, bound, branch)
                self.incomplete.update(incomplete)
                for (position, label), fact in effects.items():
                    self.effect(position, label, fact)
                if exceptional is not None:
                    release_marker(exceptional, data, marker)
                    self.throws.append((thrown, exceptional))
                if not normal:
                    branch = None
                    break
                if (getattr(branch.heap.get(data, {}).get(_MAP_ITERATING), 'key_value', None) != 'active'
                        or branch.own_orders.get(data) != order
                        or any(name in branch.heap.get(data, {}) for name in (None, *_HEAP_CONTRACTS))):
                    self.incomplete.add('Map.forEach structural mutation requires live entry iteration semantics')
                    self.engine.escaped_callbacks.add(callee)
                    break
            if branch is not None:
                release_marker(branch, data, marker)
                branches.append(branch)
        if not branches:
            raise _NoNormalCompletion
        self.replace_state(state, _join_states(*branches))
        return _Fact(non_array=True, key_value='undefined', key_type='undefined')

    def map_operation(self, receiver, method, prepared, state, location, *, arguments=(), callback=None):
        actual, uncertain, _missing, kinds = prepared
        values = [value for value, _absent in actual]
        refs = _refs(receiver)
        maps = {ref for ref in refs if _map_ref(ref)}
        if ((location is not None and re.match(r'new\s+', self.engine.text[location:]))
                or not maps and (refs or getattr(receiver, 'non_array', False))):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        if method == 'forEach':
            return self.map_for_each(receiver, arguments, prepared, state, location, callback)
        known = (bool(maps) and maps == refs and not frozenset(receiver)
                 and not getattr(receiver, 'absent', False)
                 and not getattr(receiver, 'scalar_alternative', False))
        data = _join(*(state.heap.get(ref, {}).get(_MAP_DATA, frozenset()) for ref in maps))
        if (not known or not _refs(data) or uncertain is not None
                or any(marker in state.heap.get(ref, {}) for ref in _refs(data)
                       for marker in _HEAP_CONTRACTS)):
            self.incomplete.add('Map operation requires known native storage and argument positions')
            known = False
        first = values[0] if values else _ABSENT
        key = self.map_key(first, kinds.get(0)) if uncertain != 0 else None
        if method != 'clear' and key is None:
            self.incomplete.add('Map key equality requires a proven finite primitive key')
        if method == 'set':
            value = values[1] if len(values) > 1 else frozenset()
            if uncertain is not None:
                value = _join(*values[uncertain:])
            self.write_map_entry(data, key, value, state, optional=not known)
            return receiver
        if method == 'get':
            return self.property(data, key, state)
        if method in {'delete', 'clear'}:
            strong = (known and len(maps) == 1 and len(_refs(data)) == 1
                      and not (maps | _refs(data)) & state.weak_refs)
            for ref in _refs(data):
                slots = state.heap.get(ref, {})
                selected = [key] if method == 'delete' and key is not None else list(slots)
                if method == 'delete' and key is None:
                    continue  # an unknown removal cannot certify any entry absent
                removed = any(name not in _HEAP_METADATA and slots.get(name, _ABSENT) is not _ABSENT
                              for name in selected)
                if removed and _MAP_ITERATING in slots:
                    slots[_MAP_ITERATING] = _Fact(non_array=True, key_value='changed')
                    self.incomplete.add('Map.forEach structural mutation requires live entry iteration semantics')
                for name in selected:
                    if name not in _HEAP_METADATA:
                        old = slots.get(name, slots.get(None, _ABSENT))
                        slots[name] = _ABSENT if strong else _alternatives(old, _ABSENT)
                order = state.own_orders.get(ref)
                if removed:
                    state.own_orders[ref] = (tuple(name for name in order if name not in selected)
                                            if strong and order is not None else None)
            if method == 'clear':
                return _Fact(non_array=True, key_value='undefined', key_type='undefined')
        return _Fact(non_array=True)  # has/delete expose Booleans, never stored contents

    def object_from_entries(self, prepared, state, location):
        """Construct an ordinary object from finite, proven native entries.

        Entry reads use the current heap, including key reassignments and
        shallow aliases. Literal key proofs never come from allocation source
        text, which can be stale after a helper or later argument writes.
        """
        actual, uncertain, _missing, kinds = prepared
        if uncertain is not None:
            self.incomplete.add('Object.fromEntries requires known argument positions')
            return self.materialize(_join(*(value for value, _ in actual)), state)
        if not actual or kinds.get(0) in {'null', 'undefined'} or re.match(r'new\s+', self.engine.text[location:]):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        source = actual[0][0]
        refs = _refs(source)
        if (not refs or frozenset(source) or getattr(source, 'absent', False)
                or getattr(source, 'scalar_alternative', False)
                or any(state.array_lengths.get(ref) is None for ref in refs)
                or not self.ordinary_spread_iterator(refs, state)):
            self.incomplete.add('Object.fromEntries requires a finite ordinary native iterable')
            return self.materialize(source, state)
        result = (self.scope, location, 'object-from-entries')
        branches = []
        for parent in refs:
            branch, slots, order, throws = state.copy(), {}, [], False
            length = branch.array_lengths[parent]
            self.engine.budget.spend(1 + length)
            for index in range(length):
                entry = branch.heap[parent].get(str(index), _ABSENT)
                entries = _refs(entry)
                if not entries and (entry is _ABSENT or getattr(entry, 'non_array', False)):
                    # Iterator holes yield undefined; primitive entries throw
                    # before any result object can escape the native call.
                    self.throws.append((frozenset(), branch.copy()))
                    throws = True
                    break
                if (not entries or frozenset(entry) or getattr(entry, 'absent', False)
                        or getattr(entry, 'scalar_alternative', False)
                        or any(ref[0] == 'builtin' or _function_scope(ref) is not None for ref in entries)
                        or any(_OPAQUE_CALLABLE in _refs(branch.heap[ref].get(key, _ABSENT))
                               for ref in entries for key in ('0', '1'))
                        or not self.ordinary_spread_iterator(entries, branch)):
                    self.incomplete.add('Object.fromEntries entry reads require ordinary object properties')
                    return self.materialize(source, state)
                keys, values = [], []
                for ref in entries:
                    self.engine.budget.spend(1 + len(branch.heap[ref]))
                    key = branch.heap[ref].get('0', _ABSENT)
                    key_value = 'undefined' if key is _ABSENT else getattr(key, 'key_value', None)
                    if (key_value is None or key_value == '__proto__' or frozenset(key) or _refs(key)
                            or getattr(key, 'absent', False) and key is not _ABSENT):
                        self.incomplete.add('Object.fromEntries key requires a known primitive property value')
                        return self.materialize(source, state)
                    keys.append(key_value)
                    value = branch.heap[ref].get('1', _ABSENT)
                    values.append(frozenset() if value is _ABSENT else value)
                if len(set(keys)) != 1:
                    self.incomplete.add('Object.fromEntries entry alternatives require an unambiguous key')
                    return self.materialize(source, state)
                key = keys[0]
                value = _alternatives(*values)
                # CreateDataProperty creates an own slot even for undefined;
                # duplicate keys replace values without changing insertion order.
                slots[key] = _Fact(value, _refs(value), absent=False)
                if self.array_index(key) is None and key not in order:
                    order.append(key)
            if throws:
                continue
            previous = branch.heap.get(result)
            own_order = tuple(order)
            if previous is not None:
                slots = {key: _alternatives(previous.get(key, _ABSENT), slots.get(key, _ABSENT))
                         for key in previous.keys() | slots.keys()}
                branch.weak_refs.add(result)
                if branch.own_orders.get(result) != own_order:
                    own_order = None
            branch.heap[result] = slots
            branch.own_orders[result] = own_order
            branches.append(branch)
        if not branches:
            raise _NoNormalCompletion
        self.replace_state(state, _join_states(*branches))
        return _Fact(refs=(result,))

    def object_group_by(self, arguments, prepared, state, location):
        """Group live native array iteration without losing element identity.

        The callback receives the pre-call element and its numeric index.
        Only proven primitive keys avoid user-defined coercion. Result slots
        are own data properties on a fresh null-prototype object, including
        names such as __proto__; grouped arrays retain the original values.
        """
        actual, uncertain, _missing, kinds = prepared
        values = [value for value, _ in actual]
        if uncertain is not None:
            self.escape_callbacks(values, state)
            self.incomplete.add('Object.groupBy requires known argument positions')
            return self.materialize(_join(*values), state)
        if (len(actual) < 2 or kinds.get(0) in {'null', 'undefined', 'noniterable'}
                or kinds.get(1) in {'null', 'undefined', 'noniterable'}
                or getattr(actual[1][0], 'non_array', False)
                or re.match(r'new\s+', self.engine.text[location:])):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        source, mapper = values[:2]
        refs, callee = _refs(source), _function_target(mapper)
        if (not refs or frozenset(source) or getattr(source, 'absent', False)
                or getattr(source, 'scalar_alternative', False)
                or any(state.array_lengths.get(ref) is None for ref in refs)
                or not self.ordinary_spread_iterator(refs, state)):
            self.escape_callbacks((mapper,), state)
            self.incomplete.add('Object.groupBy requires a finite ordinary native array iterator')
            return self.materialize(source, state)
        if (callee is None or callee.generator or callee.asynchronous or self.escaped_callable(callee)
                or getattr(mapper, 'absent', False) or getattr(mapper, 'scalar_alternative', False)):
            self.escape_callbacks((mapper,), state)
            self.incomplete.add('Object.groupBy requires a selected synchronous callback')
            return self.materialize(source, state)
        if not callee.arrow and re.search(r'\bthis\b', callee.code[callee.body_start:callee.body_end]):
            self.incomplete.add('Object.groupBy callback this requires unsupported receiver semantics')
            return self.materialize(source, state)
        if callee.name and not callee.declaration and not callee.arrow:
            self_name = re.compile(r'(?<![\w$.])' + re.escape(callee.name) + r'\b')
            if any(self.engine.lexical_binding(callee, callee.name, callee.body_start + match.start())[0]
                   is not callee for match in self_name.finditer(callee.code[callee.body_start:callee.body_end])):
                self.engine.escaped_callbacks.add(callee)
                self.incomplete.add('Object.groupBy named callback self-reference requires unsupported lexical binding semantics')
                return self.materialize(source, state)
        self.engine.dependents[(callee, self.rule)][self.scope] = None
        if (len(arguments) > 1 and arguments[1] is not None and callee.parent is self.scope
                and arguments[1][0] <= callee.start < callee.end <= arguments[1][1]):
            self.engine.modeled_callbacks.add(callee)
            if self.callable(*arguments[1], state) is not callee:
                self.engine.escaped_callbacks.add(callee)

        def install(ref, slots, branch, *, length=None, order=()):
            self.engine.budget.spend(1 + len(slots))
            previous = branch.heap.get(ref)
            if previous is not None:
                slots = {key: _alternatives(previous.get(key, _ABSENT), slots.get(key, _ABSENT))
                         for key in previous.keys() | slots.keys()}
                branch.weak_refs.add(ref)
                if branch.array_lengths.get(ref) != length:
                    length = None
                if branch.own_orders.get(ref) != order:
                    order = None
            branch.heap[ref] = slots
            if ref[2] == 'object-group-by-array':
                branch.array_lengths[ref] = length
            branch.own_orders[ref] = order
            return _Fact(refs=(ref,))

        result = (self.scope, location, 'object-group-by')
        branches, returned = [], []
        for parent in refs:
            branch, groups, seen, cursor, incomplete = state.copy(), {}, [], 0, False
            selected = _Fact(refs=(parent,))
            while True:
                slots = branch.heap[parent]
                self.engine.budget.spend(1 + len(slots))
                length = branch.array_lengths.get(parent)
                if length is None or not self.ordinary_spread_iterator((parent,), branch):
                    self.incomplete.add('Object.groupBy callback changed the live iterator extent or property protocol')
                    incomplete = True
                    break
                if cursor >= length:
                    break
                value = self.property(selected, str(cursor), branch)
                seen.append(value)
                throw_count = len(self.throws)
                try:
                    key_fact = self.array_callback(
                        callee, value, selected, frozenset(), branch,
                        (location, 'group-by-index', cursor), 'groupBy',
                        element_undefined=str(cursor) not in slots, element_index=cursor)
                except _NoNormalCompletion:
                    # Reflected iterator-prototype return hooks are outside
                    # the ordinary array model. Do not certify their absence
                    # when an abrupt callback requires IteratorClose.
                    self.incomplete.add('Object.groupBy abrupt callback requires unsupported iterator closing semantics')
                    branch = None
                    break
                if len(self.throws) != throw_count:
                    self.incomplete.add('Object.groupBy abrupt callback requires unsupported iterator closing semantics')
                key = getattr(key_fact, 'key_value', None)
                if key is None or frozenset(key_fact) or _refs(key_fact) or getattr(key_fact, 'absent', False):
                    self.incomplete.add('Object.groupBy key requires a known primitive property value')
                    seen.append(key_fact)  # Unknown property names still carry source provenance.
                    self.throws.append((self.materialize(key_fact, branch), branch.copy()))
                    incomplete = True
                    break
                groups.setdefault(key, []).append(value)
                cursor += 1
                remaining = branch.array_lengths.get(parent)
                if remaining is not None and remaining - cursor > self.engine.budget.remaining:
                    self.incomplete.add('Object.groupBy remaining index visits exceed the taint work limit')
                    incomplete = True
                    break
            if branch is None:
                continue
            if incomplete:
                returned.append(self.materialize(_join(source, *seen), branch))
            else:
                slots = {key: install((self.scope, location, 'object-group-by-array', key),
                                      {str(index): _Fact(value, _refs(value), absent=False)
                                       for index, value in enumerate(elements)}, branch, length=len(elements))
                         for key, elements in groups.items()}
                order = tuple(key for key in groups if self.array_index(key) is None)
                returned.append(install(result, slots, branch, order=order))
            branches.append(branch)
        if not branches:
            raise _NoNormalCompletion
        self.replace_state(state, _join_states(*branches))
        return _alternatives(*returned)

    def borrowed_projection(self, method, prepared, state, location, *, list_index, arguments=()):
        """Ignore thisArg, but retain every argument's evaluated side effects."""
        if location is not None and re.match(r'new\s+', self.engine.text[location:]):
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        actual, uncertain, missing, kinds = prepared
        values = [value for value, _absent in actual]
        if uncertain is not None:
            self.incomplete.add(f'Object.{method} requires known adapter argument positions')
            return self.materialize(_join(*values), state)
        if list_index is None:
            shifted = (actual[1:], None, {i - 1 for i in missing if i > 0},
                       {i - 1: kind for i, kind in kinds.items() if i > 0})
            return self.object_projection(method, shifted, state, location, arguments=arguments[1:])

        # apply reads the array-like arguments after evaluating all outer
        # arguments. A getter at a later index could mutate the first object
        # before projection, even though the native ignores extra arguments.
        if len(actual) <= list_index or kinds.get(list_index) in {'null', 'undefined'}:
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        arglist = values[list_index]
        refs = _refs(arglist)
        if (refs and not frozenset(arglist) and not getattr(arglist, 'scalar_alternative', False)
                and not getattr(arglist, 'absent', False) and self.ordinary_spread_iterator(refs, state)
                # Engines impose implementation-specific call argument limits.
                # Bound this proof rather than certifying that an enormous
                # sparse arguments array reaches the target without throwing.
                and all(state.array_lengths.get(ref) is not None and state.array_lengths[ref] <= 1024
                        for ref in refs)):
            if method == 'assign':
                # Unlike a projection, assign consumes every source in order.
                # Read the live vector only after all adapter arguments ran;
                # a trailing argument may replace an earlier indexed value.
                branches, returned = [], []
                for ref in refs:
                    branch, slots = state.copy(), state.heap[ref]
                    length = state.array_lengths[ref]
                    self.engine.budget.spend(1 + length)
                    spans = self.fill_argument_spans(arguments, list_index, ref, state)
                    supplied, supplied_kinds = [], {}
                    for index in range(length):
                        value = slots.get(str(index), _ABSENT)
                        absent = value is _ABSENT
                        if absent:
                            value = frozenset()
                            supplied_kinds[index] = 'undefined'
                        elif index < len(spans) and spans[index] is not None:
                            left, right = spans[index]
                            raw = self.engine.text[left:right].strip().strip('() \t\r\n')
                            if raw == 'null':
                                supplied_kinds[index] = 'null'
                            elif raw == 'undefined' and self.global_undefined(left):
                                supplied_kinds[index] = 'undefined'
                        supplied.append((value, absent))
                    try:
                        value = self.object_projection(
                            method, (supplied, None, set(), supplied_kinds), branch,
                            location, arguments=[None] * length)
                    except _NoNormalCompletion:
                        continue
                    returned.append(value)
                    branches.append(branch)
                if not branches:
                    raise _NoNormalCompletion
                self.replace_state(state, _join_states(*branches))
                return _alternatives(*returned)
            if method == 'groupBy':
                # Values come from the live argument array after all outer
                # arguments ran. Source spans only classify an inline callback;
                # never execute the array expression a second time.
                ranges = ()
                if len(arguments) > list_index and arguments[list_index] is not None:
                    left, right = arguments[list_index]
                    text, code = self.engine.text, self.scope.code
                    while left < right and text[left].isspace():
                        left += 1
                    while right > left and text[right - 1].isspace():
                        right -= 1
                    while code[left:left + 1] == '(' and self.pairs.get(left) == right - 1:
                        left, right = left + 1, right - 1
                        while left < right and text[left].isspace():
                            left += 1
                        while right > left and text[right - 1].isspace():
                            right -= 1
                    if code[left:left + 1] == '[' and self.pairs.get(left) == right - 1:
                        ranges = tuple(_chunks(code, left + 1, right - 1))
                        if any(code[begin:finish].lstrip().startswith('...') for begin, finish in ranges):
                            self.incomplete.add('Object.groupBy apply callback source spans require an ordinary argument list')
                            ranges = ()
                branches, returned = [], []
                for ref in refs:
                    branch, slots = state.copy(), state.heap[ref]
                    if (state.array_lengths[ref] < 2
                            or any(slots.get(key, _ABSENT) is _ABSENT for key in ('0', '1'))):
                        self.throws.append((frozenset(), branch))
                        continue
                    supplied = ([(slots['0'], False), (slots['1'], False)], None, set(), {})
                    try:
                        value = self.object_group_by(ranges, supplied, branch, location)
                    except _NoNormalCompletion:
                        continue
                    returned.append(value)
                    branches.append(branch)
                if not branches:
                    raise _NoNormalCompletion
                self.replace_state(state, _join_states(*branches))
                return _alternatives(*returned)
            sources = []
            for ref in refs:
                # Missing first arguments and sparse holes project undefined.
                slots = state.heap[ref]
                first = slots.get('0', _ABSENT)
                if not state.array_lengths[ref] or first is _ABSENT:
                    self.throws.append((frozenset(), state.copy()))
                else:
                    sources.append(first)
            if not sources:
                raise _NoNormalCompletion
            source = _alternatives(*sources)
            if (_refs(source) and not frozenset(source) and not getattr(source, 'absent', False)
                    and not getattr(source, 'scalar_alternative', False)):
                return self.object_projection(method, ([(source, False)], None, set(), {0: 'present'}),
                                              state, location)
        self.incomplete.add(f'Object.{method} apply requires a bounded ordinary argument array with a known object')
        self.throws.append((frozenset(), state.copy()))
        return self.materialize(arglist, state)

    @staticmethod
    def object_projection_target(value):
        refs = _refs(value)
        natives = refs & _OBJECT_CALLABLES.keys()
        if not natives:
            return None
        proven = (len(natives) == 1 and refs == natives and not frozenset(value)
                  and not getattr(value, 'absent', False) and not getattr(value, 'scalar_alternative', False))
        method = _OBJECT_CALLABLES[next(iter(natives))] if len(natives) == 1 else 'projection'
        return 'object-projection' if proven else 'object-projection-unknown', value, method

    def native_target(self, name, state):
        """Capture GetValue(callee) before arguments can replace a method."""
        receiver_name, dot, method = name.rpartition('.')
        if not dot:
            target = self.reference(name, state)
            if _MAP in _refs(target):
                proven = (_refs(target) == {_MAP} and not frozenset(target)
                          and not getattr(target, 'absent', False)
                          and not getattr(target, 'scalar_alternative', False))
                return 'map-constructor' if proven else 'map-unknown', target, 'constructor'
            natives = _refs(target) & _MAP_METHODS.keys()
            if natives:
                proven = (len(natives) == 1 and _refs(target) == natives and not frozenset(target)
                          and not getattr(target, 'absent', False)
                          and not getattr(target, 'scalar_alternative', False))
                return 'map-unbound' if proven else 'map-unknown', target, 'method'
            if _REFLECT_SET in _refs(target):
                proven = (_refs(target) == {_REFLECT_SET} and not frozenset(target)
                          and not getattr(target, 'absent', False)
                          and not getattr(target, 'scalar_alternative', False))
                return 'reflect-set' if proven else 'reflect-set-unknown', target, 'set'
            projection = self.object_projection_target(target)
            if projection is not None:
                return projection
            if _ARRAY_AT in _refs(target):
                return 'array-at-unknown', target, 'at'
            if _ARRAY_FILL in _refs(target):
                return 'array-fill-unknown', target, 'fill'
            if _ARRAY_FROM in _refs(target):
                proven = (_refs(target) == {_ARRAY_FROM} and not frozenset(target)
                          and not getattr(target, 'absent', False)
                          and not getattr(target, 'scalar_alternative', False))
                return 'array-from' if proven else 'array-from-unknown', target, 'from'
            if self.rule == 'js.taint.sql':
                if not frozenset(target) and len(_refs(target)) == 1:
                    ref = next(iter(_refs(target)))
                    if _sql_builtin_ref(ref) and ref[1].split('.')[-1] in _SQL_FACTORIES:
                        return 'sql-factory', target, ref[1].split('.')[-1]
                    if ref == ('builtin', 'drizzle.sql'):
                        return 'sql-tag', target, 'sql'
                    if _sql_builtin_ref(ref):
                        return 'sql-unknown', target, name
            return None
        parts = receiver_name.split('.')
        receiver = self.reference(parts[0], state) if dot else frozenset()
        for key in parts[1:]:
            receiver = self.property(receiver, key, state)
        refs = _refs(receiver)
        # Resolve Drizzle calls before generic property probes (including Map
        # dispatch), which deliberately mark SQL wrapper reads incomplete.
        if self.rule == 'js.taint.sql' and refs:
            if refs == {('builtin', 'drizzle.sql')} and not frozenset(receiver):
                slots = state.heap.get(('builtin', 'drizzle.sql'), {})
                if method in _SQL_FACTORIES and method not in slots and None not in slots:
                    return 'sql-factory', receiver, method
                return 'sql-unknown', receiver, method
            if any(_sql_object_ref(ref) or _sql_name_ref(ref) for ref in refs):
                return self.sql_method(receiver, method, state)
        natives = refs & _MAP_METHODS.keys()
        if natives:
            owners = (*refs, ('builtin', 'Function.prototype'), ('builtin', 'Object.prototype'))
            proven = (method == 'call' and len(natives) == 1 and refs == natives
                      and not frozenset(receiver) and not getattr(receiver, 'absent', False)
                      and not getattr(receiver, 'scalar_alternative', False)
                      and not any(key in state.heap.get(owner, {}) for owner in owners
                                  for key in (method, None, '__proto__', *_HEAP_CONTRACTS)))
            return 'map-call' if proven else 'map-unknown', receiver, (
                _MAP_METHODS[next(iter(natives))] if len(natives) == 1 else method)
        map_target = self.map_method_target(receiver, method, state)
        if map_target is not None:
            return map_target
        if _MAP in refs and method not in {'prototype'}:
            self.incomplete.add('Map constructor member invocation requires supported native semantics')
        if _REFLECT_SET in refs:
            owners = (_REFLECT_SET, ('builtin', 'Function.prototype'), ('builtin', 'Object.prototype'))
            proven = (method == 'call' and refs == {_REFLECT_SET} and not frozenset(receiver)
                      and not getattr(receiver, 'absent', False)
                      and not getattr(receiver, 'scalar_alternative', False)
                      and not any(key in state.heap.get(owner, {}) for owner in owners
                                  for key in (method, None, '__proto__', *_HEAP_METADATA)))
            return 'reflect-set-call' if proven else 'reflect-set-unknown', receiver, method
        projection = self.object_projection_target(receiver)
        if projection is not None:
            if projection[0] == 'object-projection' and method in {'call', 'apply'}:
                # GetValue of the adapter precedes evaluation of all arguments.
                owners = (*refs, ('builtin', 'Function.prototype'), ('builtin', 'Object.prototype'))
                if not any(key in state.heap.get(owner, {}) for owner in owners
                           for key in (method, None, '__proto__', *_HEAP_METADATA)):
                    return 'projection-' + method, receiver, projection[2]
            return 'object-projection-unknown', receiver, projection[2]
        if _ARRAY_AT in refs:
            return 'array-at-unknown', receiver, 'at'
        if _ARRAY_FILL in refs:
            return self.native_fill_adapter(receiver, method, state)
        if _ARRAY_FROM in refs:
            # Borrowed constructor invocation and bound receiver semantics
            # need a separate proof; the captured native must not vanish.
            return 'array-from-unknown', receiver, method
        target = self.property(receiver, method, state)
        if _REFLECT_SET in _refs(target):
            proven = (_refs(target) == {_REFLECT_SET} and not frozenset(target)
                      and not getattr(target, 'absent', False)
                      and not getattr(target, 'scalar_alternative', False))
            return 'reflect-set' if proven else 'reflect-set-unknown', target, 'set'
        if (method == 'set' and ('builtin', 'Reflect') in refs
                and not any(_function_scope(ref) is not None for ref in _refs(target))):
            return 'reflect-set-unknown', target, method
        projection = self.object_projection_target(target)
        if projection is not None:
            return projection
        if _ARRAY_AT in _refs(target):
            proven = (bool(refs) and all(ref in state.array_lengths for ref in refs)
                      and not frozenset(receiver) and not getattr(receiver, 'scalar_alternative', False)
                      and _refs(target) == {_ARRAY_AT} and not frozenset(target)
                      and not getattr(target, 'absent', False)
                      and not getattr(target, 'scalar_alternative', False))
            return ('array' if proven else 'array-at-unknown'), receiver, 'at'
        if _ARRAY_FILL in _refs(target):
            proven = (bool(refs) and all(ref in state.array_lengths for ref in refs)
                      and not frozenset(receiver)
                      and _refs(target) == {_ARRAY_FILL} and not frozenset(target)
                      and not getattr(target, 'absent', False)
                      and not getattr(target, 'scalar_alternative', False))
            return ('array' if proven else 'array-fill-unknown'), receiver, 'fill'
        if _ARRAY_FROM in _refs(target):
            ordinary = (refs == {('builtin', 'Array')} or bool(refs) and all(
                _function_scope(ref) is None and ref[0] != 'builtin'
                and not any(key in state.heap.get(ref, {}) for key in (
                    _ARRAY_WRITE_CONTRACT, _METHOD_LOOKUP_CONTRACT, '__proto__')) for ref in refs))
            proven = (ordinary and not frozenset(receiver)
                      and not getattr(receiver, 'scalar_alternative', False)
                      and _refs(target) == {_ARRAY_FROM} and not frozenset(target)
                      and not getattr(target, 'absent', False)
                      and not getattr(target, 'scalar_alternative', False))
            return 'array-from' if proven else 'array-from-unknown', target, 'from'
        object_native = (refs == {('builtin', 'Object')} and not frozenset(receiver)
                         and method not in state.heap.get(('builtin', 'Object'), {})
                         and None not in state.heap.get(('builtin', 'Object'), {}))
        if object_native and method in {'defineProperty', 'defineProperties', 'freeze',
                                        'seal', 'preventExtensions', 'setPrototypeOf'}:
            return 'object', receiver, method
        reflect_native = (refs == {('builtin', 'Reflect')} and not frozenset(receiver)
                          and method not in state.heap.get(('builtin', 'Reflect'), {})
                          and None not in state.heap.get(('builtin', 'Reflect'), {}))
        if method == 'apply' and ('builtin', 'Reflect') in refs and (
                not reflect_native or getattr(receiver, 'absent', False) or getattr(receiver, 'scalar_alternative', False)
                or any(key in state.heap.get(('builtin', 'Reflect'), {}) for key in (*_HEAP_METADATA, '__proto__'))):
            return 'reflect-unknown', receiver, method
        if reflect_native and method in {'defineProperty', 'preventExtensions', 'setPrototypeOf', 'apply'}:
            return 'reflect', receiver, method
        return self.native_array_target(receiver, method, state)

    def mutation_call(self, native, arguments, facts, state, prepared, *, location=None, callback=None):
        """Model captured native functions, preserving the live receiver heap.

        Exact lengths widen to unknown at branch/loop disagreement. No length
        counter can grow forever in the worklist, and uncertain aliases never
        receive a destructive strong update.
        """
        if native is None:
            return None
        kind, receiver, method = native
        actual, uncertain, missing, kinds = prepared
        values = [value for value, _missing in actual]
        if kind == 'map-constructor':
            return self.map_construct(prepared, state, location)
        if kind == 'map-unbound':
            self.throws.append((frozenset(), state.copy()))
            raise _NoNormalCompletion
        if kind == 'map-call':
            if uncertain == 0:
                self.incomplete.add('Map.call requires known receiver and argument positions')
                self.mark_array_write_contracts(_join(*values), state, recursive=True, objects=True)
                return self.materialize(_join(*values), state)
            if not values or kinds.get(0) in {'null', 'undefined', 'noniterable'}:
                self.throws.append((frozenset(), state.copy()))
                raise _NoNormalCompletion
            shifted = (actual[1:], None if uncertain is None else uncertain - 1,
                       {index - 1 for index in missing if index > 0},
                       {index - 1: value_kind for index, value_kind in kinds.items() if index > 0})
            return self.map_operation(values[0], method, shifted, state, location,
                                      arguments=arguments[1:], callback=callback)
        if kind == 'map':
            return self.map_operation(receiver, method, prepared, state, location,
                                      arguments=arguments, callback=callback)
        if kind == 'map-unknown':
            self.incomplete.add('Map invocation requires a known native method and supported protocol')
            self.escape_callbacks(values, state)
            self.mark_array_write_contracts(_join(receiver, *values), state, recursive=True, objects=True)
            return self.materialize(_join(receiver, *values), state)
        if kind == 'reflect' and method == 'apply' and any(
                (_MAP in _refs(value) or _refs(value) & _MAP_METHODS.keys()) for value in values):
            self.incomplete.add('Map Reflect.apply requires supported receiver and argument-list semantics')
        if kind == 'reflect-set':
            return self.reflective_set(prepared, state, location)
        if kind == 'reflect-set-call':
            if uncertain == 0:
                self.incomplete.add('Reflect.set.call requires known argument positions')
                self.mark_array_write_contracts(_join(*values), state, recursive=True, objects=True)
                return _Fact(non_array=True)
            shifted = (actual[1:], None if uncertain is None else uncertain - 1,
                       {index - 1 for index in missing if index > 0},
                       {index - 1: item_kind for index, item_kind in kinds.items() if index > 0})
            return self.reflective_set(shifted, state, location)
        if kind == 'reflect-set-unknown':
            self.incomplete.add('Reflect.set requires a proven native callable and invocation')
            self.escape_callbacks(values, state)
            if method == 'set':
                self.reflective_set(prepared, state, location, certain=False)
            else:
                self.mark_array_write_contracts(_join(*values), state, recursive=True, objects=True)
            return self.materialize(_join(*values), state)
        if kind == 'array' and (getattr(receiver, 'absent', False)
                                or getattr(receiver, 'scalar_alternative', False)):
            # The selected value need not be the modeled array. A primitive
            # can throw or invoke a different method, leaving the original
            # allocation and captured callback cells untouched. Still execute
            # the array alternative so its writes and callback sinks survive.
            self.incomplete.add(
                f'Array.{method} receiver may be absent or scalar; native dispatch is incomplete')
            unchanged, changed = state.copy(), state.copy()
            self.throws.append((frozenset(), unchanged))
            try:
                returned = self.mutation_call(
                    ('array', _Fact(refs=_refs(receiver)), method), arguments, facts, changed, prepared,
                    location=location, callback=callback)
            except _NoNormalCompletion:
                returned, changed = frozenset(), None
            self.replace_state(state, _join_states(unchanged, changed))
            # An opaque scalar method may return an argument, but the native
            # branch's returned array must retain its own allocation identity.
            return _alternatives(returned, self.materialize(_join(*values), unchanged))
        if kind == 'object-projection':
            return self.object_projection(method, prepared, state, location, arguments=arguments)
        if kind in {'projection-call', 'projection-apply'}:
            return self.borrowed_projection(method, prepared, state, location,
                                            list_index=None if kind == 'projection-call' else 1,
                                            arguments=arguments)
        if kind == 'object-projection-unknown':
            self.incomplete.add(f'Object.{method} requires a proven native callable and invocation')
            return self.materialize(_join(*values), state)
        if kind == 'array-from':
            return self.array_from(arguments, prepared, state, location, callback)
        if kind == 'array-from-unknown':
            self.escape_callbacks(values, state)
            self.incomplete.add('Array.from requires a proven native callable and ordinary constructor receiver')
            return self.materialize(_join(*values), state)
        if kind == 'array-at-unknown':
            self.incomplete.add('Array.at borrowed callable requires supported native receiver semantics')
            return self.materialize(_join(*values), state)
        if kind == 'array-fill-unknown':
            self.incomplete.add('Array.fill borrowed callable requires supported native receiver semantics')
            return self.materialize(_join(*values), state)
        if kind == 'array-fill-apply':
            return self.applied_array_fill(arguments, prepared, state, reflective=False, location=location)
        if kind == 'array-fill-call':
            if not values or (uncertain is not None and uncertain == 0):
                self.incomplete.add('Array.fill borrowed callable requires supported native receiver semantics')
                return self.materialize(_join(*values), state)
            target = values[0]
            target_refs = _refs(target)
            proven_target = (
                bool(target_refs) and all(ref in state.array_lengths for ref in target_refs)
                and not frozenset(target)
                and not getattr(target, 'absent', False)
                and not getattr(target, 'scalar_alternative', False))
            if not proven_target:
                self.incomplete.add('Array.fill borrowed callable requires supported native receiver semantics')
                return self.materialize(_join(*values), state)
            shifted_prepared = (
                actual[1:],
                None if uncertain is None else uncertain - 1,
                {index - 1 for index in missing if index > 0},
                {index - 1: item_kind for index, item_kind in kinds.items() if index > 0},
            )
            return self.array_fill(target, arguments[1:], shifted_prepared, state)
        if kind in {'reflect', 'reflect-unknown'} and method == 'apply':
            targets = values if uncertain == 0 else values[:1]
            if any(_REFLECT_SET in _refs(target) for target in targets):
                self.incomplete.add('Reflect.set requires a supported reflective invocation')
                self.escape_callbacks(values, state)
                self.mark_array_write_contracts(_join(*values), state, recursive=True, objects=True)
                return self.materialize(_join(*values), state)
            projection = self.object_projection_target(_alternatives(*targets)) if targets else None
            if projection is not None:
                if kind == 'reflect' and projection[0] == 'object-projection' and uncertain != 0:
                    return self.borrowed_projection(projection[2], prepared, state, location,
                                                    list_index=2, arguments=arguments)
                self.incomplete.add(f'Object.{projection[2]} requires a proven reflective invocation')
                return self.materialize(_join(*values), state)
            fill = _alternatives(*targets)
            if _ARRAY_FILL in _refs(fill):
                if (kind == 'reflect' and uncertain != 0 and _refs(fill) == {_ARRAY_FILL}
                        and not frozenset(fill) and not getattr(fill, 'absent', False)
                        and not getattr(fill, 'scalar_alternative', False)):
                    return self.applied_array_fill(arguments, prepared, state, reflective=True, location=location)
                self.incomplete.add('Array.fill requires a proven reflective invocation')
                return self.materialize(_join(*values), state)
            return None
        if kind == 'array' and method == 'fill':
            return self.array_fill(receiver, arguments, prepared, state)
        if kind == 'array' and method == 'copyWithin':
            return self.array_copy_within(receiver, arguments, prepared, state)
        if kind == 'array' and method == 'splice':
            return self.array_splice(receiver, arguments, prepared, state, location)
        if kind == 'array' and method == 'sort':
            return self.array_sort(receiver, arguments, prepared, state, callback)
        if kind == 'array' and method == 'at':
            return self.array_at(receiver, arguments, prepared, state)
        if kind == 'array' and method in {'slice', 'toSorted', 'toReversed', 'toSpliced', 'with'}:
            return self.array_copy(receiver, method, arguments, prepared, state, location, callback)
        if kind == 'array' and method == 'concat':
            return self.array_concat(receiver, prepared, state, location)
        if kind == 'array' and method == 'flat':
            return self.array_flat(receiver, arguments, prepared, state, location)
        if kind == 'array' and method in {'flatMap', 'map', 'forEach', 'reduce', 'reduceRight', 'some', 'every', 'filter',
                                          'find', 'findIndex', 'findLast', 'findLastIndex'}:
            return self.array_iteration(receiver, method, arguments, prepared, state, location, callback)
        if values and (kind == 'reflect' or (kind == 'object' and method in {
                'defineProperty', 'defineProperties', 'freeze', 'seal', 'preventExtensions', 'setPrototypeOf'})):
            target = _join(*values) if uncertain == 0 else values[0]
            descriptor = method in {'defineProperty', 'defineProperties'}
            plain = descriptor and self.plain_data_descriptor_call(method, arguments, prepared, state)
            self.mark_array_write_contracts(target, state, objects=True)
            if descriptor:
                self.mark_array_write_contracts(_join(*values), state, recursive=True)
                if not plain or not self.descriptor_preserves_enumeration(method, arguments, prepared, state):
                    for ref in _refs(target):
                        # Copying this source cannot certify its getter or
                        # enumerability behavior. The marker survives joins,
                        # aliases and selected helper summaries in the heap.
                        state.heap.setdefault(ref, {})[_OBJECT_READ_CONTRACT] = frozenset()
                if not plain:
                    # Descriptor/key protocols can affect captured and future
                    # arrays and replace inherited methods before a call. Keep
                    # lookup uncertainty separate from indexed-write safety.
                    self.mark_array_write_contracts(
                        _Fact(refs=(('builtin', 'Array.prototype'),)), state)
                    state.heap[('builtin', 'Array.prototype')][_METHOD_LOOKUP_CONTRACT] = frozenset()
            refs = _refs(target)
            if method in {'defineProperty', 'defineProperties', 'setPrototypeOf'}:
                for ref in refs:
                    state.heap.setdefault(ref, {})[_METHOD_LOOKUP_CONTRACT] = frozenset()
            modeled = {ref for ref in refs if ref in state.array_lengths or
                       ref in {('builtin', 'Array.prototype'), ('builtin', 'Object.prototype')}}
            if modeled and (frozenset(target) or modeled != refs):
                self.incomplete.add(f'{kind.title()}.{method} has an uncertain array target')
            # Object APIs return the captured target. Preserve that alias
            # without dropping prior descriptor/prototype provenance; their
            # writes remain unsupported and must not certify a clean result.
            if kind == 'object' and method == 'defineProperty':
                if modeled and (uncertain is not None or len(values) < 3):
                    self.incomplete.add('Object.defineProperty has unsupported descriptor arguments')
                    return _join(target, self.materialize(_join(*values[1:]), state))
                # Keep the existing precise descriptor value-write handling.
            elif modeled:
                if method in {'defineProperty', 'defineProperties', 'setPrototypeOf'}:
                    self.incomplete.add(f'{kind.title()}.{method} requires unsupported write semantics')
                if kind == 'reflect':
                    return frozenset()  # Reflect returns a Boolean, not the target.
                if method in {'defineProperties', 'setPrototypeOf'}:
                    return _join(target, self.materialize(_join(*values[1:]), state))
                return target
            else:
                return None  # Nonarray calls retain their existing fallback.
        if kind == 'sql-factory':
            if method == 'empty':
                return self.sql_object(location, [], state)
            if method in {'join', 'fromList'}:
                return self.sql_composition(method, values, uncertain, state, location)
            if method == 'identifier':
                return self.sql_identifier(arguments, values, uncertain, state, location)
            raw_values = values if uncertain == 0 else values[:1]
            if any(_refs(value) for value in raw_values):
                self.incomplete.add('Drizzle SQL raw object conversion requires unsupported wrapper semantics')
            raw = self.materialize(_join(*raw_values), state)
            if self.engine.collect_sql_proofs and not self.sql_literal_argument(arguments, values, uncertain):
                # The companion rule recognizes additional request sources.
                # Retained raw text needs positive literal proof, never merely
                # an empty trace set from this engine's source vocabulary.
                raw = _join(raw, frozenset({_SQL_UNPROVEN}))
            return self.sql_object(location, [_sql_transfer(raw, 'opaque')], state)
        if kind == 'sql-unknown':
            self.incomplete.add('Drizzle SQL method or factory call requires unsupported wrapper semantics')
            return None
        if kind == 'sql-append':
            target = self.sql_chunk_arrays(receiver, state)
            donor = self.sql_chunk_arrays(values[0], state) if values and uncertain is None else None
            if target is not None and not self.sql_array_protocol(target, state, 'push'):
                self.incomplete.add('Drizzle SQL append uses an unsupported chunk push protocol')
                donor = None
            if target is None or donor is None:
                self.incomplete.add('Drizzle SQL append requires known query chunk lists')
                if target is not None:
                    possible = _sql_transfer(self.materialize(_join(*values), state), 'opaque')
                    self.mutation_call(('array', target, 'push'), [], [], state,
                                       ([(possible, False)], 0, set(), {}))
                return receiver
            lengths = [state.array_lengths[ref] for ref in _refs(donor)]
            if lengths[0] is not None and all(size == lengths[0] for size in lengths):
                self.engine.budget.spend(lengths[0])
                entries = [(self.property(donor, str(index), state), False) for index in range(lengths[0])]
                expanded = (entries, None, set(), {})
            else:
                expanded = ([(self.property(donor, None, state), False)], 0, set(), {})
            # append copies current list entries, not the donor list itself.
            # SQL objects nested inside those entries keep their identities.
            self.mutation_call(('array', target, 'push'), [], [], state, expanded)
            return receiver
        if kind == 'object' and method == 'assign':
            # ToObject(target) precedes source enumeration. Missing/nullish
            # targets and construction have no normal completion, but all
            # argument expressions have already executed at this point.
            if ((uncertain is None and not values) or kinds.get(0) in {'null', 'undefined'}
                    or location is not None and re.match(r'new\s+', self.engine.text[location:])):
                self.throws.append((frozenset(), state.copy()))
                raise _NoNormalCompletion
            # Capture the target's write contract after argument evaluation,
            # before opaque source protocols invalidate unrelated arrays.
            target = values[0] if values and uncertain != 0 else _join(*values)
            if (uncertain == 0 or not _refs(target) or frozenset(target)
                    or getattr(target, 'absent', False) or getattr(target, 'scalar_alternative', False)):
                self.incomplete.add('Object.assign requires a known non-null object target')
                self.throws.append((frozenset(), state.copy()))
            writable = self.object_assign_target_contract(target, state)
            plain = self.plain_object_assign(arguments, prepared, state)
            # Spread evaluation yields individual arguments, not one object
            # containing the union of every value in the spread expression.
            if not _refs(target):
                self.mark_array_write_contracts(
                    _Fact(refs=(('builtin', 'Array.prototype'),)), state)
                return self.materialize(_join(*values), state)
            first_source = 1 if uncertain != 0 else 0
            may_write = False
            for index, source in enumerate(values[first_source:], first_source):
                refs = _refs(source)
                objects = [state.heap.get(ref, {}) for ref in refs]
                if any(_OBJECT_READ_CONTRACT in obj or '__proto__' in obj
                       or any(_OPAQUE_CALLABLE in _refs(value) for value in obj.values())
                       for obj in objects):
                    self.incomplete.add('Object.assign source requires ordinary enumerable data properties')
                    self.throws.append((frozenset(), state.copy()))
                wildcard = _join(frozenset(source), *(obj.get(None, frozenset()) for obj in objects))
                if wildcard:
                    self.write_property(target, None, wildcard, state)
                keys = set().union(*(obj.keys() for obj in objects)) - {None} - _HEAP_METADATA
                # Clean wildcard slots and scalar alternatives can still copy
                # properties (for example boxed string indices) and throw.
                may_write = may_write or bool(keys) or bool(wildcard) or any(
                    None in obj for obj in objects) or getattr(source, 'scalar_alternative', False) or (
                    kinds.get(index) not in {'null', 'undefined', 'noniterable'}
                    and not self.ordinary_heap_object(source, state))
                if self.engine.has_object_projections:
                    orders = [self.own_property_keys(ref, state) for ref in refs]
                    if (orders and orders[0] is not None and not frozenset(source)
                            and not getattr(source, 'scalar_alternative', False)
                            and all(order == orders[0] for order in orders)):
                        keys = orders[0]
                    else:
                        for ref in _refs(target):
                            state.own_orders[ref] = None
                for key in keys:
                    incoming = self.property(source, key, state)
                    # Missing keys on an alternative source must retain the
                    # target's old value; Object.assign does not delete them.
                    definite = ((uncertain is None or index < uncertain) and refs and not frozenset(source)
                        and not getattr(source, 'scalar_alternative', False) and all(
                        key in obj and not getattr(obj[key], 'absent', False) for obj in objects)
                    )
                    self.write_property(target, key, incoming, state, optional=not definite or not writable)
            if may_write and not plain:
                self.mark_array_write_contracts(
                    _Fact(refs=(('builtin', 'Array.prototype'),)), state)
            if may_write and not writable:
                self.incomplete.add('Object.assign requires ordinary writable target properties')
                # Set can fail before any write or after an arbitrary prefix.
                # Keep old and copied slots on the shared target, and publish
                # that widened state before later normal-path cleanup runs.
                self.throws.append((frozenset(), state.copy()))
            return target
        if kind == 'object' and method == 'defineProperty' and len(values) >= 3 and uncertain is None:
            # An expanded key has no single source range here. Keep it unknown
            # rather than confusing an entire spread with the property name.
            key = (self.property_key(self.engine.text[slice(*arguments[1])])
                   if len(arguments) >= 2 and not any(
                       self.engine.text[left:right].lstrip().startswith('...')
                       for left, right in arguments[:2]) else None)
            descriptor = values[2]
            refs = _refs(descriptor)
            definite = refs and not frozenset(descriptor) and all(
                'value' in state.heap.get(ref, {}) and
                not getattr(state.heap[ref]['value'], 'absent', False) for ref in refs)
            # Accessors are outside this lexical heap model. Their lack of a
            # value field is not evidence that an old property became clean.
            if not definite:
                self.invalidate_sql_arrays(values[0], state)
            self.write_property(values[0], key, self.property(descriptor, 'value', state),
                                state, optional=not definite)
            return values[0]
        if kind != 'array':
            return None
        refs = _refs(receiver)
        returned = frozenset()
        for ref in refs:
            slots = state.heap[ref]
            length = state.array_lengths[ref]
            precise = len(refs) == 1 and ref not in state.weak_refs and length is not None
            numeric = {key: value for key, value in slots.items() if self.array_index(key) is not None}
            if (method != 'join' and not (method == 'reverse' and length in {0, 1})
                    and not self.array_mutation_contract(ref, state)):
                self.incomplete.add(f'Array.{method} requires ordinary writable indexed properties')
                # Native mutators can fail before or between indexed writes
                # (nonwritable length, frozen/sealed slots, inherited setters).
                # Neither their successful result nor the pre-call array is
                # an exact model of every exceptional path. Retain both old
                # elements and possible moved/inserted elements on the shared
                # allocation, including stores visible to a caught failure.
                inherited = [value for name in ('Array.prototype', 'Object.prototype')
                             for key, value in state.heap.get(('builtin', name), {}).items()
                             if key is None or self.array_index(key) is not None]
                possible = _join(*numeric.values(), slots.get(None, frozenset()), *inherited)
                if method in {'push', 'unshift'}:
                    possible = _join(possible, *values)
                elif method in {'pop', 'shift'}:
                    returned = _join(returned, possible)
                self.engine.budget.spend(1 + len(numeric) + len(inherited))
                for key, previous in numeric.items():
                    slots[key] = _alternatives(previous, possible)
                slots[None] = _alternatives(slots.get(None, _ABSENT), possible)
                state.array_lengths[ref] = None
                self.throws.append((frozenset(), state.copy()))
                continue
            if method == 'join':
                elements = (_join(*numeric.values(), slots.get(None, frozenset()))
                            if length != 0 else frozenset())
                returned = _join(returned, self.materialize(elements, state))
                if length is None or length > 1:
                    returned = _join(returned, *values[:1] if uncertain is None else values)
            elif method in {'push', 'unshift'}:
                if not values:
                    continue
                if not precise or uncertain is not None:
                    prefix = (values[:uncertain] if uncertain is not None else values) if precise else []
                    if method == 'unshift':
                        for key in numeric:
                            slots.pop(key)
                    slots[None] = _join(slots.get(None, frozenset()), *values[len(prefix):],
                                        *numeric.values() if method == 'unshift' else ())
                    for offset, value in enumerate(prefix):
                        slots[str((length if method == 'push' else 0) + offset)] = value
                    state.array_lengths[ref] = None
                else:
                    if method == 'unshift':
                        for key in numeric:
                            slots.pop(key)
                        slots.update({str(int(key) + len(values)): value for key, value in numeric.items()})
                    for offset, value in enumerate(values):
                        slots[str((length if method == 'push' else 0) + offset)] = value
                    state.array_lengths[ref] = length + len(values)
            elif method in {'pop', 'shift'}:
                if not precise:
                    returned = _join(returned, *numeric.values(), slots.get(None, frozenset()))
                elif length:
                    index = str(length - 1) if method == 'pop' else '0'
                    returned = _join(returned, slots.pop(index, frozenset()), slots.get(None, frozenset()))
                    if method == 'shift':
                        for key in numeric:
                            slots.pop(key, None)
                        slots.update({str(int(key) - 1): value for key, value in numeric.items() if int(key) > 0})
                    state.array_lengths[ref] = length - 1
            else:  # reverse returns the same array, not a copy
                if precise:
                    for key in numeric:
                        slots.pop(key)
                    slots.update({str(length - int(key) - 1): value for key, value in numeric.items() if int(key) < length})
                else:
                    slots[None] = _join(slots.get(None, frozenset()), *numeric.values())
                    for key in numeric:
                        slots.pop(key)
        return receiver if method == 'reverse' else returned

    def sql_postfix(self, fact, cursor, end, state):
        """Consume SQL-returning call chains without losing their receiver."""
        code = self.scope.code
        while self.rule == 'js.taint.sql' and any(_sql_object_ref(ref) for ref in _refs(fact)):
            match = re.match(r'\s*\.\s*([A-Za-z_$][\w$]*)\s*\(', code[cursor:end])
            if match is None:
                break
            opening = cursor + match.end() - 1
            closing = self.pairs.get(opening)
            if closing is None or closing >= end:
                self.incomplete.add('Drizzle SQL postfix call is incomplete')
                break
            native = self.sql_method(fact, match.group(1), state)
            ranges = [(left, right) for left, right in _chunks(code, opening + 1, closing)
                      if code[left:right].strip()]
            values, prepared = self.evaluate_arguments(ranges, state)
            changed = self.mutation_call(native, ranges, values, state, prepared, location=cursor)
            fact = changed if changed is not None else _sql_transfer(
                self.materialize(_join(fact, *values), state), 'opaque')
            cursor = closing + 1
        return fact, cursor

    def sql_factory_expression(self, start, end, state):
        """Resolve complete grouped/computed factory calls by provider identity."""
        if self.rule != 'js.taint.sql' or self.scope.code[end - 1:end] != ')':
            return None
        opening = self.pairs.get(end - 1)
        if opening is None or opening <= start or self.engine.text[opening] != '(':
            return None
        left, right = start, opening
        code, text = self.scope.code, self.engine.text
        while left < right and code[right - 1].isspace():
            right -= 1
        while left < right and code[left] == '(' and self.pairs.get(left) == right - 1:
            left, right = left + 1, right - 1
            while left < right and code[left].isspace():
                left += 1
            while left < right and code[right - 1].isspace():
                right -= 1
        access = self.access(left, right)
        name = None
        if access and access[2] == right and all(key is not None and computed is None for key, computed in access[1]):
            name = '.'.join((access[0], *(key for key, _computed in access[1])))
        else:
            optional = re.fullmatch(r'''([A-Za-z_$][\w$]*)\s*\?\.\s*\[\s*(['"])(raw|empty|join|fromList|identifier)\2\s*\]''', text[left:right])
            if optional:
                name = optional.group(1) + '.' + optional.group(3)
        native = self.native_target(name, state) if name is not None else None
        if native is None or native[0] != 'sql-factory':
            return None
        ranges = [(left, right) for left, right in _chunks(code, opening + 1, end - 1)
                  if code[left:right].strip()]
        values, prepared = self.evaluate_arguments(ranges, state)
        result = self.mutation_call(native, ranges, values, state, prepared, location=start)
        self.sql_call_proof(start, end, 'factory', result, state)
        self.throws.append((self.materialize(_join(*values), state), state.copy()))
        return result

    def operand_snapshot(self, start, end, state):
        """Consume non-call operands before a later call mutates the heap."""
        text, code = self.engine.text[start:end], self.scope.code[start:end]
        facts = [frozenset({_Trace(('source', source), (source,))})
                 for source, _ in assignment_sources(text)]
        consumed = 0
        for match in re.finditer(r'(?<![\w$.])[A-Za-z_$][\w$]*', code):
            if match.start() < consumed or code[match.end():].lstrip().startswith(':'):
                continue
            if match.group() in {'true', 'false', 'null', 'undefined', 'new', 'await', 'typeof', 'void'}:
                continue
            parsed = self.access(start + match.start(), end)
            if parsed:
                facts.append(self.read_access(parsed, state, evaluate_keys=False))
                consumed = parsed[2] - start
        return self.materialize(_join(*facts), state)

    def apply_writes(self, writes, callee, bound, state, incoming):
        # Substitute against one pre-call snapshot. Reading a preceding update
        # here would incorrectly turn a swap into two copies of the same cell.
        for key, fact in writes.items():
            value = self.substitute(fact, callee, bound, incoming)
            state.cells[key] = value
            state.binding_kinds[key] = None
            state.written_cells.add(key)
            name = key[2]
            if name not in state or state.owners.get(name) == key:
                state[name], state.owners[name] = value, key
                state.bindings[name] = None

    def function_value(self, scope, state):
        """Keep a selected function's identity when stored in an own property."""
        ref = (scope, scope.start, 'function')
        state.heap.setdefault(ref, {})
        if self.scope.parent is not None and self.scope not in self.engine.heap_scopes:
            self.engine.heap_scopes.add(self.scope)
            for caller in self.engine.dependents[(self.scope, self.rule)]:
                self.engine.enqueue(caller)
        return _Fact(refs=(ref,))

    def escaped_callable(self, callee):
        active, scope = set(), self.scope
        while scope is not None:
            active.add(scope)
            scope = scope.parent
        for key in self.engine.capture_keys[callee]:
            owner = key[0]
            if owner.parent is None or owner in active:
                continue
            # Transitive helper captures include the callee's own formals and
            # locals. This invocation creates those cells; they have not
            # escaped from a previous invocation of an enclosing function.
            while owner is not None and owner is not callee:
                owner = owner.parent
            if owner is None:
                return True
        return False

    def own_method(self, name, state, *, report=True, access=None):
        if access is None:
            parts = name.split('.')
            access = (parts[0], [(part, None) for part in parts[1:]], None)
        root, selectors, _end = access
        if not selectors:
            return None, None
        receiver = self.reference(root, state)
        for key, computed in selectors[:-1]:
            if computed is not None and report:
                self.value(*computed, state)
            receiver = self.property(receiver, key, state)
        key, computed = selectors[-1]
        if computed is not None and report:
            self.value(*computed, state)
        if any(ref in self.engine.commonjs_namespace_refs for ref in _refs(receiver)):
            return None, receiver  # Existing module binding resolution owns these interfaces.
        value = self.property(receiver, key, state)
        candidate = _function_target(value)
        callable_value = any(_function_scope(ref) is not None or ref == _OPAQUE_CALLABLE
                             for ref in _refs(value))
        constrained = any(_ARRAY_WRITE_CONTRACT in state.heap.get(ref, {}) for ref in _refs(receiver))
        opaque_lookup = any(_METHOD_LOOKUP_CONTRACT in state.heap.get(ref, {}) or
                            '__proto__' in state.heap.get(ref, {}) for ref in _refs(receiver))
        if (constrained and candidate is not None) or (opaque_lookup and self.native_target(name, state) is None):
            if report:
                self.incomplete.add('Own method requires ordinary property and receiver semantics')
            return None, receiver
        if candidate is not None:
            if self.escaped_callable(candidate):
                if report:
                    self.incomplete.add('Own method requires an unsupported escaped closure environment')
                return None, receiver
            return candidate, receiver
        uncertain_fill = key == 'fill' and None in state.heap.get(('builtin', 'Array.prototype'), {})
        if (report and (uncertain_fill or key in {'splice', 'copyWithin', 'slice', 'concat', 'sort', 'toSorted', 'toReversed', 'toSpliced',
                              'with', 'at', 'flat', 'flatMap', 'map', 'forEach', 'reduce', 'reduceRight', 'some', 'every', 'filter',
                              'find', 'findIndex', 'findLast', 'findLastIndex'})
                and _refs(receiver)
                and all(ref in state.array_lengths for ref in _refs(receiver))
                and self.native_target(name, state) is None):
            self.incomplete.add(f'Array.{key} requires a known native or selected callable')
        if callable_value and report:
            self.incomplete.add('Own method requires an unambiguous callable and ordinary property semantics')
        if (report and key == 'from' and ('builtin', 'Array') in _refs(receiver)
                and self.native_target(name, state) is None):
            self.incomplete.add('Array.from requires a known native or selected callable')
        if (report and key in {*_OBJECT_PROJECTION_NAMES, 'assign'} and ('builtin', 'Object') in _refs(receiver)
                and self.native_target(name, state) is None):
            self.incomplete.add(f'Object.{key} requires a known native or selected callable')
        return None, receiver

    def callable(self, start, end, state):
        # Parentheses around an arrow do not turn it into an unknown callee.
        # Trim original whitespace: the scope mask also blanks real functions.
        text = self.engine.text
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        while self.scope.code[start:start + 1] == '(' and self.pairs.get(start) == end - 1:
            start, end = start + 1, end - 1
            while start < end and text[start].isspace():
                start += 1
            while end > start and text[end - 1].isspace():
                end -= 1
        for child in self.scope.children:
            if start <= child.start and child.end <= end and self.scope.code[start:child.start].strip() in {'', 'async'}:
                return child
        name = self.engine.text[start:end].strip()
        if re.fullmatch(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*', name):
            return (self.own_method(name, state, report=False)[0]
                    or self.engine.call_target(self.scope, name, state, self.rule))
        return None

    def drizzle_tag(self, start, end, state):
        """Resolve one complete template to the imported SQL tag.

        Runtime aliases, unknown providers, type-only imports, property calls
        and shadowed/reassigned bindings do not establish parameterization.
        Stored tags retain SQL-object heap identities and parameter slots;
        custom getSQL and direct property mutation protocols remain explicitly
        unsupported.
        """
        code, text = self.scope.code, self.engine.text
        while start < end and code[start].isspace():
            start += 1
        while end > start and code[end - 1].isspace():
            end -= 1
        while start < end and code[start] == '(' and self.pairs.get(start) == end - 1:
            start, end = start + 1, end - 1
            while start < end and code[start].isspace():
                start += 1
            while end > start and code[end - 1].isspace():
                end -= 1
        head = re.match(r'([A-Za-z_$][\w$]*)\s*\(', code[start:end])
        if head is None:
            return False
        name, opening = head.group(1), start + head.end() - 1
        if (text[opening] != '`' or self.pairs.get(opening) != end - 1
                or text[end - 1] != '`'):
            return False
        key = self.engine.lexical_binding(self.scope, name, start)
        return ((key[0], name) in self.engine.drizzle_imports
                and name not in state.bindings and key not in state.written_cells)

    def template_arguments(self, opening, closing):
        """Evaluate each interpolation once, in order, retaining its value kind."""
        code, text = self.scope.code, self.engine.text
        arguments, cursor = [], opening + 1
        while cursor < closing:
            self.engine.budget.spend()
            if code[cursor] == '(' and text[cursor - 1:cursor + 1] == '${':
                end = self.pairs.get(cursor)
                if end is None or end >= closing:
                    raise AnalysisLimit('Unfinished Drizzle SQL interpolation; analysis is incomplete')
                arguments.append((cursor + 1, end))
                cursor = end + 1
            else:
                cursor += 1
        return arguments

    def generic_arguments_before(self, start, closing):
        """Match a local type-argument list, not unrelated comparisons."""
        code, depth, cursor = self.scope.code, 1, closing - 1
        while cursor >= start:
            self.engine.budget.spend()
            char = code[cursor]
            if char in ')]}' and cursor in self.pairs:
                cursor = self.pairs[cursor] - 1
                continue
            if char in '([{;' or code[cursor - 1:cursor + 1] in {'&&', '||'}:
                return False
            if char == '>' and code[cursor - 1:cursor] != '=':
                depth += 1
            elif char == '<':
                depth -= 1
                if depth == 0:
                    cursor -= 1
                    while cursor >= start and code[cursor].isspace():
                        cursor -= 1
                    return cursor >= start and (code[cursor].isalnum() or code[cursor] in '_$)]!')
            cursor -= 1
        return False

    def ordinary_spread_iterator(self, refs, state):
        # Computed keys can replace Symbol.iterator. Indexed prototype
        # properties and descriptors can supply values or run getters on holes.
        prototypes = (('builtin', 'Array.prototype'), ('builtin', 'Object.prototype'))
        for ref in (*prototypes, *refs):
            slots = state.heap.get(ref, {})
            if any(key in slots for key in (None, '__proto__', _ARRAY_WRITE_CONTRACT, _METHOD_LOOKUP_CONTRACT)):
                return False
            if ref in prototypes and any(self.array_index(key) is not None for key in slots):
                return False
        return True

    def evaluate_call_arguments(self, native, ranges, state):
        if native is not None and native[0] == 'array' and (
                getattr(native[1], 'absent', False) or getattr(native[1], 'scalar_alternative', False)):
            # Null/undefined member access can throw before arguments run.
            # Scalar alternatives do not retain a primitive/nullish subtype,
            # so preserve that path explicitly instead of certifying cleanup
            # performed only by an argument on the array alternative.
            self.incomplete.add(
                f'Array.{native[2]} receiver may be absent or scalar; native dispatch is incomplete')
            self.throws.append((frozenset(), state.copy()))
        # Integer-bound transfers read source literals at *actual* argument
        # positions. One spread at the call site can supply zero or many slots.
        bounds = native and (native[0] in {'array-fill-call', 'array-fill-apply', 'projection-call', 'projection-apply',
                                         'reflect-set', 'reflect-set-call', 'reflect-set-unknown',
                                         'map-constructor', 'map', 'map-call', 'map-unknown'} or (
            native[0] == 'object-projection' and native[2] in {'groupBy', 'assign'}) or (
            native[0] == 'reflect' and native[2] == 'apply') or (
            native[0] == 'array' and native[2] in {
                'at', 'fill', 'splice', 'slice', 'copyWithin', 'toSpliced', 'with', 'flat'}))
        positions = [] if bounds and any(
            self.scope.code[left:right].lstrip().startswith('...') for left, right in ranges) else None
        facts, prepared = self.evaluate_arguments(ranges, state, positions=positions)
        return facts, prepared, ranges if positions is None else positions

    def evaluate_arguments(self, ranges, state, *, positions=None):
        """Evaluate and snapshot each spread before the following argument.

        A later argument may mutate the iterable or replace one of its slots.
        The already yielded values retain their own scalar/object identities.
        """
        actual, uncertain = [], None
        maybe_missing = set()
        input_kinds = {}

        def expand(left, right):
            nonlocal uncertain
            while left < right and self.engine.text[left].isspace():
                left += 1
            while right > left and self.engine.text[right - 1].isspace():
                right -= 1
            raw = self.scope.code[left:right].strip()
            if raw.startswith('...'):
                opening = left + self.scope.code[left:right].index('...') + 3
                while opening < right and self.scope.code[opening].isspace():
                    opening += 1
                if self.scope.code[opening:opening + 1] == '[' and self.pairs.get(opening) == right - 1:
                    closing = self.pairs[opening]
                    elements = []
                    if (self.scope.code[opening + 1:closing].strip()
                            or self.callable(opening + 1, closing, state) is not None):
                        for begin, finish in _chunks(self.scope.code, opening + 1, closing):
                            if (self.scope.code[begin:finish].strip()
                                    or self.callable(begin, finish, state) is not None):
                                # Scope masks blank inline functions. Their
                                # argument slots still contain callable values,
                                # unlike an actual sparse-array hole.
                                elements.append(expand(begin, finish))
                            elif finish != closing:  # a trailing comma creates no argument
                                actual.append((frozenset(), True))  # an array hole is undefined
                                if positions is not None:
                                    positions.append(None)
                    if positions is not None and not self.ordinary_spread_iterator((), state):
                        self.incomplete.add('Array argument spread requires ordinary iteration')
                        uncertain = 0
                    return _join(*elements)
                fact = self.value(opening, right, state)
                refs = _refs(fact)
                if any(_map_ref(ref) for ref in refs):
                    self.incomplete.add('Map argument spread requires supported iterator semantics')
                lengths = [state.array_lengths.get(ref) for ref in refs]
                ordinary = positions is None or (
                    not getattr(fact, 'absent', False) and not getattr(fact, 'scalar_alternative', False)
                    and self.ordinary_spread_iterator(refs, state))
                if (ordinary and refs and not frozenset(fact) and lengths[0] is not None
                        and all(length == lengths[0] for length in lengths)):
                    self.engine.budget.spend(lengths[0])
                    if positions is not None:
                        # Heap slots carry facts, but have no expression span.
                        positions.extend([None] * lengths[0])
                    for position in range(lengths[0]):
                        key = str(position)
                        missing = all(key not in state.heap.get(ref, {})
                                      and None not in state.heap.get(ref, {}) for ref in refs)
                        value = self.property(fact, key, state)
                        if not missing and (not _refs(value) or frozenset(value)):
                            # Heap scalar facts do not distinguish undefined
                            # from another clean scalar. A default can run,
                            # but its writes are not a definite cleanup.
                            missing = True
                            maybe_missing.add(len(actual))
                        actual.append((value, missing))
                    return _join(*(value for value, _missing in actual[-lengths[0]:])) if lengths[0] else frozenset()
                if uncertain is None:
                    uncertain = len(actual)
                if positions is not None:
                    self.incomplete.add('Array argument spread requires finite ordinary iteration')
                if refs and all(ref in state.array_lengths for ref in refs):
                    # An unknown-length spread supplies array elements, not
                    # the array object itself. Retain borrowed element refs.
                    fact = self.property(fact, None, state)
            else:
                fact = self.value(left, right, state)
            kind = self.binding_input(left, right, state)
            if kind is None and _refs(fact) and not frozenset(fact):
                kind = 'present'
            if kind is not None:
                input_kinds[len(actual)] = kind
            if kind == 'undefined':
                fact = frozenset()  # operand effects ran; the void value is clean
            unknown_undefined = kind is None and raw.strip('() \t\r\n') == 'undefined'
            if unknown_undefined:
                maybe_missing.add(len(actual))
            if positions is not None:
                positions.append((left, right))
            actual.append((fact, kind == 'undefined' or unknown_undefined))
            return fact

        try:
            facts = [expand(left, right) for left, right in ranges]
        finally:
            # Recursive closures otherwise retain the completed flow and its
            # incoming heap until cyclic GC, including when expansion throws.
            expand = None
        return facts, (actual, uncertain, maybe_missing, input_kinds)

    def bind(self, callee, prepared, state, call_location, *, receiver=None):
        actual, uncertain, maybe_missing, input_kinds = prepared
        bound = _BoundValues()
        if receiver is not None and not callee.arrow:
            bound['this'] = receiver
            bound.kinds['this'] = 'present'
        default_flow = None
        default_state = None

        def complete_defaults(normal=True):
            if default_flow is None:
                return
            self.incomplete.update(default_flow.incomplete)
            incoming = state.copy()
            for (location, label), fact in default_flow.effects.items():
                self.effect(location, label, self.substitute(fact, callee, bound, incoming), incoming)
            for fact, store in default_flow.throws:
                exceptional = incoming.copy()
                writes = {key: self.substitute(value, callee, bound, incoming)
                          for key, value in store.cells.items()
                          if key[0] is not callee and key in store.written_cells}
                output = _HeapOutput(store.heap, store.weak_refs, store.array_lengths,
                                     store.binding_kinds, store.own_orders)
                thrown = self.engine.apply_heap_output(
                    incoming, exceptional, output, writes,
                    self.substitute(fact, callee, bound, incoming), call_location)
                self.throws.append((thrown, exceptional))
            if normal:
                writes = {key: self.substitute(value, callee, bound, incoming)
                          for key, value in default_state.cells.items()
                          if key[0] is not callee and key in default_state.written_cells}
                output = _HeapOutput(default_state.heap, default_state.weak_refs, default_state.array_lengths,
                                     default_state.binding_kinds, default_state.own_orders)
                # Initializers and rest bindings execute before the callee's
                # summary. Give their fresh objects this invocation's history
                # too, while borrowed aliases keep their incoming identities.
                self.engine.apply_heap_output(incoming, state, output, writes,
                                              frozenset(), call_location, bound=bound)
            for dependency, callers in self.engine.dependents.items():
                if dependency[1] == self.rule and callee in callers:
                    callers[self.scope] = None

        for index, (names, rest, default, pattern) in enumerate(callee.params):
            incoming = _join(*(fact for fact, _ in actual[index:])) if rest else (actual[index][0] if index < len(actual) else frozenset())
            missing = index >= len(actual) or actual[index][1]
            input_kind = input_kinds.get(index)
            if missing and index not in maybe_missing:
                input_kind = 'undefined'
            entry_checked = False
            if uncertain is not None and index >= uncertain:
                incoming = _join(incoming, *(fact for fact, _ in actual[uncertain:]))
                missing = True
                input_kind = None
            destructured = self.engine.text[slice(*pattern)].lstrip().startswith(('{', '['))
            if rest or destructured or (default is not None and missing):
                if default_flow is None:
                    default_flow = _Flow(self.engine, callee, self.rule)
                    default_flow.parameter_context = True
                    default_state = _State(budget=self.engine.budget)
                    # Unassigned caller formals live only in the visible-name
                    # map. Snapshot their current lexical values for nested
                    # defaults, including clean values and borrowed objects.
                    # Earlier callee formals below still shadow these cells.
                    available = state.cells.keys() | state.owners.values()
                    default_state.cells = {key: _cell_value(key, state) for key in available}
                    default_state.heap = {ref: dict(slots) for ref, slots in state.heap.items()}
                    default_state.weak_refs = set(state.weak_refs)
                    default_state.array_lengths = dict(state.array_lengths)
                    default_state.own_orders = dict(state.own_orders)
                    default_state.binding_kinds = dict(state.binding_kinds)
                default_state.update(bound)
                for name in bound:
                    default_state.owners[name] = self.engine.binding(callee, name)
                    default_state.binding_kinds[default_state.owners[name]] = bound.kinds.get(name)
            if rest:
                # A rest formal receives a fresh array, including when its
                # binding is itself an array/object pattern. Joining actuals
                # loses positional fields and mistakes element objects for
                # this wrapper; writes must still reach borrowed elements.
                ref = (callee, pattern[0], 'arguments-rest')
                precise_end = len(actual) if uncertain is None else uncertain
                slots = {str(position - index): actual[position][0]
                         for position in range(index, precise_end)}
                if uncertain is not None:
                    slots[None] = _join(*(fact for fact, _ in actual[uncertain:]))
                previous = default_state.heap.get(ref)
                if previous is not None:
                    slots = {key: _join(previous.get(key, frozenset()), slots.get(key, frozenset()))
                             for key in previous.keys() | slots.keys()}
                    default_state.weak_refs.add(ref)
                default_state.heap[ref] = slots
                default_state.array_lengths[ref] = (max(0, len(actual) - index)
                    if uncertain is None and previous is None else None)
                incoming = _Fact(refs=(ref,))
                missing, input_kind = False, 'present'
            if default is not None and missing and not rest:
                default_flow.pairs.update(_pairs(callee.code, *default))
                bypass = (default_state.copy() if index in maybe_missing or
                          (uncertain is not None and index >= uncertain) else None)
                if bypass is not None and destructured:
                    default_flow.binding_entry_failure(
                        incoming, bypass, self.engine.text[slice(*pattern)].lstrip().startswith('['),
                        input_kind=input_kind)
                    entry_checked = True
                default_fact, evaluated = default_flow.branch_value(*default, default_state)
                if evaluated is None and bypass is None:
                    complete_defaults(normal=False)
                    raise _NoNormalCompletion
                default_kind = (default_flow.binding_input(*default, evaluated)
                                if evaluated is not None else None)
                if default_kind == 'undefined':
                    default_fact = frozenset()
                if entry_checked and evaluated is not None:
                    default_flow.binding_entry_failure(
                        default_fact, evaluated, self.engine.text[slice(*pattern)].lstrip().startswith('['),
                        input_kind=default_kind)
                if bypass is not None:
                    # An unknown spread or scalar slot may supply this formal.
                    # Its default cannot prove that cleanup occurred.
                    default_state = _join_states(bypass, evaluated)
                    input_kind = None
                else:
                    input_kind = default_kind
                missing = input_kind == 'undefined'
                incoming = _join(incoming, default_fact)
            if destructured:
                default_flow.pairs.update(_pairs(callee.code, *pattern))
                try:
                    default_flow.bind_pattern(*pattern, incoming, default_state, callee.body_start,
                                              missing and index not in maybe_missing and uncertain is None,
                                              input_kind=input_kind, entry_checked=entry_checked)
                except _NoNormalCompletion:
                    complete_defaults(normal=False)
                    raise
                for name in names:
                    bound[name] = default_state.get(name, frozenset())
                    bound.kinds[name] = default_state.binding_kinds.get(self.engine.binding(callee, name))
            else:
                for name in names:
                    bound[name] = incoming
                    bound.kinds[name] = (input_kind or
                        ('present' if _refs(incoming) and not frozenset(incoming) else None))
            if default_state is not None:
                # A later initializer can assign an earlier formal. Keep the
                # updated parameter environment for both subsequent defaults
                # and the callee body instead of restoring the old bound map.
                for name in bound:
                    if name in default_state:
                        bound[name] = default_state[name]
                        bound.kinds[name] = default_state.binding_kinds.get(self.engine.binding(callee, name))
        complete_defaults()
        return bound

    def substitute(self, fact, callee, bound, state):
        # Default initializers run against the caller's heap. Their returned,
        # thrown and captured-write values can carry real object identities,
        # unlike the already-materialized ordinary scalar summaries.
        result = _Fact(refs=_refs(fact), non_array=getattr(fact, 'non_array', False),
                       key_value=getattr(fact, 'key_value', None), key_type=getattr(fact, 'key_type', None))
        for trace in fact:
            if trace.origin[0] == 'capture':
                incoming = _cell_value(trace.origin[1], state)
                incoming = _sql_transfer(incoming, trace.sql_state)
                result = _join(result, _step(incoming, self.engine.call_label(callee)))
                continue
            kind, owner, name = trace.origin if trace.origin[0] != 'source' else ('source', None, None)
            if kind == 'parameter' and owner is callee:
                incoming = _sql_transfer(bound.get(name, frozenset()), trace.sql_state)
            else:
                incoming = frozenset({trace})
            if incoming:
                incoming = _step(incoming, self.engine.call_label(callee))
                if kind == 'parameter':
                    for name in trace.path[1:]:
                        incoming = _step(incoming, name)
            result = _join(result, incoming)
        return result

    def value(self, start, end, state):
        value = self.value_expression(start, end, state)
        # Literal primitives cannot be flattened as arrays. Preserve only
        # this proof, not their concrete values, through aliases and summaries.
        # Unknown clean or request-valued operands retain unknown shape.
        text = self.engine.text
        while start < end and text[start].isspace():
            start += 1
        while end > start and (text[end - 1].isspace() or text[end - 1] == ';'):
            end -= 1
        while text[start:start + 1] == '(' and self.pairs.get(start) == end - 1:
            start, end = start + 1, end - 1
            while start < end and text[start].isspace():
                start += 1
            while end > start and text[end - 1].isspace():
                end -= 1
        raw = text[start:end]
        if (re.fullmatch(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')''', raw, re.S)
                or re.fullmatch(r'(?:true|false|null|[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?n?)', raw)
                or raw == 'undefined' and self.global_undefined(start)):
            key, key_type = None, None
            if self.engine.tracks_property_keys:
                if (len(raw) >= 2 and raw[0] in '\'"' and raw[-1] == raw[0]
                        and '\\' not in raw[1:-1] and len(raw) <= 1026):
                    key = raw[1:-1]
                elif raw in {'true', 'false', 'null', 'undefined'}:
                    key = raw
                elif (len(raw) <= 17 and re.fullmatch(r'[+-]?(?:0|[1-9][0-9]*)', raw)
                      and abs(int(raw)) <= 9007199254740991):
                    key = str(int(raw))
                if self.engine.tracks_map_keys and key is not None:
                    key_type = ('string' if raw.startswith(('"', "'")) else
                                'boolean' if raw in {'true', 'false'} else
                                raw if raw in {'null', 'undefined'} else 'number')
            return _Fact(value, _refs(value), absent=getattr(value, 'absent', False), non_array=True,
                         key_value=key, key_type=key_type)
        return value

    def invalidate_property_key_updates(self, start, end, state):
        """Unsupported updates cannot retain an old literal property-key proof.

        These operators do not introduce new taint origins, but their exact
        scalar result is outside the finite key domain. Keep the existing
        provenance while invalidating a selected binding or live heap slot.
        """
        if not self.engine.has_property_key_updates:
            return
        code = self.scope.code
        if _KEY_UPDATE.search(code[start:end]) is None:
            return
        consumed = start
        for match in re.finditer(r'(?<![\w$.])[A-Za-z_$][\w$]*', code[start:end]):
            position = start + match.start()
            if position < consumed:
                continue
            # A reference can group either the whole target or a receiver:
            # (key)++, ++((entry))[0], and (holder.entry)[0] *= 2 all write
            # through the same binding/slot as their ungrouped spelling.
            opening = position
            while opening > start:
                before = opening - 1
                while before >= start and code[before].isspace():
                    before -= 1
                if before < start or code[before] != '(' or self.engine.text[before] != '(':
                    break
                previous = before - 1
                while previous >= start and code[previous].isspace():
                    previous -= 1
                if previous >= start and (code[previous].isalnum() or code[previous] in '_$)]'):
                    break  # A call's arguments do not identify its returned receiver.
                opening = before
            access = self.grouped_access(opening, end)
            if access is None:
                opening, access = position, self.access(position, end)
            if access is None:
                continue
            root, selectors, cursor = access
            suffix = code[cursor:end].lstrip()
            prefix = code[start:opening].rstrip()
            deletion = bool(selectors) and re.search(r'\bdelete$', prefix)
            if not _KEY_UPDATE.match(suffix) and not prefix.endswith(('++', '--')) and not deletion:
                continue
            consumed = cursor
            self.engine.budget.spend()
            prior = self.read_access(access, state, evaluate_keys=False)
            if selectors:
                receiver = self.read_access((root, selectors[:-1], cursor), state, evaluate_keys=False)
                key = selectors[-1][0]
                if getattr(prior, 'key_value', None) is not None or key is None:
                    self.write_property(receiver, key, _Fact(prior, _refs(prior), key_value=None), state)
            elif getattr(prior, 'key_value', None) is not None:
                self.assign(root, _Fact(prior, _refs(prior), key_value=None), state, position)

    def value_expression(self, start, end, state):
        self.engine.budget.spend()
        text, code = self.engine.text, self.scope.code
        # A child function is blanked in its enclosing lexical code. Recognize
        # the original value span before trimming that mask as whitespace.
        left, right = start, end
        while left < right and text[left].isspace():
            left += 1
        while right > left and text[right - 1].isspace():
            right -= 1
        function = next((child for child in self.scope.children
                         if child.start == left and child.end == right), None)
        if function is not None:
            return self.function_value(function, state)
        while start < end and code[start].isspace():
            if any(child.start == start and child.end <= end for child in self.scope.children):
                break
            start += 1
        while end > start and code[end - 1].isspace():
            if any(child.end == end and start <= child.start for child in self.scope.children):
                break
            end -= 1
        if start >= end:
            return frozenset()
        function = next((child for child in self.scope.children
                         if child.start == start and child.end == end), None)
        if function is not None:
            return self.function_value(function, state)
        if code[start] == '(' and self.pairs.get(start) == end - 1:
            return self.value(start + 1, end - 1, state)
        # The comma operator has lower precedence than assignment. Evaluate
        # each operand for effects, but only its final value reaches the
        # caller. In a.fill((a = other, input)), the assignment must not store
        # input in a or replace the receiver captured before the arguments.
        parts = list(_chunks(code, start, end)) if ',' in code[start:end] else ()
        if len(parts) > 1:
            value = frozenset()
            for left, right in parts:
                value = self.value(left, right, state)
            return value
        deletion = re.match(r'delete\b\s*', code[start:end])
        if deletion is not None:
            target = self.grouped_access(start + deletion.end(), end)
            if target is not None and target[1] and target[2] == end:
                receiver = self.read_access((target[0], target[1][:-1], target[2]), state)
                key, computed = target[1][-1]
                if computed is not None:
                    self.value(*computed, state)
                refs = _refs(receiver)
                for ref in refs:
                    slots = state.heap.get(ref, {})
                    exact = (key not in {None, '__proto__'} and len(refs) == 1 and not frozenset(receiver)
                             and not getattr(receiver, 'scalar_alternative', False)
                             and ref not in state.weak_refs and _ARRAY_WRITE_CONTRACT not in slots)
                    if exact:
                        slots.pop(key, None)
                        order = state.own_orders.get(ref)
                        if order is not None:
                            state.own_orders[ref] = tuple(name for name in order if name != key)
                    else:
                        if self.engine.has_object_projections:
                            state.own_orders[ref] = None
                        for name in ((key,) if key is not None else tuple(slots)):
                            if name not in _HEAP_METADATA:
                                slots[name] = _alternatives(slots.get(name, _ABSENT), _ABSENT)
                    if ref == ('builtin', 'Array.prototype') and key in {None, 'at', 'fill'}:
                        # Implicit native members are not stored initially.
                        # Their deletion must not make lookup recreate them.
                        for member in (('at', 'fill') if key is None else (key,)):
                            slots[member] = _ABSENT
                    if ref == ('builtin', 'Map.prototype') and (key is None or key in _MAP_METHODS.values()):
                        for member in (_MAP_METHODS.values() if key is None else (key,)):
                            slots[member] = _ABSENT
                    if ref == ('builtin', 'Reflect') and key in {None, 'apply', 'set'}:
                        for member in (('apply', 'set') if key is None else (key,)):
                            slots[member] = _ABSENT
                    if ref == ('builtin', 'Function.prototype') and key in {None, 'call', 'apply', 'bind'}:
                        for member in (('call', 'apply', 'bind') if key is None else (key,)):
                            slots[member] = _ABSENT
                    if ref == ('builtin', 'Object') and (key is None or key in _OBJECT_PROJECTION_NAMES):
                        for member in (_OBJECT_PROJECTION_NAMES if key is None else (key,)):
                            slots[member] = _ABSENT
                return frozenset()
        if code[start] in '[{' and start in self.pairs:
            closing = self.pairs[start]
            assignment = re.match(r'\s*=(?!=|>)\s*', code[closing + 1:end])
            if assignment is not None:
                rhs = closing + 1 + assignment.end()
                fact = self.value(rhs, end, state)
                self.bind_pattern(start, closing + 1, fact, state, start,
                                  input_kind=self.binding_input(rhs, end, state))
                return fact
            if closing == end - 1:
                return self.allocate(start, end, state)
        access = self.grouped_access(start, end)
        assignment = (re.match(r'\s*(=(?!=|>)|\+=|\|\|=|&&=|\?\?=)\s*', code[access[2]:end])
                      if access else None)
        call_reference = None
        if assignment is None:
            evaluated = self.call_property_reference(start, end, state)
            if evaluated is not None:
                operator_start, call_reference = evaluated
                access = ('', (), operator_start)
                assignment = re.match(r'(=(?!=|>)|\+=|\|\|=|&&=|\?\?=)\s*', code[operator_start:end])
        if assignment:
            target = (access[0] if call_reference is None and not access[1]
                      else re.sub(r'\s+', '', text[start:access[2]]))
            rhs = access[2] + assignment.end(1)
            while rhs < end and code[rhs].isspace():
                if any(child.start == rhs for child in self.scope.children):
                    break
                rhs += 1
            receiver = call_reference[2] if call_reference is not None else None
            key = call_reference[3] if call_reference is not None else None
            if call_reference is None and access[1]:
                receiver = self.read_access((access[0], access[1][:-1], access[2]), state)
                key, computed = access[1][-1]
                if computed is not None:
                    self.value(*computed, state)
            old = (self.property(receiver, key, state) if receiver is not None
                   else self.reference(target, state)) if assignment.group(1) != '=' else frozenset()
            logical = assignment.group(1) in {'||=', '&&=', '??='}
            if logical and target == 'undefined' and self.global_undefined(start):
                # This one builtin has a known falsy/nullish value. &&= never
                # reaches its RHS or PutValue; ||= and ??= always reach both.
                # Do not merge a fictitious bypass after a strict write throws.
                if assignment.group(1) == '&&=':
                    return frozenset()
                logical = False
            if logical:
                # The receiver and computed key are evaluated once, before
                # the split. A RHS write, call or throw belongs only to the
                # taken branch; the bypass store must remain reachable.
                fact, evaluated = self.branch_value(rhs, right, state.copy())
                if evaluated is None:
                    return old
            else:
                old = self.materialize(old, state)
                evaluated = state
                # The lexical mask replaces a quoted literal's tail with
                # whitespace. Keep its original extent when evaluating the
                # RHS so a later key mutation does not become a lone quote.
                fact = self.value(rhs, right, evaluated)
            if assignment.group(1) == '+=':
                joined = _join(old, fact)
                fact = _Fact(joined, _refs(joined), key_value=None)
            if receiver is not None and _refs(receiver):
                self.write_property(receiver, key, _step(fact, target), evaluated)
                if key == 'length' and assignment.group(1) == '=':
                    literal = text[rhs:end].strip()
                    refs = _refs(receiver)
                    if (literal.isdecimal() and len(literal) <= 10 and int(literal) <= 4294967295
                            and len(refs) == 1 and not frozenset(receiver)
                            and not getattr(receiver, 'scalar_alternative', False)
                            and not refs & evaluated.weak_refs):
                        ref = next(iter(refs))
                        if ref in evaluated.array_lengths:
                            size = int(literal)
                            evaluated.array_lengths[ref] = size
                            for slot in tuple(evaluated.heap[ref]):
                                index = self.array_index(slot)
                                if index is not None and index >= size:
                                    evaluated.heap[ref].pop(slot)
            else:
                self.assign(target, fact, evaluated, start, self.callable(rhs, end, evaluated),
                            self.binding_input(rhs, right, evaluated) if assignment.group(1) == '=' else None)
            for location, expr_start, rule, label in self.engine.write_sinks:
                if (rule == self.rule and start <= location < expr_start <= rhs
                        and not code[expr_start:rhs].strip()):
                    self.effect(location, label, fact, evaluated)
            if logical:
                self.replace_state(state, _join_states(state, evaluated))
                return _alternatives(old, fact)
            return fact
        if access and access[2] == end:
            fact = self.read_access(access, state)
            root_fact = self.reference(access[0], state)
            sources = () if _refs(root_fact) and not frozenset(root_fact) else assignment_sources(text[start:end])
            sources = frozenset(_Trace(('source', source), (source,))
                                for source, _ in sources)
            return _join(fact, sources)
        factory = self.sql_factory_expression(start, end, state)
        if factory is not None:
            return factory
        operators, question, colon, depth = [], None, None, 0
        cursor = start
        while cursor < end:
            if code[cursor] in '([{' and cursor in self.pairs:
                cursor = self.pairs[cursor] + 1
                continue
            operator = code[cursor:cursor + 2]
            if operator in {'&&', '||', '??'}:
                operators.append((1 if operator in {'||', '??'} else 2, cursor))
                cursor += 2
                continue
            if code[cursor] == '?' and operator != '?.':
                if question is None:
                    question = cursor
                depth += 1
            elif code[cursor] == ':' and depth:
                depth -= 1
                if depth == 0:
                    colon = cursor
                    break
            cursor += 1
        if question is not None and colon is not None:
            self.value(start, question, state)
            truth = self.condition_truth(start, question, state)
            if truth is not None:
                return self.value(question + 1, colon, state) if truth else self.value(colon + 1, end, state)
            left, right = state.copy(), state.copy()
            left_fact, left = self.branch_value(question + 1, colon, left)
            right_fact, right = self.branch_value(colon + 1, end, right)
            merged = _join_states(left, right)
            if merged is None:
                raise _NoNormalCompletion
            self.replace_state(state, merged)
            return _alternatives(left_fact, right_fact)
        if operators:
            _, operator = min(operators, key=lambda item: (item[0], -item[1]))
            left = self.value(start, operator, state)
            branch = state.copy()
            right, branch = self.branch_value(operator + 2, end, branch)
            merged = _join_states(state, branch)
            self.replace_state(state, merged)
            return _alternatives(left, right)
        self.invalidate_property_key_updates(start, end, state)
        remainder = list(code[start:end])
        source_remainder = list(text[start:end])
        for child in self.scope.children:
            left, right = max(start, child.start), min(end, child.end)
            if left < right:
                source_remainder[left - start:right - start] = [' '] * (right - left)
        facts = []
        sole_local_call = False
        saw_call = False
        call_pattern = re.compile(r'(?<![\w$])(?:new\s+)?([A-Za-z_$][\w$]*'
                                  r'(?:(?:\s*\.\s*[A-Za-z_$][\w$]*)|(?:\s*\[[^\]\n;]*\]))*)\s*\(')
        call_code, call_offset = ((code.masked, code.offset) if isinstance(code, _ComponentCode)
                                  else (code, 0))
        cursor = start
        primary_end = self.pairs.get(start) if code[start:start + 1] in {'[', '('} else None
        if (primary_end is not None and primary_end < end - 1
                and re.match(r'\s*\.\s*(?:splice|copyWithin|flat|flatMap|map|forEach|reduce|reduceRight|some|every|filter|find|findIndex|findLast|findLastIndex|slice|concat|sort|toSorted|toReversed|toSpliced|with|at|fill(?:\s*\.\s*(?:call|apply|bind))?)\s*\(',
                             code[primary_end + 1:end])):
            primary = self.value(start, primary_end + 1, state)
            primary, cursor = self.array_postfix(primary, primary_end + 1, end, state)
            facts.append(primary)
            remainder[:cursor - start] = [' '] * (cursor - start)
            source_remainder[:cursor - start] = [' '] * (cursor - start)
            sole_local_call = cursor == end
        while cursor < end:
            match = call_pattern.search(call_code, cursor - call_offset, end - call_offset)
            if match is None:
                break
            match_start, match_end = match.start() + call_offset, match.end() + call_offset
            opening = match_end - 1
            closing = self.pairs.get(opening)
            if closing is None or closing >= end:
                cursor = match_end
                continue
            saw_call = True
            if cursor < match_start:
                facts.append(self.operand_snapshot(cursor, match_start, state))
                remainder[cursor - start:match_start - start] = [' '] * (match_start - cursor)
                source_remainder[cursor - start:match_start - start] = [' '] * (match_start - cursor)
            drizzle = (self.rule == 'js.taint.sql'
                       and self.drizzle_tag(match_start, closing + 1, state))
            arguments = (self.template_arguments(opening, closing) if drizzle else
                         [(left, right) for left, right in _chunks(code, opening + 1, closing)
                          if self.engine.code[left:right].strip()])
            # GetValue(callee) precedes ArgumentListEvaluation. An argument can
            # rebind a function or sanitizer for *later* calls, not this one.
            callee_access = self.access(match_start, opening)
            if callee_access is not None and code[callee_access[2]:opening].strip():
                callee_access = None
            if (callee_access is not None and all(key is not None and re.fullmatch(r'[A-Za-z_$][\w$]*', key)
                                                 for key, _ in callee_access[1])):
                callee_name = '.'.join((callee_access[0], *(key for key, _ in callee_access[1])))
            else:
                callee_name = re.sub(r'\s+', '', re.sub(r'^new\s+', '', text[match_start:opening]))
            callee = self.engine.call_target(self.scope, callee_name, state, self.rule)
            native = self.native_target(callee_name, state) if not isinstance(callee, _Scope) else None
            method, method_receiver = ((None, None) if native is not None else
                                       self.own_method(callee_name, state, access=callee_access))
            if method is not None:
                callee = method
            if isinstance(callee, _Scope):
                if self.escaped_callable(callee):
                    self.incomplete.add('Callable requires an unsupported escaped closure environment')
                    callee = None
                elif not callee.arrow and method is None and any(
                        re.search(r'\bthis\b', callee.code[left:right]) for left, right in (
                            (callee.body_start, callee.body_end),
                            *(default for _, _, default, _ in callee.params if default is not None))):
                    self.incomplete.add('Unbound callable requires unsupported receiver semantics')
                    callee = None
                elif callee.arrow and any(key[2] == 'this' and not _refs(_cell_value(key, state))
                                          for key in self.engine.capture_keys[callee]):
                    self.incomplete.add('Arrow callable requires a known lexical receiver')
                    callee = None
            elif callee_access is not None and not callee_access[1]:
                value = self.reference(callee_access[0], state)
                if any(_function_scope(ref) is not None or ref == _OPAQUE_CALLABLE for ref in _refs(value)):
                    self.incomplete.add('Callable requires an unambiguous selected function')
            receiver = callee_access[0] if callee_access is not None else callee_name.split('.')[0]
            binding = state.bindings.get(receiver, 'imported')
            sink_binding = state.bindings.get(callee_name, 'imported')
            if self.engine.relative_import(self.scope, receiver):
                binding = None
            if isinstance(callee, _Scope):
                native = None
            tag_call = drizzle or (native is not None and native[0] == 'sql-tag' and text[opening] == '`')
            if tag_call and not drizzle:
                arguments = self.template_arguments(opening, closing)
            sink = self.engine.call_sinks.get(match_start)
            callback = (self.callable(*arguments[0], state)
                        if native is not None and ((native[0] == 'map' and native[2] == 'forEach')
                        or native[0] == 'array' and native[2] in {
                            'sort', 'toSorted', 'flatMap', 'map', 'forEach', 'reduce', 'reduceRight', 'some', 'every', 'filter',
                            'find', 'findIndex', 'findLast', 'findLastIndex'})
                        and arguments else None)
            if native is not None and native[0] == 'map-call' and native[2] == 'forEach' and len(arguments) > 1:
                callback = self.callable(*arguments[1], state)
            if native is not None and native[0] == 'array-from' and len(arguments) > 1:
                callback = self.callable(*arguments[1], state)
            if arguments and callback is None:
                unmodeled = self.callable(*arguments[0], state)
                if (unmodeled is not None and unmodeled.parent is self.scope
                        and arguments[0][0] <= unmodeled.start < unmodeled.end <= arguments[0][1]):
                    self.engine.escaped_callbacks.add(unmodeled)
            argument_facts, prepared, native_ranges = self.evaluate_call_arguments(native, arguments, state)
            if native is None and not isinstance(callee, _Scope):
                # Use the prepared snapshots: a later argument can replace
                # an earlier callback binding or mutate its spread source.
                escaped = [value for value, _missing in prepared[0]]
                if method_receiver is not None:
                    escaped.append(method_receiver)
                self.escape_callbacks(escaped, state)
                if not sink and any(_REFLECT_SET in _refs(value) for value in escaped):
                    self.incomplete.add('Reflect.set callable escaped to an unsupported call')
                if (not sink and self.engine.tracks_map_keys
                        and self.map_reachable(_join(*escaped), state)):
                    self.incomplete.add('Map storage or callable escaped to an unsupported call')
            proof_role, proof_value = 'other', None
            if isinstance(callee, _Scope) and callee.generator:
                # A generator call creates an iterator; it does not execute
                # the body. Iterator advancement is outside this call model.
                callee = None
            if isinstance(callee, _Scope):
                self.engine.import_captures(callee, state, self.rule)
                if (callee in self.engine.input_kind_scopes and self.scope.parent is not None
                        and self.scope not in self.engine.input_kind_scopes):
                    # Namespace imports and runtime aliases can resolve only
                    # after module/call summaries are available. Propagate
                    # this finite requirement to their scalar wrappers too.
                    self.engine.input_kind_scopes.add(self.scope)
                    self.engine.heap_scopes.add(self.scope)
                    for caller in self.engine.dependents[(self.scope, self.rule)]:
                        self.engine.enqueue(caller)
                deferred = callee.asynchronous and not re.search(r'\bawait\s*$', code[start:match_start])
                sole_local_call = (code[start:match_start].strip() in {'', 'await'} and closing + 1 == end)
                self.engine.dependents[(callee, self.rule)][self.scope] = None
                throw_count = len(self.throws)
                try:
                    bound = self.bind(callee, prepared, state, match_start,
                                      receiver=method_receiver if method is not None else None)
                except _NoNormalCompletion:
                    if not deferred:
                        raise
                    # An async parameter initializer rejects the promise; it
                    # does not synchronously throw at the call expression.
                    rejected = self.throws[throw_count:]
                    self.throws[throw_count:] = []
                    merged = _join_states(*(store for _, store in rejected))
                    if merged is not None:
                        self.replace_state(state, merged)
                    call_fact = _join(*(fact for fact, _ in rejected))
                    facts.append(call_fact)
                    remainder[match_start - start:closing + 1 - start] = [' '] * (closing + 1 - match_start)
                    source_remainder[match_start - start:closing + 1 - start] = [' '] * (closing + 1 - match_start)
                    cursor = closing + 1
                    continue
                if deferred:
                    self.throws[throw_count:] = []
                incoming = state.copy()
                if self.engine.heap_required(callee, bound, incoming):
                    call_fact, effects, normal, thrown, exceptional, incomplete = self.engine.heap_call(
                        callee, self.rule, match_start, bound, state)
                    self.incomplete.update(incomplete)
                    for (location, label), fact in effects.items():
                        self.effect(location, label, fact)
                    if exceptional is not None:
                        if deferred:
                            self.replace_state(state, _join_states(state if normal else None, exceptional))
                            call_fact = _join(call_fact, thrown)
                        else:
                            self.throws.append((thrown, exceptional))
                    if not normal and not deferred:
                        raise _NoNormalCompletion
                else:
                    # A scalar summary can be consumed inside a heap context.
                    # Revisit that context if the summary changes later, not
                    # just the independently analyzed lexical caller.
                    if self.engine.current_task is not None:
                        self.engine.dependents[(callee, self.rule)][self.engine.current_task] = None
                    returned, effects, writes, normal, thrown, throw_writes, incomplete = self.engine.summaries.get(
                        (callee, self.rule), (frozenset(), {}, {}, False, None, {}, frozenset()))
                    self.incomplete.update(incomplete)
                    call_fact = self.substitute(returned, callee, bound, incoming)
                    for (location, label), fact in effects.items():
                        self.effect(location, label, self.substitute(fact, callee, bound, incoming), incoming)
                    if thrown is not None:
                        exceptional = incoming.copy()
                        self.apply_writes(throw_writes, callee, bound, exceptional, incoming)
                        if deferred:
                            self.apply_writes(writes, callee, bound, state, incoming)
                            self.replace_state(state, _join_states(state if normal else None, exceptional))
                            call_fact = _join(call_fact, self.substitute(thrown, callee, bound, incoming))
                        else:
                            self.throws.append((self.substitute(thrown, callee, bound, incoming), exceptional))
                    if not normal and not deferred:
                        raise _NoNormalCompletion
                    if not (deferred and thrown is not None):
                        self.apply_writes(writes, callee, bound, state, incoming)
            else:
                mutation = self.mutation_call(native, native_ranges, argument_facts, state, prepared,
                                              location=match_start, callback=callback)
                if native is not None and native[0] == 'sql-factory':
                    proof_role, proof_value = 'factory', mutation
                call_fact = _join(*argument_facts)
                if method_receiver is not None:
                    call_fact = _join(call_fact, method_receiver)
                elif '.' in callee_name:
                    call_fact = _join(call_fact, self.reference(receiver, state))
                # Argument facts already retain precise local-call returns.
                # Only a source in the callee itself introduces new input.
                candidate = text[match_start:closing + 1]
                for pattern, _ in SOURCE_PATTERNS:
                    source_match = pattern.search(candidate)
                    if source_match and source_match.start() <= opening - match_start:
                        source = source_match.group(0)
                        call_fact = _join(call_fact, frozenset({_Trace(('source', source), (source,))}))
                if sink and sink[0] == self.rule and sink_binding == 'imported':
                    selected = argument_facts[:1] if self.rule == 'js.taint.sql' else argument_facts
                    self.effect(match_start, sink[1], _join(*selected), state)
                    if self.rule == 'js.taint.sql':
                        proof_role, proof_value = 'execute', _join(*selected)
                opaque_callable = False
                if native is None and not sink:
                    opaque_callable = self.mark_array_write_contracts(call_fact, state, recursive=True, objects=True)
                opaque_callable = opaque_callable or any(_function_scope(ref) is not None
                                                         for ref in _refs(call_fact))
                if self.rule == 'js.taint.sql' and self.engine.drizzle_imports:
                    if tag_call:
                        # Parameter slots belong to the SQL value, regardless
                        # of whether execution is immediate or follows an alias,
                        # helper return, join or append. Preserve live SQL-object
                        # references so a later raw mutation is still visible.
                        # Unknown builders keep opaque provenance: binding a
                        # scalar does not certify an arbitrary SQLWrapper.
                        chunks = []
                        for fact in argument_facts:
                            if _refs(fact) and all(_sql_object_ref(ref) or _sql_name_ref(ref) for ref in _refs(fact)):
                                # A branch may supply either an SQL object or
                                # a scalar. Rendering binds the scalar while
                                # nested SQL chunks remain live references.
                                chunks.append(fact)
                            else:
                                if _refs(fact):
                                    self.incomplete.add('Drizzle SQL interpolation requires unsupported wrapper semantics')
                                # Store ordinary scalar provenance. Only the
                                # SQL rendering context binds it; reading the
                                # same input elsewhere must retain its taint.
                                mode = 'opaque' if _refs(fact) else ''
                                chunk = self.materialize(fact, state)
                                if self.engine.collect_sql_proofs and mode == 'opaque':
                                    chunk = _join(chunk, frozenset({_SQL_UNPROVEN}))
                                chunks.append(_sql_transfer(chunk, mode))
                        call_fact = mutation = self.sql_object(match_start, chunks, state)
                    else:
                        if ((native is None or native[0] == 'sql-tag') and not sink
                                and self.sql_reachable(_join(call_fact, self.reference(callee_name.split('.')[0], state)), state)):
                            self.incomplete.add('Drizzle SQL object escaped to an unknown call')
                        if (native is None or native[0] == 'sql-tag') and not sink:
                            self.invalidate_sql_arrays(call_fact, state)
                            if self.engine.collect_sql_proofs:
                                self.incomplete.add('Drizzle SQL proof requires known call effects')
                                call_fact = _join(call_fact, frozenset({_SQL_UNPROVEN}))
                        call_fact = _sql_transfer(
                            self.materialize(call_fact, state), 'opaque')
                regex = SANITIZERS_BY_RULE.get(self.rule)
                following = code[closing + 1:end].lstrip()
                if regex and regex.match(candidate) and not following.startswith(('.', '[')):
                    previous = code[:match_start].rstrip()
                    if not previous.endswith('.') and binding == 'imported':
                        call_fact = frozenset()
                if binding == 'imported' and NUMERIC_CONVERSIONS.fullmatch(callee_name):
                    before = match_start - 1
                    while before >= 0 and code[before].isspace():
                        before -= 1
                    if before < 0 or code[before] != '.':
                        call_fact = frozenset()
                if sink and sink[0] == 'js.taint.sql' and sink_binding == 'imported':
                    # Rows returned by a query come from the database. The
                    # arguments are checked at the SQL sink itself; they do
                    # not make the result request input (bound parameters
                    # are data, not the rows the query returns).
                    call_fact = frozenset()
                # Unknown calls may transform or serialize their arguments;
                # their return is not proof of object identity.
                call_fact = self.materialize(call_fact, state)
                if mutation is None and opaque_callable:
                    call_fact = _join(call_fact, _Fact(refs=(_OPAQUE_CALLABLE,)))
                if mutation is not None:
                    call_fact = mutation
                    sole_local_call = (code[start:match_start].strip() in {'', 'await'} and closing + 1 == end)
                # Unknown code may throw. Record the invocation-time store,
                # not every unrelated statement prefix in a try block.
                self.throws.append((self.materialize(_join(*argument_facts), state), state.copy()))
            self.sql_call_proof(match_start, closing + 1, proof_role, proof_value, state)
            call_fact, postfix_end = self.sql_postfix(call_fact, closing + 1, end, state)
            key_update_prefix = (self.engine.has_property_key_updates
                                 and code[start:match_start].rstrip().endswith(('++', '--')))
            if key_update_prefix:
                self.incomplete.add(f'{self.engine.key_construction_label} key mutation in a complex call expression is incomplete')
            call_fact, postfix_end = self.array_postfix(call_fact, postfix_end, end, state,
                                                       update_prefix=key_update_prefix)
            selectors, call_end = self.selectors(postfix_end, end, stop_at_call=True)
            for key, computed in selectors:
                selected = self.value(*computed, state) if computed is not None else frozenset()
                unknown = not _refs(call_fact) or bool(frozenset(call_fact))
                call_fact = self.property(call_fact, key, state)
                if unknown:
                    call_fact = _join(call_fact, selected)
            sole_local_call = code[start:match_start].strip() in {'', 'await'} and call_end == end
            facts.append(call_fact)
            remainder[match_start - start:call_end - start] = [' '] * (call_end - match_start)
            source_remainder[match_start - start:call_end - start] = [' '] * (call_end - match_start)
            cursor = call_end
        remaining = ''.join(remainder)
        if self.engine.has_property_key_updates and saw_call and _KEY_UPDATE.search(remaining):
            self.incomplete.add(f'{self.engine.key_construction_label} key mutation in a complex call expression is incomplete')
        for source, _ in assignment_sources(''.join(source_remainder)):
            facts.append(frozenset({_Trace(('source', source), (source,))}))
        consumed = 0
        for match in re.finditer(r'(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*', remaining):
            if match.start() < consumed:
                continue
            name = match.group(0)
            name = re.sub(r'\s+', '', name)
            if name in {'true', 'false', 'null', 'undefined', 'new', 'await', 'typeof', 'void'}:
                continue
            after = remaining[match.end():].lstrip()
            if after.startswith(':'):
                continue  # object literal keys are not variable references
            member = self.access(start + match.start(), end)
            if member:
                facts.append(self.read_access(member, state))
                consumed = member[2] - start
            if '.' in name and name in state and not _refs(self.reference(name.split('.')[0], state)):
                facts.append(state[name])
        result = _join(*facts)
        reflect_writer = _REFLECT_SET in _refs(result)
        map_value = any(_map_ref(ref) or ref == _MAP or ref in _MAP_METHODS for ref in _refs(result))
        opaque_calls = ([match for match in re.finditer(
            r'(?:[)\]>]\s*(?:\?\.\s*)?|\?\.\s*|[\w$)\]>]\s*!\s*)\(', code[start:end])
            if text[start + match.end() - 1] in '(`'
            and (not match.group().startswith('>') or self.generic_arguments_before(start, start + match.start()))]
            if reflect_writer or map_value or self.rule == 'js.taint.sql' and self.engine.drizzle_imports else [])
        if map_value and (any(remainder[match.end() - 1] == '('
                              and text[start + match.end() - 1] == '(' for match in opaque_calls)
                          or _MAP in _refs(result) and re.match(r'new\s+', text[start:end])):
            self.incomplete.add('Map requires supported callable and constructor syntax')
            self.mark_array_write_contracts(result, state, recursive=True, objects=True)
        if reflect_writer and any(remainder[match.end() - 1] == '('
                                  and text[start + match.end() - 1] == '(' for match in opaque_calls):
            # Grouped and returned calls bypass ordinary dispatch. A captured
            # writer in an unconsumed call cannot certify the receiver clean.
            self.incomplete.add('Reflect.set requires supported callable syntax')
            self.mark_array_write_contracts(result, state, recursive=True, objects=True)
            self.throws.append((self.materialize(result, state), state.copy()))
        if opaque_calls and self.rule == 'js.taint.sql' and self.engine.drizzle_imports:
            # Computed/grouped calls and calls of returned functions are not
            # local summaries in this frontend. Their results can be raw SQL
            # wrappers even when the argument is an ordinary request scalar.
            # TypeScript generic/non-null calls have the same opaque result.
            # Template interpolation braces are masked as parentheses, so
            # require a real call/tag opening in the original source.
            # Inspect executable code, retaining this provenance across an
            # assignment before a later, otherwise-bound SQL interpolation.
            if any(remainder[match.end() - 1] == '(' for match in opaque_calls):
                if self.engine.collect_sql_proofs:
                    self.incomplete.add('Drizzle SQL proof requires supported call dispatch')
                if self.sql_reachable(result, state):
                    self.incomplete.add('Drizzle SQL object escaped to an unsupported call expression')
                self.invalidate_sql_arrays(result, state)
            result = _sql_transfer(self.materialize(result, state), 'opaque')
        for location, expr_start, rule, label in self.engine.write_sinks:
            if rule == self.rule and start <= location < end:
                self.effect(location, label, self.value(expr_start, end, state), state)
        return result if sole_local_call else self.materialize(result, state)

    def expression(self, start, end, state):
        text = self.engine.text
        raw = text[start:end].strip()
        offset = start + len(text[start:end]) - len(text[start:end].lstrip())
        entries = _declaration_entries(text, self.scope.code, start, end)
        if entries:
            for kind, names, left, rhs, finish in entries:
                fact = self.value(rhs, finish, state) if rhs is not None else frozenset()
                binding = self.callable(rhs, finish, state) if rhs is not None else None
                if rhs is not None and binding is None:
                    required = re.match(r"\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", text[rhs:finish])
                    if required and not required.group(1).startswith(('./', '../', '/')):
                        binding = 'imported'
                pattern_end = rhs - 1 if rhs is not None else finish
                if text[left:pattern_end].lstrip().startswith(('{', '[')):
                    self.bind_pattern(left, pattern_end, fact, state, start, binding=binding,
                                      input_kind=self.binding_input(rhs, finish, state) if rhs is not None else 'undefined')
                else:
                    for name in names:
                        if (kind == 'var' and rhs is None and
                                self.engine.binding(self.scope, name, start) in state.binding_kinds):
                            # Hoisting already initialized this cell. A later
                            # bare var declaration does not replace a formal
                            # or an earlier assignment with undefined.
                            continue
                        self.assign(name, fact, state, start, binding,
                                    self.binding_input(rhs, finish, state) if rhs is not None else 'undefined')
            return state
        compound = re.match(r'([A-Za-z_$][\w$]*)\s*(\+=|\|\|=|&&=|\?\?=)\s*(.+)', raw, re.S)
        if compound:
            if compound.group(2) in {'||=', '&&=', '??='}:
                self.value(offset, end, state)
                return state
            name = compound.group(1)
            old = self.materialize(self.reference(name, state), state)
            fact = self.value(offset + compound.start(3), end, state)
            joined = _join(old, fact)
            self.assign(name, _Fact(joined, _refs(joined), key_value=None), state, start)
            return state
        declaration = None
        for pattern in (DESTRUCT_OBJECT, DESTRUCT_ARRAY, ASSIGN_DECL, ASSIGN_SIMPLE):
            match = pattern.match(raw)
            if match:
                declaration = (pattern, match)
                break
        if declaration:
            pattern, match = declaration
            rhs = offset + match.start(2)
            fact = self.value(rhs, end, state)
            target = match.group(1).split(':', 1)[0] if pattern is ASSIGN_DECL else match.group(1)
            binding = self.callable(rhs, end, state)
            if binding is None:
                required = re.match(r"\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", text[rhs:end])
                if required and not required.group(1).startswith(('./', '../', '/')):
                    binding = 'imported'
            for name in parse_targets(target):
                self.assign(name, fact, state, start, binding, self.binding_input(rhs, end, state))
        else:
            self.value(start, end, state)
        return state

    def block(self, statements, state):
        for statement in statements:
            if state is None:
                break
            state = self.statement(statement, state)
        return state

    @staticmethod
    def restore(state, outer, names):
        if state is None:
            return None
        for name in names:
            if name in outer:
                key = outer.owners.get(name)
                state[name] = state.cells.get(key, outer[name])
            else:
                state.pop(name, None)
            if name in outer.bindings:
                state.bindings[name] = outer.bindings[name]
            else:
                state.bindings.pop(name, None)
            if name in outer.owners:
                state.owners[name] = outer.owners[name]
            else:
                state.owners.pop(name, None)
        return state

    def statement(self, node, state):
        self.engine.budget.spend()
        try:
            return self.transfer(node, state)
        except _NoNormalCompletion:
            return None

    def for_of_constants(self, scope):
        """Cache immutable lexical identities, separately from their initializers."""
        constants, initializers, owner = set(), [], scope
        while owner is not None:
            cached = self.engine.for_of_const_cache.get(owner)
            if cached is None:
                keys, spans = set(), []
                pending = list(self.engine.scope_statements(owner))
                while pending:
                    statement = pending.pop()
                    self.engine.budget.spend()
                    for kind, names, left, rhs, end in _declaration_entries(
                            self.engine.text, owner.code, statement.start, statement.end):
                        if kind == 'const':
                            keys.update(self.engine.binding(owner, name, left) for name in names)
                            spans.append((left, rhs - 1 if rhs is not None else end))
                    if statement.kind == 'for':
                        declaration = re.match(r'\s*const\s+(.+?)\s+(?:of|in)\s+',
                                               self.engine.text[statement.start:statement.end], re.S)
                        if declaration:
                            keys.update(self.engine.binding(owner, name, statement.start)
                                        for name in _binding_names(declaration.group(1)))
                    pending.extend((*statement.body, *statement.alternate))
                    if statement.kind == 'try':
                        pending.extend(statement.extra or ())
                cached = self.engine.for_of_const_cache[owner] = keys, spans
            constants.update(cached[0])
            initializers.extend(cached[1])
            owner = owner.parent
        return constants, initializers

    def for_of_binding_boundary(self, node, iterator, local_names, state):
        """Keep unsupported immutable/TDZ completion from proving cleanup."""
        pattern = self.scope.code[node.start + iterator.start(2):node.start + iterator.end(2)]
        if local_names and any(
                name in local_names
                for default in re.finditer(r'=(?!=|>)([^,}\]]+)', pattern)
                for name in re.findall(r'(?<![\w$.])[A-Za-z_$][\w$]*', default.group(1))):
            self.incomplete.add('Native array for.of destructuring default needs lexical initialization order')
            self.throws.append((frozenset(), state.copy()))

        spans = [(self.scope, min(statement.start for statement in node.body),
                  max(statement.end for statement in node.body))]
        visited = set()
        while spans:
            scope, start, end = spans.pop()
            if (scope, start, end) in visited:
                continue
            visited.add((scope, start, end))
            constants, initializers = self.for_of_constants(scope)
            code = scope.code[start:end]
            writes = []
            for expression in (
                r'(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:=(?!=|>)|\+=|-=|\*=|/=|\?\?=|&&=|\|\|=|\+\+|--)',
                r'(?<![\w$])(?:\+\+|--)\s*([A-Za-z_$][\w$]*)',
            ):
                writes.extend((match.group(1), start + match.start(1)) for match in re.finditer(expression, code))
            pairs = _pairs(scope.code, start, end)
            for opening, closing in pairs.items():
                if (opening < closing and scope.code[opening] in '[{'
                        and re.match(r'\s*=(?!=|>)', scope.code[closing + 1:end])):
                    writes.extend((name, opening) for name in _binding_names(self.engine.text[opening:closing + 1]))
            if any(self.engine.binding(scope, name, position) in constants
                   and not any(left <= position < right for left, right in initializers)
                   for name, position in writes):
                self.incomplete.add('Native array for.of immutable binding assignment requires abrupt completion')
                self.throws.append((frozenset(), state.copy()))
                return
            # A selected helper can abort before its apparent cleanup too.
            # Inspect visible callable references without executing a body;
            # recursive helpers share the same finite visited set.
            for match in re.finditer(r'(?<![\w$.])[A-Za-z_$][\w$]*', code):
                if code[match.end():].lstrip().startswith(':'):
                    continue
                name = match.group()
                target = (self.callable(start + match.start(), start + match.end(), state)
                          if scope is self.scope else self.engine.lookup(scope, name))
                if isinstance(target, _Scope):
                    spans.append((target, target.body_start, target.body_end))

    def native_for_of(self, node, iterator, value, state, outer, local_names):
        """Visit a proven native array's live indexed values in iteration order.

        GetIterator captures the array once. Each subsequent next operation
        reads its current length and indexed value, so body writes, shifts and
        truncation must be visible without replacing the captured receiver.
        Unknown iterators and lengths retain the ordinary conservative loop
        path, with an explicit boundary whenever native array proof is lost.
        """
        refs = _refs(value)
        arrays = refs & state.array_lengths.keys()
        if any(_map_ref(ref) for ref in refs):
            self.incomplete.add('Map for.of requires supported iterator semantics')
        if not arrays:
            return False, None
        if (refs != arrays or frozenset(value) or getattr(value, 'absent', False)
                or getattr(value, 'scalar_alternative', False)
                or not self.ordinary_spread_iterator(refs, state)):
            self.incomplete.add('Native array for.of requires a known ordinary iterator and finite extent')
            return False, None
        if any(state.array_lengths[ref] is None for ref in refs):
            # Widened recursive arrays still have finite element facts. Their
            # cardinality is unknown, so use the monotone loop transfer and
            # preserve its possible zero-iteration path rather than unrolling.
            return False, None

        self.for_of_binding_boundary(node, iterator, local_names, state)
        pattern = (node.start + iterator.start(2), node.start + iterator.end(2))
        outer_breaks, outer_continues = self.breaks, self.continues
        return_count, throw_count = len(self.returns), len(self.throws)
        loop_keys = {self.engine.binding(self.scope, name, node.start) for name in local_names}
        captured = any(loop_keys & keys for keys in self.engine.capture_keys.values())
        exits = []
        try:
            for ref in refs:
                current, cursor = state.copy(), 0
                while current is not None:
                    self.engine.budget.spend()
                    length = current.array_lengths.get(ref)
                    if length is None or not self.ordinary_spread_iterator((ref,), current):
                        self.incomplete.add('Native array for.of iteration requires a known ordinary live extent')
                        exits.append(current)
                        break
                    if cursor >= length:
                        exits.append(current)
                        break
                    if cursor and captured:
                        self.incomplete.add('Native array for.of per-iteration captured bindings require closure identity')
                        exits.append(current)
                        break
                    self.breaks, self.continues = [], []
                    selected = self.property(_Fact(refs=(ref,)), str(cursor), current)
                    constrained = {target for target in _refs(selected) if any(
                        marker in current.heap.get(target, {}) for marker in _HEAP_METADATA)}
                    if constrained:
                        # An element can be frozen or have nonwritable/accessor
                        # properties even when the array itself is ordinary.
                        # The property model does not distinguish those cases.
                        # Keep the no-write and throwing alternatives, and
                        # prevent a selected helper from strongly erasing them.
                        self.incomplete.add('Native array for.of element property contracts require unsupported write semantics')
                        exits.append(current.copy())
                        self.throws.append((frozenset(), current.copy()))
                        current.weak_refs.update(constrained)
                    missing = selected is _ABSENT or (getattr(selected, 'absent', False)
                                                     and not _refs(selected) and not frozenset(selected))
                    if (not _refs(selected) or frozenset(selected)
                            or getattr(selected, 'scalar_alternative', False)
                            or getattr(selected, 'absent', False)):
                        # Heap scalar facts do not distinguish a string from
                        # null/undefined. Member access (including in a selected
                        # helper) can throw before a later element cleans an
                        # object. Preserve that exceptional store; only proven
                        # object elements justify unconditional cleanup.
                        self.throws.append((frozenset(), current.copy()))
                    for name in local_names:
                        current.owners[name] = self.engine.binding(self.scope, name, node.start)
                    try:
                        self.bind_pattern(*pattern, selected, current, node.start, missing=missing,
                                          input_kind='undefined' if missing else None)
                        current = self.block(node.body, current)
                    except _NoNormalCompletion:
                        current = None
                    exits.extend(self.breaks)
                    current = _join_states(current, *self.continues)
                    cursor += 1
                    if current is not None:
                        remaining = current.array_lengths.get(ref)
                        if remaining is not None and remaining - cursor > self.engine.budget.remaining:
                            self.incomplete.add('Native array for.of remaining visits exceed the taint work limit')
                            exits.append(current)
                            break
        finally:
            self.breaks, self.continues = outer_breaks, outer_continues
            for _, exit_state in (*self.returns[return_count:], *self.throws[throw_count:]):
                self.restore(exit_state, outer, local_names)
        return True, self.restore(_join_states(*exits), outer, local_names)

    def for_of_elements(self, iterable, state):
        """Read widened array element alternatives without flattening aliases."""
        if iterable is None:
            return None
        refs = _refs(iterable)
        if not refs or any(ref not in state.array_lengths for ref in refs):
            return iterable
        elements = [value for ref in refs for key, value in state.heap.get(ref, {}).items()
                    if key is None or self.array_index(key) is not None]
        return _join(frozenset(iterable), _alternatives(*elements))

    def transfer(self, node, state):
        if node.kind == 'commonjs_import':
            for name in node.extra:
                key = self.engine.import_path(self.scope, [name])
                fact, binding = frozenset(), None
                if key is not None:
                    fact = self.engine.import_value(key, state, self.rule) or frozenset()
                    source = self.engine.final_states.get((key[0], self.rule))
                    if source is not None and key not in state.written_cells:
                        binding = source.bindings.get(key[2])
                # require/destructuring takes a value snapshot at this point.
                # Its local cell is not the exporting module's mutable slot.
                state.owners[name] = self.engine.lexical_binding(self.scope, name, node.start)
                self.assign(name, fact, state, node.start, binding)
            return state
        if node.kind == 'commonjs_export':
            kind, members = node.extra
            value = self.value(node.start, node.end, state)
            if kind == 'object':
                namespace = value
            elif kind == 'namespace':
                namespace = state.get('@namespace')
                if namespace is None:
                    ref = (self.scope, self.scope.body_start, 'commonjs')
                    state.heap[ref] = {}
                    namespace = _Fact(refs=(ref,))
            else:
                namespace = None
            for name, key, begin, end in members:
                fact = self.property(value, name, state) if kind == 'object' else value
                # Field extraction must not retain the container reference:
                # its unrelated fields must not taint a clean named export.
                if kind == 'object':
                    fact = _join(*(state.heap[ref].get(name, frozenset()) for ref in _refs(value)))
                self.assign(key, fact, state, begin, self.callable(begin, end, state))
                if kind == 'namespace':
                    self.write_property(namespace, name, fact, state, initialize_export=True)
            if namespace is not None:
                for ref in _refs(namespace):
                    self.engine.commonjs_namespace_refs[ref] = self.scope
                self.assign('@namespace', namespace, state, node.start)
            return state
        if node.kind == 'module_default':
            value = self.value(node.start, node.end, state)
            self.assign('@default', value, state, node.start,
                        self.callable(node.start, node.end, state))
            return state
        if node.kind == 'block':
            local = self.engine.declarations(node.body, block=True)
            outer = state.copy()
            break_count, continue_count = len(self.breaks), len(self.continues)
            return_count, throw_count = len(self.returns), len(self.throws)
            for name in local:
                state[name], state.bindings[name] = frozenset(), None
                state.owners[name] = self.engine.binding(self.scope, name, node.start + 1)
                state.binding_kinds[state.owners[name]] = 'undefined'
            result = self.block(node.body, state)
            for exit_state in (*self.breaks[break_count:], *self.continues[continue_count:]):
                self.restore(exit_state, outer, local)
            for _, exit_state in (*self.returns[return_count:], *self.throws[throw_count:]):
                self.restore(exit_state, outer, local)
            return self.restore(result, outer, local)
        if node.kind == 'if':
            self.value(node.start, node.end, state)
            truth = self.condition_truth(node.start, node.end, state)
            left = self.block(node.body, state.copy()) if truth is not False else None
            right = self.block(node.alternate, state.copy()) if truth is not True else None
            return _join_states(left, right)
        if node.kind == 'try':
            return_count, throw_count = len(self.returns), len(self.throws)
            break_count, continue_count = len(self.breaks), len(self.continues)
            current = self.block(node.body, state.copy())
            handler = None
            if node.alternate and self.throws[throw_count:]:
                thrown = self.throws[throw_count:]
                self.throws[throw_count:] = []
                caught = _join_states(*(exit_state for _, exit_state in thrown))
                outer = caught.copy()
                value = _join(*(fact for fact, _ in thrown))
                handler_return, handler_throw = len(self.returns), len(self.throws)
                handler_break, handler_continue = len(self.breaks), len(self.continues)
                try:
                    if node.catch_range is not None:
                        self.bind_pattern(*node.catch_range, value, caught, node.alternate[0].start + 1)
                    handler = self.block(node.alternate, caught)
                except _NoNormalCompletion:
                    # Binding initializers are part of handler completion;
                    # their throws still run this try statement's finalizer.
                    handler = None
                self.restore(handler, outer, node.catch_names)
                for _, exit_state in (*self.returns[handler_return:], *self.throws[handler_throw:]):
                    self.restore(exit_state, outer, node.catch_names)
                for exit_state in (*self.breaks[handler_break:], *self.continues[handler_continue:]):
                    self.restore(exit_state, outer, node.catch_names)
            merged = _join_states(current, handler)
            if node.extra:
                # A normal finalizer preserves the pending completion/value;
                # an abrupt finalizer replaces it. Never union a cancelled
                # return into the function result or a throw into normal writes.
                returns, throws = self.returns[return_count:], self.throws[throw_count:]
                breaks, continues = self.breaks[break_count:], self.continues[continue_count:]
                self.returns[return_count:] = []
                self.throws[throw_count:] = []
                self.breaks[break_count:] = []
                self.continues[continue_count:] = []
                for destination, pending in ((self.returns, returns), (self.throws, throws)):
                    for value, exit_state in _distinct_completions(pending, state.budget):
                        tail = self.block(node.extra, exit_state.copy())
                        if tail is not None:
                            destination.append((value, tail))
                for destination, pending in ((self.breaks, breaks), (self.continues, continues)):
                    for exit_state in _distinct_completions(pending, state.budget, valued=False):
                        tail = self.block(node.extra, exit_state.copy())
                        if tail is not None:
                            destination.append(tail)
                return self.block(node.extra, merged.copy()) if merged is not None else None
            return merged
        if node.kind == 'switch':
            self.value(node.start, node.end, state)
            previous_breaks = self.breaks
            self.breaks = []
            fallthrough, exits = None, [] if node.extra else [state.copy()]
            for arm in node.body:
                fallthrough = self.block(arm.body, _join_states(state.copy(), fallthrough))
            exits.extend(self.breaks)
            self.breaks = previous_breaks
            return _join_states(fallthrough, *exits)
        if node.kind in {'while', 'for', 'do'}:
            header = list(_chunks(self.scope.code, node.start, node.end, ';'))
            outer = state.copy()
            loop_names = set()
            iteration = None
            iterable_value = None
            mandatory_iteration = False
            if node.kind == 'for' and len(header) == 1:
                iterator = re.match(r'\s*(?:(const|let|var)\s+)?(.+?)\s+(of|in)\s+(.+)',
                                    self.engine.text[node.start:node.end], re.S)
                if iterator:
                    iteration = (_binding_names(iterator.group(2)), node.start + iterator.start(4), node.end)
                    # A plain non-empty array literal makes for...of execute at
                    # least once on every normal path. Do not retain a
                    # zero-iteration state that can erase a closure assigned
                    # in that guaranteed first iteration. Spread-only arrays
                    # remain unknown because the spread can be empty.
                    iterable = self.scope.code[iteration[1]:iteration[2]].strip()
                    mandatory_iteration = (
                        iterator.group(3) == 'of'
                        and iterable.startswith('[') and iterable.endswith(']')
                        and bool(iterable[1:-1].strip())
                        and not iterable[1:-1].lstrip().startswith('...')
                    )
                    if iterator.group(1) in {'const', 'let'}:
                        loop_names.update(iteration[0])
                    if iterator.group(3) == 'of':
                        # Lexical loop bindings already shadow outer names
                        # while the iterable expression runs. They are still
                        # uninitialized: reading the outer array here could
                        # incorrectly certify a cleanup in an unreachable body.
                        iterable_code = self.scope.code[iteration[1]:iteration[2]]
                        if loop_names and any(
                                match.group() in loop_names
                                for match in re.finditer(r'(?<![\w$.])[A-Za-z_$][\w$]*(?![\w$])', iterable_code)
                                if not iterable_code[match.end():].lstrip().startswith(':')):
                            self.throws.append((frozenset(), state.copy()))
                            if iterable_code.strip() in loop_names:
                                return None
                            self.incomplete.add('Native array for.of iterable depends on an uninitialized lexical binding')
                        iterable_value = self.value(iteration[1], iteration[2], state)
                        handled, result = self.native_for_of(
                            node, iterator, iterable_value, state, outer, loop_names)
                        if handled:
                            return result
            if node.kind == 'for' and len(header) == 3:
                loop_names.update(name for kind, names, _, _, _ in _declaration_entries(
                    self.engine.text, self.scope.code, *header[0]) if kind != 'var' for name in names)
                for name in loop_names:
                    state.owners[name] = self.engine.binding(self.scope, name, node.start)
                state = self.expression(*header[0], state)
                condition, update = header[1], header[2]
            else:
                condition, update = (node.start, node.end), None
            outer_breaks, outer_continues = self.breaks, self.continues
            exits = []
            entry, current = state.copy(), state.copy()
            if node.kind == 'do' or mandatory_iteration:
                self.breaks, self.continues = [], []
                if mandatory_iteration:
                    names, left, right = iteration
                    fact = (self.for_of_elements(iterable_value, current) if iterable_value is not None
                            else self.value(left, right, current))
                    for name in names:
                        if name in loop_names:
                            current.owners[name] = self.engine.binding(self.scope, name, node.start)
                        self.assign(name, fact, current, node.start)
                current = self.block(node.body, current)
                exits.extend(self.breaks)
                current = _join_states(current, *self.continues)
                if current is None:
                    self.breaks, self.continues = outer_breaks, outer_continues
                    return self.restore(_join_states(*exits), outer, loop_names)
                # Both do...while and a definitely non-empty for...of have
                # already executed their mandatory first body. Subsequent
                # fixed-point iterations start from that post-body state.
                entry = current.copy()
            if self.scope.code[condition[0]:condition[1]].strip() == 'false':
                self.breaks, self.continues = outer_breaks, outer_continues
                return self.restore(_join_states(current, *exits), outer, loop_names)
            condition_exit = current
            while True:
                self.breaks, self.continues = [], []
                # The loop-head approximant and the post-condition store are
                # different program points. Evaluating a condition directly
                # into `current` lets a strong update (for example a helper
                # that cleans a captured value) fight the entry join forever:
                # the condition clears it, then the join restores it before
                # comparing against the cleared state. Keep the head monotone
                # and carry the condition's side effects only along paths that
                # actually evaluate it.
                condition_state = current.copy()
                try:
                    if iterable_value is None:
                        self.value(*condition, condition_state)
                except _NoNormalCompletion:
                    self.breaks, self.continues = outer_breaks, outer_continues
                    return self.restore(_join_states(*exits), outer, loop_names)
                body_state = condition_state.copy()
                if iteration:
                    names, left, right = iteration
                    fact = (self.for_of_elements(iterable_value, body_state) if iterable_value is not None
                            else self.value(left, right, body_state))
                    for name in names:
                        if name in loop_names:
                            body_state.owners[name] = self.engine.binding(self.scope, name, node.start)
                        self.assign(name, fact, body_state, node.start)
                after = self.block(node.body, body_state)
                after = _join_states(after, *self.continues)
                if after is not None and update is not None:
                    try:
                        after = self.expression(*update, after)
                    except _NoNormalCompletion:
                        after = None
                exits.extend(self.breaks)
                # A pending heap-call summary has no normal output yet.
                # Keep earlier iterations rather than resetting to entry and
                # alternating forever between populated and empty heaps.
                merged = _join_states(entry, current, after)
                if merged == current:
                    condition_exit = condition_state
                    break
                current = merged
            self.breaks, self.continues = outer_breaks, outer_continues
            return self.restore(_join_states(condition_exit, *exits), outer, loop_names)
        if node.kind == 'return':
            value = self.value(node.start, node.end, state)
            self.returns.append((value, state.copy()))
            return None
        if node.kind == 'throw':
            value = self.value(node.start, node.end, state)
            self.throws.append((value, state.copy()))
            return None
        if node.kind in {'break', 'continue'}:
            (self.breaks if node.kind == 'break' else self.continues).append(state.copy())
            return None
        return self.expression(node.start, node.end, state)


class _Engine:
    def __init__(self, text, code, graph=None, modules=()):
        self.graph = graph
        self.collect_sql_proofs = False
        self.sql_proofs = {}
        self.source_free = False
        self.module_roots = {}
        self.drizzle_imports = set()
        self.drizzle_constructors = set()
        self.module_kinds, self.strict_modes = {}, {}
        self.global_undefined_vars = set()
        self.default_targets = {}
        self.commonjs_targets = {}
        self.commonjs_namespace_refs = {}
        self.commonjs_locals = set()
        self.source_root = Path(commonpath([str(module.path.parent) for module in modules])) if modules else None
        if modules:
            chunks, masks, offset = [], [], 0
            for module in modules:
                module.start, module.end = offset, offset + len(module.text)
                chunks.extend((module.text, '\n;\n'))
                masks.extend((module.code, '\n;\n'))
                offset = module.end + 3
            text, code = ''.join(chunks), ''.join(masks)
        self.text, self.code = text, code
        self.has_object_projections = any(name in text for name in _OBJECT_PROJECTION_NAMES)
        key_constructors = [name for name in ('fromEntries', 'groupBy') if name in text]
        key_operations = ['Object.' + name for name in key_constructors]
        if 'Reflect' in text:
            key_operations.append('Reflect.set')
        self.tracks_map_keys = bool(re.search(r'\bMap\b', code))
        if self.tracks_map_keys:
            key_operations.append('Map')
        self.tracks_property_keys = bool(key_operations)
        self.key_construction_label = ' / '.join(key_operations)
        self.has_property_key_updates = self.tracks_property_keys and _KEY_UPDATE.search(code) is not None
        # Allocation-site contexts are finite but their heap shapes can grow
        # exponentially through a small chain of binary factories. Count the
        # actual copied/traversed facts as well as transfers. Larger selected
        # components receive proportional work; exhaustion is an explicit
        # incomplete analysis, never an empty successful finding stream.
        self.work_limit = max(500_000, 128 * len(code))
        sinks = []
        for left, right in ([(m.start, m.end) for m in modules] if modules else [(0, len(text))]):
            aliases, functions = child_process_bindings(text[left:right].splitlines())
            sinks.extend((a + left, b + left, rule, label, call)
                         for a, b, rule, label, call in
                         child_process_sinks(text[left:right], code[left:right], aliases, functions))
        for regex, rule, label, call in SINKS:
            sinks.extend((match.start(), match.end(), rule, label, call) for match in regex.finditer(code))
        self.call_sinks = {start: (rule, label) for start, _, rule, label, call in sinks if call}
        self.write_sinks = [(start, expr_start, rule, label) for start, expr_start, rule, label, call in sinks if not call]
        targets = [match.start() for match in BINDING_WRITE_TARGET.finditer(text)
                   if code[match.start()] == text[match.start()]]
        self.binding_write_sinks = False
        if targets:
            assignment_after = re.compile(r'\s*=(?!=|>)')
            for opening, closing in _pairs(code).items():
                if code[opening] not in '[{' or not assignment_after.match(code, closing + 1):
                    continue
                candidate = bisect_right(targets, opening)
                if candidate < len(targets) and targets[candidate] < closing:
                    self.binding_write_sinks = True
                    break
        if not sinks and not self.binding_write_sinks:
            # No rule can emit a finding without one of these exact sinks.
            # Avoid parsing scopes and constructing their capture graph for
            # sink-free components; every selected module was still inspected.
            self.scopes = []
            return
        if modules:
            self.functions, roots = [], []
            for module in modules:
                root, functions = _function_scopes(module.text, module.code)
                for scope in [root, *functions]:
                    scope.start += module.start
                    scope.end += module.start
                    scope.body_start += module.start
                    scope.body_end += module.start
                    scope.params = tuple((names, rest, None if default is None else
                                          (default[0] + module.start, default[1] + module.start),
                                          (pattern[0] + module.start, pattern[1] + module.start))
                                         for names, rest, default, pattern in scope.params)
                    scope.code = code if scope.code == module.code else _ComponentCode(
                        code, scope.code, module.start)
                module.root = root
                self.module_roots[root] = module
                self.drizzle_imports.update((root, name) for name, entry in module.imports.items()
                                            if entry == ('drizzle-orm', 'sql'))
                self.drizzle_constructors.update((root, name) for name, entry in module.imports.items()
                                                 if entry == ('drizzle-orm', 'SQL'))
                roots.append(root)
                self.functions.extend(functions)
                if module.anonymous_default is not None:
                    begin = module.start + module.anonymous_default
                    candidates = [fn for fn in root.children if begin <= fn.start
                                  and re.fullmatch(r'\s*(?:async\s*)?\(*\s*', code[begin:fn.start])]
                    if candidates:
                        self.default_targets[root] = min(candidates, key=lambda fn: fn.start)
            self.root = roots[0]
            self.scopes = [*roots, *self.functions]
        else:
            self.root, self.functions = _function_scopes(text, code)
            self.scopes = [self.root, *self.functions]
        # Every concrete origin comes from a source pattern, bare route
        # params, or a destructured framework parameter. Check the entire
        # selected component, including source-only dependencies. Parameters
        # and captures alone cannot manufacture a concrete source origin.
        # Keep text matches conservative (even inert strings may retain work).
        self.source_free = (not any(pattern.search(text) for pattern, _ in SOURCE_PATTERNS)
                            and re.search(r'\bparams\b', code, re.IGNORECASE) is None
                            and not any(scope.parameter_sources for scope in self.functions)
                            and not (self.drizzle_imports and any(rule == 'js.taint.sql'
                                     for rule, _label in self.call_sinks.values())))
        if self.source_free:
            return
        self.summaries, self.final_states = {}, {}
        # Ordered sets (dict keys), like _HeapCall.readers.
        self.dependents = defaultdict(dict)
        self.heap_calls = {}
        self.modeled_callbacks = set()
        self.escaped_callbacks = set()
        self.flatmap_result_kinds = {}
        self.predicate_result_truths = {}
        self.has_array_callbacks = any(name in self.text for name in (
            'from', 'groupBy', 'flatMap', 'map', 'forEach', 'reduce', 'reduceRight', 'some', 'every', 'filter',
            'find', 'findIndex', 'findLast', 'findLastIndex', 'sort', 'toSorted'))
        self.widened_calls, self.exact_calls, self.recursive = {}, defaultdict(list), set()
        self.current_task = None
        self.heap_solve_depth = 0
        self.solving = set()
        self.pending, self.queued = deque(), set()
        self.binding_regions = {}
        self.for_of_const_cache = {}
        for scope in self.scopes:
            scope.statements = _Parser(scope).sequence(scope.body_start, scope.body_end) if not scope.concise else []
            if scope.parent is not None:
                # Keep lexical identities, not every function's parsed body.
                # Evaluation reparses this immutable source span for its task.
                self.binding_regions[scope] = self.regions(scope)
                scope.statements = None
        for root, module in self.module_roots.items():
            for begin, end, names in module.commonjs_imports:
                root.statements.append(_Statement('commonjs_import', module.start + begin,
                                                 module.start + end, extra=names))
                self.commonjs_locals.update((root, name) for name in names)
            root.statements.sort(key=lambda node: node.start)
            if module.anonymous_default is not None:
                begin, end = module.start + module.anonymous_default, module.start + module.default_end
                root.statements = [node for node in root.statements if not begin <= node.start < end]
                root.statements.append(_Statement('module_default', begin, end))
                root.statements.sort(key=lambda node: node.start)
            for start, begin, end, members in module.commonjs_exports:
                start, begin, end = (position + module.start for position in (start, begin, end))
                root.statements = [node for node in root.statements if not start <= node.start < end]
                members = [(name, key, left + module.start, right + module.start)
                           for name, key, left, right in members]
                root.statements.append(_Statement('commonjs_export', begin, end,
                                                 extra=(module.commonjs, members)))
                root.statements.sort(key=lambda node: node.start)
                for _name, key, left, right in members:
                    literal = self.text[left:right].strip()
                    candidates = [fn for fn in root.children
                                  if (left <= fn.start and fn.end <= right)
                                  or (fn.name == literal and fn.declaration)]
                    if len(candidates) == 1:
                        self.commonjs_targets[root, key] = candidates[0]
        for scope in self.scopes:
            if scope.parent is None:
                self.binding_regions[scope] = self.regions(scope)
        for root, module in self.module_roots.items():
            self.binding_regions[root].extend((root.body_start, root.body_end, name) for name in module.imports)
        self.capture_keys = {}
        self.local_targets = {}
        for scope in self.functions:
            keys, targets = set(), set()
            ranges = [(scope.body_start, scope.body_end)]
            ranges.extend(default for _names, _rest, default, _pattern in scope.params if default is not None)
            ranges.extend(pattern for _names, _rest, _default, pattern in scope.params
                          if text[slice(*pattern)].lstrip().startswith(('{', '[')))
            for left, right in ranges:
                for match in re.finditer(r'(?<![\w$.])[A-Za-z_$][\w$]*', scope.code[left:right]):
                    start, end = left + match.start(), left + match.end()
                    if scope.code[end:right].lstrip().startswith(':'):
                        continue
                    name = match.group()
                    key = self.binding(scope, name, start)
                    if key[0] is not scope:
                        keys.add(key)
                    if scope.code[end:right].lstrip().startswith('('):
                        target = self.lookup(scope, name)
                        if target is not None:
                            targets.add(target)
                        # A constant arrow binding is also a lexical target.
                        targets.update(fn for fn in self.functions if fn.name == name)
            self.capture_keys[scope], self.local_targets[scope] = keys, targets
        while True:
            changed = False
            for scope, targets in self.local_targets.items():
                # A nested callback can be invoked by a native array method
                # without a syntactic call to its local name. Its outer cells
                # must cross the enclosing call boundary before that callback
                # runs. Transport captures only: nesting does not execute the
                # child or add it to the direct-call/effect graph.
                nested = {key for child in scope.children for key in self.capture_keys[child]
                          if key[0] is not scope}
                extra = (set().union(*(self.capture_keys[target] for target in targets)) | nested
                         ) - self.capture_keys[scope]
                if extra:
                    self.capture_keys[scope].update(extra)
                    changed = True
            if not changed:
                break
        self.heap_scopes = {
            scope for scope in self.functions
            if any(re.search(r'[\[{]', scope.code[left:right])
                   for left, right in [(scope.body_start, scope.body_end),
                                       *(default for _, _, default, _ in scope.params
                                         if default is not None),
                                       *(pattern for _, _, _, pattern in scope.params)])
            or re.search(r'\b(?:Object|Array|Reflect|Map)\b', scope.code[scope.body_start:scope.body_end])
            or any((key[0], key[2]) in self.drizzle_imports | self.drizzle_constructors
                   for key in self.capture_keys[scope])
        }
        # Shadowing identifies a lexical cell; it does not prove that the
        # cell contains a defined value. These functions need the same finite
        # caller contexts used for borrowed objects so a missing actual and a
        # clean string actual do not share one default-initializer decision.
        self.input_kind_scopes = {
            scope for scope in self.functions
            if any(name == 'undefined' for _left, _right, name in self.binding_regions[scope])
            or re.search(r'(?<![\w$.])undefined\s*(?:===|!==)|(?:===|!==)\s*undefined\b',
                         scope.code[scope.body_start:scope.body_end])
            or any(key[2] == 'undefined' and any(left == key[1] and name == key[2]
                   for left, _right, name in self.binding_regions[key[0]])
                   for key in self.capture_keys[scope])
        }
        self.heap_scopes.update(self.input_kind_scopes)
        # Factories hidden behind ordinary local wrappers still need an object
        # result, including allocations/throws in parameter initializers. The
        # capture graph already includes those calls and named arrow helpers.
        # This set only grows over the finite set of lexical functions.
        while True:
            added = {scope for scope in self.functions if scope not in self.heap_scopes
                     and self.local_targets[scope] & self.heap_scopes}
            kind_added = {scope for scope in self.functions if scope not in self.input_kind_scopes
                          and self.local_targets[scope] & self.input_kind_scopes}
            if not added and not kind_added:
                break
            self.heap_scopes.update(added)
            self.input_kind_scopes.update(kind_added)

    def module_kind(self, root):
        if root in self.module_kinds:
            return self.module_kinds[root]
        module = self.module_roots.get(root)
        kind = ('module' if module is not None and module.path.suffix in {'.mjs', '.mts'}
                else 'commonjs' if module is not None and module.path.suffix in {'.cjs', '.cts'}
                else 'script')
        # The module graph masks static import/export syntax for flow parsing.
        # Inspect its original lexical view once, skipping nested expressions
        # and bodies, to recognize ESM strictness even in a selected .js file.
        source = self.text[root.body_start:root.body_end]
        self.budget.spend(len(source))
        code = lexical_views(source)[1]
        pairs, cursor = _pairs(code), 0
        if source.startswith('#!'):
            while cursor < len(code) and source[cursor] not in '\n\r\u2028\u2029':
                self.budget.spend()
                cursor += 1
        identifier = re.compile(r'[A-Za-z_$][\w$]*')
        while cursor < len(code) and kind != 'module':
            self.budget.spend()
            if code[cursor] in '([{' and cursor in pairs:
                cursor = pairs[cursor] + 1
                continue
            word = identifier.match(code, cursor)
            if word is not None:
                after = word.end()
                if word.group() in {'import', 'export'}:
                    before = cursor - 1
                    while before >= 0 and (code[before].isspace() or code[before] == '\ufeff'):
                        before -= 1
                    lookahead = after
                    while lookahead < len(code) and (code[lookahead].isspace() or code[lookahead] == '\ufeff'):
                        lookahead += 1
                    if (before < 0 or code[before] != '.') and (word.group() == 'export'
                            or code[lookahead:lookahead + 1] != '('):
                        kind = 'module'
                cursor = after
            else:
                cursor += 1
        self.module_kinds[root] = kind
        return kind

    def strict_directive(self, scope):
        if scope.concise:
            return False
        source, cursor, end = self.text, scope.body_start, scope.body_end
        if scope.parent is None and source[cursor:cursor + 2] == '#!':
            # A legal root hashbang is a comment before the directive prologue.
            while cursor < end and source[cursor] not in '\n\r\u2028\u2029':
                self.budget.spend()
                cursor += 1
        while cursor < end:
            while cursor < end and (source[cursor].isspace() or source[cursor] == '\ufeff'):
                cursor += 1
            if source[cursor:cursor + 1] not in {'"', "'"}:
                return False
            start, quote = cursor, source[cursor]
            cursor += 1
            while cursor < end and source[cursor] != quote:
                self.budget.spend()
                cursor += 2 if source[cursor] == '\\' else 1
            if cursor >= end:
                return None
            cursor += 1
            literal_end = cursor
            while cursor < end and (source[cursor].isspace() or source[cursor] == '\ufeff'):
                cursor += 1
            if cursor < end and source[cursor] != ';':
                gap = source[literal_end:cursor]
                if not any(char in gap for char in '\n\r\u2028\u2029'):
                    return False  # The string is part of a larger expression.
                word = re.match(r'[A-Za-z_$][\w$]*', source[cursor:end])
                if word is None or word.group() in {'in', 'instanceof'}:
                    # Restricted-line-terminator and continuation forms require
                    # more grammar than this bounded directive recognizer.
                    return None
            if source[start:literal_end] in {'"use strict"', "'use strict'"}:
                return True
            if source[cursor:cursor + 1] == ';':
                cursor += 1
        return False

    def strict_mode(self, scope):
        original, pending, result = scope, [], False
        while scope is not None:
            if scope in self.strict_modes:
                result = self.strict_modes[scope]
                break
            self.budget.spend()
            directive = self.strict_directive(scope)
            if directive is True or (scope.parent is None and self.module_kind(scope) == 'module'):
                self.strict_modes[scope] = result = True
                break
            # The selected method recognizer includes both intrinsically strict
            # class methods and possibly sloppy object methods. Do not guess.
            pending.append((scope, directive is None or scope.method))
            scope = scope.parent
        for scope, uncertain in reversed(pending):
            if uncertain and result is not True:
                result = None
            self.strict_modes[scope] = result
        return self.strict_modes[original]

    def selected_import(self, scope, name):
        key = self.lexical_binding(scope, name)
        module = self.module_roots.get(key[0])
        imported = module.imports.get(name) if module is not None else None
        return bool(imported and name not in module.uncertain_requires
                    and self.graph.resolve(module, imported[0]) is not None)

    def relative_import(self, scope, name):
        # A helper excluded from the selected scan is unknown, not a proof of
        # sanitization. This also covers missing and ambiguous dependencies.
        key = self.lexical_binding(scope, name)
        module = self.module_roots.get(key[0])
        entry = module.imports.get(name) if module is not None else None
        return bool(entry and entry[0].startswith(('./', '../')))

    def export_key(self, module, name):
        found = self.graph.exported(module, name)
        if found is None:
            return None
        target, local = found
        if target.root not in self.module_roots:
            return None
        return target.root, target.root.body_start, local

    def import_path(self, scope, names):
        owner = self.lexical_binding(scope, names[0])[0]
        module = self.module_roots.get(owner)
        entry = module.imports.get(names[0]) if module is not None else None
        if entry is None or names[0] in module.uncertain_requires:
            return None
        target = self.graph.resolve(module, entry[0])
        if target is None:
            return None
        found = ((target, '@namespace') if entry[1] == '*'
                 else self.graph.exported(target, entry[1]))
        for name in names[1:]:
            if found is None or found[1] != '@namespace':
                return None
            found = self.graph.exported(found[0], name)
        if found is None or found[0].root not in self.module_roots:
            return None
        return found[0].root, found[0].root.body_start, found[1]

    def call_label(self, callee):
        label = (callee.name or '<callback>') + '()'
        if len(self.module_roots) > 1:
            root = callee
            while root.parent is not None:
                root = root.parent
            module = self.module_roots[root]
            label = f'{module.path.relative_to(self.source_root).as_posix()}:{label}'
        return label

    def import_value(self, key, state, rule, *, captured_require=False):
        owner = key[0]
        task = self.current_task
        current_scope = task.scope if isinstance(task, _HeapCall) else task
        root = current_scope
        while root is not None and root.parent is not None:
            root = root.parent
        if owner not in self.module_roots or (owner is root and not captured_require):
            return None
        if task is not None:
            self.dependents[(owner, rule)][task] = None
        if key in state.cells:
            return state.cells[key]
        source = self.final_states.get((owner, rule))
        if source is None:
            return frozenset()
        fact = source.cells.get(key, source.get(key[2], frozenset()))
        state.cells[key] = fact
        state.binding_kinds[key] = source.binding_kinds.get(key)
        pending = list(_refs(fact))
        while pending:
            ref = pending.pop()
            if ref in state.heap:
                continue
            state.heap[ref] = dict(source.heap.get(ref, {}))
            namespace_owner = self.commonjs_namespace_refs.get(ref)
            if namespace_owner is not None:
                module = self.module_roots[namespace_owner]
                for name in module.exports:
                    exported = self.export_key(module, name)
                    if exported in source.written_cells:
                        state.written_cells.add(exported)
                        if exported in source.cells:
                            state.cells[exported] = source.cells[exported]
                            state.binding_kinds[exported] = source.binding_kinds.get(exported)
            for value in state.heap[ref].values():
                pending.extend(_refs(value) - state.heap.keys())
            if ref in source.array_lengths:
                state.array_lengths[ref] = source.array_lengths[ref]
            if ref in source.own_orders:
                state.own_orders[ref] = source.own_orders[ref]
        state.weak_refs.update(source.weak_refs & state.heap.keys())
        return fact

    def import_captures(self, callee, state, rule):
        for key in self.capture_keys[callee]:
            self.import_value(key, state, rule)

    def call_target(self, scope, name, state, rule):
        parts = name.split('.')
        if len(parts) == 1 and parts[0] in state:
            function = _function_target(state[parts[0]])
            if function is not None:
                return function
        local = self.lexical_binding(scope, parts[0])
        if (local[0], parts[0]) in self.commonjs_locals and parts[0] not in state.bindings:
            # An independently analyzed closure may read its defining module's
            # require snapshot. Concrete calls already provide current cells.
            self.import_value(local, state, rule, captured_require=scope is not local[0])
            if len(parts) == 1:
                if local in state.written_cells:
                    return None
                source = self.final_states.get((local[0], rule))
                return source.bindings.get(parts[0]) if source is not None else None
        if len(parts) == 2:
            receiver = state.get(parts[0], state.cells.get(local, frozenset()))
            refs = _refs(receiver)
            if refs and not frozenset(receiver):
                targets = []
                for ref in refs:
                    owner = self.commonjs_namespace_refs.get(ref)
                    if owner is None:
                        return None
                    key = self.export_key(self.module_roots[owner], parts[1])
                    if key is None or key in state.written_cells:
                        return None
                    source = self.final_states.get((owner, rule))
                    if self.current_task is not None:
                        self.dependents[(owner, rule)][self.current_task] = None
                    targets.append(source.bindings.get(key[2]) if source is not None else None)
                return targets[0] if all(target is targets[0] for target in targets) else None
        if parts[0] in state.bindings:
            return state.bindings[name] if len(parts) == 1 else None
        key = self.import_path(scope, parts)
        if key is not None:
            # A setter may have replaced the exported binding through another
            # import name or namespace. The exporter's initialization summary
            # is stale at this call site even if this spelling was never read.
            if key in state.written_cells:
                return None
            owner, _, local = key
            task = self.current_task
            if task is not None:
                self.dependents[(owner, rule)][task] = None
            source = self.final_states.get((owner, rule))
            return source.bindings.get(local) if source is not None else None
        if len(parts) == 1:
            return state.bindings.get(name) if name in state.bindings else self.lookup(scope, name)
        return None

    def enqueue(self, task):
        if task not in self.queued:
            self.queued.add(task)
            self.pending.append(task)

    def heap_required(self, callee, bound, state):
        # Scalar helpers use substitutable summaries even when their caller
        # allocates objects. Only objects the callee receives or captures need
        # a separate heap context; unrelated caller cells cannot affect it.
        return (callee in self.heap_scopes
                or self.tracks_property_keys and any(getattr(fact, 'key_value', None) is not None
                    for fact in (*bound.values(), *(_cell_value(key, state) for key in self.capture_keys[callee])))
                or any(_refs(fact) for fact in bound.values())
                # Unassigned formals live in the visible-name map. Use the
                # same lexical lookup as heap_input so a nested setter or
                # property reader cannot lose its captured object's identity
                # by taking a scalar summary before the first assignment.
                or any(_refs(_cell_value(key, state)) for key in self.capture_keys[callee]))

    def heap_input(self, callee, bound, incoming, recursive):
        state = _State(budget=self.budget)
        ancestors, parent = set(), callee.parent
        while parent is not None:
            ancestors.add(parent)
            parent = parent.parent
        # Formal parameters initially live in the visible-name map, before
        # any assignment creates a cell. Nested heap calls must capture their
        # current values too, including clean values that kill symbolic taint.
        available = incoming.cells.keys() | incoming.owners.values()
        state.cells = {key: _cell_value(key, incoming) for key in available
                       if key[0] in ancestors and key in self.capture_keys[callee]}
        state.binding_kinds = {key: incoming.binding_kinds.get(key) for key in state.cells}
        state.binding_kinds.update({self.binding(callee, name): kind
                                    for name, kind in getattr(bound, 'kinds', {}).items()})
        for name, key in incoming.owners.items():
            if key in state.cells and self.binding(callee, name) == key:
                state[name], state.owners[name] = state.cells[key], key
                state.bindings[name] = incoming.bindings.get(name)
        # Copy only reachable objects, preserving borrowed identities and cycles.
        pending = [*(ref for ref in incoming.heap if ref[0] == 'builtin'),
                   *frozenset().union(*(_refs(fact) for fact in (*bound.values(), *state.cells.values())))]
        if self.has_array_callbacks:
            # Hoisted declarations keep their selected function in bindings
            # until read as a value, so they may not have a heap reference yet.
            pending.extend((target, target.start, 'function') for target in state.bindings.values()
                           if isinstance(target, _Scope))
        while pending:
            ref = pending.pop()
            if ref in state.heap:
                continue
            self.budget.spend(_heap_work({ref: incoming.heap.get(ref, {})}))
            state.heap[ref] = dict(incoming.heap.get(ref, {}))
            target = _function_scope(ref) if self.has_array_callbacks else None
            if target is not None:
                # A selected callable's lexical cells are reachable inputs,
                # even when it travels through an alias, object or formal
                # parameter rather than a direct call to its declared name.
                # Transport the caller's live cells without executing the
                # function or reconstructing an escaped closure environment.
                self.budget.spend(1 + len(self.capture_keys[target]))
                for key in self.capture_keys[target]:
                    if (key in state.cells or key not in available
                            or (key[0] not in ancestors and key[0].parent is not None)):
                        continue
                    fact = _cell_value(key, incoming)
                    state.cells[key] = fact
                    state.binding_kinds[key] = incoming.binding_kinds.get(key)
                    name = key[2]
                    if incoming.owners.get(name) == key:
                        binding = incoming.bindings.get(name)
                        if isinstance(binding, _Scope):
                            pending.append((binding, binding.start, 'function'))
                        if self.binding(callee, name) == key:
                            state[name], state.owners[name] = fact, key
                            state.bindings[name] = binding
                    pending.extend(_refs(fact) - state.heap.keys())
            for fact in state.heap[ref].values():
                pending.extend(_refs(fact) - state.heap.keys())
            if ref in incoming.array_lengths:
                state.array_lengths[ref] = None if recursive else incoming.array_lengths[ref]
            if ref in incoming.own_orders:
                state.own_orders[ref] = None if recursive else incoming.own_orders[ref]
        state.weak_refs = incoming.weak_refs & state.heap.keys()
        return state

    def heap_call(self, callee, rule, location, bound, state):
        """Apply a separately solved summary, preserving borrowed references.

        Fresh allocations retain their finite set of traversed call sites.
        Distinct inner allocations must not merge at an outer return, while
        recursion must not create an unbounded call-history tuple. A collapsed
        allocation is weak; recursive array lengths widen rather than growing.

        Once a callee calls itself, a call to it from outside its recursion gets
        a widened summary of its own, keyed by that call site and its caller;
        recursive backedges share their ancestor's summary, while acyclic
        helper calls keep their caller and call site. Inputs only grow by
        joining, and a widened parent chain never repeats a callee, so call
        depth cannot create unbounded contexts. Distinct helper calls must
        not mix clean and tainted values even inside the same recursion. Each
        fresh object a recursive interpreter appends to a captured array
        otherwise comes back under a new subset of call sites, and almost every
        recursive call met a new heap.
        """
        task = self.current_task
        ancestors = task.ancestors if isinstance(task, _HeapCall) else frozenset((task,))
        incoming = self.heap_input(callee, bound, state, callee in ancestors)
        if getattr(task, 'widened', False):
            context = self.widened_call(callee, rule, task.root, location, bound, incoming,
                                        ancestors | {callee}, caller=task)
        elif callee in ancestors or (callee, rule) in self.recursive:
            if (callee, rule) not in self.recursive:
                # Its exact summaries so far were entries into a recursion:
                # their callers re-run and enter through a widened summary.
                self.recursive.add((callee, rule))
                for old in self.exact_calls.pop((callee, rule), []):
                    old.superseded = True
                    for reader in old.readers:
                        self.enqueue(reader)
            context = self.widened_call(callee, rule, (location, task), location, bound, incoming,
                                        ancestors | {callee})
        else:
            signature = (callee, rule, location, frozenset(bound.items()),
                         frozenset(incoming.cells.items()), frozenset(incoming.bindings.items()),
                         frozenset(incoming.binding_kinds.items()),
                         frozenset((ref, frozenset(slots.items())) for ref, slots in incoming.heap.items()),
                         frozenset(incoming.weak_refs), frozenset(incoming.array_lengths.items()),
                         frozenset(incoming.own_orders.items()))
            context = self.heap_calls.get(signature)
            if context is None:
                context = _HeapCall(callee, rule, location, dict(bound), incoming,
                                    ancestors | {callee})
                self.heap_calls[signature] = context
                self.exact_calls[(callee, rule)].append(context)
                # Register before solving: a nested recursive call can
                # supersede this exact context and must requeue its caller.
                context.readers[task] = None
                # An unseen acyclic call has no result yet. Solve it before
                # consuming bottom, otherwise each successive helper call
                # restarts its entire caller from the beginning. Deep call
                # chains still use the iterative worklist, as do recursive
                # widened contexts. Both paths retain the same work budget.
                if self.heap_solve_depth < 16:
                    self.solve_heap(context)
                else:
                    self.enqueue(context)
        if (context.dirty and getattr(task, 'widened', False)
                and context not in self.solving and self.heap_solve_depth < 16):
            # A helper summary read from inside a recursion (the reader is
            # itself widened) is solved before this read when its input is
            # new or grew since its last solve, as an unseen exact call is
            # above. Read as bottom or stale, every helper update re-ran the
            # whole recursive body, which was then solved once per helper
            # update instead of once per change to its own input. A new
            # helper needs this as much as a grown one: queued, a walker
            # calling a few small helpers from its recursion, and some
            # minified bundles that completed before, ran out of work. Entry
            # summaries read from outside a recursion stay on the worklist:
            # solving those eagerly too explored large minified files depth
            # first, so they took up to 1.7x as long to reach their work
            # limit. A summary being solved right now (a recursive backedge)
            # keeps its place as well. This solve covers the summary's queued
            # entry, which the worklist then skips.
            self.queued.discard(context)
            self.solve_heap(context)
        # Borrowed means borrowed by this caller: a joined widened input also
        # holds the callee's own allocations from its recursive calls.
        context.readers[task] = None
        if context.result is None:
            return frozenset(), {}, False, frozenset(), None, frozenset()
        returned, effects, writes, output, thrown, throw_writes, exceptional, incomplete = context.result
        # Allocation identities must preserve the same distinctions as inputs;
        # sharing the outer root here would merge separate helper results again.
        widened = context if context.widened else None
        label = self.call_label(callee)
        thrown_value, thrown_state = frozenset(), None
        if exceptional is not None:
            thrown_state = state.copy()
            thrown_value = self.apply_heap_output(incoming, thrown_state, exceptional, throw_writes, thrown, location,
                                                  widened=widened)
        result = frozenset()
        if output is not None:
            result = self.apply_heap_output(incoming, state, output, writes, returned, location,
                                            widened=widened)
        return (_step(result, label), {key: _step(fact, label) for key, fact in effects.items()},
                output is not None, _step(thrown_value, label), thrown_state, incomplete)

    # one interprocedural call: callee, rule, root, location, bound arguments, incoming facts and the ancestor chain; a parameter record is bead ultimate_bug_scanner-8tqg — ubs:ignore[py.functions.high-param-count]
    def widened_call(self, callee, rule, root, location, bound, incoming, ancestors, *, caller=None):
        """Join backedges into an ancestor; keep acyclic helper contexts separate.

        The parent chain contains each callee at most once. Recursion through
        any number of call sites therefore closes a finite cycle rather than
        extending the context. Sibling helpers, including shared inner sites
        reached through different wrappers, retain distinct inputs and objects.
        """
        context = caller
        while context is not None:
            self.budget.spend()
            if context.scope is callee and context.rule == rule:
                break
            context = context.widened_parent
        if context is None:
            key = (callee, rule, root) if caller is None else (callee, rule, root, caller, location)
            context = self.widened_calls.get(key)
            if context is None:
                incoming.array_lengths = dict.fromkeys(incoming.array_lengths)
                incoming.own_orders = dict.fromkeys(incoming.own_orders)
                context = _HeapCall(callee, rule, location, dict(bound), incoming, ancestors,
                                    widened=True, root=root, widened_parent=caller)
                self.widened_calls[key] = context
                context.dirty = True
                self.enqueue(context)
                return context
        joined_bound = {name: _alternatives(context.bound.get(name, frozenset()), bound.get(name, frozenset()))
                        for name in context.bound.keys() | bound.keys()}
        joined = _join_states(context.incoming, incoming)
        # Lengths that differ become unknown anyway; unknown from the start
        # saves the re-solves of a length counting up through the fixed point.
        joined.array_lengths = dict.fromkeys(joined.array_lengths)
        joined.own_orders = dict.fromkeys(joined.own_orders)
        # Include heap/cell-only growth, not just changes to visible names.
        if (joined_bound != context.bound or not joined == context.incoming
                or not ancestors <= context.ancestors):
            context.bound, context.incoming = joined_bound, joined
            context.ancestors = context.ancestors | ancestors
            context.dirty = True
            self.enqueue(context)
        return context

    # applies one callee's heap summary: incoming facts, state, output, writes, returned value and location, plus two keywords; a parameter record is bead ultimate_bug_scanner-8tqg — ubs:ignore[py.functions.high-param-count]
    def apply_heap_output(self, incoming, state, output, writes, returned, location, *, widened=None, bound=None):
        self.budget.spend(1 + _heap_work(output.heap))

        def fresh(ref):
            if ref[0] == 'builtin':
                return ref
            if _collapsed(ref):
                return ref
            # Tagged sites (binding-rest and CommonJS namespaces) have a string
            # discriminator. Only a trailing frozenset is a call history; keep
            # the entire allocation site rather than dropping its discriminator.
            has_history = len(ref) > 2 and isinstance(ref[-1], frozenset)
            site = ref[:-1] if has_history else ref
            history = ref[-1] if has_history else frozenset()
            if widened is not None:
                # Every object a widened summary returns from this allocation
                # site is one weak object per summary: writes join, reads see
                # all iterations, and unrelated helper calls keep their own.
                return (*site, frozenset({(WIDENED, widened)}))
            return (*site, history | {location})

        renamed = {ref: ref if ref in incoming.heap else fresh(ref) for ref in output.heap}

        def translate(fact):
            return _Fact(fact, (renamed.get(ref, ref) for ref in _refs(fact)),
                         absent=getattr(fact, 'absent', False))

        # All translations use the same pre-call input. A swap must not read
        # an already-updated slot; borrowed objects keep their caller identity.
        groups = defaultdict(list)
        for old, new in renamed.items():
            groups[new].append(old)
        for new, originals in groups.items():
            keys = set().union(*(output.heap[old].keys() for old in originals))
            slots = {key: _alternatives(*(translate(output.heap[old].get(key, output.heap[old].get(None, _ABSENT)))
                                  for old in originals)) for key in keys}
            collision = any(old not in incoming.heap for old in originals) and new in state.heap
            if collision:
                previous = state.heap[new]
                slots = {key: _alternatives(previous.get(key, previous.get(None, _ABSENT)), slots.get(key, slots.get(None, _ABSENT)))
                         for key in previous.keys() | slots.keys()}
            for key in _HEAP_CONTRACTS & slots.keys():
                slots[key] = frozenset()
            collapsed = len(originals) > 1 or collision or _collapsed(new)
            if collapsed or any(old in output.weak_refs for old in originals):
                state.weak_refs.add(new)
            state.heap[new] = slots
            lengths = [output.array_lengths[old] for old in originals if old in output.array_lengths]
            if lengths:
                state.array_lengths[new] = (lengths[0] if not collapsed
                    and all(length == lengths[0] for length in lengths) else None)
            orders = [output.own_orders.get(old) for old in originals]
            if any(old in output.own_orders for old in originals):
                if collision:
                    orders.append(state.own_orders.get(new))
                state.own_orders[new] = (orders[0] if not _collapsed(new)
                    and all(order == orders[0] for order in orders) else None)
        for key, fact in writes.items():
            value = translate(fact)
            state.cells[key] = value
            state.binding_kinds[key] = output.binding_kinds.get(key)
            state.written_cells.add(key)
            name = key[2]
            if name not in state or state.owners.get(name) == key:
                state[name], state.owners[name], state.bindings[name] = value, key, None
        if bound is not None:
            for name, fact in bound.items():
                bound[name] = translate(fact)
        return translate(returned)

    def analyze_heap(self, context):
        scope, rule = context.scope, context.rule
        statements = self.scope_statements(scope)
        state = context.incoming.copy()
        for name in self.declarations(statements):
            state[name], state.bindings[name] = frozenset(), None
            state.owners[name] = self.binding(scope, name)
            state.binding_kinds[state.owners[name]] = 'undefined'
        for names, _, _, _ in scope.params:
            for name in names:
                state[name] = context.bound.get(name, frozenset())
                state.bindings[name], state.owners[name] = None, self.binding(scope, name)
                state.binding_kinds[state.owners[name]] = context.incoming.binding_kinds.get(state.owners[name])
        if 'this' in context.bound and not scope.arrow:
            state['this'] = context.bound['this']
            state.bindings['this'], state.owners['this'] = None, self.binding(scope, 'this')
            state.binding_kinds[state.owners['this']] = 'present'
        for child in scope.children:
            if child.name and child.declaration:
                state.bindings[child.name] = child
                state.owners[child.name] = self.binding(scope, child.name, child.start)
                state.binding_kinds[state.owners[child.name]] = 'present'
        flow = _Flow(self, scope, rule)
        if scope.concise:
            value, final = flow.branch_value(scope.body_start, scope.body_end, state)
            if final is not None:
                flow.returns.append((value, final.copy()))
            final = None
        else:
            final = flow.block(statements, state)
        exits = [*(exit_state for _, exit_state in flow.returns), *([final] if final is not None else [])]
        output = _join_states(*exits)
        exceptional = _join_states(*(exit_state for _, exit_state in flow.throws))
        def writes(store):
            return {} if store is None else {key: value for key, value in store.cells.items()
                                            if key[0] is not scope and key in store.written_cells}
        returned = _alternatives(*(value for value, _ in flow.returns),
                                 *([frozenset()] if final is not None else []))
        thrown = _join(*(value for value, _ in flow.throws))
        normal_writes, throw_writes = writes(output), writes(exceptional)

        def escaped_heap(store, value, changes):
            if store is None:
                return None
            # Borrowed objects remain observable through caller aliases even
            # after a formal is rebound. Local allocations only escape through
            # a returned value, an exception, or a write to a captured cell.
            pending = [*context.incoming.heap, *_refs(value),
                       *(ref for ref in store.heap if ref[0] == 'builtin')]
            for fact in changes.values():
                pending.extend(_refs(fact))
            heap = {}
            while pending:
                ref = pending.pop()
                if ref in heap or ref not in store.heap:
                    continue
                slots = heap[ref] = store.heap[ref]
                self.budget.spend(_heap_work({ref: slots}))
                for fact in slots.values():
                    pending.extend(_refs(fact) - heap.keys())
            return _HeapOutput(heap, store.weak_refs & heap.keys(),
                               {ref: length for ref, length in store.array_lengths.items() if ref in heap},
                               {key: store.binding_kinds.get(key) for key in changes},
                               {ref: order for ref, order in store.own_orders.items() if ref in heap})

        return (returned, flow.effects, normal_writes, escaped_heap(output, returned, normal_writes),
                thrown, throw_writes, escaped_heap(exceptional, thrown, throw_writes), frozenset(flow.incomplete))

    def regions(self, scope):
        """Static lexical identities; dataflow state still supplies values."""
        regions = [(scope.body_start, scope.body_end, name)
                   for names, _, _, _ in scope.params for name in names]
        if scope.parent is not None and not scope.arrow:
            regions.append((scope.body_start, scope.body_end, 'this'))
        blocks = [(scope.body_start, scope.body_end)]
        pending = [(scope.statements, scope.body_start, scope.body_end)]
        while pending:
            statements, left, right = pending.pop()
            for node in statements:
                if node.kind == 'expression':
                    for kind, names, _, _, _ in _declaration_entries(self.text, scope.code, node.start, node.end):
                        if kind == 'var' and 'undefined' in names and scope.parent is None:
                            self.global_undefined_vars.add(scope)
                        begin, finish = (scope.body_start, scope.body_end) if kind == 'var' else (left, right)
                        regions.extend((begin, finish, name) for name in names)
                if node.kind == 'block':
                    blocks.append((node.start + 1, node.end - 1))
                    pending.append((node.body, node.start + 1, node.end - 1))
                else:
                    if node.kind == 'for':
                        finish = max((child.end for child in node.body), default=node.end)
                        header = next(_chunks(scope.code, node.start, node.end, ';'))
                        for kind, names, _, _, _ in _declaration_entries(self.text, scope.code, *header):
                            if kind == 'var' and 'undefined' in names and scope.parent is None:
                                self.global_undefined_vars.add(scope)
                            begin, stop = (scope.body_start, scope.body_end) if kind == 'var' else (node.start, finish)
                            regions.extend((begin, stop, name) for name in names)
                        iterator = re.match(r'\s*(let|const|var)\s+(.+?)\s+(?:of|in)\b', self.text[node.start:node.end])
                        if iterator:
                            names = _binding_names(iterator.group(2))
                            if iterator.group(1) == 'var' and 'undefined' in names and scope.parent is None:
                                self.global_undefined_vars.add(scope)
                            begin, stop = (scope.body_start, scope.body_end) if iterator.group(1) == 'var' else (node.start, finish)
                            regions.extend((begin, stop, name) for name in names)
                    pending.append((node.body, left, right))
                pending.append((node.alternate, left, right))
                if node.kind == 'try':
                    if node.alternate:
                        handler = node.alternate[0]
                        regions.extend((handler.start + 1, handler.end - 1, name) for name in node.catch_names)
                    if node.extra:
                        pending.append((node.extra, left, right))
        for child in scope.children:
            if child.name and child.declaration:
                left, right = min((span for span in blocks if span[0] <= child.start <= span[1]),
                                  key=lambda span: span[1] - span[0])
                regions.append((left, right, child.name))
        return regions

    def lexical_binding(self, scope, name, position=None):
        position = scope.body_start if position is None else position
        root = scope
        while scope is not None:
            root = scope
            matches = [(left, right) for left, right, candidate in self.binding_regions[scope]
                       if candidate == name and left <= position <= right]
            if matches:
                left, _ = min(matches, key=lambda span: span[1] - span[0])
                return scope, left, name
            position, scope = scope.start, scope.parent
        return root, root.body_start, name

    def binding(self, scope, name, position=None):
        key = self.lexical_binding(scope, name, position)
        if (key[0], name) in self.commonjs_locals:
            return key
        module = self.module_roots.get(key[0])
        entry = module.imports.get(name) if module is not None else None
        if entry and entry[1] != '*' and name not in module.uncertain_requires:
            target = self.graph.resolve(module, entry[0])
            resolved = self.export_key(target, entry[1]) if target is not None else None
            if resolved is not None:
                return resolved
        return key

    def lookup(self, scope, name):
        key = self.binding(scope, name)
        if self.selected_import(scope, name) and key[0] in self.module_roots:
            if (key[0], key[2]) in self.commonjs_targets:
                return self.commonjs_targets[key[0], key[2]]
            if key[2] == '@default':
                return self.default_targets.get(key[0])
            return next((fn for fn in key[0].children if fn.name == key[2]), None)
        while scope is not None:
            for child in reversed(scope.children):
                if child.name == name and child.declaration:
                    return child
            scope = scope.parent
        return None

    def declarations(self, statements, block=False):
        names = set()
        pending = [(node, True) for node in statements]
        while pending:
            node, direct = pending.pop()
            if node.kind == 'expression':
                for kind, targets, _, _, _ in _declaration_entries(self.text, self.code, node.start, node.end):
                    if (direct and (not block or kind != 'var')) or (not block and kind == 'var'):
                        names.update(targets)
            if not block:
                pending.extend((child, False) for child in (*node.body, *node.alternate))
        return names

    def scope_statements(self, scope):
        if scope.statements is not None:
            # Module bodies include resolved CommonJS/default-export nodes.
            return scope.statements
        return [] if scope.concise else _Parser(scope).sequence(scope.body_start, scope.body_end)

    def analyze(self, scope, rule):
        if scope in self.global_undefined_vars and self.module_kind(scope) == 'script':
            # Global var declarations are instantiated even in unreachable code.
            # A script reuses the nonwritable builtin, while CommonJS/ESM create
            # a local cell. Plain .js cannot prove that declaration environment.
            raise AnalysisLimit('top-level var undefined requires a known module declaration environment')
        statements = self.scope_statements(scope)
        state = _State(budget=self.budget)
        for name in self.declarations(statements):
            state[name], state.bindings[name] = frozenset(), None
            state.owners[name] = self.binding(scope, name)
            state.binding_kinds[state.owners[name]] = 'undefined'
        for names, _, _, _ in scope.params:
            for name in names:
                state[name] = frozenset({_Trace(('parameter', scope, name), (name,))})
                state.bindings[name] = None
                state.owners[name] = self.binding(scope, name)
                state.binding_kinds[state.owners[name]] = None
        for child in scope.children:
            if child.name and child.declaration:
                state.bindings[child.name] = child
                state.owners[child.name] = self.binding(scope, child.name, child.start)
                state.binding_kinds[state.owners[child.name]] = 'present'
        flow = _Flow(self, scope, rule)
        if scope.concise:
            value, final = flow.branch_value(scope.body_start, scope.body_end, state)
            if final is not None:
                flow.returns.append((value, final.copy()))
            final = None
        else:
            final = flow.block(statements, state)
        self.final_states[(scope, rule)] = final or state
        exits = [*(exit_state for _, exit_state in flow.returns), *([final] if final is not None else [])]
        joined = _join_states(*exits)
        writes = {} if joined is None else {key: value for key, value in joined.cells.items() if key[0] is not scope}
        final_store = joined if joined is not None else state
        thrown = _join_states(*(exit_state for _, exit_state in flow.throws))
        throw_value = (None if thrown is None else
                       _join(*(flow.materialize(value, store)
                               for value, store in flow.throws)))
        throw_writes = ({} if thrown is None else
                        {key: flow.materialize(value, thrown)
                         for key, value in thrown.cells.items()
                         if key[0] is not scope})
        returned = _join(*(flow.materialize(value, store) for value, store in flow.returns))
        if self.tracks_property_keys:
            # Scalar summaries may certify a literal only when every normal
            # completion returns that same key. A fallthrough returns undefined.
            choices = [value for value, _ in flow.returns]
            key = getattr(choices[0], 'key_value', None) if choices and final is None else None
            if key is not None and all(getattr(value, 'key_value', None) == key for value in choices):
                key_type = getattr(choices[0], 'key_type', None)
                returned = _Fact(returned, non_array=True, key_value=key,
                                 key_type=key_type if all(getattr(value, 'key_type', None) == key_type
                                                         for value in choices) else None)
        return (returned, flow.effects,
                {key: flow.materialize(value, final_store) for key, value in writes.items()},
                joined is not None, throw_value, throw_writes, frozenset(flow.incomplete))

    def concrete(self, fact, rule, visited=frozenset()):
        result = frozenset()
        for trace in fact:
            if trace.origin[0] == 'source':
                if rule != 'js.taint.sql' or trace.sql_state != 'bound':
                    result = _join(result, frozenset({trace}))
            elif trace.origin[0] == 'capture' and trace.origin not in visited:
                key = trace.origin[1]
                owner = key[0]
                state = self.final_states.get((owner, rule))
                if state is not None:
                    captured = _materialize(_cell_value(key, state), state.heap, budget=self.budget,
                                            array_lengths=state.array_lengths)
                    captured = _sql_transfer(captured, trace.sql_state)
                    result = _join(result, self.concrete(captured, rule, visited | {trace.origin}))
            elif trace.origin[0] == 'parameter':
                _, scope, name = trace.origin
                source = scope.parameter_sources.get(name)
                if source:
                    # Framework entrypoint parameters supply external input.
                    # Known local calls substitute their actual arguments
                    # before this point, so a safe call remains safe.
                    resolved = frozenset({_Trace(('source', source), (source,), trace.sql_state)})
                    for step in trace.path:
                        resolved = _step(resolved, step)
                    result = _join(result, self.concrete(resolved, rule, visited))
        return result

    def abandoned(self, context):
        """A superseded entry also abandons every summary it started.

        A widened summary keyed by a superseded exact entry, and each helper
        context below it, is unreachable: the entry's callers re-run through
        the recursion's own widened summary. Solving them anyway repeats the
        whole recursion once per superseded entry.
        """
        chain, current = [], context
        while current is not None and not current.superseded:
            chain.append(current)
            root = current.root[1] if current.widened and current.widened_parent is None else None
            current = current.widened_parent if current.widened_parent is not None else (
                root if isinstance(root, _HeapCall) else None)
        if current is None:
            return False
        for dead in chain:
            dead.superseded = True
        return True

    def solve_heap(self, context):
        if self.abandoned(context):
            return
        caller = self.current_task
        self.current_task = context
        self.heap_solve_depth += 1
        self.solving.add(context)
        try:
            result = self.analyze_heap(context)
            if context.result != result:
                context.result = result
                for reader in context.readers:
                    self.enqueue(reader)
        finally:
            # Input that grew during this solve (a recursive backedge) is
            # already back on the worklist; only later growth is dirty.
            context.dirty = False
            self.solving.discard(context)
            self.heap_solve_depth -= 1
            self.current_task = caller

    def rule_findings(self, rule):
        """Publish a rule's evidence only after its fixed point is resolved."""
        found = {}
        self.sql_proofs = {}
        while self.pending:
            self.budget.spend()
            task = self.pending.popleft()
            if task not in self.queued:
                # heap_call already solved this widened summary on demand.
                continue
            self.queued.discard(task)
            self.current_task = task
            if isinstance(task, _HeapCall):
                self.solve_heap(task)
                continue
            scope = task
            before = self.final_states.get((scope, rule))
            summary = self.analyze(scope, rule)
            if (self.summaries.get((scope, rule)) != summary or
                    (scope in self.module_roots and before != self.final_states.get((scope, rule)))):
                self.summaries[(scope, rule)] = summary
                for caller in self.dependents[(scope, rule)]:
                    self.enqueue(caller)
        self.current_task = None
        callers, callees = defaultdict(set), defaultdict(set)
        for (callee, domain), readers in self.dependents.items():
            if domain != rule:
                continue
            for reader in readers:
                caller = reader.scope if isinstance(reader, _HeapCall) else reader
                callers[callee].add(caller)
                callees[caller].add(callee)
        # Follow concrete entry summaries, retaining independent summaries
        # for uncalled functions and isolated recursive components. A cycle
        # with no outside entry must not lose its direct source evidence.
        pending = [scope for scope in self.scopes if scope.parent is None or not callers[scope]]
        seen, invoked = set(), set()
        while pending:
            caller = pending.pop()
            if caller in seen:
                continue
            seen.add(caller)
            self.budget.spend(1 + len(callees[caller]))
            invoked.update(callees[caller])
            pending.extend(callees[caller] - seen)
        for scope in self.scopes:
            callback_entry = scope in self.modeled_callbacks and scope in self.escaped_callbacks
            if scope in self.modeled_callbacks and not callback_entry:
                continue  # Its native array invocations already contributed their effects.
            if scope in self.input_kind_scopes and scope in invoked and not callback_entry:
                # These defaults depend on actual definedness, which a
                # symbolic parameter trace cannot express. Concrete callers
                # already publish the effects of their separate contexts.
                continue
            for (location, label), fact in self.summaries[(scope, rule)][1].items():
                if label.startswith(_SQL_PROOF_PREFIX):
                    end, role = label[len(_SQL_PROOF_PREFIX):].split(':')
                    key = (location, int(end), role)
                    self.sql_proofs[key] = _join(self.sql_proofs.get(key, frozenset()), fact)
                    continue
                if self.dependents[(scope, rule)] and not callback_entry:
                    # Known call sites already instantiated captures at
                    # their program points. Rebinding them to end-of-scope
                    # values here would taint calls that happened earlier.
                    fact = frozenset(trace for trace in fact if trace.origin[0] == 'source')
                concrete = self.concrete(fact, rule)
                if concrete:
                    key = (location, rule, label)
                    found[key] = _join(found.get(key, frozenset()), concrete)
        # A called helper's symbolic receiver can be unknown while its actual
        # heap contexts are fully resolved. Callers already carry those exact
        # contexts' limits; retain standalone limits only for entry summaries.
        self.rule_incomplete = frozenset().union(*(self.summaries[(scope, rule)][-1]
                                                  for scope in self.scopes
                                                  if scope.parent is None or scope not in invoked))
        return found

    def findings(self):
        if self.source_free:
            return
        found, failures = {}, []
        active_rules = {rule for rule, _label in self.call_sinks.values()}
        active_rules.update(rule for _location, _expr_start, rule, _label in self.write_sinks)
        if self.binding_write_sinks:
            active_rules.add('js.taint.xss')
        for rule in KIND_BY_RULE:
            if rule not in active_rules:
                continue
            self.budget = Budget(self.work_limit)
            self.pending, self.queued = deque(reversed(self.scopes)), set(self.scopes)
            try:
                found.update(self.rule_findings(rule))
                incomplete = self.rule_incomplete
                if incomplete:
                    # Unsupported object protocols do not invalidate already
                    # settled source/sink evidence. Emit that evidence before
                    # reporting the incomplete rule to the public adapters.
                    failures.append(f'{rule}: ' + '; '.join(sorted(incomplete))[:180])
            except AnalysisLimit as exc:
                # A failed rule contributes no provisional fixed-point facts.
                # Text alone cannot retain its exception traceback and heap.
                failures.append(f'{rule}: {str(exc)[:180]}')
            finally:
                # Each domain is independent. Release completed or unfinished
                # flow states before giving the next rule a fresh work budget.
                self.current_task = None
                self.pending.clear()
                self.queued.clear()
                self.summaries.clear()
                self.final_states.clear()
                self.dependents.clear()
                self.heap_calls.clear()
                self.modeled_callbacks.clear()
                self.escaped_callbacks.clear()
                self.widened_calls.clear()
                self.exact_calls.clear()
                self.recursive.clear()
        for (location, rule, label), fact in sorted(found.items()):
            trace = min(fact, key=lambda item: (len(item.path), item.path))
            yield location, rule, format_path(trace.path, label)
        if failures:
            raise AnalysisLimit('Unfinished taint rules: ' + '; '.join(failures))


def analyze_file(path, issues):
    # Both public entrypoints consume the same uncapped finding stream.
    for rule, line, _col, path_desc in scan_file_findings(path):
        try:
            rel = path.relative_to(BASE_DIR)
        except ValueError:
            rel = path.name
        bucket = issues[rule]
        bucket['count'] += 1
        if len(bucket['samples']) < 3:
            bucket['samples'].append(f"{rel}:{line} {path_desc}")


def main(argv=None) -> int:
    """Byte-parity entrypoint: same behavior as the heredoc given the same argv."""
    if argv is None:
        argv = sys.argv
    global ROOT, BASE_DIR
    ROOT = Path(argv[1]).resolve()
    BASE_DIR = ROOT if ROOT.is_dir() else ROOT.parent
    issues = defaultdict(lambda: {'count': 0, 'samples': []})
    for file_path, rule, line, _col, path_desc in scan_project_findings(iter_js_files(ROOT)):
        bucket = issues[rule]
        bucket['count'] += 1
        if len(bucket['samples']) < 3:
            bucket['samples'].append(f'{file_path.relative_to(BASE_DIR)}:{line} {path_desc}')
    for rule_id, data in issues.items():
        samples = ','.join(data['samples'])
        print(f"{rule_id}\t{data['count']}\t{samples}")
    return 0


_SEVERITY = {
    "xss": "critical",
    "eval": "critical",
    "command": "critical",
    "sql": "critical",
}

_MESSAGE = {
    "xss": "Unsanitized data flows to HTML response sinks",
    "eval": "User input reaches eval/Function without sanitization",
    "command": "User input reaches command execution APIs",
    "sql": "User input reaches SQL query builders without sanitization",
}


def scan_file_findings(path: Path):
    """Single selected file, using the same module semantics as both CLIs."""
    for _path, rule, line, col, path_desc in scan_project_findings([path]):
        yield rule, line, col, path_desc


def drizzle_sql_call_proofs(path: Path, text: str):
    """Return bounded, exact call evidence for the companion lexical SQL rule.

    This is an opt-in single-file proof, not absence-of-findings suppression.
    Relative helpers outside the selected file, unknown protocols and exhausted
    budgets cannot certify safety. No proof or heap is cached across scans.
    """
    from ubs_core.js_modules import ModuleGraph
    graph = ModuleGraph([path])
    source, _code = lexical_views(text)
    result = []
    for modules in graph.components():
        if len(modules) != 1 or modules[0].text != source:
            return []  # never attach new-file proofs to a stale source snapshot
        engine = _Engine('', '', graph, modules)
        try:
            if engine.source_free or not engine.drizzle_imports:
                continue
            engine.collect_sql_proofs = True
            engine.budget = Budget(engine.work_limit)
            engine.pending, engine.queued = deque(reversed(engine.scopes)), set(engine.scopes)
            engine.rule_findings('js.taint.sql')
            if engine.rule_incomplete:
                return []
            grouped = defaultdict(list)
            for (start, end, role), fact in engine.sql_proofs.items():
                # Unresolved and opaque alternatives are not a safety proof,
                # even when they have no concrete request origin in this file.
                grouped[(start, end)].append((role, all(trace.sql_state == 'bound' for trace in fact)))
            for (start, end), observations in grouped.items():
                roles = {role for role, _safe in observations}
                role = next(iter(roles)) if len(roles) == 1 else 'other'
                result.append((start, end, role, role != 'other' and all(safe for _role, safe in observations)))
        except AnalysisLimit:
            return []
        finally:
            for module in modules:
                module.root = None
    return result


def scan_project_findings(files):
    """Resolve only selected modules; findings retain original file offsets."""
    from ubs_core.js_modules import ModuleGraph
    graph = ModuleGraph(files)
    failures, failed_components = [], 0
    for modules in graph.components():
        engine = _Engine('', '', graph, modules)
        try:
            starts = [module.start for module in modules]
            # Findings arrive in source-offset order. Index only the file
            # currently being reported, rather than retaining every selected
            # file's newline offsets while the whole component is analyzed.
            indexed_module, lines = None, []
            for start, rule, path_desc in engine.findings():
                module = modules[bisect_right(starts, start) - 1]
                if start >= module.end:
                    continue
                offset = start - module.start
                if module is not indexed_module:
                    lines = [0] + [match.end() for match in re.finditer('\n', module.text)]
                    indexed_module = module
                line = bisect_right(lines, offset)
                # Ignore only the owning sink and exact taint domain. Keep the
                # legacy CLI spelling alongside the structured public rule;
                # source and alias facts have already reached every other sink.
                if module.suppressions is not None and (
                        module.suppressions.is_suppressed(line, rule)
                        or module.suppressions.is_suppressed(line, f'javascript.taint.{KIND_BY_RULE[rule]}')):
                    continue
                # The index begins with offset 0 <= offset, so line >= 1 — ubs:ignore[py.collections.index-arithmetic]
                yield module.path, rule, line, offset - lines[line - 1] + 1, path_desc
        except AnalysisLimit as exc:
            failed_components += 1
            if len(failures) < 3:
                selected = ', '.join(str(module.path) for module in modules[:3])
                if len(modules) > 3:
                    selected += f', and {len(modules) - 3} more files'
                failures.append(f'{selected[:240]}: {str(exc)[:300]}')
        finally:
            # No import edge crosses a component boundary. Retaining these
            # roots on the project graph kept every completed component's
            # scopes, statements and combined code alive until the scan ended.
            # Also detach them when a consumer closes the findings iterator.
            for module in modules:
                module.root = None
            del engine
    if failed_components:
        omitted = (f'; and {failed_components - len(failures)} more failed components'
                   if failed_components > len(failures) else '')
        raise AnalysisLimit(
            f'JavaScript taint analysis is incomplete in {failed_components} component(s): '
            + '; '.join(failures) + omitted)


def run(ctx: RunContext) -> Iterable[dict]:
    cwd = Path.cwd()
    selected = []
    for path in ctx.files:
        if path.suffix.lower() not in EXTS:
            continue
        # mirror the heredoc's should_skip() relative to the scan root (cwd):
        # the module-global BASE_DIR only exists on the main() parity path.
        try:
            rel_parts = path.resolve().relative_to(cwd).parts
        except ValueError:
            rel_parts = ()
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        selected.append(path)
    for path, rule, line, col, path_desc in scan_project_findings(selected):
        kind = KIND_BY_RULE[rule]
        yield {
            "rule": f"javascript.taint.{kind}",
            "path": str(path),
            "line": line,
            "col": col,
            "layer": "taint",
            "lang": "javascript",
            "severity": _SEVERITY.get(kind, "warning"),
            "message": f"{_MESSAGE.get(kind, kind)} ({path_desc})",
        }


def _selftest_direct_source_sink(tmp_prefix: str = "ubs_core_taint_js_") -> None:
    import tempfile

    code = (
        "function render(req) {\n"
        "  const snippet = req.query.html;\n"
        "  document.getElementById('out').innerHTML = snippet;\n"
        "}\n"
    )
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmp:
        target = Path(tmp) / "render.js"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="javascript", files=[target])))
    assert len(findings) == 1, findings
    assert findings[0]["rule"] == "javascript.taint.xss", findings
    assert findings[0]["line"] == 3, findings
    assert "req.query.html -> snippet -> innerHTML write" in findings[0]["message"], findings


def _selftest_propagated_sql_taint(tmp_prefix: str = "ubs_core_taint_js_prop_") -> None:
    import tempfile

    code = (
        "async function listAccounts(params) {\n"
        "  const tenant = params.tenant;\n"
        "  const rows = await db.query('SELECT * FROM accounts WHERE t = ' + tenant);\n"
        "  return rows;\n"
        "}\n"
    )
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmp:
        target = Path(tmp) / "accounts.js"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="javascript", files=[target])))
    assert len(findings) == 1, findings
    assert findings[0]["rule"] == "javascript.taint.sql", findings
    assert findings[0]["line"] == 3, findings
    assert "params.tenant -> tenant -> SQL execution" in findings[0]["message"], findings


def _selftest_command_sink(tmp_prefix: str = "ubs_core_taint_js_cmd_") -> None:
    import tempfile

    code = (
        "const { exec } = require('child_process');\n"
        "app.get('/run', (req, res) => {\n"
        "  const cmd = req.query.cmd;\n"
        "  exec(cmd);\n"
        "});\n"
    )
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmp:
        target = Path(tmp) / "run.js"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="javascript", files=[target])))
    assert len(findings) == 1, findings
    assert findings[0]["rule"] == "javascript.taint.command", findings
    assert findings[0]["line"] == 4, findings
    assert "req.query.cmd -> cmd -> child_process exec" in findings[0]["message"], findings


def _selftest_sanitizer_suppression(tmp_prefix: str = "ubs_core_taint_js_san_") -> None:
    import tempfile

    code = (
        "app.get('/', (req, res) => {\n"
        "  const html = req.query.html;\n"
        "  res.send(DOMPurify.sanitize(html));\n"
        "});\n"
    )
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmp:
        target = Path(tmp) / "clean.js"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="javascript", files=[target])))
    assert findings == [], findings


def _selftest_main_emit_dialect(tmp_prefix: str = "ubs_core_taint_js_main_") -> None:
    import contextlib
    import io
    import tempfile

    code = (
        "function render(req) {\n"
        "  const snippet = req.query.html;\n"
        "  document.getElementById('out').innerHTML = snippet;\n"
        "}\n"
    )
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmp:
        target = Path(tmp) / "render.js"
        target.write_text(code, encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["x", str(tmp)])
    out = buf.getvalue()
    assert out == "js.taint.xss\t1\trender.js:3 req.query.html -> snippet -> innerHTML write\n", repr(out)


SELF_TESTS: tuple[tuple[str, callable], ...] = (
    ("direct_source_sink", _selftest_direct_source_sink),
    ("propagated_sql_taint", _selftest_propagated_sql_taint),
    ("command_sink", _selftest_command_sink),
    ("sanitizer_suppression", _selftest_sanitizer_suppression),
    ("main_emit_dialect", _selftest_main_emit_dialect),
)

register(Analyzer(layer="taint", lang="javascript", name="taint_js", run=run, selftests=SELF_TESTS))
