"""Scoped Ruby request flow for filesystem paths, outbound URLs and raw SQL.

The two policies share Ruby syntax, local bindings, a finite CFG solver and
argument-sensitive summaries. Unknown helper names propagate their arguments;
only the operations and dominating checks in a visible body establish safety.
Request-derived execution is a terminal security sink. Static send targets
reuse ordinary call summaries; unresolved dispatch with request arguments and
request-derived state escaping a method remain explicit incomplete analysis.
"""
from __future__ import annotations

import re
import sys
from bisect import bisect_right
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable

from ubs_core.registry import Analyzer, RunContext, register
from ubs_core.suppression import build_index
from ubs_core.taint_flow import AnalysisLimit, Budget, CLEAN, Fact, Step, Trace, advance, join, retag, solve

ROOT = Path.cwd()
BASE_DIR = ROOT

SKIP_DIRS = {'.git', '.bundle', 'vendor', 'node_modules', 'tmp', 'log', 'coverage', '.cache', 'dist', 'build'}
EXTS = {'.rb', '.rake', '.ru', '.gemspec', '.erb', '.haml', '.slim', '.rbi', '.rbs', '.jbuilder'}

SOURCE_RE = re.compile(
    r'\b(?:params|request\.params)\s*(?:\[[^\]]+\]|\.fetch\s*\(|\.dig\s*\()'
    r'|\b(?:request|req|rack_request)\.(?:path|path_info|fullpath|original_fullpath|query_string|url)\b'
    r'|\b(?:request|req|rack_request)\.(?:get|post|params|query|POST|GET)\s*(?:\[[^\]]+\]|\.fetch\s*\(|\.dig\s*\()'
    r'|\b(?:request|req|rack_request)\.(?:headers|env)\s*(?:\[[^\]]+\]|\.fetch\s*\(|\.dig\s*\()'
    r'|\b(?:request|req|rack_request)\.get_header\s*\('
    r'|\b(?:env|request\.env)\s*\[\s*[\'"](?:PATH_INFO|REQUEST_URI|QUERY_STRING|SCRIPT_NAME|HTTP_[A-Z0-9_]+)[\'"]\s*\]'
    r'|\bRack::Request\.new\s*\([^)]*\)\.params\s*(?:\[[^\]]+\]|\.fetch\s*\(|\.dig\s*\()'
    r'|\b[A-Za-z_][A-Za-z0-9_]*(?:\.|\[)[A-Za-z_"\':][A-Za-z0-9_"\'\]:]*\]?\.(?:original_filename|filename)\b'
    r'|\b[A-Za-z_][A-Za-z0-9_]*\.(?:original_filename|filename)\b',
    re.IGNORECASE,
)
SINK_RE = re.compile(
    r'\bFile\.(?:read|binread|write|binwrite|open|delete|unlink|rename|chmod|chown|truncate|size|exist\?|directory\?|file\?)\s*\('
    r'|\bIO\.(?:read|binread|write|binwrite|open)\s*\('
    r'|\bFileUtils\.(?:cp|copy|mv|move|rm|remove|rm_f|rm_rf|remove_entry|mkdir|mkdir_p|touch|chmod|chown)\s*\('
    r'|\bDir\.(?:open|foreach|mkdir|entries|children|delete|rmdir)\s*\('
    r'|\b(?:send_file|serve_file|download_file|write_file_response)\s*\(?'
    r'|\brender\s+(?:file|template):',
)
HEADER_PROOFS = frozenset({'header-no-cr', 'header-no-lf'})
HEADER_ENTRIES = frozenset({'header-entry-value', 'header-entry-location', 'header-entry-key',
                            'header-entry-unknown', 'header-map-known', 'header-map-implicit'})
PROOF_TAGS = frozenset({'url-host', 'url-scheme', 'contained-path', 'redirect-slash-prefix', 'redirect-not-double-slash', 'safe-redirect'}) | HEADER_PROOFS
VALUE_TAGS = PROOF_TAGS | HEADER_ENTRIES | frozenset({'canonical-path', 'parsed-uri', 'basename-path', 'not-dot-name', 'exact-literal', 'sql-bound-value', 'sql-integer-value', 'exact-process-vector', 'hash-layout-exact'})
PATH_RULE = 'ruby.taint.path_traversal'
URL_RULE = 'ruby.taint.outbound_url'
REDIRECT_RULE = 'ruby.redirect.open'
HEADER_RULE = 'ruby.header-injection.response'
EVAL_RULE = 'ruby.security.eval-family'
DISPATCH_RULE = 'ruby.security.dynamic-dispatch'
COMMAND_RULE = 'ruby.security.backticks-interpolated'
SHELL_COMMAND_RULE = 'ruby.security.shell-single-string'
SHELL_ARGV_RULE = 'ruby.security.shell-interpreter-argv'
EXECUTABLE_RULE = 'ruby.security.command-executable'
PROCESS_RULES = frozenset({SHELL_COMMAND_RULE, SHELL_ARGV_RULE, EXECUTABLE_RULE})
RULE_METADATA = {
    rule: {
        'language': 'ruby', 'category': 'ruby.security', 'category_id': 'ruby.security',
        'severity': 'critical', 'confidence': 'unknown', 'message': message,
        'remediation': 'Choose an allowlisted executable and pass request values as separate data arguments; '
                       'do not forward request data into command strings, script paths or interpreter stdin.',
    }
    for rule, message in (
        (SHELL_COMMAND_RULE, 'Request-derived subprocess command string'),
        (SHELL_ARGV_RULE, 'Request-derived interpreter command or script'),
        (EXECUTABLE_RULE, 'Request-derived subprocess executable'),
    )
}
SQL_RULE = 'ruby.security.sql-injection'
EXECUTION_RULES = frozenset({EVAL_RULE, DISPATCH_RULE, COMMAND_RULE}) | PROCESS_RULES
API_CONSTANTS = frozenset(tuple(name.split('::')) for name in (
    'File', 'IO', 'FileUtils', 'Dir', 'Pathname', 'URI', 'OpenURI', 'Kernel', 'Process', 'Open3',
    'Net', 'Net::HTTP', 'Addressable', 'Addressable::URI', 'Rack', 'Rack::Request',
    'ActionDispatch', 'ActionDispatch::Request',
    'Faraday', 'HTTParty', 'RestClient', 'Excon', 'HTTP', 'Typhoeus', 'Curl',
    'ActiveRecord', 'ActiveRecord::Base', 'Arel', 'CGI', 'ERB', 'ERB::Util', 'Rack::Utils', 'ARGV', 'ENV', 'STDIN', 'ARGF',
))
NATIVE_INPUT_CONSTANTS = {
    ('ARGV',): 'native-argv', ('ENV',): 'native-environment',
    ('STDIN',): 'native-stdin', ('ARGF',): 'native-argf',
}
NATIVE_STREAM_SHAPES = frozenset({'native-stdin', 'native-argf', 'native-stdin-enumerator'})
NATIVE_STREAM_ITERATORS = frozenset({'each', 'each_line', 'each_char', 'each_byte', 'each_codepoint'})
NATIVE_INPUT_SHAPES = frozenset(NATIVE_INPUT_CONSTANTS.values()) | {'native-argv-copy', 'native-stdin-enumerator'}
SOURCE_HINT_RE = re.compile(
    r'\b(?:params|request|req|rack_request|env|cookies|ARGV|ENV|STDIN|stdin|ARGF|'
    r'Rack::Request|ActionDispatch::Request|original_filename|filename)\b')
URI_COMPONENT_FIELDS = frozenset({'host', 'scheme'})
URI_COMPONENT_TAGS = frozenset('uri-field:' + field for field in URI_COMPONENT_FIELDS)
URI_COMPONENT_KINDS = frozenset('uri-' + field for field in URI_COMPONENT_FIELDS)
STRING_OBJECT_KINDS = frozenset({'string', 'request'}) | URI_COMPONENT_KINDS
REQUEST_BINDINGS = {
    'request': 'request', 'req': 'request', 'rack_request': 'request',
    'params': 'request-params', 'env': 'environment', 'cookies': 'request-params',
}
REQUEST_COLLECTION_METHODS = frozenset({
    'params', 'parameters', 'query', 'query_parameters', 'request_parameters',
    'path_parameters', 'get', 'post', 'GET', 'POST', 'cookies',
})
REQUEST_VALUE_METHODS = frozenset({
    'path', 'path_info', 'fullpath', 'original_fullpath', 'query_string', 'url',
    'original_url', 'referer', 'referrer', 'host', 'host_with_port', 'raw_host_with_port',
    'domain', 'subdomain', 'subdomains', 'port', 'remote_ip', 'ip', 'raw_post',
})
REQUEST_MAP_SHAPES = frozenset({'request-params', 'request-headers', 'environment'})
REQUEST_MAP_ITERATORS = frozenset({'each', 'each_pair', 'each_value', 'each_key'})
HASH_COMPOSITION = frozenset({'merge', 'merge!', 'update', 'replace'})
FOLLOWING_BLOCK = re.compile(r'\s*(?:\{|do\b|\\)')
# ActiveRecord::ConnectionAdapters::DatabaseStatements: query text is the
# first positional operand, independently of log names and value bindings.
SQL_CONNECTION_ARITIES = {
    'execute': (1, 2), 'exec_query': (1, 3), 'exec_insert': (1, 5),
    'exec_update': (1, 3), 'exec_delete': (1, 3),
    'select_all': (1, 3), 'select_one': (1, 3), 'select_rows': (1, 3),
    'select_value': (1, 3), 'select_values': (1, 3),
    'insert': (1, 6), 'create': (1, 6), 'update': (1, 3), 'delete': (1, 3),
}
SQL_API_SHAPES = frozenset({'active-record-model', 'active-record-connection',
                            'active-record-pool', 'active-record-relation', 'arel-sql-literal'})
PATHNAME_FILESYSTEM_METHODS = frozenset({
    'read', 'binread', 'readlines', 'each_line', 'write', 'binwrite', 'open',
    'delete', 'unlink', 'truncate', 'rename', 'make_link', 'make_symlink',
    'chmod', 'lchmod', 'chown', 'lchown', 'utime', 'lutime',
    'mkdir', 'mkpath', 'rmdir', 'rmtree', 'entries', 'children', 'each_child',
    'find', 'stat', 'lstat', 'ftype', 'size', 'size?', 'exist?', 'directory?',
    'file?', 'symlink?', 'empty?', 'zero?', 'readable?', 'readable_real?',
    'writable?', 'writable_real?', 'executable?', 'executable_real?',
    'owned?', 'grpowned?', 'world_readable?', 'world_writable?',
})
RUBY_EXCEPTION_BASES = {
    'Exception': None, 'StandardError': 'Exception', 'RuntimeError': 'StandardError',
    'ArgumentError': 'StandardError', 'TypeError': 'StandardError', 'IOError': 'StandardError',
    'EOFError': 'IOError', 'IndexError': 'StandardError', 'KeyError': 'IndexError',
    'NameError': 'StandardError', 'NoMethodError': 'NameError', 'ZeroDivisionError': 'StandardError',
    'RangeError': 'StandardError', 'RegexpError': 'StandardError', 'SystemCallError': 'StandardError',
    'SecurityError': 'Exception', 'SystemExit': 'Exception', 'Interrupt': 'Exception',
    'ScriptError': 'Exception', 'SyntaxError': 'ScriptError', 'LoadError': 'ScriptError',
    'NotImplementedError': 'ScriptError', 'NoMemoryError': 'Exception', 'SystemStackError': 'Exception',
}

def should_skip(path: Path) -> bool:
    try:
        parts = path.relative_to(BASE_DIR).parts
    except ValueError:
        parts = path.parts
    return any(part in SKIP_DIRS for part in parts)

def iter_files(root: Path):
    if root.is_file():
        if root.suffix.lower() in EXTS:
            yield root
        return
    for path in root.rglob('*'):
        if path.is_file() and path.suffix.lower() in EXTS and not should_skip(path):
            yield path

def strip_line_comments(line: str) -> str:
    out = []
    quote = ''
    escape = False
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(ch)
            if escape:
                escape = False
            elif ch == '\\':
                escape = True
            elif ch == quote:
                quote = ''
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == '#':
            break
        out.append(ch)
        i += 1
    return ''.join(out)

def has_ignore(lines, line_no):
    idx = line_no - 1
    return (
        0 <= idx < len(lines) and 'ubs:ignore' in lines[idx]
    ) or (
        0 <= idx - 1 < len(lines) and 'ubs:ignore' in lines[idx - 1]
    )

def logical_statement(lines, line_no):
    idx = line_no - 1
    statement = strip_line_comments(lines[idx])
    balance = statement.count('(') - statement.count(')')
    lookahead = idx + 1
    while balance > 0 and lookahead < len(lines) and lookahead < idx + 8:
        next_line = strip_line_comments(lines[lookahead])
        statement += ' ' + next_line.strip()
        balance += next_line.count('(') - next_line.count(')')
        lookahead += 1
    return statement

def source_line(lines, line_no):
    idx = line_no - 1
    if 0 <= idx < len(lines):
        return lines[idx].strip().replace('\t', ' ')
    return ''

def relpath(path):
    try:
        return str(path.relative_to(BASE_DIR))
    except ValueError:
        return str(path)

@dataclass(frozen=True)
class RubyToken:
    value: str
    start: int
    end: int
    kind: str = 'code'
    parts: tuple = ()


class RubyLexer:
    """Keep literal contents out of code, but evaluate Ruby interpolation."""

    def __init__(self, text):
        self.text = text
        self.budget = Budget(max(1000, len(text) * 12))

    def quoted(self, start, limit, opener=None, closer=None, interpolate=None):
        text = self.text
        opener = opener or text[start]
        closer = closer or opener
        interpolate = opener != "'" if interpolate is None else interpolate
        cursor, nesting, parts = start + 1, 1, []
        while cursor < limit:
            self.budget.spend()
            if text[cursor] == '\\':
                cursor += 2
                continue
            if interpolate and text.startswith('#{', cursor):
                end = self.interpolation_end(cursor + 2, limit)
                parts.append(tuple(self.scan(cursor + 2, end)))
                cursor = end + 1
                continue
            if opener != closer and text[cursor] == opener:
                nesting += 1
            if text[cursor] == closer:
                nesting -= 1
                if nesting == 0:
                    return text[start + 1:cursor], tuple(parts), cursor + 1
            cursor += 1
        raise ValueError('Unterminated Ruby literal; analysis is incomplete')

    def interpolation_end(self, start, limit):
        cursor, depth = start, 1
        while cursor < limit:
            self.budget.spend()
            char = self.text[cursor]
            if char in "'\"`":
                _, _, cursor = self.quoted(cursor, limit)
                continue
            if char == '#':
                end = self.text.find('\n', cursor, limit)
                cursor = limit if end < 0 else end + 1
                continue
            if char == '{':
                depth += 1
            elif char == '}':
                depth -= 1
                if not depth:
                    return cursor
            cursor += 1
        raise ValueError('Unterminated Ruby interpolation; analysis is incomplete')

    def scan(self, start=0, limit=None):
        text, limit = self.text, len(self.text) if limit is None else limit
        output, cursor, heredocs = [], start, []
        while cursor < limit:
            self.budget.spend()
            if heredocs and cursor >= heredocs[0][0]:
                cursor = heredocs.pop(0)[1]
                continue
            char = text[cursor]
            if char in ' \t\r':
                cursor += 1
                continue
            if char == '#' or ((cursor == 0 or text[cursor - 1] == '\n') and text.startswith('=begin', cursor)):
                if char == '#':
                    end = text.find('\n', cursor, limit)
                else:
                    match = re.search(r'^=end\b[^\n]*', text[cursor:limit], re.MULTILINE)
                    if not match:
                        raise ValueError('Unterminated Ruby block comment; analysis is incomplete')
                    end = cursor + match.end()
                cursor = limit if end < 0 else end
                continue
            if char in "'\"`":
                body, parts, end = self.quoted(cursor, limit)
                kind = 'dynamic' if char == '`' else 'template' if parts else 'literal'
                output.append(RubyToken(body, cursor, end, kind, parts))
                cursor = end
                continue
            percent = re.match(r'%([qQwWrx])([^\w\s])', text[cursor:limit])
            if percent:
                form, opening = percent.groups()
                closing = {'[': ']', '{': '}', '(': ')', '<': '>'}.get(opening, opening)
                body, parts, end = self.quoted(cursor + 2, limit, opening, closing, form not in {'q', 'w'})
                kind = 'dynamic' if form == 'x' else 'template' if parts else 'words' if form in {'w', 'W'} else 'regex' if form == 'r' else 'literal'
                output.append(RubyToken(body, cursor, end, kind, parts))
                cursor = end
                continue
            heredoc = re.match(r'<<[-~]?(?:([\'\"])([A-Za-z_]\w*)\1|([A-Z][A-Z0-9_]*))', text[cursor:limit])
            if heredoc:
                marker = heredoc.group(2) or heredoc.group(3)
                body_start = text.find('\n', cursor, limit) + 1
                if not body_start:
                    raise ValueError('Unterminated Ruby heredoc; analysis is incomplete')
                if heredocs:
                    body_start = heredocs[-1][1]
                ending = re.search(r'^\s*' + re.escape(marker) + r'\s*$', text[body_start:limit], re.MULTILINE)
                if not ending:
                    raise ValueError('Unterminated Ruby heredoc; analysis is incomplete')
                body_end, skip_end = body_start + ending.start(), body_start + ending.end()
                parts, probe = [], body_start
                if heredoc.group(1) != "'":
                    while probe < body_end:
                        found = text.find('#{', probe, body_end)
                        if found < 0:
                            break
                        end = self.interpolation_end(found + 2, body_end)
                        parts.append(tuple(self.scan(found + 2, end)))
                        probe = end + 1
                output.append(RubyToken(text[body_start:body_end], cursor, cursor + heredoc.end(), 'template' if parts else 'literal', tuple(parts)))
                heredocs.append((text.find('\n', cursor, limit) + 1, skip_end))
                cursor += heredoc.end()
                continue
            if char == '/' and (not output or output[-1].value in {'=', '=~', '!~', '(', ',', 'return', 'when', '\n', ';'}):
                body, parts, end = self.quoted(cursor, limit, '/', '/', True)
                output.append(RubyToken(body, cursor, end, 'template' if parts else 'regex', parts))
                cursor = end
                continue
            word = re.match(r'(?:@@?|\$)?[A-Za-z_]\w*[!?]?', text[cursor:limit])
            number = re.match(r'\d+(?:\.\d+)?', text[cursor:limit])
            operator = re.match(r'\|\|=|&&=|\*\*|&\.|::|=>|==|!=|<=|>=|=~|!~|\|\||&&|\+=|-=|\*=|/=|\.\.|<<|>>', text[cursor:limit])
            match = word or number or operator
            end = cursor + (match.end() if match else 1)
            output.append(RubyToken(text[cursor:end], cursor, end, 'number' if number and not word else 'code'))
            cursor = end
        return output


def token_text(tokens):
    return ''.join(token.value if token.kind == 'code' else repr(token.value) for token in tokens)


def split_tokens(tokens, separators):
    """Split only executable, top-level delimiters (never string contents)."""
    depth, start, parts = 0, 0, []
    for index, token in enumerate(tokens):
        if token.kind != 'code':
            continue
        if token.value in {'(', '[', '{'}:
            depth += 1
        elif token.value in {')', ']', '}'}:
            depth -= 1
        elif depth == 0 and token.value in separators:
            parts.append(tuple(tokens[start:index]))
            start = index + 1
    return (*parts, tuple(tokens[start:]))


def closing_token(tokens, start):
    stack = []
    pairs = {')': '(', ']': '[', '}': '{'}
    for index in range(start, len(tokens)):
        token = tokens[index]
        if token.kind != 'code':
            continue
        if token.value in {'(', '[', '{'}:
            stack.append(token.value)
        elif token.value in pairs:
            if not stack or stack.pop() != pairs[token.value]:
                raise ValueError('Unbalanced Ruby delimiters; analysis is incomplete')
            if not stack:
                return index
    raise ValueError('Unbalanced Ruby delimiters; analysis is incomplete')


def ungroup(tokens):
    tokens = tuple(token for token in tokens if token.value != '\n' or token.kind != 'code')
    while tokens and tokens[0].value == '(' and tokens[0].kind == 'code' and closing_token(tokens, 0) == len(tokens) - 1:
        tokens = tokens[1:-1]
    return tokens


@dataclass
class RubyStatement:
    kind: str
    tokens: tuple = ()
    body: tuple = ()
    alternate: tuple = ()
    names: tuple = ()
    handlers: tuple = ()
    finalizer: tuple = ()
    explicit_parameters: bool = False


@dataclass
class RubyFunction:
    key: int
    name: str
    owner: tuple
    parameters: tuple
    body: tuple
    singleton: bool = False
    scope: bool = False
    defaults: tuple = ()
    parameter_kinds: tuple = ()
    lexical_owners: tuple = ()
    definition_receiver: str = ''
    namespace_receiver: str = ''
    conditional: bool = False


class RubyParser:
    def __init__(self, text):
        self.tokens = RubyLexer(text).scan()
        self.position, self.depth = 0, 0
        self.functions, self.aliases = {}, {}
        self.conditional_aliases = set()
        self.class_bases = {}
        self.singleton_scope = False
        self.lexical_owners = ()
        self.conditional_depth = 0
        body = self.block((), ())
        self.functions[-1] = RubyFunction(-1, '<script>', (), (), body, scope=True)
        self.bind_numbered_parameters()

    def bind_numbered_parameters(self):
        """Resolve implicit parameters in their lexical block, before CFGs.

        Control/exception bodies and interpolation retain the enclosing block
        scope. A nested iterator's receiver belongs to that scope, while its
        body has its own parameters. A second implicit parameter requires a
        selected map-pair contract when the receiver is bound in the CFG.
        """
        budget = Budget()

        def references(tokens, depth=0):
            if depth > 64:
                raise AnalysisLimit('Ruby numbered-parameter nesting limit exceeded; analysis is incomplete')
            names = set()
            symbols, labels = set(), set()
            frames = [[0, True]]
            prefixes = {'return', 'next', 'break', 'raise', 'fail', 'yield', 'not', 'and', 'or'}
            for index, token in enumerate(tokens):
                budget.spend()
                frame = frames[-1]
                if token.kind != 'code':
                    frame[1] = False
                elif token.value in {'(', '[', '{'}:
                    frames.append([0, True])
                elif token.value in {')', ']', '}'}:
                    if len(frames) > 1:
                        frames.pop()
                    frames[-1][1] = False
                elif token.value == '?':
                    frame[0] += 1
                    frame[1] = True
                elif token.value == ':':
                    # A prefix colon forms a symbol. Other colons either
                    # introduce a label's value or complete a ternary at the
                    # same delimiter depth; nested hashes keep their labels.
                    command_symbol = (not frame[0] and index > 0 and index + 1 < len(tokens)
                                      and tokens[index - 1].end < token.start
                                      and token.end == tokens[index + 1].start)
                    if frame[1] or command_symbol:
                        symbols.add(index)
                    elif frame[0]:
                        frame[0] -= 1
                    else:
                        labels.add(index)
                    frame[1] = True
                elif token.value in prefixes | {'=', '+=', '-=', '||=', '&&=', '=>', ',', ';', '\n',
                                                 '||', '&&', '==', '!=', '<', '>', '<=', '>=',
                                                 '+', '-', '*', '/', '!', '=~', '!~'}:
                    frame[1] = True
                else:
                    frame[1] = False
            for index, token in enumerate(tokens):
                budget.spend()
                previous = tokens[index - 1].value if index > 0 and tokens[index - 1].kind == 'code' else ''
                if token.kind == 'code' and re.fullmatch(r'_[1-9]', token.value):
                    # Property names, symbols and explicit keyword labels do
                    # not declare an implicit parameter.
                    if previous not in {'.', '&.', '::'} and index - 1 not in symbols:
                        if index + 1 in labels:
                            following = None
                            if index + 2 < len(tokens):
                                following = tokens[index + 2].value
                            if following is None or following in {',', ')', ']', '}'}:
                                raise ValueError('Ruby numbered keyword shorthand needs argument binding; analysis is incomplete')
                        else:
                            names.add(token.value)
                for part in token.parts:
                    names.update(references(part, depth + 1))
            def embedded(index, token):
                if token.kind != 'code' or token.value not in {'do', '{'} or not index:
                    return False
                previous = tokens[index - 1]
                if token.value == 'do':
                    return previous.value not in {'.', '&.', '::'} and index - 1 not in symbols
                member = index > 1 and tokens[index - 2].value in {'.', '&.', '::'}
                return previous.kind == 'code' and (previous.value in {')', ']', '}'} or
                    re.fullmatch(r'[A-Za-z_]\w*[!?]?', previous.value)
                    and (previous.value not in prefixes | {'if', 'unless', 'while', 'until', 'else', 'then'} or member))

            if names and any(embedded(index, token) for index, token in enumerate(tokens)):
                raise ValueError('Ruby embedded numbered blocks need expression-scope analysis; analysis is incomplete')
            return names

        def scope(statements, owner=None, outer_numbered=False):
            names, nested = set(), []

            def visit(body):
                for statement in body:
                    budget.spend()
                    if any(re.fullmatch(r'_[1-9]', name) for name in statement.names):
                        raise ValueError('Ruby numbered names are reserved for implicit block parameters; analysis is incomplete')
                    parts = split_tokens(statement.tokens, {'=', '+=', '-=', '*=', '/=', '||=', '&&='})
                    if any(len(binding) == 1 and binding[0].kind == 'code'
                           and re.fullmatch(r'_[1-9]', binding[0].value)
                           for lhs in parts[:-1] for binding in split_tokens(lhs, {','})):
                        raise ValueError('Ruby numbered block parameters cannot be assigned; analysis is incomplete')
                    names.update(references(statement.tokens))
                    if statement.kind == 'iterate':
                        nested.append(statement)
                    else:
                        visit(statement.body)
                        visit(statement.alternate)
                        visit(statement.handlers)
                        visit(statement.finalizer)

            visit(statements)
            if names:
                if owner is None:
                    raise ValueError('Ruby numbered parameters outside a block need binding analysis; analysis is incomplete')
                if owner.explicit_parameters:
                    raise ValueError('Ruby explicit and numbered block parameters cannot be mixed; analysis is incomplete')
                if outer_numbered:
                    raise ValueError('Ruby numbered block parameters cannot be nested; analysis is incomplete')
                if not names <= {'_1', '_2'}:
                    raise ValueError('Ruby higher numbered block parameters need arity binding; analysis is incomplete')
                owner.names = ('_1', '_2') if '_2' in names else ('_1',)
            for statement in nested:
                scope(statement.body, statement, outer_numbered or bool(names))

        for function in self.functions.values():
            if any(re.fullmatch(r'_[1-9]', name) for name in function.parameters):
                raise ValueError('Ruby numbered names cannot be method parameters; analysis is incomplete')
            scope(function.body)

    def value(self):
        if self.position >= len(self.tokens):
            return ''
        token = self.tokens[self.position]
        return token.value if token.kind == 'code' else '<literal>'

    def separators(self):
        while self.value() in {'\n', ';', 'then'}:
            self.position += 1

    def take(self, stops=()):
        start, depth = self.position, 0
        while self.position < len(self.tokens):
            token = self.tokens[self.position]
            value = token.value if token.kind == 'code' else ''
            if not depth and value in {'\n', ';', 'then', 'end', 'else', 'elsif', *stops}:
                previous = self.tokens[self.position - 1].value if self.position > start else ''
                if previous in {'.', '&.'} and value not in {'\n', ';'}:
                    self.position += 1
                    continue
                if value == '\n' and previous in {'.', '&.', '&&', '||', '+', ',', '=', '\\'}:
                    self.position += 1
                    continue
                break
            if value in {'(', '[', '{'}:
                depth += 1
            elif value in {')', ']', '}'}:
                depth -= 1
            self.position += 1
        return tuple(self.tokens[start:self.position])

    def block(self, stops, owner, conditional=False):
        previous_conditional = self.conditional_depth
        self.conditional_depth += bool(conditional)
        self.depth += 1
        if self.depth > 64:
            raise AnalysisLimit('Ruby block nesting limit exceeded; analysis is incomplete')
        body = []
        self.separators()
        while self.position < len(self.tokens) and self.value() not in stops:
            previous = self.position
            statement = self.statement(owner)
            if statement is not None:
                body.append(statement)
            if self.position == previous:
                raise ValueError('Unsupported Ruby block structure; analysis is incomplete')
            self.separators()
        self.depth -= 1
        self.conditional_depth = previous_conditional
        return tuple(body)

    def end(self):
        if self.value() != 'end':
            raise ValueError('Unterminated Ruby block; analysis is incomplete')
        self.position += 1

    def branch(self, kind, owner):
        condition = self.take()
        self.separators()
        body = self.block({'else', 'elsif', 'end'}, owner, conditional=True)
        alternate = ()
        if self.value() == 'elsif':
            self.position += 1
            alternate = (self.branch('if', owner),)
            return RubyStatement(kind, condition, body, alternate)
        if self.value() == 'else':
            self.position += 1
            alternate = self.block({'end'}, owner, conditional=True)
        self.end()
        return RubyStatement(kind, condition, body, alternate)

    def exception_body(self, owner, conditional=False):
        """Parse explicit begin and Ruby's implicit method/block exception body."""
        body = self.block({'rescue', 'else', 'ensure', 'end'}, owner, conditional=conditional)
        handlers, alternate, finalizer = [], (), ()
        while self.value() == 'rescue':
            self.position += 1
            header = self.take()
            binding = split_tokens(header, {'=>'})
            names = ()
            if len(binding) > 2 or (len(binding) == 2 and
                    (len(binding[1]) != 1 or not re.fullmatch(r'[a-z_]\w*', binding[1][0].value))):
                raise ValueError('Unsupported Ruby exception binding; analysis is incomplete')
            if len(binding) == 2:
                names = (binding[1][0].value,)
            if binding[0] and not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*(?:,(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*)*', token_text(binding[0])):
                raise ValueError('Dynamic Ruby rescue classes need dispatch analysis; analysis is incomplete')
            caught = self.block({'rescue', 'else', 'ensure', 'end'}, owner, conditional=True)
            handlers.append(RubyStatement('handler', header, caught, names=names))
        if self.value() == 'else':
            if not handlers:
                raise ValueError('Ruby exception else needs a rescue clause; analysis is incomplete')
            self.position += 1
            alternate = self.block({'ensure', 'end'}, owner, conditional=True)
        if self.value() == 'ensure':
            self.position += 1
            finalizer = self.block({'end'}, owner, conditional=conditional)
        self.end()
        if handlers or alternate or finalizer:
            return (RubyStatement('rescue', body=body, alternate=alternate,
                                  handlers=tuple(handlers), finalizer=finalizer),)
        return body

    def statement(self, owner):
        start, kind = self.position, self.value()
        if kind in {'class', 'module', 'def'}:
            self.position += 1
            header = self.take({'='} if kind == 'def' else ())
            if not header:
                raise ValueError('Unsupported Ruby definition; analysis is incomplete')
            if kind == 'def':
                opening = next((i for i, token in enumerate(header) if token.value == '('), None)
                name_end = opening if opening is not None else 2 if header[0].value == '::' else 1
                if opening is None:
                    while name_end + 1 < len(header) and header[name_end].value in {'.', '::'}:
                        name_end += 2
                name = token_text(header[:name_end])
                parameter_tokens = header[opening + 1:-1] if opening is not None else header[name_end:]
                parameter_parts = tuple(part for part in split_tokens(parameter_tokens, {','}) if part)
                parameters, defaults, kinds = [], [], []
                for part in parameter_parts:
                    if part[0].value in {'*', '**', '&'}:
                        parameters.append(part[1].value if len(part) > 1 else '<rest>')
                        defaults.append(())
                        kinds.append('rest')
                    else:
                        parameters.append(part[0].value)
                        keyword = len(part) > 1 and part[1].value == ':'
                        pieces = split_tokens(part, {'='})
                        defaults.append(part[2:] if keyword else pieces[1] if len(pieces) == 2 else ())
                        kinds.append('keyword' if keyword else 'positional')
                singleton = '.' in name or '::' in name or self.singleton_scope
                function_owner, method, definition_receiver = owner, name, ''
                if '.' in name or '::' in name:
                    receiver, method = name.rsplit('.' if '.' in name else '::', 1)
                    if receiver != 'self':
                        definition_receiver = receiver
                        function_owner = (*owner, *receiver.split('::'))
                conditional = bool(self.conditional_depth)
                self.conditional_depth += 1
                if self.value() == '=':
                    self.position += 1
                    body = (RubyStatement('simple', self.take()),)
                else:
                    self.separators()
                    body = self.exception_body(function_owner)
                self.conditional_depth -= 1
                key = self.tokens[start].start
                self.functions[key] = RubyFunction(key, method, function_owner, tuple(parameters), body, singleton,
                                                   defaults=tuple(defaults), parameter_kinds=tuple(kinds),
                                                   lexical_owners=self.lexical_owners,
                                                   definition_receiver=definition_receiver,
                                                   conditional=conditional)
            else:
                if token_text(header) == '<<self':
                    previous = self.singleton_scope
                    self.singleton_scope = True
                    self.separators()
                    body = self.exception_body(owner)
                    self.singleton_scope = previous
                    return RubyStatement('block', body=body)
                name = token_text(split_tokens(header, {'<'})[0])
                child_owner = tuple(name[2:].split('::')) if name.startswith('::') else (*owner, *name.split('::'))
                bases = split_tokens(header, {'<'})
                if kind == 'class' and len(bases) == 2:
                    self.class_bases.setdefault(child_owner, set()).add((owner, token_text(bases[1])))
                previous = self.singleton_scope
                previous_owners = self.lexical_owners
                self.singleton_scope = False
                self.lexical_owners = (child_owner, *previous_owners)
                self.separators()
                body = self.exception_body(child_owner)
                self.singleton_scope = previous
                lexical_owners, self.lexical_owners = self.lexical_owners, previous_owners
                key = self.tokens[start].start
                self.functions[key] = RubyFunction(key, '<' + kind + '>', child_owner, (), body, scope=True,
                                                   lexical_owners=lexical_owners,
                                                   namespace_receiver=name if '::' in name else '',
                                                   conditional=bool(self.conditional_depth))
            return None
        if kind in {'if', 'unless'}:
            self.position += 1
            return self.branch(kind, owner)
        if kind in {'while', 'until', 'for'}:
            self.position += 1
            condition = self.take({'do'})
            names = ()
            if kind == 'for':
                parts = split_tokens(condition, {'in'})
                if len(parts) != 2:
                    raise ValueError('Unsupported Ruby for binding; analysis is incomplete')
                names, condition = tuple(token.value for token in parts[0] if token.value != ','), parts[1]
            if self.value() == 'do':
                self.position += 1
            self.separators()
            body = self.block({'end'}, owner, conditional=True)
            self.end()
            return RubyStatement(kind, condition, body, names=names)
        if kind == 'begin':
            self.position += 1
            body = self.exception_body(owner)
            return RubyStatement('block', body=body)
        tokens = self.take({'do'})
        if any(tokens[index].value == '-' and tokens[index + 1].value == '>' for index in range(len(tokens) - 1)) or any(token.kind == 'code' and token.value in {'lambda', 'proc'} for token in tokens):
            raise ValueError('Ruby lambda/proc calls need closure binding analysis; analysis is incomplete')
        if kind in {'alias', 'alias_method'}:
            names = [token.value for token in tokens[1:] if token.kind == 'literal' or re.fullmatch(r'[A-Za-z_]\w*[!?]?', token.value)]
            if len(names) != 2:
                raise ValueError('Dynamic Ruby method aliases need binding analysis; analysis is incomplete')
            key = owner, self.singleton_scope, names[0]
            self.aliases.setdefault(key, set()).add(names[1])
            if self.conditional_depth:
                self.conditional_aliases.add(key)
            return None
        for index, token in enumerate(tokens):
            if token.kind == 'code' and token.value in {'(', '['}:
                # Braces inside a call argument or array are not outer blocks.
                continue
            if token.kind == 'code' and token.value == '{' and index > 0 and tokens[index - 1].value not in {'=', '=>', ':', ',', '('}:
                end = closing_token(tokens, index)
                if end != len(tokens) - 1:
                    break
                inner, names = tokens[index + 1:end], []
                explicit = bool(inner and inner[0].kind == 'code' and inner[0].value in {'|', '||'})
                if explicit and inner[0].value == '||':
                    inner = inner[1:]
                elif explicit:
                    closing = next((i for i in range(1, len(inner)) if inner[i].kind == 'code' and inner[i].value == '|'), None)
                    if closing is None:
                        raise ValueError('Unterminated Ruby block binding; analysis is incomplete')
                    names = [item.value for item in inner[1:closing] if item.value != ',']
                    inner = inner[closing + 1:]
                saved_tokens, saved_position = self.tokens, self.position
                self.tokens, self.position = list(inner), 0
                body = self.block((), owner, conditional=True)
                self.tokens, self.position = saved_tokens, saved_position
                return RubyStatement('iterate', tokens[:index], body, names=tuple(names), explicit_parameters=explicit)
        if self.value() == 'do':
            self.position += 1
            names = []
            explicit = self.value() in {'|', '||'}
            if self.value() == '||':
                self.position += 1
            elif self.value() == '|':
                self.position += 1
                while self.value() and self.value() != '|':
                    if self.value() != ',':
                        names.append(self.value())
                    self.position += 1
                if self.value() != '|':
                    raise ValueError('Unterminated Ruby block parameters; analysis is incomplete')
                self.position += 1
            self.separators()
            body = self.exception_body(owner, conditional=True)
            return RubyStatement('iterate', tokens, body, names=tuple(names), explicit_parameters=explicit)
        if len(split_tokens(tokens, {'rescue'})) > 1:
            raise ValueError('Ruby modifier rescue needs expression binding analysis; analysis is incomplete')
        for modifier in ('unless', 'if', 'while', 'until'):
            parts = split_tokens(tokens, {modifier})
            if len(parts) == 2:
                return RubyStatement(modifier, parts[1], (RubyStatement('simple', parts[0]),))
        return RubyStatement('simple', tokens)


@dataclass
class RubySummary:
    returned: Fact = CLEAN
    effects: dict = field(default_factory=dict)
    mutations: dict = field(default_factory=dict)
    raised: Fact = CLEAN
    hash_mutations: dict = field(default_factory=dict)
    hash_raised_mutations: dict = field(default_factory=dict)
    normal: bool = False

    def merged(self, other):
        effects = dict(self.effects)
        for site, fact in other.effects.items():
            effects[site] = join(effects.get(site, CLEAN), fact)
        mutations = dict(self.mutations)
        for parameter, fact in other.mutations.items():
            mutations[parameter] = join(mutations.get(parameter, CLEAN), fact)
        hash_mutations = dict(self.hash_mutations)
        for parameter, fact in other.hash_mutations.items():
            hash_mutations[parameter] = join(hash_mutations.get(parameter, CLEAN), fact)
        hash_raised_mutations = dict(self.hash_raised_mutations)
        for parameter, fact in other.hash_raised_mutations.items():
            hash_raised_mutations[parameter] = join(hash_raised_mutations.get(parameter, CLEAN), fact)
        return RubySummary(join(self.returned, other.returned), effects, mutations,
                           join(self.raised, other.raised), hash_mutations, hash_raised_mutations,
                           self.normal or other.normal)


class PendingHashSummary(Exception):
    """A known hash argument must wait for its selected callee's store effects."""


class RubyAssignmentNoReturn(Exception):
    """A selected assignment operand cannot complete normally."""


class RubyCallArguments(list):
    """Live operands plus initial snapshots for native process grammar checks."""

    def __init__(self, values, snapshots):
        super().__init__(values)
        self.snapshots = tuple(snapshots)

    def __getitem__(self, index):
        values = super().__getitem__(index)
        return RubyCallArguments(values, self.snapshots[index]) if isinstance(index, slice) else values


def tainted(fact):
    return frozenset(trace for trace in fact if trace.kind in {'source', 'parameter'})


def constant(value, kind='literal'):
    tags = frozenset({'exact-literal'}) if kind in {'literal', 'symbol'} else frozenset()
    return frozenset({Trace('constant', (kind, value), tags=tags)})


def shape(kind, offset):
    return frozenset({Trace('shape', (kind, offset))})


def has_shape(fact, kind):
    return any(trace.kind == 'shape' and trace.key[0] == kind for trace in fact)


def object_ids(fact, members=False):
    """Object identity is distinct from shared data/source provenance."""
    kind = 'member' if members else 'object'
    identities = frozenset(('object', trace.key) for trace in fact if trace.kind == kind)
    if identities or members:
        return identities
    return frozenset((trace.kind, trace.key) for trace in fact
                     if trace.kind in {'source', 'parameter', 'instance', 'shape'})


class RubyEngine:
    def __init__(self, path, text, policy='path'):
        self.path, self.text, self.policy = path, text, policy
        opening = text.splitlines()[:2]
        magic = opening[1] if len(opening) > 1 and opening[0].startswith('#!') else opening[0] if opening else ''
        self.frozen_string_literals = bool(re.match(r'^\s*#.*\bfrozen_string_literal:\s*true\b', magic))
        self.stdin_rebound = False
        self.track_process_vectors = bool(re.search(
            r'\b(?:system|exec|spawn|popen|capture2|capture2e|capture3|popen2|popen2e|popen3)\b', text))
        self.parser = RubyParser(text)
        self.lines = [0, *(index + 1 for index, char in enumerate(text) if char == '\n')]
        self.budget, self.graphs = Budget(), {}
        self.contexts, self.summaries = {}, {}
        self.ready_hash_contexts = set()
        self.dispatch_failures = {}
        self.pending_raises = CLEAN
        self.assignment_evaluation = 0
        self.constants = {}
        self.constant_definitions = {function.owner for function in self.parser.functions.values()
                                     if function.scope and function.owner}
        self.constant_positions = {}
        self.class_contexts = {}
        for function in self.parser.functions.values():
            if function.scope and function.owner:
                self.constant_positions[function.owner] = min(
                    self.constant_positions.get(function.owner, function.key), function.key)
                if function.name == '<class>' and (
                        function.owner not in self.class_contexts
                        or function.key < self.class_contexts[function.owner][1]):
                    self.class_contexts[function.owner] = (function.lexical_owners[1:], function.key)
        declared_constants = frozenset(self.constant_definitions)
        self.conditional_constants = {function.owner for function in self.parser.functions.values()
                                      if function.scope and function.conditional}
        self.constant_aliases = {}
        self.unresolved_definition_methods = set()

        def constant_bindings(statements, function, unconditional=False):
            for statement in statements:
                self.budget.spend()
                parts = split_tokens(statement.tokens, {'=', '||=', '&&=', '+=', '-='})
                for lhs_group in parts[:-1]:
                    for lhs in split_tokens(lhs_group, {','}):
                        name = token_text(lhs)
                        if name == '$stdin':
                            # A global replacement can execute in another
                            # selected helper. Do not restore the initial IO
                            # identity in a fresh helper context after it.
                            self.stdin_rebound = True
                        if not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', name):
                            continue
                        definition = tuple(name[2:].split('::')) if name.startswith('::') else (*function.owner, *name.split('::'))
                        self.constant_definitions.add(definition)
                        position = lhs[0].start
                        self.constant_positions[definition] = min(
                            self.constant_positions.get(definition, position), position)
                        direct = (unconditional and len(parts) == 2 and lhs == lhs_group
                                  and len(split_tokens(statement.tokens, {'='})) == 2)
                        # Value proofs and namespace aliases use the same
                        # definition inventory. A conditional write, namespace
                        # collision or second assignment invalidates a literal
                        # allowlist even when its first initializer was safe.
                        key = (definition[:-1], definition[-1])
                        fact = (self.literal_value(parts[-1], shared=True)
                                if direct and definition not in declared_constants else CLEAN)
                        self.constants[key] = CLEAN if key in self.constants else fact
                        target = token_text(parts[-1]) if direct else ''
                        alias = ((target, function.owner, function.lexical_owners, position)
                                 if direct and re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', target)
                                 else None)
                        # An alias captures an object, not a live reference to
                        # its constant slot. Rebinding an existing namespace
                        # needs definition-order analysis before earlier aliases
                        # can be associated with the replacement safely.
                        if definition in declared_constants or definition in API_CONSTANTS:
                            alias = None
                        self.constant_aliases[definition] = None if definition in self.constant_aliases else alias
                constant_bindings(statement.body, function)
                constant_bindings(statement.alternate, function)
                for handler in statement.handlers:
                    constant_bindings(handler.body, function)
                constant_bindings(statement.finalizer, function)
        for function in self.parser.functions.values():
            constant_bindings(function.body, function, function.scope and not function.conditional)
        # A compact namespace opened inside another scope may resolve outside
        # that scope. The parser's lexical owner is insufficient to associate
        # those definitions with earlier bodies safely; keep their selected
        # method identities explicitly unresolved instead of trusting a stale
        # sanitizer body on the original namespace.
        unresolved_scopes = set()
        for function in self.parser.functions.values():
            if function.scope and function.namespace_receiver:
                owner = self.constant_owner(function.namespace_receiver, function.owner,
                                            function.lexical_owners[1:], position=function.key)
                if owner != function.owner:
                    unresolved_scopes.add(function.owner)
        for function in self.parser.functions.values():
            if not function.scope and any(function.owner[:length] in unresolved_scopes
                                          for length in range(1, len(function.owner) + 1)):
                self.unresolved_definition_methods.add(function.name)
        # A qualified assignment through an alias changes the same namespace.
        # Keep its spelling for lookup and also invalidate the canonical slot.
        for owner, alias in tuple(self.constant_aliases.items()):
            parent = self.constant_identity(owner[:-1])
            canonical = (*parent, owner[-1]) if parent is not None else owner
            if canonical != owner:
                self.constant_aliases[canonical] = None if canonical in self.constant_aliases else alias
                key = (canonical[:-1], canonical[-1])
                self.constants[key] = (CLEAN if key in self.constants
                                       else self.constants.get((owner[:-1], owner[-1]), CLEAN))
                self.constant_definitions.add(canonical)
                position = self.constant_positions[owner]
                self.constant_positions[canonical] = min(
                    self.constant_positions.get(canonical, position), position)
        for function in self.parser.functions.values():
            owner = (self.constant_owner(function.definition_receiver, function.owner,
                                         function.lexical_owners, position=function.key)
                     if function.definition_receiver else function.owner)
            canonical = self.constant_identity(owner)
            if canonical is None:
                if not function.scope:
                    self.unresolved_definition_methods.add(function.name)
                continue
            function.owner = canonical
            function.lexical_owners = tuple(self.constant_identity(owner) or owner
                                            for owner in function.lexical_owners)
            if function.scope:
                self.constant_definitions.add(canonical)
                self.constant_positions[canonical] = min(
                    self.constant_positions.get(canonical, function.key), function.key)
                if function.conditional:
                    self.conditional_constants.add(canonical)
        aliases, reverse_aliases = {}, {}
        for (owner, singleton, name), targets in self.parser.aliases.items():
            canonical = self.constant_identity(owner)
            if canonical is None or (owner, singleton, name) in self.parser.conditional_aliases:
                self.unresolved_definition_methods.add(name)
            if canonical is not None:
                aliases.setdefault((canonical, singleton, name), set()).update(targets)
            for target in targets:
                reverse_aliases.setdefault(target, set()).add(name)
        self.parser.aliases = aliases
        # An alias of an uncertain method must not restore a safe identity.
        pending = list(self.unresolved_definition_methods)
        while pending:
            self.budget.spend()
            for name in reverse_aliases.get(pending.pop(), ()):
                if name not in self.unresolved_definition_methods:
                    self.unresolved_definition_methods.add(name)
                    pending.append(name)
        # A singleton method on a local value needs definition-time object
        # identity. Refinements need lexical activation/dispatch. Neither can
        # borrow a builtin guard contract merely from its method spelling.
        self.unresolved_guard_methods = {
            function.name for function in self.parser.functions.values() if not function.scope and (
                function.definition_receiver and not re.fullmatch(
                    r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', function.definition_receiver)
                or any(part.startswith('<<') for part in function.owner))}
        pending = list(self.unresolved_guard_methods)
        while pending:
            for name in reverse_aliases.get(pending.pop(), ()):
                if name not in self.unresolved_guard_methods:
                    self.unresolved_guard_methods.add(name)
                    pending.append(name)
        refinements, using = {}, set()

        def guard_dispatch(statements, function):
            for statement in statements:
                self.budget.spend()
                tokens = statement.tokens
                if tokens and tokens[0].kind == 'code' and tokens[0].value in {'refine', 'using'}:
                    name = token_text(ungroup(tokens[1:]))
                    owner = (self.constant_identity(self.constant_owner(
                        name, function.owner, function.lexical_owners))
                        if re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', name) else None)
                    if tokens[0].value == 'refine':
                        refinements.setdefault(function.owner, set()).add(owner)
                    else:
                        using.add(owner)
                guard_dispatch(statement.body, function)
                guard_dispatch(statement.alternate, function)
                guard_dispatch(statement.handlers, function)
                guard_dispatch(statement.finalizer, function)
        for function in self.parser.functions.values():
            guard_dispatch(function.body, function)
        self.refined_guard_owners = set().union(*(refinements.get(owner, set()
            if owner in self.constant_definitions else {None}) for owner in using))
        self.sql_models = {owner for owner in self.constant_definitions | {('ActiveRecord', 'Base')}
                           if self.active_record_model(owner)}
        self.process_mixin_scopes = set()

        def process_mixins(statements):
            for statement in statements:
                tokens = statement.tokens
                if (tokens and tokens[0].kind == 'code'
                        and tokens[0].value in {'include', 'prepend', 'extend'}):
                    return True
                if (process_mixins(statement.body) or process_mixins(statement.alternate)
                        or any(process_mixins(handler.body) for handler in statement.handlers)
                        or process_mixins(statement.finalizer)):
                    return True
            return False

        for function in self.parser.functions.values():
            if function.scope and process_mixins(function.body):
                self.process_mixin_scopes.add(function.owner)
        self.repeated_sites = set()

        def has_retry(statements):
            return any((statement.kind == 'simple' and statement.tokens
                        and statement.tokens[0].value == 'retry')
                       or has_retry(statement.body) or has_retry(statement.alternate)
                       or any(has_retry(handler.body) for handler in statement.handlers)
                       or has_retry(statement.finalizer) for statement in statements)

        def repeated(statements, inside=False):
            def note(tokens):
                for token in tokens:
                    self.repeated_sites.add(token.start)
                    for part in token.parts:
                        note(part)
            for statement in statements:
                call = self.block_call(statement.tokens) if statement.kind == 'iterate' else None
                retrying = statement.kind == 'rescue' and has_retry(statement.handlers)
                loops = statement.kind in {'while', 'until', 'for'} or (
                    statement.kind == 'iterate' and (not call or call[0] not in {'tap', 'then', 'yield_self', 'fetch', 'delete'})) or retrying
                if inside or statement.kind in {'while', 'until'}:
                    note(statement.tokens)
                repeated(statement.body, inside or loops)
                repeated(statement.alternate, inside or retrying)
                for handler in statement.handlers:
                    repeated(handler.body, inside or retrying)
                repeated(statement.finalizer, inside or retrying)
        for function in self.parser.functions.values():
            repeated(function.body)
        for function in self.parser.functions.values():
            self.context(function, tuple(CLEAN for _ in function.parameters), entry=True)

    def step(self, offset, kind, label):
        offset = max(0, offset)
        line_index = bisect_right(self.lines, offset) - 1
        return Step(str(self.path), line_index + 1, offset - self.lines[line_index] + 1, kind, label[:160])

    def constant_owner(self, name, lexical_owner, lexical_owners=None, *, position=None, depth=0):
        """Resolve a selected class name before assigning framework identity."""
        if depth > 64:
            raise AnalysisLimit('Ruby constant lookup depth limit exceeded; analysis is incomplete')
        if name.startswith('::'):
            return tuple(name[2:].split('::'))
        parts = tuple(name.split('::'))
        # `module A::B` nests only A::B; it does not add A to Module.nesting.
        # Superclass metadata still uses the original enclosing-owner record.
        owners = ((*lexical_owners, ()) if lexical_owners is not None
                  else tuple(lexical_owner[:count] for count in range(len(lexical_owner), -1, -1)))
        for prefix in owners:
            if not prefix:
                continue
            candidate = (*prefix, parts[0])
            if candidate in self.constant_definitions and (
                    position is None or self.constant_positions.get(candidate, -1) < position):
                return (*prefix, *parts)
        # All lexical nesting precedes the innermost class's ancestors, and
        # both precede Object's root constants. Resolve only a single visible
        # superclass chain; a dynamic/rebound ancestor cannot prove File's
        # sanitizer identity.
        if lexical_owners:
            owner = self.constant_identity(lexical_owners[0], depth=depth + 1)
            seen = set()
            if owner is None:
                return None
            while owner in self.parser.class_bases:
                self.budget.spend()
                if owner in seen or len(seen) >= 64:
                    return None
                seen.add(owner)
                bases = self.parser.class_bases[owner]
                if len(bases) != 1:
                    return None
                outer, base = next(iter(bases))
                if not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', base):
                    return None
                nesting, declaration = self.class_contexts.get(owner, (None, None))
                owner = self.constant_identity(self.constant_owner(
                    base, outer, nesting, position=declaration, depth=depth + 1), depth=depth + 1)
                if owner is None or (owner not in self.constant_definitions and owner not in API_CONSTANTS):
                    return None
                candidate = (*owner, parts[0])
                if candidate in self.constant_definitions and (
                        position is None or self.constant_positions.get(candidate, -1) < position):
                    return (*owner, *parts)
        return parts

    def constant_identity(self, owner, seen=frozenset(), *, depth=0):
        """Resolve only unchanged, unconditional constant-reference aliases.

        Reassignment, conditional binding and value-producing initializers
        cannot prove a class/module identity. Prefix aliases also apply to
        qualified names such as Client::HTTP.
        """
        self.budget.spend()
        if owner is None:
            return None
        if len(seen) > 64 or len(owner) > 64 or depth > 64:
            raise AnalysisLimit('Ruby constant alias depth limit exceeded; analysis is incomplete')
        for length in range(1, len(owner) + 1):
            prefix = owner[:length]
            if prefix not in self.constant_aliases:
                continue
            alias = self.constant_aliases[prefix]
            if alias is None or prefix in seen:
                return None
            name, lexical_owner, lexical_owners, position = alias
            # Constant aliases capture the receiver at this assignment. A
            # later lexical shadow must not retroactively replace that object.
            target = self.constant_owner(name, lexical_owner, lexical_owners, position=position, depth=depth + 1)
            resolved = self.constant_identity(target, seen | {prefix}, depth=depth + 1)
            return (self.constant_identity((*resolved, *owner[length:]), seen | {prefix}, depth=depth + 1)
                    if resolved is not None else None)
        return owner

    def constant_value_owner(self, owner):
        """Select a literal value without giving it class/module identity."""
        if not owner:
            return None
        parent = self.constant_identity(owner[:-1])
        if parent is None:
            return None
        selected = (*parent, owner[-1])
        if any(selected[:length] in self.conditional_constants
               for length in range(1, len(selected) + 1)):
            return None
        return selected if self.constants.get((selected[:-1], selected[-1])) else None

    def constant_call(self, name):
        """Canonicalize a syntactic constant receiver in its actual scope."""
        if '.' not in name:
            return name
        receiver, method = name.rsplit('.', 1)
        if not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', receiver):
            return name
        owner = self.constant_owner(receiver, self.function.owner, self.function.lexical_owners)
        identity = self.constant_identity(owner)
        if identity is None and self.constant_value_owner(owner) is not None:
            # A constant may hold an array/string, including one named File.
            # Keep ordinary value behavior while preventing its spelling from
            # matching a builtin API or a selected namespace's singleton method.
            return '<value>.' + method
        if identity is not None and any(identity[:length] in self.conditional_constants
                                        for length in range(1, len(identity) + 1)):
            return None
        return '::'.join(identity) + '.' + method if identity is not None else None

    def active_record_model(self, owner, seen=frozenset()):
        self.budget.spend()
        if owner in seen:
            return False
        if owner == ('ActiveRecord', 'Base'):
            return not any(prefix in self.constant_definitions
                           for prefix in (('ActiveRecord',), owner))
        bases = self.parser.class_bases.get(owner, ())
        if len(bases) != 1:
            return False
        lexical, name = next(iter(bases))
        if not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', name):
            return False
        return self.active_record_model(self.constant_owner(name, lexical), seen | {owner})

    def model_ancestors(self, owner):
        seen = set()
        while owner not in seen:
            self.budget.spend()
            seen.add(owner)
            yield owner
            bases = self.parser.class_bases.get(owner, ())
            if len(bases) != 1:
                break
            lexical, name = next(iter(bases))
            owner = self.constant_owner(name, lexical)

    @staticmethod
    def without_sql_api(value):
        # Ordinary calls can return another object. A method on a connection
        # is not itself a new connection factory, and a name is not API proof.
        return frozenset(trace for trace in value
                         if not (trace.kind == 'shape' and trace.key[0] in SQL_API_SHAPES))

    @staticmethod
    def sql_bound_values(value):
        # Rails' ToSql visitor quotes ordinary bind values, but visits Arel
        # nodes (including nodes inside bind arrays) as executable SQL.
        unresolved_type = any(trace.kind in {'object', 'member'}
                              and trace.key[0] not in {'string', 'request', 'integer', 'array', 'hash'}
                              for trace in value)
        tag = 'sql-unresolved-value' if unresolved_type else 'sql-bound-value'
        return frozenset(replace(trace, tags=trace.tags | frozenset({tag}))
                         if trace.kind in {'source', 'parameter'}
                         and not {'sql-raw-fragment', 'sql-bound-value'} & trace.tags
                         else trace for trace in value)

    @staticmethod
    def invalidate_sql_binding(value):
        # Losing a value's proven binding does not prove it became raw SQL.
        # Defer the unresolved quoting context until an actual SQL sink.
        return frozenset(replace(trace, tags=(trace.tags - frozenset({'sql-bound-value'}))
                                 | frozenset({'sql-unresolved-value'}))
                         if 'sql-bound-value' in trace.tags else trace for trace in value)

    def active_record_call(self, name, receiver, arguments, token, state):
        method = name.rsplit('.', 1)[-1]
        model = receiver if '.' in name else state.get('self', CLEAN)
        positional = [value for value in arguments
                      if not any(trace.kind == 'keyword' for trace in value)]
        if method in {'connection', 'lease_connection', 'retrieve_connection'} and has_shape(model, 'active-record-model') and not arguments:
            return self.fresh(shape('active-record-connection', token.start),
                              'active-record-connection', token.start)
        if method == 'connection_pool' and has_shape(model, 'active-record-model') and not arguments:
            return shape('active-record-pool', token.start)
        if method == 'lease_connection' and has_shape(receiver, 'active-record-pool') and not arguments:
            return self.fresh(shape('active-record-connection', token.start),
                              'active-record-connection', token.start)
        # call() already resolved a constant receiver, including a leading
        # root qualifier. Resolving its canonical name lexically again could
        # substitute an unrelated nested Arel constant.
        arel_sql = name == 'Arel.sql' and ('Arel',) not in self.constant_definitions
        if arel_sql and positional and has_shape(positional[0], 'arel-sql-literal'):
            # Arel.sql(SqlLiteral) returns the same object, including when
            # options were supplied. A new allocation would lose mutations.
            return positional[0]
        relation = has_shape(model, 'active-record-model') or has_shape(receiver, 'active-record-relation')
        connection = has_shape(receiver, 'active-record-connection')
        if ((connection and method in {'quote', 'quote_string', 'quote_column_name', 'quote_table_name'})
                or (has_shape(model, 'active-record-model') and method in {
                    'sanitize_sql', 'sanitize_sql_array', 'sanitize_sql_for_conditions',
                    'sanitize_sql_for_assignment', 'sanitize_sql_like'})) and arguments:
            # These operations have different quoting contexts. Without the
            # enclosing SQL grammar, a quoted fragment is neither proof of
            # injection nor proof that the complete statement is safe.
            return self.fresh(retag(self.without_sql_api(join(*arguments)),
                                    add=frozenset({'sql-unresolved-value'}),
                                    remove=frozenset({'sql-bound-value', 'sql-raw-fragment'})),
                              'string', token.start)
        if method == 'to_sql' and ((connection and 1 <= len(positional) <= 2)
                                   or (has_shape(receiver, 'active-record-relation') and not arguments)):
            query = positional[0] if connection else receiver
            values = self.sql_bound_values(join(*positional[1:])) if connection else CLEAN
            return self.fresh(retag(self.without_sql_api(join(query, values)),
                                    remove=frozenset({'sql-raw-fragment'})), 'string', token.start)
        if (arel_sql and positional) or (relation and method in {'where', 'having'} and arguments):
            # Rails binds only the values after the SQL template (or the
            # keyword/hash values). Request data already in that template
            # remains SQL text, regardless of additional bind arguments.
            query = positional[0] if positional else CLEAN
            values = [argument for index, argument in enumerate(arguments)
                      if not positional or index != arguments.index(positional[0])]
            if relation and not arel_sql and has_shape(query, 'ruby-hash'):
                values, query = arguments, CLEAN
            elif any(trace.kind == 'object' and trace.key[0] == 'array' for trace in query):
                # A collection joins element provenance and cannot identify
                # an SQL array's template separately from its bind values.
                query = retag(query, add=frozenset({'sql-unresolved-value'}))
            if arel_sql:
                query = frozenset(replace(trace, tags=trace.tags | frozenset({'sql-raw-fragment'}))
                                  if trace.kind in {'source', 'parameter'} and 'sql-bound-value' not in trace.tags
                                  else trace for trace in query)
            bound = join(*(self.sql_bound_values(value) for value in values))
            content = self.without_sql_api(join(receiver, query, bound))
            if relation and not arel_sql:
                content = join(content, shape('active-record-relation', token.start))
            elif not any(not any(trace.kind == 'keyword' and trace.key[0] == 'retryable'
                                 for trace in value) for value in values):
                content = join(content, shape('arel-sql-literal', token.start))
            return self.fresh(frozenset(trace for trace in content if trace.kind != 'keyword'),
                              'sql-query', token.start)
        if relation and method in {'all', 'limit', 'offset', 'distinct'}:
            content = join(self.without_sql_api(receiver),
                           self.sql_bound_values(join(*arguments)),
                           shape('active-record-relation', token.start))
            return self.fresh(content, 'sql-query', token.start)
        if not connection or method not in SQL_CONNECTION_ARITIES:
            return None
        minimum, maximum = SQL_CONNECTION_ARITIES[method]
        if not minimum <= len(positional) <= maximum:
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", name).line}: '
                'Ruby ActiveRecord SQL arguments need a supported positional signature; analysis is incomplete')
            return CLEAN
        query = positional[0]
        self.uri_field_sink(query)
        if any(trace.kind == 'object' and trace.key[0] == 'array' for trace in query):
            query = retag(query, add=frozenset({'sql-unresolved-value'}))
        unbound = frozenset(trace for trace in tainted(query)
                            if not {'sql-bound-value', 'sql-integer-value'} & trace.tags)
        unsafe = frozenset(trace for trace in unbound if 'sql-unresolved-value' not in trace.tags)
        if not unsafe and any('sql-unresolved-value' in trace.tags for trace in unbound):
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", name).line}: '
                'Ruby SQL quoting or array-template context is unresolved; analysis is incomplete')
        if self.policy == 'path' and unsafe:
            site = (SQL_RULE, token.start)
            witness = advance(unsafe, self.step(token.start, 'sink', name + ' SQL query'))
            self.effects[site] = join(self.effects.get(site, CLEAN), witness)
        return self.fresh(retag(self.without_sql_api(join(receiver, *arguments)), remove=VALUE_TAGS),
                          'sql-result', token.start)

    def source(self, offset, label):
        value = frozenset({Trace('source', (str(self.path), offset, label), evidence=(self.step(offset, 'source', label),))})
        return self.fresh(value, 'request', offset)

    def exception_value(self, value, kind):
        previous = frozenset(tag for trace in value for tag in trace.tags if tag.startswith('exception-type:'))
        payload = join(tainted(value), frozenset(trace for trace in value
                       if trace.kind == 'shape' and trace.key[0] == 'unresolved-uri-field'))
        return join(retag(payload, add=frozenset({'exception-type:' + kind}),
                          remove=VALUE_TAGS | previous), frozenset({Trace('exception', (kind,))}))

    def literal(self, tokens):
        tokens = ungroup(tokens)
        if len(tokens) >= 2 and token_text(tokens[-2:]) == '.freeze':
            tokens = tokens[:-2]
        if (len(tokens) == 2 and tokens[0].value == ':'
                and tokens[1].kind in {'code', 'literal'}):
            return constant(tokens[1].value, 'symbol')
        if len(tokens) == 1:
            token = tokens[0]
            if self.policy == 'header' and token.kind == 'regex':
                return retag(constant(token.value, 'header-regex'), add=frozenset({'exact-literal'}))
            if token.kind in {'literal', 'number'} or token.value in {'nil', 'true', 'false'}:
                return constant(token.value, token.kind)
            if token.kind == 'words':
                return join(*(constant(word) for word in token.value.split()), shape('literal-list', token.start))
        if tokens and tokens[0].value == '[' and closing_token(tokens, 0) == len(tokens) - 1:
            values = [self.literal(part) for part in split_tokens(tokens[1:-1], {','}) if part]
            if all(values):
                return join(*values, shape('literal-list', tokens[0].start))
        return CLEAN

    def fresh(self, value, kind, offset, shallow=False):
        content = frozenset(trace for trace in value if trace.kind != 'object'
                            and (shallow or trace.kind != 'member'))
        return join(content, frozenset({Trace('object', (kind, offset, ()))}))

    def collection(self, value, offset, elements=None):
        members = frozenset(replace(trace, kind='member') if trace.kind == 'object' else trace
                            for trace in value if trace.kind != 'process-vector')
        result = join(members, frozenset({Trace('object', ('array', offset, ()))}))
        if self.track_process_vectors and elements is not None and len(elements) <= 64:
            depth = 1 + max((trace.key[0] for element in elements for trace in element
                             if trace.kind == 'process-vector'), default=0)
            # Bounded ordered snapshots distinguish argv from command strings.
            # The existing alias mutation machinery removes their exactness
            # tag, including writes through a contained string or helper.
            if depth <= 2:
                result = join(result, frozenset({Trace('process-vector', (depth, tuple(elements)),
                    tags=frozenset({'exact-process-vector'}))}))
        return result

    def elements(self, value):
        return frozenset(replace(trace, kind='object') if trace.kind == 'member' else trace
                         for trace in value if trace.kind not in {'object', 'process-vector'}
                         and not (trace.kind == 'shape' and trace.key[0] in {
                             'literal-list', 'mapped-list', 'native-argv-copy'}))

    @staticmethod
    def hash_key(value):
        """Read a literal key, independently of a String key's mutable identity."""
        keys = set()
        for trace in value:
            if trace.kind == 'object' and trace.key[0] == 'string':
                continue
            if trace.kind == 'constant' and trace.key[0] == 'header-string':
                continue
            if trace.kind != 'constant':
                return None
            kind, literal = trace.key
            if kind in {'literal', 'symbol'} and 'exact-literal' in trace.tags and '\\' not in literal:
                keys.add(('string' if kind == 'literal' else 'symbol', literal))
            elif kind == 'number' and re.fullmatch(r'(?:0|[1-9][0-9]*)', literal):
                keys.add(('integer', literal))
            else:
                return None
        return next(iter(keys)) if len(keys) == 1 else None

    @staticmethod
    def hash_layouts(value):
        roots = {trace.key for trace in value if trace.kind == 'object'}
        layouts = [trace for trace in value if trace.kind == 'hash-layout']
        if (not roots or any(root[0] != 'hash' for root in roots) or not layouts
                or {trace.key[0] for trace in layouts} != roots
                or any('hash-layout-exact' not in trace.tags for trace in layouts)):
            return None
        return layouts

    def hash_fact(self, identity, entries, *, frozen=False, header_mapping=True):
        if len(entries) > 64:
            raise AnalysisLimit('Ruby Hash entry limit exceeded; analysis is incomplete')
        values = join(*(value for _key, value in entries))
        members = frozenset(replace(trace, kind='member') if trace.kind == 'object' else trace
                            for trace in values if trace.kind not in {'hash-layout', 'process-vector'})
        if self.policy in {'header', 'redirect'}:
            members = self.header_map_shape((), ())
            for (kind, key), value in entries:
                key_value = constant(key, 'literal' if kind == 'string' else 'number' if kind == 'integer' else 'symbol')
                members = self.merge_header_maps(members, self.header_entry(key_value, value))
            if not header_mapping:
                members = retag(members, remove=frozenset({'header-map-known'}))
        tags = frozenset({'hash-layout-exact'}) | (frozenset({'hash-frozen'}) if frozen else frozenset())
        if not header_mapping:
            tags |= frozenset({'hash-header-unknown'})
        # Keep aggregate member facts distinct from another possible receiver
        # or operand. A Hash and an implicit to_hash object can meet at a CFG
        # join even when only the Hash has an allocation trace.
        members = retag(members, add=frozenset({'hash-entry-content'}))
        return join(members, shape('ruby-hash', identity[1]),
                    frozenset({Trace('object', identity), Trace('hash-layout', (identity, tuple(entries)), tags=tags)}))

    def hash_mapping(self, tokens, state, depth, offset):
        entries, opaque = {}, CLEAN
        header_only = False
        header_fallback = self.header_map_shape((), ())
        for part in split_tokens(tokens, {','}):
            if not part:
                continue
            self.budget.spend()
            pair = split_tokens(part, {'=>'})
            if len(pair) == 2:
                key_value = self.expression(pair[0], state, depth + 1)
                value = self.expression(pair[1], state, depth + 1)
            elif len(part) >= 3 and part[0].kind == 'code' and part[1].value == ':':
                key_value = constant(part[0].value, 'symbol')
                value = self.expression(part[2:], state, depth + 1)
            else:
                key_value = CLEAN
                value = self.expression(part, state, depth + 1)
            key = self.hash_key(key_value)
            if self.policy in {'header', 'redirect'}:
                header_fallback = self.merge_header_maps(header_fallback, self.header_entry(key_value, value))
                if key is None and self.header_names(key_value) is not None:
                    header_only = True
                    continue
            owner = {'symbol': ('Symbol',), 'string': ('String',), 'integer': ('Integer',)}.get(key[0]) if key else None
            if (key is None or has_shape(value, 'ruby-hash')
                    or not self.native_guard_available((part[0],), owner, 'hash', 'eql?')
                    or self.captured_process_change(key_value, state)):
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(offset, "hash", "literal").line}: '
                    'Ruby Hash key or nested value needs store analysis; analysis is incomplete')
                opaque = join(opaque, value, shape('opaque-hash-layout', offset))
            else:
                entries[key] = value
        if header_only and not opaque:
            return join(self.collection(header_fallback, offset), shape('ruby-hash', offset))
        result = self.hash_fact(('hash', offset, ()), tuple(entries.items()))
        if opaque:
            result = join(retag(result, remove=frozenset({'hash-layout-exact'})),
                          frozenset(replace(trace, kind='member') if trace.kind == 'object' else trace
                                    for trace in opaque if trace.kind != 'hash-layout'))
        return result

    def literal_value(self, tokens, shared=False):
        """Attach allocation identities without changing literal proof facts."""
        tokens = ungroup(tokens)
        value = self.literal(tokens)
        if not value:
            return CLEAN
        frozen = len(tokens) >= 2 and token_text(tokens[-2:]) == '.freeze'
        if frozen:
            tokens = tokens[:-2]
        if len(tokens) == 1 and tokens[0].kind == 'literal':
            value = self.fresh(value, 'string', tokens[0].start)
            if frozen or self.frozen_string_literals:
                value = retag(value, add=frozenset({'native-frozen-string'}))
            if self.policy == 'header':
                decoded = self.header_literal(tokens[0])
                if decoded is not None:
                    value = join(value, retag(constant(decoded, 'header-string'),
                                             add=frozenset({'exact-literal'})))
                else:
                    value = join(value, shape('header-unknown-literal', tokens[0].start))
        elif len(tokens) == 1 and tokens[0].kind == 'words':
            items = tuple(self.fresh(constant(word), 'string', tokens[0].start + index)
                          for index, word in enumerate(tokens[0].value.split()))
            value = self.collection(join(*items, value), tokens[0].start, items)
        elif tokens[0].value == '[':
            items = tuple(self.literal_value(part) for part in split_tokens(tokens[1:-1], {','}) if part)
            value = self.collection(join(*items, value), tokens[0].start, items)
        if shared:
            value = frozenset(replace(trace, tags=trace.tags | frozenset({'shared-allocation'}))
                              if trace.kind in {'object', 'member'} else trace for trace in value)
        return value

    def header_literal(self, token):
        """Decode only a bounded Ruby string subset used by CR/LF checks.

        Single-quoted '\\r' is two ordinary characters. Unknown Ruby escapes
        cannot establish sanitization merely because their spelling contains r/n.
        """
        spelling = self.text[token.start:token.end]
        single = spelling.startswith("'") or spelling.startswith('%q')
        if not (single or spelling.startswith('"') or spelling.startswith('%Q')):
            return None
        decoded, cursor = [], 0
        lexer = RubyLexer(token.value) if token.parts else None
        escapes = {'r': '\r', 'n': '\n', 't': '\t', '\\': '\\', '"': '"', "'": "'"}
        while cursor < len(token.value):
            char = token.value[cursor]
            if lexer is not None and token.value.startswith('#{', cursor):
                cursor = lexer.interpolation_end(cursor + 2, len(token.value)) + 1
                continue
            if char != '\\':
                decoded.append(char)
                cursor += 1
                continue
            if cursor + 1 >= len(token.value):
                return None
            following = token.value[cursor + 1]
            if single and following not in {"'", '\\'}:
                decoded.extend(('\\', following))
            elif following in escapes:
                decoded.append(escapes[following])
            else:
                return None
            cursor += 2
        return ''.join(decoded)

    @staticmethod
    def header_constant(value, kind):
        constants = {trace.key[1] for trace in value
                     if trace.kind == 'constant' and trace.key[0] == kind
                     and 'exact-literal' in trace.tags}
        if len(constants) != 1 or tainted(value) or any(
                trace.kind == 'object' and trace.key[0] != 'string' for trace in value):
            return None
        return next(iter(constants))

    @staticmethod
    def header_regex_chars(pattern):
        # A CRLF pair does not reject isolated CR or LF. Restrict proofs to
        # unanchored single-character alternatives; negated classes and
        # arbitrary regex programs stay unproven.
        if pattern in {r'[\r\n]', r'[\n\r]', r'\r|\n', r'\n|\r', r'[[:cntrl:]]'}:
            return frozenset({'\r', '\n'})
        if pattern in {r'\r', r'[\r]'}:
            return frozenset({'\r'})
        if pattern in {r'\n', r'[\n]'}:
            return frozenset({'\n'})
        return frozenset()

    @staticmethod
    def header_tags(chars):
        return frozenset('header-no-cr' if char == '\r' else 'header-no-lf'
                         for char in chars if char in {'\r', '\n'})

    def header_added_controls(self, value):
        """Remove proofs when composition adds literal controls back to a value.

        Keep facts from composed constants even without exact-literal status.
        A later deletion/encoding or guard tags those facts too, so stripped
        characters do not reappear merely because their original spelling is
        still retained for provenance.
        """
        invalid = frozenset()
        for trace in value:
            if trace.kind == 'constant' and trace.key[0] == 'header-string':
                invalid |= self.header_tags(trace.key[1]) - trace.tags
            elif trace.kind == 'shape' and trace.key[0] == 'header-unknown-literal':
                invalid |= HEADER_PROOFS - trace.tags
        return invalid

    def header_string_call(self, name, receiver, arguments, token):
        method = name.rsplit('.', 1)[-1]
        encoders = {'CGI.escape', 'CGI.escapeURIComponent', 'Rack::Utils.escape',
                    'Rack::Utils.escape_path', 'ERB::Util.url_encode', 'URI.encode_www_form_component'}
        if name in encoders and arguments:
            return self.fresh(retag(arguments[0], add=HEADER_PROOFS,
                                    remove=VALUE_TAGS - HEADER_PROOFS), 'string', token.start)
        kinds = {trace.key[0] for trace in receiver if trace.kind == 'object'}
        if not kinds or not kinds <= STRING_OBJECT_KINDS:
            return None
        removed = frozenset()
        if method == 'delete' and arguments:
            sets = [self.header_constant(argument, 'header-string') for argument in arguments]
            if all(value is not None and not any(char in value for char in {'^', '-', '\\'})
                   for value in sets):
                removed = frozenset.intersection(*(frozenset(value) for value in sets))
        elif method in {'tr', 'tr_s', 'gsub'} and len(arguments) == 2:
            replacement = self.header_constant(arguments[1], 'header-string')
            if replacement is not None and not any(char in replacement for char in {'\r', '\n', '\\'}):
                if method == 'gsub':
                    pattern = self.header_constant(arguments[0], 'header-regex')
                    removed = self.header_regex_chars(pattern)
                else:
                    selected = self.header_constant(arguments[0], 'header-string')
                    if selected is not None and not any(char in selected for char in {'^', '-', '\\'}):
                        removed = frozenset(selected)
        tags = self.header_tags(removed)
        if tags:
            return self.fresh(retag(receiver, add=tags, remove=VALUE_TAGS - HEADER_PROOFS),
                              'string', token.start)
        return None

    @staticmethod
    def header_names(value):
        """Return finite possible field names, never guess a computed key."""
        names = set()
        for trace in value:
            if trace.kind == 'object' and trace.key[0] == 'string':
                continue
            if (trace.kind == 'constant' and trace.key[0] in {'literal', 'symbol', 'header-string'}
                    and 'exact-literal' in trace.tags
                    and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", trace.key[1])):
                names.add(trace.key[1].lower())
            else:
                return None
        return frozenset(names) if names else None

    @classmethod
    def header_location(cls, value):
        return cls.header_names(value) == frozenset({'location'})

    @staticmethod
    def header_map_shape(possible, definite, spellings=()):
        return retag(shape('header-map', (tuple(sorted(possible)), tuple(sorted(definite)),
                                          tuple(sorted(spellings)))),
                     add=frozenset({'header-map-known'}))

    @staticmethod
    def header_map_keys(value):
        maps = [trace for trace in value if trace.kind == 'shape' and trace.key[0] == 'header-map']
        if not maps or any('header-map-known' not in trace.tags for trace in maps):
            return None
        for trace in value:
            if any(tag.startswith('header-field:') for tag in trace.tags):
                continue
            if trace.kind == 'shape' and trace.key[0] in {'header-map', 'ruby-hash'}:
                continue
            if trace.kind == 'object' and trace.key[0] in {'array', 'hash'}:
                continue
            if trace.kind == 'hash-layout' and 'hash-layout-exact' in trace.tags:
                continue
            # An opaque alternative at a join is still opaque even when a
            # different branch supplied a completely known literal hash.
            return None
        possible = frozenset().union(*(trace.key[1][0] for trace in maps))
        definite = frozenset.intersection(*(frozenset(trace.key[1][1]) for trace in maps))
        spellings = frozenset().union(*(trace.key[1][2] for trace in maps))
        if len({name.lower() for _kind, name in spellings}) != len(spellings):
            # Ruby keeps the original insertion position of an overwritten
            # key. Rack folds field names only when copying the finished
            # hash, so distinct spellings/types cannot be collapsed early.
            return None
        return possible, definite, spellings

    def header_entry(self, key, item):
        names = self.header_names(key)
        prior_fields = frozenset(tag for trace in item for tag in trace.tags if tag.startswith('header-field:'))
        item = retag(item, remove=HEADER_ENTRIES | prior_fields)
        item = frozenset(replace(trace, kind='member') if trace.kind == 'object' else trace
                         for trace in item)
        if names is None:
            return join(retag(item, add=frozenset({'header-entry-unknown'})),
                        retag(key, add=frozenset({'header-entry-key'})),
                        shape('header-map', ((), (), ())))
        spellings = frozenset(trace.key for trace in key if trace.kind == 'constant'
                              and trace.key[0] in {'literal', 'symbol'})
        value = self.header_map_shape(names, names if len(names) == 1 else (), spellings)
        for name in names:
            category = 'header-entry-location' if name == 'location' else 'header-entry-value'
            value = join(value, retag(item, add=frozenset({category, 'header-field:' + name})))
        return value

    def merge_header_maps(self, left, right):
        """Resolve ordered literal entries; only a definite key replaces one."""
        left_keys, right_keys = self.header_map_keys(left), self.header_map_keys(right)
        if left_keys is None or right_keys is None:
            return join(left, right)
        overwritten = {'header-field:' + key for key in right_keys[1]}
        earlier = frozenset(trace for trace in left if not trace.tags & overwritten
                            and not (trace.kind == 'shape' and trace.key[0] == 'header-map'))
        later = frozenset(trace for trace in right
                          if not (trace.kind == 'shape' and trace.key[0] == 'header-map'))
        return join(earlier, later, self.header_map_shape(left_keys[0] | right_keys[0],
                                                        left_keys[1] | right_keys[1],
                                                        left_keys[2] | right_keys[2]))

    def header_mapping(self, tokens, state, depth):
        value = self.header_map_shape((), ())
        for part in split_tokens(tokens, {','}):
            if not part:
                continue
            pair = split_tokens(part, {'=>', ':'})
            if len(pair) != 2:
                value = self.merge_header_maps(value, self.header_entry(
                    CLEAN, self.expression(part, state, depth + 1)))
                continue
            key = (constant(pair[0][0].value, 'symbol')
                   if len(pair[0]) == 1 and pair[0][0].kind == 'code' and part[1].value == ':'
                   else self.expression(pair[0], state, depth + 1))
            item = self.expression(pair[1], state, depth + 1)
            value = self.merge_header_maps(value, self.header_entry(key, item))
        return value

    def response_mapping(self, arguments):
        """Rack header updates take one hash; Ruby also permits implicit hashes."""
        entries = []
        implicit = True
        for argument in arguments:
            labels = [trace.key[0] for trace in argument if trace.kind == 'keyword']
            if len(labels) == 1:
                item = frozenset(trace for trace in argument if trace.kind != 'keyword')
                entries.append(self.header_entry(constant(labels[0], 'symbol'), item))
            else:
                entries.append(argument)
                implicit = implicit and any('header-map-implicit' in trace.tags for trace in argument)
        if not entries or len(entries) != 1 and not implicit:
            return None
        value = self.header_map_shape((), ())
        for entry in entries:
            if self.header_map_keys(entry) is None:
                return None
            value = self.merge_header_maps(value, entry)
        return value

    def response_field(self, key, value, token, operation):
        names = self.header_names(key)
        if self.policy == 'redirect':
            if names is None and tainted(value):
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(token.start, "sink", operation).line}: '
                    'Ruby response header name is unresolved; analysis is incomplete')
            elif names and 'location' in names:
                self.record(token.start, value, operation)
        elif names != frozenset({'location'}):
            self.record(token.start, value, operation)

    def returned_objects(self, value, arguments, offset):
        """Keep borrowed references; distinguish fresh returns at call sites.

        Two call sites bound the allocation context, including recursion. This
        distinguishes repeated helper literals without an unbounded heap key.
        """
        borrowed = {trace.key for argument in arguments for trace in argument
                    if trace.kind in {'object', 'member'}}
        def identity(key, tags=frozenset()):
            return ((key[0], key[1], (*key[2], offset)[-2:])
                    if key not in borrowed and key[0] != 'request' and 'shared-allocation' not in tags else key)

        output = []
        for trace in value:
            if trace.kind in {'object', 'member'}:
                trace = replace(trace, key=identity(trace.key, trace.tags))
            elif trace.kind == 'hash-layout':
                entries = tuple((key, frozenset(
                    replace(item, key=identity(item.key, item.tags)) if item.kind in {'object', 'member'}
                    else item for item in fact)) for key, fact in trace.key[1])
                trace = replace(trace, key=(identity(trace.key[0], trace.tags), entries))
            output.append(trace)
        return frozenset(output)

    def context(self, function, arguments, entry=False):
        key = function.key, arguments, entry
        if key not in self.contexts:
            self.budget.spend()
            if len(self.contexts) >= 2048:
                raise AnalysisLimit('Ruby call-context limit exceeded; analysis is incomplete')
            self.contexts[key] = function
            self.summaries[key] = RubySummary()
        return key

    def candidates(self, name, count):
        owner, singleton, method = self.function.owner, self.function.singleton, name
        if name.startswith('self.'):
            method = name[5:]
        elif '.' in name:
            receiver, method = name.rsplit('.', 1)
            if not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', receiver):
                return []
            owner = self.constant_identity(self.constant_owner(receiver, self.function.owner,
                                                               self.function.lexical_owners))
            if owner is None:
                return []
            singleton = True
        def definitions(selected_owner, selected_singleton):
            names, pending = {method}, [method]
            while pending:
                for alias in self.parser.aliases.get((selected_owner, selected_singleton, pending.pop()), ()):
                    if alias not in names:
                        names.add(alias)
                        pending.append(alias)
            return [function for function in self.parser.functions.values()
                    if not function.scope and function.name in names and function.owner == selected_owner
                    and function.singleton == selected_singleton]

        def accepts(function):
            if count is None:
                return True
            if 'rest' in function.parameter_kinds:
                return True
            required = sum(not default for default in function.defaults) if function.defaults else len(function.parameters)
            return required <= count <= len(function.parameters)
        if method in {'system', 'exec', 'spawn'} and name in {method, 'self.' + method}:
            if self.process_mixin_dispatch(name):
                return []
            # A visible superclass or Kernel instance override wins over the
            # inherited builtin, including when its arity makes the call fail.
            # This targeted lookup does not invent bodies for external classes.
            selected_owner, visited = owner, set()
            while selected_owner not in visited:
                self.budget.spend()
                visited.add(selected_owner)
                choices = definitions(selected_owner, singleton)
                if choices:
                    return [function for function in choices if accepts(function)]
                bases = self.parser.class_bases.get(selected_owner, ())
                if len(bases) != 1 or len(visited) >= 64:
                    break
                lexical, base = next(iter(bases))
                if not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', base):
                    break
                selected_owner = self.constant_identity(self.constant_owner(base, lexical))
                if selected_owner is None:
                    break
            for selected_owner in ((), ('Kernel',)):
                choices = definitions(selected_owner, False)
                if choices:
                    return [function for function in choices if accepts(function)]
            return []
        matches = [function for function in definitions(owner, singleton) if accepts(function)]
        if not matches and '.' not in name and owner:
            matches = [function for function in self.parser.functions.values()
                       if not function.scope and function.name == name and not function.owner
                       and not function.singleton and accepts(function)]
        return matches

    def argument(self, tokens, state, depth):
        if len(tokens) >= 2 and tokens[0].kind == 'code' and tokens[1].value == ':' and re.fullmatch(r'[A-Za-z_]\w*', tokens[0].value):
            # Ruby's omitted keyword value (`name:`) reads the binding at
            # this argument position, before evaluation of later arguments.
            return join(self.expression(tokens[2:] or tokens[:1], state, depth),
                        frozenset({Trace('keyword', (tokens[0].value,))}))
        if self.policy in {'header', 'redirect'} and len(split_tokens(tokens, {'=>'})) == 2:
            return retag(self.header_mapping(tokens, state, depth), add=frozenset({'header-map-implicit'}))
        if tokens and tokens[0].value in {'*', '**', '&'}:
            raise ValueError('Ruby expanded call arguments need argument binding analysis; analysis is incomplete')
        return self.expression(tokens, state, depth)

    def call_arguments(self, tokens, state, depth):
        if depth > 64:
            raise AnalysisLimit('Ruby argument expansion depth limit exceeded; analysis is incomplete')
        captures, snapshots = [], []

        def capture(value, snapshot=None):
            # An argument retains an object reference while later arguments
            # run. A separate holder follows mutations, including helper and
            # Hash storage effects, without rereading a rebound local name.
            binding = f'@call-argument:{depth}:{tokens[0].start}:{len(captures)}'
            labels = frozenset(trace for trace in value if trace.kind == 'keyword')
            state[binding] = frozenset(trace for trace in value if trace.kind != 'keyword')
            captures.append((binding, labels))
            snapshots.append(value if snapshot is None else snapshot)

        try:
            for part in split_tokens(tokens, {','}):
                if not part:
                    continue
                self.budget.spend()
                if part[0].value == '*':
                    expanded = ungroup(part[1:])
                    if expanded and expanded[0].value == '[' and closing_token(expanded, 0) == len(expanded) - 1:
                        # Each expanded operand remains captured while both
                        # the rest of this splat and later arguments execute.
                        values = self.call_arguments(expanded[1:-1], state, depth + 1)
                        for value, snapshot in zip(values, values.snapshots):
                            capture(value, snapshot)
                        continue
                capture(self.argument(part, state, depth))
            # Keyword labels describe parameter slots, not mutable objects.
            # Reattach them after writes that can replace the holder's facts.
            return RubyCallArguments(
                [join(state[binding], labels) for binding, labels in captures], snapshots)
        finally:
            for binding, _labels in captures:
                state.pop(binding, None)

    def bind_arguments(self, function, arguments, state):
        if 'rest' in function.parameter_kinds:
            raise ValueError('Ruby rest/block parameters need argument binding analysis; analysis is incomplete')
        positional, keywords = [], {}
        for fact in arguments:
            labels = [trace.key[0] for trace in fact if trace.kind == 'keyword']
            plain = frozenset(trace for trace in fact if trace.kind != 'keyword')
            if labels:
                for label in labels:
                    keywords[label] = join(keywords.get(label, CLEAN), plain)
            else:
                positional.append(plain)
        bound, position, defaults_state = [], 0, dict(state)
        kinds = function.parameter_kinds or tuple('positional' for _ in function.parameters)
        defaults = function.defaults or tuple(() for _ in function.parameters)
        for name, kind, default in zip(function.parameters, kinds, defaults):
            if kind == 'keyword' and name in keywords:
                value = keywords.pop(name)
            elif kind == 'positional' and position < len(positional):
                value = positional[position]
                position += 1
            elif default:
                # Defaults execute in the callee, after earlier parameters.
                previous = self.function
                self.function = function
                try:
                    value = self.expression(default, defaults_state)
                finally:
                    self.function = previous
            else:
                return None
            bound.append(value)
            defaults_state[name] = value
        return tuple(bound) if position == len(positional) and not keywords else None

    def uri_field_sink(self, value):
        """Consume a deferred field-identity obligation only at a sink operand."""
        if has_shape(value, 'unresolved-uri-field'):
            self.unresolved_calls.add(
                f'{self.path}: Ruby URI field identity is unresolved at a sink; analysis is incomplete')

    def record(self, offset, value, operation=''):
        self.uri_field_sink(value)
        unsafe = frozenset(trace for trace in tainted(value)
                           if ('contained-path' not in trace.tags if self.policy == 'path'
                               else not HEADER_PROOFS <= trace.tags if self.policy == 'header'
                               else not ({'url-host', 'url-scheme'} <= trace.tags
                                         or (self.policy == 'redirect'
                                             and ({'redirect-slash-prefix', 'redirect-not-double-slash'} <= trace.tags
                                                  or 'safe-redirect' in trace.tags))))
                           and not (self.policy == 'path' and 'basename-path' in trace.tags
                                    and ('not-dot-name' in trace.tags or operation == 'send_file'
                                         or re.fullmatch(r'(?:File|IO|Pathname)\.(?:read|binread|write|binwrite|open|truncate)', operation))))
        if unsafe:
            label = ('file sink' if self.policy == 'path' else 'response header' if self.policy == 'header'
                     else 'redirect sink' if self.policy == 'redirect' else 'outbound URL sink')
            rule = (PATH_RULE if self.policy == 'path' else HEADER_RULE if self.policy == 'header'
                    else REDIRECT_RULE if self.policy == 'redirect' else URL_RULE)
            site = (rule, offset)
            self.effects[site] = join(self.effects.get(site, CLEAN), advance(unsafe, self.step(offset, 'sink', label)))

    def execution_sink(self, offset, value, rule, operation, state):
        """Report the known hazard without interpreting attacker-controlled code.

        The path pass owns execution findings so the URL pass cannot double
        count them. Runtime code and method bodies are outside this terminal
        boundary, but their result remains untrusted and existing validation
        proofs cannot survive arbitrary execution in the current context.
        """
        self.uri_field_sink(value)
        if self.policy == 'path' and tainted(value):
            site = (rule, offset)
            evidence = advance(tainted(value), self.step(offset, 'sink', operation))
            self.effects[site] = join(self.effects.get(site, CLEAN), evidence)
        for binding, fact in tuple(state.items()):
            state[binding] = retag(fact, remove=VALUE_TAGS)
        return self.fresh(retag(value, remove=VALUE_TAGS), 'unknown', offset)

    def dispatch_target(self, value):
        """Only a proved, unchanged string/symbol identifies a selected method."""
        names = {trace.key[1] for trace in value
                 if trace.kind == 'constant' and trace.key[0] in {'literal', 'symbol'}}
        if len(names) != 1:
            return None
        for trace in value:
            if (trace.kind == 'constant' and trace.key[0] in {'literal', 'symbol'}
                    and 'exact-literal' in trace.tags):
                continue
            if trace.kind == 'object' and trace.key[0] == 'string':
                continue
            return None
        return next(iter(names))

    @staticmethod
    def process_vector(value):
        vectors = [trace for trace in value if trace.kind == 'process-vector']
        kinds = {trace.key[0] for trace in value if trace.kind == 'object'}
        if (kinds == {'array'} and not has_shape(value, 'ruby-hash') and len(vectors) == 1
                and 'exact-process-vector' in vectors[0].tags):
            return vectors[0].key[1]
        return None

    def process_literal(self, value):
        # Header analysis carries an extra decoded-string fact. It must not
        # change which executable/option the other policies resolve. Unknown
        # Ruby escape sequences cannot prove that an executable is not a shell.
        value = frozenset(trace for trace in value if not (
            trace.kind == 'constant' and trace.key[0] == 'header-string'))
        literal = self.dispatch_target(value)
        if (literal is not None and '\\' not in literal
                and not any(trace.kind == 'constant' and trace.key[0] == 'symbol' for trace in value)):
            return literal
        return None

    def process_mixin_dispatch(self, name):
        method = name.rsplit('.', 1)[-1]
        if method not in {'system', 'exec', 'spawn'} or name not in {method, 'self.' + method}:
            return False
        owner, visited = self.function.owner, set()
        while owner not in visited:
            self.budget.spend()
            visited.add(owner)
            if owner in self.process_mixin_scopes:
                return True
            bases = self.parser.class_bases.get(owner, ())
            if len(bases) != 1 or len(visited) >= 64:
                break
            lexical, base = next(iter(bases))
            if not re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', base):
                break
            owner = self.constant_identity(self.constant_owner(base, lexical))
            if owner is None:
                break
        return bool(self.process_mixin_scopes & {(), ('Kernel',)})

    def captured_process_change(self, value, state, current=None):
        """Check earlier captured references after all call arguments ran.

        An argument keeps its old object through a variable rebinding, but a
        later argument can mutate that object. Compare the captured object and
        ordered member snapshots with live aliases and this operand's final
        reference; never evaluate syntax twice or borrow a sibling operand's
        joined contents as proof that the captured operand changed.
        """
        snapshots = {}

        def collect(fact):
            plain = frozenset(trace for trace in fact if trace.kind != 'keyword')
            for identity in object_ids(plain):
                snapshots.setdefault(identity, []).append(plain)
            vector = self.process_vector(plain)
            if vector is not None:
                for element in vector:
                    collect(element)

        collect(value)
        # Private expression holders may contain unrelated alternatives. They
        # are not independent mutation evidence. The paired final operand is
        # supplied explicitly, so its last reference survives holder cleanup.
        observations = [fact for binding, fact in state.items() if not binding.startswith((
            '@call-receiver:', '@index-receiver:', '@shift-receiver:', '@call-argument:'))]
        if current is not None:
            observations.append(current)
        changed = CLEAN
        for observation in observations:
            self.budget.spend()
            for identity in object_ids(observation):
                # A joined capture can contain more possible values than an
                # older alias such as @result. Compare this object's identity
                # proof and new request content, not unrelated joined values.
                # mutate() invalidates proof on the object root even when its
                # replacement is a clean literal.
                roots = frozenset(trace for trace in observation if (trace.kind, trace.key) == identity)
                if any(roots != frozenset(trace for trace in previous
                                         if (trace.kind, trace.key) == identity)
                       or not tainted(observation) <= tainted(previous)
                       for previous in snapshots.get(identity, ())):
                    changed = join(changed, observation)
        return changed

    def process_call(self, name, arguments, token, state, current_arguments=None):
        """Select Ruby process operands after local method resolution.

        Kernel and Open3 take an optional environment hash, then an executable
        and argv (or one command string), then options. IO.popen instead takes
        one string/array command followed by a mode; that mode is never argv.
        Ordered arrays retain bounded snapshots, invalidated on alias mutation.
        """
        method = name.rsplit('.', 1)[-1]
        kernel = name in {prefix + method for prefix in ('', 'self.', 'Kernel.')}
        selected = ((kernel and method in {'system', 'exec', 'spawn'})
                    or name in {'Process.spawn', 'Process.exec', 'IO.popen'}
                    or name == 'Open3.' + method and method in {
                        'capture2', 'capture2e', 'capture3', 'popen2', 'popen2e', 'popen3'})
        if not selected:
            return None
        # A visible override with the wrong arity raises; it does not fall
        # through to Kernel. Matching bodies were already summarized by call().
        if self.candidates(name, None):
            return shape('process-result', token.start)
        current_arguments = arguments if current_arguments is None else current_arguments
        all_values = join(*arguments, *current_arguments)

        def incomplete(reason):
            if tainted(all_values) or has_shape(all_values, 'unresolved-uri-field'):
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(token.start, "call", name).line}: '
                    f'Ruby process {reason}; analysis is incomplete')

        if self.process_mixin_dispatch(name):
            incomplete('method lookup through include/prepend/extend needs mixin dispatch analysis')
            return self.fresh(retag(all_values, remove=VALUE_TAGS), 'unknown', token.start)

        keywords, current_keywords = {}, {}
        positional, current_positional = [], []
        for argument, current in zip(arguments, current_arguments):
            labels = [trace.key[0] for trace in argument if trace.kind == 'keyword']
            if labels:
                for label in labels:
                    keywords[label] = join(keywords.get(label, CLEAN), frozenset(
                        trace for trace in argument if trace.kind != 'keyword'))
                    current_keywords[label] = join(current_keywords.get(label, CLEAN), frozenset(
                        trace for trace in current if trace.kind != 'keyword'))
            else:
                positional.append(argument)
                current_positional.append(current)
        if positional and (has_shape(positional[0], 'ruby-hash') or any(
                has_shape(positional[0], kind) for kind in REQUEST_MAP_SHAPES)):
            positional.pop(0)
            current_positional.pop(0)
        options = CLEAN
        if positional and has_shape(positional[-1], 'ruby-hash'):
            options = join(positional.pop(), current_positional.pop())
        if not positional:
            return shape('process-result', token.start)
        command = positional[0]
        changed = self.captured_process_change(command, state, current_positional[0])
        if changed:
            all_values = join(all_values, changed)
            incomplete('captured command was changed by a later argument')
            return self.fresh(retag(all_values, remove=VALUE_TAGS), 'unknown', token.start)
        argv = positional[1:]
        current_argv = current_positional[1:]
        array_command = any(trace.kind == 'object' and trace.key[0] == 'array' for trace in command)
        if name == 'IO.popen':
            if len(argv) > 1:
                incomplete('IO.popen signature needs a single optional mode')
            argv = []
            current_argv = []
            if array_command:
                vector = self.process_vector(command)
                if vector is None:
                    incomplete('command array needs an unchanged ordered argv')
                    return self.fresh(retag(all_values, remove=VALUE_TAGS), 'process-output', token.start)
                vector = list(vector)
                if vector and has_shape(vector[0], 'ruby-hash'):
                    vector.pop(0)
                if vector and has_shape(vector[-1], 'ruby-hash'):
                    options = join(options, vector.pop())
                if not vector:
                    return shape('process-result', token.start)
                command, argv = vector[0], vector[1:]
                # The paired outer-array comparison already rejected changed
                # storage or members, so its ordered element facts are stable.
                current_argv = argv
                array_command = any(trace.kind == 'object' and trace.key[0] == 'array' for trace in command)
        explicit_executable = bool(argv) or name == 'IO.popen' and self.process_vector(positional[0]) is not None
        if array_command:
            vector = self.process_vector(command)
            if vector is None or len(vector) != 2:
                incomplete('executable/display-name pair needs two unchanged ordered values')
                return self.fresh(retag(all_values, remove=VALUE_TAGS), 'process-output', token.start)
            command = vector[0]  # argv[0]'s display name cannot select a program.
            explicit_executable = True
        if not explicit_executable:
            if tainted(command) or has_shape(command, 'unresolved-uri-field'):
                self.execution_sink(token.start, command, SHELL_COMMAND_RULE,
                                    name + ' request-derived command string', state)
        elif tainted(command) or has_shape(command, 'unresolved-uri-field'):
            self.execution_sink(token.start, command, EXECUTABLE_RULE,
                                name + ' request-selected executable', state)
        program = self.process_literal(command)
        if program is None:
            # Provenance alone does not identify a clean executable: it could
            # select an interpreter. A reported attacker-selected command is
            # already a terminal execution boundary, not a missing analysis.
            operands = join(*argv, keywords.get('stdin_data', CLEAN), options)
            if not tainted(command) and (tainted(operands) or has_shape(operands, 'unresolved-uri-field')):
                incomplete('executable identity is unresolved for request-derived argv/stdin')
        else:
            if (not explicit_executable and not re.fullmatch(r'[A-Za-z0-9_./+-]+', program)
                    and (tainted(join(keywords.get('stdin_data', CLEAN), options))
                         or has_shape(join(keywords.get('stdin_data', CLEAN), options), 'unresolved-uri-field'))):
                incomplete('compound command stdin needs shell syntax analysis')
            executable = program.rsplit('/', 1)[-1].lower()
            posix = executable in {'sh', 'bash', 'dash', 'zsh', 'ksh', 'ash'}
            windows = executable in {'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe'}
            if posix or windows:
                changed = join(*(self.captured_process_change(argument, state, current)
                                 for argument, current in zip(argv, current_argv)))
                if changed:
                    all_values = join(all_values, changed)
                    incomplete('captured interpreter operands were changed by a later argument')
                    return self.fresh(retag(all_values, remove=VALUE_TAGS), 'unknown', token.start)
                code, read_stdin, selected_operand = CLEAN, not argv, False
                for index, argument in enumerate(argv):
                    option = self.process_literal(argument)
                    if option in {'-o', '+o', '-O', '+O', '--rcfile', '--init-file', '-File', '-file', '-f'}:
                        incomplete('interpreter option operands need a supported signature')
                        selected_operand = True
                        break
                    command_flag = (bool(option and re.fullmatch(r'-[a-zA-Z]*c[a-zA-Z]*', option))
                                    if posix else option is not None and option.lower() in {
                                        '/c', '/k', '-command', '-encodedcommand', '-c', '-enc'})
                    if command_flag:
                        if index + 1 < len(argv):
                            code = (join(*argv[index + 1:]) if windows and option.lower() in {
                                '/c', '/k', '-command', '-c'} else argv[index + 1])
                            selected_operand = True
                        read_stdin = False
                        break
                    if posix and option is not None and re.fullmatch(r'-[a-zA-Z]*s[a-zA-Z]*', option):
                        read_stdin, selected_operand = True, True
                        continue
                    if option == '--':
                        if index + 1 < len(argv) and not read_stdin:
                            code = argv[index + 1]
                            selected_operand = True
                        read_stdin = read_stdin or index + 1 == len(argv)
                        break
                    if option is None or not option.startswith('-' if posix else ('-', '/')):
                        if not read_stdin:
                            code, selected_operand = argument, True
                            if option is None and not tainted(argument):
                                incomplete('interpreter option identity is unresolved')
                        break
                if posix and not selected_operand and not code:
                    read_stdin = True
                if read_stdin:
                    stdin_data = keywords.get('stdin_data', CLEAN)
                    changed = self.captured_process_change(
                        stdin_data, state, current_keywords.get('stdin_data', CLEAN))
                    if changed:
                        all_values = join(all_values, changed)
                        incomplete('captured interpreter stdin was changed by a later argument')
                        return self.fresh(retag(all_values, remove=VALUE_TAGS), 'unknown', token.start)
                    code = join(code, stdin_data)
                    if tainted(options) or has_shape(options, 'unresolved-uri-field'):
                        incomplete('interpreter stdin options need resolved keys')
                if tainted(code) or has_shape(code, 'unresolved-uri-field'):
                    self.execution_sink(token.start, code, SHELL_ARGV_RULE,
                                        name + ' request-derived interpreter input', state)
        # system/exec/spawn return status/PID metadata, not command contents.
        # Captured output and IO handles retain conservative data provenance.
        if method in {'system', 'exec', 'spawn'}:
            return shape('process-result', token.start)
        return self.fresh(retag(all_values, remove=VALUE_TAGS), 'process-output', token.start)

    def mutate(self, previous, value, state, name=None, overwrite=False):
        """Update object aliases; copied data does not imply shared identity.

        A replacement kills the returned/direct receiver's old contents. Other
        aliases can be updated strongly only for one definite object. Repeated
        allocation sites and joined references need weak alias updates because
        they may represent more than one runtime object.
        """
        identities = object_ids(previous)
        roots = frozenset(trace for trace in previous if trace.kind == 'object')
        uri_component = (any(trace.tags & URI_COMPONENT_TAGS for trace in roots) or any(
            trace.kind == 'member' and trace.tags & URI_COMPONENT_TAGS
            and ('object', trace.key) in identities for fact in state.values() for trace in fact))
        if has_shape(previous, 'unresolved-uri-component') or any(
                'uri-frozen-component' in trace.tags for trace in roots):
            self.unresolved_calls.add(
                f'{self.path}: Ruby URI component mutation needs a supported mutable-string identity; '
                'analysis is incomplete')
        definite = len(identities) == 1 and bool(roots) and all(
            trace.key[1] not in self.repeated_sites
            and not any(offset in self.repeated_sites for offset in trace.key[2])
            and len(trace.key[2]) < 2 for trace in roots)
        array = any(trace.key[0] == 'array' for trace in roots)
        if has_shape(previous, 'arel-sql-literal'):
            value = retag(value, add=frozenset({'sql-raw-fragment'}))
        if array and not overwrite:
            value = frozenset(replace(trace, kind='member') if trace.kind == 'object' else trace
                              for trace in value)
        else:
            value = frozenset(trace for trace in value if trace.kind != 'object'
                              and (array or trace.kind != 'member'))
        changed = join(roots, value, CLEAN if overwrite else previous)

        def invalidate(fact):
            fact = retag(self.invalidate_sql_binding(fact), remove=VALUE_TAGS)
            fact = frozenset(trace for trace in fact if not (
                trace.kind == 'shape' and trace.key[0] in {'literal-list', 'canonical-path'}))
            if has_shape(previous, 'uri') or (has_shape(fact, 'uri') and uri_component):
                fact = retag(join(fact, frozenset(trace for trace in previous
                                                if trace.kind == 'shape' and trace.key[0] == 'uri')),
                             add=frozenset({'parsed-uri'}))
            if has_shape(previous, 'arel-sql-literal'):
                fact = join(fact, frozenset(trace for trace in previous
                            if trace.kind == 'shape' and trace.key[0] == 'arel-sql-literal'))
            return fact

        changed = invalidate(changed)
        content = frozenset(trace for trace in changed if trace.kind != 'object')
        for binding, fact in tuple(state.items()):
            aliases = object_ids(fact)
            direct = bool(identities & aliases) or binding == name and not identities
            contained = bool(identities & object_ids(fact, members=True))
            if contained and not direct:
                mapped = self.hash_member_mutation(fact, identities, changed, definite)
                if mapped is not None:
                    state[binding] = mapped
                    continue
            if direct or contained:
                if binding.removeprefix('::')[:1].isupper() and tainted(changed):
                    raise ValueError('Request-derived Ruby constant mutation needs shared-state analysis; analysis is incomplete')
                if direct and (definite and aliases == identities or binding == name):
                    state[binding] = changed
                else:
                    # A may-alias update cannot erase another possible
                    # object's contents, including other array elements.
                    state[binding] = invalidate(join(fact, content))
        for index, fact in self.parameter_values.items():
            if self.hash_layouts(fact) is not None:
                continue  # Final Hash storage is summarized at normal exits.
            if identities & (object_ids(fact) | object_ids(fact, members=True)):
                self.mutations[index] = join(self.mutations.get(index, CLEAN), changed)
        return changed

    def hash_update(self, previous, replacement, state):
        """Replace selected Hash storage while preserving aliases and copies."""
        identities = object_ids(previous)
        roots = [trace for trace in previous if trace.kind == 'object']
        definite = len(identities) == 1 and bool(roots) and all(
            root.key[1] not in self.repeated_sites
            and not any(site in self.repeated_sites for site in root.key[2])
            and len(root.key[2]) < 2 for root in roots)
        for binding, fact in tuple(state.items()):
            aliases = object_ids(fact)
            if not identities & aliases:
                if identities & object_ids(fact, members=True):
                    self.unresolved_calls.add(
                        f'{self.path}: Ruby nested Hash alias mutation needs heap analysis; analysis is incomplete')
                    state[binding] = retag(join(fact, replacement), remove=VALUE_TAGS)
                continue
            if binding.removeprefix('::')[:1].isupper() and tainted(replacement):
                self.unresolved_calls.add(
                    f'{self.path}: Ruby shared Hash mutation needs shared-state analysis; analysis is incomplete')
            state[binding] = replacement if definite and aliases == identities else join(fact, replacement)
        return replacement

    def hash_member_mutation(self, fact, identities, changed, definite):
        layouts = self.hash_layouts(fact)
        if layouts is None:
            return None
        output, touched = CLEAN, False
        content = frozenset(trace for trace in changed if trace.kind != 'object')
        for layout in layouts:
            entries = []
            for key, value in layout.key[1]:
                self.budget.spend()
                aliases = object_ids(value)
                if identities & aliases:
                    value = (changed if definite and aliases == identities
                             else retag(join(value, content), remove=VALUE_TAGS))
                    touched = True
                elif identities & object_ids(value, members=True):
                    value = retag(join(value, content), remove=VALUE_TAGS)
                    touched = True
                entries.append((key, value))
            output = join(output, self.hash_fact(layout.key[0], entries,
                                                frozen='hash-frozen' in layout.tags, header_mapping=False))
        return output if touched else None

    def native_hash_call(self, name, receiver, arguments, token, state, composition_site=None):
        method = name.rsplit('.', 1)[-1]
        roots = {trace.key[0] for trace in receiver if trace.kind == 'object'}
        if 'hash' not in roots:
            if method == 'store' and has_shape(receiver, 'detached-response-map') and len(arguments) == 2:
                self.mutate(receiver, arguments[1], state)
                return arguments[1]
            if method == 'store' and receiver:
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(token.start, "call", name).line}: '
                    'Ruby Hash store receiver is unresolved; analysis is incomplete')
                return arguments[1] if len(arguments) == 2 else CLEAN
            return None

        def incomplete(reason, *, writing=False):
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", name).line}: '
                f'Ruby Hash {reason}; analysis is incomplete')
            if writing:
                value = arguments[1] if method in {'store', '[]='} and len(arguments) == 2 else join(*arguments)
                self.mutate(receiver, value, state)

        if not all(self.native_guard_available((token,), owner, method) for owner in (
                ('Hash',), ('Object',), ('Kernel',))):
            incomplete('native method dispatch is overridden', writing=True)
            return arguments[1] if method in {'store', '[]='} and len(arguments) == 2 else CLEAN
        layouts = self.hash_layouts(receiver)
        if layouts is None or roots != {'hash'}:
            incomplete('storage identity is unresolved', writing=method in {'store', '[]='})
            return (arguments[1] if method in {'store', '[]='} and len(arguments) == 2
                    else frozenset(trace for trace in self.elements(receiver) if trace.kind != 'hash-layout'))
        if len(layouts) > 16:
            raise AnalysisLimit('Ruby Hash layout alternative limit exceeded; analysis is incomplete')
        if method in HASH_COMPOSITION:
            if composition_site is None:
                incomplete('composition needs a direct call without a conflict block', writing=method != 'merge')
                return CLEAN
            return self.compose_hash(method, receiver, layouts, arguments, composition_site, state, incomplete)
        if any(trace.kind == 'keyword' for argument in arguments for trace in argument):
            incomplete('native arguments require positional binding', writing=True)
            return CLEAN
        if method in {'store', '[]=', '[]', 'fetch', 'dig', 'delete', 'key?', 'has_key?', 'include?', 'member?'}:
            arity = len(arguments)
            valid = (arity == 2 if method in {'store', '[]='}
                     else arity in {1, 2} if method == 'fetch' else arity == 1)
            key = self.hash_key(arguments[0]) if valid else None
            owner = {'symbol': ('Symbol',), 'string': ('String',), 'integer': ('Integer',)}.get(key[0]) if key else None
            if key is None or not self.native_guard_available((token,), owner, 'hash', 'eql?'):
                incomplete('key identity or equality protocol is unresolved', writing=method in {'store', '[]=', 'delete'})
                return arguments[1] if method in {'store', '[]='} and arity == 2 else CLEAN
            if self.captured_process_change(arguments[0], state):
                incomplete('captured key changed during later argument evaluation', writing=method in {'store', '[]='})
                return arguments[1] if method in {'store', '[]='} else CLEAN
            if method in {'store', '[]=', 'delete'}:
                if any('hash-frozen' in layout.tags for layout in layouts):
                    incomplete('write targets a frozen receiver')
                    return CLEAN
                if method != 'delete' and has_shape(arguments[1], 'ruby-hash'):
                    incomplete('nested values require heap analysis', writing=True)
                    return arguments[1]
                result, changed = CLEAN, CLEAN
                for layout in layouts:
                    entries = dict(layout.key[1])
                    if method == 'delete':
                        result = join(result, entries.pop(key, constant('nil', 'code')))
                    else:
                        entries[key] = arguments[1]
                        result = arguments[1]
                    changed = join(changed, self.hash_fact(layout.key[0], tuple(entries.items()), header_mapping=False))
                self.hash_update(receiver, changed, state)
                return result
            if method in {'key?', 'has_key?', 'include?', 'member?'}:
                return shape('hash-metadata', token.start)
            return join(*(dict(layout.key[1]).get(key,
                          arguments[1] if method == 'fetch' and arity == 2 else constant('nil', 'code'))
                          for layout in layouts))
        return self.native_hash_projection(method, receiver, arguments, token, state, layouts, incomplete)

    def compose_hash(self, method, receiver, layouts, arguments, site, state, incomplete):
        """Compose exact, shallow Hash storage in Ruby's argument order."""
        writing = method != 'merge'
        owners = (('Hash',), ('Object',), ('Kernel',))
        if any(owner in self.process_mixin_scopes or (owner, False, method) in self.parser.aliases
               for owner in owners):
            incomplete('composition dispatch needs alias or mixin resolution', writing=writing)
            return CLEAN
        if writing and any('hash-frozen' in layout.tags for layout in layouts):
            incomplete('composition targets a frozen receiver')
            return CLEAN
        def only_hash(value):
            return all(trace.kind in {'object', 'hash-layout'}
                       or 'hash-entry-content' in trace.tags
                       or trace.kind == 'shape' and trace.key[0] == 'ruby-hash'
                       for trace in value)

        if not only_hash(receiver):
            incomplete('composition receiver has non-Hash alternatives', writing=writing)
            return CLEAN
        operands, keywords = [], {}
        for argument in arguments:
            labels = [trace for trace in argument if trace.kind == 'keyword']
            if labels:
                value = argument.difference(labels)
                if len(labels) != 1 or has_shape(value, 'ruby-hash'):
                    incomplete('keyword values require resolved shallow storage', writing=writing)
                    return CLEAN
                keywords['symbol', labels[0].key[0]] = value
            else:
                source = self.hash_layouts(argument)
                if source is None or not only_hash(argument) or keywords:
                    incomplete('composition operand requires native Hash storage', writing=writing)
                    return CLEAN
                operands.append([layout.key[1] for layout in source])
        if keywords:
            if not self.native_guard_available((site,), ('Symbol',), 'hash', 'eql?'):
                incomplete('keyword key protocol is overridden', writing=writing)
                return CLEAN
            operands.append([tuple(keywords.items())])
        if method == 'replace' and len(operands) != 1:
            incomplete('replace requires exactly one Hash', writing=True)
            return CLEAN

        choices = [(layout.key[0], () if method == 'replace' else layout.key[1]) for layout in layouts]
        for alternatives in operands:
            if len(choices) * len(alternatives) > 16:
                raise AnalysisLimit('Ruby Hash composition alternative limit exceeded; analysis is incomplete')
            combined = []
            for identity, previous in choices:
                for incoming in alternatives:
                    self.budget.spend(1 + len(previous) + len(incoming))
                    entries = dict(previous)
                    entries.update(incoming)
                    if len(entries) > 64:
                        raise AnalysisLimit('Ruby Hash entry limit exceeded; analysis is incomplete')
                    combined.append((identity, tuple(entries.items())))
            choices = combined
        result = join(*(self.hash_fact(identity if writing else ('hash', site.start, ()), entries,
                                       header_mapping=False) for identity, entries in choices))
        return self.hash_update(receiver, result, state) if writing else result

    def native_hash_projection(self, method, receiver, arguments, token, state, layouts, incomplete):
        if method in {'keys', 'values'} and not arguments:
            values = []
            for layout in layouts:
                for (kind, key), value in layout.key[1]:
                    if method == 'keys':
                        value = constant(key, 'literal' if kind == 'string' else 'number' if kind == 'integer' else 'symbol')
                        if kind == 'string':
                            value = self.fresh(value, 'string', token.start)
                    values.append(value)
            return self.collection(join(*values), token.start)
        if method in {'size', 'length', 'empty?', 'object_id', '__id__', 'hash', 'frozen?'} and not arguments:
            return shape('hash-metadata', token.start)
        if method in {'itself', 'to_h', 'to_hash'} and not arguments:
            return receiver
        if method in REQUEST_MAP_ITERATORS | {'map', 'collect'} and not arguments:
            return receiver  # The CFG binds and executes the selected block.
        if method == 'freeze' and not arguments:
            changed = join(*(self.hash_fact(layout.key[0], layout.key[1], frozen=True,
                             header_mapping='hash-header-unknown' not in layout.tags) for layout in layouts))
            return self.hash_update(receiver, changed, state)
        if method in {'dup', 'clone'} and not arguments:
            if not all(self.native_guard_available((token,), owner, 'initialize_copy', 'initialize_' + method)
                       for owner in (('Hash',), ('Object',), ('Kernel',))):
                incomplete('copy hook is overridden')
                return CLEAN
            return join(*(self.hash_fact(('hash', token.start, ()), layout.key[1],
                                        frozen=method == 'clone' and 'hash-frozen' in layout.tags,
                                        header_mapping='hash-header-unknown' not in layout.tags)
                          for layout in layouts))
        if method == 'clear' and not arguments:
            if any('hash-frozen' in layout.tags for layout in layouts):
                incomplete('clear targets a frozen receiver')
                return CLEAN
            changed = join(*(self.hash_fact(layout.key[0], (), header_mapping=False) for layout in layouts))
            return self.hash_update(receiver, changed, state)
        if method in {'to_s', 'inspect'} and not arguments:
            content = frozenset(trace for trace in receiver if trace.kind != 'hash-layout')
            return self.fresh(retag(content, remove=VALUE_TAGS), 'string', token.start)
        if method in {'send', 'public_send', '__send__'}:
            return None
        incomplete('method needs a supported native store contract', writing=True)
        return self.fresh(retag(join(receiver, *arguments), remove=VALUE_TAGS), 'unknown', token.start)

    def native_uri_available(self, token, *methods):
        owners = {('Object',), ('Kernel',), ('URI', 'Generic'), ('URI', 'HTTP'), ('URI', 'HTTPS')}
        owners.update(function.owner for function in self.parser.functions.values()
                      if function.owner[:1] == ('URI',))
        uncertain = self.unresolved_guard_methods | self.unresolved_definition_methods
        if (uncertain.intersection(methods) or self.refined_guard_owners.intersection(owners | {None})
                or any(self.native_instance_override(owner, method) for owner in owners for method in methods)):
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", methods[0]).line}: '
                'Ruby URI component or copy dispatch is unresolved; analysis is incomplete')
            return False
        return True

    def uri_component_assignment(self, receiver, field, value, token, state):
        """Replace one field on one URI object, retaining the other copy's strings."""
        roots = frozenset(trace for trace in receiver if trace.kind == 'object')
        members = frozenset(trace for trace in receiver if trace.kind == 'member'
                            and trace.tags & URI_COMPONENT_TAGS)
        identities = object_ids(receiver)
        definite = len(identities) == 1 and bool(roots) and all(
            trace.key[0] == 'uri' and trace.key[1] not in self.repeated_sites
            and not any(offset in self.repeated_sites for offset in trace.key[2])
            and len(trace.key[2]) < 2 for trace in roots)
        parameter = any(identities & object_ids(fact) for fact in self.parameter_values.values())
        supported = self.native_uri_available(token, field + '=', 'set_' + field)
        if not definite or not members or parameter or not supported:
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "assign", field).line}: '
                'Ruby URI component replacement requires one local native object; analysis is incomplete')
            self.mutate(receiver, value, state)
            return
        tag = 'uri-field:' + field
        strings = frozenset(trace for trace in value if trace.kind == 'object')
        native_strings = bool(strings) and all(trace.key[0] in STRING_OBJECT_KINDS for trace in strings)
        if field == 'scheme':
            # URI#scheme= stores a new lowercase string. URI#host= keeps
            # the supplied string itself, so later RHS alias writes matter.
            if not native_strings or not self.native_guard_available((token,), ('String',), 'downcase'):
                self.unresolved_calls.add(
                    f'{self.path}: Ruby URI scheme conversion string identity is unresolved; analysis is incomplete')
            replacement = frozenset({Trace('member', ('uri-scheme', token.start, ()), tags=frozenset({tag}))})
        else:
            if value and not native_strings:
                self.unresolved_calls.add(
                    f'{self.path}: Ruby URI host replacement string identity is unresolved; analysis is incomplete')
            replacement = frozenset(replace(trace, kind='member',
                tags=(trace.tags - URI_COMPONENT_TAGS) | frozenset({tag})) for trace in strings)
            if not value:
                # An exploratory helper entry has empty formal facts. Keep
                # the unresolved field until a concrete call supplies an
                # identity, or until consuming the URI requires that proof.
                replacement = shape('unresolved-uri-field', field)
        self.mutate(receiver, value, state)
        for binding, fact in tuple(state.items()):
            if object_ids(fact) == identities:
                state[binding] = join(frozenset(trace for trace in fact if not (
                    trace.kind == 'member' and tag in trace.tags or
                    trace.kind == 'shape' and trace.key == ('unresolved-uri-field', field))), replacement)

    def native_instance_override(self, owner, method):
        """Do not borrow a builtin instance contract through an override/alias."""
        names, pending = {method}, [method]
        while pending:
            self.budget.spend()
            for alias in self.parser.aliases.get((owner, False, pending.pop()), ()):
                if alias not in names:
                    names.add(alias)
                    pending.append(alias)
        return any(function.owner == owner and not function.singleton and function.name in names
                   for function in self.parser.functions.values())

    def native_guard_available(self, tokens, owner, *methods):
        uncertain = self.unresolved_guard_methods | self.unresolved_definition_methods
        if (uncertain.intersection(methods) or owner in self.refined_guard_owners
                or None in self.refined_guard_owners):
            self.unresolved_calls.add(
                f'{self.path}:{self.step(tokens[0].start, "guard", methods[0]).line}: '
                'Ruby sanitizer guard dispatch is unresolved; analysis is incomplete')
            return False
        return not any(self.native_instance_override(owner, method) for method in methods)

    def native_stream_available(self, receiver, method, token):
        """Require the original IO dispatch, including aliases and refinements."""
        owners = {('IO',), ('Object',), ('Kernel',)}
        methods = (method,)
        if method in {'map', 'collect'}:
            owners.add(('Enumerable',))
            methods += ('each',)
        valid = (all(trace.kind == 'object' and trace.key[0] == 'native-stdin'
                     or trace.kind == 'shape' and trace.key[0] == 'native-stdin'
                     for trace in receiver)
                 and not owners.intersection(self.process_mixin_scopes)
                 and not self.candidates('::STDIN.' + method, None)
                 and all(self.native_guard_available((token,), owner, *methods) for owner in owners))
        if not valid:
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", method).line}: '
                'Ruby standard-input receiver or native IO dispatch is unresolved; analysis is incomplete')
        return valid

    def native_stream_call(self, name, receiver, arguments, token, state):
        """Introduce stdin bytes at reads, never at stream/metadata creation."""
        method = name.rsplit('.', 1)[-1]
        if method in {'send', 'public_send', '__send__'} and arguments:
            if self.dispatch_target(arguments[0]) is not None or tainted(arguments[0]):
                return None

        def incomplete(reason):
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", name).line}: '
                f'Ruby standard-input {reason}; analysis is incomplete')
            return self.fresh(join(receiver, *arguments), 'unknown', token.start)

        if not has_shape(receiver, 'native-stdin'):
            return incomplete('ARGF or deferred enumerator needs a selected consumption contract')
        if not self.native_stream_available(receiver, method, token):
            return incomplete('operation needs native IO identity')
        if any(trace.kind == 'keyword' for value in arguments for trace in value):
            return incomplete('reader keywords require an explicit IO signature')
        if not arguments and method in {
                'closed?', 'eof?', 'eof', 'pos', 'tell', 'lineno', 'fileno', 'to_i',
                'tty?', 'isatty', 'binmode?', 'autoclose?', 'sync', 'object_id', '__id__',
                'class', 'frozen?', 'to_s', 'inspect', 'external_encoding', 'internal_encoding'}:
            return self.fresh(CLEAN, 'input-metadata', token.start)
        if method in {'respond_to?', 'is_a?', 'kind_of?', 'instance_of?', 'equal?'} and len(arguments) == 1:
            return self.fresh(CLEAN, 'input-metadata', token.start)
        if not arguments and method in {'itself', 'to_io', 'binmode'}:
            return receiver
        if not arguments and method in NATIVE_STREAM_ITERATORS | {'map', 'collect'}:
            # A block is bound by the CFG. Without one, IO returns an
            # Enumerator, not a String or another readable IO object.
            return self.fresh(shape('native-stdin-enumerator', token.start),
                              'native-stdin-enumerator', token.start)
        if not arguments and method in {'gets', 'readline', 'getc', 'readchar', 'getbyte', 'readbyte'}:
            value = self.source(token.start, name + ' standard-input content')
            if method in {'gets', 'readline'}:
                # Ruby's last-read line belongs to the current method frame.
                # Keep its alias here; selected helpers have their own state.
                state['$_'] = value
            return value
        if not arguments and method in {'readlines', 'to_a'}:
            return self.collection(self.source(token.start, name + ' standard-input lines'), token.start)
        sized = method in {'read', 'readpartial', 'sysread', 'read_nonblock'}
        arity = len(arguments) <= 2 if method == 'read' else 1 <= len(arguments) <= 2
        if sized and arity:
            size = arguments[0] if arguments else constant('nil', 'code')
            full = method == 'read' and size == constant('nil', 'code')
            integers = [trace.key[1] for trace in size if trace.kind == 'constant'
                        and trace.key[0] == 'number' and re.fullmatch(r'[0-9]+', trace.key[1])]
            if not full and (len(size) != 1 or len(integers) != 1):
                return incomplete('read size requires an exact nonnegative integer or read(nil)')
            empty = not full and int(integers[0]) == 0
            value = (self.fresh(constant(''), 'string', token.start) if empty
                     else self.source(token.start, name + ' standard-input content'))
            if len(arguments) == 2:
                buffer = arguments[1]
                roots = {trace.key[0] for trace in buffer if trace.kind == 'object'}
                if (not roots or not roots <= STRING_OBJECT_KINDS
                        or any('native-frozen-string' in trace.tags for trace in buffer)):
                    return incomplete('output buffer requires a mutable native String')
                return self.mutate(buffer, value, state, overwrite=True)
            return value
        return incomplete(f'operation {method} needs a supported IO contract')

    def native_input_call(self, name, receiver, arguments, token, state):
        """Read contents only from a proved Ruby process input receiver.

        ARGV and ENV are handles until a native operation reads their values.
        This keeps size, identity and membership metadata separate from input
        bytes, while aliases and selected helper summaries retain the handle.
        Writes and unknown protocols cannot certify the resulting store clean.
        """
        kinds = {trace.key[0] for trace in receiver if trace.kind == 'shape'} & NATIVE_INPUT_SHAPES
        if not kinds:
            return None
        if kinds & NATIVE_STREAM_SHAPES:
            return self.native_stream_call(name, receiver, arguments, token, state)
        method = name.rsplit('.', 1)[-1]
        arrays = kinds <= {'native-argv', 'native-argv-copy'}
        environment = kinds == {'native-environment'}
        valid = not any(trace.kind == 'keyword' for argument in arguments for trace in argument)
        count = len(arguments)
        if arrays and self.native_instance_override(('Array',), method):
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", name).line}: '
                'Ruby input array method is overridden; analysis is incomplete')
            valid = False
        selected_owner = ('ARGV',) if 'native-argv' in kinds else ('ENV',)
        if ((arrays or environment) and 'native-argv-copy' not in kinds
                and self.candidates('::' + selected_owner[0] + '.' + method, None)):
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", name).line}: '
                'Ruby process input override arguments could not bind; analysis is incomplete')
            valid = False
        selectors = arguments[:1] if method in {'[]', 'slice', 'at', 'fetch'} else arguments
        if method in {'[]', 'slice', 'at', 'fetch', 'values_at', 'fetch_values', 'first', 'last', 'shift', 'pop'}:
            expected = {'number'} if arrays else {'literal', 'header-string'}
            if any(trace.kind == 'constant' and trace.key[0] not in expected
                   for selector in selectors for trace in selector):
                valid = False

        def contents():
            return (self.elements(receiver) if kinds == {'native-argv-copy'}
                    else self.source(token.start, name + ' process input'))

        def values(empty=False):
            value = self.collection(CLEAN if empty else contents(), token.start)
            return join(value, shape('native-argv-copy', token.start))

        if valid and (arrays or environment):
            if not arguments and method in {'size', 'length', 'empty?', 'object_id', '__id__',
                                            'class', 'frozen?'}:
                return self.fresh(CLEAN, 'input-metadata', token.start)
            if method in {'respond_to?', 'is_a?', 'kind_of?', 'instance_of?', 'equal?'} and count == 1:
                return self.fresh(CLEAN, 'input-metadata', token.start)
            if method in {'itself', 'freeze'} and not arguments:
                return receiver
            if method in {'send', 'public_send', '__send__'} and arguments:
                if self.dispatch_target(arguments[0]) is not None or tainted(arguments[0]):
                    return None
            if arrays:
                if method in {'each', 'map', 'collect', 'to_a', 'to_ary'} and not arguments:
                    return receiver
                if method == 'dup' and not arguments:
                    return values()
                if method == 'clone' and not arguments:
                    return self.fresh(receiver, 'input-array-copy', token.start, shallow=True)
                if method in {'join', 'inspect', 'to_s'} and count <= (1 if method == 'join' else 0):
                    return self.fresh(join(contents(), *arguments), 'string', token.start)
                if method == 'count' and not arguments:
                    return self.fresh(CLEAN, 'input-metadata', token.start)
                if method == 'values_at':
                    return values(empty=not arguments)
                if ((method in {'[]', 'slice', 'fetch'} and 1 <= count <= 2)
                        or (method == 'at' and count == 1)
                        or (method in {'first', 'last', 'shift', 'pop'} and count <= 1)):
                    sequence = (method in {'[]', 'slice'} and count == 2
                                or method in {'first', 'last', 'shift', 'pop'} and count == 1)
                    if sequence and arguments[-1] == constant('0', 'number'):
                        return values(empty=True)
                    return values() if sequence else contents()
            if environment:
                if method == 'to_s' and not arguments:
                    return self.fresh(constant('ENV'), 'string', token.start)
                if method in {'key?', 'has_key?', 'include?', 'member?', 'value?', 'has_value?'} and count == 1:
                    return self.fresh(CLEAN, 'input-metadata', token.start)
                if method in REQUEST_MAP_ITERATORS | {'map', 'collect'} and not arguments:
                    return receiver
                if method == '[]' and count == 1 or method == 'fetch' and 1 <= count <= 2:
                    return contents()
                if method in {'values', 'keys'} and not arguments:
                    return values()
                if method == 'values_at':
                    return values(empty=not arguments)
                if method == 'inspect' and not arguments:
                    return contents()
        self.unresolved_calls.add(
            f'{self.path}:{self.step(token.start, "call", name).line}: '
            f'Ruby process input operation {method} needs a supported value/mutation contract; analysis is incomplete')
        return self.fresh(join(receiver, *arguments), 'unknown', token.start)

    def request_call(self, name, receiver, arguments, token, state):
        """Expose request content only through a selected framework receiver.

        The body is an IO-like object, not the bytes it contains. Rack's
        read/gets/each contracts introduce source facts at consumption; read's
        output buffer uses the same alias mutation model as ordinary strings.
        Local selected methods have already been resolved by call().
        """
        method = name.rsplit('.', 1)[-1]
        accessor = name.removeprefix('self.')
        if not arguments and accessor in REQUEST_BINDINGS and name in {accessor, 'self.' + accessor}:
            return shape(REQUEST_BINDINGS[accessor], token.start)
        if name in {'Rack::Request.new', 'ActionDispatch::Request.new'} and len(arguments) == 1:
            return shape('request', token.start)
        environment_lookup = (has_shape(receiver, 'environment') and method in {'[]', 'fetch', 'dig'}
                              or has_shape(receiver, 'request') and method in {'get_header', 'fetch_header'})
        if environment_lookup and arguments:
            key = frozenset(trace for trace in arguments[0]
                            if not (trace.kind == 'constant' and trace.key[0] == 'header-string'))
            selected_key = self.dispatch_target(key)
            if (selected_key == 'rack.input'
                    and not any(trace.kind == 'constant' and trace.key[0] == 'symbol' for trace in key)):
                return self.fresh(shape('request-body', token.start), 'request-body', token.start)
            if selected_key is None:
                # A computed environment key may select rack.input. Preserve
                # that uncertainty so a later IO output-buffer write cannot
                # silently disappear into the ordinary string-call fallback.
                return join(self.source(token.start, name), shape('request-environment-value', token.start))
        if has_shape(receiver, 'request'):
            if not arguments and method in REQUEST_COLLECTION_METHODS:
                return shape('request-params', token.start)
            if not arguments and method in {'headers', 'env'}:
                return shape('request-headers' if method == 'headers' else 'environment', token.start)
            if not arguments and method in {'body', 'body_stream'}:
                return self.fresh(shape('request-body', token.start), 'request-body', token.start)
            if ((not arguments and method in REQUEST_VALUE_METHODS)
                    or (method in {'get_header', 'fetch_header'} and len(arguments) == 1)):
                return self.source(token.start, name)
        if any(has_shape(receiver, kind) for kind in REQUEST_MAP_SHAPES):
            if method in {'values', 'keys'} and not arguments:
                return self.collection(self.source(token.start, name), token.start)
            if method in {'values_at', 'fetch_values'}:
                value = self.source(token.start, name) if arguments else CLEAN
                return self.collection(value, token.start)
            if method == 'delete' and len(arguments) == 1:
                # Hash#delete returns the removed value, not the map. Request
                # maps remain aggregate sources; no per-key overwrite proof is
                # inferred from a deletion or from an unrelated stored value.
                return self.source(token.start, name)
            if method in REQUEST_MAP_ITERATORS and not arguments:
                return receiver
        if has_shape(receiver, 'request-environment-value') and method in {
                'read', 'gets', 'each', 'readpartial', 'sysread', 'readlines'}:
            self.unresolved_calls.add(
                f'{self.path}:{self.step(token.start, "call", name).line}: '
                'Ruby request environment IO receiver needs a resolved rack.input key; analysis is incomplete')
            return self.fresh(join(receiver, *arguments), 'unknown', token.start)
        if not has_shape(receiver, 'request-body'):
            return None
        if method in {'read', 'gets'}:
            valid = ((method == 'read' and len(arguments) <= 2)
                     or (method == 'gets' and not arguments))
            valid = valid and not any(trace.kind == 'keyword' for argument in arguments for trace in argument)
            if valid:
                empty = bool(method == 'read' and arguments
                             and arguments[0] == constant('0', 'number'))
                value = (self.fresh(constant(''), 'string', token.start) if empty
                         else self.source(token.start, name))
                if len(arguments) == 2:
                    buffer = arguments[1]
                    kinds = {trace.key[0] for trace in buffer if trace.kind == 'object'}
                    if kinds and kinds <= STRING_OBJECT_KINDS:
                        return self.mutate(buffer, value, state, overwrite=True)
                    # Unknown output-buffer identity can affect the caller's
                    # later reads; returning tainted bytes alone is insufficient.
                    self.unresolved_calls.add(
                        f'{self.path}:{self.step(token.start, "call", name).line}: '
                        'Ruby request body output buffer is unresolved; analysis is incomplete')
                return value
        elif method in {'rewind', 'close', 'closed?', 'eof?', 'eof', 'pos', 'tell', 'size',
                        'to_s', 'inspect', 'object_id', 'class', 'respond_to?'}:
            # These return stream state/identity, not request bytes.
            return self.fresh(CLEAN, 'body-metadata', token.start)
        elif method in {'freeze', 'itself', 'dup', 'clone'}:
            return None
        elif method in {'send', 'public_send', '__send__'} and arguments:
            if self.dispatch_target(arguments[0]) is not None or tainted(arguments[0]):
                # Bound dispatch is re-entered through call(); a request-selected
                # method is handled by the existing terminal execution policy.
                return None
        elif method == 'each' and not arguments:
            # The bound block introduces each yielded string in block-bind.
            # Without a block the result remains a stream/enumerator object.
            return receiver
        self.unresolved_calls.add(
            f'{self.path}:{self.step(token.start, "call", name).line}: '
            f'Ruby request body operation {method} needs a supported IO contract; analysis is incomplete')
        return self.fresh(join(receiver, *arguments), 'unknown', token.start)

    def pathname_call(self, method, receiver, arguments, token):
        """Resolve filesystem operands only on a constructed Pathname value.

        Pathname's wrapper methods operate on the receiver, unlike File's
        class methods. In particular read's length, write's data, chmod's mode
        and chown's owner/group must never be mistaken for filesystem paths.
        The construction shape alone is insufficient after a conversion or
        an unknown call: the returned object's type must still be Pathname.
        """
        kinds = {trace.key[0] for trace in receiver if trace.kind == 'object'}
        if self.policy != 'path' or not has_shape(receiver, 'pathname') or kinds != {'pathname'}:
            return None
        positional = [argument for argument in arguments
                      if not any(trace.kind == 'keyword' for trace in argument)]
        if method in PATHNAME_FILESYSTEM_METHODS:
            self.record(token.start, receiver, 'Pathname.' + method)
            if method in {'rename', 'make_link', 'make_symlink'} and positional:
                self.record(token.start, positional[0], 'Pathname.' + method)
            # File contents and syscall results are not Pathname objects.
            # Preserve data provenance without letting a later .size/.read
            # inherit the original receiver's filesystem API identity.
            value = join(receiver, *arguments)
            value = frozenset(trace for trace in value
                              if not (trace.kind == 'shape' and trace.key[0] in {'pathname', 'canonical-path'}))
            return self.fresh(retag(value, remove=VALUE_TAGS), 'unknown', token.start)
        if method in {'parent', 'dirname', 'sub', 'sub_ext', 'relative_path_from'}:
            # A different path cannot borrow a guard on the original value.
            value = retag(join(receiver, *arguments), remove=VALUE_TAGS)
            value = frozenset(trace for trace in value
                              if not (trace.kind == 'shape' and trace.key[0] == 'canonical-path'))
            return self.fresh(value, 'pathname', token.start)
        return None

    def call(self, name, receiver, arguments, token, state, *, composition_site=None):
        self.budget.spend()
        process_arguments = arguments.snapshots if isinstance(arguments, RubyCallArguments) else arguments
        if '.' not in name and self.function.singleton and self.function.owner in NATIVE_INPUT_CONSTANTS:
            receiver = state.get('self', receiver)
        original_name = name
        name = self.constant_call(name)
        unresolved_definition = original_name.rsplit('.', 1)[-1] in self.unresolved_definition_methods
        if name is None or unresolved_definition:
            value = join(receiver, *arguments)
            if tainted(value) or unresolved_definition:
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(token.start, "call", original_name).line}: '
                    'Ruby constant receiver binding is unresolved; analysis is incomplete')
            self.pending_raises = join(self.pending_raises, self.exception_value(value, '*'))
            return self.fresh(retag(value, remove=VALUE_TAGS), 'unknown', token.start)
        constant_receiver = ('.' in original_name and re.fullmatch(
            r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', original_name.rsplit('.', 1)[0]))
        candidates = self.candidates('::' + name if constant_receiver else name, len(arguments))
        if not constant_receiver:
            # A local alias still calls singleton methods on the original
            # process input object. A duplicated Array does not inherit them.
            for owner, kind in NATIVE_INPUT_CONSTANTS.items():
                if has_shape(receiver, kind):
                    candidates.extend(self.candidates('::' + owner[0] + '.' + name.rsplit('.', 1)[-1],
                                                      len(arguments)))
        models = {trace.key[1] for trace in receiver
                  if trace.kind == 'shape' and trace.key[0] == 'active-record-model'}
        framework_models = set()
        if models:
            candidates = []
            for owner in models:
                for ancestor in self.model_ancestors(owner):
                    choices = self.candidates('::' + '::'.join(ancestor) + '.' + name.rsplit('.', 1)[-1], len(arguments))
                    if choices:
                        candidates.extend(choices)
                        break
                else:
                    framework_models.add(owner)
        instances = {trace.key[0] for trace in receiver if trace.kind == 'instance'}
        if instances:
            method = name.rsplit('.', 1)[-1]
            candidates = [function for function in self.parser.functions.values()
                          if not function.scope and not function.singleton and function.name == method
                          and function.owner in instances]
        if candidates:
            returned = CLEAN
            matched = False
            normal = False
            for function in candidates:
                values = self.bind_arguments(function, arguments, state)
                if values is None:
                    continue
                matched = True
                if function.conditional:
                    self.unresolved_calls.add(
                        f'{self.path}:{self.step(token.start, "call", original_name).line}: '
                        'Ruby constant/method definition is conditional; analysis is incomplete')
                    returned = join(returned, retag(join(receiver, *arguments), remove=VALUE_TAGS))
                call = self.step(token.start, 'call', name + '()')
                bound = tuple(advance(value, call) for value in values)
                context = self.context(function, bound)
                if (any(self.hash_layouts(value) is not None for value in values)
                        and context not in self.ready_hash_contexts):
                    raise PendingHashSummary(context)
                summary = self.summaries[context]
                normal = normal or summary.normal or function.conditional
                result = self.returned_objects(summary.returned, (*arguments, receiver), token.start)
                returned = join(returned, advance(result, call))
                self.pending_raises = join(self.pending_raises, advance(summary.raised, call))
                for site, fact in summary.effects.items():
                    self.effects[site] = join(self.effects.get(site, CLEAN), fact)
                for index, fact in summary.mutations.items():
                    if index < len(values):
                        components = {trace.key for trace in values[index] if trace.kind == 'member'
                                      and trace.tags & URI_COMPONENT_TAGS}
                        target = fact if any(trace.kind == 'object' and trace.key in components
                                             for trace in fact) else values[index]
                        self.mutate(target, fact, state)
                hash_changes = dict(summary.hash_mutations)
                if self.exceptional_evaluation:
                    for index, fact in summary.hash_raised_mutations.items():
                        hash_changes[index] = join(hash_changes.get(index, CLEAN), fact)
                for index, fact in hash_changes.items():
                    if index < len(values):
                        storage = self.returned_objects(fact, (*arguments, receiver), token.start)
                        self.hash_update(values[index], advance(storage, call), state)
            if matched:
                if framework_models:
                    framework_receiver = frozenset(trace for trace in receiver
                        if trace.kind == 'shape' and trace.key[0] == 'active-record-model'
                        and trace.key[1] in framework_models)
                    framework_result = self.active_record_call(name, framework_receiver, arguments, token, state)
                    if framework_result is None:
                        framework_result = self.fresh(
                            retag(self.without_sql_api(join(framework_receiver, *arguments)), remove=VALUE_TAGS),
                            'unknown', token.start)
                    returned = join(returned, framework_result)
                if (not normal and not framework_models and (
                        self.assignment_evaluation or any(
                            binding.startswith('@assignment-target:') for binding in state))):
                    # The CFG visits exceptional evaluation separately. Do
                    # not run a later operand or commit a store after a
                    # selected receiver/index/RHS helper only raises.
                    raise RubyAssignmentNoReturn()
                return returned
            if any(tainted(argument) for argument in arguments):
                raise ValueError('Ruby selected helper arguments could not bind; analysis is incomplete')
        method = name.rsplit('.', 1)[-1]
        resolved_arguments = []
        for argument in arguments:
            input_kinds = {trace.key[0] for trace in argument if trace.kind == 'shape'} & NATIVE_INPUT_SHAPES
            if input_kinds and name == 'File.join' and input_kinds <= {'native-argv', 'native-argv-copy'}:
                argument = (self.elements(argument) if input_kinds == {'native-argv-copy'}
                            else self.source(token.start, 'File.join process argument array'))
            elif input_kinds:
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(token.start, "call", name).line}: '
                    'Ruby process input handle passed to an unresolved reader; analysis is incomplete')
            resolved_arguments.append(argument)
        arguments = RubyCallArguments(resolved_arguments, process_arguments)
        value = join(receiver, *arguments)
        self.pending_raises = join(self.pending_raises, self.exception_value(value, '*'))
        # Native process grammar keeps its initial ordered snapshots, while
        # paired final references prove later mutations even if no public
        # alias survives. Ordinary calls and helpers use the live operands.
        process_result = self.process_call(name, process_arguments, token, state, arguments)
        if process_result is not None:
            return process_result
        if name == 'Hash.new' and not arguments and ('Hash',) not in self.constant_definitions:
            return self.hash_fact(('hash', token.start, ()), ())
        if method == 'new':
            owner = tuple(name.rsplit('.', 1)[0].split('::'))
            if any(function.scope and function.owner == owner for function in self.parser.functions.values()):
                instance = frozenset({Trace('instance', (owner, token.start))})
                initializers = [function for function in self.parser.functions.values()
                                if function.owner == owner and function.name == 'initialize' and not function.singleton]
                if initializers:
                    self.call(name + '.initialize', instance, arguments, token, state)
                elif any(tainted(argument) for argument in arguments):
                    raise ValueError('Ruby constructor arguments need visible initialization analysis; analysis is incomplete')
                return instance
        sql_result = self.active_record_call(name, receiver, arguments, token, state)
        if sql_result is not None:
            return sql_result
        input_result = self.native_input_call(name, receiver, arguments, token, state)
        if input_result is not None:
            return input_result
        request_result = self.request_call(name, receiver, arguments, token, state)
        if request_result is not None:
            return request_result
        if self.policy in {'header', 'redirect'}:
            if name in {'self.response', 'response'} and not arguments:
                return shape('response', token.start)
            if name in {'self.headers', 'headers'} and not arguments:
                return shape('response-headers', token.start)
            if has_shape(receiver, 'response') and method == 'headers' and not arguments:
                return shape('response-headers', token.start)
            if has_shape(receiver, 'response-headers') and method in {'dup', 'clone', 'merge'}:
                detached = frozenset(trace for trace in join(receiver, *arguments)
                                     if not (trace.kind == 'shape' and trace.key[0] == 'response-headers'))
                return self.fresh(join(detached, shape('detached-response-map', token.start)),
                                  'array', token.start, shallow=True)
            response_map = has_shape(receiver, 'response-headers') or has_shape(receiver, 'response')
            if response_map and method in {'store', '[]=', 'set', 'set_header', 'add_header'}:
                if len(arguments) >= 2:
                    self.response_field(arguments[0], arguments[1], token, name)
                return arguments[1] if len(arguments) >= 2 else CLEAN
            if response_map and method in {'merge!', 'update'}:
                mapping = self.response_mapping(arguments)
                if mapping is None:
                    self.unresolved_calls.add(
                        f'{self.path}:{self.step(token.start, "sink", name).line}: '
                        'Ruby response header update requires a resolved single hash; '
                        'mutated or computed keys need mapping analysis; analysis is incomplete')
                else:
                    values = frozenset(trace for trace in mapping if (
                        'header-entry-location' in trace.tags if self.policy == 'redirect'
                        else not trace.tags & {'header-entry-key', 'header-entry-location'}))
                    self.record(token.start, values, name)
                return receiver
        if self.policy == 'header':
            sanitized = self.header_string_call(name, receiver, arguments, token)
            if sanitized is not None:
                return sanitized
            if name in {'send_data', 'send_file', 'self.send_data', 'self.send_file'}:
                for argument in arguments:
                    if any(trace.kind == 'keyword' and trace.key == ('filename',) for trace in argument):
                        self.record(token.start, argument, name)
        hash_result = self.native_hash_call(name, receiver, arguments, token, state, composition_site)
        if hash_result is not None:
            return hash_result
        pathname_result = self.pathname_call(method, receiver, arguments, token)
        if pathname_result is not None:
            return pathname_result
        kinds = {trace.key[0] for trace in receiver if trace.kind == 'object'}
        if kinds and kinds <= STRING_OBJECT_KINDS and method == 'freeze' and not arguments:
            owners = {('String',), ('Object',), ('Kernel',)}
            if (owners.intersection(self.process_mixin_scopes)
                    or not all(self.native_guard_available((token,), owner, method) for owner in owners)):
                self.unresolved_calls.add(
                    f'{self.path}: Ruby String freezing needs native dispatch; analysis is incomplete')
                return self.fresh(retag(receiver, remove=VALUE_TAGS), 'unknown', token.start)
            frozen = retag(receiver, add=frozenset({'native-frozen-string'}))
            identities = object_ids(receiver)
            for binding, fact in tuple(state.items()):
                if identities & object_ids(fact):
                    state[binding] = retag(fact, add=frozenset({'native-frozen-string'}))
                elif identities & object_ids(fact, members=True):
                    mapped = self.hash_member_mutation(fact, identities, frozen, len(identities) == 1)
                    state[binding] = mapped if mapped is not None else retag(
                        fact, add=frozenset({'native-frozen-string'}))
            for index, fact in self.parameter_values.items():
                if identities & (object_ids(fact) | object_ids(fact, members=True)):
                    self.mutations[index] = join(self.mutations.get(index, CLEAN), frozen)
            return frozen
        if kinds and kinds <= STRING_OBJECT_KINDS and method == 'to_i' and len(arguments) <= 1:
            return self.fresh(retag(value, add=frozenset({'sql-integer-value'}),
                                    remove=VALUE_TAGS | frozenset({'sql-raw-fragment'})),
                              'integer', token.start)
        if (kinds and (kinds <= STRING_OBJECT_KINDS
                      or kinds <= {'sql-query'} and has_shape(receiver, 'arel-sql-literal'))) and method in {
                'upcase', 'downcase', 'capitalize', 'swapcase', 'reverse', 'strip', 'lstrip', 'rstrip',
                'chop', 'chomp', 'delete', 'delete_prefix', 'delete_suffix', 'sub', 'gsub', 'tr', 'tr_s',
                'squeeze', 'scrub', 'encode', 'unicode_normalize', 'b', 'center', 'ljust', 'rjust',
                'dump', 'undump', 'succ', 'next', 'inspect', 'byteslice', 'slice', 'chr', '[]'}:
            return self.fresh(retag(self.invalidate_sql_binding(self.without_sql_api(value)),
                                    remove=VALUE_TAGS | frozenset({'sql-raw-fragment'})), 'string', token.start)
        if receiver and (method.endswith('!') or method in {'push', 'append', 'prepend', 'concat', 'replace', 'clear', 'unshift', 'insert', 'update', 'delete', 'delete_at', 'delete_if'}):
            if (kinds and kinds <= STRING_OBJECT_KINDS
                    and not self.native_guard_available((token,), ('String',), method)):
                self.unresolved_calls.add(
                    f'{self.path}: Ruby native string mutation is overridden; analysis is incomplete')
            replacement = constant('', 'literal') if method == 'clear' else join(*arguments)
            binding = name.rsplit('.', 1)[0] if '.' in name else ''
            binding = binding if re.fullmatch(r'(?:@@?|\$)?[A-Za-z_]\w*', binding) else None
            return self.mutate(receiver, replacement, state, binding,
                               overwrite=method in {'replace', 'clear'})
        if receiver and method in {'dup', 'clone'}:
            if kinds == {'uri'}:
                self.native_uri_available(token, method, 'initialize_copy', 'initialize_' + method)
                if not any(trace.kind == 'member' and trace.tags & URI_COMPONENT_TAGS for trace in receiver):
                    self.unresolved_calls.add(
                        f'{self.path}: Ruby URI shallow-copy storage is unresolved; analysis is incomplete')
            elif (kinds and kinds <= STRING_OBJECT_KINDS and not all(self.native_guard_available(
                    (token,), owner, method, 'initialize_copy', 'initialize_' + method)
                    for owner in (('String',), ('Object',), ('Kernel',)))):
                self.unresolved_calls.add(
                    f'{self.path}: Ruby native string copy is overridden; analysis is incomplete')
            kind = next(iter(kinds)) if len(kinds) == 1 else 'copy'
            return self.fresh(receiver, 'string' if kind == 'request' else kind, token.start, shallow=True)
        if method in {'[]', 'fetch', 'first', 'last', 'at'} and any(
                trace.kind == 'object' and trace.key[0] == 'array' for trace in receiver):
            return self.elements(receiver)
        if method in {'send', 'public_send', '__send__'} and arguments:
            selector, forwarded = arguments[0], arguments[1:]
            if tainted(selector) or has_shape(selector, 'unresolved-uri-field'):
                return self.execution_sink(token.start, selector, DISPATCH_RULE,
                                           name + ' request-selected method', state)
            target = self.dispatch_target(selector)
            if target is not None:
                dispatched = name.rsplit('.', 1)[0] + '.' + target if '.' in name else target
                return self.call(dispatched, receiver, forwarded, token, state)
            if (tainted(join(receiver, *forwarded))
                    or has_shape(join(receiver, *forwarded), 'unresolved-uri-field')):
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(token.start, "call", name).line}: '
                    'Ruby dispatch target is unresolved for request-derived arguments; analysis is incomplete')
        if method in {'eval', 'instance_eval', 'class_eval', 'module_eval'} and arguments and (
                tainted(arguments[0]) or has_shape(arguments[0], 'unresolved-uri-field')):
            return self.execution_sink(token.start, arguments[0], EVAL_RULE,
                                       name + ' request-derived code', state)
        if method == 'define_method' and arguments and (
                tainted(arguments[0]) or has_shape(arguments[0], 'unresolved-uri-field')):
            return self.execution_sink(token.start, arguments[0], DISPATCH_RULE,
                                       name + ' request-selected definition', state)
        if method in {'fetch', 'dig', '[]'} and any(has_shape(receiver, kind) for kind in REQUEST_MAP_SHAPES):
            return self.source(token.start, name)
        if name in {'URI.parse', 'URI.join', 'Addressable::URI.parse', 'Addressable::URI.join', 'URI'}:
            result = self.fresh(join(retag(value, add=frozenset({'parsed-uri'})), shape('uri', token.start)),
                                'uri', token.start)
            if name == 'URI.parse' and self.native_uri_available(token, 'initialize', 'set_host', 'set_scheme'):
                result = join(result, frozenset(Trace('member', ('uri-' + field, token.start, ()),
                    tags=frozenset({'uri-field:' + field}) | (
                        frozenset({'uri-frozen-component'}) if field == 'scheme' else frozenset()))
                    for field in URI_COMPONENT_FIELDS))
            return result
        if name in {'File.expand_path', 'File.realpath', 'File.realdirpath'}:
            return self.fresh(join(retag(value, add=frozenset({'canonical-path'})), shape('canonical-path', token.start)),
                              'string', token.start)
        if name == 'Pathname.new':
            return self.fresh(join(value, shape('pathname', token.start)), 'pathname', token.start)
        if method in {'expand_path', 'realpath', 'realdirpath', 'cleanpath'} and has_shape(receiver, 'pathname'):
            return self.fresh(join(retag(value, add=frozenset({'canonical-path'})), shape('canonical-path', token.start)),
                              'pathname', token.start)
        if self.policy == 'path' and (name == 'File.basename' or (method == 'basename' and has_shape(receiver, 'pathname'))):
            return self.fresh(retag(value, add=frozenset({'basename-path'}), remove=VALUE_TAGS - frozenset({'basename-path'})),
                              'pathname' if has_shape(receiver, 'pathname') else 'string', token.start)
        if self.policy == 'path' and (name == 'File.join' or method == 'join' and has_shape(receiver, 'pathname')):
            # A final basename is a leaf only while no later path component
            # is appended. In particular basename('..') is still a directory.
            result = CLEAN
            for index, argument in enumerate(arguments):
                keep = frozenset({'basename-path', 'not-dot-name'}) if index == len(arguments) - 1 else frozenset()
                result = join(result, retag(argument, remove=VALUE_TAGS - keep))
            return self.fresh(join(retag(receiver, remove=VALUE_TAGS), result),
                              'pathname' if has_shape(receiver, 'pathname') else 'string', token.start)
        positional = [argument for argument in arguments
                      if not any(trace.kind == 'keyword' for trace in argument)]
        if self.policy == 'redirect':
            if name in {'url_from', 'self.url_from'} and positional:
                return self.fresh(retag(positional[0], add=frozenset({'safe-redirect'})), 'string', token.start)
            if name in {'redirect_to', 'redirect', 'self.redirect_to', 'self.redirect'}:
                allow_other_host_false = any(
                    any(trace.kind == 'keyword' and trace.key == ('allow_other_host',) for trace in argument)
                    and any(trace.kind == 'constant' and trace.key == ('code', 'false') for trace in argument)
                    and not tainted(argument)
                    for argument in arguments
                )
                if not allow_other_host_false:
                    if positional:
                        self.record(token.start, positional[0], name)
                    for argument in arguments:
                        if any(trace.kind == 'keyword' and trace.key[0] in {'location', 'url'} for trace in argument):
                            self.record(token.start, argument, name)
            elif name in {'head', 'self.head'}:
                for argument in arguments:
                    if any(trace.kind == 'keyword' and trace.key == ('location',) for trace in argument):
                        self.record(token.start, argument, name)
        elif self.policy == 'url':
            is_sink = (name in {'URI.open', 'OpenURI.open', 'open'}
                       or re.fullmatch(r'Net::HTTP\.(?:get|get_response|post|post_form|start|new)', name)
                       or re.fullmatch(r'(?:Faraday|HTTParty|RestClient|Excon|HTTP|Typhoeus|Curl)\.(?:get|post|put|patch|delete|head|request)', name)
                       or method in {'get', 'request'})
            # HTTP.rb request takes (verb, uri, **options); its convenience
            # verbs and the other supported clients put the URL first.
            target = 1 if name == 'HTTP.request' else 0
            if is_sink and target < len(positional):
                self.record(token.start, join(receiver, positional[target]))
        elif self.policy == 'path':
            sink = re.fullmatch(r'(File|IO|FileUtils|Dir)\.(\w+[!?]?)', name)
            indexes = ()
            if sink:
                group, operation = sink.groups()
                if operation in {'rename', 'cp', 'copy', 'mv', 'move'}:
                    indexes = (0, 1)
                elif group == 'File' and operation in {'delete', 'unlink'}:
                    indexes = range(len(positional))
                elif operation in {'chmod', 'chown'}:
                    first_path = 1 if operation == 'chmod' else 2
                    # File accepts any number of paths. FileUtils accepts
                    # one path/list before its non-path keyword options.
                    indexes = range(first_path, len(positional)) if group == 'File' else (first_path,)
                elif operation in {'read', 'binread', 'write', 'binwrite', 'open', 'delete', 'unlink', 'truncate', 'size', 'exist?', 'directory?', 'file?', 'rm', 'remove', 'rm_f', 'rm_rf', 'remove_entry', 'mkdir', 'mkdir_p', 'touch', 'foreach', 'entries', 'children', 'rmdir'}:
                    indexes = (0,)
            elif name in {'send_file', 'serve_file', 'download_file', 'write_file_response'}:
                indexes = (0,)
            elif name == 'render':
                positional = arguments
                indexes = range(len(arguments))
            for index in indexes:
                if 0 <= index < len(positional):
                    self.record(token.start, positional[index], name)
        if method in {'message', 'full_message', 'to_s', 'to_str'} and any(trace.kind == 'exception' for trace in receiver):
            return frozenset(trace for trace in value if trace.kind != 'exception')
        if method in {'freeze', 'itself'}:
            return value
        if method in {'to_s', 'to_str'}:
            value = retag(self.without_sql_api(value), remove=frozenset({'sql-raw-fragment'}))
            kinds = {trace.key[0] for trace in receiver if trace.kind == 'object'}
            if kinds and kinds <= STRING_OBJECT_KINDS:
                return value
            converted = self.fresh(value, 'string', token.start)
            return converted if kinds and kinds <= {'uri', 'pathname', 'sql-query'} else join(value, converted)
        if method in {'host', 'hostname', 'scheme', 'path', 'query', 'fragment', 'port'}:
            if has_shape(receiver, 'uri') and kinds == {'uri'}:
                members = frozenset(trace for trace in receiver if trace.kind == 'member'
                                    and 'uri-field:' + method in trace.tags)
                content = frozenset(trace for trace in retag(value, remove=VALUE_TAGS)
                                    if trace.kind not in {'object', 'member'} and not (
                                        trace.kind == 'shape' and trace.key[0] == 'uri'))
                if (method in URI_COMPONENT_FIELDS and members and not arguments
                        and self.native_uri_available(token, method)):
                    return join(content, frozenset(replace(trace, kind='object') for trace in members))
                return join(content, self.fresh(CLEAN, 'component', token.start),
                            shape('unresolved-uri-component', token.start))
            value = retag(value, remove=PROOF_TAGS)
            return join(value, self.fresh(value, 'component', token.start))
        # Unknown calls are not validators. Preserve request dependencies while
        # discarding proofs that their result still has the checked value. An
        # unknown result may borrow an argument or be a newly allocated value.
        native_http = (name in {'URI.open', 'OpenURI.open'} or re.fullmatch(
            r'(?:Net::HTTP|Faraday|HTTParty|RestClient|Excon|HTTP|Typhoeus|Curl)\.(?:get|get_response|post|post_form|put|patch|delete|head|request|start|new)', name))
        ternary_operand = self.text[token.end:].lstrip().startswith('?')
        for argument in (() if native_http or ternary_operand else (receiver, *arguments)):
            if any(trace.kind == 'object' and trace.key[0] == 'hash' for trace in argument):
                self.unresolved_calls.add(
                    f'{self.path}:{self.step(token.start, "call", name).line}: '
                    'Ruby Hash passed to an unresolved helper may change storage; analysis is incomplete')
                self.mutate(argument, CLEAN, state)
        value = retag(self.invalidate_sql_binding(self.without_sql_api(value)), remove=VALUE_TAGS)
        return join(value, self.fresh(value, 'unknown', token.start, shallow=True))

    def expression(self, tokens, state, depth=0):
        if depth > 64:
            raise AnalysisLimit('Ruby expression depth limit exceeded; analysis is incomplete')
        tokens = ungroup(tokens)
        if not tokens:
            return CLEAN
        literal = self.literal_value(tokens)
        if literal:
            return literal
        if (len(tokens) >= 2 and tokens[0].kind == 'code'
                and re.fullmatch(r'[a-z_]\w*[!?]?', tokens[0].value)
                and tokens[0].value not in {'not', 'and', 'or', 'true', 'false', 'nil', 'self'}
                and tokens[0].value not in state
                and (tokens[1].kind != 'code'
                     or (tokens[1].value == ':' and tokens[0].end < tokens[1].start)
                     or tokens[1].value not in {'.', '&.', '[', '(', '::', ',', ')', ']', '}', '=>', ':', '||', 'or', '&&', 'and', '==', '!=', '=~', '!~', '<', '>', '<=', '>=', '+', '-', '*', '/', '..', '<<'})):
            arguments = self.call_arguments(tokens[1:], state, depth + 1)
            atom = self.call(tokens[0].value, CLEAN, arguments, tokens[0], state)
            return frozenset(trace for trace in atom if trace.kind != 'keyword')
        shifted = split_tokens(tokens, {'<<'})
        if len(shifted) == 2:
            previous = self.expression(shifted[0], state, depth + 1)
            capture = f'@shift-receiver:{depth}:{tokens[0].start}'
            state[capture] = previous
            try:
                value = self.expression(shifted[1], state, depth + 1)
                previous = state[capture]
            finally:
                state.pop(capture, None)
            name = shifted[0][0].value if len(shifted[0]) == 1 else None
            return self.mutate(previous, value, state, name)
        for operators in ({'=>', ':'}, {'||', 'or'}, {'&&', 'and'}, {'==', '!=', '=~', '!~', '<', '>', '<=', '>='}, {'+', '-', '*', '/', '..'}):
            parts = split_tokens(tokens, operators)
            if len(parts) > 1:
                preserved = frozenset({'sql-integer-value', 'safe-redirect'}) if '||' in operators else frozenset({'sql-integer-value'})
                if self.policy == 'header' and operators in ({'||', 'or'}, {'+', '-', '*', '/', '..'}):
                    preserved |= HEADER_PROOFS
                combined = join(*(self.expression(part, state, depth + 1) for part in parts))
                if self.policy == 'header' and '+' in operators:
                    preserved -= self.header_added_controls(combined)
                combined = retag(self.invalidate_sql_binding(combined),
                                 remove=VALUE_TAGS - preserved)
                if '+' in operators and all(parts):
                    return self.fresh(retag(self.without_sql_api(combined),
                                            remove=frozenset({'sql-raw-fragment'})), 'string', tokens[0].start)
                return combined
        value, cursor = CLEAN, 0
        while cursor < len(tokens):
            self.budget.spend()
            token = tokens[cursor]
            if token.kind in {'template', 'dynamic'}:
                preserved = frozenset({'sql-integer-value'}) | (HEADER_PROOFS if self.policy == 'header' else frozenset())
                atom = join(*(self.expression(part, state, depth + 1) for part in token.parts))
                if self.policy == 'header':
                    decoded = self.header_literal(token)
                    static = (constant(decoded, 'header-string') if decoded is not None
                              else shape('header-unknown-literal', token.start))
                    atom = join(atom, static)
                    preserved -= self.header_added_controls(atom)
                atom = retag(self.invalidate_sql_binding(atom),
                             remove=VALUE_TAGS - preserved)
                if token.kind == 'dynamic' and (tainted(atom) or has_shape(atom, 'unresolved-uri-field')):
                    atom = self.execution_sink(token.start, atom, COMMAND_RULE,
                                               'request-derived shell command', state)
                atom = retag(self.without_sql_api(atom), remove=frozenset({'sql-raw-fragment'}))
                # %W interpolates into an array, not into one command string.
                # Until word boundaries/escapes are modelled, preserve its
                # aggregate array identity without an exact argv descriptor.
                atom = (self.collection(atom, token.start) if self.text[token.start:token.start + 2] == '%W'
                        else self.fresh(atom, 'string', token.start))
                cursor += 1
                name = ''
            elif token.kind in {'literal', 'number', 'words', 'regex'}:
                atom = self.literal_value((token,))
                cursor += 1
                name = ''
            elif token.value in {'(', '[', '{'}:
                end = closing_token(tokens, cursor)
                items = None
                if token.value == '[':
                    items = tuple(self.expression(part, state, depth + 1)
                                  for part in split_tokens(tokens[cursor + 1:end], {','}) if part)
                atom = (self.hash_mapping(tokens[cursor + 1:end], state, depth, token.start)
                        if token.value == '{'
                        else join(*items) if items is not None
                        else join(*(self.expression(part, state, depth + 1) for part in split_tokens(tokens[cursor + 1:end], {','}))))
                if token.value == '[':
                    atom = self.collection(atom, token.start, items)
                cursor, name = end + 1, ''
            elif (re.fullmatch(r'(?:@@?|\$)?[A-Za-z_]\w*[!?]?', token.value)
                  or token.value == '::' and cursor + 1 < len(tokens)
                  and re.fullmatch(r'[A-Z]\w*', tokens[cursor + 1].value)):
                if token.value == '::':
                    name, cursor = '::' + tokens[cursor + 1].value, cursor + 2
                else:
                    name, cursor = token.value, cursor + 1
                while cursor + 1 < len(tokens) and tokens[cursor].value == '::':
                    name += '::' + tokens[cursor + 1].value
                    cursor += 2
                constant_receiver = (name.removeprefix('::')[0].isupper() and cursor < len(tokens)
                                     and tokens[cursor].value in {'.', '&.'})
                if re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', name):
                    native_owner = self.constant_owner(name, self.function.owner, self.function.lexical_owners)
                    bound_kinds = {trace.key[0] for trace in state.get(name, CLEAN) if trace.kind == 'object'}
                    bound_value = bool(bound_kinds and bound_kinds <= {'array', 'string', 'hash'})
                    if (native_owner in NATIVE_INPUT_CONSTANTS and native_owner in self.constant_definitions
                            and (self.constant_value_owner(native_owner) is None and not bound_value
                                 or self.constant_positions.get(native_owner, -1) > token.start)):
                        self.unresolved_calls.add(
                            f'{self.path}:{self.step(token.start, "source", name).line}: '
                            'Ruby process input constant rebinding needs ordered value analysis; analysis is incomplete')
                atom = state.get(name, CLEAN if constant_receiver
                                 else shape('unresolved-value', token.start))
                if name == '$stdin':
                    if self.stdin_rebound:
                        self.unresolved_calls.add(
                            f'{self.path}:{self.step(token.start, "source", name).line}: '
                            'Ruby $stdin rebinding needs global-state analysis; analysis is incomplete')
                    elif name not in state:
                        atom = self.fresh(shape('native-stdin', token.start), 'native-stdin', 0)
                if name not in state and re.fullmatch(r'(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*', name):
                    owner = self.constant_owner(name, self.function.owner, self.function.lexical_owners)
                    selected = self.constant_value_owner(owner)
                    if selected is not None:
                        atom = state.get('::' + '::'.join(selected), CLEAN)
                    elif owner in self.sql_models:
                        atom = shape('active-record-model', owner)
                    else:
                        identity = self.constant_identity(owner)
                        if identity in NATIVE_INPUT_CONSTANTS and identity not in self.constant_definitions:
                            kind = NATIVE_INPUT_CONSTANTS[identity]
                            atom = self.fresh(shape(kind, token.start), kind, 0)
                        elif owner in NATIVE_INPUT_CONSTANTS:
                            self.unresolved_calls.add(
                                f'{self.path}:{self.step(token.start, "source", name).line}: '
                                'Ruby process input constant is rebound without a resolved value; analysis is incomplete')
                if cursor < len(tokens) and tokens[cursor].value == '(':
                    end = closing_token(tokens, cursor)
                    arguments = self.call_arguments(tokens[cursor + 1:end], state, depth + 1)
                    atom = self.call(name, CLEAN, arguments, token, state)
                    cursor = end + 1
                elif cursor < len(tokens) and tokens[cursor].value not in {'.', '&.', '[', '::', ',', ')', ']', '}'}:
                    arguments = self.call_arguments(tokens[cursor:], state, depth + 1)
                    atom = self.call(name, CLEAN, arguments, token, state)
                    cursor = len(tokens)
                elif name not in state and (self.candidates(name, 0) or (
                        name in {'connection', 'lease_connection', 'retrieve_connection', 'connection_pool'}
                        and has_shape(state.get('self', CLEAN), 'active-record-model')) or (
                        re.fullmatch(r'[a-z_]\w*[!?]?', name) and any(
                            has_shape(state.get('self', CLEAN), kind) for kind in NATIVE_INPUT_SHAPES))):
                    atom = self.call(name, CLEAN, [], token, state)
            else:
                cursor += 1
                continue
            while cursor < len(tokens):
                if tokens[cursor].value == '[':
                    end = closing_token(tokens, cursor)
                    capture = f'@index-receiver:{depth}:{tokens[cursor].start}'
                    state[capture] = atom
                    try:
                        arguments = self.call_arguments(tokens[cursor + 1:end], state, depth + 1)
                        atom = state[capture]
                    finally:
                        state.pop(capture, None)
                    atom = self.call(name + '.[]', atom, arguments, token, state)
                    cursor = end + 1
                elif tokens[cursor].value in {'.', '&.'} and cursor + 1 < len(tokens):
                    member = tokens[cursor + 1]
                    name = name + '.' + member.value if name else member.value
                    cursor += 2
                    # The receiver is an object reference, not a snapshot of
                    # its contents. Keep a private alias while arguments run
                    # so normal mutation/summary handling updates this exact
                    # reference, including a receiver returned by a helper.
                    capture = f'@call-receiver:{depth}:{member.start}'
                    state[capture] = atom
                    composition_site = None
                    try:
                        arguments = []
                        if cursor < len(tokens) and tokens[cursor].value == '(':
                            end = closing_token(tokens, cursor)
                            # The statement parser separates a trailing block
                            # from its call. A conflict block can replace any
                            # winning value, so require its proven absence.
                            if member.value in HASH_COMPOSITION and not FOLLOWING_BLOCK.match(
                                    self.text, tokens[end].end):
                                composition_site = member
                            arguments = self.call_arguments(tokens[cursor + 1:end], state, depth + 1)
                            cursor = end + 1
                        elif cursor < len(tokens) and tokens[cursor].value not in {'.', '&.', '[', ',', ')', ']', '}'}:
                            arguments = self.call_arguments(tokens[cursor:], state, depth + 1)
                            cursor = len(tokens)
                        atom = state[capture]
                    finally:
                        state.pop(capture, None)
                    if member.value in {'filename', 'original_filename'} and self.policy == 'path':
                        atom = self.source(token.start, name)
                    else:
                        atom = self.call(name, atom, arguments, token, state, composition_site=composition_site)
                else:
                    break
            value = join(value, atom)
        # A keyword label describes this call's argument slot. It is not a
        # property of the returned value or the next call's positional slot.
        return frozenset(trace for trace in value if trace.kind != 'keyword')

    def proof(self, tokens, truth, state):
        tokens = ungroup(tokens)
        if not tokens:
            return {}
        if tokens[0].value in {'!', 'not'}:
            return self.proof(tokens[1:], not truth, state)
        for operators, all_required in (({'||', 'or'}, not truth), ({'&&', 'and'}, truth)):
            parts = split_tokens(tokens, operators)
            if len(parts) > 1:
                proofs = [self.proof(part, truth, state) for part in parts]
                names = set().union(*(proof.keys() for proof in proofs))
                return {name: (frozenset().union(*(proof.get(name, frozenset()) for proof in proofs))
                               if all_required else frozenset.intersection(*(proof.get(name, frozenset()) for proof in proofs)))
                        for name in names}
        text = token_text(tokens)
        if self.policy == 'header' and not truth:
            # The rejection must dominate this exact local value. Merely
            # mentioning a newline or calling a safe-looking helper proves
            # nothing about the value ultimately written into the response.
            if len(tokens) >= 5 and re.fullmatch(r'[A-Za-z_]\w*', tokens[0].value):
                cursor = 1
                if token_text(tokens[cursor:cursor + 2]) == '.to_s':
                    cursor += 2
                if (cursor + 3 < len(tokens) and tokens[cursor].value == '.'
                        and tokens[cursor + 1].value in {'include?', 'match?'}
                        and tokens[cursor + 2].value == '('
                        and closing_token(tokens, cursor + 2) == len(tokens) - 1):
                    methods = (tokens[cursor + 1].value,) + (('to_s',) if cursor > 1 else ())
                    if not self.native_guard_available(tokens, ('String',), *methods):
                        return {}
                    operand = self.literal_value(tokens[cursor + 3:-1])
                    if tokens[cursor + 1].value == 'include?':
                        text_value = self.header_constant(operand, 'header-string')
                        chars = {text_value} if text_value in {'\r', '\n'} else set()
                    else:
                        chars = self.header_regex_chars(self.header_constant(operand, 'header-regex'))
                    return {tokens[0].value: self.header_tags(chars)}
        elif self.policy in {'url', 'redirect'}:
            equal = split_tokens(tokens, {'==' if truth else '!='})
            if len(equal) == 2:
                for member, literal in (equal, equal[::-1]):
                    match = re.fullmatch(r'(?:(?:URI|Addressable::URI)\.parse\(([A-Za-z_]\w*)(?:\.to_s)?\)|([A-Za-z_]\w*))\.(scheme|host|hostname)', token_text(member))
                    values = self.literal(literal)
                    if match and len(values) == 1 and (not match.group(1) or self.policy == 'redirect'):
                        methods = ('==',) + (('!=',) if not truth else ())
                        if '.to_s' in text:
                            methods += ('to_s',)
                        if not self.native_guard_available(tokens, ('String',), *methods):
                            return {}
                        target_name = match.group(1) or match.group(2)
                        prop = match.group(3)
                        item = next(iter(values))
                        if item.kind == 'constant' and item.key[0] == 'literal':
                            if prop == 'scheme' and item.key[1] in {'https', 'http'}:
                                return {target_name: frozenset({'url-scheme'})}
                            if prop != 'scheme' and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', item.key[1]):
                                return {target_name: frozenset({'url-host'})}
            if truth:
                member = re.search(r'\.include\?\((?:(?:URI|Addressable::URI)\.parse\(([A-Za-z_]\w*)(?:\.to_s)?\)|([A-Za-z_]\w*))\.(host|hostname|scheme)\)$', text)
                if member and (not member.group(1) or self.policy == 'redirect') and 'include?' not in self.unresolved_definition_methods:
                    target_name = member.group(1) or member.group(2)
                    prop = member.group(3)
                    split = next((index for index in range(len(tokens) - 1) if tokens[index].value == '.' and tokens[index + 1].value == 'include?'), None)
                    if split is not None:
                        allowed = self.expression(tokens[:split], state)
                        constants = [trace.key[1] for trace in allowed if trace.kind == 'constant' and trace.key[0] == 'literal']
                        if has_shape(allowed, 'literal-list') and not tainted(allowed) and constants:
                            valid = all(value in {'https', 'http'} for value in constants) if prop == 'scheme' else all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', value) for value in constants)
                            string_methods = ('==',) + (('to_s',) if '.to_s' in text else ())
                            if (valid and self.native_guard_available(tokens, ('Array',), 'include?')
                                    and self.native_guard_available(tokens, ('String',), *string_methods)):
                                return {target_name: frozenset({'url-scheme' if prop == 'scheme' else 'url-host'})}
            if self.policy == 'redirect':
                if truth:
                    slash = re.fullmatch(r'([A-Za-z_]\w*)(?:\.to_s)?\.start_with\?\([\'\"]/[\'\"]\)', text)
                    methods = ('start_with?',) + (('to_s',) if '.to_s' in text else ())
                    if slash and self.native_guard_available(tokens, ('String',), *methods):
                        return {slash.group(1): frozenset({'redirect-slash-prefix'})}
                else:
                    double_slash = re.fullmatch(r'([A-Za-z_]\w*)(?:\.to_s)?\.start_with\?\([\'\"](?://|/\\)[\'\"]\)', text)
                    methods = ('start_with?',) + (('to_s',) if '.to_s' in text else ())
                    if double_slash and self.native_guard_available(tokens, ('String',), *methods):
                        return {double_slash.group(1): frozenset({'redirect-not-double-slash'})}
        elif self.policy == 'path' and truth:
            prefix = re.fullmatch(r'([A-Za-z_]\w*)\.start_with\?\(([A-Za-z_]\w*)\+((?:::)?File::SEPARATOR|[\'\"]/[\'\"])\)', text)
            equality = re.fullmatch(r'([A-Za-z_]\w*)==([A-Za-z_]\w*)', text)
            match = prefix or equality
            if match:
                methods = ('start_with?', '+') if prefix else ('==',)
                if not self.native_guard_available(tokens, ('String',), *methods):
                    return {}
                name, base = match.group(1, 2)
                if prefix and prefix.group(3).endswith('::SEPARATOR'):
                    owner = self.constant_owner(prefix.group(3)[:-len('::SEPARATOR')],
                                                self.function.owner, self.function.lexical_owners)
                    if owner is None or self.constant_identity((*owner, 'SEPARATOR')) != ('File', 'SEPARATOR'):
                        return {}
                base_fact = state.get(base, CLEAN)
                if has_shape(base_fact, 'canonical-path') and not tainted(base_fact) and any(trace.kind == 'constant' for trace in base_fact):
                    return {name: frozenset({'contained-path'})}
        elif self.policy == 'path' and not truth:
            match = re.fullmatch(r"\['\.', '\.\.'\]\.include\?\(([A-Za-z_]\w*)\)", text)
            # token_text has no whitespace between array elements.
            match = match or re.fullmatch(r"\['\.','\.\.'\]\.include\?\(([A-Za-z_]\w*)\)", text)
            if (match and self.native_guard_available(tokens, ('Array',), 'include?')
                    and self.native_guard_available(tokens, ('String',), '==')):
                return {match.group(1): frozenset({'not-dot-name'})}
        return {}

    def block_call(self, tokens):
        """Identify bounded receiver/block return contracts in a statement."""
        expression = ungroup(split_tokens(tokens, {'=', '+=', '-=', '||=', '&&='})[-1])
        members = split_tokens(expression, {'.', '&.'})
        if len(members) < 2 or not members[-1]:
            return None
        member = members[-1]
        method = member[0].value
        if method not in REQUEST_MAP_ITERATORS | NATIVE_STREAM_ITERATORS | {'map', 'collect', 'tap', 'then', 'yield_self', 'with_connection', 'fetch', 'delete'}:
            return None
        if method not in {'fetch', 'delete'} and len(member) != 1 and token_text(member[1:]) != '()':
            raise ValueError('Ruby block-call arguments need selected iterator binding; analysis is incomplete')
        receiver = expression[:len(expression) - len(member) - 1]
        return method, receiver, expression

    def graph(self, function):
        actions, edges = {}, {}

        def node(kind, tokens=(), targets=(), extra=None):
            self.budget.spend()
            key = len(actions)
            actions[key], edges[key] = (kind, tokens, extra), tuple(targets)
            return key

        exit_node = node('exit')
        raise_exit = node('raise-exit')

        def evaluate(kind, tokens, targets, exception_to):
            ordinary = node(kind, tokens, targets)
            # Each expression can fail before its assignment commits. The
            # exception action evaluates calls separately and joins their
            # possible side effects with the pre-expression bindings.
            exceptional = node('exception', tokens, (exception_to,))
            return node('branch', targets=(ordinary, exceptional))

        def block(statements, following, break_to=None, next_to=None,
                  return_to=exit_node, exception_to=raise_exit, retry_to=None):
            for statement in reversed(statements):
                kind, tokens = statement.kind, statement.tokens
                if kind == 'block':
                    following = block(statement.body, following, break_to, next_to,
                                      return_to, exception_to, retry_to)
                elif kind == 'rescue':
                    restart = node('branch')
                    cleaned, restored = {}, {}
                    exception_scope = 'rescue:' + str(restart)

                    def cleanup(target):
                        if target is None or not statement.finalizer:
                            return target
                        if target not in cleaned:
                            saved = 'ensure:' + str(len(actions))
                            restore = node('restore-result', targets=(target,), extra=saved)
                            finalizer = block(statement.finalizer, restore, break_to, next_to,
                                              return_to, exception_to, retry_to)
                            cleaned[target] = node('save-result', targets=(finalizer,), extra=saved)
                        return cleaned[target]

                    def restore_exception(target):
                        if target is not None and target not in restored:
                            restored[target] = node('restore-exception', targets=(target,), extra=exception_scope)
                        return restored.get(target)

                    finished = restore_exception(cleanup(following))
                    leave_return, leave_raise = restore_exception(cleanup(return_to)), cleanup(exception_to)
                    leave_break, leave_next, leave_retry = (restore_exception(cleanup(target))
                                                           for target in (break_to, next_to, retry_to))
                    normal = block(statement.alternate, finished, leave_break, leave_next,
                                   leave_return, leave_raise, leave_retry) if statement.alternate else finished
                    previous, handlers = [], []
                    for handler in statement.handlers:
                        classes = tuple(token_text(part).removeprefix('::') for part in
                                        split_tokens(split_tokens(handler.tokens, {'=>'})[0], {','}) if part) or ('StandardError',)
                        caught = block(handler.body, finished, leave_break, leave_next,
                                       leave_return, leave_raise, restore_exception(restart))
                        caught = node('catch', targets=(caught,), extra=handler.names)
                        handlers.append(node('exception-match', targets=(caught,), extra=(classes, tuple(previous))))
                        previous.extend(classes)
                    unhandled = node('exception-match', targets=(leave_raise,), extra=((), tuple(previous)))
                    dispatch = node('branch', targets=(*handlers, unhandled)) if handlers else leave_raise
                    protected = block(statement.body, normal, leave_break, leave_next,
                                      leave_return, dispatch, leave_retry)
                    edges[restart] = (protected,)
                    following = node('save-exception', targets=(restart,), extra=exception_scope)
                elif kind in {'if', 'unless'}:
                    yes = block(statement.body, following, break_to, next_to, return_to, exception_to, retry_to) if statement.body else node('nil', targets=(following,))
                    no = block(statement.alternate, following, break_to, next_to, return_to, exception_to, retry_to) if statement.alternate else node('nil', targets=(following,))
                    true_guard = node('guard', tokens, (yes if kind == 'if' else no,), True)
                    false_guard = node('guard', tokens, (no if kind == 'if' else yes,), False)
                    targets = (true_guard,) if token_text(tokens) == 'true' else (false_guard,) if token_text(tokens) in {'false', 'nil'} else (true_guard, false_guard)
                    following = evaluate('condition', tokens, targets, exception_to)
                elif kind == 'iterate' and self.block_call(tokens):
                    method, receiver, expression = self.block_call(tokens)
                    slot = '@iteration:' + str(tokens[0].start)
                    names = statement.names
                    separator = names.index(';') if ';' in names else len(names)
                    parameters, locals_ = names[:separator], names[separator + 1:]
                    names = (*parameters, *locals_)
                    if any(not re.fullmatch(r'[a-z_]\w*', name) for name in names):
                        raise ValueError('Ruby destructured block parameters need binding analysis; analysis is incomplete')
                    saved = (slot, names)
                    assign = node('block-assign', tokens, (following,), slot)
                    finish = node('restore', targets=(assign,), extra=saved) if names else assign

                    def leave(target):
                        discarded = node('block-discard', tokens, targets=(target,), extra=slot)
                        return node('restore', targets=(discarded,), extra=saved) if names else discarded

                    return_target, raise_target = leave(return_to), leave(exception_to)
                    output = node('block-result', targets=(finish,), extra=(slot, method, tokens[0].start))
                    repeated = method in REQUEST_MAP_ITERATORS | NATIVE_STREAM_ITERATORS | {'map', 'collect'}
                    loop = node('branch') if repeated else output
                    collected = node('block-collect', targets=(loop,), extra=(slot, method, tokens[0].start)) if repeated else output
                    body = block(statement.body, collected, finish, collected,
                                 return_target, raise_target, retry_to)
                    bound = node('block-bind', targets=(body,), extra=(slot, parameters, locals_, method))
                    if repeated:
                        edges[loop] = (bound, output)
                        # Literal nonempty arrays execute at least one block;
                        # an empty array never evaluates the block body.
                        plain = ungroup(receiver)
                        if plain and plain[0].value == '[' and closing_token(plain, 0) == len(plain) - 1:
                            entered = bound if plain[1:-1] else output
                        else:
                            entered = loop
                    else:
                        entered = bound
                    if method in {'fetch', 'delete'}:
                        present = node('hash-block-select', expression, (output,), (slot, method, True))
                        missing = node('hash-block-select', expression, (bound,), (slot, method, False))
                        entered = node('branch', targets=(present, missing))
                        start = node('hash-block-enter', expression, (entered,), (slot, method))
                    else:
                        start = node('block-enter', receiver, (entered,), (slot, method))
                    possible_raise = node('exception', expression, (exception_to,))
                    following = node('branch', targets=(start, possible_raise))
                    if names:
                        following = node('save', targets=(following,), extra=saved)
                    if any(self.assignment_targets(tokens)):
                        following = evaluate('assignment-enter', tokens, (following,), exception_to)
                elif kind in {'while', 'until', 'for', 'iterate'}:
                    if kind == 'iterate' and '_1' in statement.names:
                        raise ValueError('Ruby numbered parameters need a selected iterator contract; analysis is incomplete')
                    loop = node('branch')
                    after = node('nil', targets=(following,))
                    break_target = following
                    return_target, raise_target = return_to, exception_to
                    saved = (str(tokens[0].start) if tokens else str(loop), statement.names)
                    if kind == 'iterate' and statement.names:
                        after = node('restore', targets=(after,), extra=saved)
                        break_target = node('restore', targets=(following,), extra=saved)
                        return_target = node('restore', targets=(return_to,), extra=saved)
                        raise_target = node('restore', targets=(exception_to,), extra=saved)
                    body = block(statement.body, loop, break_target, loop, return_target, raise_target, retry_to)
                    if statement.names:
                        bound = node('bind', tokens, (body,), statement.names)
                        body = node('branch', targets=(bound, node('exception', tokens, (raise_target,))))
                    yes = node('guard', tokens, (body,), kind != 'until')
                    no = node('guard', tokens, (after,), kind == 'until')
                    edges[loop] = (evaluate('condition', tokens, (yes, no), raise_target),)
                    following = node('save', targets=(loop,), extra=saved) if kind == 'iterate' and statement.names else loop
                else:
                    first = tokens[0].value if tokens and tokens[0].kind == 'code' else ''
                    if first == 'return':
                        following = evaluate('simple', tokens[1:], (return_to,), exception_to)
                    elif first in {'raise', 'fail', 'throw', 'abort', 'exit', 'halt'}:
                        following = node('raise', tokens[1:], (exception_to,))
                    elif first in {'break', 'next'}:
                        target = break_to if first == 'break' else next_to
                        if target is None:
                            raise ValueError('Ruby nonlocal block completion needs closure analysis; analysis is incomplete')
                        following = evaluate('simple', tokens[1:], (target,), exception_to)
                    elif first == 'retry':
                        if retry_to is None:
                            raise ValueError('Ruby retry outside a rescue clause; analysis is incomplete')
                        following = node('branch', targets=(retry_to,))
                    else:
                        following = evaluate('simple', tokens, (following,), exception_to)
            return following

        return block(function.body, exit_node), actions, edges

    @staticmethod
    def assignment_targets(tokens):
        for group in split_tokens(tokens, {'=', '+=', '-=', '||=', '&&='})[:-1]:
            for lhs in split_tokens(group, {','}):
                opening = next((index for index, token in enumerate(lhs) if token.value == '['
                                and closing_token(lhs, index) == len(lhs) - 1), None)
                if opening is not None:
                    yield lhs, opening, f'@assignment-target:{lhs[0].start}:'

    def capture_assignment(self, tokens, state):
        """Evaluate indexed targets left to right before any RHS operand.

        Receivers and indices remain object references while later operands
        execute. Private bindings let existing mutation and helper-summary
        handling refresh their contents without calling a receiver/key twice
        or rereading a local name that a later expression has rebound.
        """
        self.assignment_evaluation += 1
        try:
            for lhs, opening, prefix in self.assignment_targets(tokens):
                if prefix + 'indices' in state:
                    continue  # A selected RHS block already owns this target.
                state[prefix + 'receiver'] = self.expression(lhs[:opening], state)
                indices = self.call_arguments(lhs[opening + 1:-1], state, 0)
                bindings = tuple(prefix + 'index:' + str(index) for index in range(len(indices)))
                for binding, value in zip(bindings, indices):
                    state[binding] = value
                state[prefix + 'indices'] = frozenset({Trace('assignment-indices', bindings)})
        finally:
            self.assignment_evaluation -= 1

    def release_assignment(self, tokens, state):
        for _lhs, _opening, prefix in self.assignment_targets(tokens):
            for binding in tuple(state):
                if binding.startswith(prefix):
                    state.pop(binding, None)

    def assignment_values(self, tokens, state):
        parts = split_tokens(tokens, {'=', '+=', '-=', '||=', '&&='})
        rhs = ungroup(parts[-1])
        multiple = any(len(split_tokens(lhs, {','})) > 1 for lhs in parts[:-1])
        if multiple and rhs and rhs[0].value == '[' and closing_token(rhs, 0) == len(rhs) - 1:
            rhs = rhs[1:-1]
        return self.call_arguments(rhs, state, 0)

    def assign(self, tokens, values, state):
        """Commit ordinary and completed block-call results to local bindings."""
        parts = split_tokens(tokens, {'=', '+=', '-=', '||=', '&&='})
        offset = sum(len(part) + 1 for part in parts[:-1]) - 1
        for lhs_group in reversed(parts[:-1]):
            operator = tokens[offset].value
            bindings = split_tokens(lhs_group, {','})
            for index, lhs in enumerate(bindings):
                if not lhs:
                    continue
                value = values[index] if index < len(values) else CLEAN
                if len(bindings) == 1:
                    value = join(*values)
                elif len(values) == 1 and tainted(values[0]):
                    # An unknown tuple/array can carry a request in any
                    # destructured position; literal packs bind exactly.
                    value = values[0]
                if len(lhs) == 1 and re.fullmatch(r'(?:@@?|\$)?[A-Za-z_]\w*', lhs[0].value):
                    name = lhs[0].value
                    if operator != '=':
                        value = retag(join(state.get(name, CLEAN), value), remove=VALUE_TAGS)
                    if (name.startswith(('@', '$')) or name[0].isupper()) and tainted(value):
                        raise ValueError('Request-derived Ruby instance/global state needs heap analysis; analysis is incomplete')
                    if name.startswith(('@', '$')) and any(has_shape(value, kind) for kind in NATIVE_INPUT_SHAPES):
                        self.unresolved_calls.add(
                            f'{self.path}:{self.step(lhs[0].start, "assign", name).line}: '
                            'Ruby process input handle escapes into instance/global state; analysis is incomplete')
                    state[name] = advance(value, self.step(lhs[0].start, 'assign', name))
                else:
                    opening = next((i for i, token in enumerate(lhs) if token.value == '['
                                    and closing_token(lhs, i) == len(lhs) - 1), None)
                    receiver, indices = CLEAN, []
                    if opening is not None:
                        prefix = f'@assignment-target:{lhs[0].start}:'
                        descriptors = state.get(prefix + 'indices', CLEAN)
                        if len(descriptors) != 1:
                            raise ValueError('Ruby indexed assignment target was not captured; analysis is incomplete')
                        receiver = state.get(prefix + 'receiver', CLEAN)
                        indices = [state.get(binding, CLEAN) for binding in next(iter(descriptors)).key]
                    if any(has_shape(receiver, kind) for kind in NATIVE_INPUT_SHAPES):
                        self.unresolved_calls.add(
                            f'{self.path}:{self.step(lhs[0].start, "assign", token_text(lhs)).line}: '
                            'Ruby process input element mutation needs store analysis; analysis is incomplete')
                    if self.policy in {'header', 'redirect'} and opening is not None:
                        if has_shape(receiver, 'response-headers') or has_shape(receiver, 'response'):
                            key = join(*indices)
                            self.response_field(key, value, lhs[0], 'response header assignment')
                            continue
                    if opening is not None and any(trace.kind == 'object' and trace.key[0] == 'hash'
                                                   for trace in receiver):
                        if operator != '=':
                            self.unresolved_calls.add(
                                f'{self.path}: Ruby compound Hash assignment needs conditional-store analysis; analysis is incomplete')
                            self.mutate(receiver, value, state)
                        else:
                            self.native_hash_call('.[]=', receiver, [*indices, value], lhs[0], state)
                        continue
                    string_kinds = {trace.key[0] for trace in receiver if trace.kind == 'object'}
                    if (opening is not None and string_kinds and string_kinds <= STRING_OBJECT_KINDS
                            and not self.native_guard_available((lhs[0],), ('String',), '[]=')):
                        self.unresolved_calls.add(
                            f'{self.path}: Ruby native string indexed write is overridden; analysis is incomplete')
                    if (len(lhs) >= 3 and lhs[-2].value == '.' and lhs[-1].value in URI_COMPONENT_FIELDS):
                        uri = self.expression(lhs[:-2], state)
                        if has_shape(uri, 'uri'):
                            if operator == '=':
                                self.uri_component_assignment(uri, lhs[-1].value, value, lhs[-1], state)
                            else:
                                self.unresolved_calls.add(
                                    f'{self.path}: Ruby compound URI component assignment needs operator '
                                    'and conditional-write analysis; analysis is incomplete')
                                self.mutate(uri, value, state)
                            continue
                    if opening is not None and any(trace.kind == 'object' and trace.tags & URI_COMPONENT_TAGS
                                                   for trace in receiver):
                        self.mutate(receiver, value, state)
                        continue
                    name = lhs[0].value
                    if opening is not None:
                        self.mutate(receiver, value, state)
                    else:
                        self.mutate(state.get(name, CLEAN), value, state, name)
            offset -= len(lhs_group) + 1
        state['@result'] = join(*values)
        return state

    def transfer(self, action, state):
        try:
            return self.transfer_action(action, state)
        except RubyAssignmentNoReturn:
            if action[0] != 'exception' or not self.pending_raises:
                return {}
            return self.exception_state(state, self.pending_raises)

    @staticmethod
    def exception_state(state, raised):
        state['@exception'] = join(retag(tainted(raised), remove=VALUE_TAGS),
                                   frozenset(trace for trace in raised if trace.kind == 'exception'
                                             or trace.kind == 'shape' and trace.key[0] == 'unresolved-uri-field'))
        return state

    def transfer_action(self, action, state):
        kind, tokens, extra = action
        if not state.get('@reachable'):
            return state
        self.pending_raises = CLEAN
        self.exceptional_evaluation = kind == 'exception'
        if kind == 'branch':
            return state
        if kind == 'exit':
            self.completed_normally = True
            self.returned = join(self.returned, state.get('@result', CLEAN))
            for index, original in self.parameter_values.items():
                if self.hash_layouts(original) is not None:
                    final = state.get('@hash-parameter:' + str(index), original)
                    self.hash_mutations[index] = join(self.hash_mutations.get(index, CLEAN), final)
            return state
        if kind == 'raise-exit':
            self.raised = join(self.raised, state.get('@exception', CLEAN))
            for index, original in self.parameter_values.items():
                if self.hash_layouts(original) is not None:
                    final = state.get('@hash-parameter:' + str(index), original)
                    self.hash_raised_mutations[index] = join(self.hash_raised_mutations.get(index, CLEAN), final)
            return state
        if kind in {'save-result', 'restore-result'}:
            saved = '@result:' + extra
            pending = '@exception:' + extra
            if kind == 'save-result':
                state[saved] = state.get('@result', CLEAN)
                state[pending] = state.get('@exception', CLEAN)
            else:
                state['@result'] = state.pop(saved, CLEAN)
                state['@exception'] = state.pop(pending, CLEAN)
            return state
        if kind in {'save-exception', 'restore-exception'}:
            saved = '@exception:' + extra
            if kind == 'save-exception':
                state[saved] = state.get('@exception', CLEAN)
            else:
                state['@exception'] = state.get(saved, CLEAN)
            return state
        if kind == 'catch':
            for name in extra:
                state[name] = state.get('@exception', CLEAN)
            return state
        if kind == 'exception-match':
            classes, previous = extra
            def matches(raised, caught):
                if raised == '*' or any(name not in RUBY_EXCEPTION_BASES for name in caught):
                    return None
                parents, current = {raised}, raised
                while current in RUBY_EXCEPTION_BASES and RUBY_EXCEPTION_BASES[current]:
                    current = RUBY_EXCEPTION_BASES[current]
                    parents.add(current)
                return bool(parents.intersection(caught))
            kinds = {trace.key[0] for trace in state.get('@exception', CLEAN) if trace.kind == 'exception'} or {'*'}
            admitted = {name for name in kinds if matches(name, previous) is not True
                        and (not classes or matches(name, classes) is not False)}
            if not admitted:
                return {}
            state['@exception'] = frozenset(trace for trace in state.get('@exception', CLEAN)
                                            if (trace.kind != 'exception' or trace.key[0] in admitted)
                                            and (not (tainted(frozenset({trace})) or
                                                      has_shape(frozenset({trace}), 'unresolved-uri-field')) or
                                                 any('exception-type:' + name in trace.tags for name in admitted)))
            return state
        if kind in {'exception', 'raise'}:
            before = dict(state)
            parts = split_tokens(tokens, {'=', '+=', '-=', '||=', '&&='})
            expression = parts[-1]
            if len(parts) > 1:
                self.assignment_evaluation += 1
                try:
                    self.capture_assignment(tokens, state)
                    value = join(*self.assignment_values(tokens, state))
                finally:
                    self.assignment_evaluation -= 1
                    self.release_assignment(tokens, state)
            else:
                value = self.expression(expression, state)
            if kind == 'exception':
                raised = self.pending_raises
                # A bare, unresolved Ruby identifier can be a zero-argument
                # method. Operators can also dispatch to user-defined code.
                bare_call = len(expression) == 1 and expression[0].kind == 'code' and re.fullmatch(r'[a-z_]\w*[!?]?', expression[0].value) and expression[0].value not in before and expression[0].value not in {'nil', 'true', 'false'}
                operators = any(token.kind == 'code' and token.value in {'+', '-', '*', '/', '==', '!=', '<', '>', '<=', '>='} for token in expression)
                if bare_call or operators:
                    raised = join(raised, self.exception_value(value, '*'))
                if not raised:
                    return {}
                for name, fact in before.items():
                    state[name] = join(fact, state.get(name, CLEAN))
            elif not tokens:
                raised = state.get('@exception') or frozenset({Trace('exception', ('RuntimeError',))})
            else:
                exception_class = tokens[0].value if tokens[0].value in RUBY_EXCEPTION_BASES else None
                if exception_class and any(function.owner and function.owner[-1] == exception_class and function.scope for function in self.parser.functions.values()):
                    exception_class = None
                existing = frozenset(trace for trace in value if trace.kind == 'exception')
                unknown_class = tokens[0].kind == 'code' and tokens[0].value[:1].isupper() and not exception_class
                known_string = any(trace.kind == 'constant' and trace.key[0] == 'literal' for trace in value) and not tainted(value)
                raised = value if existing and not exception_class else self.exception_value(
                    value, exception_class or ('*' if unknown_class or not known_string else 'RuntimeError'))
                # Evaluation of a raise argument can itself raise before the
                # surrounding raise executes. Keep each exception's message
                # correlated with its class through handler selection.
                raised = join(raised, self.pending_raises)
            self.release_assignment(tokens, state)
            return self.exception_state(state, raised)
        if kind == 'guard':
            for name, tags in self.proof(tokens, extra, state).items():
                state[name] = join(*(retag(frozenset({trace}), add=tags)
                                    if (self.policy == 'url' and 'parsed-uri' in trace.tags
                                        or self.policy == 'redirect' and (
                                            'parsed-uri' in trace.tags
                                            or tags <= frozenset({'url-host', 'url-scheme', 'redirect-slash-prefix', 'redirect-not-double-slash'}))
                                        or self.policy == 'header' and tags <= HEADER_PROOFS
                                        or self.policy == 'path' and ('canonical-path' in trace.tags or tags == frozenset({'not-dot-name'})))
                                    else frozenset({trace}) for trace in state.get(name, CLEAN)))
            return state
        if kind == 'nil':
            state['@result'] = constant('nil', 'code')
            return state
        if kind in {'save', 'restore'}:
            key, names = extra
            for name in names:
                saved = '@block:' + key + ':' + name
                if kind == 'save':
                    state[saved] = state.get(name, CLEAN)
                else:
                    state[name] = state.get(saved, CLEAN)
                    state.pop(saved, None)
            return state
        if kind == 'bind':
            value = self.expression(tokens, state)
            stream = any(has_shape(value, shape_) for shape_ in NATIVE_STREAM_SHAPES)
            if stream:
                if not self.native_stream_available(value, 'each', tokens[0]):
                    return state
                value = self.source(tokens[0].start, 'standard-input each yielded line')
            for index, name in enumerate(extra):
                state[name] = constant('nil', 'code') if stream and index else value
            return state
        if kind == 'condition':
            tokens = ungroup(tokens)
            assignments = {'=', '+=', '-=', '||=', '&&='}
            if len(split_tokens(tokens, assignments)) == 1:
                if any(token.kind == 'code' and token.value in assignments for token in tokens):
                    self.unresolved_calls.add(
                        'Ruby nested conditional assignment needs ordered expression binding; analysis is incomplete')
                self.expression(tokens, state)
                return state
            # A condition can bind a local, as in while (line = STDIN.gets).
            # Use the same captured-target and RHS ordering as a statement.
        if kind == 'hash-block-enter':
            slot, method = extra
            _, receiver_tokens, expression = self.block_call(tokens)
            member = expression[len(receiver_tokens) + 1:]
            arguments_tokens = member[1:]
            if arguments_tokens and arguments_tokens[0].value == '(':
                if closing_token(arguments_tokens, 0) != len(arguments_tokens) - 1:
                    self.unresolved_calls.add('Ruby Hash fallback arguments need direct binding; analysis is incomplete')
                    return {}
                arguments_tokens = arguments_tokens[1:-1]
            state[slot + ':receiver'] = self.expression(receiver_tokens, state)
            arguments = self.call_arguments(arguments_tokens, state, 0)
            receiver = state[slot + ':receiver']
            layouts = self.hash_layouts(receiver)
            valid = len(arguments) in ({1, 2} if method == 'fetch' else {1})
            key = self.hash_key(arguments[0]) if valid else None
            owner = {'symbol': ('Symbol',), 'string': ('String',), 'integer': ('Integer',)}.get(key[0]) if key else None
            if (receiver and not layouts or key is None or any(trace.kind == 'keyword' for value in arguments for trace in value)
                    or any(trace.kind not in {'object', 'hash-layout'}
                           and 'hash-entry-content' not in trace.tags
                           and not (trace.kind == 'shape' and trace.key[0] == 'ruby-hash') for trace in receiver)
                    or self.candidates(token_text(receiver_tokens) + '.' + method, len(arguments))
                    or not all(self.native_guard_available((member[0],), native, method)
                               for native in (('Hash',), ('Object',), ('Kernel',)))
                    or not self.native_guard_available((member[0],), owner, 'hash', 'eql?')):
                self.unresolved_calls.add('Ruby Hash fallback requires a native receiver and key; analysis is incomplete')
                return {}
            if self.captured_process_change(arguments[0], state):
                self.unresolved_calls.add('Ruby Hash fallback key changed during argument evaluation; analysis is incomplete')
                return {}
            if method == 'delete' and any('hash-frozen' in layout.tags for layout in layouts or ()):
                self.unresolved_calls.add('Ruby Hash fallback deletion targets a frozen receiver; analysis is incomplete')
                return {}
            state[slot + ':key'] = arguments[0]
            return state
        if kind == 'hash-block-select':
            slot, method, present = extra
            receiver, key_value = state[slot + ':receiver'], state[slot + ':key']
            if not receiver:
                # Definition-only summaries begin with empty parameter facts.
                # The called context will select a branch using actual storage.
                state['@result'] = CLEAN
                return state
            key = self.hash_key(key_value)
            layouts = [layout for layout in self.hash_layouts(receiver)
                       if (key in dict(layout.key[1])) == present]
            if not layouts:
                return {}
            selected = join(*(self.hash_fact(layout.key[0], layout.key[1],
                             frozen='hash-frozen' in layout.tags,
                             header_mapping='hash-header-unknown' not in layout.tags) for layout in layouts))
            self.hash_update(receiver, selected, state)
            if present:
                state['@result'] = self.native_hash_call('.' + method, selected, [key_value],
                                                       tokens[0], state)
            return state
        if kind == 'block-enter':
            slot, method = extra
            value = self.expression(tokens, state)
            if (any(has_shape(value, shape_) for shape_ in NATIVE_STREAM_SHAPES)
                    and method in NATIVE_STREAM_ITERATORS | {'map', 'collect'}
                    and not self.native_stream_available(value, method, tokens[0])):
                raise ValueError('Ruby standard-input iteration needs native IO dispatch; analysis is incomplete')
            instances = {trace.key[0] for trace in value if trace.kind == 'instance'}
            input_override = any(
                has_shape(value, native_kind) and self.candidates('::' + owner[0] + '.' + method, None)
                for owner, native_kind in NATIVE_INPUT_CONSTANTS.items())
            array_override = (has_shape(value, 'native-argv') or has_shape(value, 'native-argv-copy')) and self.native_instance_override(('Array',), method)
            if input_override or array_override or self.candidates(token_text(tokens) + '.' + method, 0) or any(
                    not function.scope and not function.singleton and function.name == method
                    and function.owner in instances for function in self.parser.functions.values()):
                raise ValueError('Overridden Ruby block methods need callback dispatch analysis; analysis is incomplete')
            if method == 'with_connection':
                models = {trace.key[1] for trace in value
                          if trace.kind == 'shape' and trace.key[0] == 'active-record-model'}
                if any(self.candidates('::'.join(owner) + '.with_connection', 0)
                       for model in models for owner in self.model_ancestors(model)):
                    raise ValueError('Overridden Ruby connection callbacks need callback dispatch analysis; analysis is incomplete')
                if not models and not has_shape(value, 'active-record-pool'):
                    raise ValueError('Ruby connection callback receiver is unresolved; analysis is incomplete')
                value = self.fresh(shape('active-record-connection', tokens[0].start),
                                   'active-record-connection', tokens[0].start)
            state[slot + ':receiver'] = advance(value, self.step(tokens[0].start, 'call', method + '()'))
            state[slot + ':values'] = shape('mapped-list', tokens[0].start)
            return state
        if kind == 'assignment-enter':
            try:
                self.capture_assignment(tokens, state)
            except BaseException:
                self.release_assignment(tokens, state)
                raise
            return state
        if kind == 'block-bind':
            slot, parameters, locals_, method = extra
            value = state.get(slot + ':receiver', CLEAN)
            body_line = method == 'each' and has_shape(value, 'request-body')
            stdin_element = (method in NATIVE_STREAM_ITERATORS | {'map', 'collect'}
                             and has_shape(value, 'native-stdin'))
            input_element = method in {'each', 'map', 'collect'} and has_shape(value, 'native-argv')
            map_entry = (method in REQUEST_MAP_ITERATORS | {'map', 'collect'}
                         and any(has_shape(value, kind) for kind in REQUEST_MAP_SHAPES | {'native-environment'}))
            if '_2' in parameters and not (map_entry and method not in {'each_key', 'each_value'}):
                raise ValueError('Ruby higher numbered block parameters need arity binding; analysis is incomplete')
            arity = 1 if method in {'with_connection', 'fetch', 'delete'} or body_line or input_element or stdin_element else None
            hash_parameters = None
            if method in {'fetch', 'delete'}:
                value = state[slot + ':key']
            elif stdin_element:
                offset = min(trace.key[1] for trace in value
                             if trace.kind == 'shape' and trace.key[0] == 'native-stdin')
                value = self.source(offset, 'standard-input ' + method + ' yielded content')
            elif body_line:
                offset = min(trace.key[1] for trace in value
                             if trace.kind == 'shape' and trace.key[0] == 'request-body')
                value = self.source(offset, 'request body each yielded string')
            elif input_element:
                offset = min(trace.key[1] for trace in value
                             if trace.kind == 'shape' and trace.key[0] == 'native-argv')
                value = self.source(offset, 'ARGV ' + method + ' yielded argument')
            elif map_entry:
                offset = min(trace.key[1] for trace in value
                             if trace.kind == 'shape' and trace.key[0] in REQUEST_MAP_SHAPES | {'native-environment'})
                label = 'ENV' if has_shape(value, 'native-environment') else 'request map'
                value = self.source(offset, label + ' ' + method + ' yielded entry')
                arity = 1 if method in {'each_key', 'each_value'} else 2
                if arity == 2 and len(parameters) == 1:
                    # Hash#each gives one formal the [key, value] pair; Ruby
                    # destructures it for two formals and fills extras with nil.
                    value = self.collection(value, offset)
            elif method in REQUEST_MAP_ITERATORS | {'map', 'collect'} and self.hash_layouts(value) is not None:
                keys, values = CLEAN, CLEAN
                for layout in self.hash_layouts(value):
                    for (key_kind, key_value), item in layout.key[1]:
                        keys = join(keys, constant(key_value, 'literal' if key_kind == 'string'
                                                  else 'number' if key_kind == 'integer' else 'symbol'))
                        values = join(values, item)
                if method in {'each_key', 'each_value'}:
                    value, arity = (keys if method == 'each_key' else values), 1
                elif len(parameters) == 1:
                    value, arity = self.collection(join(keys, values), tokens[0].start if tokens else 0), 1
                else:
                    hash_parameters, arity = (keys, values), 2
            elif method in REQUEST_MAP_ITERATORS | {'map', 'collect'} and any(
                    trace.kind == 'object' and trace.key[0] == 'array' for trace in value):
                value = self.elements(value)
            for index, name in enumerate(parameters):
                state[name] = (constant('nil', 'code') if arity is not None and index >= arity
                               else hash_parameters[index] if hash_parameters is not None else value)
            for name in locals_:
                state[name] = constant('nil', 'code')
            state['@result'] = constant('nil', 'code')
            return state
        if kind == 'block-collect':
            slot, method, offset = extra
            if method in {'map', 'collect'}:
                value = advance(state.get('@result', CLEAN), self.step(offset, 'return', method + ' block result'))
                state[slot + ':values'] = join(state.get(slot + ':values', CLEAN), value)
            return state
        if kind == 'block-result':
            slot, method, offset = extra
            if method in {'map', 'collect'}:
                value = self.collection(state.get(slot + ':values', CLEAN), offset)
            elif method in REQUEST_MAP_ITERATORS | NATIVE_STREAM_ITERATORS | {'tap'}:
                value = state.get(slot + ':receiver', CLEAN)
            else:
                value = state.get('@result', CLEAN)
            state['@result'] = advance(value, self.step(offset, 'return', method + ' block result'))
            return state
        if kind in {'block-assign', 'block-discard'}:
            state.pop(extra + ':receiver', None)
            state.pop(extra + ':values', None)
            state.pop(extra + ':key', None)
            try:
                if kind == 'block-assign':
                    return self.assign(tokens, [state.get('@result', CLEAN)], state)
                return state
            finally:
                self.release_assignment(tokens, state)
        parts = split_tokens(tokens, {'=', '+=', '-=', '||=', '&&='})
        if len(parts) > 1 and parts[0]:
            self.assignment_evaluation += 1
            try:
                self.capture_assignment(tokens, state)
                values = self.assignment_values(tokens, state)
                return self.assign(tokens, values, state)
            finally:
                self.assignment_evaluation -= 1
                self.release_assignment(tokens, state)
        else:
            state['@result'] = self.expression(tokens, state)
        return state

    def analyze(self):
        changed = True
        while changed:
            changed = False
            deferred = set()
            contexts = tuple(self.contexts.items())
            for key, function in contexts:
                self.budget.spend()
                self.function, self.effects, self.returned, self.mutations, self.raised = function, {}, CLEAN, {}, CLEAN
                self.completed_normally = False
                self.hash_mutations = {}
                self.hash_raised_mutations = {}
                self.exceptional_evaluation = False
                self.unresolved_calls = set()
                self.parameter_values = dict(enumerate(key[1]))
                state = {'@reachable': constant('reachable')}
                for name, kind in REQUEST_BINDINGS.items():
                    # A cookie-map formal shadows the controller accessor;
                    # only actual request-map arguments introduce its identity.
                    if name == 'cookies' and name in function.parameters:
                        continue
                    if name in function.parameters or not self.candidates(name, 0):
                        state[name] = shape(kind, function.key)
                if self.policy in {'header', 'redirect'}:
                    # The framework accessors have a receiver identity, not
                    # a permanently privileged local name. A visible method
                    # or formal parameter takes precedence over that default.
                    for name, kind in (('headers', 'response-headers'), ('response', 'response')):
                        if name not in function.parameters and not self.candidates(name, 0):
                            state[name] = shape(kind, function.key)
                if function.owner in self.sql_models and (function.singleton or function.scope):
                    state['self'] = shape('active-record-model', function.owner)
                if (function.singleton and function.owner in NATIVE_INPUT_CONSTANTS
                        and function.owner not in self.constant_definitions):
                    native_kind = NATIVE_INPUT_CONSTANTS[function.owner]
                    state['self'] = self.fresh(shape(native_kind, function.key), native_kind, 0)
                for (owner, name), fact in self.constants.items():
                    self.budget.spend()
                    selected = self.constant_value_owner((*owner, name)) if fact else None
                    if selected is None:
                        continue
                    state['::' + '::'.join(selected)] = fact
                    visible = self.constant_owner(name, function.owner, function.lexical_owners)
                    if self.constant_value_owner(visible) == selected:
                        state[name] = fact
                for index, (name, fact) in enumerate(zip(function.parameters, key[1])):
                    if key[2] and not fact and index < len(function.defaults) and function.defaults[index]:
                        fact = self.expression(function.defaults[index], state)
                    if fact or name not in state:
                        state[name] = fact
                    if self.hash_layouts(fact) is not None:
                        state['@hash-parameter:' + str(index)] = fact
                if function.key not in self.graphs:
                    self.graphs[function.key] = self.graph(function)
                entry, actions, edges = self.graphs[function.key]
                try:
                    solve(entry, state, edges, lambda node, incoming: self.transfer(actions[node], incoming), self.budget)
                except PendingHashSummary:
                    # Do not freeze pre-call storage into an exact caller
                    # summary while the selected callee has not run. Prior
                    # independently reached findings remain reportable.
                    deferred.add(key)
                    self.summaries[key] = self.summaries[key].merged(RubySummary(effects=self.effects))
                    continue
                self.dispatch_failures[key] = self.unresolved_calls
                if key not in self.ready_hash_contexts:
                    self.ready_hash_contexts.add(key)
                    changed = True
                updated = self.summaries[key].merged(RubySummary(
                    self.returned, self.effects, self.mutations, self.raised,
                    self.hash_mutations, self.hash_raised_mutations, self.completed_normally))
                if updated != self.summaries[key]:
                    self.summaries[key], changed = updated, True
            changed = changed or len(contexts) != len(self.contexts)
            if deferred and not changed:
                for key in deferred:
                    self.dispatch_failures[key] = {
                        f'{self.path}: Recursive Ruby Hash helper storage is unresolved; analysis is incomplete'}
        effects = {}
        for summary in self.summaries.values():
            for (rule, offset), fact in summary.effects.items():
                concrete = frozenset(trace for trace in fact if trace.kind == 'source')
                if concrete:
                    line = self.step(offset, 'sink', '').line
                    site = (rule, line)
                    effects[site] = join(effects.get(site, CLEAN), concrete)
        return effects


def flow_findings_from_text(path, text, policy):
    # Skip source-free files before parsing unrelated Ruby DSLs.
    if not SOURCE_HINT_RE.search(text):
        return
    engine = RubyEngine(path, text, policy)
    lines = text.splitlines()
    suppressions = build_index(text, lang='ruby')
    for (rule, line), fact in sorted(engine.analyze().items()):
        if suppressions.is_suppressed(line, rule):
            continue
        evidence = min((trace.evidence for trace in fact), key=lambda steps: (len(steps), steps))
        route = ' -> '.join(step.label for step in evidence)
        extras = {
            'taint_path': [step.record() for step in evidence],
            'source_count': len({trace.key for trace in fact}),
        }
        if rule in EXECUTION_RULES:
            extras['terminal_sink'] = True
            extras['analysis_boundary'] = 'Request-derived execution is reported at this call; runtime code and dispatch bodies are not interpreted.'
            if rule in PROCESS_RULES:
                extras['process_input'] = ('executable' if rule == EXECUTABLE_RULE
                                           else 'interpreter-code' if rule == SHELL_ARGV_RULE else 'command-string')
                extras['remediation'] = ('Choose an allowlisted executable and pass request values as separate data arguments; '
                                         'do not forward request data into shell code, script paths or interpreter stdin.')
        elif rule == SQL_RULE:
            extras['query_argument'] = 0
            extras['analysis_boundary'] = 'Request-derived SQL text reaches a bound ActiveRecord connection; separate value bindings do not sanitize the query text.'
        yield rule, line, f'{source_line(lines, line)}  [{route}]', extras
    # A helper may first have an empty summary before the fixed point proves a
    # constant dispatch target. Check only the final contexts, after yielding
    # independent findings so genuine incompleteness does not erase evidence.
    failures = set().union(*engine.dispatch_failures.values())
    if failures:
        raise ValueError('; '.join(sorted(failures)))


def flow_findings(path, policy):
    text = path.read_text(encoding='utf-8')
    yield from flow_findings_from_text(path, text, policy)


def analyze(path, issues):
    for rule, line, code, extras in flow_findings(path, 'path'):
        if rule == PATH_RULE:
            issues.append((relpath(path), line, code))


def _configure(root: Path) -> None:
    """Bind ROOT/BASE_DIR the way the heredoc derived them from sys.argv[1]."""
    global ROOT, BASE_DIR
    ROOT = root
    BASE_DIR = root if root.is_dir() else root.parent


MESSAGE = "Request-derived path reaches file read/write/serve sink"
REMEDY = (
    "Validate paths with File.expand_path containment checks or reduce upload "
    "names to File.basename before opening, serving, or deleting files"
)


def main(argv: list[str] | None = None) -> int:
    """Print the heredoc's __COUNT__/__SAMPLE__ report for one project dir."""
    if argv is None:
        argv = sys.argv[1:]
    _configure(Path(argv[0]).resolve())
    issues = []
    for file_path in iter_files(ROOT):
        analyze(file_path, issues)
    print(f"__COUNT__\t{len(issues)}")
    for file_name, line_no, code in issues[:25]:
        print(f"__SAMPLE__\t{file_name}\t{line_no}\t{code}")
    return 0


def run(ctx: RunContext) -> Iterable[dict]:
    """Emit path findings; source-line suppression never erases later flow."""
    _configure(Path.cwd())
    for path in ctx.files:
        if not path.is_file() or path.suffix.lower() not in EXTS:
            continue
        for rule, line_no, code, extras in flow_findings(path, 'path'):
            sink_column = next((step['col'] for step in reversed(extras['taint_path'])
                                if step['kind'] == 'sink' and step['path'] == str(path)
                                and step['line'] == line_no), 1)
            yield {
                "rule": rule,
                "path": relpath(path),
                "line": line_no,
                "col": sink_column,
                "layer": "taint",
                "lang": "ruby",
                "severity": "critical",
                "message": f"{'Request-derived Ruby execution' if rule in EXECUTION_RULES else 'Request-derived SQL reaches ActiveRecord execution' if rule == SQL_RULE else MESSAGE}: {code}",
                "extras": extras,
            }


def _selftest_positive_run() -> None:
    import tempfile

    code = (
        "class Downloads\n"
        "  def show\n"
        "    name = params[:file]\n"
        "    send_file File.join(ROOT, name)\n"
        "  end\n"
        "end\n"
    )
    with tempfile.TemporaryDirectory(prefix="ubs_taint_ruby_traversal_") as tmp:
        target = Path(tmp) / "app.rb"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="ruby", files=[target])))
    assert len(findings) == 1, findings
    assert findings[0]["rule"] == "ruby.taint.path_traversal", findings
    assert findings[0]["line"] == 4, findings


def _selftest_basename_suppression() -> None:
    import tempfile

    code = (
        "class Downloads\n"
        "  def show\n"
        "    name = File.basename(params[:file])\n"
        "    send_file File.join(ROOT, name)\n"
        "  end\n"
        "end\n"
    )
    with tempfile.TemporaryDirectory(prefix="ubs_taint_ruby_traversal_") as tmp:
        target = Path(tmp) / "app.rb"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="ruby", files=[target])))
    assert findings == [], findings


def _selftest_source_ignore_preserves_flow() -> None:
    import tempfile

    code = (
        "class Downloads\n"
        "  def show\n"
        "    name = params[:file] # ubs:ignore\n"
        "    send_file File.join(ROOT, name)\n"
        "  end\n"
        "end\n"
    )
    with tempfile.TemporaryDirectory(prefix="ubs_taint_ruby_traversal_") as tmp:
        target = Path(tmp) / "app.rb"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="ruby", files=[target])))
    assert len(findings) == 1 and findings[0]['line'] == 4, findings


def _selftest_main_emit_dialect() -> None:
    import contextlib
    import io
    import tempfile

    code = (
        "class Downloads\n"
        "  def show\n"
        "    name = params[:file]\n"
        "    send_file File.join(ROOT, name)\n"
        "  end\n"
        "end\n"
    )
    with tempfile.TemporaryDirectory(prefix="ubs_taint_ruby_traversal_") as tmp:
        (Path(tmp) / "app.rb").write_text(code, encoding="utf-8")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc = main([tmp])
    lines = buffer.getvalue().splitlines()
    assert rc == 0
    assert lines[0] == "__COUNT__\t1", lines
    assert lines[1].startswith("__SAMPLE__\tapp.rb\t4\t"), lines


SELF_TESTS: tuple[tuple[str, callable], ...] = (
    ("positive_run", _selftest_positive_run),
    ("basename_suppression", _selftest_basename_suppression),
    ("source_ignore_preserves_flow", _selftest_source_ignore_preserves_flow),
    ("main_emit_dialect", _selftest_main_emit_dialect),
)

register(Analyzer(layer="taint", lang="ruby", name="taint_ruby_traversal", run=run, selftests=SELF_TESTS))
