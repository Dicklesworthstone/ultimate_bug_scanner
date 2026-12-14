"""ubs_core.analyzers.lifecycle_py — Python resource lifecycle analysis (bead A2).

Logic moved verbatim from modules/helpers/resource_lifecycle_py.py, which remains
as a thin entrypoint. Also exposes a structured `run(ctx)` for the
`python3 -m ubs_core` CLI.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Iterable, Optional

from ubs_core.registry import Analyzer as _RegistryAnalyzer, RunContext, register

TARGET_SIGS: dict[tuple[Optional[str], str], str] = {
    (None, "open"): "file_handle",
    ("builtins", "open"): "file_handle",
    ("io", "open"): "file_handle",
    ("pathlib", "open"): "file_handle",
    ("pathlib.Path", "open"): "file_handle",
    ("tempfile", "NamedTemporaryFile"): "file_handle",
    ("tempfile", "TemporaryFile"): "file_handle",
    ("tempfile", "SpooledTemporaryFile"): "file_handle",
    ("socket", "socket"): "socket_handle",
    ("socket", "create_connection"): "socket_handle",
    ("socket", "socketpair"): "socket_handle",
    ("subprocess", "Popen"): "popen_handle",
    ("asyncio", "create_task"): "asyncio_task",
}

RELEASE_METHODS = {
    "file_handle": {"close"},
    "socket_handle": {"close"},
    "popen_handle": {"wait", "communicate"},
    "asyncio_task": {"cancel"},
}

TASK_SUPERVISOR_SIGS = {
    ("asyncio", "gather"),
    ("asyncio", "wait"),
    ("asyncio", "wait_for"),
}

# Avoid materializing exponentially growing aliases such as [*xs, *xs].
MAX_GROUP_MEMBERS = 2048
COLLECTION_METHODS = {"append", "add", "clear", "pop", "extend", "remove", "discard", "insert", "copy"}
STACK_METHODS = {"push", "callback", "enter_context", "pop_all", "close", "aclose",
                 "push_async_callback", "push_async_exit", "enter_async_context"}
CAPTURED_METHODS = COLLECTION_METHODS | STACK_METHODS | {"create_task", "reschedule"} | set().union(*RELEASE_METHODS.values())

MESSAGE_TEMPLATES = {
    "file_handle": "File handle {name} opened without context manager or close()",
    "socket_handle": "Socket {name} opened without close()",
    "popen_handle": "subprocess handle {name} never waited for or communicated with",
    "asyncio_task": "asyncio task {name} neither awaited nor cancelled",
}

IGNORED_PARTS = {
    ".git",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "env",
    "envs",
    "site-packages",
    "target",
}


class ResourceRecord:
    __slots__ = ("name", "kind", "lineno", "released")

    def __init__(self, name: Optional[str], kind: str, lineno: int) -> None:
        self.name = name
        self.kind = kind
        self.lineno = lineno
        self.released = False


class Binding:
    """A resource, collection, supervisor, or context owner; not binding history."""

    __slots__ = ("records", "items", "ordered", "awaited", "cancel_children", "context", "closes_context", "symbol",
                 "releases", "mutable", "bulk", "wait_group", "method", "possible", "stack", "async_stack_op",
                 "future", "timeout_child", "deadline")

    def __init__(
        self,
        records: frozenset[ResourceRecord] = frozenset(),
        items: Optional[tuple[Binding, ...]] = None,
        *,
        ordered: bool = True,
        mutable: bool = False,
        bulk: bool = False,
        wait_group: Optional[Binding] = None,
        method: Optional[tuple[Binding, str]] = None,
        possible: frozenset[Binding] = frozenset(),
        stack: Optional[str] = None,
        async_stack_op: Optional[tuple[Binding, Optional[Binding]]] = None,
        awaited: Optional[tuple[Binding, ...]] = None,
        cancel_children: bool = False,
        future: bool = False,
        timeout_child: Optional[Binding] = None,
        deadline: Optional[bool] = None,
        context: Optional[Binding] = None,
        closes_context: bool = False,
        symbol: Optional[str] = None,
        releases: tuple[ResourceRecord, ...] = (),
    ) -> None:
        self.records = records
        self.items = items
        self.ordered = ordered
        self.mutable = mutable
        # A summary of zero or more members from a repeated acquisition.
        # Only a full traversal or supervisor can consume this binding.
        self.bulk = bulk
        self.wait_group = wait_group
        self.method = method
        self.possible = possible
        self.stack = stack
        self.async_stack_op = async_stack_op
        self.awaited = awaited
        self.cancel_children = cancel_children
        self.future = future
        self.timeout_child = timeout_child
        self.deadline = deadline
        self.context = context
        self.closes_context = closes_context
        self.symbol = symbol
        # A nested function that releases enclosing-scope resources: calling
        # it releases them; merely defining it does not.
        self.releases = releases


UNKNOWN_BINDING = Binding()


class Flow:
    """One joined state per control-flow edge, never a list of execution paths."""

    def __init__(self, *, live: bool = True) -> None:
        self.live = live
        self.by_name: dict[str, Binding] = {}
        self.pending: set[ResourceRecord] = set()
        # A single close after a loop cannot close earlier instances from
        # the same allocation site. Track that obligation independently.
        self.repeated: set[ResourceRecord] = set()
        # Key by container identity so aliases observe writes. An epoch
        # change distinguishes replacement from append-only growth.
        self.writes: dict[Binding, tuple[Optional[tuple[Binding, ...]], object]] = {}
        self.deferred: set[ResourceRecord] = set()
        self.task_groups: set[Binding] = set()
        self.deadlines: dict[Binding, bool] = {}

    def fork(self) -> Flow:
        other = Flow(live=self.live)
        other.by_name = self.by_name.copy()
        other.pending = self.pending.copy()
        other.repeated = self.repeated.copy()
        other.writes = self.writes.copy()
        other.deferred = self.deferred.copy()
        other.task_groups = self.task_groups.copy()
        other.deadlines = self.deadlines.copy()
        return other

    def members(self, binding: Binding) -> Optional[tuple[Binding, ...]]:
        # A stack shares the append-only tracking used for collections, but
        # its callbacks are not exposed as iterable or indexable handles.
        if binding.stack:
            return None
        return self.writes.get(binding, (binding.items, binding))[0]

    def registrations(self, stack: Binding) -> Optional[tuple[Binding, ...]]:
        return self.writes.get(stack, (stack.items, stack))[0]

    def replace(self, binding: Binding, items: Optional[tuple[Binding, ...]], *, append: bool = False) -> None:
        epoch = self.writes.get(binding, (None, binding))[1] if append else object()
        self.writes[binding] = (items, epoch)

    def join_binding(self, left: Binding, other: Flow, right: Binding) -> Binding:
        if left is right:
            return left
        # A close through this name discharges an acquisition only when the
        # name still points to it on *every* path where it remains pending.
        # This covers both "if ...: f = open(a) else: f = open(b)" and
        # losing the original handle by conditionally overwriting it.
        records = ((left.records & right.records)
                   | (left.records - other.pending) | (right.records - self.pending))
        symbol = left.symbol if left.symbol == right.symbol else None
        releases = tuple(set(left.releases).intersection(right.releases))
        possible = (left.possible | right.possible
                    | frozenset(b for b in (left, right) if b.mutable or b.stack or b.deadline is not None)
                    | frozenset(b.method[0] for b in (left, right)
                                if b.method and b.method[1] in {"pop_all", "reschedule"}))
        if not records and not symbol and not releases and not possible:
            return UNKNOWN_BINDING
        return Binding(records, symbol=symbol, releases=releases, possible=possible,
                       future=left.future and right.future)

    def _append_join(self, binding: Binding, other: Flow, result: Flow) -> None:
        left, epoch = self.writes.get(binding, (binding.items, binding))
        right, other_epoch = other.writes.get(binding, (binding.items, binding))
        # A stack can be emptied and closed on just one branch. Keep only
        # callbacks proven to cover the remaining live sites, without
        # claiming append-only growth across the move.
        if (epoch is not other_epoch and not binding.stack) or left is None or right is None:
            result.replace(binding, None)
            return
        # Keep the identical prefix. A branch-local addition covers only a
        # resource which is absent, already released or also present on the
        # opposite branch. A conditional append of an existing task does not.
        prefix = 0
        while prefix < min(len(left), len(right)) and left[prefix] is right[prefix]:
            prefix += 1
        a = {r for item in left[prefix:] for r in item.records if item.bulk or r not in self.repeated}
        b = {r for item in right[prefix:] for r in item.records if item.bulk or r not in other.repeated}
        owned = ((a & b) | (a - other.pending - other.repeated) | (b - self.pending - self.repeated))
        summary = Binding(records=frozenset(owned), bulk=True)
        result.writes[binding] = (left[:prefix] + (summary,), epoch if epoch is other_epoch else object())

    def join(self, other: Flow) -> Flow:
        if not self.live:
            return other
        if not other.live:
            return self
        result = Flow()
        result.pending = self.pending | other.pending
        result.repeated = self.repeated | other.repeated
        for binding in self.writes.keys() | other.writes.keys():
            if self.writes.get(binding) == other.writes.get(binding):
                result.writes[binding] = self.writes[binding]
            else:
                self._append_join(binding, other, result)
        result.deferred = self.deferred & other.deferred
        result.task_groups = self.task_groups & other.task_groups
        for binding in self.deadlines.keys() | other.deadlines.keys():
            result.deadlines[binding] = (self.deadlines.get(binding, binding.deadline)
                                         or other.deadlines.get(binding, binding.deadline))
        for name in self.by_name.keys() | other.by_name.keys():
            result.by_name[name] = self.join_binding(
                self.by_name.get(name, UNKNOWN_BINDING), other, other.by_name.get(name, UNKNOWN_BINDING)
            )
        return result


class Scope:
    def __init__(self, kind: str = "module") -> None:
        self.kind = kind
        self.flow = Flow()
        self.returns = Flow(live=False)
        self.raises = Flow(live=False)
        self.breaks = Flow(live=False)
        self.continues = Flow(live=False)
        self.acquired: set[ResourceRecord] = set()
        self.detaches: set[Binding] = set()
        self.loop_entries: list[Flow] = []
        self.timeout_contexts: list[Binding] = []
        self.attribute_children: dict[str, set[str]] = {}
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()

    @property
    def by_name(self) -> dict[str, Binding]:
        return self.flow.by_name

    def finish(self) -> Flow:
        exits = self.flow.join(self.returns).join(self.raises)
        for record in self.acquired:
            record.released = record not in exits.pending and record not in exits.repeated
        return exits


class _ScopeNames(ast.NodeVisitor):
    """Collect lexical locals without entering deferred bodies or class namespaces."""

    def __init__(self) -> None:
        self.locals: set[str] = set()
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.locals.add(node.id)

    def visit_Global(self, node: ast.Global) -> None:
        self.globals.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.nonlocals.update(node.names)

    def visit_Import(self, node: ast.Import) -> None:
        self.locals.update(alias.asname or alias.name.split(".")[0] for alias in node.names)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.locals.update(alias.asname or alias.name for alias in node.names if alias.name != "*")

    def _defaults(self, args: ast.arguments) -> None:
        for value in (*args.defaults, *args.kw_defaults):
            if value is not None:
                self.visit(value)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.locals.add(node.name)
        for decorator in node.decorator_list:
            self.visit(decorator)
        self._defaults(node.args)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._defaults(node.args)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.locals.add(node.name)
        for value in (*node.decorator_list, *node.bases):
            self.visit(value)
        for keyword in node.keywords:
            self.visit(keyword.value)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.locals.add(node.name)
        self.generic_visit(node)

    def visit_comprehension(self, node: ast.comprehension) -> None:
        # Comprehension targets are not locals of the containing function.
        self.visit(node.iter)
        for condition in node.ifs:
            self.visit(condition)

    def visit_MatchAs(self, node: ast.AST) -> None:
        if node.name:
            self.locals.add(node.name)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node: ast.AST) -> None:
        if node.rest:
            self.locals.add(node.rest)
        self.generic_visit(node)


class Analyzer(ast.NodeVisitor):
    def __init__(self, tree: ast.AST) -> None:
        self.tree = tree
        self.records: list[ResourceRecord] = []
        self.expression_bindings: dict[int, Binding] = {}
        self.scope_stack: list[Scope] = [Scope()]

    @property
    def current_scope(self) -> Scope:
        return self.scope_stack[-1]

    def _lookup_symbol_binding(self, name: str) -> Optional[Binding]:
        root = name.split(".")[0]
        skip_classes = False
        nonlocal_only = False
        for scope in reversed(self.scope_stack):
            if scope.kind == "class" and skip_classes:
                continue
            if nonlocal_only and scope.kind != "function":
                continue
            if name in scope.by_name:
                return scope.by_name[name]
            if root in scope.globals:
                return self.scope_stack[0].by_name.get(name)
            if root in scope.nonlocals:
                nonlocal_only = True
            skip_classes = True
        return UNKNOWN_BINDING if nonlocal_only else None

    def _lookup_execution_binding(self, name: str) -> Optional[Binding]:
        for scope in reversed(self.scope_stack):
            if name in scope.by_name:
                return scope.by_name[name]
            # Class bodies execute now, whereas merely visiting a function body
            # cannot prove that an outer resource was ever cleaned up.
            if scope.kind == "function":
                break
        return None

    # Scopes -------------------------------------------------------------
    def _block(self, statements: Iterable[ast.AST]) -> None:
        for statement in statements:
            if not self.current_scope.flow.live:
                break
            self.visit(statement)

    def visit_Module(self, node: ast.Module) -> None:
        self._block(node.body)
        self.current_scope.finish()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_function(node)

    def _visit_function(self, node: ast.AST) -> None:
        for decorator in getattr(node, "decorator_list", ()):
            self.visit(decorator)
        for value in (*node.args.defaults, *node.args.kw_defaults):
            if value is not None:
                self.visit(value)
        if not isinstance(node, ast.Lambda):
            self._bind_name(node.name, UNKNOWN_BINDING)
        body = [node.body] if isinstance(node, ast.Lambda) else node.body
        names = _ScopeNames()
        for statement in body:
            names.visit(statement)
        args = node.args
        parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        parameters.extend(arg for arg in (args.vararg, args.kwarg) if arg is not None)
        names.locals.update(arg.arg for arg in parameters)
        scope = Scope("function")
        scope.globals = names.globals
        scope.nonlocals = names.nonlocals
        scope.by_name.update((name, UNKNOWN_BINDING) for name in names.locals - names.globals - names.nonlocals)
        self.scope_stack.append(scope)
        try:
            self._block(body)
        finally:
            self.scope_stack.pop()
        exits = scope.finish()
        if (exits.deferred or scope.detaches) and not isinstance(node, ast.Lambda):
            self._bind_name(node.name, Binding(releases=tuple(exits.deferred), possible=frozenset(scope.detaches)))

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for value in (*node.decorator_list, *node.bases):
            self.visit(value)
        for keyword in node.keywords:
            self.visit(keyword.value)
        parent = self.current_scope
        scope = Scope("class")
        scope.flow.pending = parent.flow.pending.copy()
        scope.flow.repeated = parent.flow.repeated.copy()
        scope.flow.writes = parent.flow.writes.copy()
        scope.flow.task_groups = parent.flow.task_groups.copy()
        self.scope_stack.append(scope)
        try:
            self._block(node.body)
        finally:
            self.scope_stack.pop()
        exits = scope.finish()
        parent.flow.pending &= exits.pending
        parent.flow.repeated &= exits.repeated
        parent.flow.writes = exits.writes
        self._bind_name(node.name, UNKNOWN_BINDING)

    # Imports -------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            asname = alias.asname or alias.name.split(".")[0]
            self._bind_name(asname, Binding(symbol=alias.name if alias.asname else asname))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            asname = alias.asname or alias.name
            symbol = f"{module}.{alias.name}" if node.level == 0 and module else None
            self._bind_name(asname, Binding(symbol=symbol))

    # Control flow -------------------------------------------------------
    @staticmethod
    def _nonnull(test: ast.AST) -> Optional[str]:
        if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot)
                and isinstance(test.left, ast.Name) and isinstance(test.comparators[0], ast.Constant)
                and test.comparators[0].value is None):
            return test.left.id
        return None

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        if isinstance(node.test, ast.Constant):
            self._block(node.body if node.test.value else node.orelse)
            return
        scope = self.current_scope
        before = scope.flow.fork()
        guard = self._nonnull(node.test)
        if guard and guard in before.by_name:
            # The None arm cannot own the object reached through this name.
            before.pending.difference_update(before.by_name[guard].records)
        self._block(node.body)
        taken, scope.flow = scope.flow, before
        self._block(node.orelse)
        scope.flow = taken.join(scope.flow)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        if isinstance(node.test, ast.Constant):
            selected = node.body if node.test.value else node.orelse
            self.visit(selected)
            self.expression_bindings[id(node)] = self._binding_from_expr(selected)
            return
        scope = self.current_scope
        before = scope.flow.fork()
        self.visit(node.body)
        left = self._binding_from_expr(node.body)
        taken, scope.flow = scope.flow, before
        self.visit(node.orelse)
        right = self._binding_from_expr(node.orelse)
        self.expression_bindings[id(node)] = taken.join_binding(left, scope.flow, right)
        scope.flow = taken.join(scope.flow)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        scope = self.current_scope
        skipped = Flow(live=False)
        for value in node.values:
            self.visit(value)
            if value is node.values[-1]:
                break
            if isinstance(value, ast.Constant):
                if bool(value.value) == isinstance(node.op, ast.Or):
                    break
            else:
                skipped = skipped.join(scope.flow.fork())
        scope.flow = skipped.join(scope.flow)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        scope = self.current_scope
        unmatched = scope.flow
        matched = Flow(live=False)
        for case in node.cases:
            scope.flow = unmatched.fork()
            names = _ScopeNames()
            names.visit(case.pattern)
            for name in names.locals:
                self._bind_name(name, UNKNOWN_BINDING)
            catch_all = isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None
            if case.guard is not None:
                self.visit(case.guard)
                unmatched = unmatched.join(scope.flow.fork())
            elif catch_all:
                unmatched = Flow(live=False)
            self._block(case.body)
            matched = matched.join(scope.flow)
        scope.flow = matched.join(unmatched)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        source = self._binding_from_expr(node.iter)
        members = self.current_scope.flow.members(source)
        size = self._length(node.iter, members) if isinstance(node, ast.For) else None
        if size == 0:
            self._block(node.orelse)
            return
        if (isinstance(node, ast.For) and members and isinstance(node.target, ast.Name)
                and self._cleanup_loop(node, source, members)):
            return
        self._loop(node, size, source)

    visit_AsyncFor = visit_For

    def _length(self, expr: ast.AST, members: Optional[tuple[Binding, ...]]) -> Optional[int]:
        if members is not None and not any(item.bulk for item in members):
            return len(members)
        if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "range"
                and self._lookup_symbol_binding("range") is None and not expr.keywords
                and 1 <= len(expr.args) <= 3):
            args = []
            for arg in expr.args:
                value = self._literal_index(arg)
                if value is None:
                    return None
                args.append(value)
            try:
                return len(range(*args))
            except (ValueError, OverflowError):
                return None
        return None

    def _cleanup_loop(self, node: ast.For, source: Binding, members: tuple[Binding, ...]) -> bool:
        # A direct cleanup traverses the entire collection. Summary members
        # are valid here, but can never stand for an indexed or last element.
        scope = self.current_scope
        name = node.target.id
        value = node.body[0].value if len(node.body) == 1 and isinstance(node.body[0], ast.Expr) else None
        if (isinstance(value, ast.Await) and isinstance(value.value, ast.Name)
                and value.value.id == name):
            for member in members:
                self._release_awaitable(member)
        elif (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
              and value.func.attr in {"close", "wait", "communicate", "cancel"}
              and isinstance(value.func.value, ast.Name) and value.func.value.id == name
              and not value.args and not value.keywords):
            for member in members:
                self._release_method(member, value.func.attr)
        else:
            # Exact finite traversal is useful for early breaks, skips and
            # partial cleanup. Never replay an acquisition or nested loop.
            if (not source.ordered or len(members) > 64
                    or any(not item.records or item.bulk for item in members)):
                return False
            work = 0
            for statement in node.body:
                for child in ast.walk(statement):
                    work += len(members)
                    if work > 1024 or isinstance(child, (
                        ast.For, ast.AsyncFor, ast.While, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                        ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                    )):
                        return False
                    if isinstance(child, ast.Call) and not (
                            isinstance(child.func, ast.Attribute) and not child.args and not child.keywords
                            and child.func.attr in {"close", "wait", "communicate", "cancel", "clear"}):
                        return False
            previous_breaks, previous_continues = scope.breaks, scope.continues
            scope.breaks = Flow(live=False)
            for index in range(len(members)):
                current = scope.flow.members(source)
                if not scope.flow.live or not current or index >= len(current):
                    break
                self._bind_name(name, current[index])
                scope.continues = Flow(live=False)
                self._block(node.body)
                scope.flow = scope.flow.join(scope.continues)
            broken = scope.breaks
            scope.breaks, scope.continues = previous_breaks, previous_continues
            self._block(node.orelse)
            scope.flow = scope.flow.join(broken)
            return True
        exact = source.ordered and not any(item.bulk for item in members)
        self._bind_name(name, members[-1] if exact else UNKNOWN_BINDING)
        self._block(node.orelse)
        return True

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        if isinstance(node.test, ast.Constant) and not node.test.value:
            self._block(node.orelse)
        else:
            self._loop(node)

    def _loop(self, node: ast.AST, size: Optional[int] = None, source: Binding = UNKNOWN_BINDING) -> None:
        # Visit the body once. A live obligation reaching the back edge can
        # represent many resources, unlike an acquisition that always breaks.
        scope = self.current_scope
        entry = scope.flow.fork()
        first_record = len(self.records)
        previous_breaks, previous_continues = scope.breaks, scope.continues
        scope.breaks, scope.continues = Flow(live=False), Flow(live=False)
        if not isinstance(node, ast.While):
            for name in self._collect_names(node.target):
                self._bind_name(name, UNKNOWN_BINDING)
        scope.loop_entries.append(entry)
        self._block(node.body)
        scope.loop_entries.pop()
        back = scope.flow.join(scope.continues)
        may_skip = size is None and not (isinstance(node, ast.While) and isinstance(node.test, ast.Constant))
        scope.flow = entry.join(back) if may_skip else back
        grew = source.mutable and back.members(source) != entry.members(source)
        if (size != 1 or grew) and back.live:
            carried = back.pending.intersection(self.records[first_record:])
            carried.difference_update(self._released_at_header(node, back))
            if carried:
                self._accumulations(entry, back, carried)
                scope.flow.repeated.update(carried)
        broken = scope.breaks
        scope.breaks, scope.continues = previous_breaks, previous_continues
        self._block(node.orelse)
        scope.flow = scope.flow.join(broken)

    def _released_at_header(self, node: ast.AST, back: Flow) -> set[ResourceRecord]:
        # When every next iteration starts by closing the preceding handle,
        # only the final instance requires cleanup after the loop.
        first = node.body[0]
        guard = None
        if isinstance(first, ast.If):
            guard = self._nonnull(first.test)
            if not guard:
                return set()
            first = first.body[0]
        value = first.value if isinstance(first, ast.Expr) else None
        if not (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                and isinstance(value.func.value, ast.Name) and not value.args and not value.keywords):
            return set()
        name = value.func.value.id
        if ((guard and guard != name) or isinstance(node, ast.While)
                or name in self._collect_names(node.target)):
            return set()
        return {r for r in back.by_name.get(name, UNKNOWN_BINDING).records
                if value.func.attr in RELEASE_METHODS[r.kind]}

    def _accumulations(self, entry: Flow, back: Flow, carried: set[ResourceRecord]) -> None:
        # Only append-only growth of a pre-existing list that survives the
        # loop can retain every instance. A replaced, cleared or conditionally
        # populated list cannot prove ownership of all previous iterations.
        for binding in set(entry.by_name.values()) & back.writes.keys():
            before, epoch = entry.writes.get(binding, (binding.items, binding))
            after, current = back.writes[binding]
            if before is None or after is None or epoch is not current or len(after) <= len(before):
                continue
            if any(back.by_name.get(n) is not binding for n, b in entry.by_name.items() if b is binding):
                self.current_scope.flow.replace(binding, None)
                continue
            covered = frozenset(record for item in after[len(before):] for record in item.records
                                if record in carried and (item.bulk or record not in back.repeated))
            if covered:
                group = Binding(records=covered, bulk=True)
                self.current_scope.flow.replace(binding, before + (group,), append=True)

    def visit_Break(self, node: ast.Break) -> None:
        scope = self.current_scope
        scope.breaks = scope.breaks.join(scope.flow)
        scope.flow = Flow(live=False)

    def visit_Continue(self, node: ast.Continue) -> None:
        scope = self.current_scope
        scope.continues = scope.continues.join(scope.flow)
        scope.flow = Flow(live=False)

    def visit_Try(self, node: ast.Try) -> None:
        scope = self.current_scope
        previous_returns, previous_raises = scope.returns, scope.raises
        previous_breaks, previous_continues = scope.breaks, scope.continues
        scope.returns, scope.raises = Flow(live=False), Flow(live=False)
        scope.breaks, scope.continues = Flow(live=False), Flow(live=False)
        before = scope.flow.fork()
        self._block(node.body)
        raised, scope.raises = scope.raises, Flow(live=False)
        self._block(node.orelse)
        normal = scope.flow
        for handler in node.handlers:
            # Explicit raises carry their current bindings. In the absence
            # of an explicit raise, model exceptions at try entry. Never
            # let handler-only cleanup discharge the successful path.
            scope.flow = (raised if raised.live else before).fork()
            if handler.type is not None:
                self.visit(handler.type)
            if handler.name:
                self._bind_name(handler.name, UNKNOWN_BINDING)
            self._block(handler.body)
            normal = normal.join(scope.flow)
        scope.flow = normal
        if not any(handler.type is None for handler in node.handlers):
            scope.raises = scope.raises.join(raised)
        if node.finalbody:
            self._finally(node.finalbody)
        scope.returns = previous_returns.join(scope.returns)
        scope.raises = previous_raises.join(scope.raises)
        scope.breaks = previous_breaks.join(scope.breaks)
        scope.continues = previous_continues.join(scope.continues)

    visit_TryStar = visit_Try

    def _finally(self, body: list[ast.stmt]) -> None:
        # Visit the cleanup exactly once, then project the remaining
        # obligations back to their original completion edges. Acquisitions
        # in finally belong to every edge that reaches its end.
        scope = self.current_scope
        normal, returned, raised = scope.flow, scope.returns, scope.raises
        broken, continued = scope.breaks, scope.continues
        scope.flow = normal.join(returned).join(raised).join(broken).join(continued).fork()
        before = scope.flow.pending.copy()
        repeated = scope.flow.repeated.copy()
        scope.returns, scope.raises = Flow(live=False), Flow(live=False)
        scope.breaks, scope.continues = Flow(live=False), Flow(live=False)
        self._block(body)
        after = scope.flow

        def project(entry: Flow) -> Flow:
            if not entry.live or not after.live:
                return Flow(live=False)
            result = after.fork()
            result.pending -= before - entry.pending
            result.repeated -= repeated - entry.repeated
            return result

        scope.flow = project(normal)
        scope.returns = scope.returns.join(project(returned))
        scope.raises = scope.raises.join(project(raised))
        scope.breaks = scope.breaks.join(project(broken))
        scope.continues = scope.continues.join(project(continued))

    def visit_Raise(self, node: ast.Raise) -> None:
        self.generic_visit(node)
        scope = self.current_scope
        scope.raises = scope.raises.join(scope.flow)
        scope.flow = Flow(live=False)

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        # Escaping a handle by return or yield is not an explicit release.
        scope = self.current_scope
        scope.returns = scope.returns.join(scope.flow)
        scope.flow = Flow(live=False)

    # With/async with -----------------------------------------------------
    def visit_With(self, node: ast.With) -> None:
        self._visit_with(node.items, node.body, is_async=False)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._visit_with(node.items, node.body, is_async=True)

    def _visit_with(self, items: list[ast.withitem], body: list[ast.stmt], *, is_async: bool) -> None:
        stacks = []
        timeouts = []
        for item in items:
            self.visit(item.context_expr)
            binding = self._binding_from_expr(item.context_expr)
            entered = UNKNOWN_BINDING
            if (binding.stack == ("AsyncExitStack" if is_async else "ExitStack")
                    or is_async and binding.stack == "TaskGroup"):
                stacks.append(binding)
                entered = binding
                if binding.stack == "TaskGroup":
                    self.current_scope.flow.task_groups.add(binding)
            elif is_async and binding.deadline is not None:
                entered = binding
                timeouts.append(binding)
            elif binding.context is not None:
                if not is_async or not binding.closes_context:
                    entered = binding.context
                    if binding.closes_context:
                        self._release_method(entered, "close")
            elif not is_async and binding.records:
                entered = binding
                # __exit__ owns the objects captured at entry on *all* exits,
                # including return/raise and rebinding in the body.
                self.current_scope.flow.pending.difference_update(
                    record for record in binding.records
                    if record.kind in {"file_handle", "socket_handle", "popen_handle"}
                )
            if item.optional_vars is not None:
                for name, bound in self._target_bindings(item.optional_vars, entered):
                    self._bind_name(name, bound)
        scope = self.current_scope
        scope.timeout_contexts.extend(timeouts)
        if not stacks:
            self._block(body)
            if timeouts:
                del scope.timeout_contexts[-len(timeouts):]
            return
        # A stack's registrations are dynamic. Run the callbacks that are
        # still registered on each exit, even if the name was rebound. Keep
        # exits which bypassed this with statement out of the cleanup.
        previous = scope.returns, scope.raises, scope.breaks, scope.continues
        scope.returns, scope.raises = Flow(live=False), Flow(live=False)
        scope.breaks, scope.continues = Flow(live=False), Flow(live=False)
        self._block(body)
        if timeouts:
            del scope.timeout_contexts[-len(timeouts):]
        for flow in (scope.flow, scope.returns, scope.raises, scope.breaks, scope.continues):
            if flow.live:
                for stack in reversed(stacks):
                    self._drain_stack(flow, stack)
                    flow.task_groups.discard(stack)
        scope.returns = previous[0].join(scope.returns)
        scope.raises = previous[1].join(scope.raises)
        scope.breaks = previous[2].join(scope.breaks)
        scope.continues = previous[3].join(scope.continues)

    # Assignments --------------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:
        # Python evaluates the complete RHS before replacing any target binding.
        self.visit(node.value)
        self._handle_assignment(node.targets, node.value)
        for target in node.targets:
            self.visit(target)

    @staticmethod
    def _literal_index(expr: ast.AST) -> Optional[int]:
        sign = 1
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
            sign, expr = -1, expr.operand
        if isinstance(expr, ast.Constant) and type(expr.value) is int:
            return sign * expr.value
        return None

    def _index(self, binding: Binding, expr: ast.AST) -> Optional[int]:
        members = self.current_scope.flow.members(binding)
        index = self._literal_index(expr)
        if (not binding.ordered or not members or index is None or not -len(members) <= index < len(members)
                or any(item.bulk for item in members)):
            return None
        return index % len(members)

    def _write_index(self, target: ast.Subscript, value: Optional[Binding]) -> None:
        binding = self._binding_from_expr(target.value)
        for possible in binding.possible:
            self.current_scope.flow.replace(possible, None)
        if not binding.mutable:
            return
        flow = self.current_scope.flow
        index = self._index(binding, target.slice)
        members = flow.members(binding)
        if index is None or members is None:
            flow.replace(binding, None)
        else:
            replacement = (value,) if value is not None else ()
            flow.replace(binding, members[:index] + replacement + members[index + 1:])

    def visit_ListComp(self, node: ast.ListComp) -> None:
        # A single eager comprehension captures the resources constructed by
        # its element expression. Its target shadows, but never overwrites,
        # outer bindings. Pre-existing resources are not necessarily selected.
        if len(node.generators) != 1:
            self.generic_visit(node)
            return
        generator = node.generators[0]
        self.visit(generator.iter)
        scope = self.current_scope
        size = self._length(generator.iter, scope.flow.members(self._binding_from_expr(generator.iter)))
        if size == 0:
            self.expression_bindings[id(node)] = Binding(items=(), mutable=True)
            return
        entry = scope.flow.fork()
        start = len(self.records)
        targets = self._collect_names(generator.target)
        for name in targets:
            self._bind_name(name, UNKNOWN_BINDING)
        selected = True
        for condition in generator.ifs:
            self.visit(condition)
            if isinstance(condition, ast.Constant) and not condition.value:
                selected = False
                break
        items = ()
        if selected:
            element_start = len(self.records)
            self.visit(node.elt)
            element = self._binding_from_expr(node.elt)
            # Filter expressions can acquire resources even when a later
            # predicate rejects the item. The result cannot own those.
            owned = element.records.intersection(self.records[element_start:])
            items = (Binding(records=owned, bulk=size != 1 or bool(generator.ifs)),)
        if size != 1:
            carried = scope.flow.pending.intersection(self.records[start:])
            if carried:
                self._accumulations(entry, scope.flow, carried)
                scope.flow.repeated.update(carried)
        for name in targets:
            if name in entry.by_name:
                scope.by_name[name] = entry.by_name[name]
            else:
                scope.by_name.pop(name, None)
        if size is None or generator.ifs:
            scope.flow = entry.join(scope.flow)
        self.expression_bindings[id(node)] = Binding(items=items, mutable=True, ordered=isinstance(node, ast.ListComp))

    visit_SetComp = visit_ListComp

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self._handle_assignment([node.target], node.value)
        self.visit(node.target)
        self.visit(node.annotation)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._handle_assignment([node.target], node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Subscript):
            self._write_index(node.target, UNKNOWN_BINDING)
        binding = self._binding_from_expr(node.target)
        if binding.mutable:
            self.current_scope.flow.replace(binding, None)
        for name in self._collect_names(node.target):
            self._bind_name(name, UNKNOWN_BINDING)

    def visit_Delete(self, node: ast.Delete) -> None:
        self.generic_visit(node)
        for target in node.targets:
            if isinstance(target, ast.Subscript):
                self._write_index(target, None)
            for name in self._collect_names(target):
                self._bind_name(name, UNKNOWN_BINDING)

    def _handle_assignment(self, targets: list[ast.expr], value: ast.AST) -> None:
        binding = self._binding_from_expr(value)
        assignments = [
            pair for target in targets for pair in self._target_bindings(target, binding)
        ]
        for name, bound in assignments:
            self._bind_name(name, bound)

    def _target_bindings(self, target: ast.AST, binding: Binding) -> Iterable[tuple[str, Binding]]:
        if isinstance(target, ast.Attribute) and target.attr == "reschedule":
            receiver = self._binding_from_expr(target.value)
            for candidate in (receiver, *receiver.possible):
                if candidate.deadline is not None:
                    self.current_scope.flow.deadlines[candidate] = True
        if isinstance(target, ast.Attribute) and target.attr in STACK_METHODS | {"create_task"}:
            # Method replacement through any alias defeats stdlib identity.
            receiver = self._binding_from_expr(target.value)
            for candidate in (receiver, *receiver.possible):
                if candidate.stack:
                    self.current_scope.flow.replace(candidate, None)
        if isinstance(target, ast.Subscript):
            self._write_index(target, binding)
            return
        if isinstance(target, ast.Starred):
            yield from self._target_bindings(target.value, binding)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            items = self.current_scope.flow.members(binding) if binding.ordered else None
            if items is not None and any(item.bulk for item in items):
                items = None
            stars = [i for i, item in enumerate(target.elts) if isinstance(item, ast.Starred)]
            if len(stars) == 1 and items is not None and len(items) >= len(target.elts) - 1:
                start = stars[0]
                end = len(items) - (len(target.elts) - start - 1)
                items = items[:start] + (Binding(items=items[start:end], mutable=True),) + items[end:]
            elif items is None or len(items) != len(target.elts):
                items = (UNKNOWN_BINDING,) * len(target.elts)
            for child, item in zip(target.elts, items):
                yield from self._target_bindings(child, item)
        else:
            for name in self._collect_names(target):
                yield name, binding

    def _bind_name(self, name: str, binding: Binding) -> None:
        # Replacing an object also replaces its tracked attributes. Acquisitions
        # remain in self.records, and independent aliases keep their identities.
        for child in self.current_scope.attribute_children.get(name, ()):
            self.current_scope.by_name[child] = UNKNOWN_BINDING
        parts = name.split(".")
        for size in range(1, len(parts)):
            self.current_scope.attribute_children.setdefault(".".join(parts[:size]), set()).add(name)
        self.current_scope.by_name[name] = binding
        for record in binding.records:
            if record.name is None:
                record.name = name

    def _binding_from_expr(self, expr: ast.AST) -> Binding:
        if isinstance(expr, (ast.Call, ast.IfExp, ast.ListComp, ast.SetComp, ast.Await)):
            return self.expression_bindings.get(id(expr), UNKNOWN_BINDING)
        if isinstance(expr, ast.Subscript):
            binding = self._binding_from_expr(expr.value)
            index = self._index(binding, expr.slice)
            members = self.current_scope.flow.members(binding)
            if index is not None and binding.mutable and self._literal_index(expr.slice) >= 0:
                # A fixed position in an accumulating list may name an earlier
                # iteration, even when this is the first write at that site.
                for entry in self.current_scope.loop_entries:
                    if binding in entry.by_name.values():
                        before = entry.members(binding)
                        if before is None or index >= len(before):
                            return UNKNOWN_BINDING
            return members[index] if members and index is not None else UNKNOWN_BINDING
        if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
            items = []
            for item in expr.elts:
                if isinstance(item, ast.Starred):
                    expanded = self.current_scope.flow.members(self._binding_from_expr(item.value))
                    if expanded is None or len(items) + len(expanded) > MAX_GROUP_MEMBERS:
                        return UNKNOWN_BINDING
                    items.extend(expanded)
                else:
                    items.append(self._binding_from_expr(item))
            return Binding(
                items=tuple(items),
                ordered=not isinstance(expr, ast.Set),
                mutable=not isinstance(expr, ast.Tuple),
            )
        if isinstance(expr, ast.NamedExpr):
            return self._binding_from_expr(expr.target)
        if isinstance(expr, (ast.Name, ast.Attribute)):
            name = self._dotted_name(expr)
            binding = self._lookup_execution_binding(name) if name is not None else None
            if binding is not None:
                return binding
            if isinstance(expr, ast.Attribute) and expr.attr in CAPTURED_METHODS:
                receiver = self._binding_from_expr(expr.value)
                if ((receiver.stack in {"ExitStack", "AsyncExitStack"} and expr.attr in STACK_METHODS)
                        or receiver.stack == "TaskGroup" and expr.attr == "create_task"
                        or receiver.deadline is not None and expr.attr == "reschedule"
                        or (receiver.mutable and expr.attr in COLLECTION_METHODS)
                        or any(expr.attr in RELEASE_METHODS[r.kind] for r in receiver.records)):
                    return Binding(method=(receiver, expr.attr))
            symbol = self._qualified_reference(expr)
            return Binding(symbol=symbol) if symbol is not None else UNKNOWN_BINDING
        return UNKNOWN_BINDING

    def _collect_names(self, node: ast.AST) -> list[str]:
        if isinstance(node, ast.Starred):
            return self._collect_names(node.value)
        if isinstance(node, (ast.Tuple, ast.List)):
            names: list[str] = []
            for elt in node.elts:
                names.extend(self._collect_names(elt))
            return names
        if isinstance(node, ast.Name):
            return [node.id]
        if isinstance(node, ast.Attribute):
            dotted = self._dotted_name(node)
            return [dotted] if dotted else []
        return []

    # Calls/releases -----------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        sig = self._call_signature(node)
        if sig in TARGET_SIGS:
            if sig == ("socket", "socketpair"):
                # A socketpair allocates two independently owned descriptors.
                self.expression_bindings[id(node)] = Binding(items=tuple(
                    self._acquire("socket_handle", node.lineno)
                    for _ in range(2)
                ))
            else:
                self.expression_bindings[id(node)] = self._acquire(TARGET_SIGS[sig], node.lineno)
        elif sig in TASK_SUPERVISOR_SIGS:
            self.expression_bindings[id(node)] = self._supervisor_binding(node, sig[1])
        elif sig in {("asyncio", "ensure_future"), ("asyncio", "shield")}:
            name = "obj" if sig[1] == "ensure_future" else "arg"
            allowed = {name, "loop"} if sig[1] == "ensure_future" else {name}
            argument = self._first_argument(node, name, allowed, max_positional=1)
            if argument is not None:
                child = self._schedule(self._binding_from_expr(argument), node.lineno)
                self.expression_bindings[id(node)] = (
                    Binding(awaited=(child,), future=True) if sig[1] == "shield" else child
                )
        elif sig == ("asyncio", "TaskGroup"):
            if not node.args and not node.keywords:
                self.expression_bindings[id(node)] = Binding(items=(), stack="TaskGroup")
        elif sig in {("asyncio", "timeout"), ("asyncio", "timeout_at")}:
            name = "delay" if sig[1] == "timeout" else "when"
            argument = self._first_argument(node, name, {name}, max_positional=1)
            if argument is not None:
                self.expression_bindings[id(node)] = Binding(
                    deadline=not (isinstance(argument, ast.Constant) and argument.value is None))
        elif sig in {("contextlib", "ExitStack"), ("contextlib", "AsyncExitStack")}:
            if not node.args and not node.keywords:
                self.expression_bindings[id(node)] = Binding(items=(), stack=sig[1])
        elif sig in {("contextlib", "closing"), ("contextlib", "nullcontext")}:
            keyword = "thing" if sig[1] == "closing" else "enter_result"
            argument = self._first_argument(node, keyword, {keyword}, max_positional=1)
            self.expression_bindings[id(node)] = Binding(
                context=self._binding_from_expr(argument) if argument is not None else UNKNOWN_BINDING,
                closes_context=sig[1] == "closing",
            )
        else:
            callee = self._binding_from_expr(node.func)
            for possible in callee.possible:
                self.current_scope.flow.replace(possible, None)
                if possible.deadline is not None:
                    self.current_scope.flow.deadlines[possible] = True
            captured = callee.method
            if captured and captured[0].stack:
                self._stack_call(captured[0], node, captured[1])
            elif captured and captured[0].deadline is not None:
                argument = self._first_argument(node, "when", {"when"}, max_positional=1)
                if argument is not None:
                    self.current_scope.flow.deadlines[captured[0]] = not (
                        isinstance(argument, ast.Constant) and argument.value is None)
            elif captured and captured[0].mutable:
                self._collection_call(captured[0], node, captured[1])
            elif captured and isinstance(node.func, ast.Name) and not node.args and not node.keywords:
                self._release_method(*captured)
            else:
                if isinstance(node.func, ast.Attribute):
                    receiver = self._binding_from_expr(node.func.value)
                    for possible in receiver.possible:
                        self.current_scope.flow.replace(possible, None)
                        if possible.deadline is not None:
                            self.current_scope.flow.deadlines[possible] = True
                    if receiver.mutable:
                        self._collection_call(receiver, node, node.func.attr)
                # An unknown callee can remove elements through a list alias.
                # This includes unbound calls such as list.clear(tasks).
                safe = (isinstance(node.func, ast.Name) and node.func.id in {"len", "bool", "print"}
                        and self._lookup_symbol_binding(node.func.id) is None)
                if not safe:
                    for arg in (*node.args, *(kw.value for kw in node.keywords)):
                        if isinstance(arg, (ast.Name, ast.Attribute)):
                            value = self._binding_from_expr(arg)
                            for possible in value.possible:
                                self.current_scope.flow.replace(possible, None)
                                if possible.deadline is not None:
                                    self.current_scope.flow.deadlines[possible] = True
                            if value.mutable or value.stack:
                                self.current_scope.flow.replace(value, None)
                            if value.deadline is not None:
                                self.current_scope.flow.deadlines[value] = True
        self._handle_release(node)

    @staticmethod
    def _drain_stack(flow: Flow, stack: Binding) -> None:
        # A nested stack can receive new callbacks after it is registered.
        # Drain its current contents, clearing before descent to bound cycles.
        pending = [stack]
        while pending:
            current = pending.pop()
            if current.stack:
                registered = flow.registrations(current)
                if registered is not None:
                    pending.extend(registered)
                    flow.replace(current, ())
            else:
                flow.pending.difference_update(current.records)
                if current.bulk:
                    flow.repeated.difference_update(current.records)

    def _register(self, stack: Binding, cleanup: Binding) -> None:
        flow = self.current_scope.flow
        current = flow.registrations(stack)
        if current is not None and len(current) < MAX_GROUP_MEMBERS:
            flow.replace(stack, current + (cleanup,), append=True)

    def _stack_call(self, stack: Binding, node: ast.Call, method: str) -> None:
        flow = self.current_scope.flow
        if flow.registrations(stack) is None:
            return
        if stack.stack == "TaskGroup":
            # Only the active native async context guarantees joining these
            # children. A constructor or another task group cannot adopt an
            # independently scheduled task.
            argument = self._first_argument(node, "coro", {"coro", "name", "context", "eager_start"},
                                            max_positional=1)
            if method == "create_task" and stack in flow.task_groups and argument is not None:
                child = self._binding_from_expr(argument)
                if not child.future:
                    task = self._schedule(child, node.lineno)
                    self._register(stack, task)
                    self.expression_bindings[id(node)] = task
            return
        if not node.args and not node.keywords:
            if method == "close" and stack.stack == "ExitStack":
                self._drain_stack(flow, stack)
            elif method == "aclose" and stack.stack == "AsyncExitStack":
                # The coroutine sees the registrations at await time.
                self.expression_bindings[id(node)] = Binding(async_stack_op=(stack, None))
            elif method == "pop_all":
                moved = Binding(stack=stack.stack, items=flow.registrations(stack))
                flow.replace(stack, ())
                self.expression_bindings[id(node)] = moved
            return
        if len(node.args) != 1 or node.keywords or isinstance(node.args[0], ast.Starred):
            return
        value = self._binding_from_expr(node.args[0])
        if method in {"enter_async_context", "push_async_exit"}:
            if stack.stack == value.stack == "AsyncExitStack":
                if method == "enter_async_context":
                    self.expression_bindings[id(node)] = Binding(async_stack_op=(stack, value))
                else:
                    self._register(stack, value)
                    self.expression_bindings[id(node)] = value
            return
        if method in {"callback", "push_async_callback"} and value.method:
            # Capture the bound receiver now. Reassigning its name later
            # cannot retarget this callback.
            handle, release = value.method
            self.expression_bindings[id(node)] = value
            if method == "push_async_callback":
                if stack.stack == handle.stack == "AsyncExitStack" and release == "aclose":
                    self._register(stack, handle)
                return
            if handle.stack == "ExitStack" and release == "close":
                self._register(stack, handle)
                return
            records = frozenset(r for r in handle.records if release in RELEASE_METHODS[r.kind])
        elif method in {"enter_context", "push"}:
            handle = value.context if value.context is not None else value
            self.expression_bindings[id(node)] = handle if method == "enter_context" else value
            if value.context is not None:
                if not value.closes_context:
                    return
                records = frozenset(r for r in handle.records if "close" in RELEASE_METHODS[r.kind])
            else:
                records = frozenset(r for r in handle.records
                                    if r.kind in {"file_handle", "socket_handle", "popen_handle"})
            if handle.stack == "ExitStack":
                self._register(stack, handle)
                return
        else:
            return
        if records:
            self._register(stack, Binding(records))

    def _collection_call(self, receiver: Binding, node: ast.Call, method: str) -> None:
        flow = self.current_scope.flow
        members = flow.members(receiver)
        if method == "clear" and not node.args and not node.keywords:
            flow.replace(receiver, ())
        elif members is None:
            return
        elif (method == ("append" if receiver.ordered else "add") and len(node.args) == 1
              and not isinstance(node.args[0], ast.Starred) and not node.keywords
              and len(members) < MAX_GROUP_MEMBERS):
            item = self._binding_from_expr(node.args[0])
            flow.replace(receiver, members + (item,), append=True)
        elif method == "extend" and receiver.ordered and len(node.args) == 1 and not node.keywords:
            extra = flow.members(self._binding_from_expr(node.args[0]))
            if extra is not None and len(members) + len(extra) <= MAX_GROUP_MEMBERS:
                flow.replace(receiver, members + extra, append=True)
            else:
                flow.replace(receiver, None)
        elif method == "pop" and len(node.args) <= 1 and not node.keywords:
            index = self._index(receiver, node.args[0] if node.args else ast.Constant(value=-1))
            if index is not None:
                self.expression_bindings[id(node)] = members[index]
                flow.replace(receiver, members[:index] + members[index + 1:])
            else:
                flow.replace(receiver, None)
        elif method == "copy" and not node.args and not node.keywords:
            self.expression_bindings[id(node)] = Binding(items=members, mutable=True, ordered=receiver.ordered)
        elif method not in {"count", "index"}:
            flow.replace(receiver, None)

    def visit_Await(self, node: ast.Await) -> None:
        self.generic_visit(node)
        binding = self._binding_from_expr(node.value)
        if binding.async_stack_op is not None:
            stack, nested = binding.async_stack_op
            if nested is None:
                self._drain_stack(self.current_scope.flow, stack)
            else:
                self._register(stack, nested)
                self.expression_bindings[id(node)] = nested
        self._release_awaitable(binding)

    def _handle_release(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name):
            binding = self._lookup_execution_binding(func.id)
            if binding is not None:
                self._release_records(binding.releases)
        if isinstance(func, ast.Attribute):
            binding = self._binding_from_expr(func.value)
            if binding.records:
                self._release_method(binding, func.attr)
            elif func.attr == "cancel" and binding.cancel_children:
                self._release_awaitable(binding, cancelled=True)
            elif self.current_scope.kind == "function":
                # A closure releasing an enclosing-scope resource: that
                # release happens only if and when this function is called.
                name = self._dotted_name(func.value)
                outer = self._lookup_symbol_binding(name) if name is not None else None
                if outer is not None:
                    if outer is not binding and outer.stack and func.attr == "pop_all":
                        self.current_scope.detaches.add(outer)
                    self.current_scope.flow.deferred.update(
                        record for record in outer.records if func.attr in RELEASE_METHODS[record.kind]
                    )

    def _release_method(self, binding: Binding, method: str) -> None:
        flow = self.current_scope.flow
        for record in binding.records:
            if method in RELEASE_METHODS[record.kind]:
                flow.pending.discard(record)
                if binding.bulk:
                    flow.repeated.discard(record)

    def _release_records(self, records: tuple[ResourceRecord, ...]) -> None:
        """Calling a closure releases what it releases, in this frame or later."""
        if not records:
            return
        scope = self.current_scope
        for record in records:
            if scope.kind != "function" or record in scope.acquired:
                scope.flow.pending.discard(record)
            else:
                scope.flow.deferred.add(record)

    def _first_argument(
        self, node: ast.Call, name: str, allowed_keywords: set[str], *, max_positional: int
    ) -> Optional[ast.AST]:
        if len(node.args) > max_positional or any(isinstance(arg, ast.Starred) for arg in node.args):
            return None
        if any(kw.arg not in allowed_keywords for kw in node.keywords):
            return None
        keywords = {kw.arg: kw.value for kw in node.keywords}
        if node.args:
            return None if name in keywords else node.args[0]
        return keywords.get(name)

    def _supervisor_binding(self, node: ast.Call, name: str) -> Binding:
        children: list[Binding] = []
        if name == "gather":
            if any(kw.arg != "return_exceptions" for kw in node.keywords):
                return UNKNOWN_BINDING
            for arg in node.args:
                if isinstance(arg, ast.Starred):
                    items = self.current_scope.flow.members(self._binding_from_expr(arg.value))
                    if items is None:
                        return UNKNOWN_BINDING
                    children.extend(items)
                else:
                    children.append(self._binding_from_expr(arg))
        elif name == "wait_for":
            argument = self._first_argument(node, "fut", {"fut", "timeout"}, max_positional=2)
            timeout_keywords = sum(kw.arg == "timeout" for kw in node.keywords)
            if (len(node.args) == 2) + timeout_keywords != 1:
                return UNKNOWN_BINDING
            if argument is not None:
                child = self._binding_from_expr(argument)
                timeout = node.args[1] if len(node.args) == 2 else next(
                    kw.value for kw in node.keywords if kw.arg == "timeout")
                if not (isinstance(timeout, ast.Constant) and timeout.value is None):
                    return Binding(awaited=(), timeout_child=child)
                children.append(child)
        elif name == "wait":
            argument = self._first_argument(node, "fs", {"fs", "timeout", "return_when"}, max_positional=1)
            options = {kw.arg: kw.value for kw in node.keywords}
            timeout = options.get("timeout")
            completion = options.get("return_when")
            # wait() returns pending tasks on timeout / early completion. Unlike
            # wait_for(), it does not cancel them. Unknown options cannot prove a join.
            full_join = (
                (timeout is None or isinstance(timeout, ast.Constant) and timeout.value is None)
                and (completion is None or self._reference_signature(completion) == ("asyncio", "ALL_COMPLETED"))
            )
            if argument is not None and full_join:
                # wait() is lazy. Unlike gather(*tasks), it sees the mutable
                # collection when its coroutine starts, not at construction.
                return Binding(awaited=(), wait_group=self._binding_from_expr(argument))
        return Binding(awaited=tuple(children), cancel_children=name == "gather", future=name == "gather")

    def _release_awaitable(self, binding: Binding, *, cancelled: bool = False) -> None:
        scope = self.current_scope
        cancelled = cancelled or any(scope.flow.deadlines.get(owner, owner.deadline)
                                     for owner in scope.timeout_contexts)
        pending = [(binding, cancelled)]
        seen: set[tuple[int, bool]] = set()
        while pending:
            current, cancellation = pending.pop()
            key = id(current), cancellation
            if key in seen:
                continue
            seen.add(key)
            flow = self.current_scope.flow
            for record in current.records:
                if record.kind == "asyncio_task":
                    flow.pending.discard(record)
                    if current.bulk:
                        flow.repeated.discard(record)
            if current.wait_group is not None and not cancellation:
                items = flow.members(current.wait_group)
                # wait() accepts Tasks/Futures, not wait_for/wait coroutines.
                if items and not any(item.awaited is not None and not item.future for item in items):
                    pending.extend((item, False) for item in items)
            # A collection itself is not awaitable. Only an actual supervisor
            # observes its recorded children; shared DAGs are traversed once.
            if current.awaited is not None and (not cancellation or current.cancel_children):
                pending.extend((item, cancellation) for item in current.awaited)
            if current.timeout_child is not None and not cancellation:
                # A finite wait can finish by cancelling its child. Only
                # obligations covered on that path are unconditionally joined.
                # shield() deliberately stops that propagation.
                pending.append((current.timeout_child, True))

    def _schedule(self, child: Binding, lineno: int) -> Binding:
        if child.future:
            return child
        task = self._acquire("asyncio_task", lineno)
        # Cancellation before the task starts does not execute its coroutine.
        task.awaited = (child,)
        return task

    # Helpers ------------------------------------------------------------
    def _acquire(self, kind: str, lineno: int) -> Binding:
        rec = ResourceRecord(None, kind, lineno)
        self.records.append(rec)
        self.current_scope.acquired.add(rec)
        self.current_scope.flow.pending.add(rec)
        return Binding(frozenset({rec}), future=kind == "asyncio_task")

    def _call_signature(self, call: ast.Call) -> Optional[tuple[Optional[str], str]]:
        return self._reference_signature(call.func)

    def _reference_signature(self, func: ast.AST) -> Optional[tuple[Optional[str], str]]:
        symbol = self._qualified_reference(func)
        if symbol is not None and "." in symbol:
            module, name = symbol.rsplit(".", 1)
            return (module, name)
        return None

    def _qualified_reference(self, expr: ast.AST) -> Optional[str]:
        if isinstance(expr, ast.Name):
            binding = self._lookup_symbol_binding(expr.id)
            if binding is not None:
                return binding.symbol
            return "builtins.open" if expr.id == "open" else None
        if isinstance(expr, ast.Attribute):
            dotted = self._dotted_name(expr)
            binding = self._lookup_symbol_binding(dotted) if dotted is not None else None
            if binding is not None:
                return binding.symbol
            base = self._qualified_reference(expr.value)
            if base is None:
                return None
            return f"{base}.{expr.attr}"
        if isinstance(expr, ast.Call):
            # Only a known Path constructor gives meaning to chained .open().
            # An arbitrary factory with a similar name is not a stdlib object.
            symbol = self._qualified_reference(expr.func)
            if symbol in {"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"}:
                return "pathlib.Path"
        return None

    def _dotted_name(self, expr: ast.expr) -> Optional[str]:
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute):
            base = self._dotted_name(expr.value)
            if base:
                return f"{base}.{expr.attr}"
        return None


def collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    if root.is_file() and root.suffix == ".py":
        return [root]
    for path in root.rglob("*.py"):
        # The caller selects the root. Names above it must not exclude the
        # entire project (for example, a checkout stored under /build).
        if any(part in IGNORED_PARTS for part in path.relative_to(root).parts):
            continue
        files.append(path)
    return files


def scan_file(path: Path, root: Path) -> list[tuple[Path, ResourceRecord]]:
    """Return (display_path, unreleased record) findings for one file."""
    try:
        # Let Python's parser honor encoding cookies and UTF-8 BOMs. Decoding
        # as UTF-8 first rejects valid Python before lifecycle analysis starts.
        text = path.read_bytes()
    except OSError as e:
        print(f"WARN: Could not read {path}: {e}", file=sys.stderr)
        return []
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        print(f"WARN: Syntax error in {path}: {e}", file=sys.stderr)
        return []
    analyzer = Analyzer(tree)
    analyzer.visit(tree)
    display: Path
    try:
        display = path.relative_to(root)
    except ValueError:
        display = path
    records = sorted(analyzer.records, key=lambda r: (r.lineno, r.kind, r.name or ""))
    return [(display, rec) for rec in records if not rec.released]


def analyze(path: Path, root: Path) -> list[str]:
    issues: list[str] = []
    for display, rec in scan_file(path, root):
        template = MESSAGE_TEMPLATES.get(rec.kind, "Resource not released")
        subject = rec.name or rec.kind
        message = template.format(name=subject)
        issues.append(f"{display}:{rec.lineno}\t{rec.kind}\t{message}")
    return issues


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: resource_lifecycle_py.py <project_dir>", file=sys.stderr)
        sys.exit(2)
    root = Path(sys.argv[1])
    issues: list[str] = []
    for path in sorted(collect_files(root), key=lambda p: str(p)):
        issues.extend(analyze(path, root))
    if issues:
        print("\n".join(issues))


_SEVERITY = {
    "file_handle": "critical",
    "socket_handle": "warning",
    "popen_handle": "warning",
    "asyncio_task": "warning",
}


def run(ctx: RunContext) -> Iterable[dict]:
    cwd = Path.cwd()
    for path in ctx.files:
        if path.suffix.lower() != ".py":
            continue
        for display, rec in scan_file(path, cwd):
            template = MESSAGE_TEMPLATES.get(rec.kind, "Resource not released")
            yield {
                "rule": f"python.lifecycle.{rec.kind}",
                "path": str(display),
                "line": rec.lineno,
                "layer": "lifecycle",
                "lang": "python",
                "severity": _SEVERITY.get(rec.kind, "warning"),
                "message": template.format(name=rec.name or rec.kind),
            }


def _collect_unreleased(code: str) -> list[ResourceRecord]:
    tree = ast.parse(code)
    analyzer = Analyzer(tree)
    analyzer.visit(tree)
    return [rec for rec in analyzer.records if not rec.released]


def _selftest_unclosed_file() -> None:
    code = "def f():\n    handle = open('data.txt')\n    return handle\n"
    leaks = _collect_unreleased(code)
    assert len(leaks) == 1, leaks
    assert leaks[0].kind == "file_handle"
    assert leaks[0].name == "handle"
    assert leaks[0].lineno == 2


def _selftest_with_suppression() -> None:
    code = "def f():\n    with open('data.txt') as handle:\n        return handle.read()\n"
    assert not _collect_unreleased(code)


def _selftest_close_suppression() -> None:
    code = "def f():\n    handle = open('data.txt')\n    handle.close()\n"
    assert not _collect_unreleased(code)


def _selftest_task_await_suppression() -> None:
    code = "import asyncio\n\nasync def main():\n    task = asyncio.create_task(work())\n    await task\n"
    assert not _collect_unreleased(code)


def _selftest_run_finds_leak(tmp_prefix: str = "ubs_core_lifecycle_py_") -> None:
    import tempfile

    code = "import socket\nsock = socket.socket()\n"
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmp:
        target = Path(tmp) / "leak.py"
        target.write_text(code, encoding="utf-8")
        findings = list(run(RunContext(lang="python", files=[target])))
    assert len(findings) == 1, findings
    assert findings[0]["rule"] == "python.lifecycle.socket_handle"
    assert findings[0]["line"] == 2
    assert findings[0]["severity"] == "warning"


SELF_TESTS: tuple[tuple[str, callable], ...] = (
    ("unclosed_file_leak", _selftest_unclosed_file),
    ("with_suppression", _selftest_with_suppression),
    ("close_suppression", _selftest_close_suppression),
    ("task_await_suppression", _selftest_task_await_suppression),
    ("run_finds_leak", _selftest_run_finds_leak),
)

register(_RegistryAnalyzer(layer="lifecycle", lang="python", name="lifecycle_py", run=run, selftests=SELF_TESTS))
