"""ubs_core.py_detectors.index_arithmetic — category 3 index arithmetic (GH self-scan).

Replaces the line regex that used to live in ``ubs_core.py_patterns.foundations``
(``\\[\\s*name\\s*[+-]\\s*digits\\s*\\]`` — legacy ubs-python.sh 10786-10791). The
regex matched the *shape* `x[i + 1]` and nothing else, so it reported every
guarded neighbour lookup a text scanner performs:

    if i + 1 < len(line) and line[i + 1] == '/':      # bound checked inline
    for idx, _ in enumerate(lines, start=1): lines[idx - 1]   # 1-based idiom

Both are in-bounds by construction. On the ubs tree itself the regex produced
224 warnings, all of them guarded — the rule was measuring "does this project
scan text", not "can this index go out of range".

This port keeps the legacy shape (an identifier plus or minus an integer
literal, directly inside a subscript) and the legacy severity ladder, and adds
the missing question: *is the offset bounded?* An access is treated as guarded
when any of these hold:

1. **A bounding comparison is in scope.** Every enclosing ``if`` / ``while`` /
   ``assert`` test, conditional expression, comprehension filter, and every
   earlier operand of the enclosing boolean expression is checked using its
   guaranteed outcome (true for ``and``, false for ``or``). A comparison in
   an arbitrary call argument or only one possible true ``or`` branch does
   not establish a bound.
   ``i + 1 < len(line)`` and ``0 <= idx - 1`` guard a forward and a backward
   offset respectively; ``idx == 0 or …`` and a bare ``if idx:`` are the
   equality and truthiness forms of a lower bound.
2. **The loop supplies the bound.** ``for i in range(len(x) - 1)`` covers
   ``x[i + 1]``; ``for i in range(1, n)`` covers ``x[i - 1]``; and
   ``for i, v in enumerate(seq, start=1)`` covers ``seq[i - 1]`` — the offset
   exactly undoes the ``start``.
3. **An early exit removed the bad case.** ``if start <= 0: break`` (or
   ``continue`` / ``return`` / ``raise``) earlier in the same block means the
   surviving path knows ``start > 0``.
4. **IndexError is handled.** The access sits under a ``try`` whose handlers
   name ``IndexError``, ``LookupError`` or a bare ``except``.
5. **A private nonempty sequence supplies a bisect predecessor.** An exact
   ``i = bisect_right(seq, value)`` followed by ``seq[i - 1]`` is in bounds
   when ``seq`` is a locally constructed nonempty list/tuple that is neither
   mutated nor exposed to other code. The insertion point is in ``[0, n]``;
   its predecessor is in the valid Python index range ``[-1, n - 1]``.
   Empty sequences, shadowed bisect functions, optional bounds and aliases
   are deliberately outside this proof.
6. **A private list collects bounded enumerate indices.** A fresh list whose
   only writes append the unchanged index from a one-based enumerate loop
   retains that lower bound when iterated later. Rebinding, escaping the list,
   shadowing enumerate or changing the index invalidates the proof.

A negative index is not an IndexError in Python (``x[-1]`` wraps), but it is
still a logic bug, so an unguarded ``x[i - 1]`` under a plain
``enumerate(seq)`` is reported exactly as legacy did.

Ladder (legacy 10786-10791), on the project-wide count of unguarded lines:
    warning > 12  "Array index arithmetic - verify bounds"
    info    > 0   "Index arithmetic present - review"
The info tier gets its own id, ``py.collections.index-arithmetic-info``,
mirroring ``ruby.collections.index-arithmetic-info``.
"""
from __future__ import annotations

import ast
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Sequence

from ubs_core.suppression import SourceSuppressions

RULES = (
    ("py.collections.index-arithmetic", 3,
     "Array index arithmetic - verify bounds", "warning",
     "Check the offset against len() before indexing"),
    ("py.collections.index-arithmetic-info", 3,
     "Index arithmetic present - review", "info", ""),
)

# Legacy ladder (ubs-python.sh 10786-10791): warning above 12, else info.
WARNING_ABOVE = 12

_UPPER_OPS = (ast.Lt, ast.LtE)
_LOWER_OPS = (ast.Gt, ast.GtE)
_EQ_OPS = (ast.Eq, ast.NotEq)

# `except IndexError` / `except LookupError` / bare `except` all absorb an
# out-of-range subscript.
_INDEX_ERRORS = frozenset({"IndexError", "LookupError", "Exception", "BaseException"})


def _offset(slice_node: ast.AST) -> tuple[str, int] | None:
    """(index name, signed offset) for the legacy `name ± int` slice shape."""
    if not isinstance(slice_node, ast.BinOp):
        return None
    if not isinstance(slice_node.op, (ast.Add, ast.Sub)):
        return None
    name, const = slice_node.left, slice_node.right
    if not isinstance(name, ast.Name):
        return None
    if not (isinstance(const, ast.Constant) and isinstance(const.value, int)
            and not isinstance(const.value, bool)):
        return None
    delta = const.value if isinstance(slice_node.op, ast.Add) else -const.value
    return name.id, delta


def _mentions(node: ast.AST, name: str) -> bool:
    return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node))


def _implies_nonzero(node: ast.AST, name: str, *, when_false: bool = False) -> bool:
    """Does this test's outcome imply `name` is non-zero?

    `if i:` implies it when the test is true; `if not i: return` implies it on
    the path where the test is false. Only a *direct* boolean operand counts —
    `if x[i - 1]:` tests the element, not the index, and is not a guard.
    """
    if isinstance(node, ast.Name):
        return not when_false and node.id == name
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _implies_nonzero(node.operand, name, when_false=not when_false)
    if isinstance(node, ast.BoolOp):
        # `a and b` true ⇒ every operand true; `a or b` false ⇒ every operand false.
        if isinstance(node.op, ast.And) and not when_false:
            return any(_implies_nonzero(v, name) for v in node.values)
        if isinstance(node.op, ast.Or) and when_false:
            return any(_implies_nonzero(v, name, when_false=True) for v in node.values)
    return False


def _in_true_branch(parent: ast.AST, child: ast.AST) -> bool:
    """Is `child` on the path taken when `parent`'s test is true?"""
    if isinstance(parent, ast.IfExp):
        return child is parent.body
    body = getattr(parent, "body", None)
    return isinstance(body, list) and any(stmt is child for stmt in body)


def _compare_bounds(
    node: ast.AST, name: str, want_upper: bool, *, negate: bool = False, offset: int = 1
) -> bool:
    """Does this test's known outcome imply a bound on the wanted side?

    ``negate`` flips the sense of every comparison, for the early-exit idiom:
    after ``if start <= 0: break`` the surviving path knows ``start > 0``.
    """
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _compare_bounds(node.operand, name, want_upper, negate=not negate, offset=offset)
    if isinstance(node, ast.BoolOp):
        bounds = [_compare_bounds(value, name, want_upper, negate=negate, offset=offset)
                  for value in node.values]
        # A true AND or false OR proves every operand's outcome. A true OR
        # or false AND can be explained by any operand, so every alternative
        # must imply the bound before the compound test can prove it.
        every_outcome = isinstance(node.op, ast.And) != negate
        return bool(bounds) and (any(bounds) if every_outcome else all(bounds))
    if not isinstance(node, ast.Compare):
        return False
    operands = [node.left] + list(node.comparators)
    bounds = []
    for i, op in enumerate(node.ops):
        # `operands` is built one longer than `ops` — ubs:ignore[py.collections.index-arithmetic]
        left, right = operands[i], operands[i + 1]
        left_has, right_has = _mentions(left, name), _mentions(right, name)
        if left_has == right_has:
            bounds.append(False)
            continue
        if isinstance(op, _EQ_OPS):
            # Only excluding zero gives the existing predecessor bound.
            # Equality to an arbitrary integer does not bound a sequence.
            other = right if left_has else left
            indexed = left if left_has else right
            bounds.append(not want_upper and offset == 1 and isinstance(indexed, ast.Name)
                          and isinstance(other, ast.Constant)
                          and type(other.value) is int and other.value == 0
                          and isinstance(op, ast.NotEq) != negate)
            continue
        upper_op = isinstance(op, _UPPER_OPS)
        if not upper_op and not isinstance(op, _LOWER_OPS):
            bounds.append(False)
            continue
        if negate:
            upper_op = not upper_op
        # left < right bounds `left` from above and `right` from below.
        bounds.append((left_has and upper_op == want_upper) or (
            right_has and upper_op != want_upper
        ))
    # A false chained comparison does not identify which comparison failed.
    return bool(bounds) and (all(bounds) if negate else any(bounds))


_TERMINATORS = (ast.Break, ast.Continue, ast.Return, ast.Raise)
# Pattern-matching nodes exist only on Python >= 3.10; ubs still runs helpers
# on 3.9 (macOS /usr/bin/python3), where a bare ast.MatchAs raises
# AttributeError. An empty tuple makes isinstance() simply False there.
_NAMED_PATTERNS = tuple(getattr(ast, n) for n in ("MatchAs", "MatchStar") if hasattr(ast, n))
_MAPPING_PATTERNS = tuple(getattr(ast, n) for n in ("MatchMapping",) if hasattr(ast, n))


@lru_cache(maxsize=2048)
def _rebinds(node: ast.AST, name: str) -> bool:
    return any(
        isinstance(part, ast.Name) and part.id == name and isinstance(part.ctx, (ast.Store, ast.Del))
        or _string_binding(part, name)
        for part in ast.walk(node)
    )


@lru_cache(maxsize=2048)
def _fallthrough_rebinds(node: ast.AST, name: str) -> bool:
    if isinstance(node, ast.If):
        if _rebinds(node.test, name):
            return True
        for block in (node.body, node.orelse):
            if block and isinstance(block[-1], _TERMINATORS):
                continue
            if any(_fallthrough_rebinds(stmt, name) for stmt in block):
                return True
        return False
    return _rebinds(node, name)


def _rebound_before(node: ast.AST, ancestor: ast.AST, name: str, parents, *, fresh_header=False) -> bool:
    """Conservatively reject stores between a guard and the selected lookup."""
    child = node
    while child is not ancestor:
        parent = parents.get(child)
        if parent is None:
            return True
        for field, value in ast.iter_fields(parent):
            if (isinstance(parent, (ast.Assign, ast.AnnAssign)) and field in ('targets', 'target')
                    or isinstance(parent, ast.AugAssign) and field == 'target' and isinstance(value, ast.Name)):
                continue  # The assigned name changes after its RHS is evaluated.
            # An ancestor's header supplies the fresh guard/loop binding.
            # Only statements inside its selected branch can invalidate it.
            if fresh_header and parent is ancestor and field not in ('body', 'orelse', 'finalbody'):
                continue
            if value is child:
                break
            if isinstance(value, list):
                if isinstance(parent, ast.If) and field in ('body', 'orelse') \
                        and not any(entry is child for entry in value):
                    continue  # The other branch did not execute on this path.
                for entry in value:
                    if entry is child:
                        break
                    if isinstance(entry, ast.AST) and _fallthrough_rebinds(entry, name):
                        return True
                if any(entry is child for entry in value):
                    break
            elif isinstance(value, ast.AST) and _rebinds(value, name):
                return True
        child = parent
    return False


def _early_exit_bounds(block: list[ast.stmt], upto: ast.AST,
                       name: str, want_upper: bool, offset: int) -> bool:
    """A preceding statement in this block establishes the bound.

    Two shapes: `if <out of range>: break` (or continue/return/raise), whose
    surviving path knows the negation, and `assert <in range>`, which states
    the bound directly.
    """
    bounded = False
    for stmt in block:
        if stmt is upto:
            return bounded
        changes_index = _rebinds(stmt, name)
        if isinstance(stmt, ast.Assert):
            if changes_index:
                bounded = False
            elif (_compare_bounds(stmt.test, name, want_upper, offset=offset)
                    or (not want_upper and offset == 1 and _implies_nonzero(stmt.test, name))):
                bounded = True
            continue
        if (isinstance(stmt, ast.If) and not stmt.orelse and stmt.body
                and isinstance(stmt.body[-1], _TERMINATORS)):
            # Recording a diagnostic before `continue` does not leave a
            # fall-through path. Stores inside that exiting body cannot
            # change the surviving index, but stores in the test can.
            test_changes_index = _rebinds(stmt.test, name)
            if test_changes_index:
                bounded = False
            elif (_compare_bounds(stmt.test, name, want_upper, negate=True, offset=offset)
                or (not want_upper and offset == 1
                    and _implies_nonzero(stmt.test, name, when_false=True))):
                bounded = True
            continue
        if changes_index:
            bounded = False
    return False


def _range_guards(call: ast.Call, want_upper: bool, offset: int) -> bool:
    """`for i in range(...)`: does the range keep `i ± offset` in bounds?"""
    if not (isinstance(call.func, ast.Name) and call.func.id == "range"):
        return False
    args = call.args
    if want_upper:
        # A stop of `len(x) - k` covers a forward offset of at most k.
        stop = args[1] if len(args) >= 2 else (args[0] if args else None)
        if stop is None:
            return False
        if (isinstance(stop, ast.BinOp) and isinstance(stop.op, ast.Sub)
                and isinstance(stop.right, ast.Constant)
                and isinstance(stop.right.value, int)):
            return stop.right.value >= offset
        return False
    # A start of k covers a backward offset of at most k.
    if len(args) < 2:
        return False
    start = args[0]
    return (isinstance(start, ast.Constant) and isinstance(start.value, int)
            and not isinstance(start.value, bool) and start.value >= offset)


def _enumerate_guards(call: ast.Call, want_upper: bool, offset: int) -> bool:
    """`for i, v in enumerate(seq, start=k)`: `seq[i - k]` is exactly in range."""
    if not (isinstance(call.func, ast.Name) and call.func.id == "enumerate"):
        return False
    if want_upper:
        return False  # enumerate never leaves room above the last index
    start: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
    for kw in call.keywords:
        if kw.arg == "start":
            start = kw.value
    if not (isinstance(start, ast.Constant) and isinstance(start.value, int)
            and not isinstance(start.value, bool)):
        return False
    return start.value >= offset


def _handles_index_error(node: ast.Try) -> bool:
    for handler in node.handlers:
        if handler.type is None:
            return True
        names = [handler.type] if not isinstance(handler.type, ast.Tuple) else handler.type.elts
        for entry in names:
            label = entry.attr if isinstance(entry, ast.Attribute) else getattr(entry, "id", "")
            if label in _INDEX_ERRORS:
                return True
    return False


def _guarded(
    node: ast.Subscript,
    name: str,
    delta: int,
    parents: dict[ast.AST, ast.AST],
) -> bool:
    want_upper = delta > 0
    offset = abs(delta)
    child: ast.AST = node
    parent = parents.get(child)
    while parent is not None:
        if isinstance(parent, ast.BoolOp):
            # Short-circuit: only operands evaluated before this one can guard.
            when_false = isinstance(parent.op, ast.Or)
            bounded = False
            for value in parent.values:
                if value is child:
                    break
                if _rebinds(value, name):
                    bounded = False
                if (_compare_bounds(value, name, want_upper, negate=when_false, offset=offset)
                        or (not want_upper and offset == 1
                            and _implies_nonzero(value, name, when_false=when_false))):
                    bounded = True
            if bounded and not _rebound_before(node, child, name, parents):
                return True
        elif isinstance(parent, (ast.If, ast.While, ast.IfExp, ast.Assert)):
            if child is not parent.test and not _rebound_before(node, parent, name, parents, fresh_header=True):
                when_false = not _in_true_branch(parent, child)
                if _compare_bounds(parent.test, name, want_upper, negate=when_false, offset=offset):
                    return True
                if (not want_upper and offset == 1
                        and _implies_nonzero(parent.test, name, when_false=when_false)):
                    return True
        elif isinstance(parent, ast.comprehension):
            # The iterable is evaluated before binding the target or testing
            # any filters. A filter can use only filters evaluated before it.
            if child is not parent.iter and child is not parent.target:
                bounded = _loop_guards(parent.target, parent.iter, name, want_upper, offset)
                for cond in parent.ifs:
                    if _rebinds(cond, name):
                        bounded = False
                    if cond is child:
                        break
                    if not _rebinds(cond, name) and _compare_bounds(cond, name, want_upper, offset=offset):
                        bounded = True
                if bounded:
                    return True
        elif isinstance(parent, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            bounded = False
            for gen in parent.generators:
                if gen is child:
                    # For a filter, this generator has already rebound its
                    # target; for its iterable, the old binding still applies.
                    ancestor = node
                    while ancestor in parents and parents[ancestor] is not gen:
                        ancestor = parents[ancestor]
                    if ancestor is not gen.iter:
                        if _rebinds(gen.target, name):
                            bounded = False
                        for cond in gen.ifs:
                            if _rebinds(cond, name):
                                bounded = False
                            if cond is ancestor:
                                break
                            if not _rebinds(cond, name) and _compare_bounds(cond, name, want_upper, offset=offset):
                                bounded = True
                    break  # Later generators/filters have not run yet.
                if _rebinds(gen.target, name):
                    bounded = _loop_guards(gen.target, gen.iter, name, want_upper, offset)
                for cond in gen.ifs:
                    if _rebinds(cond, name):
                        bounded = False
                    elif _compare_bounds(cond, name, want_upper, offset=offset):
                        bounded = True
            if bounded:
                return True
        elif isinstance(parent, (ast.For, ast.AsyncFor)):
            if (_loop_guards(parent.target, parent.iter, name, want_upper, offset)
                    and not _rebound_before(node, parent, name, parents, fresh_header=True)):
                return True
            if _collected_enumerate_guarded(parent, name, want_upper, offset, parents):
                return True
        elif isinstance(parent, ast.Try):
            if any(stmt is child for stmt in parent.body) and _handles_index_error(parent):
                return True
        for block_name in ("body", "orelse", "finalbody"):
            block = getattr(parent, block_name, None)
            if isinstance(block, list) and any(stmt is child for stmt in block):
                if (_early_exit_bounds(block, child, name, want_upper, offset)
                        and not _rebound_before(node, child, name, parents)):
                    return True
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module,
                               ast.ClassDef, ast.Lambda)):
            break
        child = parent
        parent = parents.get(child)
    return False


def _loop_guards(
    target: ast.AST, iterated: ast.AST, name: str, want_upper: bool, offset: int
) -> bool:
    """Does this loop header bind `name` such that `name ± offset` is in range?"""
    bound_names = {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}
    if name not in bound_names:
        return False
    if not isinstance(iterated, ast.Call):
        return False
    return (_range_guards(iterated, want_upper, offset)
            or _enumerate_guards(iterated, want_upper, offset))


def _sequence_shape(node: ast.AST) -> tuple[type, int] | None:
    """Builtin sequence type and a lower bound on its constructed length."""
    if isinstance(node, (ast.List, ast.Tuple)):
        return type(node), sum(not isinstance(item, ast.Starred) for item in node.elts)
    if isinstance(node, ast.ListComp):
        return ast.List, 0
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _sequence_shape(node.left), _sequence_shape(node.right)
        if left is not None and right is not None and left[0] is right[0]:
            return left[0], left[1] + right[1]
    return None


def _string_binding(node: ast.AST, name: str) -> bool:
    """Bindings whose identifier is stored directly rather than as ast.Name."""
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return any(alias.name == '*' or (alias.asname or alias.name.split('.')[0]) == name
                   for alias in node.names)
    if isinstance(node, ast.arg):
        return node.arg == name
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                         ast.ExceptHandler) + _NAMED_PATTERNS):
        return node.name == name
    if isinstance(node, _MAPPING_PATTERNS):
        return node.rest == name
    return False


def _known_bisect_right(call: ast.AST, root: ast.AST, parents) -> bool:
    """Require an imported standard function with no static rebinding.

    The proof is intentionally conservative about scope: any binder using
    the import's local name rejects it, even in an unrelated child scope.
    """
    if not isinstance(call, ast.Call) or len(call.args) != 2 or call.keywords:
        return False
    if isinstance(call.func, ast.Name):
        name, module = call.func.id, False
    elif (isinstance(call.func, ast.Attribute) and call.func.attr == 'bisect_right'
          and isinstance(call.func.value, ast.Name)):
        name, module = call.func.value.id, True
    else:
        return False
    imports = 0
    module_names = {alias.asname or alias.name
                    for imported in ast.walk(root) if isinstance(imported, ast.Import)
                    for alias in imported.names if alias.name == 'bisect'}
    ancestor_scopes = {root}
    ancestor = parents.get(call)
    while ancestor is not None:
        if isinstance(ancestor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            ancestor_scopes.add(ancestor)
        ancestor = parents.get(ancestor)
    for candidate in ast.walk(root):
        if isinstance(candidate, ast.Name) and candidate.id in module_names:
            use = parents.get(candidate)
            invocation = parents.get(use)
            if not (isinstance(candidate.ctx, ast.Load)
                    and isinstance(use, ast.Attribute) and use.attr == 'bisect_right'
                    and isinstance(use.ctx, ast.Load)
                    and isinstance(invocation, ast.Call) and invocation.func is use):
                return False  # Every alias refers to the same mutable module object.
        if isinstance(candidate, (ast.Import, ast.ImportFrom)):
            for alias in candidate.names:
                if alias.name == '*':
                    return False
                local = alias.asname or alias.name.split('.')[0]
                if local != name:
                    continue
                valid = (isinstance(candidate, ast.Import) and module and alias.name == 'bisect'
                         or isinstance(candidate, ast.ImportFrom) and not module
                         and candidate.level == 0 and candidate.module == 'bisect' and alias.name == 'bisect_right')
                if not valid:
                    return False
                enclosing = parents.get(candidate)
                while enclosing is not None and not isinstance(enclosing, (
                        ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                    enclosing = parents.get(enclosing)
                if enclosing not in ancestor_scopes:
                    return False
                imports += 1
        elif isinstance(candidate, ast.Name) and candidate.id == name and isinstance(candidate.ctx, (ast.Store, ast.Del)):
            return False
        elif _string_binding(candidate, name):
            return False
        elif isinstance(candidate, (ast.Global, ast.Nonlocal)) and name in candidate.names:
            return False
        elif isinstance(candidate, ast.Call) and isinstance(candidate.func, ast.Name) \
                and candidate.func.id in {'exec', 'eval', 'globals', 'locals', 'vars', 'setattr', 'delattr'}:
            return False
    return imports == 1


def _enclosing_function(node: ast.AST, parents):
    parent = parents.get(node)
    while parent is not None:
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            return parent
        parent = parents.get(parent)
    return None


def _collected_enumerate_guarded(loop, name, want_upper, offset, parents) -> bool:
    """A private list can retain a proved lower bound across two loops."""
    if (want_upper or not isinstance(loop, ast.For)
            or not isinstance(loop.target, ast.Name) or loop.target.id != name
            or not isinstance(loop.iter, ast.Name)):
        return False
    scope = _enclosing_function(loop, parents)
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    root = scope
    while root in parents:
        root = parents[root]
    for candidate in ast.walk(root):
        if (_string_binding(candidate, 'enumerate')
                or isinstance(candidate, ast.Name) and candidate.id == 'enumerate'
                and isinstance(candidate.ctx, (ast.Store, ast.Del))):
            return False
    for candidate in ast.walk(scope):
        if (isinstance(candidate, (ast.Global, ast.Nonlocal))
                or isinstance(candidate, ast.Call) and isinstance(candidate.func, ast.Name)
                and candidate.func.id in {'exec', 'eval', 'globals', 'locals', 'vars'}):
            return False
    for candidate in ast.walk(loop):
        if (isinstance(candidate, ast.Name) and candidate.id == name
                and isinstance(candidate.ctx, (ast.Store, ast.Del)) and candidate is not loop.target):
            return False
        if _string_binding(candidate, name):
            return False
    sequence = loop.iter.id
    initializers, appends = [], 0
    for candidate in ast.walk(scope):
        if _string_binding(candidate, sequence):
            return False
        if not isinstance(candidate, ast.Name) or candidate.id != sequence:
            continue
        if _enclosing_function(candidate, parents) is not scope:
            return False
        parent = parents.get(candidate)
        if isinstance(candidate.ctx, ast.Store):
            if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and parent.targets[0] is candidate:
                initializers.append(parent.value)
            elif isinstance(parent, ast.AnnAssign) and parent.target is candidate:
                initializers.append(parent.value)
            else:
                return False
        elif isinstance(candidate.ctx, ast.Load):
            if isinstance(parent, ast.For) and parent.iter is candidate:
                continue
            if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
                continue
            if isinstance(parent, (ast.If, ast.While)) and parent.test is candidate:
                continue
            call = parents.get(parent)
            if not (isinstance(parent, ast.Attribute) and parent.attr == 'append'
                    and isinstance(call, ast.Call) and call.func is parent
                    and len(call.args) == 1 and not call.keywords
                    and isinstance(call.args[0], ast.Name)):
                return False
            index = call.args[0].id
            collector = parents.get(call)
            while collector is not None and not isinstance(collector, (ast.For, ast.FunctionDef, ast.AsyncFunctionDef)):
                collector = parents.get(collector)
            if not (isinstance(collector, ast.For) and isinstance(collector.target, (ast.Tuple, ast.List))
                    and len(collector.target.elts) == 2
                    and isinstance(collector.target.elts[0], ast.Name)
                    and collector.target.elts[0].id == index
                    and isinstance(collector.iter, ast.Call)
                    and _enumerate_guards(collector.iter, False, offset)):
                return False
            for bound in ast.walk(collector):
                if (isinstance(bound, ast.Name) and bound.id == index
                        and isinstance(bound.ctx, (ast.Store, ast.Del))
                        and bound is not collector.target.elts[0]):
                    return False
                if _string_binding(bound, index):
                    return False
            appends += 1
        else:
            return False
    return (appends > 0 and len(initializers) == 1
            and isinstance(initializers[0], ast.List) and not initializers[0].elts)


def _private_nonempty_sequence(name: str, scope, root, parents) -> bool:
    """Prove a fresh local sequence cannot shrink or escape before lookup."""
    initializers = []
    for candidate in ast.walk(scope):
        if _string_binding(candidate, name):
            return False
        if isinstance(candidate, (ast.Global, ast.Nonlocal)) and name in candidate.names:
            return False
        if not isinstance(candidate, ast.Name) or candidate.id != name:
            continue
        if _enclosing_function(candidate, parents) is not scope:
            return False  # A captured sequence can be changed by a callback.
        parent = parents.get(candidate)
        if isinstance(candidate.ctx, ast.Store):
            if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and parent.targets[0] is candidate:
                initializers.append(parent.value)
            elif isinstance(parent, ast.AnnAssign) and parent.target is candidate and parent.value is not None:
                initializers.append(parent.value)
            else:
                return False
        elif isinstance(candidate.ctx, ast.Load):
            if (isinstance(parent, ast.Subscript) and parent.value is candidate
                    and isinstance(parent.ctx, ast.Load)):
                continue
            if (isinstance(parent, ast.Call) and parent.args and parent.args[0] is candidate
                    and _known_bisect_right(parent, root, parents)):
                continue
            return False  # Includes mutation methods, aliases and unknown calls.
        else:
            return False
    if len(initializers) != 1:
        return False
    shape = _sequence_shape(initializers[0])
    return shape is not None and shape[1] > 0


def _bisect_predecessor_guarded(node: ast.Subscript, name: str, delta: int, parents) -> bool:
    if delta != -1 or not isinstance(node.value, ast.Name):
        return False
    scope = _enclosing_function(node, parents)
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    statement = node
    while not isinstance(statement, ast.stmt):
        statement = parents.get(statement)
        if statement is None:
            return False
    parent = parents.get(statement)
    previous = None
    if parent is not None:
        for _field, value in ast.iter_fields(parent):
            if isinstance(value, list) and statement in value:
                index = value.index(statement)
                previous = value[index - 1] if index else None
                break
    if not (isinstance(previous, ast.Assign) and len(previous.targets) == 1
            and isinstance(previous.targets[0], ast.Name) and previous.targets[0].id == name):
        return False
    for part in ast.walk(scope):
        if _string_binding(part, name):
            return False
        if isinstance(part, (ast.Global, ast.Nonlocal)) and name in part.names:
            return False
        if isinstance(part, ast.Name) and part.id == name:
            if _enclosing_function(part, parents) is not scope:
                return False
            if isinstance(part.ctx, (ast.Store, ast.Del)) and part is not previous.targets[0]:
                return False  # A callback/closure must not change the insertion point.
    call = previous.value
    root = scope
    while root in parents:
        root = parents[root]
    if not _known_bisect_right(call, root, parents):
        return False
    if not (isinstance(call.args[0], ast.Name) and call.args[0].id == node.value.id):
        return False
    return _private_nonempty_sequence(node.value.id, scope, root, parents)


def find(files: Sequence[Path]) -> Iterable[tuple[str, Path, int, int, str]]:
    suppressions = SourceSuppressions("python")
    hits: list[tuple[Path, int, int, str]] = []
    for path in files:
        # Parsed ASTs are immutable within this pass. Cache repeated binding
        # queries without retaining a previous file's tree or source state.
        _rebinds.cache_clear()
        _fallthrough_rebinds.cache_clear()
        if path.suffix.lower() not in {'.py', '.pyi'}:
            continue
        try:
            text = path.read_text(encoding='utf-8', errors='ignore')
            tree = ast.parse(text, filename=str(path))
        except Exception:
            continue
        lines = text.splitlines()
        suppressions.index(path, text)
        parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
        seen: set[int] = set()  # DISTINCT lines, as the legacy line count did
        for node in ast.walk(tree):
            if not isinstance(node, ast.Subscript):
                continue
            shape = _offset(node.slice)
            if shape is None:
                continue
            name, delta = shape
            if delta == 0:
                continue
            if _guarded(node, name, delta, parents):
                continue
            if _bisect_predecessor_guarded(node, name, delta, parents):
                continue
            line_no = node.slice.lineno
            if line_no in seen:
                continue
            idx = line_no - 1
            seen.add(line_no)
            code = lines[idx].strip()[:240] if 0 <= idx < len(lines) else ''
            hits.append((path, line_no, node.col_offset + 1, code))
    _rebinds.cache_clear()
    _fallthrough_rebinds.cache_clear()
    if not hits:
        return
    rule = "py.collections.index-arithmetic"
    eligible = [hit for hit in hits if not suppressions.is_suppressed(hit[0], hit[1], rule)]
    if len(eligible) <= WARNING_ABOVE:
        rule = "py.collections.index-arithmetic-info"
        eligible = [hit for hit in hits if not suppressions.is_suppressed(hit[0], hit[1], rule)]
    for path, line_no, col, code in eligible:
        yield rule, path, line_no, col, code
