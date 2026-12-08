r"""ubs_core.py_detectors.io_open_checks — cat 16 open()/with ratio (bead 0xjg.5).

Port of the legacy "open(...) without context manager" ratio check
(modules/ubs-python.sh 11648-11656):

    open_calls=$(rg -e 'open\(' … | count_lines)
    with_calls=$(rg -e 'with[[:space:]]+[^:]*open\(' … | count_lines)
    if [ open_calls -gt 0 ] && [ with_calls -lt open_calls ]; then
      print_finding warning $((open_calls - with_calls)) \
        "open() calls missing 'with'" \
        "Wrap file handles in context managers or close them explicitly"
    else
      print_finding good "File usage appears context-managed"
    fi

The legacy text pipeline counted the substring `open(` on a raw line, so a
docstring that says "handles created by ``tarfile.open()``", a comment about
the rule itself, and `re.compile(r"open\(")` in a rule table all counted as
unmanaged file handles — 47 of them on the ubs tree, none of them a call. The
`with … open(` counter was equally textual: it missed a `with` whose call sits
on a continuation line and matched `with suppress(OSError): reopen(p)`.

This port walks the AST instead. A hit is a real call to `open` — the builtin,
or ``.open()`` on a path — that is not managed, where managed means any of:

- it is (inside) the context expression of a ``with`` item, including through
  an owning wrapper (``contextlib.closing(...)``, ``ExitStack.enter_context``);
- it is assigned to a name (or attribute) that has ``.close()`` called on it
  in its owning scope, or there is a possible shared owner;
- an integer descriptor from resolved ``os.open`` is immediately registered
  with a live ``ExitStack``, transferred to a resolved ``os.fdopen`` context,
  or closed by an immediate ``os.close`` or an unconditional ``finally``.

Passing the handle straight to another call does *not* manage it:
``json.load(open(p))`` leaks the file object and is still reported. A private
local handle requires a close on the same receiver. Handles passed elsewhere,
captured by a closure, or stored on objects retain the shared-owner check.

Ratio semantics are preserved: when nothing is unmanaged the detector is
silent and the "File usage appears context-managed" good finding is rendered
upstream, exactly as the legacy `else` branch did.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterable, Sequence

from ubs_core.suppression import SourceSuppressions

RULE_ID = "py.io.open-missing-with"
CATEGORY = 16
TITLE = "open() calls missing 'with'"
SEVERITY = "warning"
DESCRIPTION = "Wrap file handles in context managers or close them explicitly"

# Wrappers that take ownership of the handle they are given.
_OWNING_WRAPPERS = frozenset({"closing", "enter_context", "push", "callback"})


def _is_open_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "open"
    if isinstance(func, ast.Attribute):
        # `path.open(...)`, `io.open(...)`, `gzip.open(...)`, `tarfile.open(...)`
        return func.attr == "open"
    return False


def _owning_wrapper(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    return name in _OWNING_WRAPPERS


def _explicitly_closed(tree: ast.AST, parents: dict[ast.AST, ast.AST],
                       scopes: dict[ast.AST, ast.AST]) -> set[ast.Call]:
    """Match close calls to private local bindings, retaining possible ownership transfers."""
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    closed, direct = set(), set()
    for node, scope in scopes.items():
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == 'close'):
            continue
        target = node.func.value
        if isinstance(target, ast.Name):
            direct.add((scope, target.id))
            closed.add(target.id)
        elif isinstance(target, ast.Attribute):
            closed.add(target.attr)
    if not closed:
        return set()

    shared, dynamic = set(), set()
    frames_exposed = False
    for node, scope in scopes.items():
        if isinstance(node, ast.Attribute) and node.attr in {'f_locals', 'currentframe', '_getframe'}:
            # Frame inspection can transfer another scope's local without a named read.
            frames_exposed = True
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            shared.update((scope, name) for name in node.names)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in {'locals', 'vars', 'eval', 'exec'}:
                dynamic.add(scope)
            if node.id not in closed:
                continue
            parent = parents[node]
            call = parents.get(parent)
            if not (isinstance(parent, ast.Attribute) and parent.value is node
                    and isinstance(call, ast.Call) and call.func is parent):
                # Passing, returning or aliasing the handle can give another
                # function responsibility for its close.
                shared.add((scope, node.id))
            # A nested function, callback or comprehension can capture it.
            while scope is not tree:
                scope = scopes[scope]
                shared.add((scope, node.id))

    owned = set()
    for node, scope in scopes.items():
        if not _is_open_call(node):
            continue
        parent = parents[node]
        targets = (parent.targets if isinstance(parent, ast.Assign) else
                   (parent.target,) if isinstance(parent, (ast.AnnAssign, ast.NamedExpr)) else ())
        for target in targets:
            if isinstance(target, ast.Attribute):
                if target.attr in closed:
                    owned.add(node)
            elif isinstance(target, ast.Name) and target.id in closed:
                private = (isinstance(scope, functions) and not frames_exposed and scope not in dynamic
                           and (scope, target.id) not in shared and len(targets) == 1
                           and not isinstance(parent, ast.NamedExpr))
                if not private or (scope, target.id) in direct:
                    owned.add(node)
    return owned


def _owned_descriptors(tree: ast.AST) -> tuple[set[int], set[int]]:
    """Exact stdlib ownership of integer os.open descriptors.

    Integers cannot supply .close(). Registering os.close with a live stack
    immediately after allocation transfers ownership on every later exit.
    Require resolved imports and no manager escape or rebinding; an arbitrary
    callback method, unclosed descriptor or shadowed API establishes nothing.
    """
    nodes = tuple(ast.walk(tree))
    parents = {child: parent for parent in nodes for child in ast.iter_child_nodes(parent)}
    scope_types = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    pattern_bindings = tuple(getattr(ast, kind) for kind in ('MatchAs', 'MatchStar', 'MatchMapping')
                             if hasattr(ast, kind))

    def scope_of(node):
        parent = parents.get(node)
        while parent is not None and not isinstance(parent, scope_types):
            parent = parents.get(parent)
        return parent

    imports: dict[tuple[ast.AST, str], list[tuple[ast.AST, str]]] = {}
    shadowed: set[tuple[ast.AST, str]] = set()
    outer_bindings: set[tuple[ast.AST, str]] = set()
    dynamic_names = False
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for name in node.names:
                local = name.asname or name.name.split('.')[0]
                if isinstance(node, ast.Import):
                    identity = name.name if name.asname else local
                else:
                    identity = '.' * node.level + f'{node.module}.{name.name}'
                if name.name == '*':
                    dynamic_names = True
                imports.setdefault((scope_of(node), local), []).append((node, identity))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            outer_bindings.update((scope_of(node), name) for name in node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed.add((scope_of(node), node.id))
        elif isinstance(node, ast.arg):
            shadowed.add((scope_of(node), node.arg))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed.add((scope_of(node), node.name))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            shadowed.add((scope_of(node), node.name))
        elif isinstance(node, pattern_bindings):
            shadowed.update((scope_of(node), name) for name in
                            (getattr(node, 'name', None), getattr(node, 'rest', None)) if name)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {
                'exec', 'eval', 'globals', 'locals', 'vars'}:
            dynamic_names = True

    if dynamic_names or not any(identity in {'os', 'os.open'}
                                for origins in imports.values() for _, identity in origins):
        return set(), set()
    # A write through a global or nonlocal declaration can affect another scope.
    invalid = {name for scope, name in outer_bindings
               if (scope, name) in shadowed or (scope, name) in imports}

    def imported(node):
        if isinstance(node, ast.Name):
            if node.id in invalid:
                return ''
            # An import in another function or an unexecuted branch cannot
            # establish cleanup. Function bodies also cannot see class locals.
            owner = scope_of(node)
            scope = owner
            while scope is not None:
                if not isinstance(scope, ast.ClassDef) or scope is owner:
                    binding = (scope, node.id)
                    if binding in shadowed:
                        return ''
                    local_imports = imports.get(binding)
                    if local_imports:
                        # A later or conditional function-local import still
                        # shadows an earlier import in an enclosing scope.
                        identities = {identity for _, identity in local_imports}
                        if len(identities) == 1 and any(
                                parents.get(origin) is scope
                                and (origin.lineno, origin.col_offset) < (node.lineno, node.col_offset)
                                for origin, _ in local_imports):
                            return local_imports[0][1]
                        return ''
                scope = scope_of(scope)
            return ''
        if isinstance(node, ast.Attribute):
            base = imported(node.value)
            return f'{base}.{node.attr}' if base else ''
        return ''

    # Aliases of an imported module or ExitStack refer to the same mutable
    # object. Invalidate the actual API rather than every use of a spelling.
    bound_names = {name for _, name in imports} | {name for _, name in shadowed}
    probes = {'getattr', 'hasattr'} - bound_names
    # A substituted builtin or module attribute hook may receive the module
    # and replace its descriptor operations, even for a constant flag name.
    imports_builtins = any(identity == 'builtins' for origins in imports.values() for _, identity in origins)
    if imports_builtins or any(isinstance(node, ast.Name) and node.id == '__builtins__' for node in nodes):
        probes.clear()
    written = {imported(node) for node in nodes if isinstance(node, ast.Attribute)
               and isinstance(node.ctx, (ast.Store, ast.Del))}
    if written & {'os.__getattr__', 'os.__class__'}:
        probes.clear()

    def reads_open_flag(arg, call):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                and call.func.id in probes and not call.keywords and len(call.args) >= 2
                and call.args[0] is arg and isinstance(call.args[1], ast.Constant)):
            return False
        flag = call.args[1].value
        if not (isinstance(flag, str) and flag.startswith('O_') and flag.isascii()
                and flag.isidentifier() and flag.isupper() and 'os.' + flag not in written):
            return False
        return len(call.args) == 2 or (call.func.id == 'getattr' and len(call.args) == 3
                                       and isinstance(call.args[2], ast.Constant)
                                       and type(call.args[2].value) is int)

    changed = set(written)
    if any(identity.startswith('contextlib.ExitStack.') for identity in written):
        changed.add('contextlib.ExitStack')
    for node in nodes:
        if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
            identity = imported(node)
            parent = parents.get(node)
            if identity in {'os.__dict__', 'contextlib.__dict__'}:
                # A live module dictionary can replace close/open through a
                # subscript write or through any alias of that dictionary.
                changed.add(identity.partition('.')[0])
            elif identity in {'os', 'contextlib'} and not (
                    isinstance(parent, ast.Attribute) and parent.value is node):
                if identity != 'os' or not reads_open_flag(node, parent):
                    changed.add(identity)
            elif identity == 'contextlib.ExitStack' and not (
                    isinstance(parent, ast.Call) and parent.func is node):
                changed.add(identity)

    def qualified(node):
        identity = imported(node)
        if identity in changed or identity.partition('.')[0] in changed:
            return ''
        return identity

    descriptors = {id(node) for node in nodes if isinstance(node, ast.Call)
                   and qualified(node.func) == 'os.open'}
    managed = set()

    # A builtin open context owns the descriptor returned by its opener.
    # Require the inline callback to return os.open directly, and prove that
    # `open` is not rebound/imported or replaced through dynamic code.
    builtin_open = 'open' not in bound_names and not any(
        (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
         and node.func.id in {'exec', 'eval', 'globals', 'locals', 'vars'})
        or (isinstance(node, ast.Attribute) and node.attr == 'open'
            and isinstance(node.ctx, (ast.Store, ast.Del))) for node in nodes)
    if builtin_open:
        for node in nodes:
            if not (isinstance(node, ast.With)):
                continue
            for item in node.items:
                call = item.context_expr
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                        and call.func.id == 'open'):
                    continue
                if any(keyword.arg is None or (keyword.arg == 'closefd' and not (
                        isinstance(keyword.value, ast.Constant) and keyword.value.value is True))
                       for keyword in call.keywords):
                    continue
                for keyword in call.keywords:
                    if (keyword.arg == 'opener' and isinstance(keyword.value, ast.Lambda)
                            and id(keyword.value.body) in descriptors):
                        managed.add(id(keyword.value.body))

    def statement_blocks(node):
        # Conditional/loop bodies execute within the same stack lifetime.
        # A nested callable or class body does not establish ownership here.
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        for _, value in ast.iter_fields(node):
            if isinstance(value, list):
                if value and all(isinstance(child, ast.stmt) for child in value):
                    yield value
                for child in value:
                    if isinstance(child, ast.AST):
                        yield from statement_blocks(child)
            elif isinstance(value, ast.AST):
                yield from statement_blocks(value)

    def allocation_name(statement):
        target = None
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
        elif (isinstance(statement, ast.AnnAssign)
              and isinstance(scope_of(statement), (ast.FunctionDef, ast.AsyncFunctionDef))):
            # Local variable annotations are not evaluated. Module/class
            # annotations can run code before the following cleanup begins.
            target = statement.target
        if isinstance(target, ast.Name) and id(statement.value) in descriptors:
            return target.id
        return ''

    def closes(statement, name):
        call = statement.value if isinstance(statement, ast.Expr) else None
        return (isinstance(call, ast.Call) and qualified(call.func) == 'os.close'
                and len(call.args) == 1 and not call.keywords
                and isinstance(call.args[0], ast.Name) and call.args[0].id == name)

    def stable_binding(allocation, name, statements):
        # A captured/global binding or frame-dictionary write may change the
        # descriptor behind an otherwise unmodified local name.
        owner = scope_of(allocation)
        for child in ast.walk(owner):
            if isinstance(child, ast.Nonlocal) and name in child.names:
                return False
            if (isinstance(child, ast.Global) and name in child.names
                    and (isinstance(owner, ast.Module) or scope_of(child) is owner)):
                return False
            if isinstance(child, ast.Attribute) and child.attr in {'f_locals', 'f_globals', '__globals__'}:
                return False
        for statement in statements:
            for child in ast.walk(statement):
                if (isinstance(child, ast.Name) and child.id == name
                        and isinstance(child.ctx, (ast.Store, ast.Del))):
                    return False
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and child.name == name:
                    return False
                if isinstance(child, ast.ExceptHandler) and child.name == name:
                    return False
                if isinstance(child, (ast.Import, ast.ImportFrom)) and any(
                        (alias.asname or alias.name.split('.')[0]) == name for alias in child.names):
                    return False
                if (isinstance(child, pattern_bindings)
                        and name in (getattr(child, 'name', None), getattr(child, 'rest', None))):
                    return False
        return True

    def finally_closes(allocation, statement, *, inside=False):
        name = allocation_name(allocation)
        if not (name and isinstance(statement, ast.Try) and statement.finalbody
                and closes(statement.finalbody[0], name)):
            return False
        body = statement.body[1:] if inside else statement.body
        return stable_binding(allocation, name, (*body, *statement.handlers, *statement.orelse))

    # Only an immediate close or a first, unconditional finally close proves
    # cleanup. Calls before close can raise; rebinding the integer closes a
    # different resource. Each allocation keeps its own ownership obligation.
    for parent in nodes:
        for _, block in ast.iter_fields(parent):
            if not isinstance(block, list) or not all(isinstance(child, ast.stmt) for child in block):
                continue
            for allocation, following in zip(block, block[1:]):
                name = allocation_name(allocation)
                if name and (closes(following, name) or finally_closes(allocation, following)):
                    managed.add(id(allocation.value))
        if isinstance(parent, ast.Try) and parent.body and finally_closes(parent.body[0], parent, inside=True):
            managed.add(id(parent.body[0].value))

    # fdopen takes ownership only when closefd is true. Require an immediate
    # first context expression with inert arguments: an earlier context or a
    # dynamic argument can raise before the transfer and leak the descriptor.
    for parent in nodes:
        for _, block in ast.iter_fields(parent):
            if not isinstance(block, list) or not all(isinstance(child, ast.stmt) for child in block):
                continue
            for allocation, following in zip(block, block[1:]):
                name = allocation_name(allocation)
                if not name or not isinstance(following, ast.With) or not following.items:
                    continue
                call = following.items[0].context_expr
                if not (isinstance(call, ast.Call) and qualified(call.func) == 'os.fdopen'
                        and 1 <= len(call.args) <= 2 and isinstance(call.args[0], ast.Name)
                        and call.args[0].id == name):
                    continue
                modes = [call.args[1]] if len(call.args) == 2 else []
                valid = True
                for keyword in call.keywords:
                    if keyword.arg == 'mode' and not modes:
                        modes.append(keyword.value)
                    elif not (keyword.arg == 'closefd' and isinstance(keyword.value, ast.Constant)
                              and keyword.value.value is True):
                        valid = False
                if valid and all(isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                                 and mode.value in {'r', 'w', 'a', 'rb', 'wb', 'ab'} for mode in modes):
                    managed.add(id(allocation.value))

    for node in nodes:
        if not isinstance(node, ast.With) or len(node.items) != 1:
            continue
        for item in node.items:
            if not (isinstance(item.context_expr, ast.Call)
                    and qualified(item.context_expr.func) == 'contextlib.ExitStack'
                    and not item.context_expr.args and not item.context_expr.keywords
                    and isinstance(item.optional_vars, ast.Name)):
                continue
            manager = item.optional_vars.id
            blocks = list(statement_blocks(node))
            callbacks = [child.value for block in blocks for child in block if isinstance(child, ast.Expr)
                         and isinstance(child.value, ast.Call)
                         and isinstance(child.value.func, ast.Attribute)
                         and isinstance(child.value.func.value, ast.Name)
                         and child.value.func.value.id == manager
                         and child.value.func.attr == 'callback']
            uses = {id(call.func.value) for call in callbacks}
            # A popped/escaped/reassigned manager can abandon its callbacks.
            if any(isinstance(child, ast.Name) and child.id == manager and id(child) not in uses
                   for statement in node.body for child in ast.walk(statement)):
                continue
            for block in blocks:
                for allocation, registration in zip(block, block[1:]):
                    name = allocation_name(allocation)
                    if not (name and isinstance(registration, ast.Expr) and registration.value in callbacks):
                        continue
                    call = registration.value
                    if (len(call.args) == 2 and not call.keywords
                            and qualified(call.args[0]) == 'os.close'
                            and isinstance(call.args[1], ast.Name) and call.args[1].id == name):
                        managed.add(id(allocation.value))
    return descriptors, managed


def _managed(node: ast.Call, parents: dict[ast.AST, ast.AST],
             with_contexts: set[int], closed: set[ast.Call]) -> bool:
    # Inside a `with` context expression (possibly wrapped in closing(...)).
    child: ast.AST = node
    while True:
        if id(child) in with_contexts:
            return True
        parent = parents.get(child)
        if parent is None:
            break
        if isinstance(parent, ast.Call) and not _owning_wrapper(parent):
            # `json.load(open(p))` keeps the handle unmanaged; only an owning
            # wrapper transfers responsibility.
            if id(parent) not in with_contexts:
                break
        child = parent
    return node in closed


def find(files: Sequence[Path]) -> Iterable[tuple[Path, int, int, str]]:
    suppressions = SourceSuppressions("python")
    candidates: list[tuple[Path, int, int, str]] = []
    for path in files:
        if path.suffix.lower() not in {'.py', '.pyi'}:
            continue
        try:
            text = path.read_text(encoding='utf-8', errors='ignore')
            tree = ast.parse(text, filename=str(path))
        except Exception:
            continue
        lines = text.splitlines()
        index = suppressions.index(path, text)
        parents: dict[ast.AST, ast.AST] = {}
        scopes = {tree: tree}
        boundaries = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef,
                      ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp)
        for parent in ast.walk(tree):
            child_scope = parent if isinstance(parent, boundaries) else scopes[parent]
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
                scopes[child] = child_scope
        with_contexts: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    with_contexts.add(id(item.context_expr))
        closed = _explicitly_closed(tree, parents, scopes)
        descriptors, managed_descriptors = _owned_descriptors(tree)
        seen: set[int] = set()  # legacy counted matching LINES, not calls
        for node in ast.walk(tree):
            if not _is_open_call(node) and id(node) not in descriptors:
                continue
            if id(node) in managed_descriptors:
                continue
            if id(node) not in descriptors and _managed(node, parents, with_contexts, closed):
                continue
            line_no = node.lineno
            if line_no in seen:
                continue
            if index.is_suppressed(line_no, RULE_ID):
                continue
            seen.add(line_no)
            code = lines[line_no - 1].strip()[:240] if 0 <= line_no - 1 < len(lines) else ''
            candidates.append((path, line_no, node.col_offset + 1, code))
    # Legacy: only report when some open() lacks a `with`; otherwise the
    # "File usage appears context-managed" good finding is rendered upstream.
    yield from candidates
