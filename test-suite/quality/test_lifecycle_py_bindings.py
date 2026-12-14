"""Resource-identity regressions for the Python lifecycle analyzer.

Run: python3 -B -m unittest discover -s test-suite/quality -p 'test_lifecycle_py_bindings.py' -v
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "modules" / "helpers"))

from ubs_core.analyzers.lifecycle_py import SELF_TESTS, _collect_unreleased, collect_files
from ubs_core.registry import RunContext, run_layer


class LifecycleBindingsTests(unittest.TestCase):
    def run(self, result=None):
        started = time.monotonic()
        print(f"[{self.id()}] RUN", flush=True)
        if result is None:
            result = self.defaultTestResult()
        failures_before = len(result.failures) + len(result.errors)
        outcome = super().run(result)
        failed = len(outcome.failures) + len(outcome.errors) > failures_before
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} ({time.monotonic() - started:.3f}s)", flush=True)
        return outcome

    def assertLeaks(self, code, expected):
        code = textwrap.dedent(code).strip() + "\n"
        found = [(rec.kind, rec.lineno) for rec in _collect_unreleased(code)]
        self.assertEqual(expected, found, msg=f"Source:\n{code}\nActual findings: {found!r}")

    def test_each_resource_uses_its_own_release_methods(self):
        for source in (
            "handle = open('x')\nhandle.close()",
            "import socket\nhandle = socket.socket()\nhandle.close()",
            "import subprocess\nhandle = subprocess.Popen(['true'])\nhandle.wait()",
            "import asyncio\nhandle = asyncio.create_task(work())\nhandle.cancel()",
        ):
            with self.subTest(source=source):
                self.assertLeaks(source, [])

    def test_repeated_close_does_not_release_overwritten_acquisition(self):
        self.assertLeaks("handle = open('first')\nhandle = open('second')\nhandle.close()\nhandle.close()", [("file_handle", 1)])

    def test_repeated_await_does_not_release_overwritten_task(self):
        self.assertLeaks("""
            import asyncio
            async def run():
                task = asyncio.create_task(first())
                task = asyncio.create_task(second())
                await task
                await task
        """, [("asyncio_task", 3)])

    def test_rebinding_to_another_kind_does_not_close_the_old_kind(self):
        self.assertLeaks("import socket\nhandle = open('x')\nhandle = socket.socket()\nhandle.close()", [("file_handle", 2)])

    def test_rebinding_to_unknown_value_keeps_old_resource_unreleased(self):
        self.assertLeaks("handle = open('x')\nhandle = get_other_handle()\nhandle.close()", [("file_handle", 1)])

    def test_rhs_cleanup_happens_before_rebinding(self):
        self.assertLeaks("handle = open('x')\nhandle = handle.close()", [])

    def test_simple_alias_cleanup_releases_the_same_resource(self):
        self.assertLeaks("handle = open('x')\nalias = handle\nalias.close()", [])

    def test_cleanup_must_cover_every_live_branch(self):
        for header, kind, acquire, release in (
                ("", "file_handle", "open('x')", "item.close()"),
                ("import socket", "socket_handle", "socket.socket()", "item.close()"),
                ("import subprocess", "popen_handle", "subprocess.Popen(['true'])", "item.wait()"),
                ("import asyncio", "asyncio_task", "asyncio.create_task(work())", "await item")):
            for tail, leaked in (
                    (f"if ready:\n    {release}", True),
                    (f"if ready:\n    {release}\nelse:\n    {release}", False),
                    (f"if ready:\n    {release}\n{release}", False),
                    (f"if ready:\n    return\n{release}", True),
                    (f"if ready:\n    {release}\n    return\n{release}", False),
                    (f"if ready:\n    raise ValueError()\n{release}", True),
                    (f"try:\n    if ready:\n        return\nfinally:\n    {release}", False),
                    (f"try:\n    if ready:\n        return\nfinally:\n    if ready:\n        {release}", True),
                    (f"try:\n    consume(item)\nexcept OSError:\n    {release}", True),
                    (f"if False:\n    {release}", True),
                    (f"if True:\n    {release}", False)):
                with self.subTest(kind=kind, tail=tail):
                    prefix = f"{header or '# file'}\nasync def run(ready):\n    item = {acquire}\n"
                    self.assertLeaks(prefix + textwrap.indent(tail, "    "), [(kind, 3)] if leaked else [])

    def test_branch_binding_joins_prove_cleanup_per_acquisition(self):
        for source, lines in (
                ("if ready:\n    f = open('a')\nelse:\n    f = open('b')\nf.close()", []),
                ("f = open('a')\nif ready:\n    f = open('b')\nf.close()", [1]),
                ("f = open('a')\nif ready:\n    f.close()\n    f = open('b')\nf.close()", []),
                ("f = open('a')\nif ready:\n    f = other\nf.close()", [1]),
                ("f = open('a')\nif ready:\n    alias = f\nelse:\n    alias = other\nalias.close()", [1]),
                ("f = open('a')\nalias = f\nif ready:\n    f = open('b')\nalias.close()", [4]),
                ("f = open('a')\nif ready:\n    alias = f\nelse:\n    alias = f\nalias.close()", []),
                ("if ready:\n    f = open('a')\nelse:\n    f.close()", [2]),
                ("if ready:\n    f = open('a')\n    f.close()", []),
                ("f = open('a') if ready else open('b')\nf.close()", []),
                ("f = open('a')\nready and f.close()", [1]),
                ("f = open('a')\nf.close() if ready else None", [1]),
                ("f = open('a')\nFalse or f.close()", []),
                ("f = open('a')\nif ready:\n    with f:\n        consume(f)", [1])):
            with self.subTest(source=source):
                self.assertLeaks(source, [("file_handle", line) for line in lines])

    def test_early_exits_keep_their_own_cleanup_obligations(self):
        for body, lines in (
                ("f = open('f')\nreturn\nf.close()", [2]),
                ("return\nf = open('dead')", []),
                ("with open('f') as f:\n    if stop:\n        return f.read()", []),
                ("f = open('f')\nif stop:\n    return\ntry:\n    work()\nfinally:\n    f.close()", [2]),
                ("f = open('f')\ntry:\n    if stop:\n        raise ValueError()\nfinally:\n    f.close()", []),
                ("f = open('f')\ntry:\n    if stop:\n        return\nfinally:\n    work()\nf.close()", [2]),
                ("f = open('a')\nif stop:\n    f.close()\n    return\nf = open('b')\nf.close()", [2]),
                ("if stop:\n    f = open('a')\n    return\nf = open('b')\nf.close()", [3]),
                ("f = open('f')\ndef release():\n    if stop:\n        f.close()\nrelease()", [2]),
                ("f = open('f')\ndef release():\n    if stop:\n        return\n    f.close()\nrelease()", [2])):
            with self.subTest(body=body):
                self.assertLeaks("def run(stop):\n" + textwrap.indent(body, "    "),
                                 [("file_handle", line) for line in lines])

    def test_repeated_conditionals_do_not_enumerate_branch_combinations(self):
        body = ["f = open('x')"]
        body.extend(f"if test({index}):\n    f.close()" for index in range(500))
        self.assertLeaks("\n".join(body), [("file_handle", 1)])

    def test_zero_iterations_and_loop_exits(self):
        for loop in ("for value in values:", "async for value in values:", "while values:"):
            for body, lines in (
                    (f"{loop}\n    return\nf = open('f')", [4]),
                    (f"f = open('f')\n{loop}\n    f.close()", [2]),
                    (f"f = open('f')\n{loop}\n    return\nf.close()", [2]),
                    (f"f = open('f')\n{loop}\n    break\nelse:\n    f.close()", [2]),
                    (f"f = open('f')\n{loop}\n    break\nf.close()", []),
                    (f"{loop}\n    f = open('f')\n    if stop:\n        continue\n    f.close()", [3]),
                    (f"{loop}\n    f = open('f')\n    try:\n        break\n    finally:\n        f.close()", []),
                    (f"{loop}\n    f = open('f')\n    try:\n        continue\n    finally:\n        f.close()", [])):
                with self.subTest(body=body):
                    self.assertLeaks("async def run(values, stop):\n" + textwrap.indent(body, "    "),
                                     [("file_handle", line) for line in lines])
        self.assertLeaks("f = open('f')\nfor f in values:\n    pass\nf.close()", [("file_handle", 1)])
        self.assertLeaks("while False:\n    f = open('dead')", [])

    def test_releasing_only_the_last_loop_value_does_not_cover_earlier_ones(self):
        for module, kind, acquire, release in (
                ("", "file_handle", "open(path)", "item.close()"),
                ("import subprocess", "popen_handle", "subprocess.Popen(command)", "item.wait()"),
                ("import socket", "socket_handle", "socket.socket()", "item.close()"),
                ("import asyncio", "asyncio_task", "asyncio.create_task(work())", "await item")):
            for loop in ("for path in paths:", "async for path in paths:", "while more():",
                         "for path in ['a', 'b']:", "for path in range(2):"):
                for body, tail, leaked in (
                        ("", release, True),
                        ("continue", release, True),
                        ("if stop:\n    break", release, True),
                        ("break", release, False),
                        (release, "", False),
                        ("alias = item", release.replace("item", "alias"), True),
                        (f"try:\n    continue\nfinally:\n    {release}", "", False)):
                    with self.subTest(kind=kind, loop=loop, body=body, tail=tail):
                        code = (f"{module or '# file'}\nasync def run(paths):\n    {loop}\n"
                                f"        item = {acquire}\n" + textwrap.indent(body, "        ") +
                                "\n" + textwrap.indent(tail, "    "))
                        self.assertLeaks(code, [(kind, 4)] if leaked else [])

    def test_empty_singleton_and_shadowed_loop_sources(self):
        for source in ("[]", "()", "range(0)", "range(2, 2)", "range(10, 1, 3)"):
            self.assertLeaks(f"for path in {source}:\n    handle = open(path)", [])
        for source in ("['x']", "('x',)", "range(1)", "range(2, 1, -1)"):
            self.assertLeaks(f"for path in {source}:\n    handle = open(path)\nhandle.close()", [])
        self.assertLeaks("def run(range):\n    for path in range(1):\n        h = open(path)\n    h.close()",
                         [("file_handle", 3)])
        self.assertLeaks("for paths in groups:\n    for path in ['x']:\n        h = open(path)\nh.close()",
                         [("file_handle", 3)])

    def test_cleanup_of_exact_collections_and_partial_traversals(self):
        source = "first = open('a')\nsecond = open('b')\nfiles = [first, second]\n"
        for tail, leaked in (
                ("for f in files:\n    f.close()", []),
                ("for f in files:\n    f.close()\n    break", [2]),
                ("for f in files:\n    if done:\n        continue\n    f.close()", [1, 2]),
                ("for f in files:\n    if done:\n        break\n    f.close()", [1, 2]),
                ("for f in files:\n    pass\nf.close()", [1]),
                ("files[0].close()", [2]),
                ("files[-1].close()", [1]),
                ("files[0].close()\nfiles[-1].close()", []),
                ("files[index].close()", [1, 2]),
                ("alias = files\nalias.pop().close()\nfor f in files:\n    f.close()", []),
                ("alias = files\nalias.clear()\nfor f in files:\n    f.close()", [1, 2]),
                ("files[0] = second\nfor f in files:\n    f.close()", [1]),
                ("del files[-1]\nfor f in files:\n    f.close()", [2]),
                ("for f in files:\n    files.clear()\n    f.close()", [2])):
            with self.subTest(tail=tail):
                self.assertLeaks(source + tail, [("file_handle", line) for line in leaked])

    def test_loop_collection_must_own_every_acquisition(self):
        for body, tail, leaked in (
                ("files.append(f)", "for stream in files:\n    stream.close()", False),
                ("alias.append(f)", "for stream in files:\n    stream.close()", False),
                ("files.append(f)", "for stream in alias:\n    stream.close()", False),
                ("files.append(f)", "for stream in files:\n    stream.close()\n    break", True),
                ("files.append(f)", "files[0].close()", True),
                ("files.append(f)", "f.close()", True),
                ("if enabled:\n    files.append(f)", "for stream in files:\n    stream.close()", True),
                ("files.clear()\nfiles.append(f)", "for stream in files:\n    stream.close()", True),
                ("files = [f]", "for stream in files:\n    stream.close()", True),
                ("files.append(f)", "alias.clear()\nfor stream in files:\n    stream.close()", True),
                ("files.append(f)", "for stream in [f]:\n    stream.close()", True)):
            with self.subTest(body=body, tail=tail):
                code = ("files = []\nalias = files\nfor p in paths:\n    f = open(p)\n" +
                        textwrap.indent(body, "    ") + "\n" + tail)
                self.assertLeaks(code, [("file_handle", 4)] if leaked else [])

    def test_collection_comprehension_ownership_and_scope(self):
        for tail, leaked in (
                ("for h in handles:\n    h.close()", False),
                ("for h in handles:\n    h.close()\n    break", True),
                ("for h in handles:\n    if stop:\n        break\n    h.close()", True),
                ("handles[0].close()", True),
                ("for h in handles:\n    pass\nh.close()", True)):
            with self.subTest(tail=tail):
                self.assertLeaks("handles = [open(path) for path in paths]\n" + tail,
                                 [("file_handle", 1)] if leaked else [])
        self.assertLeaks("handles = [open(p) for p in []]", [])
        self.assertLeaks("handles = [open(p) for p in paths if False]", [])
        self.assertLeaks("handles = [open(p) for open in factories]\nh = open('real')", [("file_handle", 2)])
        self.assertLeaks("h = open('a')\nclosed = [h.close() for path in paths]", [("file_handle", 1)])
        self.assertLeaks("h = open('a')\nhandles = [h for path in paths]\nfor item in handles:\n    item.close()",
                         [("file_handle", 1)])

    def test_accumulated_tasks_require_a_real_full_join(self):
        prefix = "import asyncio\nasync def run(xs):\n"
        for construction, line in (
                ("tasks = [asyncio.create_task(work(x)) for x in xs]", 3),
                ("tasks = []\nfor x in xs:\n    tasks.append(asyncio.create_task(work(x)))", 5),
                ("tasks = []\nfor x in xs:\n    child = asyncio.create_task(work(x))\n    tasks.append(child)", 5)):
            for tail, leaked in (
                    ("await asyncio.gather(*tasks)", False),
                    ("await asyncio.wait(tasks)", False),
                    ("for t in tasks:\n    await t", False),
                    ("for t in tasks:\n    t.cancel()", False),
                    ("for t in tasks:\n    await t\n    break", True),
                    ("await asyncio.wait(tasks, timeout=timeout)", True),
                    ("asyncio.gather(*tasks)", True),
                    ("await tasks[-1]", True),
                    ("tasks.clear()\nawait asyncio.gather(*tasks)", True),
                    ("group = asyncio.gather(*tasks)\ntasks.clear()\nawait group", False),
                    ("waiter = asyncio.wait(tasks)\ntasks.clear()\nawait waiter", True)):
                with self.subTest(construction=construction, tail=tail):
                    self.assertLeaks(prefix + textwrap.indent(construction + "\n" + tail, "    "),
                                     [("asyncio_task", line)] if leaked else [])

    def test_mutable_task_collection_is_shared_across_aliases(self):
        for tail, leaked in (
                ("copy = tasks\ncopy.clear()\nawait asyncio.gather(*tasks)", True),
                ("tasks.pop()\nawait asyncio.wait(tasks)", True),
                ("tasks[0] = other\nawait asyncio.gather(*tasks)", True),
                ("if stop:\n    tasks.clear()\nawait asyncio.gather(*tasks)", True),
                ("tasks = []\ntasks.append(task)\nawait asyncio.gather(*tasks)", False),
                ("group = asyncio.gather(*tasks)\ntasks.clear()\nawait group", False),
                ("waiter = asyncio.wait(tasks)\ntasks.clear()\nawait waiter", True)):
            with self.subTest(tail=tail):
                self.assertTaskLeaks("tasks = [task]\n" + tail, [("asyncio_task", 3)] if leaked else [])

    def test_append_proof_across_breaks_and_conditional_construction(self):
        for body, leaked in (
                ("tasks.append(asyncio.create_task(work(x)))\nif stop:\n    break", False),
                ("if enabled:\n    tasks.append(asyncio.create_task(work(x)))", False),
                ("item = asyncio.create_task(work(x))\nif enabled:\n    tasks.append(item)", True),
                ("item = asyncio.create_task(work(x))\nif enabled:\n    tasks.append(item)\nelse:\n    item.cancel()", False),
                ("item = asyncio.create_task(work(x))\nif enabled:\n    tasks.append(item)\nelse:\n    break", True)):
            with self.subTest(body=body):
                source = ("import asyncio\nasync def run(xs):\n    tasks = []\n    for x in xs:\n" +
                          textwrap.indent(body, "        ") + "\n    await asyncio.gather(*tasks)")
                self.assertLeaks(source, [("asyncio_task", 5)] if leaked else [])

    def test_collections_do_not_certify_removed_or_unresolved_members(self):
        for mutation in ("list.clear(tasks)", "empty = tasks.clear\nempty()", "mutate(tasks)",
                         "del tasks[:]", "tasks.remove(task)", "tasks[:] = []"):
            with self.subTest(mutation=mutation):
                self.assertTaskLeaks("tasks = [task]\n" + mutation + "\nawait asyncio.gather(*tasks)",
                                     [("asyncio_task", 3)])
        self.assertTaskLeaks("tasks = []\nadd = tasks.append\nadd(task)\nawait asyncio.gather(*tasks)", [])
        self.assertTaskLeaks("tasks = [task]\nfor t in tasks:\n    await t", [])
        self.assertTaskLeaks("tasks = [task]\ncopy = tasks.copy()\ntasks.clear()\nawait asyncio.wait(copy)", [])
        self.assertTaskLeaks("tasks = [task]\n" + "tasks = [*tasks, *tasks]\n" * 100 +
                             "await asyncio.gather(*tasks)", [("asyncio_task", 3)])

    def test_previous_iteration_release_must_match_the_carried_receiver(self):
        self.assertLeaks("f = open(first)\nfor p in paths:\n    f.close()\n    f = open(p)\nf.close()", [])
        self.assertLeaks("f = None\nfor p in paths:\n    if f is not None:\n        f.close()\n"
                         "    f = open(p)\nif f is not None:\n    f.close()", [])
        self.assertLeaks("f = None\nfor p in paths:\n    if ready:\n        f.close()\n"
                         "    f = open(p)\nf.close()", [("file_handle", 5)])
        self.assertLeaks("for f in paths:\n    f.close()\n    f = open(path)\nf.close()", [("file_handle", 3)])
        self.assertLeaks("for p in paths:\n    other.close()\n    f = open(p)\nf.close()", [("file_handle", 3)])

    def test_inner_iterations_and_filtered_out_allocations_remain_owned(self):
        self.assertLeaks("files = []\nfor group in groups:\n    for p in ('a', 'b'):\n"
                         "        h = open(p)\n    files.append(h)\nfor h in files:\n    h.close()",
                         [("file_handle", 4)])
        self.assertLeaks("files = [h for p in paths if (h := open(p)) if accept(h)]\n"
                         "for h in files:\n    h.close()", [("file_handle", 1)])
        self.assertLeaks("paths = ['a']\nfor p in paths:\n    h = open(p)\n"
                         "    if p == 'a':\n        paths.append('b')\nh.close()", [("file_handle", 3)])
        self.assertLeaks("paths = ['a']\nfor p in paths:\n    h = open(p)\n"
                         "    paths.append('b')\n    break\nh.close()", [])

    def test_repeated_indices_and_possible_alias_writes(self):
        for release, leaked in (("files[0].close()", True), ("files[-1].close()", False),
                                ("files.pop(0).close()", False)):
            with self.subTest(release=release):
                self.assertLeaks("files = []\nfor p in ('a', 'b'):\n    files.append(open(p))\n    " + release,
                                 [("file_handle", 3)] if leaked else [])
        for alias in ("alias = files if test else []", "if test:\n    alias = files\nelse:\n    alias = []"):
            for write in ("alias.clear()", "alias[0] = other", "mutate(alias)"):
                with self.subTest(alias=alias, write=write):
                    self.assertLeaks(f"files = [open('a')]\n{alias}\n{write}\nfor f in files:\n    f.close()",
                                     [("file_handle", 1)])

    @unittest.skipIf(sys.version_info < (3, 10), "Python pattern matching requires 3.10")
    def test_match_arms_do_not_cleanup_sibling_handles(self):
        self.assertLeaks("f = open('x')\nmatch tag:\n    case 1:\n        f.close()", [("file_handle", 1)])
        self.assertLeaks("match tag:\n    case 1:\n        f = open('x')\n    case _:\n"
                         "        f = open('y')\nf.close()", [])
        self.assertLeaks("f = open('x')\nmatch tag:\n    case f:\n        f.close()", [("file_handle", 1)])

    def test_alias_survives_original_name_rebinding(self):
        self.assertLeaks("handle = open('first')\nalias = handle\nhandle = open('second')\nalias.close()\nhandle.close()", [])

    def test_alias_cleanup_does_not_release_the_new_binding(self):
        self.assertLeaks("handle = open('first')\nalias = handle\nhandle = open('second')\nalias.close()", [("file_handle", 3)])

    def test_chained_assignment_has_one_resource_identity(self):
        self.assertLeaks("first = second = open('x')\nsecond.close()", [])
        self.assertLeaks("first = second = open('x')", [("file_handle", 1)])

    def test_tuple_assignment_keeps_distinct_resources(self):
        self.assertLeaks("left, right = open('left'), open('right')\nleft.close()\nright.close()", [])
        self.assertLeaks("left, right = open('left'), open('right')\nleft.close()", [("file_handle", 1)])

    def test_parallel_assignment_snapshots_rhs_bindings(self):
        self.assertLeaks("left = open('left')\nright = open('right')\nleft, right = right, left\nleft.close()", [("file_handle", 1)])

    def test_socketpair_endpoints_are_independent(self):
        self.assertLeaks("import socket\nleft, right = socket.socketpair()\nleft.close()", [("socket_handle", 2)])
        self.assertLeaks("import socket\nleft, right = socket.socketpair()\nleft.close()\nright.close()", [])

    def test_annotated_alias_keeps_resource_identity(self):
        self.assertLeaks("handle = open('x')\nalias: object = handle\nalias.close()", [])

    def test_named_expression_keeps_resource_identity(self):
        self.assertLeaks("(handle := open('x')).close()", [])

    def test_delete_invalidates_the_binding_but_not_other_aliases(self):
        self.assertLeaks("handle = open('x')\ndel handle\nhandle.close()", [("file_handle", 1)])
        self.assertLeaks("handle = open('x')\nalias = handle\ndel handle\nalias.close()", [])

    def test_starred_unpacking_keeps_endpoint_identity(self):
        self.assertLeaks("first, *rest = [open('a'), open('b')]\nlast, = rest\nfirst.close()\nlast.close()", [])

    def test_attribute_alias_cleanup(self):
        self.assertLeaks("holder.handle = open('x')\nalias = holder.handle\nalias.close()", [])

    def test_rebinding_object_invalidates_its_tracked_attributes(self):
        self.assertLeaks("holder.handle = open('x')\nholder = other\nholder.handle.close()", [("file_handle", 1)])

    def test_uncalled_function_cannot_release_outer_resource(self):
        self.assertLeaks("handle = open('x')\ndef cleanup():\n    handle.close()", [("file_handle", 1)])

    def test_uncalled_lambda_cannot_release_outer_resource(self):
        self.assertLeaks("handle = open('x')\ncleanup = lambda: handle.close()", [("file_handle", 1)])

    def test_called_closure_releases_enclosing_resource(self):
        # test_resource_helper's nested-scope case: inner() runs the close.
        self.assertLeaks("""
            import asyncio
            def outer():
                fh = open('x')
                async def inner():
                    fh.close()
                asyncio.run(inner())
        """, [])
        self.assertLeaks("handle = open('x')\ndef cleanup():\n    handle.close()\ncleanup()", [])

    def test_uncalled_closure_does_not_release_enclosing_resource(self):
        self.assertLeaks("handle = open('x')\ndef cleanup():\n    handle.close()", [("file_handle", 1)])
        self.assertLeaks("""
            def outer():
                fh = open('x')
                def inner():
                    fh.close()
                return 1
        """, [("file_handle", 2)])

    def test_same_named_inner_binding_does_not_release_outer(self):
        self.assertLeaks("""
            handle = open('outer')
            def inner():
                handle = open('inner')
                handle.close()
                handle.close()
        """, [("file_handle", 1)])

    def test_function_arguments_do_not_release_outer_resources(self):
        self.assertLeaks("handle = open('outer')\ndef inner(handle):\n    handle.close()", [("file_handle", 1)])

    def test_nested_function_still_resolves_imported_factories(self):
        self.assertLeaks("""
            from socket import socket as make_socket
            def outer():
                def inner():
                    handle = make_socket()
                    handle.close()
        """, [])

    def test_direct_factory_cleanup_still_works(self):
        self.assertLeaks("open('x').close()\nimport socket\nsocket.socket().close()", [])

    def test_stack_tracks_registrations_by_identity_across_rebinding_and_transfer(self):
        for body, lines in (
                ("f = s.enter_context(open('a'))", []),
                ("f = open('a')\ns.push(f)", []),
                ("f = open('a')\ns.callback(f.close)\nf = open('b')", [5]),
                ("f = open('a')\nclose = f.close\nf = open('b')\ns.callback(close)", [5]),
                ("s.enter_context(open('a'))\ns = Stack()\ns.enter_context(open('b'))", [5]),
                ("f = open('a')\nif flag:\n    s.callback(f.close)", [3]),
                ("f = open('a')\nif flag:\n    s.callback(f.close)\nelse:\n    f.close()", []),
                ("f = open('a')\ns.enter_context(lib.nullcontext(f))", [3]),
                ("s.enter_context(lib.closing(open('a')))", []),
                ("alias = s\nadd = alias.enter_context\nadd(open('a'))", []),
                ("s.enter_context(open('a'))\ns.pop_all()\ns.enter_context(open('b'))", [3]),
                ("s.enter_context(open('a'))\nmoved = s.pop_all()\nmoved.close()", []),
                ("s.enter_context(open('a'))\nif flag:\n    s.pop_all()", [3]),
                ("s.enter_context(open('a'))\nif flag:\n    s.pop_all().close()", []),
                ("s.enter_context(open('a'))\ndetach = s.pop_all if flag else noop\ndetach()", [3]),
                ("s.enter_context(open('a'))\ndef detach():\n    s.pop_all()\ndetach()", [3]),
                ("s.enter_context(open('a'))\ndef detach():\n    s.pop_all()", []),
                ("alias = s\nalias.callback = noop\nf = open('a')\ns.callback(f.close)", [5]),
                ("inner = s.enter_context(Stack())\ninner.enter_context(open('a'))", []),
                ("inner = Stack()\ns.callback(inner.close)\ninner.enter_context(open('a'))", []),
                ("inner = s.enter_context(Stack())\ninner.enter_context(open('a'))\ninner.pop_all()", [4])):
            with self.subTest(body=body):
                self.assertLeaks("import contextlib as lib; Stack = lib.ExitStack\nwith Stack() as s:\n" +
                                 textwrap.indent(body, "    "), [("file_handle", line) for line in lines])

    def test_stack_cleanup_runs_only_on_exits_reaching_it(self):
        for tail, leaked in (
                ("", True), ("s.close()", False), ("with s:\n    pass", False),
                ("if flag:\n    return\nwith s:\n    pass", True),
                ("try:\n    return\nfinally:\n    s.close()", False),
                ("s.pop_all()\ns.close()", True), ("other = Stack()\nother.close()", True)):
            with self.subTest(tail=tail):
                self.assertLeaks("from contextlib import ExitStack as Stack\ndef run():\n    s = Stack()\n"
                                 "    s.enter_context(open('a'))\n" + textwrap.indent(tail, "    "),
                                 [("file_handle", 4)] if leaked else [])
        self.assertLeaks("import contextlib\ns = contextlib.ExitStack()\ns.enter_context(open('a'))\n"
                         "s.close()\ns.enter_context(open('b'))", [("file_handle", 5)])
        self.assertLeaks("def f(ExitStack):\n    with ExitStack() as s:\n        s.enter_context(open('a'))",
                         [("file_handle", 3)])
        for exit_ in ("return", "raise ValueError()", "break", "continue"):
            with self.subTest(exit_=exit_):
                self.assertLeaks("import contextlib\ndef f():\n    for path in paths:\n"
                                 "        with contextlib.ExitStack() as s:\n"
                                 "            s.enter_context(open(path))\n            " + exit_, [])

    def test_stack_repeated_registrations_and_resource_families(self):
        for body, expected in (
                ("for p in paths:\n    s.enter_context(open(p))", []),
                ("for p in paths:\n    f = open(p)\n    s.callback(f.close)", []),
                ("for p in paths:\n    f = open(p)\ns.callback(f.close)", [("file_handle", 4)]),
                ("files = [s.enter_context(open(p)) for p in paths]", []),
                ("files = [s.enter_context(open(p)) for p in paths]\ns.pop_all()", [("file_handle", 3)]),
                ("s.enter_context(socket.socket())\ns.push(subprocess.Popen(cmd))", []),
                ("task = asyncio.create_task(work())\ns.callback(task.cancel)", []),
                ("task = asyncio.create_task(work())\ns.push(task)", [("asyncio_task", 3)])):
            with self.subTest(body=body):
                self.assertLeaks("import asyncio, contextlib, socket, subprocess\nwith contextlib.ExitStack() as s:\n"
                                 + textwrap.indent(body, "    "), expected)

    def test_async_exit_stack_requires_actual_execution(self):
        for tail, leaked in (
                ("s.aclose()", True), ("await s.aclose()", False),
                ("drain = s.aclose()\nawait drain", False),
                ("drain = s.aclose()\ns.pop_all()\nawait drain", True),
                ("async with s:\n    return", False), ("await s.pop_all().aclose()", False),
                ("async with Stack() as outer:\n    await outer.enter_async_context(s)", False),
                ("async with Stack() as outer:\n    outer.enter_async_context(s)", True),
                ("async with Stack() as outer:\n    outer.push_async_callback(s.aclose)", False)):
            with self.subTest(tail=tail):
                self.assertLeaks("from contextlib import AsyncExitStack as Stack\nasync def run():\n"
                                 "    s = Stack()\n    s.enter_context(open('a'))\n" +
                                 textwrap.indent(tail, "    "), [("file_handle", 4)] if leaked else [])

    def test_with_existing_handle_and_alias_closes_that_identity(self):
        self.assertLeaks("handle = open('x')\nwith handle as alias:\n    alias.read()", [])

    def test_with_cleanup_does_not_follow_rebinding_inside_body(self):
        self.assertLeaks("handle = open('first')\nwith handle:\n    handle = open('second')", [("file_handle", 3)])

    def test_unknown_with_target_cannot_close_a_previous_binding(self):
        self.assertLeaks("handle = open('x')\nwith unrelated() as handle:\n    handle.close()", [("file_handle", 1)])

    def test_contextlib_closing_supports_import_and_resource_aliases(self):
        for wrapper in ("import contextlib\nwith contextlib.closing(handle):", "from contextlib import closing as managed\nwith managed(handle):"):
            with self.subTest(wrapper=wrapper):
                self.assertLeaks("handle = open('x')\n" + wrapper + "\n    pass", [])

    def test_stored_context_manager_keeps_its_owned_resource(self):
        self.assertLeaks("from contextlib import closing\nhandle = open('x')\nmanager = closing(handle)\nhandle = other\nwith manager:\n    pass", [])
        self.assertLeaks("from contextlib import closing\nmanager = closing(open('x'))", [("file_handle", 2)])

    def test_unknown_context_manager_does_not_own_arbitrary_arguments(self):
        self.assertLeaks("with unrelated(open('x')):\n    pass", [("file_handle", 1)])

    def test_nullcontext_does_not_close_its_value(self):
        self.assertLeaks("from contextlib import nullcontext\nwith nullcontext(open('x')) as handle:\n    pass", [("file_handle", 2)])
        self.assertLeaks("from contextlib import nullcontext\nwith nullcontext(open('x')) as handle:\n    handle.close()", [])

    def test_context_manager_owns_only_its_result_not_nested_acquisitions(self):
        self.assertLeaks("with open('x', opener=make_opener(open('config'))):\n    pass", [("file_handle", 1)])

    def test_with_method_result_does_not_close_receiver(self):
        self.assertLeaks("with open('x').read():\n    pass", [("file_handle", 1)])

    def test_synchronous_resources_are_not_async_context_managers(self):
        self.assertLeaks("async def run():\n    async with open('x'):\n        pass", [("file_handle", 2)])

    def test_native_socket_and_process_context_managers(self):
        self.assertLeaks("import socket\nhandle = socket.socket()\nwith handle:\n    pass", [])
        self.assertLeaks("import subprocess\nhandle = subprocess.Popen(['true'])\nwith handle:\n    pass", [])

    def test_shutdown_is_not_socket_close(self):
        self.assertLeaks("import socket\nhandle = socket.socket()\nhandle.shutdown(socket.SHUT_RDWR)", [("socket_handle", 2)])
        self.assertLeaks("import socket\nhandle = socket.socket()\nhandle.shutdown(socket.SHUT_RDWR)\nhandle.close()", [])

    def test_signalling_a_process_does_not_reap_it(self):
        for method in ("kill", "terminate"):
            with self.subTest(method=method):
                code = f"import subprocess\nhandle = subprocess.Popen(['true'])\nhandle.{method}()"
                self.assertLeaks(code, [("popen_handle", 2)])
                self.assertLeaks(code + "\nhandle.wait()", [])

    def assertTaskLeaks(self, body, expected):
        prefix = "import asyncio\nasync def run():\n    task = asyncio.create_task(work())\n"
        self.assertLeaks(prefix + textwrap.indent(textwrap.dedent(body).strip(), "    "), expected)

    def test_unawaited_supervisors_do_not_release_tasks(self):
        for call in ("asyncio.gather(task)", "asyncio.wait([task])", "asyncio.wait_for(task, 1)"):
            with self.subTest(call=call):
                self.assertTaskLeaks(call, [("asyncio_task", 3)])

    def test_awaited_supervisors_release_their_inputs(self):
        for call in ("asyncio.gather(task)", "asyncio.wait([task])", "asyncio.wait_for(task, 1)"):
            with self.subTest(call=call):
                self.assertTaskLeaks("await " + call, [])

    def test_stored_supervisor_is_only_effective_when_awaited(self):
        self.assertTaskLeaks("group = asyncio.gather(task)", [("asyncio_task", 3)])
        self.assertTaskLeaks("group = asyncio.gather(task)\nawait group", [])
        self.assertTaskLeaks("group = asyncio.gather(task)\nalias = group\ngroup = other\nawait alias", [])

    def test_supervisor_snapshots_task_identity_before_rebinding(self):
        self.assertTaskLeaks("group = asyncio.gather(task)\ntask = asyncio.create_task(other())\nawait group", [("asyncio_task", 5)])

    def test_awaiting_a_list_is_not_awaiting_its_tasks(self):
        self.assertTaskLeaks("tasks = [task]\nawait tasks", [("asyncio_task", 3)])

    def test_invalid_gather_list_argument_does_not_release_tasks(self):
        self.assertTaskLeaks("await asyncio.gather([task])", [("asyncio_task", 3)])

    def test_starred_gather_and_wait_containers(self):
        for body in ("tasks = [task]\nawait asyncio.gather(*tasks)", "tasks = (task,)\nawait asyncio.wait(tasks)", "await asyncio.wait({task})"):
            with self.subTest(body=body):
                self.assertTaskLeaks(body, [])

    def test_configuration_keywords_are_not_task_arguments(self):
        for body in ("await asyncio.gather(return_exceptions=task)", "await asyncio.wait_for(work(), timeout=task)"):
            with self.subTest(body=body):
                self.assertTaskLeaks(body, [("asyncio_task", 3)])

    def test_task_arguments_may_be_passed_by_keyword(self):
        self.assertTaskLeaks("await asyncio.wait_for(fut=task, timeout=1)", [])
        self.assertTaskLeaks("await asyncio.wait(fs=[task])", [])

    def test_invalid_wait_for_arguments_do_not_prove_supervision(self):
        for arguments in ("task", "task, 1, timeout=2", "task, fut=task, timeout=1"):
            with self.subTest(arguments=arguments):
                self.assertTaskLeaks(f"await asyncio.wait_for({arguments})", [("asyncio_task", 3)])

    def test_wait_timeout_or_partial_completion_leaves_pending_tasks(self):
        for options in ("timeout=0", "timeout=deadline", "return_when=asyncio.FIRST_COMPLETED", "return_when=asyncio.FIRST_EXCEPTION", "**options"):
            with self.subTest(options=options):
                self.assertTaskLeaks(f"await asyncio.wait([task], {options})", [("asyncio_task", 3)])

    def test_wait_all_completed_with_no_timeout_is_observed(self):
        self.assertTaskLeaks("await asyncio.wait([task], timeout=None, return_when=asyncio.ALL_COMPLETED)", [])
        self.assertTaskLeaks("from asyncio import ALL_COMPLETED as complete\nawait asyncio.wait([task], return_when=complete)", [])

    def test_invalid_wait_input_is_not_supervision(self):
        self.assertTaskLeaks("await asyncio.wait(task)", [("asyncio_task", 3)])

    def test_nested_awaited_supervisors(self):
        self.assertTaskLeaks("await asyncio.gather(asyncio.wait_for(task, 1))", [])
        self.assertTaskLeaks("asyncio.gather(asyncio.wait_for(task, 1))", [("asyncio_task", 3)])

    def test_deep_shared_supervisor_graph_is_not_recursively_expanded(self):
        lines = ["group = task"]
        lines.extend("group = asyncio.gather(group, group)" for _ in range(1200))
        lines.append("await group")
        self.assertTaskLeaks("\n".join(lines), [])

    def test_cancelling_gather_cancels_children_but_coroutine_cancel_is_not_valid(self):
        self.assertTaskLeaks("group = asyncio.gather(task)\ngroup.cancel()", [])
        self.assertTaskLeaks("group = asyncio.wait_for(task, 1)\ngroup.cancel()", [("asyncio_task", 3)])

    def test_existing_selftests(self):
        for name, check in SELF_TESTS:
            with self.subTest(name=name):
                check()

    def test_ensure_future_schedules_and_preserves_known_task_identity(self):
        for body, lines in (
                ("asyncio.ensure_future(work())", [3]),
                ("task = asyncio.ensure_future(work())\nawait task", []),
                ("task = asyncio.ensure_future(work())\ntask.cancel()", []),
                ("task = asyncio.ensure_future(work())\nif ready:\n    await task", [3]),
                ("task = asyncio.create_task(work())\nother = asyncio.ensure_future(task)\nawait other", []),
                ("task = asyncio.create_task(work())\nasyncio.ensure_future(task)", [3]),
                ("task = asyncio.create_task(work())\nother = asyncio.ensure_future(task)\nawait task", []),
                ("task = asyncio.create_task(work())\nother = asyncio.ensure_future(asyncio.gather(task))\nawait other", []),
                ("from asyncio import ensure_future as schedule\njob = schedule(work())", [4]),
                ("schedule = asyncio.ensure_future\njob = schedule(work())\nawait job", []),
                ("schedule = custom.ensure_future\njob = schedule(work())", []),
                ("asyncio.ensure_future = custom\njob = asyncio.ensure_future(work())", [])):
            with self.subTest(body=body):
                self.assertLeaks("import asyncio\nasync def run():\n" + textwrap.indent(body, "    "),
                                 [("asyncio_task", line) for line in lines])

    def test_scheduled_coroutine_observation_follows_its_actual_completion(self):
        for body, lines in (
                ("task = asyncio.create_task(work())\nwrapped = asyncio.ensure_future(asyncio.wait_for(task, 5))\nawait wrapped", []),
                ("task = asyncio.create_task(work())\nwrapped = asyncio.ensure_future(asyncio.wait_for(task, 5))\nwrapped.cancel()", [3]),
                ("tasks = [asyncio.ensure_future(work(x)) for x in xs]\nawait asyncio.gather(*tasks)", []),
                ("tasks = [asyncio.ensure_future(work(x)) for x in xs]\nawait tasks[-1]", [3]),
                ("for x in xs:\n    task = asyncio.ensure_future(work(x))\nawait task", [4]),
                ("task = asyncio.ensure_future(work())\nawait asyncio.wait_for(task, 5)", [])):
            with self.subTest(body=body):
                self.assertLeaks("import asyncio\nasync def run():\n" + textwrap.indent(body, "    "),
                                 [("asyncio_task", line) for line in lines])

        self.assertLeaks("import asyncio\nasync def run():\n    task = asyncio.ensure_future(work())\n"
                         "    await asyncio.wait([task])", [])
        self.assertTaskLeaks("await asyncio.wait([asyncio.ensure_future(asyncio.wait_for(task, 1))])", [])

    def test_shield_schedules_a_coroutine_but_does_not_forward_cancellation(self):
        for body, lines in (
                ("asyncio.shield(work())", [3]),
                ("await asyncio.shield(work())", []),
                ("guard = asyncio.shield(work())\nguard.cancel()", [3]),
                ("guard = asyncio.shield(work())\nawait asyncio.wait_for(guard, 1)", [3]),
                ("guard = asyncio.shield(work())\nawait asyncio.wait_for(guard, None)", []),
                ("task = asyncio.create_task(work())\nawait asyncio.shield(task)", []),
                ("task = asyncio.create_task(work())\nguard = asyncio.shield(task)\nguard.cancel()", [3]),
                ("task = asyncio.create_task(work())\nawait asyncio.wait_for(asyncio.shield(task), 1)", [3]),
                ("task = asyncio.create_task(work())\nawait asyncio.wait_for(asyncio.gather(asyncio.shield(task)), 1)", [3]),
                ("task = asyncio.create_task(work())\ngroup = asyncio.gather(asyncio.shield(task))\ngroup.cancel()", [3]),
                ("task = asyncio.create_task(work())\nawait asyncio.wait_for(asyncio.gather(task), 1)", []),
                ("task = asyncio.create_task(work())\nguard = asyncio.ensure_future(asyncio.shield(task))\nguard.cancel()", [3]),
                ("from asyncio import shield as guard\nawait guard(work())", []),
                ("shield = custom.shield\nshield(work())", [])):
            with self.subTest(body=body):
                self.assertLeaks("import asyncio\nasync def run():\n" + textwrap.indent(body, "    "),
                                 [("asyncio_task", line) for line in lines])

    def test_task_group_owns_only_its_native_children_and_reached_async_exit(self):
        for body, lines in (
                ("async with asyncio.TaskGroup() as group:\n    group.create_task(work())", []),
                ("async with asyncio.TaskGroup() as group:\n    task = group.create_task(work())\n    asyncio.ensure_future(task)", []),
                ("async with asyncio.TaskGroup() as group:\n    task = asyncio.create_task(work())", [4]),
                ("async with asyncio.TaskGroup() as group:\n    asyncio.ensure_future(work())", [4]),
                ("async with asyncio.TaskGroup() as group:\n    group.create_task(asyncio.create_task(work()))", [4]),
                ("async with asyncio.TaskGroup() as group:\n    group.create_task(work())\n    if ready:\n        return", []),
                ("async with asyncio.TaskGroup() as group:\n    group.create_task(work())\n    raise RuntimeError()", []),
                ("async with asyncio.TaskGroup() as group:\n    create = group.create_task\n    for x in xs:\n        create(work(x))", []),
                ("group = asyncio.TaskGroup()\nasync with group as alias:\n    alias.create_task(work())", []),
                ("async with asyncio.TaskGroup() as group:\n    alias = group\n    group = custom\n    alias.create_task(work())", []),
                ("async with asyncio.TaskGroup() as group:\n    task = group.create_task(work())\n    group = asyncio.TaskGroup()\n    asyncio.ensure_future(task)", []),
                ("async with asyncio.TaskGroup() as group:\n    group.create_task = asyncio.create_task\n    group.create_task(work())", [5]),
                ("from asyncio import TaskGroup as Group\nasync with Group() as group:\n    group.create_task(work())", []),
                ("async with custom.TaskGroup() as group:\n    asyncio.ensure_future(work())", [4])):
            with self.subTest(body=body):
                self.assertLeaks("import asyncio\nasync def run():\n" + textwrap.indent(body, "    "),
                                 [("asyncio_task", line) for line in lines])

    def test_timeout_context_cancels_the_waiter_without_adopting_shielded_tasks(self):
        for owner, body, leaked in (
                ("asyncio.timeout(1)", "await asyncio.shield(task)", True),
                ("asyncio.timeout_at(deadline)", "await asyncio.shield(task)", True),
                ("asyncio.timeout(None)", "await asyncio.shield(task)", False),
                ("asyncio.timeout_at(None)", "await asyncio.shield(task)", False),
                ("asyncio.timeout(None)", "scope.reschedule(deadline)\nawait asyncio.shield(task)", True),
                ("asyncio.timeout(1)", "scope.reschedule(None)\nawait asyncio.shield(task)", False),
                ("asyncio.timeout(None)", "alias = scope\nalias.reschedule(deadline)\nawait asyncio.shield(task)", True),
                ("asyncio.timeout(None)", "if flag:\n    scope.reschedule(deadline)\nawait asyncio.shield(task)", True),
                ("asyncio.timeout(None)", "change = scope.reschedule\nchange(deadline)\nawait asyncio.shield(task)", True),
                ("asyncio.timeout(None)", "change = scope.reschedule if flag else noop\nchange(deadline)\nawait asyncio.shield(task)", True),
                ("asyncio.timeout(None)", "alias = scope if flag else other\nalias.reschedule(deadline)\nawait asyncio.shield(task)", True),
                ("asyncio.timeout(None)", "change(scope)\nawait asyncio.shield(task)", True),
                ("asyncio.timeout(1)", "await task", False),
                ("asyncio.timeout(1)", "await asyncio.gather(task)", False),
                ("asyncio.timeout(1)", "await asyncio.gather(asyncio.shield(task))", True),
                ("asyncio.timeout(1)", "await asyncio.wait([task])", True)):
            with self.subTest(owner=owner, body=body):
                self.assertTaskLeaks(f"async with {owner} as scope:\n" + textwrap.indent(body, "    "),
                                     [("asyncio_task", 3)] if leaked else [])
        self.assertTaskLeaks("from asyncio import timeout as limit\nasync with limit(1):\n"
                             "    await asyncio.shield(task)", [("asyncio_task", 3)])
        self.assertTaskLeaks("async with asyncio.timeout(1):\n    pass\nawait asyncio.shield(task)", [])

    def test_shadowed_builtin_open_is_not_a_known_factory(self):
        for code in (
            "open = custom_factory\nhandle = open('x')",
            "def run(open):\n    handle = open('x')",
            "def open(path):\n    return custom_factory(path)\nhandle = open('x')",
            "class open:\n    pass\nhandle = open('x')",
        ):
            with self.subTest(code=code):
                self.assertLeaks(code, [])

    def test_shadowed_imported_factory_is_not_a_known_factory(self):
        self.assertLeaks("from io import open as reader\nreader = custom_factory\nhandle = reader('x')", [])

    def test_aliases_of_known_factories_are_detected(self):
        self.assertLeaks("import io\nreader = io.open\nhandle = reader('x')", [("file_handle", 3)])
        self.assertLeaks("reader = open\nhandle = reader('x')\nhandle.close()", [])

    def test_qualified_factory_resolves_module_aliases(self):
        self.assertLeaks("import pathlib as paths\nhandle = paths.Path.open(path)", [("file_handle", 2)])
        self.assertLeaks("from pathlib import Path as P\nhandle = P('x').open()\nhandle.close()", [])

    def test_aliases_of_task_supervisors_are_observed(self):
        self.assertTaskLeaks("join = asyncio.gather\nawait join(task)", [])
        self.assertTaskLeaks("join = asyncio.gather\njoin = unrelated\nawait join(task)", [("asyncio_task", 3)])

    def test_rebound_module_does_not_supply_a_trusted_supervisor(self):
        self.assertLeaks("""
            async def run():
                import asyncio
                task = asyncio.create_task(work())
                asyncio = other_library
                await asyncio.gather(task)
        """, [("asyncio_task", 3)])

    def test_rebound_module_attribute_does_not_supply_a_trusted_supervisor(self):
        self.assertTaskLeaks("asyncio.gather = unrelated\nawait asyncio.gather(task)", [("asyncio_task", 3)])

    def test_import_replaces_an_existing_resource_binding(self):
        self.assertLeaks("handle = open('x')\nimport fileinput as handle\nhandle.close()", [("file_handle", 1)])

    def test_function_definition_replaces_a_resource_binding(self):
        self.assertLeaks("handle = open('x')\ndef handle():\n    pass\nhandle.close()", [("file_handle", 1)])

    def test_function_defaults_execute_in_the_surrounding_scope(self):
        self.assertLeaks("handle = open('x')\ndef run(value=handle.close()):\n    pass", [])
        self.assertLeaks("def run(handle=open('x')):\n    handle.close()", [("file_handle", 1)])

    def test_lambda_defaults_execute_in_the_surrounding_scope(self):
        self.assertLeaks("handle = open('x')\nrun = lambda value=handle.close(): None", [])

    def test_local_imports_do_not_escape_a_class_body(self):
        self.assertLeaks("reader = custom_factory\nclass Config:\n    from io import open as reader\nhandle = reader('x')", [])

    def test_methods_do_not_look_up_free_names_in_the_class_namespace(self):
        self.assertLeaks("""
            import asyncio
            class Runner:
                asyncio = other_library
                async def run(self):
                    task = asyncio.create_task(work())
        """, [("asyncio_task", 5)])

    def test_executed_class_body_can_close_an_outer_resource(self):
        self.assertLeaks("handle = open('x')\nclass Config:\n    handle.close()", [])

    def test_class_bindings_do_not_replace_surrounding_bindings(self):
        self.assertLeaks("handle = open('outer')\nclass Config:\n    handle = open('inner')\n    handle.close()\nhandle.close()", [])

    def test_nested_function_sees_lexical_shadowing_even_before_assignment(self):
        self.assertLeaks("""
            def outer():
                def inner():
                    handle = open('x')
                open = custom_factory
                return inner
        """, [])

    def test_global_declaration_bypasses_an_outer_local_shadow(self):
        self.assertLeaks("""
            import io as reader
            def outer():
                reader = custom_factory
                def inner():
                    global reader
                    handle = reader.open('x')
        """, [("file_handle", 6)])

    def test_function_local_shadow_does_not_change_module_import(self):
        self.assertLeaks("""
            import socket
            def inner():
                socket = custom_library
                handle = socket.socket()
            handle = socket.socket()
        """, [("socket_handle", 5)])

    def test_relative_imports_do_not_impersonate_standard_library_factories(self):
        self.assertLeaks("from .socket import socket as create\nhandle = create()", [])
        self.assertLeaks("from . import socket\nhandle = socket.socket()", [])

    def test_directory_selection_ignores_only_descendants_of_requested_root(self):
        artifacts = ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="lifecycle-parent-", dir=artifacts))
        project = work / "build" / "project"
        project.mkdir(parents=True)
        source = project / "fixture.py"
        source.write_text("handle = open('unclosed')\n", encoding="utf-8")
        nested = project / "build"
        nested.mkdir()
        excluded = nested / "generated.py"
        excluded.write_text("handle = open('generated')\n", encoding="utf-8")

        self.assertEqual([source], collect_files(project))
        # An explicitly selected directory or file remains in scope, even
        # when its name would be excluded while traversing its parent.
        self.assertEqual([excluded], collect_files(nested))
        self.assertEqual([excluded], collect_files(excluded))
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "modules/helpers/resource_lifecycle_py.py"), str(project)],
            text=True, capture_output=True, timeout=15, cwd=project,
        )
        self.assertEqual(0, proc.returncode, msg=proc.stdout + proc.stderr)
        self.assertEqual("", proc.stderr)
        self.assertEqual(1, len(proc.stdout.splitlines()), msg=proc.stdout)
        self.assertIn("fixture.py:1\tfile_handle\t", proc.stdout)
        self.assertNotIn("generated.py", proc.stdout)

    def test_structured_and_legacy_entrypoints_agree(self):
        artifacts = ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="lifecycle-bindings-", dir=artifacts))
        source = work / "fixture.py"
        source.write_text("import socket\nsock = socket.socket()\nsock.close()\nfirst = open('a')\nfirst = open('b')\nfirst.close()\nfirst.close()\n", encoding="utf-8")
        findings = list(run_layer("lifecycle", RunContext(lang="python", files=[source])))
        (work / "result.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
        self.assertEqual([("python.lifecycle.file_handle", 4, "critical")], [(r["rule"], r["line"], r["severity"]) for r in findings])
        command = [sys.executable, "-B", str(ROOT / "modules/helpers/resource_lifecycle_py.py"), str(work)]
        proc = subprocess.run(command, text=True, capture_output=True, timeout=15, cwd=work)
        (work / "stdout.log").write_text(proc.stdout, encoding="utf-8")
        (work / "stderr.log").write_text(proc.stderr, encoding="utf-8")
        self.assertEqual(0, proc.returncode, msg=proc.stdout + proc.stderr)
        self.assertEqual("", proc.stderr)
        self.assertEqual(1, len(proc.stdout.splitlines()), msg=proc.stdout)
        self.assertIn("fixture.py:4\tfile_handle\t", proc.stdout)


if __name__ == "__main__":
    unittest.main()
