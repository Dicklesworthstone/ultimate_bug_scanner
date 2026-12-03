#!/usr/bin/env python3
"""Inactive Python native-iterator oracle, preserved after executor loss.

Base: ae295107. Beads: ultimate_bug_scanner-stdin-provenance and D6.
The six baseline misses below were observed through _Analysis.analyze().
The proposed pairwise/batched acceptance tests and native runtime witnesses
were NOT executed. No production implementation accompanies this checkpoint.

This file is intentionally outside unittest discovery. Run explicitly:
  PYTHONDONTWRITEBYTECODE=1 python3 test-suite/patches/python-pairwise-batched-oracle.py --observe-baseline
  PYTHONDONTWRITEBYTECODE=1 python3 test-suite/patches/python-pairwise-batched-oracle.py

The baseline's "complete" label only means the helper returned without
AnalysisLimit; it is not public CLI completeness or _Project diagnostics.
Fixtures are parsed, never executed. Native witnesses use inert strings only.
No oracle writes files or enables GitHub Actions.
"""
from __future__ import annotations

import ast
import itertools
import json
from pathlib import Path
import subprocess
import sys
import textwrap
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "modules" / "helpers"))
from ubs_core.analyzers import taint_py
from ubs_core.taint_flow import AnalysisLimit


BASELINE_SOURCES = {
    "pairwise": "import sys,itertools\neval(next(itertools.pairwise(sys.stdin))[1])\n",
    "batched": "import sys,itertools\neval(next(itertools.batched(sys.stdin,2))[0])\n",
    "repeat": "import itertools\neval(next(itertools.repeat(input(),2)))\n",
    "cycle": "import sys,itertools\neval(next(itertools.cycle(sys.stdin)))\n",
    "accumulate": "import sys,itertools\neval(next(itertools.accumulate(sys.stdin)))\n",
    "zip_longest": "import sys,itertools\neval(next(itertools.zip_longest(sys.stdin, [1]))[0])\n",
    "tee": "import sys,itertools\na,b=itertools.tee(sys.stdin)\neval(next(a))\n",
    "dict_pop": 'x={"q":input()}\neval(x.pop("q"))\n',
    "getenv_default": 'import os\neval(os.getenv("CMD", input()))\n',
    "getenv_keyword": 'import os\neval(os.getenv(key="CMD"))\n',
    "csv_dictreader": 'import sys,csv\neval(next(csv.DictReader(sys.stdin))["q"])\n',
}


class SourceOracle(unittest.TestCase):
    def scan(self, source):
        source = textwrap.dedent(source).lstrip("\n")
        try:
            return taint_py._Analysis(ast.parse(source)).analyze()
        except AnalysisLimit as exc:
            exc.add_note(source) if hasattr(exc, "add_note") else None
            raise

    def expect(self, source, *rules):
        effects = self.scan(source)
        self.assertEqual(sorted(key[0] for key in effects), sorted(rules),
                         {"source": source, "effects": effects})
        return effects

    def native(self, code):
        result = subprocess.run(
            [sys.executable, "-c", textwrap.dedent(code)],
            capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 0,
                         {"stdout": result.stdout, "stderr": result.stderr, "source": code})
        return json.loads(result.stdout)


class PairwiseOracle(SourceOracle):
    def test_stream_slots_reach_all_sink_domains(self):
        for stream in ("sys.stdin", "sys.__stdin__", "sys.stdin.buffer", "sys.stdin.buffer.raw"):
            for index in (0, 1):
                for sink, rule in (
                    ("eval(value)", "eval"), ("os.system(value)", "command"),
                    ("cursor.execute(value)", "sql"), ("HttpResponse(value)", "xss"),
                    ("requests.get(value)", "ssrf"),
                ):
                    with self.subTest(stream=stream, index=index, rule=rule):
                        self.expect(
                            "import itertools,sys,os,requests\n"
                            f"value=next(itertools.pairwise({stream}))[{index}]\n{sink}\n", rule)

    def test_positions_overlap_and_permanent_exhaustion(self):
        self.expect("""
            import itertools
            rows=itertools.pairwise(('fixed',input(),'tail','end'))
            first=next(rows)
            second=next(rows)
            third=next(rows)
            empty=next(rows,('fixed','fixed'))
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
            cursor.execute(third[0])
            cursor.execute(third[1])
            cursor.execute(empty[0])
        """, "sql", "sql")

    def test_shared_child_does_not_replace_the_retained_item(self):
        self.expect("""
            import itertools
            child=itertools.chain(('fixed',input(),'skip','tail'))
            rows=itertools.pairwise(child)
            alias=rows
            first=next(rows)
            next(child)
            second=next(alias)
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
        """, "sql", "sql")

    def test_conditional_consumption_keeps_both_possible_slots(self):
        self.expect("""
            import itertools
            rows=itertools.pairwise(('fixed',input(),'tail'))
            alias=rows
            if flag:
                next(alias)
            pair=next(rows,('fixed','fixed'))
            cursor.execute(pair[0])
            cursor.execute(pair[1])
        """, "sql", "sql")

    def test_empty_singleton_unused_and_fixed_controls(self):
        for values in ("()", "(input(),)", "('fixed','tail')", "'abc'", "b'abc'"):
            with self.subTest(values=values):
                self.expect(
                    f"import itertools\nrows=itertools.pairwise({values})\n"
                    "pair=next(rows,('fixed','fixed'))\n"
                    "cursor.execute(pair[0])\ncursor.execute(pair[1])\n")
        self.expect("import itertools,sys\nrows=itertools.pairwise(sys.stdin)\n"
                    "cursor.execute('fixed')\n")
        self.expect("import itertools\nrows=itertools.pairwise((input(),))\n"
                    "next(rows)\ncursor.execute(input())\n")

    def test_materialization_loop_and_comprehension(self):
        for consume in ("list", "tuple"):
            with self.subTest(consume=consume):
                self.expect(
                    "import itertools\n"
                    f"pairs={consume}(itertools.pairwise(('fixed',input(),'tail')))\n"
                    "cursor.execute(pairs[0][0])\ncursor.execute(pairs[0][1])\n"
                    "cursor.execute(pairs[1][0])\ncursor.execute(pairs[1][1])\n",
                    "sql", "sql")
        self.expect("import itertools,sys\n"
                    "for left,right in itertools.pairwise(sys.stdin):\n"
                    " cursor.execute(left)\n cursor.execute(right)\n", "sql", "sql")
        self.expect("import itertools,sys\n"
                    "values=[right for left,right in itertools.pairwise(sys.stdin)]\n"
                    "cursor.execute(values[0])\n", "sql")

    def test_captured_constructor_and_bound_reader(self):
        self.expect("import sys\nfrom itertools import pairwise as pairs\n"
                    "saved=pairs\npairs=None\ncursor.execute(next(saved(sys.stdin))[1])\n", "sql")
        self.expect("import itertools,sys\nrows=itertools.pairwise(sys.stdin)\n"
                    "read=rows.__next__\nrows=None\ncursor.execute(read()[0])\n", "sql")

    def test_selected_helpers_keep_cursors(self):
        for body in (
            "def make(values):\n return itertools.pairwise(values)\n"
            "cursor.execute(next(make(sys.stdin))[1])\n",
            "def read(values):\n return next(itertools.pairwise(values))[0]\n"
            "cursor.execute(read(sys.stdin))\n",
            "def make(values):\n return itertools.pairwise(values)\n"
            "rows=make(('fixed',input(),'tail'))\nnext(rows)\n"
            "cursor.execute(next(rows)[0])\n",
        ):
            with self.subTest(body=body):
                self.expect("import itertools,sys\n" + body, "sql")

    def test_callbacks_follow_lazy_consumption_order(self):
        self.expect("""
            import itertools
            value='fixed'
            def remember(row):
                global value
                value=row
                return row
            child=map(remember,('fixed',input(),'tail'))
            rows=itertools.pairwise(child)
            before=value
            first=next(rows)
            middle=value
            second=next(rows)
            after=value
            cursor.execute(before)
            cursor.execute(middle)
            cursor.execute(after)
        """, "sql")

    def test_callback_stop_iteration_is_permanent_for_pairwise(self):
        self.expect("""
            import itertools
            value='fixed'
            def stop(row):
                global value
                value=row
                raise StopIteration
            rows=itertools.pairwise(map(stop,(input(),'fixed')))
            next(rows,'default')
            first=value
            next(rows,'default')
            second=value
            cursor.execute(first)
            cursor.execute(second)
        """, "sql", "sql")

    def test_sanitizers_keep_their_sink_domains(self):
        self.expect("import itertools,html\n"
                    "pair=next(itertools.pairwise((html.escape(input()),'fixed')))\n"
                    "HttpResponse(pair[0])\ncursor.execute(pair[0])\n", "sql")
        self.expect("import itertools,shlex,os\n"
                    "pair=next(itertools.pairwise(('fixed',shlex.quote(input()))))\n"
                    "os.system('echo '+pair[1])\ncursor.execute(pair[1])\n", "sql")

    def test_lookalikes_do_not_acquire_native_identity(self):
        for imported in ("from application.itertools import pairwise",
                         "from .itertools import pairwise"):
            with self.subTest(imported=imported):
                self.expect(imported + "\nimport sys\n"
                            "cursor.execute(next(pairwise(sys.stdin))[0])\n")
        self.expect("import sys\nfrom itertools import pairwise\n"
                    "def pairwise(stream):\n return (('fixed','fixed'),)\n"
                    "cursor.execute(pairwise(sys.stdin)[0][1])\n")

    def test_unknown_inputs_mutation_replacement_and_escape_are_explicit(self):
        for body in (
            "rows=itertools.pairwise(unknown())\nnext(rows)\n",
            "items=['fixed','tail']\nrows=itertools.pairwise(items)\n"
            "items[0]=input()\nnext(rows)\n",
            "itertools.pairwise=other\nnext(itertools.pairwise(sys.stdin))\n",
            "rows=itertools.pairwise(sys.stdin)\nopaque(rows)\nnext(rows)\n",
        ):
            with self.subTest(body=body), self.assertRaises(AnalysisLimit):
                self.scan("import itertools,sys\n" + body)

    @unittest.skipUnless(hasattr(itertools, "pairwise"), "native runtime lacks pairwise")
    def test_cpython_laziness_overlap_and_eof_witness(self):
        self.assertEqual(self.native(r"""
            import io,itertools,json
            seen=[]
            def remember(value):
                seen.append(value)
                return value
            child=map(remember,('fixed','source','skip','tail'))
            pairs=itertools.pairwise(child)
            before=list(seen)
            first=next(pairs)
            skipped=next(child)
            second=next(pairs)
            end=next(pairs,None)
            stream=io.StringIO('a\nb\n')
            exhausted=itertools.pairwise(stream)
            complete=list(exhausted)
            stream.seek(0)
            after_seek=next(exhausted,None)
            print(json.dumps([before,first,skipped,second,end,seen,complete,after_seek]))
        """), [[], ["fixed", "source"], "skip", ["source", "tail"], None,
               ["fixed", "source", "skip", "tail"], [["a\n", "b\n"]], None])


class BatchedOracle(SourceOracle):
    def test_stream_slots_reach_all_sink_domains(self):
        for stream in ("sys.stdin", "sys.__stdin__", "sys.stdin.buffer", "sys.stdin.buffer.raw"):
            for index in (0, 1):
                for sink, rule in (
                    ("eval(value)", "eval"), ("os.system(value)", "command"),
                    ("cursor.execute(value)", "sql"), ("HttpResponse(value)", "xss"),
                    ("requests.get(value)", "ssrf"),
                ):
                    with self.subTest(stream=stream, index=index, rule=rule):
                        self.expect("import itertools,sys,os,requests\n"
                                    f"value=next(itertools.batched({stream},2))[{index}]\n"
                                    + sink + "\n", rule)

    def test_positions_and_short_final_batch(self):
        self.expect("""
            import itertools
            rows=itertools.batched(('fixed',input(),'tail'),2)
            first=next(rows)
            second=next(rows)
            empty=next(rows,('fixed',))
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(empty[0])
        """, "sql")
        self.expect("import itertools\n"
                    "cursor.execute(next(itertools.batched((input(),),2))[0])\n", "sql")

    def test_alias_and_shared_child_consumption(self):
        self.expect("""
            import itertools
            child=itertools.chain(('fixed',input(),'skip','tail','end'))
            rows=itertools.batched(child,2)
            alias=rows
            first=next(alias)
            next(child)
            second=next(rows)
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
        """, "sql")

    def test_empty_unused_fixed_and_invalid_size_controls(self):
        for values in ("()", "('fixed','tail')", "'abc'", "b'abc'"):
            with self.subTest(values=values):
                self.expect(f"import itertools\nrows=itertools.batched({values},2)\n"
                            "batch=next(rows,('fixed',))\ncursor.execute(batch[0])\n")
        self.expect("import itertools,sys\nrows=itertools.batched(sys.stdin,2)\n"
                    "cursor.execute('fixed')\n")
        for size in (0, -1, False):
            with self.subTest(size=size):
                self.expect("import itertools\ntry:\n"
                            f" rows=itertools.batched((input(),),{size!r})\n"
                            " cursor.execute(input())\nexcept ValueError:\n pass\n")

    def test_keyword_arguments_and_selected_helpers(self):
        self.expect("import itertools,sys\n"
                    "cursor.execute(next(itertools.batched(iterable=sys.stdin,n=2))[1])\n", "sql")
        for body in (
            "def make(values):\n return itertools.batched(values,2)\n"
            "cursor.execute(next(make(sys.stdin))[1])\n",
            "def read(values):\n return next(itertools.batched(values,2))[0]\n"
            "cursor.execute(read(sys.stdin))\n",
        ):
            with self.subTest(body=body):
                self.expect("import itertools,sys\n" + body, "sql")

    def test_strict_short_batch_raises_without_yielding_its_payload(self):
        self.expect("""
            import itertools
            rows=itertools.batched(('fixed',input(),'tail'),2,strict=True)
            first=next(rows)
            try:
                second=next(rows)
                cursor.execute(input())
            except ValueError:
                pass
            cursor.execute(first[0])
            cursor.execute(first[1])
        """, "sql")
        self.expect("import itertools\ntry:\n"
                    " rows=itertools.batched((input(),),2,strict=True)\n"
                    " next(rows)\n cursor.execute(input())\nexcept ValueError:\n pass\n")

    def test_callbacks_are_lazy_and_partial_batches_keep_effects(self):
        self.expect("""
            import itertools
            value='fixed'
            def remember(row):
                global value
                value=row
                return row
            child=map(remember,('fixed',input(),'tail'))
            rows=itertools.batched(child,2)
            before=value
            first=next(rows)
            middle=value
            second=next(rows)
            after=value
            cursor.execute(before)
            cursor.execute(middle)
            cursor.execute(after)
        """, "sql")

    def test_materialization_and_loop_unpacking(self):
        self.expect("import itertools\n"
                    "groups=list(itertools.batched(('fixed',input(),'tail'),2))\n"
                    "cursor.execute(groups[0][0])\ncursor.execute(groups[0][1])\n"
                    "cursor.execute(groups[1][0])\n", "sql")
        self.expect("import itertools,sys\n"
                    "for left,right in itertools.batched(sys.stdin,2):\n"
                    " cursor.execute(left)\n cursor.execute(right)\n", "sql", "sql")

    def test_unknown_protocols_and_mutations_remain_explicit(self):
        for body in (
            "rows=itertools.batched(unknown(),2)\nnext(rows)\n",
            "rows=itertools.batched(sys.stdin,unknown())\nnext(rows)\n",
            "rows=itertools.batched(sys.stdin,2,strict=unknown())\nnext(rows)\n",
            "items=['fixed','tail']\nrows=itertools.batched(items,2)\n"
            "items[0]=input()\nnext(rows)\n",
            "itertools.batched=other\nnext(itertools.batched(sys.stdin,2))\n",
        ):
            with self.subTest(body=body), self.assertRaises(AnalysisLimit):
                self.scan("import itertools,sys\n" + body)

    @unittest.skipUnless(hasattr(itertools, "batched"), "native runtime lacks batched")
    def test_cpython_partial_batch_and_permanent_empty_eof_witness(self):
        # A partial nonstrict batch does not permanently exhaust its adapter.
        # Once an empty pull reports EOF, later seeks cannot restart it.
        self.assertEqual(self.native(r"""
            import io,itertools,json
            stream=io.StringIO('a\n')
            batches=itertools.batched(stream,2)
            before=stream.tell()
            first=next(batches)
            stream.seek(0)
            resumed=next(batches)
            end=next(batches,None)
            stream.seek(0)
            permanent=next(batches,None)
            print(json.dumps([before,first,resumed,end,permanent]))
        """), [0, ["a\n"], ["a\n"], None, None])


class TimedResult(unittest.TextTestResult):
    def startTest(self, test):
        self.started = time.monotonic()
        self.stream.writeln(f"[{test.id()}] RUN")
        super().startTest(test)

    def addSuccess(self, test):
        super().addSuccess(test)
        self.stream.writeln(f"[{test.id()}] PASS ({time.monotonic() - self.started:.3f}s)")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.stream.writeln(f"[{test.id()}] FAIL ({time.monotonic() - self.started:.3f}s)")

    def addError(self, test, err):
        super().addError(test, err)
        self.stream.writeln(f"[{test.id()}] ERROR ({time.monotonic() - self.started:.3f}s)")


def observe_baseline():
    for label, source in BASELINE_SOURCES.items():
        try:
            effects = taint_py._Analysis(ast.parse(source)).analyze()
            print(label, "complete", [key[:3] for key in effects])
        except AnalysisLimit as exc:
            print(label, "INCOMPLETE", str(exc)[:220])
        except Exception as exc:
            print(label, "ERROR", type(exc).__name__, str(exc)[:180])


if __name__ == "__main__":
    if sys.argv[1:] == ["--observe-baseline"]:
        observe_baseline()
    else:
        runner = unittest.TextTestRunner(verbosity=2, resultclass=TimedResult)
        unittest.main(testRunner=runner)
