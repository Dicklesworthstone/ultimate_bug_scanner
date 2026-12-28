"""Source-level regressions for Python taint flow, never executed fixtures."""
from __future__ import annotations

import ast
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'modules' / 'helpers'))
from ubs_core.analyzers import taint_py
from ubs_core.io import temporary_directory
from ubs_core.registry import RunContext


class SourceTest(unittest.TestCase):
    def scan(self, source: str):
        with temporary_directory(prefix='ubs-taint-dataflow-') as tmp:
            path = Path(tmp) / 'view.py'
            path.write_text(textwrap.dedent(source).lstrip('\n'), encoding='utf-8')
            return list(taint_py.run(RunContext(lang='python', files=[path])))

    def assert_rules(self, source: str, *rules: str):
        findings = self.scan(source)
        self.assertEqual(sorted(f['rule'] for f in findings),
                         sorted(f'python.taint.{r}' for r in rules), findings)
        return findings


class SanitizerDomainTests(SourceTest):
    def test_html_escaping_is_not_sql_command_or_eval_sanitization(self):
        for sanitizer in ('html.escape', 'django.utils.html.escape', 'flask.escape', 'bleach.clean'):
            for sink, rule in (("cursor.execute('select ' + q)", 'sql'),
                               ('os.system(q)', 'command'), ('eval(q)', 'eval')):
                with self.subTest(sanitizer=sanitizer, sink=sink):
                    self.assert_rules(f"q = {sanitizer}(request.args['q'])\n{sink}\n", rule)

    def test_shell_quoting_only_protects_shell_code(self):
        for sink, expected in (("os.system('echo ' + q)", ()),
                               ('cursor.execute(q)', ('sql',)),
                               ('eval(q)', ('eval',)),
                               ('HttpResponse(q)', ('xss',)),
                               ('subprocess.run([q])', ('command',)),
                               ("os.execv(q, ['arg'])", ('command',))):
            with self.subTest(sink=sink):
                self.assert_rules(f"q = shlex.quote(input())\n{sink}\n", *expected)

    def test_marking_safe_does_not_escape(self):
        for marker in ('mark_safe', 'django.utils.safestring.mark_safe', 'Markup', 'markupsafe.Markup'):
            with self.subTest(marker=marker):
                self.assert_rules(f'HttpResponse({marker}(input()))\n', 'xss')

    def test_url_encoding_is_not_a_generic_sanitizer(self):
        self.assert_rules("eval(urllib.parse.quote(input()))\n", 'eval')

    def test_escaping_one_operand_does_not_hide_another(self):
        self.assert_rules("q = input()\nHttpResponse(html.escape(q) + q)\n", 'xss')
        self.assert_rules("q = input()\nHttpResponse(html.escape('safe') + q)\n", 'xss')
        self.assert_rules("q = input()\nHttpResponse(html.escape(q) + html.escape(q))\n")

    def test_sanitizer_name_in_a_string_is_not_a_sanitizer(self):
        self.assert_rules("q = input()\neval('html.escape' + q)\n", 'eval')

    def test_aliases_resolve_and_shadowing_revokes_sanitizer_identity(self):
        self.assert_rules('from html import escape as e\nHttpResponse(e(input()))\n')
        self.assert_rules('import html as h\nHttpResponse(h.escape(input()))\n')
        self.assert_rules('from html import escape as e\ne = other\nHttpResponse(e(input()))\n', 'xss')
        self.assert_rules('import html\nhtml = other\nHttpResponse(html.escape(input()))\n', 'xss')

    def test_configurable_cleaner_is_not_assumed_safe(self):
        self.assert_rules("HttpResponse(bleach.clean(input(), tags=['script']))\n", 'xss')


class SinkArgumentTests(SourceTest):
    def test_bound_sql_parameters_are_not_query_text(self):
        for query in ("'select * from t where k = %s'", "'select * from t where k = ?'",
                      "'select * from t where k = :key'"):
            with self.subTest(query=query):
                self.assert_rules(f'q = input()\ncursor.execute({query}, (q,))\n')
        self.assert_rules("q = input()\ncursor.execute('select ' + q, (123,))\n", 'sql')
        self.assert_rules("q = input()\ncursor.execute(query=q, params=('safe',))\n", 'sql')

    def test_literal_argv_arguments_are_not_executable_code(self):
        self.assert_rules("subprocess.run(['echo', input()])\n")
        self.assert_rules("subprocess.run(['echo', input()], shell=False)\n")
        self.assert_rules("subprocess.run([input(), 'safe'])\n", 'command')
        self.assert_rules("subprocess.run('echo ' + input(), shell=True)\n", 'command')
        self.assert_rules("subprocess.run(args=['echo', input()])\n")
        self.assert_rules("subprocess.run(args=[input(), 'safe'])\n", 'command')

    def test_eval_globals_are_not_executed_as_source(self):
        self.assert_rules("eval('1', {'data': input()})\n")
        self.assert_rules("eval(input(), {})\n", 'eval')

    def test_response_headers_are_not_response_html(self):
        self.assert_rules("HttpResponse('safe', headers={'x': input()})\n")
        self.assert_rules("HttpResponse(content=input())\n", 'xss')

    def test_alias_sources_and_sinks(self):
        self.assert_rules('from flask import request as req\nfrom os import system as execute\nexecute(req.args["q"])\n', 'command')
        self.assert_rules('from subprocess import run as launch\nlaunch(input(), shell=True)\n', 'command')
        self.assert_rules('eval(event["body"])\n', 'eval')


class ArgparseSourceTests(SourceTest):
    def test_ambient_text_reaches_all_sink_domains(self):
        for sink, rule in (("cursor.execute(value)", 'sql'), ('os.system(value)', 'command'),
                           ('eval(value)', 'eval'), ('HttpResponse(value)', 'xss'),
                           ('requests.get(value)', 'ssrf')):
            with self.subTest(rule=rule):
                self.assert_rules('import argparse, os, requests\n'
                                  'parser=argparse.ArgumentParser()\n'
                                  'parser.add_argument("--value")\n'
                                  'value=parser.parse_args().value\n' + sink + '\n', rule)

    def test_import_aliases_positionals_and_destinations(self):
        cases = (
            ('import argparse as cli\np=cli.ArgumentParser()\n', 'p.add_argument("query")\n', 'query'),
            ('from argparse import ArgumentParser as Parser\np=Parser()\n',
             'p.add_argument("-q","--query",dest="sql",required=True)\n', 'sql'),
        )
        for prefix, configuration, field in cases:
            with self.subTest(field=field):
                self.assert_rules(prefix + configuration + 'args=p.parse_args()\n'
                                  + f'cursor.execute(args.{field})\n', 'sql')

    def test_boolean_and_constant_fields_do_not_inherit_text_provenance(self):
        findings = self.assert_rules('''
            import argparse
            p=argparse.ArgumentParser()
            p.add_argument('--query')
            p.add_argument('--yes',action='store_true')
            p.add_argument('--no',action='store_false')
            p.add_argument('--mode',action='store_const',const='fixed')
            args=p.parse_args(args=None)
            cursor.execute(args.query)
            cursor.execute(args.yes)
            cursor.execute(args.no)
            cursor.execute(args.mode)
        ''', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [8])

    def test_fixed_argv_and_bound_sql_parameters_are_clean(self):
        self.assert_rules('''
            import argparse
            p=argparse.ArgumentParser()
            p.add_argument('--query')
            p.add_argument('--flag',action='store_true')
            args=p.parse_args(('--query','fixed','--flag'))
            cursor.execute(args.query)
            cursor.execute(args.flag)
            cursor.execute('SELECT ?', (p.parse_args().query,))
        ''')

    def test_explicit_none_still_reads_ambient_text(self):
        for arguments in ('None', 'args=None'):
            with self.subTest(arguments=arguments):
                self.assert_rules('import argparse\np=argparse.ArgumentParser()\n'
                                  'p.add_argument("--query")\n'
                                  f'cursor.execute(p.parse_args({arguments}).query)\n', 'sql')

    def test_default_is_captured_and_only_flows_when_selected(self):
        findings = self.assert_rules('''
            import argparse
            default=input()
            p=argparse.ArgumentParser()
            p.add_argument('--query',default=default)
            default='fixed'
            cursor.execute(p.parse_args([]).query)
            cursor.execute(p.parse_args(['--query','fixed']).query)
        ''', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [6])

    def test_boolean_actions_retain_custom_defaults(self):
        for action, flag in (('store_true', True), ('store_false', False)):
            with self.subTest(action=action):
                findings = self.assert_rules('import argparse\np=argparse.ArgumentParser()\n'
                    + f'p.add_argument("--flag",action={action!r},default=input())\n'
                    + 'cursor.execute(p.parse_args([]).flag)\n'
                    + 'cursor.execute(p.parse_args(["--flag"]).flag)\n', 'sql')
                self.assertEqual([finding['line'] for finding in findings], [4])

    def test_tainted_store_const_is_separate_from_a_clean_default(self):
        findings = self.assert_rules('''
            import argparse
            p=argparse.ArgumentParser()
            p.add_argument('--use',dest='query',action='store_const',const=input(),default='fixed')
            cursor.execute(p.parse_args(['--use']).query)
            cursor.execute(p.parse_args([]).query)
        ''', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [4])

    def test_parser_alias_and_captured_method_observe_later_configuration(self):
        self.assert_rules('''
            import argparse
            p=argparse.ArgumentParser()
            alias=p
            parse=p.parse_args
            alias.add_argument('--query')
            p=None
            cursor.execute(parse().query)
        ''', 'sql')

    def test_configuration_helpers_update_the_original_parser(self):
        findings = self.assert_rules('''
            import argparse
            def configure(parser):
                parser.add_argument('--query',required=True)
                parser.add_argument('--verbose',action='store_true')
            parser=argparse.ArgumentParser()
            configure(parser)
            args=parser.parse_args()
            cursor.execute(args.query)
            cursor.execute(args.verbose)
        ''', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [8])

    def test_factory_calls_keep_distinct_default_cells(self):
        findings = self.assert_rules('''
            import argparse
            def make(default):
                parser=argparse.ArgumentParser()
                parser.add_argument('--query',default=default)
                return parser
            unsafe=make(input())
            clean=make('fixed')
            cursor.execute(unsafe.parse_args([]).query)
            cursor.execute(clean.parse_args([]).query)
        ''', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [8])

    def test_namespace_and_parser_helpers_keep_field_provenance(self):
        self.assert_rules('''
            import argparse
            def read(parser):
                return parser.parse_args().query
            def value(args):
                return args.query
            p=argparse.ArgumentParser()
            p.add_argument('--query')
            cursor.execute(read(p))
            cursor.execute(value(p.parse_args()))
        ''', 'sql', 'sql')

    def test_known_args_keeps_namespace_and_extra_tokens_separate(self):
        findings = self.assert_rules('''
            import argparse
            p=argparse.ArgumentParser()
            p.add_argument('--query')
            p.add_argument('--flag',action='store_true')
            args,extras=p.parse_known_args()
            cursor.execute(args.query)
            cursor.execute(extras[0])
            cursor.execute(args.flag)
        ''', 'sql', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [6, 7])

    def test_fixed_known_args_remainder_and_index_projection_are_clean(self):
        self.assert_rules('''
            import argparse
            p=argparse.ArgumentParser()
            p.add_argument('--query')
            result=p.parse_known_args(['--query','fixed','remaining'])
            cursor.execute(result[0].query)
            cursor.execute(result[1][0])
            args,extras=p.parse_known_args(['--query','fixed','remaining'])
            cursor.execute(args.query)
            cursor.execute(extras[0])
        ''')

    def test_literal_parse_failures_stop_the_normal_path(self):
        for argv in ('[]', '["--unknown"]', '["--query"]'):
            with self.subTest(argv=argv):
                self.assert_rules('import argparse\np=argparse.ArgumentParser()\n'
                    'p.add_argument("--query",required=True)\ntry:\n'
                    + f'    p.parse_args({argv})\n'
                    + '    cursor.execute(input())\nexcept SystemExit:\n    pass\n'
                    + 'cursor.execute("fixed")\n')

    def test_literal_help_exit_does_not_read_host_arguments_or_write_output(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assert_rules('import argparse\np=argparse.ArgumentParser()\n'
                              'p.add_argument("--query")\np.parse_args(["--help"])\n'
                              'cursor.execute(input())\n')
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(stderr.getvalue(), '')

    def test_empty_namespace_has_no_input_text(self):
        self.assert_rules('import argparse\np=argparse.ArgumentParser()\np.parse_args([])\n'
                          'cursor.execute("fixed")\n')

    def test_unsupported_grammar_and_value_protocols_are_explicit(self):
        configurations = (
            "p.add_argument('--query',type=int)",
            "p.add_argument('--query',choices=('fixed',))",
            "p.add_argument('--query',nargs='+')",
            "p.add_argument('--query',action='append')",
            "p.add_argument('--query',action='count')",
            "p.add_argument('--query',action=custom_action)",
            "p.add_argument('--query',default={'text':'fixed'})",
            "p.add_argument('--query',default=opaque())",
        )
        for configuration in configurations:
            with self.subTest(configuration=configuration), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import argparse\np=argparse.ArgumentParser()\n' + configuration + '\n'
                          'cursor.execute(p.parse_args().query)\n')

    def test_metadata_formatting_failure_is_an_explicit_boundary(self):
        sources = (
            'import argparse\np=argparse.ArgumentParser(usage="%(missing)s")\n',
            'import argparse\np=argparse.ArgumentParser()\n'
            'p.add_argument("--query",help="%(missing)s")\n',
        )
        for source in sources:
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(source + 'try:\n p.parse_args(["--help"])\n'
                          'except (KeyError,ValueError):\n cursor.execute(input())\n')

    def test_module_docstring_is_inert_parser_metadata(self):
        # ArgumentParser(description=__doc__) is the usual CLI header (#251).
        sources = (
            '"""Sample CLI."""\nimport argparse\np=argparse.ArgumentParser(description=__doc__)\n'
            'p.add_argument("--query")\ncursor.execute(p.parse_args().query)\n',
            'import argparse\np=argparse.ArgumentParser(epilog=__doc__)\n'
            'p.add_argument("--query")\ncursor.execute(p.parse_args().query)\n',
            '"""Sample CLI."""\nimport argparse\ndef main():\n'
            ' p=argparse.ArgumentParser(description=__doc__)\n'
            ' p.add_argument("--query")\n cursor.execute(p.parse_args().query)\n',
        )
        for source in sources:
            with self.subTest(source=source):
                self.assert_rules(source, 'sql')

    def test_rebindable_module_docstring_stays_unresolved(self):
        parser = ('p=argparse.ArgumentParser(description=__doc__)\n'
                  'p.add_argument("--query")\ncursor.execute(p.parse_args().query)\n')
        writers = (
            '__doc__ = input()\n',
            'del __doc__\n',
            'def reset():\n global __doc__\n __doc__ = input()\nreset()\n',
        )
        for writer in writers:
            with self.subTest(writer=writer), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('"""Doc."""\nimport argparse\n' + writer + parser)

    def test_imported_module_docstring_write_keeps_it_unresolved(self):
        view = ('"""Doc."""\nimport argparse\np=argparse.ArgumentParser(description=__doc__)\n'
                'p.add_argument("--query")\ncursor.execute(p.parse_args().query)\n')

        def scan(peer):
            with temporary_directory(prefix='ubs-taint-dataflow-') as tmp:
                paths = [Path(tmp) / 'view.py', Path(tmp) / 'other.py']
                paths[0].write_text(view, encoding='utf-8')
                paths[1].write_text(peer, encoding='utf-8')
                return sorted(f['rule'] for f in taint_py.run(RunContext(lang='python', files=paths)))

        self.assertEqual(scan('import view\nVALUE = 1\n'), ['python.taint.sql'])
        with self.assertRaises(taint_py.AnalysisLimit):
            scan('import view\nview.__doc__ = input()\n')

    def test_dynamic_argv_namespace_and_file_expansion_are_explicit(self):
        sources = (
            'import argparse\np=argparse.ArgumentParser(fromfile_prefix_chars="@")\n',
            'import argparse\np=argparse.ArgumentParser()\np.add_argument("--query")\n'
            'p.parse_args(["--query",input()])\n',
            'import argparse\np=argparse.ArgumentParser()\np.parse_args(namespace=external)\n',
        )
        for source in sources:
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(source)

    def test_parser_action_and_namespace_mutation_or_escape_are_explicit(self):
        prefix = 'import argparse\np=argparse.ArgumentParser()\naction=p.add_argument("--query")\n'
        for statement in ('p.parse_args=other', 'action.default=input()', 'unknown(p)',
                          'items=[p]', 'args=p.parse_args(); args.query=input()'):
            with self.subTest(statement=statement), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(prefix + statement + '\ncursor.execute(p.parse_args().query)\n')

    def test_ambient_argv_replacement_and_alias_access_are_explicit(self):
        prefix = 'import argparse,sys\np=argparse.ArgumentParser()\np.add_argument("--query")\n'
        for statement in ('sys.argv=["program","--query","fixed"]',
                          'args=sys.argv; args[:]=["program","--query","fixed"]',
                          'system=sys; system.argv.clear()'):
            with self.subTest(statement=statement), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(prefix + statement + '\ncursor.execute(p.parse_args().query)\n')

    def test_known_namespace_unpack_to_a_container_keeps_the_escape_boundary(self):
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('import argparse\nbox={}\np=argparse.ArgumentParser()\n'
                      'p.add_argument("--query")\nbox["args"],extras=p.parse_known_args()\n'
                      'cursor.execute(box["args"].query)\n')

    def test_whole_namespace_protocols_do_not_erase_field_provenance(self):
        prefix = ('import argparse\np=argparse.ArgumentParser()\np.add_argument("--query")\n'
                  'args=p.parse_args()\n')
        for use in ('cursor.execute(f"{args}")', 'cursor.execute(str(args))',
                    'if args:\n cursor.execute(input())', 'for value in args:\n cursor.execute(value)',
                    'cursor.execute(f"{p.parse_args()}")'):
            with self.subTest(use=use), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(prefix + use + '\n')

    def test_qualified_configuration_exception_remains_explicit(self):
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('import argparse\np=argparse.ArgumentParser()\np.add_argument("--query")\n'
                      'try:\n p.add_argument("--query")\nexcept Exception:\n cursor.execute(input())\n')

    def test_namespace_metadata_and_reserved_destinations_are_explicit(self):
        prefix = 'import argparse\np=argparse.ArgumentParser()\np.add_argument("--query")\n'
        for expression in ('p.parse_args().__dict__["query"]', 'p.parse_args()._get_kwargs()',
                           'p.parse_args().__class__'):
            with self.subTest(expression=expression), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(prefix + f'cursor.execute({expression})\n')
        for destination in ('__dict__', '__class__', '_get_kwargs'):
            with self.subTest(destination=destination), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import argparse\np=argparse.ArgumentParser()\n'
                          + f'p.add_argument("--query",dest={destination!r})\n')

    def test_replaced_native_namespace_does_not_retain_native_authority(self):
        for replacement in ('argparse.ArgumentParser=other', 'argparse.ArgumentParser.parse_args=other'):
            with self.subTest(replacement=replacement), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import argparse\n' + replacement + '\np=argparse.ArgumentParser()\n'
                          'p.add_argument("--query")\ncursor.execute(p.parse_args().query)\n')

    def test_independent_findings_survive_an_unsupported_parser(self):
        with temporary_directory(prefix='ubs-argparse-partial-') as directory:
            path = Path(directory) / 'view.py'
            path.write_text('import argparse\ncursor.execute(input())\n'
                            'p=argparse.ArgumentParser()\np.add_argument("--query",type=int)\n', encoding='utf-8')
            findings = []
            with self.assertRaises(taint_py.AnalysisLimit):
                findings.extend(taint_py.run(RunContext(lang='python', files=[path])))
            self.assertEqual([(f['rule'], f['line']) for f in findings], [('python.taint.sql', 2)])

    def test_shadowed_and_relative_constructors_do_not_gain_native_identity(self):
        self.assert_rules('from . import argparse\np=argparse.ArgumentParser()\n'
                          'p.add_argument("--query")\ncursor.execute(p.parse_args().query)\n')
        self.assert_rules('from argparse import ArgumentParser\n'
                          'ArgumentParser=lambda: None\np=ArgumentParser()\n'
                          'cursor.execute("fixed")\n')

    def test_cpython_argparse_witnesses_defaults_aliases_and_parse_exits(self):
        from test_keep_temp import prevent_child_deletion
        witness = '''
import argparse, contextlib, io, json, sys
events=[]
p=argparse.ArgumentParser(prog='fixture')
parse=p.parse_args
p.add_argument('--query', default='TAINT')
p.add_argument('--flag', action='store_true', default='TAINT')
p.add_argument('--mode', action='store_const', const='TAINT', default='fixed')
absent=parse([])
present=parse(['--query','fixed','--flag','--mode'])
events.append([absent.query,absent.flag,absent.mode,present.query,present.flag,present.mode])
known,extras=p.parse_known_args(['--query','fixed','remaining'])
events.append([known.query,extras])
def make(default):
    parser=argparse.ArgumentParser(prog='fixture')
    parser.add_argument('--query', default=default)
    return parser
events.append([make('TAINT').parse_args([]).query,make('fixed').parse_args([]).query])
required=argparse.ArgumentParser(prog='fixture')
required.add_argument('--query', required=True)
for argv in ([],['--unknown'],['--query']):
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            required.parse_args(argv)
            events.append('unreachable')
        except SystemExit as exc:
            events.append(exc.code)
sys.argv=['fixture','--query','TAINT']
events.append(p.parse_args().query)
print(json.dumps(events))
'''
        result = subprocess.run([sys.executable, '-B', '-c', witness], capture_output=True,
                                text=True, timeout=15, preexec_fn=prevent_child_deletion)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [
            ['TAINT', 'TAINT', 'fixed', 'fixed', True, 'TAINT'],
            ['fixed', ['remaining']], ['TAINT', 'fixed'], 2, 2, 2, 'TAINT'])


class PathlibReadTests(SourceTest):
    def test_native_text_reads_feed_generator_predicates(self):
        for setup, expression in (
            ('from pathlib import Path\n', "Path('config.txt').read_text()"),
            ('import pathlib as paths\n', "paths.Path('config.txt').read_text(encoding='utf-8')"),
            ('from pathlib import PosixPath as File\n', "File('config.txt').read_text('utf-8', 'strict')"),
        ):
            with self.subTest(expression=expression):
                self.assert_rules(setup + f'text = {expression}\n'
                                  "found = any(marker in text for marker in ('allow', 'deny'))\n"
                                  "eval('fixed')\n")

    def test_native_text_read_lines_retain_primitive_elements(self):
        self.assert_rules('''
            from pathlib import Path
            lines = Path('config.txt').read_text(encoding='utf-8').splitlines()
            matched = any('allow' in line for line in lines)
            eval('fixed')
        ''')

    def test_native_text_loop_predicates_finish_before_the_next_global_store(self):
        self.assert_rules('''
            from pathlib import Path
            lines = Path('config.txt').read_text(encoding='utf-8').splitlines()
            for line in lines:
                matched = any(marker in line for marker in ('allow', 'deny'))
            eval('fixed')
        ''')

    def test_native_text_reads_preserve_incoming_source_provenance(self):
        for sink, rule in (("cursor.execute('select ' + text)", 'sql'),
                           ('os.system(text)', 'command'), ('eval(text)', 'eval'),
                           ('HttpResponse(text)', 'xss'), ('requests.get(text)', 'ssrf')):
            with self.subTest(rule=rule):
                self.assert_rules('from pathlib import Path\nimport os, requests\n'
                                  'text = Path(input()).read_text()\n'
                                  "matched = any(marker in text for marker in ('allow', 'deny'))\n"
                                  + sink + '\n', rule)

    def test_captured_native_readers_retain_their_receiver(self):
        cases = (
            "from pathlib import Path\nFile = Path\nPath = None\n"
            "text = File('config.txt').read_text()\n",
            "from pathlib import Path\npath = Path('config.txt')\nread = path.read_text\n"
            "path = None\ntext = read()\n",
            "import pathlib\nFile = pathlib.Path\npathlib = None\n"
            "text = File('config.txt').read_text()\n",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules(source + "matched = any(marker in text for marker in ('allow',))\n"
                                  "eval('fixed')\n")

    def test_native_text_results_reach_selected_predicate_helpers(self):
        self.assert_rules('''
            from pathlib import Path
            def allowed(text):
                return any(marker in text for marker in ('allow', 'deny'))
            matched = allowed(Path('config.txt').read_text())
            eval('fixed')
        ''')

    def test_native_read_contract_matches_cpython(self):
        # Execute only a harmless stdlib type/predicate witness, never a
        # scanned security fixture or any text read from the input file.
        artifacts = ROOT / 'test-suite' / 'artifacts' / 'python-pathlib-native'
        artifacts.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix='read-', dir=artifacts))
        source = work / 'config.txt'
        source.write_text('allow\nsecond line\n', encoding='utf-8')
        witness = '''
from pathlib import Path
import json, sys
File = Path
path = File(sys.argv[1])
read = path.read_text
path = None
text = read(encoding='utf-8', errors='strict')
print(json.dumps([type(text) is str, any('allow' in line for line in text.splitlines()),
                  all(type(line) is str for line in text.splitlines())]))
'''
        (work / 'witness.py').write_text(witness, encoding='utf-8')
        native = subprocess.run([sys.executable, '-c', witness, str(source)],
                                text=True, capture_output=True, check=False, timeout=20)
        (work / 'stdout.log').write_text(native.stdout, encoding='utf-8')
        (work / 'stderr.log').write_text(native.stderr, encoding='utf-8')
        self.assertEqual(native.returncode, 0, native.stderr)
        self.assertEqual(json.loads(native.stdout), [True, True, True])

    def test_unproved_readers_cannot_grant_primitive_generator_inputs(self):
        cases = (
            "from .pathlib import Path\ntext = Path('config.txt').read_text()\n",
            "from pathlib import Path\nPath = external_path\ntext = Path('config.txt').read_text()\n",
            "from pathlib import Path\nPath.read_text = external_read\ntext = Path('config.txt').read_text()\n",
            "from pathlib import Path\nconfigure(Path)\ntext = Path('config.txt').read_text()\n",
            "from pathlib import Path\npath = Path('config.txt')\nconfigure(path)\ntext = path.read_text()\n",
            "from pathlib import Path\ntext = Path(custom_path).read_text()\n",
            "from pathlib import Path\ntext = Path('config.txt').read_text(encoding=custom_encoding)\n",
            "from pathlib import Path\ntext = Path('config.txt').read_text(encoding='application-codec')\n",
            "from pathlib import Path\ntext = Path('config.txt').read_text(errors='application-handler')\n",
            "from pathlib import Path\nconfigure(Path.read_text)\ntext = Path('config.txt').read_text()\n",
            "from pathlib import Path\nimport io\nconfigure(io)\ntext = Path('config.txt').read_text()\n",
            "from pathlib import Path\nimport codecs\ncodecs.register_error('strict', custom_handler)\n"
            "text = Path('config.txt').read_text()\n",
            "from pathlib import Path\npath = Path('config.txt')\nread = path.read_text\n"
            "configure(path)\ntext = read()\n",
        )
        for source in cases:
            with self.subTest(source=source):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source + "matched = any(marker in text for marker in ('allow',))\n"
                              "eval('fixed')\n")

    def test_open_protocol_mutation_and_escaped_members_remain_incomplete(self):
        operations = (
            'Path.open = custom_open\n',
            'File = Path\nFile.read_text = custom_read\n',
            'path.open = custom_open\n',
            'path.read_text = custom_read\n',
            'configure(path.open)\n',
            'saved_open = path.open\nconfigure(saved_open)\n',
            'configure(path.absolute)\n',
            'configure(read)\n',
            'import sys\nsys.addaudithook(hook)\n',
            'from sys import addaudithook as install\ninstall(hook)\n',
            'import sys\nsys.settrace(tracer)\n',
            'import threading\nthreading.setprofile(profiler)\n',
            'import sys\nconfigure(sys.modules)\n',
            'import io\nio.text_encoding = custom_encoding\n',
            'import io\nconfigure(io.text_encoding)\n',
            'box = [path]\nconfigure(box)\n',
            'box = (path,)\nconfigure(box)\n',
            "box = {'reader': path}\nconfigure(box)\n",
            'box = [read]\nconfigure(box)\n',
            'box = [[path]]\nconfigure(box)\n',
            'holder.path = path\nconfigure(holder)\n',
            'import posixpath\nposixpath.splitroot = custom_parser\n',
            'from posixpath import splitroot as parse\nconfigure(parse)\n',
            'import ntpath\nconfigure(ntpath)\n',
            'from pathlib import _local as internals\nconfigure(internals)\n',
            'import io\nconfigure(io.TextIOWrapper)\n',
        )
        for operation in operations:
            with self.subTest(operation=operation):
                source = ("from pathlib import Path\npath = Path('config.txt')\n"
                          'read = path.read_text\n' + operation + 'text = read()\n'
                          "matched = any(marker in text for marker in ('allow',))\n"
                          "eval('fixed')\n")
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source)

    def test_unused_native_path_containers_do_not_invent_read_obligations(self):
        self.assert_rules("from pathlib import Path\npaths = [Path('config.txt')]\neval('fixed')\n")


class EnvironmentSourceTests(SourceTest):
    def test_original_argv_and_its_bound_methods_retain_the_process_source(self):
        cases = (
            ('import sys\n', 'sys.orig_argv[-1]'),
            ('from sys import orig_argv as args\n', 'args.pop()'),
            ('import sys as runtime\n', 'runtime.orig_argv.copy()[-1]'),
            ('from sys import orig_argv as args\nget = args.__getitem__\n', 'get(-1)'),
        )
        for setup, expression in cases:
            with self.subTest(setup=setup, expression=expression):
                self.assert_rules(setup + f'HttpResponse({expression})\n', 'xss')
        self.assert_rules("from sys import orig_argv as args\nargs = ['fixed']\n"
                          "HttpResponse(args[-1])\n")
        self.assert_rules("from .sys import orig_argv as args\nHttpResponse(args[-1])\n")
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation'):
            self.scan("import sys\nsys.orig_argv = ['fixed']\nHttpResponse(sys.orig_argv[-1])\n")

    def test_exec_path_uses_process_path_only_for_omitted_or_none_env(self):
        prelude = "import os\ndef env(mapping):\n    return os.get_exec_path(mapping)[0]\n"
        cases = (
            ('os.get_exec_path()[0]', ('xss',)),
            ('os.get_exec_path({})[0]', ()),
            ('env({})', ()),
            ('env(None)', ('xss',)),
        )
        for expression, expected in cases:
            with self.subTest(expression=expression):
                self.assert_rules(prelude + f'HttpResponse({expression})\n', *expected)
        self.assert_rules("from os import get_exec_path as lookup\n"
                          "lookup = lambda: ['fixed']\nHttpResponse(lookup()[0])\n")
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation'):
            self.scan("import os\nos.get_exec_path = lambda: ['fixed']\n")

    def test_environment_paths_and_original_argv_reach_native_sinks(self):
        sources = (
            ('from sys import orig_argv as args', 'args[-1]'),
            ('import sys\nlast = sys.orig_argv.__getitem__', 'last(-1)'),
            ('from os import get_exec_path as directories', 'directories(env=None)[0]'),
            ('import os.path as paths', 'paths.expandvars("$UBS_DEMO")'),
            ('from posixpath import expandvars as expand', 'expand(b"${UBS_DEMO}").decode()'),
            ('import ntpath\nexpand = ntpath.expandvars', 'expand(path="%UBS_DEMO%")'),
        )
        sinks = (('os.system(value)', 'command'), ('eval(value)', 'eval'),
                 ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                 ('requests.get(value)', 'ssrf'))
        for setup, expression in sources:
            for sink, rule in sinks:
                with self.subTest(source=expression, sink=sink):
                    self.assert_rules(f'import os, requests\n{setup}\nvalue = {expression}\n{sink}', rule)

    def test_path_sources_keep_native_grammar_and_fixed_environment_controls(self):
        for template in ('plain', '$', '${UNFINISHED', '%WINDOWS_ONLY%', 'price: $ 5'):
            with self.subTest(posix=template):
                self.assert_rules(f'import posixpath\nHttpResponse(posixpath.expandvars({template!r}))')
        for template in ('%%ESCAPED%%', '$$ESCAPED', "'%QUOTED%' and '$QUOTED'", '%UNFINISHED'):
            with self.subTest(windows=template):
                self.assert_rules(f'import ntpath\nHttpResponse(ntpath.expandvars({template!r}))')
        self.assert_rules('''
            import os
            def expand(template):
                return os.path.expandvars(template)
            def directories(env):
                return os.get_exec_path(env)[0]
            cursor.execute(expand("SELECT 1"))
            HttpResponse(directories({"PATH": "/fixed"}))
            cursor.execute("SELECT ?", (expand("$UBS_DEMO"),))
            HttpResponse(directories(None))
            HttpResponse(expand("$UBS_DEMO"))
        ''', 'xss', 'xss')

    def test_path_variable_recognition_matches_native_posix_and_windows(self):
        import ntpath
        import posixpath
        from unittest.mock import patch

        templates = ("fixed", "$", "%%", "$$UBS_DEMO", "$UBS_DEMO/data",
                     "${UBS_DEMO}", "%UBS_DEMO%", "'$UBS_DEMO'", "%unfinished",
                     "%%UBS_DEMO%%", "x${UBS_DEMO}", "'%UBS_DEMO%' and $UBS_DEMO",
                     "${}", "$é", "${illegal=name}", "%illegal=name%", "'$UBS_DEMO",
                     "${unfinished", "%%%UBS_DEMO%")
        with patch.dict(os.environ, {"UBS_DEMO": "ubs-native-witness"}):
            for module in (ntpath, posixpath):
                for template in templates:
                    for value in (template, template.encode()):
                        marker = "ubs-native-witness" if isinstance(value, str) else b"ubs-native-witness"
                        with self.subTest(module=module.__name__, value=value):
                            self.assertEqual(
                                taint_py._expands_environment(value, module.__name__ + '.expandvars'),
                                marker in module.expandvars(value))

    def test_unterminated_posix_brace_preserves_possible_older_python_expansion(self):
        # Older CPython releases search the suffix for a bare variable after
        # an unclosed brace. Recent releases consume the suffix unchanged.
        for value in ('${unfinished $UBS_DEMO', b'${unfinished $UBS_DEMO'):
            with self.subTest(value=value):
                self.assertTrue(taint_py._expands_environment(value, 'posixpath.expandvars'))
                self.assertFalse(taint_py._expands_environment(value, 'ntpath.expandvars'))

    def test_path_source_identity_and_replacement(self):
        for source in (
                "from .os.path import expandvars\nHttpResponse(expandvars('$UBS_DEMO'))",
                "from unrelated import ntpath\nHttpResponse(ntpath.expandvars('%UBS_DEMO%'))",
                "import os\nos = object()\nHttpResponse(os.get_exec_path()[0])",
                "from sys import orig_argv as v\nv = ['fixed']\nHttpResponse(v[-1])",
                "from posixpath import expandvars\nexpandvars = lambda p: 'fixed'\n"
                "HttpResponse(expandvars('$UBS_DEMO'))"):
            with self.subTest(source=source):
                self.assert_rules(source)
        for source in ("import os\nos.get_exec_path = lambda: []",
                       "import sys\ndel sys.orig_argv",
                       "import posixpath\nposixpath.expandvars = lambda p: p",
                       "import os\nos.path.expandvars = lambda p: p"):
            with self.subTest(source=source), self.assertRaisesRegex(
                    taint_py.AnalysisLimit, 'stdlib source member mutation'):
                self.scan(source)

    def test_getters_reach_each_sink_domain(self):
        sinks = (("os.system(value)", 'command'),
                 ("eval(value)", 'eval'),
                 ("cursor.execute('SELECT ' + value)", 'sql'),
                 ("HttpResponse(value)", 'xss'),
                 ("requests.get(value)", 'ssrf'))
        for getter, key, convert in (('getenv', "'UBS_INPUT'", ''),
                                     ('getenvb', "b'UBS_INPUT'", '.decode()')):
            for sink, rule in sinks:
                with self.subTest(getter=getter, sink=sink):
                    self.assert_rules(
                        f'import os, requests\nvalue = os.{getter}({key}){convert}\n{sink}\n', rule)

    def test_getter_aliases_and_literal_defaults_keep_source_identity(self):
        for getter, key, default in (('getenv', "'UBS_INPUT'", "'fixed'"),
                                     ('getenvb', "b'UBS_INPUT'", "b'fixed'")):
            cases = (
                (f'import os as process_env\n', f'process_env.{getter}({key})'),
                (f'from os import {getter} as lookup\n', f'lookup({key}, {default})'),
                (f'import os\n', f'os.{getter}(key={key}, default={default})'),
                (f'import os\nlookup = os.{getter}\nos = None\n', f'lookup({key})'),
                (f'from os import {getter} as lookup\nsaved = lookup\nlookup = lambda key: {default}\n',
                 f'saved({key})'),
            )
            for setup, expression in cases:
                with self.subTest(getter=getter, expression=expression, setup=setup):
                    self.assert_rules(setup + f'eval({expression})\n', 'eval')

    def test_getter_is_captured_before_argument_rebinding(self):
        self.assert_rules('''
            import os
            value = os.getenv(((os := None), 'UBS_INPUT')[1])
            eval(value)
        ''', 'eval')
        self.assert_rules('''
            from os import getenv as lookup
            value = lookup(((lookup := lambda key: 'fixed'), 'UBS_INPUT')[1])
            eval(value)
        ''', 'eval')

    def test_getter_names_and_unused_callables_are_not_sources(self):
        self.assert_rules('''
            def getenv(key):
                return 'fixed'
            eval(getenv('UBS_INPUT'))
        ''')
        self.assert_rules('''
            import os
            class Settings:
                @staticmethod
                def getenv(key):
                    return 'fixed'
            os = Settings
            eval(os.getenv('UBS_INPUT'))
        ''')
        for module in ('custom_os', 'application.os', '.os', '..os'):
            with self.subTest(module=module):
                self.assert_rules(f'from {module} import getenv as lookup\neval(lookup("UBS_INPUT"))\n')
        self.assert_rules('import os\neval(os.getenv_extra("UBS_INPUT"))\n')
        self.assert_rules('from os import getenv as lookup\nHttpResponse(str(lookup))\n')
        self.assert_rules('''
            from os import getenv as lookup
            def read(lookup):
                return lookup('UBS_INPUT')
            eval(read(lambda key: 'fixed'))
        ''')

    def test_imported_source_collections_keep_their_values(self):
        for module, member, key in (('os', 'environ', "'UBS_INPUT'"),
                                    ('os', 'environb', "b'UBS_INPUT'"),
                                    ('sys', 'argv', '1')):
            with self.subTest(module=module, member=member):
                self.assert_rules(f'from {module} import {member} as values\neval(values[{key}])\n', 'eval')
        self.assert_rules('''
            from os import environ as settings
            saved = settings
            settings = {'UBS_INPUT': 'fixed'}
            eval(saved['UBS_INPUT'])
        ''', 'eval')
        self.assert_rules('''
            from os import environ as settings
            settings = {'UBS_INPUT': 'fixed'}
            eval(settings['UBS_INPUT'])
        ''')
        for module in ('.os', '..os'):
            with self.subTest(module=module):
                self.assert_rules(f'from {module} import environ as values\neval(values["UBS_INPUT"])\n')

    def test_collection_source_names_require_exact_stdlib_identity(self):
        for module, member in (('custom_os', 'environ'), ('application.os', 'environb'),
                               ('OS', 'environ'), ('os', 'environ_extra'),
                               ('os', 'ENVIRON'), ('mysys', 'argv'),
                               ('application.sys', 'argv'), ('SYS', 'argv'),
                               ('sys', 'argv_extra'), ('sys', 'ARGV'),
                               ('.os', 'environ'), ('..os', 'environb'),
                               ('.sys', 'argv'), ('..sys', 'argv')):
            with self.subTest(module=module, member=member, style='imported'):
                self.assert_rules(f'from {module} import {member} as values\neval(values[1])\n')
            relative_prefix = '.' * (len(module) - len(module.lstrip('.')))
            statement = (f'from {relative_prefix} import {module.lstrip(".")} as values'
                         if relative_prefix else f'import {module} as values')
            with self.subTest(module=module, member=member, style='qualified'):
                self.assert_rules(f'{statement}\neval(values.{member}[1])\n')

    def test_source_collection_members_reach_each_sink_domain(self):
        for setup, expression in (
                ('from os import environ as values', "values.get('UBS_INPUT', 'fixed')"),
                ('from os import environb as values', "values[b'UBS_INPUT'].decode()"),
                ('from sys import argv as values', 'values[1]')):
            for sink, rule in (("os.system(value)", 'command'), ("eval(value)", 'eval'),
                               ("cursor.execute('SELECT ' + value)", 'sql'),
                               ("HttpResponse(value)", 'xss'), ("requests.get(value)", 'ssrf')):
                with self.subTest(setup=setup, sink=sink):
                    self.assert_rules(f'import os, requests\n{setup}\nvalue = {expression}\n{sink}\n', rule)

    def test_saved_getter_and_collection_defaults_keep_definition_values(self):
        self.assert_rules('''
            import os
            def read(lookup=os.getenv):
                return lookup('UBS_INPUT')
            os = None
            eval(read())
        ''', 'eval')
        self.assert_rules('''
            from os import environ as values
            def read(values=values):
                return values['UBS_INPUT']
            values = {'UBS_INPUT': 'fixed'}
            eval(read())
        ''', 'eval')
        self.assert_rules('''
            from os import getenv as lookup
            lookup = lambda key: 'fixed'
            def read(lookup=lookup):
                return lookup('UBS_INPUT')
            eval(read())
        ''')

    def test_source_member_replacement_reports_incomplete(self):
        cases = (
            "import os\nos.getenv = lambda key: 'fixed'\neval(os.getenv('UBS_INPUT'))\n",
            "import os\nalias = os\nalias.getenvb = lambda key: b'fixed'\n"
            "eval(os.getenvb(b'UBS_INPUT'))\n",
            "import os\nos.getenv = lambda key: 'fixed'\n"
            "from os import getenv\neval(getenv('UBS_INPUT'))\n",
            "import os\nsaved = os.getenv\nos.getenv = lambda key: 'fixed'\n"
            "eval(saved('UBS_INPUT'))\n",
            "import os\nsaved = os.getenv\nos.environ = {'UBS_INPUT': 'fixed'}\n"
            "eval(saved('UBS_INPUT'))\n",
            "import os\nsaved = os.environ\nos.environ = {'UBS_INPUT': 'fixed'}\n"
            "eval(saved['UBS_INPUT'])\n",
            "import os\ndel os.environb\n",
            "import sys\nsys.argv = ['app', 'fixed']\neval(sys.argv[1])\n",
            "import os\ndef replace(module):\n    module.getenv = lambda key: 'fixed'\n"
            "replace(os)\neval(os.getenv('UBS_INPUT'))\n",
            "import os\ndef replace():\n    os.getenv = lambda key: 'fixed'\n"
            "replace()\ndef read():\n    import os\n    return os.getenv('UBS_INPUT')\n"
            "eval(read())\n",
        )
        for source in cases:
            with self.subTest(source=source):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation'):
                    self.scan(source)

    def test_source_mutation_keeps_established_and_independent_findings(self):
        source = textwrap.dedent('''\
            eval(input())
            import os
            def replace():
                os.getenv = lambda key: 'fixed'
            def independent():
                eval(input())
            replace()
            independent()
        ''')
        engine = taint_py._Analysis(ast.parse(source))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation') as caught:
            engine.analyze()
        sites = {(kind, line) for (kind, line, _column, _label) in caught.exception.effects}
        self.assertEqual(sites, {('eval', 1), ('eval', 6)})

    def test_collection_item_writes_keep_other_environment_inputs(self):
        self.assert_rules('''
            import os
            os.environ['FIXED_SETTING'] = 'fixed'
            eval(os.getenv('OTHER_SETTING'))
        ''', 'eval')
        self.assert_rules('''
            from os import environ as values
            values['FIXED_SETTING'] = 'fixed'
            eval(values['OTHER_SETTING'])
        ''', 'eval')

    def test_environment_data_keeps_sink_specific_safety(self):
        self.assert_rules('''
            import os, subprocess, shlex
            value = os.getenv('UBS_INPUT', 'fixed')
            subprocess.run(['echo', value])
            os.system('echo ' + shlex.quote(value))
            cursor.execute('SELECT * FROM users WHERE name = %s', (value,))
            value = 'fixed'
            eval(value)
        ''')
        self.assert_rules('''
            from os import getenv as lookup
            def read_setting():
                return lookup('UBS_INPUT')
            eval(read_setting())
        ''', 'eval')
        for source in ("os.getenv('UBS_INPUT')", "values['UBS_INPUT']"):
            with self.subTest(source=source):
                self.assert_rules(f'import os, html\nfrom os import environ as values\n'
                                  f'HttpResponse(html.escape({source}))\n')
                self.assert_rules(f'import os, html\nfrom os import environ as values\n'
                                  f'eval(html.escape({source}))\n', 'eval')


class StdinSourceTests(SourceTest):
    def test_text_readers_reach_each_sink_domain(self):
        sinks = (("os.system(value)", 'command'), ("eval(value)", 'eval'),
                 ("cursor.execute('SELECT ' + value)", 'sql'),
                 ("HttpResponse(value)", 'xss'), ("requests.get(value)", 'ssrf'))
        for reader in ('read()', 'readline()', 'readlines()[0]'):
            for sink, rule in sinks:
                with self.subTest(reader=reader, sink=sink):
                    findings = self.assert_rules(
                        f'import sys, requests\nvalue = sys.stdin.{reader}\n{sink}\n', rule)
                    self.assertIn('sys.stdin', findings[0]['message'])

    def test_original_and_binary_stream_readers(self):
        for member in ('stdin', '__stdin__'):
            for suffix, readers in (('', ('read()', 'readline()', 'readlines()[0]', '__next__()')),
                                    ('.buffer', ('read()', 'read1()', 'peek()', 'readline()',
                                                 'readlines()[0]', '__next__()')),
                                    ('.buffer.raw', ('read()', 'readall()', 'readline()',
                                                     'readlines()[0]', '__next__()'))):
                for reader in readers:
                    with self.subTest(member=member, suffix=suffix, reader=reader):
                        self.assert_rules(f'import sys\neval(sys.{member}{suffix}.{reader})\n', 'eval')
        # Buffered-only methods do not establish a text-stream source API.
        self.assert_rules('import sys\neval(sys.stdin.read1())\n')
        self.assert_rules('import sys\neval(sys.stdin.readall())\n')

    def test_imports_and_saved_methods_keep_native_identity(self):
        cases = (
            'import sys as runtime\neval(runtime.stdin.read())\n',
            'from sys import stdin as stream\neval(stream.readline())\n',
            'from sys import __stdin__ as stream\neval(stream.buffer.read())\n',
            'import sys\nstream = sys.stdin.buffer\neval(stream.read1())\n',
            'import sys\nread = sys.stdin.read\neval(read())\n',
            'import sys\nread = sys.stdin.readline\nsys = None\neval(read())\n',
            'from sys import stdin as stream\nread = stream.read\nstream = None\neval(read())\n',
            'import sys\nread = sys.stdin.buffer.raw.read\neval(read())\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules(source, 'eval')

    def test_helpers_returned_handles_and_defaults_keep_provenance(self):
        cases = (
            'def read(stream):\n    return stream.read()\neval(read(sys.stdin))\n',
            'def read(reader):\n    return reader()\neval(read(sys.stdin.readline))\n',
            'def stream():\n    return sys.stdin\neval(stream().read())\n',
            'def read(stream=sys.stdin):\n    return stream.read()\neval(read())\n',
            'def read(reader=sys.stdin.buffer.read):\n    return reader()\neval(read())\n',
            'def read(stream):\n    return next(stream)\neval(read(sys.stdin))\n',
            'def consume(stream):\n    for line in stream:\n        eval(line)\nconsume(sys.stdin)\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules('import sys\n' + source, 'eval')

    def test_reader_is_captured_before_argument_rebinding(self):
        self.assert_rules('''
            import sys
            value = sys.stdin.read(((sys := None), 1)[1])
            eval(value)
        ''', 'eval')
        self.assert_rules('''
            import sys
            read = sys.stdin.readline
            value = read(((read := lambda size: 'fixed'), 1)[1])
            eval(value)
        ''', 'eval')

    def test_helper_global_streams_keep_native_consumption_identity(self):
        consumers = (
            'eval(next(stream))\n', 'eval(list(stream)[0])\n', 'eval(tuple(stream)[0])\n',
            'eval(next(iter(stream)))\n', 'for line in stream:\n    eval(line)\n',
            'lines = [line for line in stream]\neval(lines[0])\n',
        )
        for stream in ('sys.stdin', 'sys.__stdin__', 'sys.stdin.buffer'):
            for consumer in consumers:
                source = ('import sys\ndef consume():\n'
                          + textwrap.indent(f'stream = {stream}\n' + consumer, '    ') + 'consume()\n')
                with self.subTest(stream=stream, consumer=consumer):
                    self.assert_rules(source, 'eval')
        for expression in ('"".join(sys.stdin)', 'b"".join(sys.stdin.buffer)'):
            with self.subTest(expression=expression):
                self.assert_rules('import sys\ndef consume():\n'
                                  f'    eval({expression})\nconsume()\n', 'eval')
        self.assert_rules('import sys\ndef inspect():\n    return sys.stdin.encoding\neval(inspect())\n')
        self.assert_rules('import sys\ndef consume():\n    sys = None\n    eval(next(sys.stdin))\nconsume()\n')
        self.assert_rules('import sys\ndef consume():\n    eval("".join(sys.stdin.buffer))\nconsume()\n')

    def test_lines_are_sources_when_consumed(self):
        consumers = (
            'for line in stream:\n    eval(line)\n',
            'lines = [line for line in stream]\neval(lines[0])\n',
            'eval(next(stream))\n', 'eval(list(stream)[0])\n', 'eval(tuple(stream)[0])\n',
            'iterator = iter(stream)\neval(next(iterator))\n',
            'iterator = stream.__iter__()\neval(iterator.__next__())\n',
            'from builtins import next as consume\neval(consume(stream))\n',
        )
        for stream in ('sys.stdin', 'sys.__stdin__', 'sys.stdin.buffer', 'sys.stdin.buffer.raw'):
            for source in consumers:
                with self.subTest(stream=stream, source=source):
                    self.assert_rules(f'import sys\nstream = {stream}\n' + source, 'eval')
        self.assert_rules('import sys\neval("".join(sys.stdin))\n', 'eval')
        self.assert_rules('import sys\nseparator = ","\neval(separator.join(sys.stdin))\n', 'eval')
        self.assert_rules('import sys\neval(b"".join(sys.stdin.buffer))\n', 'eval')
        self.assert_rules('import sys\neval(b"".join(sys.stdin.buffer.raw))\n', 'eval')
        self.assert_rules('import sys\neval("".join(sys.stdin.buffer))\n')
        self.assert_rules('import sys\neval(b"".join(sys.stdin))\n')

    def test_helper_global_builtin_consumers_keep_native_identity(self):
        for expression in ('builtins.next(sys.stdin)', 'builtins.list(sys.stdin)[0]',
                           'builtins.tuple(sys.stdin)[0]', 'next(builtins.iter(sys.stdin))'):
            with self.subTest(expression=expression):
                self.assert_rules('import builtins, sys\ndef consume():\n'
                                  f'    eval({expression})\nconsume()\n', 'eval')
        self.assert_rules('import builtins as native, sys\ndef consume():\n'
                          '    eval(native.next(sys.stdin))\nconsume()\n', 'eval')
        self.assert_rules('import builtins, sys\nsaved = builtins.next\nbuiltins = None\n'
                          'def consume():\n    eval(saved(sys.stdin))\nconsume()\n', 'eval')
        self.assert_rules('''
            import builtins, sys
            class Local:
                @staticmethod
                def next(stream):
                    return 'fixed'
            def consume():
                builtins = Local
                eval(builtins.next(sys.stdin))
            consume()
        ''')
        self.assert_rules('import application.builtins as native, sys\ndef consume():\n'
                          '    eval(native.next(sys.stdin))\nconsume()\n')

    def test_stream_handles_and_metadata_are_not_input_contents(self):
        for stream in ('sys.stdin', 'sys.__stdin__', 'sys.stdin.buffer', 'sys.stdin.buffer.raw'):
            for expression in ('stream', 'stream.name', 'stream.closed', 'stream.fileno()',
                               'stream.isatty()', 'stream.readable()', 'stream.read',
                               'iter(stream)', 'stream.__iter__()'):
                with self.subTest(stream=stream, expression=expression):
                    self.assert_rules(f'import sys\nstream = {stream}\nHttpResponse(str({expression}))\n')
        self.assert_rules('import sys\neval(sys.stdin.encoding)\neval(sys.stdin.errors)\n')
        self.assert_rules('from sys import stdin as stream\nreader = stream.read\neval("1")\n')

    def test_stored_starred_arguments_keep_captured_positions(self):
        for consume in ('next(*arguments)', 'list(*arguments)[0]', 'tuple(*arguments)[0]',
                        'next(iter(*arguments))', '"".join(*arguments)'):
            with self.subTest(consume=consume):
                self.assert_rules('import sys\narguments = (sys.stdin,)\nsys = None\n'
                                  f'eval({consume})\n', 'eval')
        for stream, methods in (('sys.stdin', ('read', 'readline')),
                                ('sys.stdin.buffer', ('read', 'read1', 'readline'))):
            for method in methods:
                with self.subTest(stream=stream, method=method):
                    self.assert_rules('import sys\nsizes = (0,)\n'
                                      f'eval({stream}.{method}(*sizes))\n')
        self.assert_rules('import sys\nsizes = (1,)\neval(sys.stdin.read(*sizes))\n', 'eval')
        self.assert_rules('import sys\nsizes = ()\neval(sys.stdin.read(*sizes))\n', 'eval')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin iterator argument expansion'):
            self.scan('import sys\neval(next(*sys.stdin))\n')

    def test_zero_length_reads_are_empty_but_zero_hints_are_not(self):
        for stream, methods in (('sys.stdin', ('read', 'readline')),
                                ('sys.stdin.buffer', ('read', 'read1', 'readline')),
                                ('sys.stdin.buffer.raw', ('read', 'readline'))):
            for method in methods:
                for zero in ('0', 'size'):
                    with self.subTest(stream=stream, method=method, zero=zero):
                        self.assert_rules(f'import sys\nsize = 0\neval({stream}.{method}({zero}))\n')
            self.assert_rules(f'import sys\neval({stream}.readlines(0)[0])\n', 'eval')
        self.assert_rules('import sys\neval(sys.stdin.buffer.peek(0))\n', 'eval')
        self.assert_rules('''
            import sys
            def read(stream, size):
                return stream.read(size)
            eval(read(sys.stdin, 0))
        ''')

    def test_unrelated_modules_methods_and_shadowed_names_stay_clean(self):
        for module in ('application.sys', 'mysys', 'SYS', '.sys', '..sys'):
            with self.subTest(module=module):
                self.assert_rules(f'from {module} import stdin as stream\neval(stream.read())\n')
        for member in ('stdin_extra', 'STDIN', 'stdout', 'stderr'):
            with self.subTest(member=member):
                self.assert_rules(f'import sys\neval(sys.{member}.read())\n')
        for method in ('reader', 'read_extra', 'READ'):
            with self.subTest(method=method):
                self.assert_rules(f'import sys\neval(sys.stdin.{method}())\n')
        self.assert_rules('import sys\nsys = None\neval(sys.stdin.read())\n')
        self.assert_rules('import io\nstream = io.StringIO("fixed")\neval(stream.read())\n')
        self.assert_rules('''
            import sys
            def read(sys):
                return sys.stdin.read()
            eval(read(None))
        ''')
        self.assert_rules('''
            import sys
            def next(stream):
                return 'fixed'
            eval(next(sys.stdin))
        ''')
        self.assert_rules('''
            import sys
            def iter(stream):
                return ['fixed']
            for line in iter(sys.stdin):
                eval(line)
        ''')

    def test_local_rebinding_revokes_only_the_rebound_name(self):
        self.assert_rules('''
            from sys import stdin as stream
            import io
            stream = io.StringIO('fixed')
            eval(stream.read())
        ''')
        self.assert_rules('''
            import sys
            read = sys.stdin.read
            read = lambda: 'fixed'
            eval(read())
        ''')
        self.assert_rules('''
            import sys
            saved = sys.stdin.read
            read = saved
            read = lambda: 'fixed'
            eval(saved())
        ''', 'eval')

    def test_native_stream_and_method_replacements_are_incomplete(self):
        cases = (
            'import sys\nsys.stdin = other\n',
            'import sys as runtime\nruntime.__stdin__ = other\n',
            'import sys\nsys.stdin.read = lambda: "fixed"\n',
            'from sys import stdin as stream\nstream.readline = lambda: "fixed"\n',
            'import sys\nsys.stdin.buffer = other\n',
            'import sys\nsys.stdin.buffer.raw.read = lambda: b"fixed"\n',
            'import sys\ndef replace(stream):\n    stream.read = lambda: "fixed"\nreplace(sys.stdin)\n',
            'import sys\ndef replace():\n    sys.stdin.read = lambda: "fixed"\nreplace()\n',
            'import sys\ndef replace():\n    sys.stdin.buffer.raw.read = lambda: b"fixed"\nreplace()\n',
        )
        for source in cases:
            with self.subTest(source=source):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation'):
                    self.scan(source)

    def test_unmodeled_mutation_and_generator_protocols_stay_incomplete(self):
        for operation in ('sys.stdin.buffer.readinto(buffer)', 'sys.stdin.buffer.readinto1(buffer)',
                          'sys.stdin.detach()', 'sys.stdin.buffer.detach()'):
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin buffer mutation or detachment'):
                    self.scan('import sys\n' + operation + '\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'generator materialization'):
            self.scan('import sys\neval("".join(line for line in sys.stdin))\n')

    def test_binary_readinto_writes_reach_each_sink_domain(self):
        sinks = (("os.system(value)", 'command'), ("eval(value)", 'eval'),
                 ("cursor.execute('SELECT ' + value)", 'sql'),
                 ("HttpResponse(value)", 'xss'), ("requests.get(value)", 'ssrf'))
        for member in ('stdin', '__stdin__'):
            for suffix, method in (('.buffer', 'readinto'), ('.buffer', 'readinto1'),
                                   ('.buffer.raw', 'readinto')):
                for sink, rule in sinks:
                    with self.subTest(member=member, suffix=suffix, method=method, sink=sink):
                        findings = self.assert_rules(
                            f'import sys, requests\nbuffer = bytearray(4096)\n'
                            f'sys.{member}{suffix}.{method}(buffer)\n'
                            f'value = buffer.decode()\n{sink}\n', rule)
                        self.assertIn(f'sys.{member}{suffix}', findings[0]['message'])

    def test_binary_readinto_native_counts_aliases_and_empty_storage(self):
        # Exercise CPython's real stdin protocol without evaluating its data.
        # The count is scalar, aliases observe the write, and a prior immutable
        # copy cannot acquire data written after that copy was made.
        for method in ('buffer.readinto', 'buffer.readinto1', 'buffer.raw.readinto'):
            for capacity in (0, 8):
                with self.subTest(method=method, capacity=capacity):
                    program = ('import json,sys\n'
                               f'buffer = bytearray({capacity})\nalias = buffer\n'
                               'before = bytes(buffer)\n'
                               f'count = sys.stdin.{method}(alias)\n'
                               'print(json.dumps([count, list(buffer), list(before), alias is buffer]))\n')
                    result = subprocess.run([sys.executable, '-I', '-c', program],
                                            input=b'external-input', capture_output=True,
                                            timeout=15, check=True)
                    self.assertEqual(json.loads(result.stdout),
                                     [capacity, list(b'external'[:capacity]), [0] * capacity, True])

    def test_binary_readinto_preserves_buffer_and_reader_aliases(self):
        cases = (
            'alias = buffer\nsys.stdin.buffer.readinto(alias)\neval(buffer.decode())\n',
            'alias = buffer\nsys.stdin.buffer.readinto(buffer)\neval(alias.decode())\n',
            'read = sys.stdin.buffer.readinto\nsys = None\nread(buffer)\neval(buffer.decode())\n',
            'from sys import stdin as stream\nread = stream.buffer.readinto1\n'
            'stream = None\nread(buffer)\neval(buffer.decode())\n',
            'arguments = (buffer,)\nsys.stdin.buffer.readinto(*arguments)\neval(buffer.decode())\n',
            'sys.stdin.buffer.readinto((alias := buffer))\neval(alias.decode())\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules('import sys\nbuffer = bytearray(16)\n' + source, 'eval')
        for allocation in ('builtins.bytearray(16)', 'make(16)'):
            with self.subTest(allocation=allocation):
                self.assert_rules('import sys, builtins\nfrom builtins import bytearray as make\n'
                                  f'buffer = {allocation}\nsys.stdin.buffer.readinto(buffer)\n'
                                  'eval(buffer.decode())\n', 'eval')
        self.assert_rules('import sys\nmake = bytearray\nbytearray = lambda size: None\n'
                          'buffer = make(16)\nsys.stdin.buffer.readinto(buffer)\neval(buffer.decode())\n', 'eval')

    def test_binary_readinto_exports_mutations_from_fixed_helpers(self):
        cases = (
            'def fill(buffer):\n    sys.stdin.buffer.readinto(buffer)\nfill(buffer)\n',
            'def fill(stream, buffer):\n    stream.readinto(buffer)\nfill(sys.stdin.buffer, buffer)\n',
            'def fill(read, buffer):\n    read(buffer)\nfill(sys.stdin.buffer.readinto, buffer)\n',
            'def fill(buffer, read=sys.stdin.buffer.readinto):\n    read(buffer)\nfill(buffer)\n',
            'def fill():\n    sys.stdin.buffer.readinto(buffer)\nfill()\n',
            'def fill(buffer):\n    sys.stdin.buffer.readinto(buffer)\n'
            'def forward(buffer):\n    fill(buffer)\nforward(buffer)\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules('import sys\nbuffer = bytearray(16)\n' + source
                                  + 'eval(buffer.decode())\n', 'eval')
        self.assert_rules('import sys\ndef consume():\n    buffer = bytearray(16)\n'
                          '    sys.stdin.buffer.readinto(buffer)\n    eval(buffer.decode())\nconsume()\n', 'eval')

    def test_binary_readinto_count_empty_storage_and_unrelated_data_stay_clean(self):
        for allocation in ('bytearray()', 'bytearray(0)', 'bytearray(False)', 'bytearray(b"")'):
            with self.subTest(allocation=allocation):
                self.assert_rules('import sys\n' + f'buffer = {allocation}\n'
                                  'sys.stdin.buffer.readinto(buffer)\neval(buffer.decode())\n')
        self.assert_rules('import sys\nbuffer = bytearray(16)\n'
                          'count = sys.stdin.buffer.readinto(buffer)\nHttpResponse(str(count))\n')
        self.assert_rules('import sys\nbuffer = bytearray(16)\nother = bytearray(b"1")\n'
                          'sys.stdin.buffer.readinto(buffer)\neval(other.decode())\n')
        self.assert_rules('import sys\nbuffer = bytearray(b"1")\ncopy = bytes(buffer)\n'
                          'sys.stdin.buffer.readinto(buffer)\neval(copy.decode())\n')
        self.assert_rules('import sys\nbuffer = bytearray(16)\nsys.stdin.buffer.readinto(buffer)\n'
                          'buffer = bytearray(b"1")\neval(buffer.decode())\n')
        self.assert_rules('import sys\ndef fill(buffer):\n    sys.stdin.buffer.readinto(buffer)\n'
                          'buffer = bytearray()\nfill(buffer)\neval(buffer.decode())\n')

    def test_binary_readinto_selected_helper_modules_specialize_before_qualification(self):
        for capacity, expected in ((0, []), (16, ['python.taint.eval'])):
            with self.subTest(capacity=capacity), temporary_directory(prefix='ubs-readinto-modules-') as directory:
                root = Path(directory)
                helper, caller = root / 'reader.py', root / 'app.py'
                helper.write_text('import sys\ndef fill(buffer):\n    sys.stdin.buffer.readinto(buffer)\n',
                                  encoding='utf-8')
                caller.write_text('from reader import fill\n' + f'buffer = bytearray({capacity})\n'
                                  + 'fill(buffer)\neval(buffer.decode())\n', encoding='utf-8')
                findings = list(taint_py.run(RunContext(lang='python', files=[caller, helper])))
                self.assertEqual([finding['rule'] for finding in findings], expected, findings)
                if findings:
                    self.assertEqual(findings[0]['path'], str(caller))
                    self.assertEqual(findings[0]['line'], 4)

    def test_binary_readinto_resizing_and_control_flow_keep_possible_writes(self):
        self.assert_rules('import sys\nbuffer = bytearray()\nalias = buffer\nalias.extend(b" ")\n'
                          'sys.stdin.buffer.readinto(buffer)\neval(buffer.decode())\n', 'eval')
        self.assert_rules('import sys\nbuffer = bytearray(16)\nif enabled:\n'
                          '    sys.stdin.buffer.readinto(buffer)\neval(buffer.decode())\n', 'eval')
        self.assert_rules('import sys\nif enabled:\n    buffer = bytearray()\n'
                          'else:\n    buffer = bytearray(16)\nsys.stdin.buffer.readinto(buffer)\n'
                          'eval(buffer.decode())\n', 'eval')
        self.assert_rules('import sys\nbuffer = bytearray(16)\ntry:\n'
                          '    sys.stdin.buffer.readinto(buffer)\nexcept OSError:\n'
                          '    eval(buffer.decode())\n', 'eval')

    def test_binary_readinto_respects_bound_data_and_sanitizer_domains(self):
        prefix = ('import sys, html, shlex\nbuffer = bytearray(16)\n'
                  'sys.stdin.buffer.readinto(buffer)\nvalue = buffer.decode()\n')
        self.assert_rules(prefix + "cursor.execute('SELECT ?', (value,))\n")
        self.assert_rules(prefix + 'HttpResponse(html.escape(value))\n')
        self.assert_rules(prefix + "os.system('printf %s ' + shlex.quote(value))\n")
        self.assert_rules(prefix + 'eval(html.escape(value))\n', 'eval')

    def test_binary_readinto_invalid_calls_and_unrelated_names_do_not_write(self):
        for call in ('sys.stdin.buffer.readinto()', 'sys.stdin.buffer.readinto(b=buffer)',
                     'sys.stdin.buffer.readinto(buffer, 1)', 'sys.stdin.readinto(buffer)',
                     'sys.stdin.buffer.raw.readinto1(buffer)', 'sys.stdout.buffer.readinto(buffer)',
                     'sys.stdin.buffer.READINTO(buffer)'):
            with self.subTest(call=call):
                self.assert_rules('import sys\nbuffer = bytearray(16)\n' + call
                                  + '\neval(buffer.decode())\n')
        self.assert_rules('from . import sys\nbuffer = bytearray(16)\n'
                          'sys.stdin.buffer.readinto(buffer)\neval(buffer.decode())\n')
        self.assert_rules('import sys\nread = sys.stdin.buffer.readinto\nread = lambda b: 0\n'
                          'buffer = bytearray(16)\nread(buffer)\neval(buffer.decode())\n')

    def test_binary_readinto_unknown_buffers_and_mutated_native_apis_stay_incomplete(self):
        for buffer in ('unknown()', '[]', 'b"fixed"', 'memoryview(bytearray(16))', 'bytearray(size)'):
            with self.subTest(buffer=buffer), self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin buffer mutation'):
                self.scan('import sys\nbuffer = ' + buffer + '\nsys.stdin.buffer.readinto(buffer)\n')
        for setup in ('builtins.bytearray = replacement',
                      'sys.stdin.buffer.readinto = replacement',
                      'sys.stdin.buffer.readinto1 = replacement'):
            with self.subTest(setup=setup), self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation'):
                self.scan('import sys, builtins\n' + setup + '\nbuffer = bytearray(16)\n'
                          'sys.stdin.buffer.readinto(buffer)\n')
        for call in ('sys.stdin.buffer.readinto(*arguments)', 'sys.stdin.buffer.readinto(buffer, **options)'):
            with self.subTest(call=call), self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin buffer mutation argument'):
                self.scan('import sys\nbuffer = bytearray(16)\n' + call + '\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin buffer mutation'):
            self.scan('import sys\ndef make():\n    owned = Owner()\n    return bytearray(16)\n'
                      'buffer = make()\nsys.stdin.buffer.readinto(buffer)\neval(buffer.decode())\n')
        for invocation in ('', 'fill(unknown())\n', 'register(fill)\nfill(bytearray(16))\n'):
            with self.subTest(invocation=invocation), self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin buffer mutation'):
                self.scan('import sys\ndef fill(buffer):\n    sys.stdin.buffer.readinto(buffer)\n' + invocation)

    def test_stdin_join_keeps_captured_receiver_producer_obligations(self):
        prefix = ("import sys\ncode = 'fixed'\nclass Owned:\n"
                  + '    def __del__(self):\n        global code\n        code = input()\n'
                  + "def render():\n    owned = Owned()\n    return '|'\n")
        for capture, consumer in (
                ('', 'render().join'),
                ('separator = render()\n', 'separator.join'),
                ('joiner = render().join\n', 'joiner'),
                ('separator = render()\njoiner = separator.join\nseparator = "replacement"\n', 'joiner')):
            source = prefix + capture + consumer + '(sys.stdin)\neval(code)\n'
            with self.subTest(capture=capture, consumer=consumer):
                with temporary_directory(prefix='ubs-stdin-join-producer-') as tmp:
                    path = Path(tmp) / 'view.py'
                    path.write_text(source, encoding='utf-8')
                    findings = []
                    with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin join receiver producer'):
                        for finding in taint_py.run(RunContext(lang='python', files=[path])):
                            findings.append(finding)
                    self.assertEqual(findings, [])
        source = ('eval(input()) # independent\n' + prefix
                  + 'def consume(joiner):\n    joiner(sys.stdin)\n    eval(code)\n'
                  + 'def independent():\n    eval(input()) # independent\n'
                  + 'consume(render().join)\nindependent()\n')
        with temporary_directory(prefix='ubs-stdin-join-producer-') as tmp:
            path = Path(tmp) / 'view.py'
            path.write_text(source, encoding='utf-8')
            findings = []
            with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin join receiver producer'):
                for finding in taint_py.run(RunContext(lang='python', files=[path])):
                    findings.append(finding)
            self.assertEqual({(finding['rule'], finding['line']) for finding in findings},
                             {('python.taint.eval', line)
                              for line, text in enumerate(source.splitlines(), 1) if '# independent' in text})
        for setup, expression in (
                ('', "'|'.join(sys.stdin)"),
                ("def separator():\n    return '|'\n", 'separator().join(sys.stdin)'),
                ('', "b'|'.join(sys.stdin.buffer)")):
            with self.subTest(setup=setup, expression=expression):
                self.assert_rules('import sys\n' + setup + f'eval({expression})\n', 'eval')
        self.assert_rules('import sys\neval("".join(sys.stdin.buffer))\n')
        self.assert_rules('import sys\neval(b"".join(sys.stdin))\n')

    def test_builtin_consumer_mutations_use_exact_namespace_identity(self):
        for source in (
            'import sys, builtins\nbuiltins.list = lambda stream: ["fixed"]\n'
            'eval(builtins.list(sys.stdin)[0])\n',
            'import sys, builtins as native\nnative.iter = lambda stream: iter(["fixed"])\n'
            'eval(next(iter(sys.stdin)))\n',
            'import sys, builtins\nsaved = builtins.list\nbuiltins.list = lambda stream: ["fixed"]\n'
            'eval(saved(sys.stdin)[0])\n',
        ):
            with self.subTest(source=source):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation'):
                    self.scan(source)
        self.assert_rules('''
            import sys
            class Settings:
                pass
            Settings.list = ['fixed']
            eval(list(sys.stdin)[0])
        ''', 'eval')

    def test_partial_stream_analysis_retains_independent_findings(self):
        source = textwrap.dedent('''\
            eval(input())
            import sys
            def replace():
                sys.stdin = other
            def independent():
                eval(input())
            replace()
            independent()
        ''')
        engine = taint_py._Analysis(ast.parse(source))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation') as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('eval', 1), ('eval', 6)})

    def test_variadic_stdin_transport_reports_its_unmodeled_boundary(self):
        cases = (
            'def read(*arguments):\n    return next(*arguments)\neval(read(sys.stdin))\n',
            'def read(*arguments):\n    return arguments[0].read()\neval(read(sys.stdin))\n',
            'def read(*readers):\n    return readers[0]()\neval(read(sys.stdin.read))\n',
            'def stream():\n    return sys.stdin\n'
            'def read(*readers):\n    return readers[0]()\neval(read(stream().read))\n',
            'def read(*arguments):\n    return next(*arguments)\n'
            'def consume():\n    eval(read(sys.stdin))\nconsume()\n',
        )
        for source in cases:
            with self.subTest(source=source):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin handles through variadic helper'):
                    self.scan('import sys\n' + source)
        for stream, method in (('sys.stdin', 'read'), ('sys.stdin', 'readline'),
                               ('sys.stdin.buffer', 'read1')):
            with self.subTest(stream=stream, method=method), temporary_directory(prefix='ubs-stdin-size-') as tmp:
                path = Path(tmp) / 'view.py'
                path.write_text('import sys\ndef read(*sizes):\n'
                                f'    return {stream}.{method}(*sizes)\neval(read(0))\n', encoding='utf-8')
                emitted = []
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin read size through variadic'):
                    for finding in taint_py.run(RunContext(lang='python', files=[path])):
                        emitted.append(finding)
                self.assertEqual(emitted, [], 'An incomplete zero-size read must not emit a false critical')
        engine = taint_py._Analysis(ast.parse(textwrap.dedent('''\
            eval(input())
            import sys
            def read(*arguments):
                return next(*arguments)
            def independent():
                eval(input())
            read(sys.stdin)
            independent()
        ''')))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin handles through variadic helper') as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('eval', 1), ('eval', 6)})
        engine = taint_py._Analysis(ast.parse(textwrap.dedent('''\
            eval(input())
            import sys
            def read(*sizes):
                return sys.stdin.read(*sizes)
            eval(read(0))
            def independent():
                eval(input())
            independent()
        ''')))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin read size through variadic') as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('eval', 1), ('eval', 7)})

    def test_variadic_boundary_keeps_supported_data_and_fixed_parameters(self):
        self.assert_rules('''
            import sys
            def read(stream, *rest):
                return stream.read()
            eval(read(sys.stdin, 'unused'))
        ''', 'eval')
        self.assert_rules('''
            import sys
            def ignore(*arguments):
                return 'fixed'
            eval(ignore(sys.stdin))
        ''')
        self.assert_rules('''
            import sys
            def replace(*arguments):
                arguments = ('fixed',)
                return arguments[0]
            eval(replace(sys.stdin))
        ''')
        self.assert_rules('''
            def identity(*values):
                return values[0]
            eval(identity(input()))
        ''', 'eval')
        self.assert_rules('''
            def identity(*values):
                return values[0]
            eval(identity('fixed'))
        ''')
        self.assert_rules('''
            import sys
            def read(*sizes):
                return sys.stdin.readlines(*sizes)
            eval(read(0)[0])
        ''', 'eval')

    def test_stdin_data_keeps_sink_specific_safety(self):
        self.assert_rules('''
            import sys, subprocess, html, shlex
            value = sys.stdin.read()
            subprocess.run(['echo', value])
            os.system('echo ' + shlex.quote(value))
            cursor.execute('SELECT * FROM users WHERE name = %s', (value,))
            HttpResponse(html.escape(value))
            value = 'fixed'
            eval(value)
        ''')
        self.assert_rules('import sys, html\neval(html.escape(sys.stdin.read()))\n', 'eval')


class CompressedIteratorTests(SourceTest):
    def test_selected_stdin_reaches_each_sink_domain(self):
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()')):
            for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                               ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                               ('requests.get(value)', 'ssrf')):
                with self.subTest(stream=stream, sink=sink):
                    findings = self.assert_rules('import itertools, sys, os, requests\n'
                        f'value = next(itertools.compress({stream}, [True])){convert}\n'
                        f'{sink}\n', rule)
                    self.assertEqual([finding['line'] for finding in findings], [3])

    def test_aliases_keywords_and_selected_helpers_keep_native_identity(self):
        for setup, expression in (
                ('from itertools import compress as choose\n', 'choose(sys.stdin, [1])'),
                ('choose = itertools.compress\nitertools = None\n', 'choose(sys.stdin, [1])'),
                ('', 'itertools.compress(data=sys.stdin, selectors=[1])'),
                ('', 'itertools.compress(sys.stdin, selectors=[1])'),
                ('def choose(stream):\n return itertools.compress(stream, [True])\n', 'choose(sys.stdin)'),
                ('def read(stream):\n return next(itertools.compress(stream, [True]))\n', None)):
            with self.subTest(setup=setup, expression=expression):
                tail = f'cursor.execute(next({expression}))\n' if expression else 'cursor.execute(read(sys.stdin))\n'
                self.assert_rules('import itertools, sys\n' + setup + tail, 'sql')

    def test_selectors_choose_original_values_without_tainting_them(self):
        cases = (
            ('[input(), "fixed"]', '[False, True]', ()),
            ('["fixed", input()]', '[False, True]', ('eval',)),
            ('[input()]', '[]', ()),
            ('[]', '[True]', ()),
            ('[input()]', '[False]', ()),
            ('["fixed"]', '[input()]', ()),
            ('[input()]', '[input()]', ('eval',)),
        )
        for data, selectors, expected in cases:
            with self.subTest(data=data, selectors=selectors):
                self.assert_rules('import itertools\n'
                    f'eval(next(itertools.compress({data}, {selectors}), "fixed"))\n', *expected)

    def test_each_native_primitive_selector_uses_its_truth(self):
        for selector, expected in (('True', ('sql',)), ('False', ()), ('None', ()),
                                   ('0', ()), ('1', ('sql',)), ('0.0', ()), ('2.5', ('sql',)),
                                   ('""', ()), ('"yes"', ('sql',)), ('b""', ()), ('b"yes"', ('sql',))):
            with self.subTest(selector=selector):
                self.assert_rules('import itertools\n'
                    f'cursor.execute(next(itertools.compress([input()], [{selector}]), "fixed"))\n', *expected)

    def test_materialization_loop_join_and_saved_next_preserve_selection(self):
        for consume in ('list(rows)[0]', 'tuple(rows)[0]', '"".join(rows)', 'rows.__next__()'):
            with self.subTest(consume=consume):
                self.assert_rules('import itertools, sys\nrows = itertools.compress(sys.stdin, [True])\n'
                                  f'cursor.execute({consume})\n', 'sql')
        self.assert_rules('import itertools, sys\n'
                          'for value in itertools.compress(sys.stdin, [True]):\n cursor.execute(value)\n', 'sql')
        self.assert_rules('import itertools\nrows=itertools.compress([input(),"fixed"],[False,True])\n'
                          'values=list(rows)\ncursor.execute(values[0])\n')

    def test_construction_is_lazy_but_empty_selectors_still_pull_data_once(self):
        prefix = ('import itertools\nvalue="fixed"\ndef remember(row):\n global value\n'
                  ' value=row\n return "fixed"\n'
                  'data=map(remember,[input()])\nrows=itertools.compress(data,[])\n')
        self.assert_rules(prefix + 'cursor.execute(value)\n')
        findings = self.assert_rules(prefix + 'cursor.execute(value)\nnext(rows,"fixed")\n'
                                    'cursor.execute(value)\n', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [11])

    def test_shared_data_and_selector_cursors_advance_in_native_order(self):
        self.assert_rules('import itertools\n'
                          'items=itertools.chain(["fixed","",input(),"yes"])\n'
                          'rows=itertools.compress(items,items)\ncursor.execute(next(rows))\n', 'sql')
        self.assert_rules('import itertools\n'
                          'items=itertools.chain([input(),"","fixed","yes"])\n'
                          'rows=itertools.compress(items,items)\ncursor.execute(next(rows))\n')
        findings = self.assert_rules('import itertools\n'
            'items=itertools.chain(["fixed",input(),"fixed",input()])\n'
            'rows=itertools.compress(items,[])\nnext(rows,"done")\n'
            'cursor.execute(next(items))\nnext(rows,"done")\ncursor.execute(next(items))\n', 'sql', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [5, 7])

    def test_data_exhaustion_does_not_consume_a_selector(self):
        self.assert_rules('import itertools\nselectors=itertools.chain([input()])\n'
                          'list(itertools.compress([],selectors))\n'
                          'cursor.execute(next(selectors))\n', 'sql')
        self.assert_rules('import itertools\nrows=itertools.compress(["fixed",input()],[True,True])\n'
                          'alias=rows\nnext(alias)\ncursor.execute(next(rows))\n', 'sql')

    def test_sanitizer_domains_and_bound_parameters_stay_distinct(self):
        self.assert_rules('import itertools,sys,html\n'
            'value=next(itertools.compress(sys.stdin,[True]))\n'
            'cursor.execute("SELECT * FROM t WHERE name=%s",(value,))\n'
            'HttpResponse(html.escape(value))\n')
        self.assert_rules('import itertools,sys,html\n'
            'eval(html.escape(next(itertools.compress(sys.stdin,[True]))))\n', 'eval')

    def test_mutated_backings_and_opaque_protocols_are_incomplete(self):
        cases = (
            'items=["fixed"]\nrows=itertools.compress(items,[True])\nitems[0]=input()\nnext(rows)\n',
            'selectors=[False]\nrows=itertools.compress([input()],selectors)\nselectors[0]=True\nnext(rows)\n',
            'next(itertools.compress(sys.stdin,sys.stdin))\n',
            'next(itertools.compress(sys.stdin,opaque))\n',
            'next(itertools.compress(sys.stdin,[Owner()]))\n',
            'itertools.compress=replacement\nnext(itertools.compress(sys.stdin,[True]))\n',
        )
        for body in cases:
            with self.subTest(body=body), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + body)

    def test_native_eof_retries_do_not_reuse_an_unproved_stream_cursor(self):
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('import itertools,sys\nrows=itertools.compress(sys.stdin,[True,True])\n'
                      'next(rows,"fixed")\nnext(rows,"fixed")\n')

    def test_rejected_selector_callbacks_keep_their_effects(self):
        prefix = ('import itertools\nvalue="fixed"\ndef reject(row):\n global value\n'
                  ' value=row\n return False\n'
                  'selectors=map(reject,[input()])\nrows=itertools.compress(["fixed"],selectors)\n')
        self.assert_rules(prefix + 'cursor.execute(value)\n')
        self.assert_rules(prefix + 'list(rows)\ncursor.execute(value)\n', 'sql')

    def test_callback_stopiteration_keeps_writes_and_resumes_after_consumed_items(self):
        prefix = ('import itertools\nvalue="fixed"\ndef stop(row):\n global value\n'
                  ' value=row\n raise StopIteration\n')
        findings = self.assert_rules(prefix
            + 'rows=itertools.compress(["fixed","fixed"],map(stop,[input(),"fixed"]))\n'
            'next(rows,"fixed")\nfirst=value\nnext(rows,"fixed")\n'
            'cursor.execute(first)\ncursor.execute(value)\n', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [11])
        self.assert_rules(prefix
            + 'selectors=itertools.chain([input()])\n'
            'rows=itertools.compress(map(stop,["fixed"]),selectors)\n'
            'next(rows,"fixed")\ncursor.execute(next(selectors))\n', 'sql')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'callback frame'):
            self.scan('import itertools\ndef fail(row):\n raise ValueError\n'
                      'rows=itertools.compress(map(fail,[input()]),[True])\n'
                      'try:\n next(rows)\nexcept ValueError:\n pass\n')

    def test_nested_adapters_keep_selected_values_and_shared_positions(self):
        self.assert_rules('import itertools\n'
            'inner=itertools.compress([input(),"fixed"],[False,True])\n'
            'rows=itertools.compress(inner,[True])\ncursor.execute(next(rows))\n')
        self.assert_rules('import itertools\n'
            'inner=itertools.compress(["fixed",input()],[False,True])\n'
            'rows=itertools.islice(itertools.chain(["fixed"],inner),1,None)\n'
            'cursor.execute(next(rows))\n', 'sql')
        self.assert_rules('import itertools\n'
            'inner=itertools.compress([input(),"fixed"],[True,True])\n'
            'rows=itertools.compress(inner,[True])\nnext(inner)\n'
            'cursor.execute(next(rows))\n')

    def test_local_lookalikes_do_not_borrow_native_selection(self):
        self.assert_rules('from itertools import compress\n'
                          'def compress(data,selectors):\n return [input()]\n'
                          'cursor.execute(list(compress(["fixed"],[False]))[0])\n', 'sql')
        self.assert_rules('from itertools import compress\n'
                          'def compress(data,selectors):\n return ["fixed"]\n'
                          'cursor.execute(list(compress([input()],[True]))[0])\n')

    def test_opaque_predicate_adapters_are_explicitly_incomplete(self):
        for name in ('takewhile', 'dropwhile'):
            with self.subTest(name=name), self.assertRaisesRegex(taint_py.AnalysisLimit, name):
                self.scan('import itertools,sys\n'
                          f'eval(next(itertools.{name}(opaque,sys.stdin)))\n')

    def test_incomplete_adapters_retain_prefix_and_independent_findings(self):
        for expression in ('itertools.compress(sys.stdin,opaque)',
                           'itertools.takewhile(opaque,sys.stdin)',
                           'itertools.dropwhile(opaque,sys.stdin)'):
            source = ('import itertools,sys\ncursor.execute(input())\n'
                      f'def unsupported():\n rows={expression}\n'
                      'def independent():\n cursor.execute(input())\n'
                      'unsupported()\nindependent()\n')
            engine = taint_py._Analysis(ast.parse(source))
            with self.subTest(expression=expression), self.assertRaises(taint_py.AnalysisLimit) as caught:
                engine.analyze()
            self.assertEqual({(kind,line) for kind,line,_column,_label in caught.exception.effects},
                             {('sql',2),('sql',6)})

    def test_native_cpython_cursor_order_laziness_and_eof_retry(self):
        source = '''
import io, itertools, json
items=iter(['first','second','third','fourth'])
rows=itertools.compress(items,[])
observed=[next(rows,'done'),next(items),next(rows,'done'),next(items)]
selectors=iter([True])
assert list(itertools.compress([],selectors)) == []
assert next(selectors) is True
shared=iter(['first','', 'second','yes'])
assert list(itertools.compress(shared,shared)) == ['second']
events=[]
def read(row):
    events.append(row)
    return row
rows=itertools.compress(map(read,['payload']),[])
assert events == []
assert next(rows,'done') == 'done'
assert events == ['payload']
stream=io.StringIO('payload')
rows=itertools.compress(stream,[True,True])
assert next(rows) == 'payload'
assert next(rows,'done') == 'done'
stream.seek(0)
assert next(rows) == 'payload'
assert list(itertools.compress(data=['first','second'],selectors=[0,1])) == ['second']
events=[]
def stop(row):
    events.append(row)
    raise StopIteration
rows=itertools.compress(['first','second'],map(stop,['payload','fixed']))
assert next(rows,'done') == 'done'
assert events == ['payload']
assert next(rows,'done') == 'done'
assert events == ['payload','fixed']
selectors=iter([True])
rows=itertools.compress(map(stop,['discarded']),selectors)
assert next(rows,'done') == 'done'
assert next(selectors) is True
def fail(row):
    events.append(row)
    raise ValueError
rows=itertools.compress(map(fail,['failed','retried']),[True,True])
for expected in ('failed','retried'):
    try:
        next(rows)
    except ValueError:
        assert events[-1] == expected
    else:
        raise AssertionError('native callback exception must propagate')
inner=itertools.compress(['payload','fixed'],[True,True])
rows=itertools.compress(inner,[True])
assert next(inner) == 'payload'
assert next(rows) == 'fixed'
print(json.dumps(observed))
'''
        result = subprocess.run([sys.executable, '-c', textwrap.dedent(source)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ['done', 'second', 'done', 'fourth'])


class WhileIteratorTests(SourceTest):
    def test_identity_comprehensions_keep_selected_slots_and_clean_length(self):
        for name, predicate in (('takewhile', 'True'), ('dropwhile', 'False')):
            for data, line in (('["fixed",input()]', 5), ('[input(),"fixed"]', 4)):
                with self.subTest(name=name, data=data):
                    findings = self.assert_rules('import itertools\n'
                        f'rows=itertools.{name}(lambda row:{predicate},{data})\n'
                        'values=[row for row in rows]\n'
                        'cursor.execute(values[0])\ncursor.execute(values[1])\n'
                        'cursor.execute(len(values))\n', 'sql')
                    self.assertEqual([finding['line'] for finding in findings], [line])

    def test_drop_consumes_guaranteed_prefix_before_widening_callback_effects(self):
        prefix = ('import itertools,sys\nvalue=next(itertools.chain([input()]))\n'
                  'def clear(row):\n global value\n'
                  ' value="fixed"\n return True\n')
        for child in ('itertools.chain(["first"],sys.stdin)',
                      'itertools.chain.from_iterable((["first"],sys.stdin))',
                      'itertools.islice(itertools.chain(["skip","first"],sys.stdin),1,None)'):
            for consumer in ('next(rows,"fixed")', 'list(rows)', '[row for row in rows]'):
                with self.subTest(child=child, consumer=consumer):
                    self.assert_rules(prefix + f'rows=itertools.dropwhile(clear,{child})\n'
                                      + consumer + '\ncursor.execute(value)\n')
        self.assert_rules(prefix
            + 'rows=itertools.dropwhile(clear,sys.stdin)\n'
            'next(rows,"fixed")\ncursor.execute(value)\n', 'sql')
        self.assert_rules(prefix.replace('value="fixed"', 'value=row')
            + 'rows=itertools.dropwhile(clear,itertools.chain(["first"],sys.stdin))\n'
            'next(rows,"fixed")\ncursor.execute(value)\n', 'sql')
        self.assert_rules('import itertools,sys\nvalue="fixed"\ndef remember(row):\n'
            ' global value\n value=row\n return True\n'
            'rows=itertools.dropwhile(remember,itertools.chain([input()],sys.stdin))\n'
            'next(rows,"fixed")\ncursor.execute(value)\n', 'sql')
        for initial in ('input()', 'sys.stdin.readline()'):
            with self.subTest(initial=initial), self.assertRaisesRegex(taint_py.AnalysisLimit, 'callback frame'):
                self.scan(prefix.replace('next(itertools.chain([input()]))', initial)
                    + 'rows=itertools.dropwhile(clear,itertools.chain(["first"],sys.stdin))\n'
                    'next(rows,"fixed")\ncursor.execute(value)\n')

    def test_native_cpython_prefix_effects_and_comprehension_slots(self):
        source = '''
import io,itertools
for adapter,predicate in ((itertools.takewhile,lambda row:True),
                          (itertools.dropwhile,lambda row:False)):
    for items in (['fixed','payload'],['payload','fixed']):
        values=[row for row in adapter(predicate,items)]
        assert values == items and len(values) == 2
for tail in ('','payload\\n'):
    for factory in (lambda stream:itertools.chain(['first'],stream),
                    lambda stream:itertools.chain.from_iterable((['first'],stream)),
                    lambda stream:itertools.islice(itertools.chain(['skip','first'],stream),1,None)):
        for consume in (lambda rows:next(rows,'fixed'),list,lambda rows:[row for row in rows]):
            value='payload'
            def clear(row):
                global value
                value='fixed'
                return True
            consume(itertools.dropwhile(clear,factory(io.StringIO(tail))))
            assert value == 'fixed'
    value='payload'
    list(itertools.dropwhile(clear,io.StringIO(tail)))
    assert value == ('fixed' if tail else 'payload')
    value='fixed'
    def remember(row):
        global value
        value=row
        return True
    list(itertools.dropwhile(remember,itertools.chain(['payload'],io.StringIO(tail))))
    assert value == (tail if tail else 'payload')
print('native prefix and slot oracles passed')
'''
        result = subprocess.run([sys.executable, '-c', textwrap.dedent(source)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'native prefix and slot oracles passed')

    def test_selected_stdin_retains_original_source_in_every_sink_domain(self):
        for name, predicate in (('takewhile', 'True'), ('dropwhile', 'False')):
            for stream, convert in (('sys.stdin', ''), ('sys.__stdin__', '')):
                for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                                   ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                                   ('requests.get(value)', 'ssrf')):
                    with self.subTest(name=name, stream=stream, sink=sink):
                        findings = self.assert_rules('import itertools,sys,os,requests\n'
                            f'value=next(itertools.{name}(lambda row:{predicate},{stream})){convert}\n'
                            f'{sink}\n', rule)
                        self.assertEqual([finding['line'] for finding in findings], [3])

    def test_aliases_captured_constructors_and_owned_helper_factories(self):
        for name, predicate in (('takewhile', 'True'), ('dropwhile', 'False')):
            for setup, expression in (
                    (f'from itertools import {name} as choose\n', f'choose(lambda row:{predicate},sys.stdin)'),
                    (f'choose=itertools.{name}\nitertools=None\n', f'choose(lambda row:{predicate},sys.stdin)'),
                    (f'def choose(stream):\n return itertools.{name}(lambda row:{predicate},stream)\n',
                     'choose(sys.stdin)')):
                with self.subTest(name=name, setup=setup):
                    self.assert_rules('import itertools,sys\n' + setup
                                      + f'cursor.execute(next({expression}))\n', 'sql')
            self.assert_rules('import itertools,sys\ndef read(stream):\n'
                f' return next(itertools.{name}(lambda row:{predicate},stream))\n'
                'cursor.execute(read(sys.stdin))\n', 'sql')

    def test_empty_inputs_and_constant_predicates_stay_precise(self):
        for name, predicate, data, expected in (
                ('takewhile', 'True', '[]', ()), ('dropwhile', 'False', '[]', ()),
                ('takewhile', 'False', '[input()]', ()), ('dropwhile', 'True', '[input()]', ()),
                ('takewhile', 'True', '[input()]', ('eval',)),
                ('dropwhile', 'False', '[input()]', ('eval',))):
            with self.subTest(name=name, predicate=predicate, data=data):
                self.assert_rules('import itertools\n'
                    f'eval(next(itertools.{name}(lambda row:{predicate},{data}),"fixed"))\n', *expected)
        self.assert_rules('import itertools,sys\n'
            'eval(next(itertools.dropwhile(lambda row:True,sys.stdin),"fixed"))\n')

    def test_native_scalar_sentinels_choose_exact_positions(self):
        cases = (
            ('takewhile', 'row != "stop"', '["stop",input()]', (), ''),
            ('takewhile', 'row != "stop"', '[input(),"stop"]', ('sql',), ''),
            ('dropwhile', 'row == "skip"', '["skip",input()]', ('sql',), ''),
            ('dropwhile', 'row == 0', '[0,input()]', ('sql',), ''),
            ('takewhile', 'row != "stop"', '["fixed","stop",input()]', (), 'next(rows)\n'),
        )
        for name, predicate, data, expected, advance in cases:
            with self.subTest(name=name, predicate=predicate, data=data):
                self.assert_rules('import itertools\n'
                    f'rows=itertools.{name}(lambda row:{predicate},{data})\n'
                    + advance + 'cursor.execute(next(rows,"fixed"))\n', *expected)
        self.assert_rules('import itertools\nstop="first"\n'
            'rows=itertools.takewhile(lambda row:row != stop,[input()])\n'
            'stop="last"\ncursor.execute(next(rows,"fixed"))\n', 'sql')

    def test_materializers_loops_and_typed_joins_keep_selected_items(self):
        for name, predicate in (('takewhile', 'True'), ('dropwhile', 'False')):
            for consumer in ('list(rows)[0]', 'tuple(rows)[0]', '"".join(rows)', 'rows.__next__()'):
                with self.subTest(name=name, consumer=consumer):
                    self.assert_rules('import itertools\n'
                        f'rows=itertools.{name}(lambda row:{predicate},[input()])\n'
                        f'cursor.execute({consumer})\n', 'sql')
            self.assert_rules('import itertools,sys\n'
                f'for row in itertools.{name}(lambda row:{predicate},sys.stdin):\n cursor.execute(row)\n', 'sql')
        self.assert_rules('import itertools\n'
            'values=list(itertools.takewhile(lambda row:row != "stop",["fixed","stop",input()]))\n'
            'cursor.execute(values[0])\n')

    def test_take_false_consumes_one_item_and_then_stays_stopped(self):
        source = ('import itertools\nchild=itertools.chain([input(),"fixed",input()])\n'
                  'rows=itertools.takewhile(lambda row:False,child)\n'
                  'next(rows,"fixed")\nalias=rows\nnext(alias,"fixed")\n'
                  'cursor.execute(next(child))\ncursor.execute(next(child))\n')
        findings = self.assert_rules(source, 'sql')
        self.assertEqual([finding['line'] for finding in findings], [8])

    def test_drop_false_bypasses_predicate_on_all_later_items(self):
        source = ('import itertools\nvalue="fixed"\ndef predicate(row):\n global value\n'
                  ' value=row\n return False\n'
                  'rows=itertools.dropwhile(predicate,["fixed",input()])\n'
                  'alias=rows\nnext(alias)\ncursor.execute(next(rows))\ncursor.execute(value)\n')
        findings = self.assert_rules(source, 'sql')
        self.assertEqual([finding['line'] for finding in findings], [10])

    def test_discarded_items_keep_callback_writes_and_construction_is_lazy(self):
        for name, predicate in (('takewhile', 'False'), ('dropwhile', 'True')):
            prefix = ('import itertools\nvalue="fixed"\ndef remember(row):\n global value\n'
                      f' value=row\n return {predicate}\n'
                      f'rows=itertools.{name}(remember,[input()])\n')
            with self.subTest(name=name):
                self.assert_rules(prefix + 'cursor.execute(value)\n')
                findings = self.assert_rules(prefix + 'list(rows)\ncursor.execute(value)\n', 'sql')
                self.assertEqual([finding['line'] for finding in findings], [9])

    def test_callback_stopiteration_and_exceptions_keep_resumable_child(self):
        for name in ('takewhile', 'dropwhile'):
            prefix = ('import itertools\nvalue="fixed"\ndef stop(row):\n global value\n'
                      ' value=row\n raise StopIteration\n'
                      f'rows=itertools.{name}(stop,["fixed",input()])\n')
            with self.subTest(name=name):
                findings = self.assert_rules(prefix + 'next(rows,"fixed")\ncursor.execute(value)\n'
                    'next(rows,"fixed")\ncursor.execute(value)\n', 'sql')
                self.assertEqual([finding['line'] for finding in findings], [11])
                self.assert_rules(prefix.replace('raise StopIteration', 'raise ValueError()')
                    + 'try:\n next(rows)\nexcept ValueError:\n pass\n'
                    'try:\n next(rows)\nexcept ValueError:\n pass\n'
                    'cursor.execute(value)\n', 'sql')

    def test_predicate_sanitization_never_sanitizes_the_yielded_item(self):
        self.assert_rules('import itertools,html\n'
            'value=next(itertools.takewhile(html.escape,[input()]),"fixed")\n'
            'HttpResponse(value)\n', 'xss')
        self.assert_rules('import itertools,html\n'
            'value=next(itertools.takewhile(lambda row:True,[input()]))\n'
            'HttpResponse(html.escape(value))\n'
            'cursor.execute("SELECT ?",(value,))\n')

    def test_bare_return_is_false_and_captured_predicate_is_not_rebound(self):
        for name, expected in (('takewhile', ()), ('dropwhile', ('sql',))):
            with self.subTest(name=name):
                self.assert_rules('import itertools\ndef predicate(row):\n return\n'
                    f'rows=itertools.{name}(predicate,[input()])\n'
                    'predicate=lambda row:True\ncursor.execute(next(rows,"fixed"))\n', *expected)

    def test_eof_retry_and_mutated_native_backings_remain_incomplete(self):
        for name, predicate in (('takewhile', 'True'), ('dropwhile', 'False')):
            for body in (
                    f'rows=itertools.{name}(lambda row:{predicate},sys.stdin)\n'
                    'next(rows,"fixed")\nnext(rows,"fixed")\n',
                    f'items=["fixed"]\nrows=itertools.{name}(lambda row:{predicate},items)\n'
                    'items[0]=input()\nnext(rows)\n'):
                with self.subTest(name=name, body=body), self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import itertools,sys\n' + body)

    def test_binary_stream_callback_ownership_and_joined_cursor_phases_are_explicit(self):
        for name, predicate in (('takewhile', 'True'), ('dropwhile', 'False')):
            with self.subTest(name=name), self.assertRaisesRegex(taint_py.AnalysisLimit, 'callback frame'):
                self.scan('import itertools,sys\n'
                    f'rows=itertools.{name}(lambda row:{predicate},sys.stdin.buffer)\n'
                    'cursor.execute(next(rows).decode())\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'joined cursor phases'):
            self.scan('import itertools\n'
                'rows=itertools.takewhile(lambda row:row != "stop",["stop",input()])\n'
                'if input():\n next(rows,"fixed")\n'
                'cursor.execute(next(rows,"fixed"))\n')

    def test_unknown_protocols_callable_factories_and_late_owned_captures_stay_incomplete(self):
        for name in ('takewhile', 'dropwhile'):
            for body in (
                    f'next(itertools.{name}(opaque,[input()]))\n',
                    f'next(itertools.{name}(lambda row:Owner(),[input()]))\n',
                    f'next(itertools.{name}(lambda row:row == opaque,[input()]))\n',
                    f'next(itertools.{name}(factory(),[input()]))\n',
                    f'itertools.{name}=replacement\nnext(itertools.{name}(lambda row:True,sys.stdin))\n',
                    f'itertools.{name}(predicate=lambda row:True,iterable=[input()])\n'):
                with self.subTest(name=name, body=body), self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import itertools,sys\n' + body)
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('import itertools\ndef run():\n held="fixed"\n'
                ' def predicate(row):\n  unused=held\n  return True\n'
                ' rows=itertools.takewhile(predicate,[])\n held=Owner()\nrun()\n')

    def test_local_lookalikes_do_not_borrow_native_predicate_semantics(self):
        for name in ('takewhile', 'dropwhile'):
            with self.subTest(name=name):
                self.assert_rules(f'from itertools import {name}\n'
                    f'def {name}(predicate,items):\n return [input()]\n'
                    f'cursor.execute({name}(None,[])[0])\n', 'sql')

    def test_native_cpython_stop_passthrough_retry_and_callback_order(self):
        source = '''
import io,itertools,json
observed=[]
for factory in (itertools.takewhile,itertools.dropwhile):
    events=[]
    choices=iter([StopIteration,True,False])
    def predicate(row):
        events.append(row)
        outcome=next(choices)
        if outcome is StopIteration:
            raise StopIteration
        return outcome
    child=iter(['first','second','third','fourth'])
    rows=factory(predicate,child)
    observed.append([next(rows,'done') for _ in range(4)])
    assert events == ['first','second','third']
    if factory is itertools.takewhile:
        assert next(child) == 'fourth'
    stream=io.StringIO('payload')
    rows=factory(lambda row:factory is itertools.takewhile,stream)
    assert next(rows) == 'payload'
    assert next(rows,'done') == 'done'
    stream.seek(0)
    assert next(rows) == 'payload'
stream=io.StringIO('payload')
keep=True
rows=itertools.dropwhile(lambda row:keep,stream)
assert next(rows,'done') == 'done'
stream.seek(0)
keep=False
assert next(rows) == 'payload'
child=iter(['first','second'])
rows=itertools.takewhile(lambda row:False,child)
assert next(rows,'done') == next(rows,'done') == 'done'
assert next(child) == 'second'
print(json.dumps(observed))
'''
        result = subprocess.run([sys.executable, '-c', textwrap.dedent(source)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [['done','second','done','done'],
                                                   ['done','third','fourth','done']])


class ChainFromIterableTests(SourceTest):
    def test_tuple_outer_preserves_stdin_in_each_sink_domain(self):
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()')):
            for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                               ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                               ('requests.get(value)', 'ssrf')):
                with self.subTest(stream=stream, sink=sink):
                    findings = self.assert_rules('import itertools, sys, os, requests\n'
                        f'value = next(itertools.chain.from_iterable(({stream},))){convert}\n'
                        f'{sink}\n', rule)
                    self.assertEqual([finding['line'] for finding in findings], [3])
                    self.assertIn(stream, findings[0]['message'])

    def test_native_aliases_and_captured_constructors(self):
        for setup in (
                'import itertools as native\nrows = native.chain.from_iterable((sys.stdin,))',
                'from itertools import chain as concatenate\nrows = concatenate.from_iterable((sys.stdin,))',
                'flatten = itertools.chain.from_iterable\nitertools = None\nrows = flatten((sys.stdin,))',
                'outer = (sys.stdin,)\nalias = outer\nouter = ()\nrows = itertools.chain.from_iterable(alias)',
                'rows = itertools.chain.from_iterable((sys.stdin,)).__iter__()'):
            with self.subTest(setup=setup):
                self.assert_rules('import itertools, sys\n' + setup + '\n'
                                  'advance = rows.__next__\neval(advance())\n', 'eval')

    def test_finite_segments_keep_prefix_suffix_and_empty_positions(self):
        cases = (
            ('(["fixed"], sys.stdin)', '', ()),
            ('(["fixed"], sys.stdin)', 'next(rows)\n', ('eval',)),
            ('([], ["fixed"], [input()])', 'next(rows)\n', ('eval',)),
            ('([input()], ["fixed"])', 'next(rows)\n', ()),
            ('("fixed", [input()])', '', ()),
            ('((), [input()])', '', ('eval',)),
        )
        for outer, advance, expected in cases:
            with self.subTest(outer=outer, advance=advance):
                self.assert_rules('import itertools, sys\nrows = itertools.chain.from_iterable('
                                  + outer + ')\n' + advance + 'eval(next(rows))\n', *expected)

    def test_shared_inner_cursors_are_lazy_and_never_replayed(self):
        self.assert_rules('import itertools\ninner = itertools.chain(["fixed", input()])\n'
            'rows = itertools.chain.from_iterable((inner, inner))\n'
            'next(inner)\neval(next(rows))\n', 'eval')
        self.assert_rules('import itertools\ninner = itertools.chain([input(), "fixed"])\n'
            'rows = itertools.chain.from_iterable((inner, inner))\n'
            'next(inner)\neval(next(rows))\n')
        self.assert_rules('import itertools\ninner = itertools.chain([input()])\n'
            'rows = itertools.chain.from_iterable((inner, inner))\n'
            'list(rows)\neval(next(rows, "fixed"))\n')
        self.assert_rules('import itertools, sys\ninner = itertools.chain(["fixed"])\n'
            'values = list(itertools.chain.from_iterable((inner, inner, sys.stdin)))\n'
            'eval(values[1])\n', 'eval')

    def test_equal_literals_and_reused_outer_tuples_get_distinct_sequence_cursors(self):
        self.assert_rules('import itertools\n'
            'rows = itertools.chain.from_iterable(("x", "x", [input()]))\n'
            'next(rows)\nnext(rows)\ncursor.execute(next(rows))\n', 'sql')
        self.assert_rules('import itertools\nouter = ([input(), "fixed"],)\n'
            'left = itertools.chain.from_iterable(outer)\n'
            'right = itertools.chain.from_iterable(outer)\n'
            'next(left)\ncursor.execute(next(left))\ncursor.execute(next(right))\n', 'sql')

    def test_selected_helpers_keep_native_stream_and_constructor(self):
        self.assert_rules('import itertools, sys\ndef flatten(stream):\n'
            '    return itertools.chain.from_iterable((stream,))\n'
            'eval(next(flatten(sys.stdin)))\n', 'eval')
        self.assert_rules('import itertools, sys\ndef consume(stream):\n'
            '    for value in itertools.chain.from_iterable((stream,)):\n        eval(value)\n'
            'consume(sys.stdin)\n', 'eval')
        self.assert_rules('import itertools, sys\ndef constructor():\n'
            '    return itertools.chain.from_iterable\n'
            'eval(next(constructor()((sys.stdin,))))\n', 'eval')

    def test_materialization_and_iteration_keep_payload_and_clean_prefix(self):
        for consumer in ('list', 'tuple'):
            with self.subTest(consumer=consumer):
                self.assert_rules('import itertools, sys\nvalues = ' + consumer
                    + '(itertools.chain.from_iterable((["fixed"], sys.stdin)))\n'
                    'eval(values[0])\n')
                self.assert_rules('import itertools, sys\nvalues = ' + consumer
                    + '(itertools.chain.from_iterable((["fixed"], sys.stdin)))\n'
                    'eval(values[1])\n', 'eval')
        self.assert_rules('import itertools, sys\n'
            'for value in itertools.chain.from_iterable((sys.stdin,)):\n    eval(value)\n', 'eval')

    def test_empty_unused_bound_and_sanitized_values_stay_clean(self):
        self.assert_rules('import itertools\neval(next(itertools.chain.from_iterable(()), "fixed"))\n')
        self.assert_rules('import itertools, sys\nrows = itertools.chain.from_iterable((sys.stdin,))\n'
                          'eval("fixed")\n')
        self.assert_rules('import itertools, sys\nrows = itertools.chain.from_iterable((sys.stdin,))\n'
                          'cursor.execute("SELECT ?", (next(rows),))\n')
        self.assert_rules('import itertools, sys, html\n'
                          'HttpResponse(html.escape(next(itertools.chain.from_iterable((sys.stdin,)))))\n')
        self.assert_rules('import itertools, sys, html\n'
                          'eval(html.escape(next(itertools.chain.from_iterable((sys.stdin,)))))\n', 'eval')

    def test_inner_mutation_never_keeps_stale_native_rows(self):
        for setup in (
                'values = ["fixed"]\nouter = (values,)\nrows = itertools.chain.from_iterable(outer)\n'
                'values[0] = input()',
                'values = ["fixed"]\nouter = (values,)\nvalues[0] = input()\n'
                'rows = itertools.chain.from_iterable(outer)',
                'values = ["fixed"]\nouter = (values,)\nrows = itertools.chain.from_iterable(outer)\n'
                'external(values)'):
            with self.subTest(setup=setup), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools\n' + setup + '\neval(next(rows))\n')

    def test_opaque_outer_inner_and_argument_shapes_remain_incomplete(self):
        for expression in (
                'itertools.chain.from_iterable([["fixed"], sys.stdin])',
                'itertools.chain.from_iterable(opaque)',
                'itertools.chain.from_iterable((opaque,))',
                'itertools.chain.from_iterable((item for item in (sys.stdin,)))',
                'itertools.chain.from_iterable((*opaque,))',
                'itertools.chain.from_iterable()',
                'itertools.chain.from_iterable((sys.stdin,), ())',
                'itertools.chain.from_iterable(iterable=(sys.stdin,))'):
            with self.subTest(expression=expression), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\nrows = ' + expression + '\neval(next(rows))\n')

    def test_replaced_native_members_and_owned_factory_frames_are_explicit(self):
        for setup in (
                'itertools.chain = replacement\nrows = itertools.chain.from_iterable((sys.stdin,))',
                'flatten = itertools.chain.from_iterable\nitertools.chain = replacement\n'
                'rows = flatten((sys.stdin,))',
                'def factory():\n    owned = opaque()\n    return itertools.chain.from_iterable\n'
                'rows = factory()((sys.stdin,))'):
            with self.subTest(setup=setup), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\n' + setup + '\neval(next(rows))\n')

    def test_iterator_tuple_transport_requires_the_immediate_native_consumer(self):
        for body in (
                'outer = (inner,)\nrows = itertools.chain.from_iterable(outer)',
                'rows = opaque((inner,))',
                'rows = itertools.chain((inner,))',
                'flatten = itertools.chain.from_iterable if flag else opaque\nrows = flatten((inner,))',
                'rows = itertools.chain.from_iterable(iterable=(inner,))',
                'rows = itertools.chain.from_iterable((inner,), ())',
                'rows = itertools.chain.from_iterable((inner.__next__,))',
                'def factory():\n    owned = opaque()\n    return itertools.chain.from_iterable\n'
                'rows = factory()((inner,))'):
            with self.subTest(body=body), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\ninner = itertools.chain(sys.stdin)\n'
                          + body + '\ncursor.execute(next(rows))\n')

    def test_outer_escape_and_native_method_replacement_revoke_contracts(self):
        for body in (
                'values = ["fixed"]\nouter = (values,)\n'
                'rows = itertools.chain.from_iterable(outer)\nexternal(outer)',
                'flatten = itertools.chain.from_iterable\n'
                'itertools.chain.from_iterable = replacement\nrows = flatten((sys.stdin,))'):
            with self.subTest(body=body), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\n' + body + '\ncursor.execute(next(rows))\n')

    def test_partial_flattening_retains_reached_findings(self):
        engine = taint_py._Analysis(ast.parse('import itertools, sys\neval(input())\n'
            'rows = itertools.chain.from_iterable(opaque)\n'))
        with self.assertRaises(taint_py.AnalysisLimit) as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('eval', 2)})

    def test_native_python_witnesses_for_flattening_and_ownership(self):
        source = '''
import io
import itertools
import json

stream = io.StringIO('first\\nsecond\\n')
rows = itertools.chain.from_iterable((['fixed'], stream))
alias = rows
prefix = [next(rows), stream.readline(), next(alias), next(rows, 'done')]
stream.seek(0)
assert next(rows, 'done') == 'done'

inner = iter(['first', 'second'])
rows = itertools.chain.from_iterable((inner, inner))
lazy = [next(inner), next(rows), next(rows, 'done')]
assert list(itertools.chain.from_iterable(())) == []
assert list(itertools.chain.from_iterable(([], ['fixed'], ['last']))) == ['fixed', 'last']

values = ['fixed']
rows = itertools.chain.from_iterable((values,))
values[0] = 'changed'
mutation = next(rows)

events = []
def outer():
    events.append('first')
    yield ['prefix']
    events.append('second')
    yield ['suffix']
rows = itertools.chain.from_iterable(outer())
assert events == []
assert next(rows) == 'prefix' and events == ['first']
assert next(rows) == 'suffix' and events == ['first', 'second']
print(json.dumps([prefix, lazy, mutation]))
'''
        result = subprocess.run([sys.executable, '-c', textwrap.dedent(source)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [
            ['fixed', 'first\n', 'second\n', 'done'], ['first', 'second', 'done'], 'changed'])


class CycledIteratorTests(SourceTest):
    def test_cycle_reads_preserve_native_stdin_provenance(self):
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()')):
            for sink, rule in (("cursor.execute(value)", 'sql'), ("os.system(value)", 'command'),
                               ("HttpResponse(value)", 'xss'), ("requests.get(value)", 'ssrf')):
                with self.subTest(stream=stream, sink=sink):
                    findings = self.assert_rules('import itertools, sys, os, requests\n'
                        f'value = next(itertools.cycle({stream})){convert}\n{sink}\n', rule)
                    self.assertEqual([finding['line'] for finding in findings], [3])
                    self.assertIn(stream, findings[0]['message'])

    def test_cycle_replays_finite_primitive_values_in_order(self):
        findings = self.assert_rules('import itertools\n'
            'rows = itertools.cycle(("SELECT 1", input()))\n'
            'cursor.execute(next(rows))\ncursor.execute(next(rows))\n'
            'cursor.execute(next(rows))\ncursor.execute(next(rows))\n', 'sql', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [4, 6])
        self.assert_rules('import itertools\nvalue = input()\nrows = itertools.cycle((value,))\n'
                          'value = "SELECT 1"\ncursor.execute(next(rows))\n', 'sql')

    def test_cycle_constructor_aliases_and_selected_helpers(self):
        for setup in (
                'import itertools as native\nrows = native.cycle(sys.stdin)',
                'from itertools import cycle as replay\nrows = replay(sys.stdin)',
                'make = itertools.cycle\nitertools = None\nrows = make(sys.stdin)',
                'def make(values):\n    return itertools.cycle(values)\nrows = make(sys.stdin)',
                'rows = iter(itertools.cycle(sys.stdin))',
                'rows = itertools.cycle(sys.stdin).__iter__()'):
            with self.subTest(setup=setup):
                self.assert_rules('import itertools, sys\n' + setup + '\n'
                                  'cursor.execute(next(rows))\n', 'sql')
        self.assert_rules('import itertools, sys\nrows = itertools.cycle(sys.stdin)\n'
                          'advance = rows.__next__\ncursor.execute(advance())\n', 'sql')

    def test_cycle_aliases_and_bounded_consumers_share_progress(self):
        findings = self.assert_rules('import itertools\n'
            'rows = itertools.cycle(("SELECT 1", input()))\nalias = rows\n'
            'next(alias)\ncursor.execute(next(rows))\n'
            'next(rows)\ncursor.execute(next(alias))\n', 'sql', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [5, 7])
        findings = self.assert_rules('import itertools\n'
            'rows = itertools.cycle(("SELECT 1", input()))\n'
            'values = list(itertools.islice(rows, 4))\n'
            'cursor.execute(values[0])\ncursor.execute(values[1])\n'
            'cursor.execute(values[2])\ncursor.execute(values[3])\n'
            'cursor.execute(next(rows))\n', 'sql', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [5, 7])

    def test_cycle_empty_inputs_and_unconsumed_handles_stay_clean(self):
        for value in ('()', '[]', '""', 'b""'):
            with self.subTest(value=value):
                self.assert_rules('import itertools\nrows = itertools.cycle(' + value + ')\n'
                    'cursor.execute(next(rows, "SELECT 1"))\n'
                    'list(rows)\ncursor.execute(next(rows, "SELECT 1"))\n')
        self.assert_rules('import itertools, sys\nrows = itertools.cycle(sys.stdin)\n'
                          'cursor.execute("SELECT 1")\n')
        self.assert_rules('import itertools, sys\nrows = itertools.cycle(sys.stdin)\n'
                          'cursor.execute("SELECT ?", (next(rows),))\n')

    def test_cycle_preserves_context_specific_sanitizer_proofs(self):
        self.assert_rules('import itertools, html\nrows = itertools.cycle((html.escape(input()),))\n'
                          'value = next(rows)\nHttpResponse(value)\ncursor.execute(value)\n', 'sql')

    def test_cycle_loops_keep_breaks_and_do_not_invent_finite_exhaustion(self):
        self.assert_rules('import itertools, sys\nfor value in itertools.cycle(sys.stdin):\n'
                          '    cursor.execute(value)\n    break\n', 'sql')
        self.assert_rules('import itertools\nfor value in itertools.cycle(("SELECT 1", input())):\n'
                          '    cursor.execute(value)\n    break\n')
        findings = self.assert_rules('import itertools\nrows = itertools.cycle(("SELECT 1", input()))\n'
                          'for value in rows:\n    cursor.execute(value)\n    break\n'
                          'cursor.execute(next(rows))\n', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [6])
        self.assert_rules('import itertools\nfor value in itertools.cycle(("SELECT 1",)):\n'
                          '    pass\ncursor.execute(input())\n')

    def test_cycle_unknown_inputs_and_mutable_backing_remain_incomplete(self):
        sources = (
            'rows = itertools.cycle(opaque)\n',
            'rows = itertools.cycle(([input()],))\n',
            'rows = itertools.cycle(values for values in ("fixed",))\n',
            'values = ["fixed"]\nrows = itertools.cycle(values)\n'
            'values[0] = input()\ncursor.execute(next(rows))\n',
            'values = ["fixed"]\nrows = itertools.cycle(values)\n'
            'publish(values)\ncursor.execute(next(rows))\n',
            'itertools.cycle = replacement\nrows = itertools.cycle(sys.stdin)\n'
            'cursor.execute(next(rows))\n',
            'rows = itertools.cycle(sys.stdin, "unexpected")\n',
        )
        for source in sources:
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\n' + source)

    def test_cycle_unbounded_materialization_is_explicit(self):
        for value in ('sys.stdin', '("fixed",)', '(input(),)'):
            for consumer in ('list(rows)', 'tuple(rows)', '"".join(rows)'):
                with self.subTest(value=value, consumer=consumer), self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import itertools, sys\nrows = itertools.cycle(' + value + ')\n'
                              + consumer + '\n')

    def test_cycle_read_failures_do_not_certify_resumed_cursor(self):
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('import itertools, sys\nrows = itertools.cycle(sys.stdin)\n'
                      'try:\n    next(rows)\nexcept OSError:\n'
                      '    cursor.execute(next(rows, "SELECT 1"))\n')

    def test_cycle_partial_analysis_retains_independent_findings(self):
        engine = taint_py._Analysis(ast.parse('import itertools\ncursor.execute(input())\n'
                                             'rows = itertools.cycle(opaque)\n'))
        with self.assertRaises(taint_py.AnalysisLimit) as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('sql', 2)})

    def test_native_cycle_iteration_oracle(self):
        # Only harmless values are executed. These observations independently
        # specify cursor order, laziness and replay without running scan inputs.
        import itertools

        rows = itertools.cycle(('first', 'second'))
        alias = rows
        self.assertEqual(next(alias), 'first')
        self.assertEqual(list(itertools.islice(rows, 4)), ['second', 'first', 'second', 'first'])
        self.assertEqual(next(alias), 'second')
        stream = io.StringIO('first\nsecond\n')
        rows = itertools.cycle(stream)
        self.assertEqual(stream.tell(), 0)
        self.assertEqual(list(itertools.islice(rows, 5)),
                         ['first\n', 'second\n', 'first\n', 'second\n', 'first\n'])
        stream.seek(0)
        self.assertEqual(next(rows), 'second\n')
        empty = itertools.cycle(())
        self.assertEqual(list(empty), [])
        self.assertEqual(next(empty, 'done'), 'done')


class ChainedAndSlicedIteratorTests(SourceTest):
    def test_native_adapters_preserve_stdin_for_each_sink_domain(self):
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()')):
            for adapter in (f'itertools.chain({stream})', f'itertools.islice({stream}, 1)'):
                for sink, rule in (("eval(value)", 'eval'), ("os.system(value)", 'command'),
                                   ("cursor.execute(value)", 'sql'), ("HttpResponse(value)", 'xss'),
                                   ("requests.get(value)", 'ssrf')):
                    with self.subTest(adapter=adapter, sink=sink):
                        findings = self.assert_rules('import itertools, sys, os, requests\n'
                            f'value = next({adapter}){convert}\n{sink}\n', rule)
                        self.assertEqual([finding['line'] for finding in findings], [3])
                        self.assertIn(stream, findings[0]['message'])

    def test_native_imports_saved_constructors_and_cursor_aliases(self):
        for setup in (
                'import itertools as native\nrows = native.chain(sys.stdin)',
                'from itertools import chain as concatenate\nrows = concatenate(sys.stdin)',
                'from itertools import islice as take\nrows = take(sys.stdin, 1)',
                'make = itertools.chain\nitertools = None\nrows = make(sys.stdin)',
                'make = itertools.islice\nitertools = None\nrows = make(sys.stdin, 1)',
                'rows = itertools.chain(sys.stdin)\nrows = iter(rows)',
                'rows = itertools.islice(sys.stdin, 1).__iter__()'):
            with self.subTest(setup=setup):
                self.assert_rules('import itertools, sys\n' + setup + '\n'
                                  'alias = rows\neval(next(alias))\n', 'eval')
        for adapter in ('itertools.chain(sys.stdin)', 'itertools.islice(sys.stdin, 1)'):
            with self.subTest(saved_next=adapter):
                self.assert_rules('import itertools, sys\nrows = ' + adapter + '\n'
                                  'advance = rows.__next__\neval(advance())\n', 'eval')

    def test_chain_finite_prefixes_and_suffixes_keep_position(self):
        self.assert_rules('import itertools, sys\nrows = itertools.chain(["fixed"], sys.stdin)\n'
                          'eval(next(rows))\n')
        self.assert_rules('import itertools, sys\nrows = itertools.chain(["fixed"], sys.stdin)\n'
                          'next(rows)\neval(next(rows))\n', 'eval')
        self.assert_rules('import itertools\nrows = itertools.chain([], ["fixed"], [input()])\n'
                          'next(rows)\neval(next(rows))\n', 'eval')
        self.assert_rules('import itertools\nrows = itertools.chain([input()], ["fixed"])\n'
                          'next(rows)\neval(next(rows))\n')
        self.assert_rules('import itertools, sys\neval(list(itertools.chain(["fixed"], sys.stdin))[0])\n')

    def test_islice_respects_literal_start_stop_and_step(self):
        for expression, expected in (
                ('itertools.islice([input(), "fixed"], 1)', ('eval',)),
                ('itertools.islice(["fixed", input()], 1)', ()),
                ('itertools.islice(["fixed", input(), "fixed"], 1, 2)', ('eval',)),
                ('itertools.islice([input(), "fixed"], 1, None)', ()),
                ('itertools.islice(["fixed", input()], None, None, 2)', ()),
                ('itertools.islice([input()], 0)', ()),
                ('itertools.islice([input()], 2, 1)', ()),
                ('itertools.islice(sys.stdin, 0)', ())):
            with self.subTest(expression=expression):
                self.assert_rules('import itertools, sys\nrows = ' + expression + '\n'
                                  'for value in rows:\n    eval(value)\n', *expected)

    def test_shared_adapter_aliases_advance_once(self):
        for adapter in ('itertools.chain([input(), "fixed"])',
                        'itertools.islice([input(), "fixed"], 2)'):
            with self.subTest(adapter=adapter):
                self.assert_rules('import itertools\nrows = ' + adapter + '\nalias = rows\n'
                                  'next(rows)\neval(next(alias))\n')
        for adapter in ('itertools.chain(["fixed", input()])',
                        'itertools.islice(["fixed", input()], 2)'):
            with self.subTest(adapter=adapter):
                self.assert_rules('import itertools\nrows = ' + adapter + '\nalias = rows\n'
                                  'next(rows)\neval(next(alias))\n', 'eval')

    def test_islice_advances_its_shared_input_and_stays_lazy(self):
        self.assert_rules('import itertools\nitems = itertools.chain(["fixed", input(), "fixed"])\n'
                          'rows = itertools.islice(items, 1, 2)\n'
                          'eval(next(items))\n')
        self.assert_rules('import itertools\nitems = itertools.chain(["fixed", input(), "fixed"])\n'
                          'rows = itertools.islice(items, 1, 2)\nnext(items)\n'
                          'eval(next(rows))\n')
        self.assert_rules('import itertools\nitems = itertools.chain(["fixed", "fixed", input()])\n'
                          'rows = itertools.islice(items, 0, 2, 2)\nlist(rows)\n'
                          'eval(next(items))\n', 'eval')
        self.assert_rules('import itertools\nitems = itertools.chain(["fixed", input()])\n'
                          'rows = itertools.islice(items, 0)\nlist(rows)\nnext(items)\n'
                          'eval(next(items))\n', 'eval')

    def test_selected_helpers_preserve_native_constructor_and_input(self):
        for expression in ('itertools.chain(stream)', 'itertools.islice(stream, 1)'):
            with self.subTest(expression=expression):
                self.assert_rules('import itertools, sys\ndef make(stream):\n'
                                  '    return ' + expression + '\n'
                                  'eval(next(make(sys.stdin)))\n', 'eval')
                self.assert_rules('import itertools, sys\ndef consume(stream):\n'
                                  '    for value in ' + expression + ':\n        eval(value)\n'
                                  'consume(sys.stdin)\n', 'eval')

    def test_native_materialization_preserves_contents(self):
        for adapter in ('itertools.chain(sys.stdin)', 'itertools.islice(sys.stdin, 1)'):
            for consumer in ('list', 'tuple'):
                with self.subTest(adapter=adapter, consumer=consumer):
                    self.assert_rules('import itertools, sys\nrows = ' + consumer + '(' + adapter + ')\n'
                                      'eval(rows[0])\n', 'eval')
            with self.subTest(adapter=adapter, consumer='for'):
                self.assert_rules('import itertools, sys\nfor value in ' + adapter + ':\n'
                                  '    eval(value)\n', 'eval')

    def test_native_iterator_handles_and_bound_parameters_are_not_code(self):
        for adapter in ('itertools.chain(sys.stdin)', 'itertools.islice(sys.stdin, 1)'):
            with self.subTest(adapter=adapter):
                self.assert_rules('import itertools, sys\nrows = ' + adapter + '\neval("fixed")\n')
                self.assert_rules('import itertools, sys\nrows = ' + adapter + '\n'
                                  'cursor.execute("SELECT ?", (next(rows),))\n')
                self.assert_rules('import itertools, sys, html\nrows = ' + adapter + '\n'
                                  'HttpResponse(html.escape(next(rows)))\n')
                self.assert_rules('import itertools, sys, html\nrows = ' + adapter + '\n'
                                  'eval(html.escape(next(rows)))\n', 'eval')
        self.assert_rules('import itertools, sys\n'
                          'eval(next(itertools.chain([sys.stdin.read(0)])))\n')

    def test_finite_exhaustion_does_not_repeat_payload(self):
        for adapter in ('itertools.chain([input()])', 'itertools.islice([input()], 1)'):
            with self.subTest(adapter=adapter):
                self.assert_rules('import itertools\nrows = ' + adapter + '\nlist(rows)\n'
                                  'eval(next(rows, "fixed"))\n')
        self.assert_rules('import itertools\neval(next(itertools.chain(), "fixed"))\n')
        self.assert_rules('import itertools, sys\n'
                          'eval(next(itertools.islice(sys.stdin, 0), "fixed"))\n')
        for adapter in ('itertools.chain(sys.stdin)', 'itertools.islice(sys.stdin, 10)'):
            with self.subTest(native_eof=adapter):
                self.assert_rules('import itertools, sys\nrows = ' + adapter + '\nlist(rows)\n'
                                  'sys.stdin.seek(0)\neval(next(rows, "fixed"))\n')

    def test_stdin_read_failure_does_not_certify_adapter_cursor(self):
        for adapter in ('itertools.chain(sys.stdin)', 'itertools.islice(sys.stdin, 10)'):
            with self.subTest(adapter=adapter), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\nrows = ' + adapter + '\n'
                          'try:\n    next(rows)\nexcept OSError:\n'
                          '    eval(next(rows, "fixed"))\n')

    def test_opaque_inputs_bounds_and_flattening_are_explicit(self):
        for expression in ('itertools.chain(opaque, sys.stdin)',
                           'itertools.chain(*arguments)',
                           'itertools.islice(sys.stdin, stop)',
                           'itertools.islice(sys.stdin, 0, 2, step)',
                           'itertools.chain.from_iterable([["fixed"], sys.stdin])'):
            with self.subTest(expression=expression), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\nrows = ' + expression + '\neval(next(rows))\n')

    def test_native_member_replacement_cannot_keep_native_proof(self):
        for member in ('chain', 'islice'):
            args = 'sys.stdin' if member == 'chain' else 'sys.stdin, 1'
            with self.subTest(member=member), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\nitertools.' + member + ' = replacement\n'
                          'eval(next(itertools.' + member + '(' + args + ')))\n')

    def test_partial_adapters_retain_independent_findings(self):
        engine = taint_py._Analysis(ast.parse('import itertools, sys\neval(input())\n'
            'rows = itertools.islice(sys.stdin, limit)\n'))
        with self.assertRaises(taint_py.AnalysisLimit) as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('eval', 2)})

    def test_invalid_scalar_bounds_preserve_all_operand_ownership(self):
        for expression in ('itertools.islice(sys.stdin, "bad", Owner())',
                           'itertools.islice(sys.stdin, 0, "bad", Owner())'):
            source = ('import itertools, sys\nquery = "safe"\nclass Owner:\n'
                      '    def __del__(self):\n        global query\n        query = input()\n'
                      'try:\n    ' + expression + '\n'
                      'except ValueError:\n    cursor.execute(query)\n')
            with self.subTest(expression=expression), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(source)

    def test_nested_chain_prefixes_keep_shared_cursor_positions(self):
        self.assert_rules('import itertools, sys\n'
                          'eval(list(itertools.chain(itertools.chain(["safe"]), sys.stdin))[0])\n')
        self.assert_rules('import itertools, sys\ninner = itertools.chain(["safe"])\n'
                          'values = list(itertools.chain(inner, inner, sys.stdin))\n'
                          'eval(values[1])\n', 'eval')
        self.assert_rules('import itertools, sys\ninner = itertools.chain(["safe", input()])\n'
                          'next(inner)\nvalues = list(itertools.chain(inner, inner, sys.stdin))\n'
                          'eval(values[0])\n', 'eval')

    def test_islice_prefixes_before_unknown_chain_tails_keep_exact_first_value(self):
        for prefix, expected in (
                ('itertools.islice(["fixed", input()], 1)', ()),
                ('itertools.islice(["fixed", input()], 1, 2)', ('eval',)),
                ('itertools.islice(["fixed", input()], 0)', ('eval',))):
            with self.subTest(prefix=prefix):
                self.assert_rules('import itertools, sys\n'
                    'eval(list(itertools.chain(' + prefix + ', sys.stdin))[0])\n', *expected)

    def test_guaranteed_chain_prefix_executes_loop_body_before_widening(self):
        for prefix in ('["fixed"]', 'itertools.chain(["fixed"])',
                       'itertools.islice(["fixed", input()], 1)'):
            for terminal in ('', '    break\n', '    continue\n'):
                with self.subTest(prefix=prefix, terminal=terminal):
                    self.assert_rules('import itertools, sys\nquery = input()\n'
                        'for row in itertools.chain(' + prefix + ', sys.stdin):\n'
                        '    query = "fixed"\n' + terminal + 'cursor.execute(query)\n')
        self.assert_rules('import itertools, sys\nquery = input()\n'
            'for row in itertools.chain(["fixed"], sys.stdin):\n'
            '    if flag:\n        break\n    query = "fixed"\n'
            'cursor.execute(query)\n', 'sql')

    def test_loop_body_advances_shared_chain_without_replaying_prefix(self):
        for consume in ('next(rows, "fixed")', 'next(alias, "fixed")', 'list(alias)'):
            for terminal in ('', '    break\n'):
                with self.subTest(consume=consume, terminal=terminal):
                    self.assert_rules('import itertools, sys\n'
                        'rows = itertools.chain(["fixed", input()], sys.stdin)\nalias = rows\n'
                        'query = input()\nfor row in rows:\n    ' + consume + '\n'
                        '    query = "fixed"\n' + terminal + 'cursor.execute(query)\n')
        self.assert_rules('import itertools, sys\n'
            'rows = itertools.chain(["fixed", input()], sys.stdin)\nalias = rows\n'
            'query = "fixed"\nfor row in rows:\n    query = next(alias, "fixed")\n'
            '    break\ncursor.execute(query)\n', 'sql')

    def test_native_python_witnesses_for_laziness_shared_cursors_and_eof(self):
        source = '''
import io
import itertools
import json

stream = io.StringIO('first\\nsecond\\n')
rows = itertools.chain(['fixed'], stream)
alias = rows
prefix = [next(rows), stream.readline(), next(alias), next(rows, 'done')]
stream.seek(0)
assert next(rows, 'done') == 'done'

items = iter(['first', 'second', 'third', 'fourth'])
rows = itertools.islice(items, 1, 2)
lazy = [next(items), next(rows), next(rows, 'done'), next(items)]

items = iter(['first', 'second', 'third'])
rows = itertools.islice(items, 0, 2, 2)
stepped = [list(rows), next(items)]

items = iter(['first', 'second'])
assert list(itertools.islice(items, 0)) == []
assert next(items) == 'first'
assert list(itertools.islice([1], 2, 1)) == []

stream = io.StringIO('payload')
rows = itertools.islice(stream, 10)
exhausted = list(rows)
stream.seek(0)
assert next(rows, 'done') == 'done'
print(json.dumps([prefix, lazy, stepped, exhausted]))
'''
        result = subprocess.run([sys.executable, '-c', textwrap.dedent(source)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [
            ['fixed', 'first\n', 'second\n', 'done'],
            ['first', 'third', 'done', 'fourth'],
            [['first'], 'third'], ['payload']])


class ZipIteratorTests(SourceTest):
    def test_native_zip_stream_rows_reach_each_sink(self):
        sinks = (("eval(code)", 'eval'), ("os.system(code)", 'command'),
                 ("cursor.execute(code)", 'sql'), ("HttpResponse(code)", 'xss'),
                 ("requests.get(code)", 'ssrf'))
        for sink, rule in sinks:
            for prefix in ("for label, code in zip(['fixed'], sys.stdin):\n    ",
                           "label, code = next(zip(['fixed'], sys.stdin))\n",
                           "code = next(zip(['fixed'], sys.stdin))[1]\n"):
                with self.subTest(sink=sink, prefix=prefix):
                    self.assert_rules('import sys, os, requests\n' + prefix + sink + '\n', rule)

    def test_zip_preserves_clean_columns_and_exact_shortest_input(self):
        cases = (
            "for label, code in zip(['fixed'], sys.stdin):\n    eval(label)",
            "eval(next(zip(['fixed'], sys.stdin))[0])",
            "for code, label in zip(sys.stdin, []):\n    eval(code)",
            "for label, code in zip([], sys.stdin):\n    eval(code)",
            "for code in zip():\n    eval(input())",
            "rows = zip([input(), 'safe'], [])\nvalue = next(rows, 'safe')\neval(value)",
            "rows = zip(['safe'], ['safe', input()])\nnext(rows)\neval(next(rows, 'safe'))",
            "rows = zip(['safe'], [input()])\neval('fixed')",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules('import sys\n' + source + '\n')

    def test_zip_aliases_native_builtins_and_captured_streams(self):
        setups = (
            "rows = zip(['fixed'], sys.stdin)\nalias = rows\nvalue = next(alias)[1]",
            "from builtins import zip as pair\nvalue = next(pair(['fixed'], sys.stdin))[1]",
            "import builtins\npair = builtins.zip\nvalue = next(pair(['fixed'], sys.stdin))[1]",
            "pair = zip\nzip = lambda a, b: [('fixed', 'fixed')]\nvalue = next(pair(['fixed'], sys.stdin))[1]",
            "stream = iter(sys.stdin)\nrows = zip(stream, stream)\nvalue = next(rows)[1]",
            "rows = zip(['fixed'], sys.stdin).__iter__()\nread = rows.__next__\nvalue = read()[1]",
        )
        for source in setups:
            with self.subTest(source=source):
                self.assert_rules('import sys\n' + source + '\neval(value)\n', 'eval')

    def test_zip_materialization_and_comprehensions_keep_slot_identity(self):
        for consumer in ('list', 'tuple'):
            with self.subTest(consumer=consumer):
                self.assert_rules(f'import sys\nrows = {consumer}(zip(["fixed"], sys.stdin))\n'
                                  'eval(rows[0][1])\n', 'eval')
                self.assert_rules(f'import sys\nrows = {consumer}(zip(["fixed"], sys.stdin))\n'
                                  'eval(rows[0][0])\n')
        self.assert_rules('import sys\nvalues = [code for label, code in zip(["fixed"], sys.stdin)]\n'
                          'eval(values[0])\n', 'eval')
        self.assert_rules('import sys\nvalues = [label for label, code in zip(["fixed"], sys.stdin)]\n'
                          'eval(values[0])\n')

    def test_zip_cursor_aliases_do_not_replay_finite_rows(self):
        self.assert_rules('rows = zip([input(), "safe"], [0, 1])\nalias = rows\n'
                          'first = next(rows)\nsecond = next(alias)\neval(second[0])\n')
        self.assert_rules('rows = zip(["safe", input()], [0, 1])\nalias = rows\n'
                          'next(rows)\nsecond = next(alias)\neval(second[0])\n', 'eval')
        self.assert_rules('rows = zip([input()], [0])\nlist(rows)\n'
                          'eval(next(rows, "safe"))\n')

    def test_zip_loop_completion_preserves_callback_free_row_order(self):
        self.assert_rules('value = input()\nfor replacement, unused in zip(["safe"], [0]):\n'
                          '    value = replacement\neval(value)\n')
        self.assert_rules('value = "safe"\nfor replacement, unused in zip([input()], []):\n'
                          '    value = replacement\neval(value)\n')
        self.assert_rules('rows = zip(["safe", input()], [0, 1])\nfor code, unused in rows:\n'
                          '    break\neval(next(rows)[0])\n', 'eval')

    def test_zip_selected_helpers_construct_native_iterators(self):
        self.assert_rules('import sys\ndef pairs(stream):\n    return zip(["fixed"], stream)\n'
                          'eval(next(pairs(sys.stdin))[1])\n', 'eval')
        self.assert_rules('import sys\ndef consume(stream):\n'
                          '    for label, code in zip(["fixed"], stream):\n        eval(code)\n'
                          'consume(sys.stdin)\n', 'eval')
        self.assert_rules('import sys\ndef native_constructor():\n    return zip\n'
                          'eval(next(native_constructor()(["fixed"], sys.stdin))[1])\n', 'eval')

    def test_zip_does_not_change_unknown_tuple_assignment(self):
        self.assert_rules('left, right = unknown(input())\neval(right)\n', 'eval')
        self.assert_rules('def pair(value):\n    return unknown(value)\n'
                          'left, right = pair(input())\neval(right)\n', 'eval')
        self.assert_rules('values = [*unknown(input())]\neval(values[50])\n', 'eval')
        self.assert_rules('values = [*unknown(input())]\neval(values[-50])\n', 'eval')

    def test_zip_retains_unknown_producer_and_repeated_call_boundaries(self):
        cases = (
            'def factory():\n    owned = opaque()\n    return zip\n'
            'rows = factory()(["fixed"], sys.stdin)\neval(next(rows)[0])',
            'def factory():\n    owned = opaque()\n    return sys.stdin\n'
            'rows = zip(["fixed"], factory())\neval(next(rows)[0])',
            'def consume(stream):\n    for label, code in zip(["fixed"], stream):\n        eval(code)\n'
            'consume(sys.stdin)\nconsume(sys.stdin)',
            'def consume(stream):\n    for label, code in zip(["fixed"], stream):\n        eval(code)\n'
            'for unused in [0, 1]:\n    consume(sys.stdin)',
            'for unused in [0, 1]:\n    for label, code in zip(["fixed"], sys.stdin):\n        eval(opaque)',
            'def consume(stream):\n    for unused in [0, 1]:\n'
            '        for label, code in zip(["fixed"], stream):\n            eval(opaque)\n'
            'consume(sys.stdin)',
            'eval(opaque)\nrows = zip(["fixed"], sys.stdin)\neval(next(rows)[0])',
            'rows = zip(["fixed"], sys.stdin)\nrows()\neval(input())',
            'rows = zip(["fixed"], sys.stdin)\nvalue = rows[0]\neval(input())',
            'def unused(stream):\n    return zip(["fixed"], stream)',
        )
        for source in cases:
            with self.subTest(source=source), self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip'):
                self.scan('import sys\n' + source + '\n')

    def test_zip_shadowed_callable_retains_local_function_semantics(self):
        self.assert_rules('def zip(a, b):\n    return [("fixed", "fixed")]\n'
                          'for label, code in zip([input()], [0]):\n    eval(code)\n')
        self.assert_rules('def zip(a, b):\n    return [("fixed", input())]\n'
                          'for label, code in zip(["safe"], [0]):\n    eval(code)\n', 'eval')
        self.assert_rules('zip = opaque\neval(zip(input(), [0]))\n', 'eval')

    def test_unproved_zip_identity_cannot_discard_protected_source_inputs(self):
        cases = ('zip(["fixed"], sys.stdin)', 'zip(["fixed"], csv.reader(sys.stdin))',
                 'zip(["fixed"], iter(sys.stdin.readline, ""))',
                 'zip([input()], [0])', 'zip(unknown(input()), unknown())', 'zip()')
        for expression in cases:
            with self.subTest(expression=expression), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import sys, csv\ngetattr(opaque, "field")\nrows = ' + expression + '\n')

    def test_zip_mutable_backing_and_unknown_protocols_are_explicit(self):
        cases = (
            'values = ["safe"]\nrows = zip(values, [0])\nvalues[0] = input()\neval(next(rows)[0])',
            'rows = zip(opaque, [0])\nfor code, unused in rows:\n    eval(code)',
            'rows = zip(["safe"], sys.stdin, strict=True)\nlist(rows)\neval(input())',
            'rows = zip(*opaque)\neval(next(rows)[0])',
            'rows = zip(["safe"], sys.stdin)\nexternal(rows)\neval(next(rows)[1])',
            'rows = zip(["safe"], sys.stdin)\ndef take(values):\n    return next(values)\n'
            'eval(take(rows)[1])',
        )
        for source in cases:
            with self.subTest(source=source), self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip'):
                self.scan('import sys\n' + source + '\n')
        # Rebinding a stdlib source member already has a module-wide boundary;
        # capturing a zip first must not turn that mutation into a clean result.
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdlib source member mutation'):
            self.scan('import sys\nrows = zip(["fixed"], sys.stdin)\nsys.stdin = None\n'
                      'eval(next(rows)[1])\n')

    def test_zip_partial_row_read_errors_never_certify_resumed_handles(self):
        consumers = ('    next(rows)\n', '    list(rows)\n',
                     '    for value, record in rows:\n        pass\n')
        for stream, exception in (('csv.reader(sys.stdin)', 'csv.Error'),
                                  ('sys.stdin', '(OSError, UnicodeError)'),
                                  ('iter(sys.stdin.readline, "")', '(OSError, UnicodeError)')):
            for consume in consumers:
                source = ('import sys, csv\nrows = zip(["safe", input()], ' + stream + ')\n'
                          'try:\n' + consume + 'except ' + exception + ':\n'
                          '    cursor.execute(next(rows)[0])\n')
                with self.subTest(stream=stream, consume=consume), \
                        self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip cursor'):
                    self.scan(source)
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip cursor'):
            self.scan('import sys, csv\nrows = zip(["safe", input()], csv.reader(sys.stdin))\n'
                      'try:\n    next(rows)\nfinally:\n    cursor.execute(next(rows)[0])\n')
        # Ordinary selected helper loops remain supported; collecting their
        # exceptional summary is not itself a reason to refuse native zip.
        self.assert_rules('import sys\ndef consume(stream):\n'
                          '    for label, code in zip(["safe"], stream):\n        pass\n'
                          'try:\n    consume(sys.stdin)\nexcept OSError:\n    cursor.execute(input())\n', 'sql')

    def test_zip_empty_input_order_retains_native_read_failure_boundary(self):
        for consume in ('    next(rows)\n', '    list(rows)\n',
                        '    for value, record in rows:\n        pass\n'):
            suffix = ('try:\n' + consume + 'except csv.Error:\n'
                      '    cursor.execute(next(rows)[0])\n')
            with self.subTest(consume=consume, order='empty-first'):
                self.assert_rules('import sys, csv\nrows = zip([], csv.reader(sys.stdin))\n' + suffix)
            with self.subTest(consume=consume, order='reader-first'), \
                    self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip cursor'):
                self.scan('import sys, csv\nrows = zip(csv.reader(sys.stdin), [])\n' + suffix)

    def test_zip_native_eof_does_not_certify_permanent_exhaustion(self):
        consumers = ('list(rows)\n', 'tuple(rows)\n',
                     'for value, record in rows:\n    pass\n', 'next(rows, None)\n')
        for stream in ('sys.stdin', 'csv.reader(sys.stdin)'):
            for consume in consumers:
                source = ('import sys, csv\nrows = zip(["safe", input()], ' + stream + ')\n'
                          'sys.stdin.read()\n' + consume + 'sys.stdin.seek(0)\n'
                          'cursor.execute(next(rows)[0])\n')
                with self.subTest(stream=stream, consume=consume), \
                        self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip cursor'):
                    self.scan(source)
        # The cursor boundary covers aliases of the input and its seek method;
        # recognizing a particular spelling of seek cannot prove EOF stable.
        for reset in ('stream = sys.stdin\nstream.seek(0)\n',
                      'seek = sys.stdin.seek\nseek(0)\n'):
            with self.subTest(reset=reset), \
                    self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip cursor'):
                self.scan('import sys\nrows = zip(["safe", input()], sys.stdin)\n'
                          'sys.stdin.read()\nlist(rows)\n' + reset +
                          'cursor.execute(next(rows)[0])\n')
        for construction in ('zip([], sys.stdin)', 'zip([input()], [0])'):
            with self.subTest(permanent=construction):
                self.assert_rules('import sys\nrows = ' + construction + '\nlist(rows)\n'
                                  'sys.stdin.seek(0)\ncursor.execute(next(rows, "SELECT 1"))\n')

    def test_native_zip_seek_after_eof_witnesses(self):
        artifacts = ROOT / 'test-suite/artifacts/python-zip-eof'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='native-', dir=artifacts))
        stdin_path = scratch / 'stdin.txt'
        stdin_path.write_text('SELECT supplied\n', encoding='utf-8')
        consumers = (('list', 'list(rows)\n'), ('tuple', 'tuple(rows)\n'),
                     ('for', 'for value, record in rows:\n    pass\n'),
                     ('next-default', 'next(rows, None)\n'))
        for stream_name, stream in (('stdin', 'sys.stdin'), ('csv', 'csv.reader(sys.stdin)')):
            for label, consume in consumers:
                with self.subTest(stream=stream_name, consumer=label):
                    source = ('import sys, csv\nrows = zip(["safe", input()], ' + stream + ')\n'
                              'sys.stdin.read()\n' + consume + 'sys.stdin.seek(0)\n'
                              'print(next(rows)[0])\n')
                    path = scratch / f'{stream_name}-{label}.py'
                    path.write_text(source, encoding='utf-8')
                    with stdin_path.open(encoding='utf-8') as source_file:
                        result = subprocess.run([sys.executable, str(path)], stdin=source_file,
                                                capture_output=True, text=True, timeout=15)
                    path.with_suffix('.stdout').write_text(result.stdout, encoding='utf-8')
                    path.with_suffix('.stderr').write_text(result.stderr, encoding='utf-8')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, 'SELECT supplied\n')

    def test_native_zip_partial_row_error_witnesses(self):
        artifacts = ROOT / 'test-suite/artifacts/python-zip-exceptions'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='native-', dir=artifacts))
        for label, consume in (('next', '    next(rows)\n'), ('list', '    list(rows)\n'),
                               ('for', '    for value, record in rows:\n        pass\n')):
            with self.subTest(consumer=label):
                source = ('import sys, csv\nrows = zip(["safe", input()], csv.reader(sys.stdin))\n'
                          'try:\n' + consume + 'except csv.Error:\n    print(next(rows)[0])\n')
                path = scratch / f'{label}.py'
                path.write_text(source, encoding='utf-8')
                result = subprocess.run([sys.executable, str(path)],
                                        input='SELECT supplied\n' + 'x' * 140000 + '\nvalid\n',
                                        capture_output=True, text=True, timeout=15)
                (scratch / f'{label}.stdout').write_text(result.stdout, encoding='utf-8')
                (scratch / f'{label}.stderr').write_text(result.stderr, encoding='utf-8')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, 'SELECT supplied\n')

    def test_native_zip_runtime_witnesses(self):
        # Real builtin observations establish the source and cursor controls
        # without executing any security sink or scanner-produced program.
        source = '''
import io
stream = io.StringIO('40 + 2\\n41 + 1\\n')
rows = zip(['fixed', 'also'], stream)
assert next(rows) == ('fixed', '40 + 2\\n')
alias = rows
assert next(alias) == ('also', '41 + 1\\n')
assert next(rows, 'done') == 'done'
assert list(zip([], io.StringIO('payload'))) == []
assert list(zip(io.StringIO('payload'), [])) == []
assert list(zip()) == []
stream = io.StringIO('first\\nsecond\\nthird\\n')
assert list(zip(stream, stream)) == [('first\\n', 'second\\n')]
values = ['safe']
rows = zip(values, [0])
values[0] = 'payload'
assert next(rows) == ('payload', 0)
try:
    list(zip([1], [2, 3], strict=True))
except ValueError:
    pass
else:
    raise AssertionError('strict zip accepted unequal lengths')
print('native zip witnesses passed')
'''
        result = subprocess.run([sys.executable, '-c', textwrap.dedent(source)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'native zip witnesses passed')


class EagerStdinParserTests(SourceTest):
    def test_json_stream_contents_reach_each_sink_domain(self):
        sinks = (("os.system(value)", 'command'), ("eval(value)", 'eval'),
                 ("cursor.execute(value)", 'sql'), ("HttpResponse(value)", 'xss'),
                 ("requests.get(value)", 'ssrf'))
        for stream in ('sys.stdin', 'sys.__stdin__', 'sys.stdin.buffer', 'sys.__stdin__.buffer.raw'):
            for sink, rule in sinks:
                with self.subTest(stream=stream, sink=sink):
                    findings = self.assert_rules('import json, sys, os, requests\n'
                        f'value=json.load({stream})["value"]\n{sink}\n', rule)
                    self.assertIn('stdin', findings[0]['message'])

    def test_toml_reads_only_native_binary_stdin(self):
        for stream in ('sys.stdin.buffer', 'sys.__stdin__.buffer', 'sys.stdin.buffer.raw'):
            with self.subTest(stream=stream):
                self.assert_rules(f'import tomllib, sys\neval(tomllib.load({stream})["code"])\n', 'eval')
        self.assert_rules('import tomllib, sys\neval(tomllib.load(sys.stdin)["code"])\n')
        self.assert_rules('import tomllib, sys\neval(tomllib.load(fp=sys.stdin.buffer)["code"])\n')

    def test_loader_aliases_defaults_and_helper_summaries_keep_identity(self):
        cases = (
            'import json as wire\neval(wire.load(sys.stdin)["code"])\n',
            'from json import load as parse\neval(parse(sys.stdin)["code"])\n',
            'parse=json.load\njson=None\neval(parse(sys.stdin)["code"])\n',
            'def parse(stream):\n    return json.load(stream)\neval(parse(sys.stdin)["code"])\n',
            'def parse():\n    return json.load(sys.stdin)\neval(parse()["code"])\n',
            'def parse(loader,stream):\n    return loader(stream)\neval(parse(json.load,sys.stdin)["code"])\n',
            'def parser():\n    return json.load\neval(parser()(sys.stdin)["code"])\n',
            'def parse(stream=sys.stdin,loader=json.load):\n    return loader(stream)\neval(parse()["code"])\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules('import json, sys\n' + source, 'eval')
        self.assert_rules('from tomllib import load as parse\nimport sys\n'
                          'def consume():\n    return parse(sys.stdin.buffer)\neval(consume()["code"])\n', 'eval')

    def test_argument_binding_and_native_decoder_defaults(self):
        cases = (
            'eval(json.load(fp=sys.stdin)["code"])\n',
            'arguments=(sys.stdin,)\neval(json.load(*arguments)["code"])\n',
            'eval(json.load(**{"fp":sys.stdin})["code"])\n',
            'arguments={"fp":sys.stdin}\neval(json.load(**arguments)["code"])\n',
            'arguments={"fp":sys.stdin.buffer}\nalias=arguments\n'
            'eval(json.load(**alias)["code"])\n',
            'eval(json.load(sys.stdin,strict=False)["code"])\n',
            'eval(json.load(sys.stdin,cls=None,object_hook=None,object_pairs_hook=None,'
            'parse_int=None,parse_float=None,parse_constant=None)["code"])\n',
            'stream=sys.stdin\neval(json.load(((json := None),stream)[1])["code"])\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules('import json, sys\n' + source, 'eval')

    def test_custom_callbacks_and_unknown_options_report_incomplete(self):
        for option in ('cls=Decoder', 'object_hook=lambda value: {"code":"fixed"}',
                       'parse_float=custom', '**options'):
            with self.subTest(option=option), self.assertRaisesRegex(
                    taint_py.AnalysisLimit, 'stdin parser'):
                self.scan(f'import json, sys\neval(json.load(sys.stdin,{option})["code"])\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin parser callback'):
            self.scan('import tomllib, sys\neval(tomllib.load(sys.stdin.buffer,parse_float=custom)["code"])\n')
        for mutation in ('arguments["fp"]=unknown()', 'arguments.update(options)',
                         'alias=arguments\nalias["fp"]=unknown()'):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(
                    taint_py.AnalysisLimit, 'stdin parser argument expansion'):
                self.scan('import json, sys\narguments={"fp":sys.stdin}\n' + mutation + '\n'
                          'eval(json.load(**arguments)["code"])\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin parser argument expansion'):
            self.scan('import json, sys\narguments={"fp":sys.stdin}\n'
                      'eval(json.load(**options,**arguments)["code"])\n')

    def test_execution_order_and_returned_loader_producers_remain_explicit(self):
        self.assert_rules('import json, sys\ndef parse():\n    return json.load(sys.stdin)\n'
                          'def wrapper():\n    return parse()\neval(wrapper()["code"])\n', 'eval')
        for returned, invocation in (
                ('json', 'factory().load(sys.stdin)'), ('sys', 'json.load(factory().stdin)'),
                ('sys.stdin', 'json.load(factory())')):
            with self.subTest(returned=returned):
                self.assert_rules('import json, sys\ndef factory():\n'
                                  f'    return {returned}\neval({invocation}["code"])\n', 'eval')
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin parser'):
                    self.scan('import json, sys\ndef factory():\n    owned=unknown()\n'
                              f'    return {returned}\neval({invocation}["code"])\n')
        for source in (
            'def parse():\n    return json.load(sys.stdin)\neval(input())\nparse()\n',
            'def parse():\n    return json.load(sys.stdin)\neval(parse()["code"])\nparse()\n',
            'for item in range(2):\n    eval(json.load(sys.stdin)["code"])\n',
            'exec(input())\neval(json.load(sys.stdin)["code"])\n',
            'def parser():\n    owned=unknown()\n    return json.load\n'
            'eval(parser()(sys.stdin)["code"])\n',
            'from json import load\ndef parser():\n    owned=unknown()\n    return load\n'
            'eval(parser()(sys.stdin)["code"])\n',
        ):
            with self.subTest(source=source), self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin parser'):
                self.scan('import json, sys\n' + source)

    def test_native_loader_and_decoder_replacement_report_incomplete(self):
        replacements = (
            'json.load=lambda stream: {"code":"fixed"}',
            'json.loads=lambda text,**options: {"code":"fixed"}',
            'json.JSONDecoder=Decoder',
            'json._default_decoder=decoder',
            'json.load.__code__=replacement',
            'def replace():\n    json.loads=lambda text,**options: {"code":"fixed"}\nreplace()',
        )
        for replacement in replacements:
            with self.subTest(replacement=replacement), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import json, sys\n' + replacement + '\neval(json.load(sys.stdin)["code"])\n')

    def test_unrelated_imports_and_local_shadows_are_not_native_parsers(self):
        for statement in ('from application.json import load', 'from .json import load'):
            with self.subTest(statement=statement):
                self.assert_rules(statement + '\nimport sys\neval(load(sys.stdin)["code"])\n')
        for statement in ('from . import json', 'from . import tomllib', 'json=unknown()', 'tomllib=unknown()'):
            parser = 'tomllib' if 'tomllib' in statement else 'json'
            with self.subTest(statement=statement):
                self.assert_rules(statement + f'\nimport sys\neval({parser}.load(sys.stdin.buffer)["code"])\n')
        self.assert_rules('''
            import json, sys
            class Local:
                @staticmethod
                def load(stream):
                    return {'code':'fixed'}
            json=Local
            eval(json.load(sys.stdin)['code'])
        ''')
        for operation in ('json.loads(sys.stdin)', 'json.dumps(sys.stdin)', 'json.load(sys.stdin.encoding)'):
            with self.subTest(operation=operation):
                self.assert_rules(f'import json, sys\neval({operation})\n')

    def test_parsed_values_retain_sink_specific_safety(self):
        self.assert_rules('''
            import json, sys, shlex, html, os
            value=json.load(sys.stdin)['value']
            cursor.execute('SELECT %s',(value,))
            os.system('echo '+shlex.quote(value))
            HttpResponse(html.escape(value))
        ''')
        self.assert_rules('import json, sys, html\neval(html.escape(json.load(sys.stdin)["code"]))\n', 'eval')

    def test_incomplete_parser_helpers_keep_independent_findings(self):
        source = textwrap.dedent('''\
            import json, sys
            eval(input())
            def parse():
                return json.load(sys.stdin,cls=Decoder)
            parse()
            eval(input())
        ''')
        engine = taint_py._Analysis(ast.parse(source))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin parser') as caught:
            engine.analyze()
        self.assertEqual({(kind,line) for kind,line,_column,_label in caught.exception.effects},
                         {('eval',2),('eval',6)})


class MappedStdinTests(SourceTest):
    def test_native_string_mapping_reaches_all_sink_domains(self):
        for source in ('sys.stdin', 'sys.__stdin__'):
            for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                               ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                               ('requests.get(value)', 'ssrf')):
                with self.subTest(source=source, sink=sink):
                    self.assert_rules('import sys, os, requests\n'
                                      f'value=next(map(str,{source}))\n{sink}\n', rule)

    def test_mapper_identity_survives_builtin_aliases_and_rebinding(self):
        for setup, constructor in (('', 'map'), ('import builtins\n', 'builtins.map'),
                                    ('from builtins import map as transform\n', 'transform'),
                                    ('transform=map\n', 'transform')):
            with self.subTest(constructor=constructor):
                self.assert_rules('import sys\n' + setup
                                  + f'values={constructor}(str,sys.stdin)\n'
                                  + 'map=lambda callback,values:[]\neval(next(values))\n', 'eval')
        self.assert_rules('import sys\nmapper=str\nvalues=map(mapper,sys.stdin)\n'
                          'mapper=lambda value:"safe"\neval(next(values))\n', 'eval')

    def test_local_callbacks_preserve_returns_and_clean_replacements(self):
        for callback in ('lambda value:value', 'identity'):
            with self.subTest(callback=callback):
                self.assert_rules('import sys\ndef identity(value):\n return value\n'
                                  f'eval(next(map({callback},sys.stdin)))\n', 'eval')
        self.assert_rules('import sys\neval(next(map(lambda value:"safe",sys.stdin)))\n')
        self.assert_rules('eval(next(map(lambda unused:input(),["safe"])))\n', 'eval')

    def test_consumers_preserve_mapped_values(self):
        for expression in ('next(values)', 'values.__next__()', 'next(iter(values))',
                           'list(values)[0]', 'tuple(values)[0]'):
            with self.subTest(expression=expression):
                self.assert_rules('import sys\nvalues=map(str,sys.stdin)\n'
                                  f'eval({expression})\n', 'eval')
        self.assert_rules('import sys\nfor line in map(str,sys.stdin):\n eval(line)\n', 'eval')
        self.assert_rules('import sys\nvalues=[line for line in map(str,sys.stdin)]\n'
                          'eval(values[0])\n', 'eval')

    def test_finite_rows_keep_positions_and_shortest_input(self):
        source = ('values=list(map(lambda value:value,[input(),"safe"]))\n'
                  'eval(values[0])\neval(values[1])\n')
        findings = self.assert_rules(source, 'eval')
        self.assertEqual([(item['line'], item['col']) for item in findings], [(2, 1)])
        self.assert_rules('import sys\nvalues=map(lambda left,right:right,["safe"],sys.stdin)\n'
                          'eval(next(values))\n', 'eval')
        self.assert_rules('values=map(lambda left,right:right,["safe"], ["safe",input()])\n'
                          'first=next(values)\nsecond=next(values,"safe")\neval(first)\neval(second)\n')
        # Executing arbitrary Python between consumes can replace builtins.
        # This existing namespace boundary is separate from shortest-input
        # provenance, so retain it explicitly rather than trusting a spelling.
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'native zip consumer identity'):
            self.scan('values=map(lambda left,right:right,["safe"], ["safe",input()])\n'
                      'eval(next(values))\neval(next(values,"safe"))\n')

    def test_selected_helpers_preserve_consumption_and_factory_identity(self):
        self.assert_rules('import sys\ndef read(stream):\n return next(map(str,stream))\n'
                          'eval(read(sys.stdin))\n', 'eval')
        self.assert_rules('import sys\ndef values(stream):\n return map(str,stream)\n'
                          'eval(next(values(sys.stdin)))\n', 'eval')
        self.assert_rules('import sys\ndef constructor():\n return map\n'
                          'transform=constructor()\neval(next(transform(str,sys.stdin)))\n', 'eval')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'native map helper'):
            self.scan('import sys\ndef deferred(callback):\n return next(map(callback,sys.stdin))\n')

    def test_native_string_joins_consume_mapped_payloads(self):
        self.assert_rules('import sys\neval("".join(map(str,sys.stdin)))\n', 'eval')
        self.assert_rules('import sys\neval("".join(map(lambda line:"safe",sys.stdin)))\n')
        self.assert_rules('values=map(lambda value:value,["safe",input()])\n'
                          'next(values)\neval("".join(values))\n', 'eval')

    def test_callback_effects_are_deferred_until_consumption(self):
        prefix = ('import sys\nvalue="safe"\ndef remember(line):\n'
                  ' global value\n value=line\n return "safe"\n'
                  'values=map(remember,sys.stdin)\n')
        self.assert_rules(prefix + 'eval(value)\n')
        self.assert_rules(prefix + 'next(values,"safe")\neval(value)\n', 'eval')
        self.assert_rules(prefix + 'list(values)\neval(value)\n', 'eval')
        self.assert_rules('values=map(lambda value:eval(value),[])\nlist(values)\n')

    def test_mapper_sanitizers_keep_their_own_domains(self):
        self.assert_rules('import sys, html\nvalue=next(map(html.escape,sys.stdin))\n'
                          'HttpResponse(value)\neval(value)\n', 'eval')
        self.assert_rules('import sys\nvalue=next(map(str.strip,sys.stdin))\n'
                          'cursor.execute("SELECT %s",(value,))\ncursor.execute(value)\n', 'sql')

    def test_native_handles_and_literal_inputs_are_clean(self):
        self.assert_rules('import sys\nvalues=map(str,sys.stdin)\neval(str(values))\n')
        self.assert_rules('eval(next(map(str,["safe"])))\n')
        self.assert_rules('import sys\nvalues=list(map(str,sys.stdin))\neval(str(len(values)))\n')
        self.assert_rules('import sys\nvalues=tuple(map(str,sys.stdin))\n'
                          'def len(values):\n return input()\neval(len(values))\n', 'eval')
        self.assert_rules('import sys\nvalue="safe"\ndef remember(line):\n'
                          ' global value\n value=line\n return "safe"\n'
                          'values=list(map(remember,sys.stdin))\ncount=len(values)\neval(value)\n', 'eval')
        self.assert_rules('import sys\ndef map(callback,values):\n return ["safe"]\n'
                          'eval(next(map(str,sys.stdin)))\n')

    def test_unknown_protocols_remain_explicit(self):
        for operation in ('map(unknown,sys.stdin)', 'map(str,unknown)',
                          'map(str,sys.stdin,strict=True)', 'map(str,*unknown)',
                          'map(str,sys.stdin,**options)', 'map(markupsafe.escape,sys.stdin)'):
            with self.subTest(operation=operation), self.assertRaisesRegex(
                    taint_py.AnalysisLimit, 'native map'):
                self.scan('import sys\neval(next(' + operation + '))\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'native (map|zip).*mutation'):
            self.scan('items=["safe"]\nvalues=map(str,items)\nitems[0]=input()\n'
                      'eval(next(values))\n')

    def test_native_mapping_witnesses_match_deferred_order(self):
        source = '''
import builtins, json, sys
events=[]
def remember(value):
    events.append(value)
    return value.strip()
items=map(remember,sys.stdin)
assert events == []
first=next(items)
assert events == ["first\\n"]
rest=list(items)
assert events == ["first\\n","second\\n"]
assert first == "first" and rest == ["second"]
assert list(map(lambda left,right:right,[0],["safe","unused"])) == ["safe"]
assert list(map(lambda value: value.upper(),[])) == []
print(json.dumps({"first":first,"rest":rest,"events":events}))
'''
        result = subprocess.run([sys.executable, '-c', source], input='first\nsecond\n',
                                text=True, capture_output=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout),
                         {'first': 'first', 'rest': ['second'], 'events': ['first\n', 'second\n']})


class PairwiseIteratorTests(SourceTest):
    def test_stdin_pair_slots_reach_each_sink_domain(self):
        for stream in ('sys.stdin', 'sys.__stdin__', 'sys.stdin.buffer', 'sys.stdin.buffer.raw'):
            for index in (0, 1):
                for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                                   ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                                   ('requests.get(value)', 'ssrf')):
                    with self.subTest(stream=stream, index=index, rule=rule):
                        findings = self.assert_rules('import itertools,sys,os,requests\n'
                            f'value=next(itertools.pairwise({stream}))[{index}]\n{sink}\n', rule)
                        self.assertEqual([(row['line'], row['col']) for row in findings], [(3, 1)])

    def test_shared_child_advancement_preserves_the_retained_previous_value(self):
        findings = self.assert_rules('''
            import itertools
            child=itertools.chain(('fixed',input(),'skipped','tail'))
            rows=itertools.pairwise(child)
            alias=rows
            first=next(rows)
            next(child)
            second=next(alias)
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
        ''', 'sql', 'sql')
        self.assertEqual([row['line'] for row in findings], [9, 10])

    def test_conditional_progress_keeps_both_possible_source_slots(self):
        self.assert_rules('import itertools\nrows=itertools.pairwise(("fixed",input(),"tail"))\n'
                          'if flag:\n next(rows)\npair=next(rows,("fixed","fixed"))\n'
                          'cursor.execute(pair[0])\ncursor.execute(pair[1])\n', 'sql', 'sql')

    def test_empty_singleton_fixed_and_unused_inputs_are_clean(self):
        for values in ('()', '(input(),)', '("fixed","tail")', '"abc"', 'b"abc"'):
            with self.subTest(values=values):
                self.assert_rules(f'import itertools\nrows=itertools.pairwise({values})\n'
                                  'pair=next(rows,("fixed","fixed"))\n'
                                  'cursor.execute(pair[0])\ncursor.execute(pair[1])\n')
        self.assert_rules('import itertools,sys\nrows=itertools.pairwise(sys.stdin)\n'
                          'cursor.execute("fixed")\n')

    def test_materialization_comprehensions_and_selected_helpers_keep_positions(self):
        for consumer in ('list(rows)', 'tuple(rows)', '[pair for pair in rows]'):
            with self.subTest(consumer=consumer):
                self.assert_rules('import itertools\nrows=itertools.pairwise(("fixed",input(),"tail"))\n'
                    f'pairs={consumer}\n'
                    'cursor.execute(pairs[0][0])\ncursor.execute(pairs[0][1])\n'
                    'cursor.execute(pairs[1][0])\ncursor.execute(pairs[1][1])\n', 'sql', 'sql')
        self.assert_rules('import itertools,sys\ndef pairs(values):\n return itertools.pairwise(values)\n'
                          'cursor.execute(next(pairs(sys.stdin))[1])\n', 'sql')
        self.assert_rules('import itertools,sys\ndef pairs(values):\n return itertools.pairwise(values)\n'
                          'rows=pairs(("fixed",input(),"tail"))\nnext(rows)\n'
                          'cursor.execute(next(rows)[0])\n', 'sql')

    def test_callback_exception_permanently_stops_without_replaying_side_effects(self):
        for exception, raised in (('StopIteration', 'StopIteration'), ('ValueError', 'ValueError()')):
            with self.subTest(exception=exception):
                findings = self.assert_rules('import itertools\nvalue="fixed"\ndef stop(row):\n'
                    f' global value\n value=row\n raise {raised}\n'
                    'rows=itertools.pairwise(map(stop,(input(),"tail")))\n'
                    f'try:\n next(rows)\nexcept {exception}:\n pass\n'
                    'first=value\nvalue="fixed"\nnext(rows,("fixed","fixed"))\n'
                    'cursor.execute(first)\ncursor.execute(value)\n', 'sql')
                self.assertEqual([row['line'] for row in findings], [15])

    def test_captured_constructor_next_and_sanitizers_keep_identity(self):
        self.assert_rules('import sys\nfrom itertools import pairwise as pairs\n'
                          'saved=pairs\npairs=None\nrows=saved(sys.stdin)\n'
                          'read=rows.__next__\nrows=None\ncursor.execute(read()[0])\n', 'sql')
        self.assert_rules('import itertools,html\n'
                          'pair=next(itertools.pairwise((html.escape(input()),"fixed")))\n'
                          'HttpResponse(pair[0])\ncursor.execute(pair[0])\n', 'sql')
        self.assert_rules('import itertools,shlex,os\n'
                          'pair=next(itertools.pairwise(("fixed",shlex.quote(input()))))\n'
                          'os.system("echo "+pair[1])\ncursor.execute(pair[1])\n', 'sql')

    def test_unresolved_protocols_and_mutation_stay_incomplete(self):
        for body in ('rows=itertools.pairwise(unknown())\nnext(rows)',
                     'items=["fixed","tail"]\nrows=itertools.pairwise(items)\nitems[0]=input()\nnext(rows)',
                     'itertools.pairwise=other\nnext(itertools.pairwise(sys.stdin))',
                     'rows=itertools.pairwise(sys.stdin)\nopaque(rows)\nnext(rows)',
                     'rows=itertools.pairwise(iterable=sys.stdin)\nnext(rows)'):
            with self.subTest(body=body), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + body + '\n')

    def test_input_proof_does_not_cross_escaped_native_namespaces(self):
        cases = (
            ('import builtins\nconfigure(builtins)\n', 'input'),
            ('import builtins as b\nalias=b\nconfigure(alias)\n', 'input'),
            ('source=input\nconfigure(source)\n', 'source'),
            ('from builtins import input as source\nconfigure(source)\n', 'source'),
            ('configure(sys)\n', 'input'),
            ('stream=sys.stdin\nconfigure(stream)\n', 'input'),
        )
        for setup, source in cases:
            with self.subTest(setup=setup), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + setup
                    + 'def make(values):\n return itertools.pairwise(values)\n'
                    + f'rows=make(("fixed",{source}(),"tail"))\nnext(rows)\n'
                    + 'cursor.execute(next(rows)[0])\n')

    def test_sanitizer_result_type_requires_unescaped_native_identity(self):
        for module, member in (('html', 'escape'), ('shlex', 'quote')):
            for setup in (f'configure({module})\n',
                          f'saved={module}.{member}\nconfigure(saved)\n',
                          f'configure({module}.{member}.__globals__)\n'):
                with self.subTest(module=module, setup=setup), self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(f'import itertools,{module}\n' + setup
                        + f'value={module}.{member}(input())\n'
                        + 'rows=itertools.pairwise((value,"fixed"))\n'
                        + 'cursor.execute(next(rows)[0])\n')

    def test_native_pairwise_witness_observes_overlap_laziness_and_errors(self):
        source = '''
import itertools,json
seen=[]
def remember(value):
    seen.append(value)
    return value
child=map(remember,('fixed','source','skip','tail'))
pairs=itertools.pairwise(child)
assert seen == []
first=next(pairs)
skipped=next(child)
second=next(pairs)
assert next(pairs,None) is None
def stop(value):
    seen.append(value)
    raise ValueError
failed=itertools.pairwise(map(stop,('error','never')))
try:
    next(failed)
except ValueError:
    pass
assert next(failed,None) is None
print(json.dumps([first,skipped,second,seen]))
'''
        result = subprocess.run([sys.executable, '-c', source], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout),
                         [['fixed', 'source'], 'skip', ['source', 'tail'],
                          ['fixed', 'source', 'skip', 'tail', 'error']])


class BatchedIteratorTests(SourceTest):
    def test_stdin_batch_slots_reach_each_sink_domain(self):
        for stream in ('sys.stdin', 'sys.__stdin__', 'sys.stdin.buffer', 'sys.stdin.buffer.raw'):
            for index in (0, 1):
                for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                                   ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                                   ('requests.get(value)', 'ssrf')):
                    with self.subTest(stream=stream, index=index, rule=rule):
                        findings = self.assert_rules('import itertools,sys,os,requests\n'
                            f'value=next(itertools.batched({stream},2))[{index}]\n{sink}\n', rule)
                        self.assertEqual([(row['line'], row['col']) for row in findings], [(3, 1)])

    def test_positions_short_batches_and_shared_child_aliases(self):
        findings = self.assert_rules('''
            import itertools
            child=itertools.chain(('fixed',input(),'skipped','tail','end',input()))
            rows=itertools.batched(child,2)
            alias=rows
            first=next(alias)
            next(child)
            second=next(rows)
            last=next(alias)
            empty=next(rows,('fixed',))
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
            cursor.execute(last[0])
            cursor.execute(empty[0])
        ''', 'sql', 'sql')
        self.assertEqual([row['line'] for row in findings], [11, 14])

    def test_empty_fixed_unused_and_bound_parameter_controls(self):
        for values in ('()', '("fixed","tail")', '"abc"', 'b"abc"'):
            with self.subTest(values=values):
                self.assert_rules(f'import itertools\nrows=itertools.batched({values},2)\n'
                                  'batch=next(rows,("fixed",))\ncursor.execute(batch[0])\n')
        self.assert_rules('import itertools,sys\nrows=itertools.batched(sys.stdin,2)\n'
                          'cursor.execute("fixed")\n')
        self.assert_rules('import itertools,sys\n'
                          'cursor.execute("SELECT ?",(next(itertools.batched(sys.stdin,2))[0],))\n')

    def test_size_and_strictness_preserve_native_errors(self):
        for size, exception in (('0', 'ValueError'), ('-1', 'ValueError'), ('False', 'ValueError'),
                                ('1.5', 'TypeError'), ('None', 'TypeError'), ('"2"', 'TypeError'),
                                ('100000000000000000000000000000', 'OverflowError')):
            with self.subTest(size=size):
                self.assert_rules('import itertools\ntry:\n'
                    f' rows=itertools.batched((input(),),{size})\n cursor.execute(input())\n'
                    f'except {exception}:\n pass\n')
        self.assert_rules('import itertools\nrows=itertools.batched((input(),),True)\n'
                          'cursor.execute(next(rows)[0])\n', 'sql')

    def test_keyword_arguments_and_captured_native_identities(self):
        for call in ('itertools.batched(iterable=sys.stdin,n=2)',
                     'itertools.batched(sys.stdin,n=2)',
                     'itertools.batched(sys.stdin,2,strict=False)',
                     'itertools.batched(sys.stdin,2,strict="yes")'):
            with self.subTest(call=call):
                self.assert_rules('import itertools,sys\ncursor.execute(next(' + call + ')[0])\n', 'sql')
        self.assert_rules('import sys\nfrom itertools import batched as groups\n'
            'saved=groups\ngroups=None\nrows=saved(sys.stdin,2)\n'
            'read=rows.__next__\nrows=None\ncursor.execute(read()[0])\n', 'sql')

    def test_selected_helpers_keep_sizes_input_identity_and_progress(self):
        for body in (
            'def groups(values):\n return itertools.batched(values,2)\n'
            'cursor.execute(next(groups(sys.stdin))[1])\n',
            'def groups(values,size,strict=False):\n return itertools.batched(values,size,strict=strict)\n'
            'rows=groups(("fixed","tail",input()),2)\nnext(rows)\ncursor.execute(next(rows)[0])\n',
            'def constructor():\n return itertools.batched\n'
            'cursor.execute(next(constructor()(sys.stdin,2))[0])\n',
        ):
            with self.subTest(body=body):
                self.assert_rules('import itertools,sys\n' + body, 'sql')

    def test_shared_factory_keeps_batch_sizes_and_strict_modes_distinct(self):
        prefix = ('import itertools\ndef groups(size,strict):\n'
                  ' return itertools.batched(("fixed",input(),"tail"),size,strict=strict)\n')
        constructors = ('one=groups(1,False)\n', 'two=groups(2,False)\n',
                        'three=groups(3,True)\n', 'strict=groups(2,True)\n')
        body = ('first=next(one)\nsecond=next(one)\npair=next(two)\nshort=next(two)\n'
                'triple=next(three)\nnext(strict)\ntry:\n next(strict)\n'
                ' cursor.execute(input())\nexcept ValueError:\n pass\n'
                'cursor.execute(first[0])\ncursor.execute(second[0])\n'
                'cursor.execute(pair[0])\ncursor.execute(pair[1])\n'
                'cursor.execute(short[0])\ncursor.execute(triple[0])\n'
                'cursor.execute(triple[1])\ncursor.execute(triple[2])\n'
                'cursor.execute(next(strict,("fixed",))[0])\n')
        for setup in (constructors, tuple(reversed(constructors))):
            with self.subTest(setup=setup):
                self.assert_rules(prefix + ''.join(setup) + body, 'sql', 'sql', 'sql')

    def test_shadowed_global_iterator_still_requires_proof_when_explicitly_read(self):
        for helper, call in (
            ('def read(strict):\n return next(globals()["strict"])[0]\n', 'read(False)'),
            ('def consume():\n return next(strict)[0]\n'
             'def read(strict):\n return consume()\n', 'read(False)'),
            ('def read():\n global strict\n return next(strict)[0]\n', 'read()'),
        ):
            with self.subTest(helper=helper), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools\nstrict=itertools.batched((input(),),1)\n'
                          + helper + f'cursor.execute({call})\n')

    def test_factory_input_proof_keeps_escaped_sources_and_owned_prompts_incomplete(self):
        for setup, source in (
            ('import builtins\nconfigure(builtins)\n', 'input()'),
            ('source=input\nconfigure(source)\n', 'source()'),
            ('import sys\nconfigure(sys)\n', 'input()'),
            ('def input():\n return opaque()\n', 'input()'),
            ('', 'input(opaque())'),
        ):
            with self.subTest(setup=setup, source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools\n' + setup
                    + f'def groups(size):\n return itertools.batched(("fixed",{source}),size)\n'
                    + 'cursor.execute(next(groups(2))[1])\n')

    def test_strict_short_batch_raises_without_yielding_its_payload(self):
        findings = self.assert_rules('''
            import itertools
            rows=itertools.batched(('fixed',input(),'tail'),2,strict=True)
            first=next(rows)
            try:
                next(rows)
                cursor.execute(input())
            except ValueError:
                pass
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(next(rows,('fixed',))[0])
        ''', 'sql')
        self.assertEqual([row['line'] for row in findings], [10])
        self.assert_rules('import itertools\ntry:\n'
            ' rows=itertools.batched((input(),),2,strict=True)\n next(rows)\n'
            ' cursor.execute(input())\nexcept ValueError:\n pass\n')

    def test_callbacks_are_lazy_and_short_batches_keep_consumed_effects(self):
        findings = self.assert_rules('''
            import itertools
            value='fixed'
            def remember(row):
                global value
                value=row
                return row
            rows=itertools.batched(map(remember,('fixed',input(),'tail')),2)
            before=value
            first=next(rows)
            middle=value
            second=next(rows)
            after=value
            cursor.execute(before)
            cursor.execute(middle)
            cursor.execute(after)
        ''', 'sql')
        self.assertEqual([row['line'] for row in findings], [14])

    def test_short_stop_iteration_retries_child_but_empty_and_other_errors_stop(self):
        prefix = ('import itertools\nvalue="fixed"\ndef read(row):\n'
                  ' global value\n value=row\n if row=="stop":\n  raise StopIteration\n return row\n')
        self.assert_rules(prefix + 'rows=itertools.batched(map(read,(input(),"stop",input())),2)\n'
                          'first=next(rows)\nsecond=next(rows)\n'
                          'cursor.execute(first[0])\ncursor.execute(second[0])\n', 'sql', 'sql')
        self.assert_rules(prefix + 'rows=itertools.batched(map(read,("stop",input())),2)\n'
                          'next(rows,("fixed",))\ncursor.execute(next(rows,("fixed",))[0])\n')
        for exception, raised in (('ValueError', 'ValueError()'), ('StopIteration', 'StopIteration')):
            with self.subTest(exception=exception):
                self.assert_rules('import itertools\nvalue="fixed"\ndef stop(row):\n'
                    f' global value\n value=row\n raise {raised}\n'
                    'rows=itertools.batched(map(stop,(input(),"tail")),2)\n'
                    f'try:\n next(rows)\nexcept {exception}:\n pass\n'
                    'first=value\nvalue="fixed"\nnext(rows,("fixed",))\n'
                    'cursor.execute(first)\ncursor.execute(value)\n', 'sql')

    def test_repeated_short_callback_batches_do_not_exhaust_the_row_bound(self):
        for consumer in ('list(rows)', 'tuple(rows)', '[batch for batch in rows]'):
            with self.subTest(consumer=consumer):
                self.assert_rules('import itertools\ndef read(row):\n'
                    ' if row=="stop":\n  raise StopIteration\n return row\n'
                    'rows=itertools.batched(map(read,(input(),"stop",input(),"stop",input())),3)\n'
                    f'batches={consumer}\ncursor.execute(batches[0][0])\n'
                    'cursor.execute(batches[1][0])\ncursor.execute(batches[2][0])\n', 'sql', 'sql', 'sql')

    def test_materialization_comprehensions_and_loop_unpacking_keep_values(self):
        for consumer in ('list(rows)', 'tuple(rows)', '[batch for batch in rows]'):
            with self.subTest(consumer=consumer):
                self.assert_rules('import itertools\nrows=itertools.batched(("fixed",input(),"tail"),2)\n'
                    f'batches={consumer}\ncursor.execute(batches[0][0])\n'
                    'cursor.execute(batches[0][1])\ncursor.execute(batches[1][0])\n', 'sql')
        for strict in ('', ',strict=True'):
            with self.subTest(strict=strict):
                self.assert_rules('import itertools,sys\n'
                    f'for left,right in itertools.batched(sys.stdin,2{strict}):\n'
                    ' cursor.execute(left)\n cursor.execute(right)\n', 'sql', 'sql')

    def test_short_batch_unpacking_keeps_value_error_and_completed_outer_stores(self):
        for values in ('(input(),)', '(input(),"fixed","tail")'):
            with self.subTest(values=values):
                self.assert_rules('import itertools\nleft="fixed"\ntry:\n'
                    f' left,right=next(itertools.batched({values},3))\n'
                    ' cursor.execute(input())\nexcept ValueError:\n cursor.execute(left)\n')
        self.assert_rules('import itertools\nleft=right="fixed"\ntry:\n'
            ' (left,),(middle,right)=next(itertools.batched(itertools.batched((input(),"fixed"),1),2))\n'
            ' cursor.execute(input())\nexcept ValueError:\n'
            ' cursor.execute(left)\n cursor.execute(right)\n', 'sql')
        self.assert_rules('import itertools,sys\ntry:\n'
            ' for left,right in itertools.batched(sys.stdin,2):\n'
            '  cursor.execute(left)\n  cursor.execute(right)\n'
            'except ValueError:\n cursor.execute(input())\n', 'sql', 'sql', 'sql')

    def test_sanitizers_keep_distinct_sink_domains(self):
        self.assert_rules('import itertools,html\n'
            'batch=next(itertools.batched((html.escape(input()),"fixed"),2))\n'
            'HttpResponse(batch[0])\ncursor.execute(batch[0])\n', 'sql')
        self.assert_rules('import itertools,shlex,os\n'
            'batch=next(itertools.batched(("fixed",shlex.quote(input())),2))\n'
            'os.system("echo "+batch[1])\ncursor.execute(batch[1])\n', 'sql')

    def test_shadowed_and_relative_constructors_do_not_acquire_native_identity(self):
        for imported in ('from application.itertools import batched', 'from .itertools import batched'):
            with self.subTest(imported=imported):
                self.assert_rules(imported + '\nimport sys\ncursor.execute(next(batched(sys.stdin,2))[0])\n')
        self.assert_rules('import sys\nfrom itertools import batched\n'
            'def batched(stream,size):\n return (("fixed",),)\n'
            'cursor.execute(batched(sys.stdin,2)[0][0])\n')

    def test_unknown_protocols_mutation_and_escape_remain_explicit(self):
        for body in (
            'rows=itertools.batched(unknown(),2)\nnext(rows)',
            'rows=itertools.batched(sys.stdin,unknown())\nnext(rows)',
            'rows=itertools.batched(sys.stdin,2,strict=unknown())\nnext(rows)',
            'rows=itertools.batched((input(),("fixed",)),2)\nnext(rows)',
            'items=["fixed","tail"]\nrows=itertools.batched(items,2)\nitems[0]=input()\nnext(rows)',
            'itertools.batched=other\nnext(itertools.batched(sys.stdin,2))',
            'rows=itertools.batched(sys.stdin,2)\nopaque(rows)\nnext(rows)',
            'rows=itertools.batched(sys.stdin,1000000)\nnext(rows)',
            'def groups(values,owned=unknown()):\n return itertools.batched(values,2)\n'
            'rows=groups(sys.stdin)\nnext(rows)',
        ):
            with self.subTest(body=body), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + body + '\n')
        engine = taint_py._Analysis(ast.parse('import itertools\ncursor.execute(input())\n'
                                            'rows=itertools.batched(unknown(),2)\n'))
        with self.assertRaises(taint_py.AnalysisLimit) as caught:
            engine.analyze()
        self.assertEqual([(key[0], key[1], key[2]) for key in caught.exception.effects], [('sql', 2, 1)])

    def test_native_batched_witness_keeps_laziness_short_retry_and_error_eof(self):
        source = '''
import io,itertools,json
seen=[]
order=[]
class Input:
    def __iter__(self):
        order.append('iter')
        return iter(())
class Size:
    def __index__(self):
        order.append('index')
        return 0
class Strict:
    def __bool__(self):
        order.append('bool')
        return False
try:
    itertools.batched(Input(),Size(),strict=Strict())
except ValueError:
    pass
else:
    raise AssertionError('zero batch size must raise')
assert order == ['index','bool']
def remember(value):
    seen.append(value)
    return value
child=map(remember,('fixed','source','skip','tail','end'))
rows=itertools.batched(child,2)
assert seen == []
first=next(rows)
skipped=next(child)
second=next(rows)
assert next(rows,None) is None
stream=io.StringIO('source\\n')
short=itertools.batched(stream,2)
partial=next(short)
stream.seek(0)
resumed=next(short)
assert next(short,None) is None
stream.seek(0)
assert next(short,None) is None
strict=itertools.batched(('short',),2,strict=True)
try:
    next(strict)
except ValueError:
    pass
else:
    raise AssertionError('strict short batch must raise')
assert next(strict,None) is None
left=right='fixed'
try:
    left,right=next(itertools.batched(('source',),2))
except ValueError:
    pass
assert (left,right) == ('fixed','fixed')
try:
    (left,),(middle,right)=next(itertools.batched(itertools.batched(('source','fixed'),1),2))
except ValueError:
    pass
assert (left,right) == ('source','fixed')
def stop(value):
    seen.append(value)
    raise ValueError
failed=itertools.batched(map(stop,('error','never')),2)
try:
    next(failed)
except ValueError:
    pass
assert next(failed,None) is None
print(json.dumps([first,skipped,second,partial,resumed,seen]))
'''
        result = subprocess.run([sys.executable, '-c', source], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout),
                         [['fixed', 'source'], 'skip', ['tail', 'end'], ['source\n'], ['source\n'],
                          ['fixed', 'source', 'skip', 'tail', 'end', 'error']])


class ZipLongestIteratorTests(SourceTest):
    def test_stdin_columns_reach_each_sink_domain(self):
        for stream in ('sys.stdin', 'sys.__stdin__', 'sys.stdin.buffer', 'sys.stdin.buffer.raw'):
            for index, inputs in ((0, f'{stream},("fixed",)'), (1, f'("fixed",),{stream}')):
                for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                                   ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                                   ('requests.get(value)', 'ssrf')):
                    with self.subTest(stream=stream, index=index, rule=rule):
                        findings = self.assert_rules('import itertools,sys,os,requests\n'
                            f'value=next(itertools.zip_longest({inputs}))[{index}]\n{sink}\n', rule)
                        self.assertEqual([(row['line'], row['col']) for row in findings], [(3, 1)])

    def test_longer_input_preserves_columns_instead_of_tainting_the_row(self):
        findings = self.assert_rules('''
            import itertools
            rows=itertools.zip_longest(('fixed',),('fixed',input()),fillvalue='fixed')
            first=next(rows)
            second=next(rows)
            empty=next(rows,('fixed','fixed'))
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
            cursor.execute(empty[0])
            cursor.execute(empty[1])
        ''', 'sql')
        self.assertEqual([row['line'] for row in findings], [9])

    def test_fill_value_taints_only_exhausted_columns(self):
        for index, inputs in ((0, '(),("fixed",)'), (1, '("fixed",),()')):
            with self.subTest(index=index):
                findings = self.assert_rules('import itertools\n'
                    f'row=next(itertools.zip_longest({inputs},fillvalue=input()))\n'
                    'cursor.execute(row[0])\ncursor.execute(row[1])\n', 'sql')
                self.assertEqual([row['line'] for row in findings], [3 + index])
        self.assert_rules('import itertools\nfill=input()\n'
            'rows=itertools.zip_longest((),("fixed",),fillvalue=fill)\nfill="fixed"\n'
            'cursor.execute(next(rows)[0])\n', 'sql')

    def test_unused_fill_and_iterator_metadata_are_clean(self):
        self.assert_rules('import itertools\n'
            'row=next(itertools.zip_longest(("SELECT 1",),("SELECT 2",),fillvalue=input()))\n'
            'cursor.execute(row[0])\ncursor.execute(row[1])\ncursor.execute(len(row))\n')
        self.assert_rules('import itertools,sys\n'
            'rows=itertools.zip_longest(sys.stdin,(),fillvalue=input())\ncursor.execute("SELECT 1")\n')
        self.assert_rules('import itertools,sys\n'
            'cursor.execute("SELECT ?",(next(itertools.zip_longest(sys.stdin))[0],))\n')
        # The later stream consumer cannot retroactively revoke the exact
        # string captured by the earlier constructor's eager input() fill.
        self.assert_rules('import itertools,sys\n'
            'row=next(itertools.zip_longest(("SELECT 1",),("SELECT 2",),fillvalue=input()))\n'
            'cursor.execute(row[0])\ncursor.execute(row[1])\n'
            'cursor.execute("SELECT ?",(next(itertools.zip_longest(sys.stdin))[0],))\n')

    def test_eager_input_fill_borrows_only_this_constructors_native_streams(self):
        self.assert_rules('import itertools,sys\nstream=sys.stdin\n'
            'row=next(itertools.zip_longest((),stream,fillvalue=input()))\n'
            'cursor.execute(row[0])\ncursor.execute(row[1])\n', 'sql', 'sql')
        for exposure in ('opaque(sys.stdin)', 'stream=sys.stdin\nopaque(stream)', 'opaque(sys)'):
            with self.subTest(exposure=exposure), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + exposure + '\n'
                    'rows=itertools.zip_longest(sys.stdin,(),fillvalue=input())\n')
        constructor = 'itertools.zip_longest(("fixed",),("fixed",),fillvalue=input())'
        for definition, consumer in (
                ('def make():\n return ' + constructor + '\n', 'next(make())\n'),
                ('make=lambda: ' + constructor + '\n', 'next(make())\n'),
                ('rows=(' + constructor + ' for _ in ("once",))\n', 'next(rows)\n')):
            with self.subTest(definition=definition), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + definition + 'opaque(sys.stdin)\n' + consumer)
        for source in (
                'def expose():\n opaque(sys.stdin)\nexpose()\nrow=' + constructor + '\n',
                'for _ in ("once",):\n row=' + constructor + '\nopaque(sys.stdin)\n',
                'row=' + constructor + '\nopaque(sys)\n'):
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + source)

    def test_zero_empty_and_all_empty_inputs_never_yield_a_fill_only_row(self):
        for call in ('itertools.zip_longest()', 'itertools.zip_longest(fillvalue=input())',
                     'itertools.zip_longest((),fillvalue=input())',
                     'itertools.zip_longest((),(),fillvalue=input())'):
            with self.subTest(call=call):
                self.assert_rules('import itertools\nrows=' + call + '\n'
                    'first=next(rows,("fixed","fixed"))\nsecond=next(rows,("fixed","fixed"))\n'
                    'cursor.execute(first[0])\ncursor.execute(first[1])\n'
                    'cursor.execute(second[0])\ncursor.execute(second[1])\n')
        self.assert_rules('import itertools\nrows=itertools.zip_longest((input(),))\n'
            'first=next(rows)\nempty=next(rows,("fixed",))\n'
            'cursor.execute(first[0])\ncursor.execute(empty[0])\n', 'sql')

    def test_default_fill_keeps_none_identity(self):
        findings = self.assert_rules('import itertools\n'
            'row=next(itertools.zip_longest((),(input(),)))\n'
            'if row[0] is None:\n cursor.execute(row[1])\nelse:\n cursor.execute(input())\n', 'sql')
        self.assertEqual([row['line'] for row in findings], [4])

    def test_none_fill_identity_is_symmetric_and_does_not_guess_string_identity(self):
        for condition in ('row[0] is not None', 'None is not row[0]'):
            with self.subTest(condition=condition):
                self.assert_rules('import itertools\n'
                    'row=next(itertools.zip_longest((),("fixed",)))\n'
                    f'if {condition}:\n cursor.execute(input())\n')
        self.assert_rules('import itertools\n'
            'row=next(itertools.zip_longest((input(),),("fixed",)))\n'
            'if row[0] is None:\n cursor.execute(input())\n')
        # Neither string content nor an allocator's interning behavior is an
        # identity proof, even when both operands are exact primitive strings.
        self.assert_rules('import itertools\n'
            'row=next(itertools.zip_longest((input(),),("fixed",)))\n'
            'if row[0] is row[1]:\n cursor.execute(row[0])\n', 'sql')

    def test_saved_constructor_and_bound_next_keep_captured_identity(self):
        self.assert_rules('import sys\nfrom itertools import zip_longest as longest\n'
            'saved=longest\nlongest=None\nrows=saved(sys.stdin,("fixed",))\n'
            'read=rows.__next__\nrows=None\ncursor.execute(read()[0])\n', 'sql')
        self.assert_rules('import itertools,sys\nconstructor=itertools.zip_longest\n'
            'itertools=None\ncursor.execute(next(constructor(sys.stdin))[0])\n', 'sql')

    def test_selected_helpers_preserve_input_fill_and_constructor(self):
        for body in (
            'def longest(values,fill="fixed"):\n return itertools.zip_longest(values,("fixed",),fillvalue=fill)\n'
            'cursor.execute(next(longest(sys.stdin))[0])\n',
            'def longest(values,fill):\n return itertools.zip_longest(values,("fixed",),fillvalue=fill)\n'
            'cursor.execute(next(longest((),input()))[0])\n',
            'def constructor():\n return itertools.zip_longest\n'
            'cursor.execute(next(constructor()(sys.stdin))[0])\n',
        ):
            with self.subTest(body=body):
                self.assert_rules('import itertools,sys\n' + body, 'sql')

    def test_shared_factory_keeps_distinct_fill_contexts(self):
        prefix = ('import itertools\ndef longest(fill="fixed"):\n'
                  ' return itertools.zip_longest((),("fixed",),fillvalue=fill)\n')
        constructors = ('safe=longest()\n', 'tainted=longest(input())\n')
        for setup in (constructors, tuple(reversed(constructors))):
            with self.subTest(setup=setup):
                findings = self.assert_rules(prefix + ''.join(setup)
                    + 'clean=next(safe)\nsource=next(tainted)\n'
                    'cursor.execute(clean[0])\ncursor.execute(clean[1])\n'
                    'cursor.execute(source[0])\ncursor.execute(source[1])\n', 'sql')
                self.assertEqual([row['line'] for row in findings], [10])

    def test_same_child_in_two_columns_shares_caller_advancement(self):
        findings = self.assert_rules('''
            import itertools
            child=itertools.chain(('fixed',input(),'skip','tail',input()))
            rows=itertools.zip_longest(child,child,fillvalue='fixed')
            alias=rows
            first=next(alias)
            next(child)
            second=next(rows)
            empty=next(alias,('fixed','fixed'))
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
            cursor.execute(empty[0])
            cursor.execute(empty[1])
        ''', 'sql', 'sql')
        self.assertEqual([row['line'] for row in findings], [10, 12])

    def test_stop_iteration_retires_a_position_without_retiring_its_child_alias(self):
        findings = self.assert_rules('''
            import itertools
            def read(value):
                if value=='stop':
                    raise StopIteration
                return value
            child=map(read,('stop',input(),'tail'))
            rows=itertools.zip_longest(child,child,fillvalue='fixed')
            first=next(rows,('fixed','fixed'))
            second=next(rows,('fixed','fixed'))
            empty=next(rows,('fixed','fixed'))
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(second[0])
            cursor.execute(second[1])
            cursor.execute(empty[0])
            cursor.execute(empty[1])
        ''', 'sql')
        self.assertEqual([row['line'] for row in findings], [12])

    def test_retired_column_stays_fill_after_caller_resumes_child(self):
        findings = self.assert_rules('''
            import itertools
            def read(value):
                if value=='stop':
                    raise StopIteration
                return value
            child=map(read,('stop',input(),'tail'))
            rows=itertools.zip_longest(child,('fixed','fixed'),fillvalue='fixed')
            first=next(rows)
            resumed=next(child,'fixed')
            second=next(rows)
            cursor.execute(first[0])
            cursor.execute(first[1])
            cursor.execute(resumed)
            cursor.execute(second[0])
            cursor.execute(second[1])
        ''', 'sql')
        self.assertEqual([row['line'] for row in findings], [13])

    def test_later_exception_preserves_earlier_pulls_and_permanently_stops_outer(self):
        findings = self.assert_rules('''
            import itertools
            def fail(value):
                raise ValueError
            left=itertools.chain(('consumed',input()))
            right=map(fail,('error','never'))
            rows=itertools.zip_longest(left,right,fillvalue='fixed')
            try:
                next(rows)
                cursor.execute(input())
            except ValueError:
                pass
            empty=next(rows,('fixed','fixed'))
            remaining=next(left)
            cursor.execute(empty[0])
            cursor.execute(empty[1])
            cursor.execute(remaining)
        ''', 'sql')
        self.assertEqual([row['line'] for row in findings], [16])

    def test_callback_sink_before_failure_is_retained_once(self):
        source = textwrap.dedent('''
            import itertools
            def fail(value):
                cursor.execute(value)
                raise ValueError
            rows=itertools.zip_longest(('fixed',),map(fail,(input(),)),fillvalue='fixed')
            try:
                next(rows)
            except ValueError:
                pass
            empty=next(rows,('fixed','fixed'))
            cursor.execute(empty[0])
            cursor.execute(empty[1])
        ''').lstrip('\n')
        engine = taint_py._Analysis(ast.parse(source))
        # The archived candidate expected a complete callback here. Its
        # unknown execute() result can run cleanup when discarded, so only
        # the reached sink prefix is proved; neither the raise nor the
        # adapter's subsequent exhaustion may be applied.
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'native map callback frame lifetime') as caught:
            engine.analyze()
        self.assertEqual([(key[0], key[1], key[2]) for key in caught.exception.effects], [('sql', 3, 5)])

    def test_direct_child_exception_proof_does_not_leak_to_other_adapters(self):
        prefix = 'import itertools\ndef fail(value):\n raise ValueError\n'
        for child in (
                'itertools.compress(map(fail,[input()]),[True])',
                'itertools.starmap(str,map(fail,["fixed"]))'):
            with self.subTest(child=child), self.assertRaisesRegex(taint_py.AnalysisLimit, 'callback frame'):
                self.scan(prefix + 'rows=itertools.zip_longest(' + child + ',("fixed",))\n'
                    'try:\n next(rows)\nexcept ValueError:\n pass\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'callback frame'):
            self.scan(prefix
                + 'rows=itertools.zip_longest(map(fail,["fixed"]),("fixed",))\n'
                'try:\n next(rows)\nexcept ValueError:\n pass\n'
                'other=itertools.compress(map(fail,[input()]),[True])\n'
                'try:\n next(other)\nexcept ValueError:\n pass\n')

    def test_callback_lifetime_boundary_does_not_apply_later_sinks_or_continuations(self):
        for first, expected in (('cursor.execute(value)', [('sql', 3, 2)]), ('opaque(value)', [])):
            with self.subTest(first=first):
                source = ('import itertools\n'
                    'def fail(value):\n ' + first + '\n cursor.execute(input())\n return "fixed"\n'
                    'rows=itertools.zip_longest(map(fail,(input(),)),("fixed",))\n'
                    'next(rows)\ncursor.execute(input())\n')
                engine = taint_py._Analysis(ast.parse(source))
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'native map callback frame lifetime') as caught:
                    engine.analyze()
                self.assertEqual([(key[0], key[1], key[2]) for key in caught.exception.effects], expected)

    def test_native_callback_return_cleanup_runs_before_following_statements(self):
        source = '''
import itertools,json
def witness(owned):
    events=[]
    class Returned:
        def __del__(self):
            events.append(('release','owned result'))
    class Cursor:
        def execute(self,value):
            events.append(('sink',value))
            return Returned() if owned else None
    cursor=Cursor()
    def fail(value):
        cursor.execute(value)
        events.append(('before-raise',value))
        raise ValueError
    rows=itertools.zip_longest(('fixed',),map(fail,('source',)),fillvalue='fixed')
    try:
        next(rows)
    except ValueError:
        events.append(('caught','ValueError'))
    return events
print(json.dumps([witness(False),witness(True)]))
'''
        result = subprocess.run([sys.executable, '-B', '-c', source],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout), [
            [['sink', 'source'], ['before-raise', 'source'], ['caught', 'ValueError']],
            [['sink', 'source'], ['release', 'owned result'],
             ['before-raise', 'source'], ['caught', 'ValueError']],
        ])

    def test_empty_callback_prefix_does_not_recover_unreached_standalone_effects(self):
        for prefix, expected in (('', []), ('cursor.execute(input())\n', [('sql', 2, 1)])):
            with self.subTest(prefix=prefix):
                engine = taint_py._Analysis(ast.parse('import itertools\n' + prefix
                    + 'def fail():\n opaque()\n cursor.execute(input())\n'
                    'rows=itertools.zip_longest(itertools.starmap(fail,((),)),("fixed",))\nnext(rows)\n'))
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'native map callback frame lifetime') as caught:
                    engine.analyze()
                self.assertEqual([(key[0], key[1], key[2]) for key in caught.exception.effects], expected)

    def test_callback_effects_are_lazy_and_follow_column_order(self):
        self.assert_rules('import itertools\ndef observe(value):\n cursor.execute(value)\n return value\n'
            'rows=itertools.zip_longest(map(observe,(input(),)),("fixed",))\ncursor.execute("fixed")\n')
        findings = self.assert_rules('''
            import itertools
            value='fixed'
            def remember(row):
                global value
                value=row
                return row
            rows=itertools.zip_longest(map(remember,('fixed',)),map(remember,(input(),)))
            before=value
            next(rows)
            after=value
            cursor.execute(before)
            cursor.execute(after)
        ''', 'sql')
        self.assertEqual([row['line'] for row in findings], [12])

    def test_materialization_and_comprehensions_keep_longer_side_and_fill_slots(self):
        for consumer in ('list(rows)', 'tuple(rows)', '[row for row in rows]'):
            with self.subTest(consumer=consumer):
                findings = self.assert_rules('import itertools\n'
                    'rows=itertools.zip_longest(("fixed",),("fixed",input()),fillvalue="fixed")\n'
                    f'values={consumer}\n'
                    'cursor.execute(values[0][0])\ncursor.execute(values[0][1])\n'
                    'cursor.execute(values[1][0])\ncursor.execute(values[1][1])\n', 'sql')
                self.assertEqual([row['line'] for row in findings], [7])
                self.assert_rules('import itertools\n'
                    'rows=itertools.zip_longest((),("fixed","fixed"),fillvalue=input())\n'
                    f'values={consumer}\n'
                    'cursor.execute(values[0][0])\ncursor.execute(values[0][1])\n'
                    'cursor.execute(values[1][0])\ncursor.execute(values[1][1])\n', 'sql', 'sql')

    def test_loop_unpacking_keeps_fixed_column_clean(self):
        findings = self.assert_rules('import itertools,sys\n'
            'for fixed,value in itertools.zip_longest(("fixed",),sys.stdin,fillvalue="fixed"):\n'
            ' cursor.execute(fixed)\n cursor.execute(value)\n', 'sql')
        self.assertEqual([(row['line'], row['col']) for row in findings], [(4, 2)])

    def test_sanitized_children_and_fill_keep_distinct_sink_domains(self):
        for inputs, fill, slot in (('(html.escape(input()),),("fixed",)', '"fixed"', 0),
                                   ('(),("fixed",)', 'html.escape(input())', 0)):
            with self.subTest(inputs=inputs, fill=fill):
                self.assert_rules('import itertools,html\n'
                    f'row=next(itertools.zip_longest({inputs},fillvalue={fill}))\n'
                    f'HttpResponse(row[{slot}])\ncursor.execute(row[{slot}])\n', 'sql')
        self.assert_rules('import itertools,shlex,os\n'
            'row=next(itertools.zip_longest(("fixed",),(),fillvalue=shlex.quote(input())))\n'
            'os.system("echo "+row[1])\ncursor.execute(row[1])\n', 'sql')

    def test_local_shadows_and_relative_imports_do_not_borrow_native_identity(self):
        for imported in ('from application.itertools import zip_longest',
                         'from .itertools import zip_longest'):
            with self.subTest(imported=imported):
                self.assert_rules(imported + '\nimport sys\n'
                    'cursor.execute(next(zip_longest(sys.stdin))[0])\n')
        self.assert_rules('import sys\nfrom itertools import zip_longest\n'
            'def zip_longest(values):\n return (("fixed",),)\n'
            'cursor.execute(zip_longest(sys.stdin)[0][0])\n')

    def test_unknown_protocols_mutable_fill_mutation_and_escape_stay_explicit(self):
        for body in (
            'rows=itertools.zip_longest(unknown())\nnext(rows)',
            'rows=itertools.zip_longest((),("fixed",),fillvalue=unknown())\nnext(rows)',
            'fill=["fixed"]\nrows=itertools.zip_longest((),("fixed",),fillvalue=fill)\n'
            'fill[0]=input()\nnext(rows)',
            'items=["fixed"]\nrows=itertools.zip_longest(items,("fixed",))\nitems[0]=input()\nnext(rows)',
            'itertools.zip_longest=other\nnext(itertools.zip_longest(sys.stdin))',
            'rows=itertools.zip_longest(sys.stdin)\nopaque(rows)\nnext(rows)',
            'rows=itertools.zip_longest(iterables=sys.stdin)\nnext(rows)',
            'rows=itertools.zip_longest(' + ','.join(['()'] * 17) + ')\nnext(rows)',
            'def longest(values,owned=unknown()):\n return itertools.zip_longest(values)\n'
            'next(longest(sys.stdin))',
        ):
            with self.subTest(body=body), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools,sys\n' + body + '\n')
        engine = taint_py._Analysis(ast.parse('import itertools\ncursor.execute(input())\n'
            'rows=itertools.zip_longest((),("fixed",),fillvalue=unknown())\n'))
        with self.assertRaises(taint_py.AnalysisLimit) as caught:
            engine.analyze()
        self.assertEqual([(key[0], key[1], key[2]) for key in caught.exception.effects], [('sql', 2, 1)])

    def test_joined_retirement_states_preserve_findings_as_incomplete(self):
        engine = taint_py._Analysis(ast.parse(
            'import itertools\ncursor.execute(input())\n'
            'rows=itertools.zip_longest(("fixed",),("fixed",input()),fillvalue="fixed")\n'
            'if flag:\n next(rows)\n next(rows)\nnext(rows,("fixed","fixed"))\n'))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip_longest cursor alternatives') as caught:
            engine.analyze()
        self.assertEqual([(key[0], key[1], key[2]) for key in caught.exception.effects], [('sql', 2, 1)])

    def test_native_retirement_alternatives_do_not_replay_a_later_tainted_item(self):
        source = '''
            import itertools
            def read(value, stop):
                if stop=='stop':
                    raise StopIteration
                return value
            child=map(read,('first',input(),input()),('stop',input(),'keep'))
            rows=itertools.zip_longest(child,child,fillvalue='fixed')
            first=next(rows,('fixed','fixed'))
            second=next(rows,('fixed','fixed'))
            third=next(rows,('fixed','fixed'))
            cursor.execute(first[1])
            cursor.execute(second[1])
            cursor.execute(third[1])
        '''
        findings = self.assert_rules(source, 'sql', 'sql')
        self.assertEqual([row['line'] for row in findings], [11, 12])
        # Execute only this inert native witness with a recording sink. Both
        # branch outcomes use CPython's real map and zip_longest cursors.
        for stop, expected in (('keep', ['A', 'B', 'fixed']), ('stop', ['fixed'] * 3)):
            seen = []
            class Cursor:
                def execute(self, value):
                    seen.append(value)
            values = iter(('A', 'B', stop))
            exec(textwrap.dedent(source), {'cursor': Cursor(), 'input': lambda: next(values)})
            self.assertEqual(seen, expected)

    def test_user_branch_and_external_child_advancement_do_not_erase_correlation(self):
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip_longest.*alternatives'):
            self.scan('import itertools\n'
                'rows=itertools.zip_longest(("first",input()),("first","second"))\n'
                'if flag:\n next(rows)\nnext(rows)\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'saved child cursor changed'):
            self.scan('import itertools\n'
                'def read(value):\n if value=="stop":\n  raise StopIteration\n return value\n'
                'child=map(read,("stop",input(),"tail"))\n'
                'rows=itertools.zip_longest(child,child,fillvalue="fixed")\n'
                'next(rows,("fixed","fixed"))\nnext(child,"fixed")\nnext(rows,("fixed","fixed"))\n')

    def test_native_zip_longest_witnesses_for_retirement_order_laziness_and_aliases(self):
        source = '''
import io,itertools,json,sys
acquisitions=[]
class Input:
    def __init__(self,label,values):
        self.label,self.values=label,values
    def __iter__(self):
        acquisitions.append(self.label)
        return iter(self.values)
def fill():
    acquisitions.append('fill')
    return 'fill'
ordered=itertools.zip_longest(Input('left',('left',)),Input('right',('right',)),fillvalue=fill())
assert acquisitions == ['fill','left','right']
ordered_row=next(ordered)
assert next(ordered,None) is None
seen=[]
def read(value):
    seen.append(value)
    if value=='stop':
        raise StopIteration
    if value=='error':
        raise ValueError
    return value
child=map(read,('stop','source','tail'))
rows=itertools.zip_longest(child,child,fillvalue='fill')
assert seen == []
shared=[next(rows),next(rows),next(rows,None)]
assert shared == [('fill','source'),('fill','tail'),None]
assert seen == ['stop','source','tail']
left=map(read,('consumed','after'))
right=map(read,('error','right-after'))
failed=itertools.zip_longest(left,right,fillvalue='fill')
try:
    next(failed)
except ValueError:
    pass
else:
    raise AssertionError('callback ValueError must escape')
assert next(failed,None) is None
after_error=[next(left),next(right)]
assert after_error == ['after','right-after']
reads=[]
def source():
    reads.append('source')
    return 'source'
empty=itertools.zip_longest(fillvalue=source())
assert reads == ['source']
assert next(empty,('fixed',)) == ('fixed',)
assert list(itertools.zip_longest((),(),fillvalue='source')) == []
assert list(itertools.zip_longest(('single',))) == [('single',)]
stream=io.StringIO('source\\n')
retired=itertools.zip_longest(stream,('right','tail'),fillvalue='fill')
assert next(retired) == ('source\\n','right')
assert next(retired) == ('fill','tail')
stream.seek(0)
assert next(retired,None) is None
assert next(stream) == 'source\\n'
mutable=['fixed']
aliased=itertools.zip_longest((),(0,1),fillvalue=mutable)
first=next(aliased)
mutable[0]='source'
second=next(aliased)
assert first[0] is second[0] is mutable
assert first[0] == ['source']
original_stdin=sys.stdin
try:
    sys.stdin=io.StringIO('fill\\nfirst\\nsecond\\n')
    filled=itertools.zip_longest((),sys.stdin,fillvalue=input())
    assert list(filled) == [('fill','first\\n'),('fill','second\\n')]
    sys.stdin=io.StringIO('fill\\nline\\n')
    clean=next(itertools.zip_longest(('SELECT 1',),('SELECT 2',),fillvalue=input()))
    assert clean == ('SELECT 1','SELECT 2')
    assert next(itertools.zip_longest(sys.stdin)) == ('line\\n',)
finally:
    sys.stdin=original_stdin
print(json.dumps([ordered_row,shared,after_error,acquisitions,seen,reads]))
'''
        result = subprocess.run([sys.executable, '-c', source], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout),
            [['left', 'right'], [['fill', 'source'], ['fill', 'tail'], None],
             ['after', 'right-after'], ['fill', 'left', 'right'],
             ['stop', 'source', 'tail', 'consumed', 'error', 'after', 'right-after'], ['source']])


class StarMappedIteratorTests(SourceTest):
    def test_unpacked_stdin_rows_reach_each_sink_domain(self):
        for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                           ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                           ('requests.get(value)', 'ssrf')):
            with self.subTest(sink=sink):
                self.assert_rules('import itertools, sys, os, requests\n'
                                  'rows=itertools.starmap(lambda label,line:line,zip(["fixed"],sys.stdin))\n'
                                  'value=next(rows)\n' + sink + '\n', rule)

    def test_finite_tuple_rows_preserve_operand_positions(self):
        prefix = ('import itertools\n'
                  'rows=itertools.starmap(lambda left,right:right,((input(),"safe"),("safe",input())))\n'
                  'first=next(rows)\nsecond=next(rows)\n')
        findings = self.assert_rules(prefix + 'eval(first)\neval(second)\n', 'eval')
        self.assertEqual([(item['line'], item['col']) for item in findings], [(6, 1)])
        self.assert_rules('import itertools\nrows=itertools.starmap(lambda value:"fixed",[(input(),)])\n'
                          'eval(next(rows))\n')
        self.assert_rules('import itertools\nrows=itertools.starmap(lambda:input(),[()])\n'
                          'eval(next(rows))\n', 'eval')

    def test_native_imports_and_captured_callback_identity(self):
        for setup, constructor in (('', 'itertools.starmap'),
                                    ('from itertools import starmap as transform\n', 'transform'),
                                    ('transform=itertools.starmap\nitertools=None\n', 'transform')):
            with self.subTest(constructor=constructor):
                self.assert_rules('import itertools, sys\n' + setup
                                  + 'mapper=lambda value:value\n'
                                  + 'rows=' + constructor + '(mapper,zip(sys.stdin))\n'
                                  + 'mapper=lambda value:"safe"\neval(next(rows))\n', 'eval')

    def test_callback_writes_execute_only_on_consumption(self):
        prefix = ('import itertools\nvalue="safe"\ndef remember(line):\n'
                  ' global value\n value=line\n return "fixed"\n'
                  'rows=itertools.starmap(remember,[(input(),)])\n')
        self.assert_rules(prefix + 'eval(value)\n')
        for consume in ('next(rows)', 'list(rows)', 'tuple(rows)', '"".join(rows)'):
            with self.subTest(consume=consume):
                self.assert_rules(prefix + consume + '\neval(value)\n', 'eval')
        self.assert_rules('import itertools\nrows=itertools.starmap(lambda:eval(input()),[])\n'
                          'list(rows)\n')

    def test_shared_input_and_result_aliases_advance_once(self):
        self.assert_rules('import itertools\nsource=zip([input(),"safe"])\n'
                          'rows=itertools.starmap(lambda value:value,source)\n'
                          'next(source)\neval(next(rows))\n')
        self.assert_rules('import itertools\nsource=zip(["safe",input()])\n'
                          'rows=itertools.starmap(lambda value:value,source)\nalias=rows\n'
                          'next(alias)\neval(next(rows))\n', 'eval')
        self.assert_rules('import itertools\nsource=zip([input()])\n'
                          'rows=itertools.starmap(lambda value:value,source)\nlist(rows)\n'
                          'eval(next(rows,"safe"))\n')

    def test_materialization_loops_joins_and_helpers_keep_values(self):
        for consumer in ('next(rows)', 'rows.__next__()', 'next(iter(rows))',
                         'list(rows)[0]', 'tuple(rows)[0]', '"".join(rows)'):
            with self.subTest(consumer=consumer):
                self.assert_rules('import itertools, sys\nrows=itertools.starmap(str,zip(sys.stdin))\n'
                                  'eval(' + consumer + ')\n', 'eval')
        self.assert_rules('import itertools, sys\nfor value in itertools.starmap(str,zip(sys.stdin)):\n'
                          ' eval(value)\n', 'eval')
        self.assert_rules('import itertools, sys\ndef values(stream):\n'
                          ' return itertools.starmap(str,zip(stream))\neval(next(values(sys.stdin)))\n', 'eval')

    def test_sanitizers_and_bound_sql_parameters_keep_domains(self):
        self.assert_rules('import itertools, sys, html\n'
                          'value=next(itertools.starmap(html.escape,zip(sys.stdin)))\n'
                          'HttpResponse(value)\neval(value)\n', 'eval')
        self.assert_rules('import itertools, sys\n'
                          'value=next(itertools.starmap(str,zip(sys.stdin)))\n'
                          'cursor.execute("SELECT ?",(value,))\n')
        self.assert_rules('import itertools, sys\n'
                          'value=next(itertools.starmap(lambda line:"safe",zip(sys.stdin)))\n'
                          'eval(value)\n')

    def test_varying_row_arities_and_consumed_sources_are_not_lost(self):
        self.assert_rules('import itertools\nrows=itertools.starmap(lambda value="fixed":value,[(),(input(),)])\n'
                          'first=next(rows)\nsecond=next(rows)\neval(first)\neval(second)\n', 'eval')
        self.assert_rules('import itertools\nrows=itertools.starmap(lambda:input(),[()])\n'
                          'eval(next(rows))\n', 'eval')
        self.assert_rules('import itertools\nrows=itertools.starmap(lambda:input(),[])\n'
                          'eval(next(rows,"safe"))\n')

    def test_local_constructor_lookalikes_keep_their_actual_behavior(self):
        self.assert_rules('def starmap(callback,values):\n return [input()]\n'
                          'eval(starmap(str,[("fixed",)])[0])\n', 'eval')
        self.assert_rules('def starmap(callback,values):\n return ["fixed"]\n'
                          'eval(starmap(str,[(input(),)])[0])\n')
        # An eager alternative can execute the inline lambda even when the
        # native alternative would have no rows. Native ownership must not
        # suppress that independent callable's effects.
        source = ('import itertools\ndef eager(callback,values):\n callback()\n return []\n'
                  'constructor=itertools.starmap if flag else eager\n'
                  'rows=constructor(lambda:eval(input()),[])\n')
        try:
            findings = self.scan(source)
        except taint_py.AnalysisLimit as exc:
            self.assertTrue(exc.components)
        else:
            self.assertEqual([item['rule'] for item in findings], ['python.taint.eval'])

    def test_callback_stop_iteration_resumes_at_next_row(self):
        self.assert_rules('import itertools\ndef select(value):\n'
                          ' if value == "stop":\n  raise StopIteration\n return value\n'
                          'rows=itertools.starmap(select,[("stop",),(input(),)])\n'
                          'next(rows,"fixed")\neval(next(rows))\n', 'eval')

    def test_mutation_and_unknown_protocols_cannot_be_complete_clean(self):
        cases = (
            'rows=itertools.starmap(unknown,zip(sys.stdin))',
            'rows=itertools.starmap(str,opaque)',
            'rows=itertools.starmap(str,sys.stdin)',
            'rows=itertools.starmap(str,*arguments)',
            'rows=itertools.starmap(str,zip(sys.stdin),**options)',
            'values=[("safe",)]\nrows=itertools.starmap(str,values)\nvalues[0]=(input(),)',
            'values=[["safe"]]\nrows=itertools.starmap(str,values)\nvalues[0][0]=input()',
            'itertools.starmap=unknown\nrows=itertools.starmap(str,zip(sys.stdin))',
        )
        for source in cases:
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import itertools, sys\n' + source + '\neval(next(rows))\n')

    def test_partial_starmap_retains_independent_findings(self):
        engine = taint_py._Analysis(ast.parse('import itertools\ncursor.execute(input())\n'
                                            'rows=itertools.starmap(str,opaque)\n'))
        with self.assertRaises(taint_py.AnalysisLimit) as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('sql', 2)})

    def test_native_starmap_witness_preserves_laziness_arity_and_shared_inputs(self):
        source = '''
import itertools, json
events=[]
def remember(left,right):
    events.append([left,right])
    return right
source=zip([0,1,2],["skipped","first","second"])
rows=itertools.starmap(remember,source)
assert events == []
assert next(source) == (0,"skipped")
alias=rows
first=next(alias)
rest=list(rows)
assert next(rows,"done") == "done"
assert list(itertools.starmap(lambda: "zero",[()])) == ["zero"]
def sometimes(value):
    if value == "stop":
        raise StopIteration
    return value
resume=itertools.starmap(sometimes,[("stop",),("resumed",)])
assert next(resume,"stopped") == "stopped"
assert next(resume) == "resumed"
print(json.dumps([first,rest,events]))
'''
        result = subprocess.run([sys.executable, '-c', source], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout), ['first', ['second'], [[1, 'first'], [2, 'second']]])


class FiniteFilterTests(SourceTest):
    def test_predicate_writes_survive_rejected_items(self):
        prefix = ('value="SELECT 1"\ndef remember(row):\n'
                  ' global value\n value=row\n return False\n'
                  'rows=filter(remember,["SELECT 1",input()])\n')
        for consume in ('next(rows,"SELECT 1")', 'list(rows)', 'tuple(rows)',
                        'for row in rows:\n pass'):
            with self.subTest(consume=consume):
                self.assert_rules(prefix + consume + '\ncursor.execute(value)\n', 'sql')

    def test_native_none_predicate_retains_selected_positions_and_shared_cursor(self):
        source = ('rows=filter(None,[0,"",False,None,"SELECT 1",input()])\n'
                  'alias=rows\nfirst=next(alias)\nsecond=next(rows)\n'
                  'cursor.execute(first)\ncursor.execute(second)\n')
        findings = self.assert_rules(source, 'sql')
        self.assertEqual([(finding['line'], finding['col']) for finding in findings], [(6, 1)])

    def test_false_predicate_drops_source_without_changing_original_item(self):
        self.assert_rules('value=next(filter(lambda row:False,[input()]),"SELECT 1")\n'
                          'cursor.execute(value)\n')
        self.assert_rules('value=next(filter(lambda row:"SELECT 1",[input()]))\n'
                          'cursor.execute(value)\n', 'sql')
        self.assert_rules('import html\nvalue=next(filter(html.escape,[input()]))\n'
                          'HttpResponse(value)\n', 'xss')

    def test_predicate_effects_are_lazy_and_observe_consumption_order(self):
        prefix = ('value=input()\ndef clear(row):\n global value\n'
                  ' value="SELECT 1"\n return True\nrows=filter(clear,["ignored"])\n')
        self.assert_rules(prefix + 'cursor.execute(value)\n', 'sql')
        self.assert_rules(prefix + 'next(rows)\ncursor.execute(value)\n')
        source = ('value="SELECT 1"\ndef remember(row):\n global value\n'
                  ' value=row\n return True\nrows=filter(remember,["SELECT 1",input()])\n'
                  'next(rows)\nfirst=value\nnext(rows)\nsecond=value\n'
                  'cursor.execute(first)\ncursor.execute(second)\n')
        findings = self.assert_rules(source, 'sql')
        self.assertEqual([finding['line'] for finding in findings], [12])

    def test_callback_identity_is_captured_before_rebinding(self):
        source = ('value="SELECT 1"\ndef remember(row):\n global value\n'
                  ' value=row\n return True\nselect=filter\n'
                  'rows=select(remember,[input()])\n'
                  'remember=lambda row:False\nfilter=lambda predicate,rows:[]\n'
                  'next(rows)\ncursor.execute(value)\n')
        self.assert_rules(source, 'sql')

    def test_empty_inputs_and_exhausted_aliases_never_replay_callbacks(self):
        prefix = ('value="SELECT 1"\ndef remember(row):\n global value\n'
                  ' value=row\n return True\n')
        self.assert_rules(prefix + 'rows=filter(remember,[])\nlist(rows)\ncursor.execute(value)\n')
        self.assert_rules(prefix + 'rows=filter(remember,[input()])\nlist(rows)\n'
                          'value="SELECT 1"\nalias=rows\n'
                          'next(alias,"SELECT 1")\ncursor.execute(value)\n')

    def test_collection_consumers_preserve_filtered_slots_and_source_domains(self):
        for consume in ('list(rows)', 'tuple(rows)', '[row for row in rows]'):
            with self.subTest(consume=consume):
                findings = self.assert_rules('rows=filter(None,["", "SELECT 1", input()])\n'
                    f'values={consume}\ncursor.execute(values[0])\ncursor.execute(values[1])\n', 'sql')
                self.assertEqual([finding['line'] for finding in findings], [4])
        for sink, rule in (('eval(value)', 'eval'), ('os.system(value)', 'command'),
                           ('cursor.execute(value)', 'sql'), ('HttpResponse(value)', 'xss'),
                           ('requests.get(value)', 'ssrf')):
            with self.subTest(sink=sink):
                self.assert_rules('import os,requests\n'
                                  'value=next(filter(lambda row:True,[input()]))\n' + sink + '\n', rule)

    def test_callback_stop_iteration_preserves_writes_and_later_resume(self):
        source = ('value="SELECT 1"\ndef stop(row):\n global value\n'
                  ' value=row\n raise StopIteration\n'
                  'rows=filter(stop,[input(),"SELECT 1"])\n'
                  'next(rows,"default")\nfirst=value\nnext(rows,"default")\n'
                  'second=value\ncursor.execute(first)\ncursor.execute(second)\n')
        findings = self.assert_rules(source, 'sql')
        self.assertEqual([finding['line'] for finding in findings], [11])

    def test_unsupported_filter_protocols_remain_explicit(self):
        cases = ('rows=filter(unknown,[input()])\nnext(rows)\n',
                 'rows=filter(lambda row:Owner(),[input()])\nnext(rows)\n',
                 'items=["safe"]\nrows=filter(None,items)\nitems[0]=input()\nnext(rows)\n')
        for source in cases:
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(source)

    def test_exact_literal_predicates_select_original_values(self):
        for predicate, expected in (('True', ('sql',)), ('False', ()), ('None', ()),
                                    ('""', ()), ('"keep"', ('sql',)), ('0', ()),
                                    ('1', ('sql',)), ('b""', ()), ('b"keep"', ('sql',))):
            with self.subTest(predicate=predicate):
                self.assert_rules(f'value=next(filter(lambda row:{predicate},[input()]),"safe")\n'
                                  'cursor.execute(value)\n', *expected)

    def test_implicit_none_and_bare_return_predicates_preserve_rejected_writes(self):
        for ending in ('', ' return\n'):
            prefix = ('value="safe"\ndef remember(row):\n global value\n value=row\n'
                      + ending + 'rows=filter(remember,["safe",input()])\n')
            for consume in ('next(rows,"safe")', 'list(rows)', 'tuple(rows)', '"".join(rows)',
                            'for row in rows:\n pass'):
                with self.subTest(ending=ending, consume=consume):
                    self.assert_rules(prefix + consume + '\ncursor.execute(value)\n', 'sql')
            with self.subTest(ending=ending, cleanup=True):
                self.assert_rules('value=input()\ndef clear(row):\n global value\n value="safe"\n'
                                  + ending + 'result=next(filter(clear,[input()]),"safe")\n'
                                  'cursor.execute(result)\ncursor.execute(value)\n')

    def test_captured_predicates_observe_live_values_and_writes(self):
        for selected, expected in (('True', ('sql',)), ('False', ())):
            with self.subTest(selected=selected, scope='global'):
                self.assert_rules('flag=False\ndef predicate(row):\n return flag\n'
                                  'rows=filter(predicate,[input()])\n'
                                  f'flag={selected}\ncursor.execute(next(rows,"safe"))\n', *expected)
            with self.subTest(selected=selected, scope='closure'):
                self.assert_rules('def run():\n flag=False\n def predicate(row):\n  return flag\n'
                                  ' rows=filter(predicate,[input()])\n'
                                  f' flag={selected}\n return next(rows,"safe")\n'
                                  'cursor.execute(run())\n', *expected)
        self.assert_rules('def run():\n value="safe"\n def predicate(row):\n'
                          '  nonlocal value\n  value=row\n  return False\n'
                          ' list(filter(predicate,[input()]))\n return value\n'
                          'cursor.execute(run())\n', 'sql')
        self.assert_rules('value="safe"\ndef remember(row):\n global value\n value=row\n return False\n'
                          'def run():\n value="safe"\n list(filter(remember,[input()]))\n'
                          ' cursor.execute(value)\nrun()\ncursor.execute(value)\n', 'sql')
        for module, local, expected in (('True', 'False', ('sql',)), ('False', 'True', ())):
            with self.subTest(module=module, local=local):
                self.assert_rules(f'flag={module}\ndef predicate(row):\n return flag\n'
                                  f'def run():\n flag={local}\n return next(filter(predicate,[input()]),"safe")\n'
                                  'cursor.execute(run())\n', *expected)
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'callback frame lifetime'):
            self.scan('class Owner:\n def __del__(self):\n  global query\n  query=input()\n'
                      'query="safe"\nheld=Owner()\ndef predicate(row):\n global held\n'
                      ' held="safe"\n return False\ndef run():\n held="safe"\n'
                      ' list(filter(predicate,["fixed"]))\nrun()\ncursor.execute(query)\n')

    def test_selected_helpers_keep_values_and_unproved_factories_stay_partial(self):
        self.assert_rules('def select(values):\n return filter(None,values)\n'
                          'rows=select(["",input()])\ncursor.execute(next(rows))\n', 'sql')
        self.assert_rules('def read(values):\n return next(filter(None,values),"safe")\n'
                          'cursor.execute(read([input()]))\n', 'sql')
        for predicate, expected in (('True', ('sql',)), ('False', ())):
            with self.subTest(predicate=predicate):
                self.assert_rules('def read(predicate,values):\n return next(filter(predicate,values),"safe")\n'
                                  f'cursor.execute(read(lambda row:{predicate},[input()]))\n', *expected)
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'producer effects'):
            self.scan('def select(values):\n return filter(lambda row:True,values)\n'
                      'rows=select([input()])\ncursor.execute(next(rows))\n')

    def test_shared_cursor_branches_preserve_possible_sources(self):
        findings = self.assert_rules('rows=filter(None,["safe",input()])\nalias=rows\n'
            'if flag:\n next(alias)\nfirst=next(rows,"safe")\nsecond=next(alias,"safe")\n'
            'cursor.execute(first)\ncursor.execute(second)\n', 'sql', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [7, 8])
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'filter input alternatives'):
            self.scan('if flag:\n items=["",input()]\nelse:\n items=["safe"]\n'
                      'rows=filter(None,items)\nfirst=next(rows,"safe")\nsecond=next(rows,"safe")\n'
                      'cursor.execute(first)\ncursor.execute(second)\n')

    def test_native_join_preserves_items_and_rejected_callback_effects(self):
        self.assert_rules('cursor.execute("".join(filter(None,["",input()])))\n', 'sql')
        self.assert_rules('cursor.execute("".join(filter(lambda row:False,[input()])))\n')
        self.assert_rules('value=b"".join(filter(None,[b"",b"safe"]))\neval(value)\n')
        findings = self.assert_rules('value="safe"\ndef remember(row):\n global value\n'
            ' value=row\n return False\ntext="".join(filter(remember,[input()]))\n'
            'cursor.execute(text)\ncursor.execute(value)\n', 'sql')
        self.assertEqual([finding['line'] for finding in findings], [8])

    def test_backing_mutation_never_reuses_a_stale_input_snapshot(self):
        for initial in ('"safe"', 'input()'):
            for mutation in ('items[0]=input()', 'items[0]="safe"',
                             'items.append(input())', 'items.pop()', 'items.clear()'):
                with self.subTest(initial=initial, mutation=mutation), self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(f'items=[{initial}]\nrows=filter(None,items)\n{mutation}\n'
                              'cursor.execute(next(rows,"safe"))\n')

    def test_callback_owned_finalizers_remain_partial_even_for_empty_inputs(self):
        prefix = ('class Owner:\n def __del__(self):\n  global value\n  value=input()\nvalue="safe"\n')
        cases = (
            'list(filter(lambda row,held=Owner():True,[]))\n',
            'def factory():\n held=Owner()\n def predicate(row):\n  unused=held\n'
            '  return True\n return predicate\nlist(filter(factory(),[]))\n',
            'def factory():\n held=Owner()\n return lambda row:True\n'
            'predicate=factory()\nlist(filter(predicate,[]))\n',
            'def run():\n held="safe"\n def predicate(row):\n  unused=held\n  return True\n'
            ' rows=filter(predicate,[])\n held=Owner()\n list(rows)\nrun()\n',
            'def run():\n def predicate(row):\n  return True\n predicate.held=Owner()\n'
            ' list(filter(predicate,[]))\nrun()\n',
        )
        for body in cases:
            with self.subTest(body=body), self.assertRaisesRegex(taint_py.AnalysisLimit, 'filter predicate ownership'):
                self.scan(prefix + body + 'cursor.execute(value)\n')

    @staticmethod
    def late_capture_source(body, *, initial='"safe"', helpers=''):
        return ('class Owner:\n def __del__(self):\n  global value\n  value=input()\nvalue="safe"\n'
                f'def run():\n held={initial}\n def predicate(row):\n  unused=held\n  return True\n'
                + helpers + ' rows=filter(predicate,[])\n' + body
                + 'run()\ncursor.execute(value)\n')

    def test_late_owned_captures_remain_partial_without_consumption(self):
        for body in (' held=Owner()\n', ' held=Owner()\n del rows\n',
                     ' alias=rows\n del rows\n held=Owner()\n',
                     ' held=Owner()\n held="safe"\n',
                     ' if input():\n  held=Owner()\n else:\n  held="safe"\n',
                     # Ordinary guards retain their existing joined traversal.
                     ' if False:\n  held=Owner()\n else:\n  held="safe"\n',
                     ' del rows\n held=Owner()\n'):
            with self.subTest(body=body), self.assertRaisesRegex(taint_py.AnalysisLimit,
                                                                'filter predicate ownership'):
                self.scan(self.late_capture_source(body))

    def test_helper_transient_ownership_cannot_hide_in_final_cell_contents(self):
        for writer in ('  held=Owner()\n', '  held=Owner()\n  held="safe"\n',
                       '  try:\n   held=Owner()\n   raise ValueError()\n'
                       '  finally:\n   held="safe"\n'):
            helpers = ' def change():\n  nonlocal held\n' + writer
            for relay in (False, True):
                called = 'relay' if relay else 'change'
                declarations = helpers + (' def relay():\n  change()\n' if relay else '')
                body = f' try:\n  {called}()\n except ValueError:\n  pass\n'
                with self.subTest(writer=writer, relay=relay), self.assertRaisesRegex(
                        taint_py.AnalysisLimit, 'filter predicate ownership'):
                    self.scan(self.late_capture_source(body, helpers=declarations))

    def test_captured_container_mutation_and_restored_aliases_remain_partial(self):
        cases = (
            (' held.append(Owner())\n held=[]\n', ''),
            (' alias=held\n alias.append(Owner())\n alias.clear()\n', ''),
            (' change()\n', ' def change():\n  held.append(Owner())\n  held.clear()\n'),
            (' change(held)\n', ' def change(items):\n  items.append(Owner())\n  items.clear()\n'),
        )
        for body, helpers in cases:
            with self.subTest(body=body, helpers=helpers), self.assertRaisesRegex(
                    taint_py.AnalysisLimit, 'filter predicate ownership'):
                self.scan(self.late_capture_source(body, initial='[]', helpers=helpers))

    def test_captured_filter_cell_and_global_exports_remain_explicit(self):
        prefix = ('class Owner:\n def __del__(self):\n  global value\n  value=input()\n'
                  'value="safe"\nrows="safe"\n')
        for scope in ('nonlocal', 'global'):
            for suffix in ('', '.__next__', '.__iter__'):
                for raises in (False, True):
                    source = (prefix + 'def run():\n held="safe"\n'
                              + (' rows="safe"\n' if scope == 'nonlocal' else ' global rows\n')
                              + ' def predicate(row):\n  unused=held\n  return True\n'
                              + f' def install():\n  {scope} rows\n  rows=filter(predicate,[]){suffix}\n'
                              + ('  raise ValueError()\n' if raises else '')
                              + ' try:\n  install()\n except ValueError:\n  pass\n'
                              ' held=Owner()\n rows="safe"\nrun()\ncursor.execute(value)\n')
                    with self.subTest(scope=scope, suffix=suffix, raises=raises), self.assertRaisesRegex(
                            taint_py.AnalysisLimit, 'filter predicate ownership'):
                        self.scan(source)
        self.assert_rules('rows=None\ndef install():\n global rows\n'
                          ' rows=filter(None,["safe"])\ninstall()\n')

    def test_factory_owned_filter_and_bound_method_exports_remain_partial(self):
        for suffix in ('', '.__next__'):
            source = ('class Owner:\n def __del__(self):\n  global value\n  value=input()\n'
                      'value="safe"\ndef run():\n exported=None\n def create():\n'
                      '  held="safe"\n  def predicate(row):\n   unused=held\n   return True\n'
                      '  def update():\n   nonlocal held\n   held=Owner()\n'
                      '  nonlocal exported\n'
                      f'  exported=filter(predicate,[]){suffix}\n  return update\n'
                      ' updater=create()\n updater()\n del updater\n del exported\n'
                      'run()\ncursor.execute(value)\n')
            with self.subTest(suffix=suffix), self.assertRaisesRegex(taint_py.AnalysisLimit,
                                                                   'filter predicate ownership'):
                self.scan(source)

    def test_primitive_capture_writes_and_deletion_remain_complete(self):
        for body in (' held="other"\n', ' held=input()\n', ' del held\n',
                     ' del rows\n held="other"\n',
                     ' if input():\n  held="first"\n else:\n  held="other"\n'):
            with self.subTest(body=body):
                self.assert_rules(self.late_capture_source(body))
        self.assert_rules(self.late_capture_source(' change()\n',
                          helpers=' def change():\n  nonlocal held\n  held="other"\n'))
        self.assert_rules(self.late_capture_source(' change(input())\n',
                          helpers=' def change(item):\n  nonlocal held\n  held=item\n'))
        self.assert_rules(self.late_capture_source(' held=input()\n cursor.execute(held)\n'), 'sql')

    def test_late_capture_refusal_retains_prefix_and_independent_findings(self):
        source = ('cursor.execute(input())\n' + self.late_capture_source(' held=Owner()\n')
                  + 'def independent():\n cursor.execute(input())\nindependent()\n')
        engine = taint_py._Analysis(ast.parse(source))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'filter predicate ownership') as caught:
            engine.analyze()
        sites = {(kind, line) for kind, line, _column, _label in caught.exception.effects}
        self.assertIn(('sql', 1), sites)
        self.assertIn(('sql', source.splitlines().index(' cursor.execute(input())') + 1), sites)

    def test_native_late_capture_witnesses_run_finalizers_without_consumption(self):
        cases = (
            self.late_capture_source(' held=Owner()\n'),
            self.late_capture_source(' held=Owner()\n del rows\n'),
            self.late_capture_source(' change()\n', helpers=
                ' def change():\n  nonlocal held\n  held=Owner()\n  held="safe"\n'),
            self.late_capture_source(' held.append(Owner())\n held=[]\n', initial='[]'),
        )
        for source in cases:
            witness = ('import json\nseen=[]\ndef input(): return "tainted"\n'
                       'class Cursor:\n def execute(self, value): seen.append(value)\ncursor=Cursor()\n'
                       + source + '\nprint(json.dumps(seen))\n')
            with self.subTest(source=source):
                result = subprocess.run([sys.executable, '-I', '-B', '-c', witness],
                                        text=True, capture_output=True, timeout=20, check=False)
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                self.assertEqual(json.loads(result.stdout), ['tainted'])

    def test_bare_stop_iteration_proof_does_not_authorize_other_exception_classes(self):
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'callback frame lifetime'):
            self.scan('def fail(row):\n raise UnicodeDecodeError\n'
                      'rows=filter(fail,[input()])\nnext(rows)\n')
        self.assert_rules('value="safe"\ndef fail(row):\n global value\n value=row\n'
                          ' raise ValueError()\nrows=filter(fail,[input()])\n'
                          'try:\n next(rows,"safe")\nexcept ValueError:\n cursor.execute(value)\n', 'sql')

    def test_unproved_none_filter_rows_keep_protocol_and_source_boundaries(self):
        owner = ('class Owner:\n def __bool__(self):\n  global value\n  value=input()\n'
                 '  return False\nvalue="safe"\n')
        for prefix in ('', 'exec("pass")\n'):
            for construction in ('[Owner()]', '[unknown]'):
                with self.subTest(prefix=prefix, construction=construction), self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(prefix + owner + f'list(filter(None,{construction}))\ncursor.execute(value)\n')
            with self.subTest(prefix=prefix, source=True), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(prefix + 'list(filter(None,[unknown,input()]))\n')
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('exec("pass")\n' + owner + 'def produce():\n held=Owner()\n return "fixed"\n'
                      'list(filter(None,[produce()]))\ncursor.execute(value)\n')

    def test_native_empty_filter_witness_releases_default_and_closure_owners(self):
        source = '''
import json
seen=[]
class Owner:
    def __init__(self, name):
        self.name=name
    def __del__(self):
        seen.append(self.name)
assert list(filter(lambda row,held=Owner("default"): True, [])) == []
def factory():
    held=Owner("closure")
    def predicate(row):
        unused=held
        return True
    return predicate
assert list(filter(factory(), [])) == []
print(json.dumps(seen))
'''
        result = subprocess.run([sys.executable, '-I', '-B', '-c', source],
                                text=True, capture_output=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout), ['default', 'closure'])

    def test_native_filter_witnesses_pin_laziness_rejection_and_resumption(self):
        source = '''
import json
seen=[]
def remember(value):
    seen.append(value)
    return bool(value)
rows=filter(remember,[0,"first","", "second"])
assert seen == []
alias=rows
first=next(alias)
assert seen == [0,"first"]
rest=list(rows)
assert seen == [0,"first","", "second"]
assert next(alias,"default") == "default"
def stop(value):
    seen.append(value)
    raise StopIteration
stopping=filter(stop,["one","two"])
assert next(stopping,"default") == "default"
assert next(stopping,"default") == "default"
assert list(filter(lambda value:"replacement",["original"])) == ["original"]
print(json.dumps({"first":first,"rest":rest,"seen":seen}))
'''
        result = subprocess.run([sys.executable, '-I', '-B', '-c', source],
                                text=True, capture_output=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertEqual(json.loads(result.stdout), {'first': 'first', 'rest': ['second'],
                         'seen': [0, 'first', '', 'second', 'one', 'two']})


class FilteredStdinTests(SourceTest):
    def test_native_filter_payload_reaches_each_sink_domain(self):
        for stream, convert in (('sys.stdin', ''), ('sys.__stdin__', ''),
                                ('sys.stdin.buffer', '.decode()'),
                                ('sys.stdin.buffer.raw', '.decode()')):
            for sink, rule in (("eval(value)", 'eval'), ("cursor.execute(value)", 'sql'),
                               ("os.system(value)", 'command'), ("HttpResponse(value)", 'xss'),
                               ("requests.get(value)", 'ssrf')):
                with self.subTest(stream=stream, sink=sink):
                    findings = self.assert_rules('import sys, os, requests\n'
                        f'value = next(filter(None, {stream})){convert}\n{sink}\n', rule)
                    self.assertEqual([finding['line'] for finding in findings], [3])
                    self.assertIn(stream, findings[0]['message'])

    def test_aliases_native_consumers_and_collections_keep_original_items(self):
        cases = (
            'rows = filter(None, sys.stdin)\nvalue = next(rows)',
            'rows = filter(None, sys.stdin)\nalias = rows\nvalue = next(iter(alias))',
            'rows = filter(None, sys.stdin)\nadvance = rows.__next__\nvalue = advance()',
            'rows = filter(None, sys.stdin).__iter__()\nvalue = next(rows)',
            'for line in filter(None, sys.stdin):\n    value = line',
            'value = [line for line in filter(None, sys.stdin)][0]',
            'value = list(filter(None, sys.stdin))[0]',
            'value = tuple(filter(None, sys.stdin))[0]',
            'from builtins import filter as select\nvalue = next(select(None, sys.stdin))',
            'import builtins as native\nvalue = native.next(native.filter(None, sys.stdin))',
            'select = filter\nfilter = lambda predicate, items: []\nvalue = next(select(None, sys.stdin))',
            'predicate = None\nvalue = next(filter(predicate, iter(sys.stdin)))',
            'arguments = (None, sys.stdin)\nvalue = next(filter(*arguments))',
            'value = next(filter(None, sys.stdin), "SELECT 1")',
        )
        for setup in cases:
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\ncursor.execute(value)\n', 'sql')

    def test_lazy_handles_and_strong_overwrites_remain_clean(self):
        cases = (
            'rows = filter(None, sys.stdin)\nvalue = "SELECT 1"',
            'rows = filter(None, sys.stdin)\nadvance = rows.__next__\nvalue = "SELECT 1"',
            'value = next(filter(None, sys.stdin))\nvalue = "SELECT 1"',
            'rows = filter(None, sys.stdin)\nrows = ["SELECT 1"]\nvalue = rows[0]',
            'value = next(filter(None, []), "SELECT 1")',
            'def filter(predicate, items):\n    return ["SELECT 1"]\nvalue = filter(None, sys.stdin)[0]',
            'from .builtins import filter\nvalue = next(filter(None, sys.stdin))',
            'from application.builtins import filter\nvalue = next(filter(None, sys.stdin))',
        )
        for setup in cases:
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\ncursor.execute(value)\n')

    def test_pure_filter_factories_keep_native_payload(self):
        cases = (
            'def rows(stream):\n    return filter(None, stream)\nvalue = next(rows(sys.stdin))',
            'def rows():\n    return filter(None, sys.stdin)\nvalue = next(rows())',
            'def rows(predicate, stream):\n    return filter(predicate, stream)\n'
            'value = next(rows(None, sys.stdin))',
            'def stream():\n    return sys.stdin\nvalue = next(filter(None, stream()))',
        )
        for setup in cases:
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\ncursor.execute(value)\n', 'sql')

    def test_unknown_predicates_and_iteration_protocols_remain_incomplete(self):
        for expression in ('filter(predicate, sys.stdin)', 'filter(lambda row: True, sys.stdin)',
                           'filter(None, sys.stdin if flag else opaque)',
                           'filter(*arguments)', 'filter(**options)'):
            with self.subTest(expression=expression), self.assertRaisesRegex(taint_py.AnalysisLimit, 'filter'):
                self.scan('import sys\nrows = ' + expression + '\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'filter'):
            self.scan('import sys\ndef rows(predicate):\n'
                      '    return filter(predicate, sys.stdin)\n')

    def test_replaced_native_filter_and_opaque_factories_remain_incomplete(self):
        for mutation in ('builtins.filter = replacement', 'del builtins.filter'):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(taint_py.AnalysisLimit, 'source member mutation'):
                self.scan('import sys, builtins\n' + mutation + '\nrows = builtins.filter(None, sys.stdin)\n')
        for source in (
                'def rows():\n    owner = Owner()\n    return filter(None, sys.stdin)\nrows()\n',
                'def stream():\n    owner = Owner()\n    return sys.stdin\nfilter(None, stream())\n'):
            with self.subTest(source=source), self.assertRaisesRegex(taint_py.AnalysisLimit, 'producer'):
                self.scan('import sys\n' + source)

    def test_shared_cursor_does_not_certify_resumption_after_possible_eof(self):
        for consume in ('list(rows)', 'tuple(rows)', 'next(rows, "SELECT 1")',
                        'for row in rows:\n    pass', "''.join(rows)",
                        "combine = ''.join\ncombine(rows)"):
            with self.subTest(consume=consume), self.assertRaisesRegex(taint_py.AnalysisLimit, 'cursor'):
                self.scan('import sys\nrows = filter(None, sys.stdin)\nalias = rows\n'
                          + consume + '\nsys.stdin.seek(0)\ncursor.execute(next(alias))\n')

    def test_partial_filter_keeps_findings_already_reached(self):
        engine = taint_py._Analysis(ast.parse(
            'import sys\ncursor.execute(input())\nrows = filter(predicate, sys.stdin)\n'))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'filter') as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('sql', 2)})

    def test_filter_payload_preserves_parameter_binding_and_context_sanitizers(self):
        self.assert_rules('import sys, os, shlex, html\nvalue = next(filter(None, sys.stdin))\n'
                          'cursor.execute("SELECT ?", (value,))\n'
                          'os.system("echo " + shlex.quote(value))\nHttpResponse(html.escape(value))\n')
        self.assert_rules('import sys, html\nvalue = next(filter(None, sys.stdin))\n'
                          'eval(html.escape(value))\n', 'eval')

    def test_native_filter_witnesses_preserve_lines_and_resume_after_eof(self):
        artifacts = ROOT / 'test-suite/artifacts/python-filter-native'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='witness-', dir=artifacts))
        stdin_path = scratch / 'stdin.txt'
        stdin_path.write_bytes(b'\nSELECT supplied\n')
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()'),
                                ('sys.stdin.buffer.raw', '.decode()')):
            source = ('import json, sys\nrows = filter(None, ' + stream + ')\n'
                      'alias = rows\nfirst = next(alias)\nsecond = next(rows)\n'
                      'remaining = list(alias)\nsys.stdin.seek(0)\nagain = next(rows)\n'
                      f'print(json.dumps([first{convert}, second{convert}, remaining, again{convert}]))\n')
            with self.subTest(stream=stream):
                with stdin_path.open('rb') as source_file:
                    result = subprocess.run([sys.executable, '-I', '-B', '-c', source], stdin=source_file,
                                            capture_output=True, text=True, timeout=15, check=True)
                self.assertEqual(json.loads(result.stdout), ['\n', 'SELECT supplied\n', [], '\n'])

    def test_native_join_consumes_matching_text_and_binary_filter_payloads(self):
        for stream, separator in (('sys.stdin', "''"), ('sys.__stdin__', "'\\n'"),
                                  ('sys.stdin.buffer', "b''"), ('sys.stdin.buffer.raw', "b' '")):
            for use in (f'value = {separator}.join(rows)',
                        f'combine = {separator}.join\nvalue = combine(rows)'):
                with self.subTest(stream=stream, use=use):
                    self.assert_rules('import sys\nrows = filter(None, ' + stream + ')\n'
                                      + use + '\neval(value)\n', 'eval')

    def test_incompatible_native_joins_have_no_executable_payload(self):
        for source in ("''.join(filter(None, sys.stdin.buffer))",
                       "b''.join(filter(None, sys.stdin))"):
            with self.subTest(source=source):
                self.assert_rules('import sys\nvalue = ' + source + '\neval(value)\n')


class EnumeratedStdinTests(SourceTest):
    def test_native_payload_reaches_each_sink_domain(self):
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()'),
                                ('sys.stdin.buffer.raw', '.decode()')):
            for sink, rule in (("eval(value)", 'eval'), ("cursor.execute(value)", 'sql'),
                               ("os.system(value)", 'command'), ("HttpResponse(value)", 'xss'),
                               ("requests.get(value)", 'ssrf')):
                with self.subTest(stream=stream, sink=sink):
                    findings = self.assert_rules('import sys, os, requests\n'
                        f'value = next(enumerate({stream}))[1]{convert}\n{sink}\n', rule)
                    self.assertEqual([finding['line'] for finding in findings], [3])
                    self.assertIn(stream, findings[0]['message'])

    def test_aliases_methods_and_loop_pairs_preserve_payload(self):
        for setup in (
                'rows = enumerate(sys.stdin)\nvalue = next(rows)[1]',
                'rows = enumerate(sys.stdin)\nalias = rows\nvalue = next(iter(alias))[-1]',
                'rows = enumerate(sys.stdin)\nadvance = rows.__next__\nvalue = advance()[1]',
                'rows = enumerate(sys.stdin).__iter__()\nindex, value = next(rows)',
                'for index, line in enumerate(sys.stdin):\n    value = line',
                'for pair in enumerate(sys.stdin):\n    value = pair[1]',
                'value = [line for index, line in enumerate(sys.stdin)][0]',
                'value = [pair[1] for pair in enumerate(sys.stdin)][0]',
                'from builtins import enumerate as number_lines\nvalue = next(number_lines(sys.stdin))[1]',
                'import builtins as native\nvalue = native.next(native.enumerate(sys.stdin))[1]',
                'make = enumerate\nvalue = next(make(sys.stdin))[1]',
                'arguments = (sys.stdin, 4)\nvalue = next(enumerate(*arguments))[1]',
                'value = next(enumerate(iter(sys.stdin.readline, "")))[1]',
                'value = next(enumerate(iterable=sys.stdin, start=4))[1]',
                'value = next(enumerate(sys.stdin, start=-4))[1]'):
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\neval(value)\n', 'eval')

    def test_numeric_indices_and_fixed_replacements_are_clean(self):
        for setup in (
                'value = next(enumerate(sys.stdin))[0]',
                'value = next(enumerate(sys.stdin))[-2]',
                'index, line = next(enumerate(sys.stdin))\nvalue = index',
                'for index, line in enumerate(sys.stdin):\n    value = index',
                'value = [index for index, line in enumerate(sys.stdin)][0]',
                'rows = enumerate(sys.stdin)\nvalue = "fixed"',
                'value = next(enumerate(sys.stdin))[1]\nvalue = "fixed"',
                'rows = enumerate(sys.stdin)\nrows = iter([(0, "fixed")])\nvalue = next(rows)[1]',
                'def enumerate(stream):\n    return [(0, "fixed")]\nvalue = enumerate(sys.stdin)[0][1]'):
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\ncursor.execute(str(value))\n')

    def test_pure_factories_preserve_native_rows(self):
        for setup in (
                'def make(stream):\n    return enumerate(stream)\nvalue = next(make(sys.stdin))[1]',
                'def make():\n    return enumerate(sys.stdin)\nvalue = next(make())[1]',
                'def number(stream, start):\n    return enumerate(stream, start)\nvalue = next(number(sys.stdin, 3))[1]'):
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\neval(value)\n', 'eval')

    def test_generic_enumeration_helpers_keep_ordinary_transfer(self):
        for source in (
                'def number(items):\n    return enumerate(items)\n',
                'def render(items):\n    for index, item in enumerate(items):\n        print(item)\n',
                'def number(items):\n    return enumerate(items)\nnumber(options)\n'):
            with self.subTest(source=source):
                self.assert_rules(source)
        self.assert_rules('def first(items):\n    return next(enumerate(items))[1]\n'
                          'cursor.execute(first([input()]))\n', 'sql')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'native zip'):
            self.scan('import sys\ndef number(other):\n'
                      '    return enumerate(sys.stdin if flag else other)\n')

    def test_next_default_keeps_each_pair_position(self):
        for expression, expected in (
                ('next(enumerate(sys.stdin), (0, "fixed"))[1]', ('sql',)),
                ('next(enumerate(sys.stdin), (0, "fixed"))[0]', ()),
                ('next(enumerate(sys.stdin), (0, input()))[1]', ('sql',))):
            with self.subTest(expression=expression):
                self.assert_rules('import sys\ncursor.execute(str(' + expression + '))\n', *expected)

    def test_shared_cursor_requires_proof_after_native_eof(self):
        for handle in ('rows', 'alias'):
            with self.subTest(handle=handle), self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip cursor'):
                self.scan('import sys\nrows = enumerate(sys.stdin)\nalias = rows\n'
                    'for index, line in rows:\n    print(index)\n'
                    f'value = next({handle}, (0, "fixed"))[1]\ncursor.execute(value)\n')

    def test_enumeration_resumption_after_native_eof_remains_explicit(self):
        for consume in ('next(rows, None)\n', 'for index, line in rows:\n    pass\n'):
            for reset in ('sys.stdin.seek(0)\n', 'stream = sys.stdin\nstream.seek(0)\n',
                          'seek = sys.stdin.seek\nseek(0)\n'):
                source = ('import sys\nrows = enumerate(sys.stdin, start=7)\nalias = rows\n'
                          'sys.stdin.read()\n' + consume + reset +
                          'cursor.execute(next(alias)[1])\n')
                with self.subTest(consume=consume, reset=reset), \
                        self.assertRaisesRegex(taint_py.AnalysisLimit, 'zip cursor'):
                    self.scan(source)

    def test_native_enumeration_seek_after_eof_witness(self):
        artifacts = ROOT / 'test-suite/artifacts/python-enumeration-eof'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='native-', dir=artifacts))
        stdin_path = scratch / 'stdin.txt'
        stdin_path.write_text('SELECT supplied\n', encoding='utf-8')
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()')):
            for consume in ('next(rows, None)\n', 'for index, line in rows:\n    pass\n'):
                source = ('import json, sys\nrows = enumerate(' + stream + ', start=7)\n'
                          'next(rows)\n' + stream + '.read()\n' + consume + 'sys.stdin.seek(0)\n'
                          'index, value = next(rows)\nprint(json.dumps([index, value' + convert + ']))\n')
                with self.subTest(stream=stream, consume=consume):
                    with stdin_path.open('rb') as source_file:
                        result = subprocess.run([sys.executable, '-c', source], stdin=source_file,
                                                capture_output=True, text=True, timeout=15, check=True)
                    self.assertEqual(json.loads(result.stdout), [8, 'SELECT supplied\n'])

    def test_known_invalid_input_and_start_alternatives_preserve_valid_rows(self):
        for invalid in ('None', '42', 'False'):
            with self.subTest(invalid=invalid):
                self.assert_rules('import sys\nstream = sys.stdin if flag else ' + invalid + '\n'
                                  'eval(next(enumerate(stream))[1])\n', 'eval')
        self.assert_rules('import sys\nstart = 0 if flag else "invalid"\n'
                          'eval(next(enumerate(sys.stdin, start))[1])\n', 'eval')

    def test_opaque_inputs_start_and_expansions_remain_incomplete(self):
        for setup in ('rows = enumerate(sys.stdin if flag else opaque)',
                      'rows = enumerate(sys.stdin, start=opaque)',
                      'rows = enumerate(*arguments)', 'rows = enumerate(**options)'):
            with self.subTest(setup=setup), self.assertRaisesRegex(taint_py.AnalysisLimit, 'enumerate'):
                self.scan('import sys\n' + setup + '\n')
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'source member mutation'):
            self.scan('import builtins, sys\nbuiltins.enumerate = replacement\n'
                      'eval(next(builtins.enumerate(sys.stdin))[1])\n')

    def test_shared_native_iterator_boundaries_remain_explicit(self):
        for setup in ('value = list(enumerate(sys.stdin))',
                      'value = tuple(enumerate(sys.stdin))',
                      'def take(rows):\n    return next(rows)\nvalue = take(enumerate(sys.stdin))',
                      'rows = enumerate(sys.stdin)\nunknown(rows)',
                      'def make():\n    owned = Owner()\n    return enumerate(sys.stdin)\nrows = make()'):
            with self.subTest(setup=setup), self.assertRaisesRegex(taint_py.AnalysisLimit, 'native zip'):
                self.scan('import sys\n' + setup + '\n')

    def test_partial_enumeration_retains_reached_findings(self):
        engine = taint_py._Analysis(ast.parse(
            'import sys\neval(input())\nrows = enumerate(sys.stdin, start=opaque)\n'))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'enumerate') as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('eval', 2)})

    def test_constructor_argument_errors_do_not_produce_payload(self):
        for expression in ('enumerate(sys.stdin, 0, 1)', 'enumerate(sys.stdin, unknown=True)',
                           'enumerate(sys.stdin, start="invalid")'):
            with self.subTest(expression=expression):
                self.assert_rules('import sys\ncursor.execute(' + expression + ')\n')

    def test_callable_sentinel_exhaustion_proof_survives_native_wrapping(self):
        self.assert_rules('import sys\nrows = enumerate(iter(sys.stdin.readline, "STOP"))\n'
                          'eval(next(rows)[1])\n', 'eval')
        for expression in ('enumerate(iter(sys.stdin.readline, "STOP"))',
                           'zip(iter(sys.stdin.readline, "STOP"))'):
            with self.subTest(expression=expression), self.assertRaisesRegex(taint_py.AnalysisLimit, 'exhaustion'):
                self.scan('import sys\nfor row in ' + expression + ':\n    cursor.execute(row)\n')

    def test_finite_zip_companions_bound_non_eof_callable_readers(self):
        for expression, column in (('zip(iter(sys.stdin.readline, "STOP"), [0])', 0),
                                   ('zip([0], iter(sys.stdin.readline, "STOP"))', 1)):
            with self.subTest(expression=expression):
                self.assert_rules('import sys\nfor row in ' + expression + ':\n'
                                  f'    cursor.execute(row[{column}])\n', 'sql')
                self.assert_rules('import sys\nrows = list(' + expression + ')\n'
                                  f'cursor.execute(rows[0][{column}])\n', 'sql')
        for expression in ('zip(iter(sys.stdin.readline, "STOP"), [])',
                           'zip([], iter(sys.stdin.readline, "STOP"))'):
            with self.subTest(empty=expression):
                self.assert_rules('import sys\nfor row in ' + expression + ':\n'
                                  '    cursor.execute(row)\n')
                self.assert_rules('import sys\nrows = tuple(' + expression + ')\n'
                                  'cursor.execute(rows)\n')

    def test_native_zip_non_eof_witness_preserves_column_read_order(self):
        for expression, expected in (
                ('zip(iter(sys.stdin.readline, "STOP"), [0])', [[['first\n', 0]], '']),
                ('zip([0], iter(sys.stdin.readline, "STOP"))', [[[0, 'first\n']], 'second\n']),
                ('zip(iter(sys.stdin.readline, "STOP"), [])', [[], 'second\n']),
                ('zip([], iter(sys.stdin.readline, "STOP"))', [[], 'first\n'])):
            source = ('import json, sys\nrows = list(' + expression + ')\n'
                      'print(json.dumps([rows, sys.stdin.readline()]))\n')
            with self.subTest(expression=expression):
                result = subprocess.run([sys.executable, '-c', source], input='first\nsecond\n',
                                        text=True, capture_output=True, timeout=15, check=True)
                self.assertEqual(json.loads(result.stdout), expected)

    def test_native_python_witnesses_preserve_indices_and_exhaustion(self):
        for stream, convert in (('sys.stdin', ''), ('sys.stdin.buffer', '.decode()')):
            source = ('import json, sys\nrows = enumerate(' + stream + ', start=7)\n'
                      'index, value = next(rows)\n'
                      'print(json.dumps([index, value' + convert + ']))\n'
                      'print(json.dumps(next(rows, (0, "fixed"))))\n')
            with self.subTest(stream=stream):
                result = subprocess.run([sys.executable, '-c', source], input='payload\n',
                                        text=True, capture_output=True, timeout=15, check=True)
                self.assertEqual([json.loads(line) for line in result.stdout.splitlines()],
                                 [[7, 'payload\n'], [0, 'fixed']])


class CallableStdinIteratorTests(SourceTest):
    def test_native_reader_sentinel_iteration_reaches_each_sink_domain(self):
        for stream, sentinel, convert in (("sys.stdin", "''", ''),
                                          ("sys.stdin.buffer", "b''", '.decode()'),
                                          ("sys.stdin.buffer.raw", "b''", '.decode()')):
            for sink, rule in (("eval(value)", 'eval'), ("cursor.execute(value)", 'sql'),
                               ("os.system(value)", 'command'), ("HttpResponse(value)", 'xss'),
                               ("requests.get(value)", 'ssrf')):
                with self.subTest(stream=stream, sink=sink):
                    findings = self.assert_rules(
                        'import sys, os, requests\n'
                        f'rows = iter({stream}.readline, {sentinel})\n'
                        f'value = next(rows){convert}\n' + sink + '\n', rule)
                    self.assertEqual([finding['line'] for finding in findings], [4])
                    self.assertIn(stream, findings[0]['message'])

    def test_captured_readers_and_native_consumers_preserve_lazy_source(self):
        for setup in (
                "value = next(iter(sys.stdin.readline, ''))",
                "value = list(iter(sys.stdin.readline, ''))[0]",
                "value = tuple(iter(sys.stdin.readline, ''))[0]",
                "for line in iter(sys.stdin.readline, ''):\n    value = line",
                "value = [line for line in iter(sys.stdin.readline, '')][0]",
                "value = ''.join(iter(sys.stdin.readline, ''))",
                "rows = iter(sys.stdin.readline, '')\nalias = rows\nvalue = next(iter(alias))",
                "rows = iter(sys.stdin.readline, '')\nadvance = rows.__next__\nvalue = advance()",
                "rows = iter(sys.stdin.readline, '').__iter__()\nvalue = next(rows)",
                "read = sys.stdin.readline\nsys = None\nvalue = next(iter(read, ''))",
                "from sys import __stdin__ as stream\nvalue = next(iter(stream.readline, ''))",
                "import builtins as native\nmake = native.iter\nvalue = next(make(sys.stdin.readline, ''))",
                "arguments = (sys.stdin.readline, '')\nvalue = next(iter(*arguments))",
                "value = next(iter(sys.stdin.buffer.read1, b'')).decode()",
                "value = next(iter(sys.stdin.buffer.raw.readall, b'')).decode()"):
            with self.subTest(setup=setup):
                source = 'import sys\n' + setup + '\neval(value)\n'
                findings = self.assert_rules(source, 'eval')
                self.assertEqual([finding['line'] for finding in findings], [len(source.splitlines())])

    def test_selected_helpers_transport_reader_and_iterator_identity(self):
        for setup in (
                "def take(rows):\n    return next(rows)\nvalue = take(iter(sys.stdin.readline, ''))",
                "def make(read):\n    return iter(read, '')\nvalue = next(make(sys.stdin.readline))",
                "def make():\n    return iter(sys.stdin.readline, '')\nvalue = next(make())",
                "def make(read, sentinel):\n    return iter(read, sentinel)\n"
                "value = next(make(sys.stdin.readline, ''))",
                "def take(read=sys.stdin.readline):\n    return next(iter(read, ''))\nvalue = take()",
                "rows = iter(sys.stdin.readline, '')\ndef take():\n    return next(rows)\nvalue = take()"):
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\neval(value)\n', 'eval')

    def test_handles_and_safe_data_uses_remain_clean(self):
        for setup in (
                "rows = iter(sys.stdin.readline, '')\nvalue = '1'",
                "rows = iter(sys.stdin.readline, '')\nvalue = str(rows)",
                "rows = iter(sys.stdin.readline, '')\nvalue = repr(rows)",
                "rows = iter(sys.stdin.readline, '')\nvalue = str(bool(rows))",
                "rows = iter(sys.stdin.readline, '')\nrows = iter(['1'])\nvalue = next(rows)",
                "read = sys.stdin.readline\nread = lambda: '1'\nvalue = next(iter(read, ''))",
                "def iter(read, sentinel):\n    return ['1']\nvalue = next(iter(sys.stdin.readline, ''))"):
            with self.subTest(setup=setup):
                self.assert_rules('import sys\n' + setup + '\neval(value)\n')
        self.assert_rules('''
            import sys, html, shlex, os
            value = next(iter(sys.stdin.readline, ''))
            cursor.execute('SELECT ?', (value,))
            HttpResponse(html.escape(value))
            os.system('echo ' + shlex.quote(value))
        ''')
        self.assert_rules("import sys, html\neval(html.escape(next(iter(sys.stdin.readline, ''))))\n", 'eval')

    def test_opaque_sentinel_and_iterator_protocols_are_explicit(self):
        for setup in (
                "rows = iter(sys.stdin.readline, sentinel)",
                "rows = iter(sys.stdin.readline, Sentinel())",
                "rows = iter(sys.stdin.readline, '')\nunknown(rows)\nvalue = next(rows)",
                "rows = [iter(sys.stdin.readline, '')]\nvalue = next(rows[0])",
                "rows = iter(sys.stdin.readline, '')\nvalue = rows.read()"):
            with self.subTest(setup=setup), self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin callable iterator'):
                self.scan('import sys\n' + setup + '\n')

    def test_native_callable_iterator_witnesses(self):
        for stream, sentinel, expected in (("sys.stdin", "'STOP\\n'", ['payload\n']),
                                           ("sys.stdin.buffer", "b'STOP\\n'", ['payload\n']),
                                           ("sys.stdin.buffer.raw", "b'STOP\\n'", ['payload\n'])):
            with self.subTest(stream=stream):
                source = ('import json, sys\n'
                          f'rows = iter({stream}.readline, {sentinel})\n'
                          "values = [line.decode() if isinstance(line, bytes) else line for line in rows]\n"
                          "print(json.dumps({'values': values, 'has_read': hasattr(rows, 'read')}))\n")
                result = subprocess.run([sys.executable, '-c', source], input='payload\nSTOP\nignored\n',
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {'values': expected, 'has_read': False})

    def test_non_eof_sentinels_allow_next_but_do_not_prove_exhaustion(self):
        for reader, sentinel in (('sys.stdin.readline', "b''"),
                                 ('sys.stdin.buffer.readline', "''"),
                                 ('sys.stdin.readline', "'STOP\\n'"),
                                 ('sys.stdin.buffer.peek', "b''")):
            with self.subTest(reader=reader, sentinel=sentinel):
                self.assert_rules(f'import sys\neval(next(iter({reader}, {sentinel})))\n', 'eval')
                for consumer in ('list(rows)', 'tuple(rows)', '[line for line in rows]'):
                    with self.subTest(consumer=consumer):
                        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin callable iterator exhaustion'):
                            self.scan(f'import sys\nrows = iter({reader}, {sentinel})\n' + consumer + '\n')
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin callable iterator exhaustion'):
                    self.scan(f'import sys\nrows = iter({reader}, {sentinel})\nfor line in rows:\n    pass\n')
        self.assert_rules("import sys\neval(''.join(iter(sys.stdin.buffer.readline, b'')))\n")
        self.assert_rules("import sys\neval(b''.join(iter(sys.stdin.readline, '')))\n")

    def test_unqualified_sentinel_helpers_keep_an_explicit_obligation(self):
        for invocation in ('', 'make(unknown)', 'expose(make)'):
            with self.subTest(invocation=invocation):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin callable iterator'):
                    self.scan('import sys\ndef make(sentinel):\n'
                              '    return iter(sys.stdin.readline, sentinel)\n' + invocation + '\n')

    def test_callable_iterators_do_not_acquire_stream_read_protocols(self):
        for parser in ('json', 'tomllib'):
            with self.subTest(parser=parser):
                self.assert_rules(f'import sys, {parser}\n'
                                  "rows = iter(sys.stdin.buffer.readline, b'')\n"
                                  f'eval({parser}.load(rows)["code"])\n')

    def test_partial_sentinel_scope_retains_independent_findings(self):
        engine = taint_py._Analysis(ast.parse(textwrap.dedent('''\
            import sys
            eval(input())
            def unsupported():
                return list(iter(sys.stdin.readline, Sentinel()))
            def independent():
                eval(input())
            unsupported()
            independent()
        ''')))
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin callable iterator') as caught:
            engine.analyze()
        self.assertEqual({(kind, line) for kind, line, _column, _label in caught.exception.effects},
                         {('eval', 2), ('eval', 6)})

    def test_selected_modules_keep_primitive_sentinel_specialization(self):
        for supplied in ("''", "b''"):
            with self.subTest(sentinel=supplied), temporary_directory(prefix='ubs-calliter-modules-') as directory:
                root = Path(directory)
                helper, caller = root / 'reader.py', root / 'app.py'
                helper.write_text('import sys\ndef take(sentinel):\n'
                                  '    return next(iter(sys.stdin.readline, sentinel))\n', encoding='utf-8')
                caller.write_text(f'from reader import take\neval(take({supplied}))\n', encoding='utf-8')
                findings = list(taint_py.run(RunContext(lang='python', files=[caller, helper])))
                self.assertEqual([(finding['rule'], finding['path'], finding['line']) for finding in findings],
                                 [('python.taint.eval', str(caller), 2)], findings)

    def test_unknown_equality_can_change_data_without_yielding_a_row(self):
        program = textwrap.dedent('''\
            import json, sys
            observed = 'fixed'
            class Sentinel:
                def __eq__(self, line):
                    global observed
                    observed = line
                    return True
            rows = iter(sys.stdin.readline, Sentinel())
            result = next(rows, 'no row')
            print(json.dumps([observed, result]))
        ''')
        result = subprocess.run([sys.executable, '-c', program], input='external-payload\n',
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ['external-payload\n', 'no row'])
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'stdin callable iterator sentinel'):
            self.scan(program.replace('print(json.dumps([observed, result]))', 'eval(observed)'))

    def test_suppression_and_profiles_apply_to_real_selected_sink_sites(self):
        prefix = "import sys\nrows = iter(sys.stdin.readline, '')\n"
        self.assert_rules(prefix + "eval(next(rows))  # ubs:ignore[python.taint.eval]\n")
        findings = self.assert_rules(prefix + "eval(next(rows))  # ubs:ignore[python.taint.xss]\n", 'eval')
        self.assertEqual([finding['line'] for finding in findings], [3])
        with temporary_directory(prefix='ubs-calliter-profile-') as directory:
            path = Path(directory) / 'view.py'
            path.write_text(prefix + 'eval(next(rows))\n', encoding='utf-8')
            context = RunContext(lang='python', files=[path], profile={'disabled_rules': ['python.taint.eval']})
            self.assertEqual(list(taint_py.run(context)), [])


class CsvStdinParserTests(SourceTest):
    def test_consumed_rows_reach_each_sink_domain(self):
        for sink, rule in (("eval(value)", 'eval'), ("cursor.execute(value)", 'sql'),
                           ("os.system(value)", 'command'), ("HttpResponse(value)", 'xss'),
                           ("requests.get(value)", 'ssrf')):
            with self.subTest(sink=sink):
                findings = self.assert_rules('import csv, sys, os, requests\n'
                                            'value = next(csv.reader(sys.stdin))[0]\n' + sink + '\n', rule)
                self.assertEqual([finding['line'] for finding in findings], [3])

    def test_iterator_aliases_and_consumption_forms(self):
        setups = (
            'value = next(csv.reader(sys.stdin))[0]',
            'value = list(csv.reader(sys.stdin))[0][0]',
            'value = tuple(csv.reader(sys.stdin))[0][0]',
            'for row in csv.reader(sys.stdin):\n    value = row[0]',
            'value = [row[0] for row in csv.reader(sys.stdin)][0]',
            'rows = iter(csv.reader(sys.stdin))\nvalue = next(rows)[0]',
            'rows = csv.reader(sys.stdin)\nalias = rows\nvalue = next(alias)[0]',
            'rows = csv.reader(sys.stdin)\nadvance = rows.__next__\nvalue = advance()[0]',
            'rows = csv.reader(sys.stdin).__iter__()\nvalue = rows.__next__()[0]',
            'from csv import reader as parse\nvalue = next(parse(sys.stdin))[0]',
            'parse = csv.reader\ncsv = None\nvalue = next(parse(sys.stdin))[0]',
            'parsers = (csv.reader,)\nvalue = next(parsers[0](sys.stdin))[0]',
            'args = (sys.stdin,)\nvalue = next(csv.reader(*args))[0]',
            'value = next(csv.reader(sys.stdin, **{"delimiter": ","}))[0]',
            'value = next(csv.reader(sys.stdin), ["1"])[0]',
            'from sys import __stdin__ as stream\nvalue = next(csv.reader(stream))[0]',
        )
        for setup in setups:
            with self.subTest(setup=setup):
                self.assert_rules('import csv, sys\n' + setup + '\neval(value)\n', 'eval')

    def test_dict_rows_and_implicit_header_are_input(self):
        for setup in (
                'value = next(csv.DictReader(sys.stdin))["code"]',
                'value = next(csv.DictReader(f=sys.stdin))["code"]',
                'value = next(csv.DictReader(sys.stdin, fieldnames=["code"]))["code"]',
                'value = next(csv.DictReader(sys.stdin, ("code",)))["code"]',
                'value = next(csv.DictReader(sys.stdin, fieldnames="x"))["x"]',
                'value = next(csv.DictReader(**{"f": sys.stdin}, fieldnames=["code"]))["code"]',
                'rows = csv.DictReader(sys.stdin)\nvalue = rows.fieldnames[0]',
                'rows = csv.DictReader(sys.stdin)\nvalue = next(rows.reader)[0]',
                'header = None if condition else ["code"]\n'
                'rows = csv.DictReader(sys.stdin, fieldnames=header)\nvalue = rows.fieldnames[0]'):
            with self.subTest(setup=setup):
                self.assert_rules('import csv, sys\n' + setup + '\neval(value)\n', 'eval')

    def test_native_factories_and_consumer_helpers_preserve_identity(self):
        for setup in (
                'def parse(stream):\n    return csv.reader(stream)\nvalue = next(parse(sys.stdin))[0]',
                'def parse():\n    return csv.reader(sys.stdin)\nvalue = next(parse())[0]',
                'def parse(factory, stream):\n    return factory(stream)\n'
                'value = next(parse(csv.reader, sys.stdin))[0]',
                'def parse(stream):\n    return csv.DictReader(stream, fieldnames=["code"])\n'
                'value = next(parse(sys.stdin))["code"]',
                'def take(rows):\n    return next(rows)[0]\nvalue = take(csv.reader(sys.stdin))',
                'def identity(rows):\n    return rows\nvalue = next(identity(csv.reader(sys.stdin)))[0]',
                'def take(advance):\n    return advance()[0]\n'
                'rows = csv.reader(sys.stdin)\nvalue = take(rows.__next__)',
                'def factory():\n    return csv.reader\nvalue = next(factory()(sys.stdin))[0]'):
            with self.subTest(setup=setup):
                self.assert_rules('import csv, sys\n' + setup + '\neval(value)\n', 'eval')

    def test_handle_metadata_and_fixed_input_remain_clean(self):
        for setup in (
                'rows = csv.reader(sys.stdin)\nvalue = "1"',
                'rows = csv.reader(sys.stdin)\nvalue = rows.line_num',
                'rows = csv.reader(sys.stdin)\nnext(rows)\nvalue = rows.line_num',
                'rows = csv.reader(sys.stdin)\nvalue = rows.dialect.delimiter',
                'rows = csv.DictReader(sys.stdin)\nvalue = rows.line_num',
                'rows = csv.DictReader(sys.stdin, fieldnames=["1"])\nvalue = rows.fieldnames[0]',
                'value = next(csv.reader(io.StringIO("1\\n")))[0]',
                'value = next(csv.DictReader(io.StringIO("code\\n1\\n")))["code"]',
                'value = next(csv.reader(["1"]))[0]',
                'value = next(csv.reader(sys.stdin))[0]\nvalue = "1"',
                'from csv import reader\nreader = lambda stream: iter([["1"]])\nvalue = next(reader(sys.stdin))[0]',
                'from . import csv\nvalue = next(csv.reader(sys.stdin))[0]'):
            with self.subTest(setup=setup):
                self.assert_rules('import csv, sys, io\n' + setup + '\neval(value)\n')

    def test_literal_options_keep_rows_and_domain_safety(self):
        for options in (', dialect="excel-tab"', ', "unix"', ', delimiter=";", quotechar="\'"',
                        ', escapechar="\\\\", quoting=csv.QUOTE_NONE', ', strict=True, skipinitialspace=True'):
            with self.subTest(options=options):
                self.assert_rules('import csv, sys\nvalue = next(csv.reader(sys.stdin' + options + '))[0]\n'
                                  'eval(value)\n', 'eval')
        self.assert_rules('''
            import csv, sys, html, shlex, os
            value = next(csv.DictReader(sys.stdin))["code"]
            cursor.execute('SELECT ?', (value,))
            HttpResponse(html.escape(value))
            os.system('echo ' + shlex.quote(value))
        ''')
        self.assert_rules('import csv, sys, html\neval(html.escape(next(csv.reader(sys.stdin))[0]))\n', 'eval')

    def test_invalid_option_alternative_keeps_valid_reader_branch(self):
        for key, alternatives in (('delimiter', '"" if flag else ","'),
                                  ('quotechar', '"" if flag else "\\\""'),
                                  ('escapechar', '"" if flag else None'),
                                  ('lineterminator', '4 if flag else "\\r\\n"')):
            with self.subTest(key=key):
                self.assert_rules('import csv, sys\noption = ' + alternatives + '\n'
                                  'eval(next(csv.reader(sys.stdin, ' + key + '=option))[0])\n', 'eval')
        self.assert_rules('import csv, sys\noption = "" if flag else "long"\n'
                          'eval(next(csv.reader(sys.stdin, delimiter=option))[0])\n')

    def test_invalid_native_shapes_and_binary_streams_do_not_produce_rows(self):
        for expression in ('csv.reader(f=sys.stdin)', 'csv.reader(sys.stdin, "excel", "extra")',
                           'csv.DictReader(sys.stdin, f=sys.stdin)', 'csv.reader(sys.stdin, unsupported=True)',
                           'csv.reader(sys.stdin, delimiter="")', 'csv.reader(sys.stdin, lineterminator=4)',
                           'csv.reader(sys.stdin, quotechar=None, quoting=csv.QUOTE_ALL)'):
            with self.subTest(expression=expression):
                self.assert_rules('import csv, sys\neval(next(' + expression + ')[0])\n')
        for expression in ('next(csv.reader(sys.stdin), default=["1"])',
                           'list(csv.reader(sys.stdin), extra=True)',
                           'csv.reader(sys.stdin).__next__("bad")'):
            with self.subTest(expression=expression):
                self.assert_rules('import csv, sys\neval(' + expression + ')\n')
        self.assert_rules('''
            import csv, sys
            try:
                value = next(csv.reader(sys.stdin.buffer))[0]
            except csv.Error:
                value = '1'
            eval(value)
        ''')

    def test_opaque_dialects_headers_and_registry_effects_are_explicit(self):
        for setup in (
                'rows = csv.reader(sys.stdin, dialect=CustomDialect)',
                'rows = csv.reader(sys.stdin, delimiter=custom)',
                'rows = csv.reader(sys.stdin, quoting=csv.QUOTE_NONNUMERIC)',
                'rows = csv.DictReader(sys.stdin, fieldnames=custom)',
                'rows = csv.DictReader(sys.stdin, fieldnames=[input()])',
                'rows = csv.reader(sys.stdin, **options)',
                'options = {"f": sys.stdin}\nrows = csv.DictReader(**options, fieldnames=["code"])',
                'def make(**options):\n    return csv.DictReader(**options)\n'
                'rows = make(f=sys.stdin, fieldnames=["code"])',
                'csv.register_dialect("excel", delimiter=";")\nrows = csv.DictReader(sys.stdin)',
                'csv.DictReader.fieldnames = property(callback)\nrows = csv.DictReader(sys.stdin)',
                'csv.DictReader.line_num = property(callback)\nrows = csv.DictReader(sys.stdin)',
                'csv.reader = replacement\nrows = csv.reader(sys.stdin)'):
            with self.subTest(setup=setup):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'CSV reader'):
                    self.scan('import csv, sys\n' + setup + '\n')

    def test_reader_storage_mutation_and_producer_frames_are_explicit(self):
        for setup in (
                'rows = [csv.reader(sys.stdin)]\nvalue = next(rows[0])[0]',
                'rows = csv.DictReader(sys.stdin)\nrows.reader = opaque\nvalue = next(rows)["code"]',
                'rows = csv.reader(sys.stdin)\nunknown(rows)\nvalue = next(rows)[0]',
                'def make():\n    owned = Owner()\n    return csv.reader(sys.stdin)\n'
                'value = next(make())[0]',
                'def make(unused=Owner()):\n    return csv.reader(sys.stdin)\n'
                'value = next(make())[0]',
                'def make(unused):\n    return csv.reader(sys.stdin)\n'
                'value = next(make(Owner()))[0]'):
            with self.subTest(setup=setup):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'CSV reader'):
                    self.scan('import csv, sys\n' + setup + '\neval(value)\n')

    def test_unused_factory_results_cannot_hide_return_time_finalizers(self):
        for returned in ('csv.reader(sys.stdin)', 'csv.reader', 'csv', 'csv.reader(sys.stdin).__next__'):
            with self.subTest(returned=returned):
                with self.assertRaisesRegex(taint_py.AnalysisLimit, 'CSV reader producer'):
                    self.scan('import csv, sys\nvalue = "1"\n'
                              'class Owner:\n    def __del__(self):\n        global value\n'
                              '        value = sys.stdin.readline()\n'
                              'def make():\n    owned = Owner()\n    return ' + returned + '\n'
                              'unused = make()\neval(value)\n')


class ReachingDefinitionTests(SourceTest):
    def test_safe_reassignment_kills_taint(self):
        self.assert_rules("q = input()\nq = 'safe'\neval(q)\n")

    def test_later_assignment_does_not_taint_earlier_use(self):
        self.assert_rules("q = 'safe'\neval(q)\nq = input()\n")

    def test_distinct_function_scopes_do_not_leak(self):
        self.assert_rules('''
            def first():
                q = input()
            def second():
                q = 'safe'
                eval(q)
        ''')

    def test_both_branch_orders_keep_an_unsafe_reaching_definition(self):
        for left, right in (('html.escape(q)', 'q'), ('q', 'html.escape(q)')):
            with self.subTest(left=left):
                self.assert_rules(f"q = input()\nif condition:\n    x = {left}\nelse:\n    x = {right}\nHttpResponse(x)\n", 'xss')
        self.assert_rules("q = input()\nif condition:\n    q = 'safe'\neval(q)\n", 'eval')
        self.assert_rules("q = input()\nif condition:\n    q = 'safe'\nelse:\n    q = 'also safe'\neval(q)\n")

    def test_conditional_expression_and_walrus(self):
        self.assert_rules("q = input()\nx = html.escape(q) if condition else q\nHttpResponse(x)\n", 'xss')
        self.assert_rules("eval(q := input())\n", 'eval')
        self.assert_rules("q = 'a' if input() else 'b'\neval(q)\n")

    def test_loops_reach_a_fixed_point(self):
        self.assert_rules("a = 'safe'\nb = 'safe'\nwhile condition:\n    a = b\n    b = input()\neval(a)\n", 'eval')
        self.assert_rules("q = input()\nfor x in values:\n    q = 'safe'\neval(q)\n", 'eval')
        self.assert_rules("for q in request.args.values():\n    eval(q)\n", 'eval')

    def test_tuple_assignment_is_simultaneous(self):
        self.assert_rules("a = input()\nb = 'safe'\na, b = b, a\neval(b)\n", 'eval')
        self.assert_rules("a = input()\nb = 'safe'\na, b = b, a\neval(a)\n")

    def test_break_bypasses_loop_else_and_continue_skips_remaining_body(self):
        self.assert_rules("q = input()\nfor item in values:\n    break\nelse:\n    q = 'safe'\neval(q)\n", 'eval')
        self.assert_rules("q = 'safe'\nfor item in values:\n    continue\n    q = input()\neval(q)\n")
        self.assert_rules("q = 'safe'\nwhile condition:\n    q = input()\n    if other:\n        break\n    q = 'safe'\neval(q)\n", 'eval')
        self.assert_rules("q = 'safe'\nwhile condition:\n    try:\n        break\n    finally:\n        q = input()\nelse:\n    q = 'safe'\neval(q)\n", 'eval')

    def test_exception_and_finally_paths_keep_taint(self):
        self.assert_rules("q = 'safe'\ntry:\n    q = input()\n    work()\n    q = 'safe'\nexcept Exception:\n    eval(q)\n", 'eval')
        self.assert_rules("def run():\n    q = 'safe'\n    try:\n        q = input()\n        return\n    finally:\n        eval(q)\n", 'eval')

    def test_multiline_calls_and_hashes_in_strings(self):
        findings = self.assert_rules("q = input()\ncursor.execute(\n    '# ' + q\n)\n", 'sql')
        self.assertEqual((findings[0]['line'], findings[0]['col']), (2, 1))

    def test_string_and_comment_examples_are_not_code(self):
        self.assert_rules('''
            example = "eval(input())"
            # eval(input())
            q = input()
            eval('q')
        ''')

    def test_comprehension_scope_and_container_write(self):
        self.assert_rules("values = [x for x in request.args.values()]\neval(values[0])\n", 'eval')
        self.assert_rules("q = 'safe'\nvalues = [q for q in request.args.values()]\neval(q)\n")
        self.assert_rules("items = {}\nitems['q'] = input()\nitems['safe'] = 'safe'\neval(items['q'])\n", 'eval')

    def test_rule_profile_disables_findings(self):
        with temporary_directory(prefix='ubs-taint-profile-') as tmp:
            path = Path(tmp) / 'view.py'
            path.write_text('eval(input())\n')
            ctx = RunContext(lang='python', files=[path], profile={'disabled_rules': ['python.taint.eval']})
            self.assertEqual(list(taint_py.run(ctx)), [])

    def test_legacy_and_structured_outputs_agree(self):
        with temporary_directory(prefix='ubs-taint-dialects-') as tmp:
            path = Path(tmp) / 'view.py'
            path.write_text(''.join('eval(input())\n' for _ in range(5)))
            findings = list(taint_py.run(RunContext(lang='python', files=[path])))
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                self.assertEqual(taint_py.main(['taint', tmp]), 0)
            rule, count, samples = buffer.getvalue().strip().split('\t')
            self.assertEqual(rule, 'py.taint.eval')
            self.assertEqual(int(count), len(findings))
            self.assertEqual(len(samples.split(',')), 3)


class FrameworkBindingControls(SourceTest):
    def test_runtime_strings_are_not_framework_markers_or_request_types(self):
        for default, sink in (("'Query()'", "eval(value)"), ("'Request'", "eval(value.headers)")):
            with self.subTest(default=default):
                self.assert_rules(f'from fastapi import Query, Request\ndef ordinary(value={default}):\n    {sink}\n')
        self.assert_rules('''
            from fastapi import FastAPI, Depends
            app = FastAPI()
            @app.get('/')
            def endpoint(value='Depends(service)'):
                eval(value)
        ''', 'eval')

    def test_annotated_metadata_strings_are_inert(self):
        self.assert_rules('''
            from typing import Annotated
            from fastapi import Query
            def ordinary(value: Annotated[str, 'Query()']):
                eval(value)
        ''')
        self.assert_rules('''
            from typing import Annotated
            from fastapi import FastAPI, Depends
            app = FastAPI()
            @app.get('/')
            def endpoint(value: Annotated[str, 'Depends(service)']):
                eval(value)
        ''', 'eval')

    def test_constructed_source_and_dependency_markers_keep_identity(self):
        for parameter in ('value=marker', 'value: Annotated[str, marker]'):
            with self.subTest(parameter=parameter):
                self.assert_rules(f'from typing import Annotated\nfrom fastapi import Query\nmarker = Query()\n'
                                  f'def endpoint({parameter}):\n    eval(value)\n', 'eval')
                self.assert_rules(f'from typing import Annotated\nfrom fastapi import FastAPI, Depends\n'
                                  f'marker = Depends(service)\napp = FastAPI()\n@app.get("/")\n'
                                  f'def endpoint({parameter}):\n    eval(value)\n')

    def test_each_default_captures_its_own_evaluated_identity(self):
        self.assert_rules('''
            from fastapi import Query
            def endpoint(value=Query(), ignored=(Query := other)):
                eval(value)
        ''', 'eval')
        self.assert_rules('''
            from fastapi import Query as real
            Query = other
            def ordinary(value=Query(), ignored=(Query := real)):
                eval(value)
        ''')

    def test_marker_and_router_callable_precede_argument_side_effects(self):
        self.assert_rules('''
            from fastapi import Query
            def endpoint(value=Query(default=(Query := other))):
                eval(value)
        ''', 'eval')
        self.assert_rules('''
            from fastapi import FastAPI
            app = FastAPI(title=(FastAPI := other))
            @app.get('/')
            def endpoint(value):
                eval(value)
        ''', 'eval')

    def test_decorator_identity_precedes_default_evaluation(self):
        self.assert_rules('''
            from fastapi import FastAPI
            app = FastAPI()
            @app.get('/')
            def endpoint(value, ignored=(app := other)):
                eval(value)
        ''', 'eval')
        self.assert_rules('''
            from fastapi import FastAPI
            real = FastAPI()
            app = other
            @app.get('/')
            def ordinary(value, ignored=(app := real)):
                eval(value)
        ''')

    def test_request_member_names_require_a_word_boundary(self):
        self.assert_rules('def ordinary(request):\n    eval(request.database)\n    eval(request.GETAWAY)\n')


class SuppressionTests(SourceTest):
    def test_marker_inside_string_does_not_disable_security(self):
        self.assert_rules("label = 'ubs:ignore'\neval(input())\n", 'eval')
        self.assert_rules("eval(input() + 'ubs:ignore')\n", 'eval')

    def test_scoped_markers_preserve_other_rules(self):
        self.assert_rules('# ubs:ignore[python.taint.xss]\neval(input())\n', 'eval')
        self.assert_rules('# ubs:ignore[python.taint.eval]\neval(input())\n')
        self.assert_rules('# ubs:ignore[py.taint.eval]\neval(input())\n')

    def test_trailing_marker_belongs_to_previous_statement(self):
        self.assert_rules("safe = 1  # ubs:ignore\neval(input())\n", 'eval')
        self.assert_rules('eval(input())  # ubs:ignore\n')

    def test_multiline_statement_uses_shared_interval_ownership(self):
        self.assert_rules('cursor.execute(\n    input()  # ubs:ignore[py.taint.sql]\n)\n')
        self.assert_rules('''
            # ubs:ignore[py.taint.sql]
            result = cursor.execute(
                input()
            )
        ''')


@unittest.skipUnless(os.environ.get('UBS_TAINT_E2E') == '1', 'set UBS_TAINT_E2E=1 to run real runner integration')
class RunnerIntegrationTests(unittest.TestCase):
    def zip_public_report(self, target, artifact, *, meta, output, expected, partial=False, cache=False,
                          partial_label='zip', rule='python.taint.sql'):
        command = ROOT / ('ubs' if meta else 'modules/ubs-python.sh')
        arguments = [str(command), str(target), '--ci', '--no-color', f'--format={output}']
        if meta:
            arguments.append('--only=python')
        result = subprocess.run(
            arguments, cwd=target.parent,
            env=dict(os.environ, UBS_KEEP_TEMP='1', UBS_NO_AUTO_UPDATE='1', UBS_PROFILE='1',
                     UBS_NO_CACHE='0' if cache else '1', UBS_CACHE_DIR=str(target.parent / 'cache')),
            capture_output=True, text=True, timeout=180)
        artifact.with_suffix('.stdout').write_text(result.stdout, encoding='utf-8')
        artifact.with_suffix('.stderr').write_text(result.stderr, encoding='utf-8')
        self.assertEqual(result.returncode, 2 if partial else (1 if expected else 0),
                         (arguments, result.stdout, result.stderr))
        report = json.loads(result.stdout)
        if output == 'json':
            self.assertEqual(report['status'], 'partial' if partial else 'ok', report)
            rule_key = 'rule_id' if meta else 'rule'
            findings = [row for row in report.get('findings', [])
                        if row[rule_key] == rule]
            if meta:
                sites = [(row['line'], row['col']) for row in findings]
                locations = findings
            else:
                # The Python module's JSON contract groups findings by rule
                # and exposes sample lines; SARIF and meta JSON retain columns.
                locations = [sample for row in findings for sample in row['samples']]
                sites = [sample['line'] for sample in locations]
                expected = [line for line, _column in expected]
                self.assertEqual(sum(row['count'] for row in findings), len(expected), report)
            totals = report['totals'] if meta else report
            self.assertEqual(totals['files'], 1, report)
            for location in locations:
                self.assertEqual(Path(location['file']).name, target.name, location)
            for row in findings:
                self.assertEqual(row['severity'], 'critical', row)
                self.assertFalse(row.get('suppressed', False), row)
            if partial:
                self.assertIn(partial_label, result.stdout + result.stderr)
                if meta:
                    self.assertEqual(report['profile']['cache_hits'], 0, report)
        else:
            self.assertEqual(report['version'], '2.1.0', report)
            findings = [row for run in report['runs'] for row in run.get('results', [])
                        if row['ruleId'] == rule]
            sites = []
            for row in findings:
                location = row['locations'][0]['physicalLocation']
                sites.append((location['region']['startLine'], location['region']['startColumn']))
                self.assertEqual(Path(location['artifactLocation']['uri']).name, target.name, row)
                self.assertEqual(row['level'], 'error', row)
            failed = [invocation for run in report['runs'] for invocation in run.get('invocations', [])
                      if invocation.get('executionSuccessful') is False]
            self.assertEqual(bool(failed), partial, report)
            for invocation in failed:
                self.assertEqual(invocation['exitCode'], 2, invocation)
                self.assertIn(partial_label, json.dumps(invocation))
        self.assertEqual(sites, expected, report)
        return report

    def test_argparse_module_and_runner_preserve_sites_selection_and_partial_findings(self):
        prefix = 'import argparse\np=argparse.ArgumentParser()\np.add_argument("--query")\n'
        cases = (
            ('ambient', prefix + 'cursor.execute(p.parse_args().query)\n', [(4, 1)], False),
            ('clean', prefix + 'cursor.execute(p.parse_args(["--query","fixed"]).query)\n', [], False),
            ('known', prefix + 'args,extras=p.parse_known_args()\n'
             'cursor.execute(args.query)\ncursor.execute(extras[0])\n', [(5, 1), (6, 1)], False),
            ('partial', 'import argparse\ncursor.execute(input())\np=argparse.ArgumentParser()\n'
             'p.add_argument("--query",type=int)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-argparse-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='argparse')

    def test_argparse_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-argparse-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import argparse\np=argparse.ArgumentParser()\np.add_argument("--query")\n'
        unsafe = prefix + 'cursor.execute(p.parse_args().query)\n'
        clean = prefix + 'cursor.execute(p.parse_args(["--query","fixed"]).query)\n'
        suppressed = prefix + 'cursor.execute(p.parse_args().query)  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(4, 1)], 0), (unsafe, [(4, 1)], 1), (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                    output='json', expected=expected, cache=True, partial_label='argparse')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed argparse scans must create reusable cache entries')
        target.write_text('import argparse\ncursor.execute(input())\np=argparse.ArgumentParser()\n'
                          'p.add_argument("--query",type=int)\n', encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='argparse')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete argparse scan must not enter the completed cache')

    def test_while_precision_module_and_runner_keep_exact_sites_and_partial_findings(self):
        cases = (
            ('take-slots', 'import itertools\n'
             'rows=itertools.takewhile(lambda row:True,["fixed",input()])\n'
             'values=[row for row in rows]\ncursor.execute(values[0])\n'
             'cursor.execute(values[1])\ncursor.execute(len(values))\n', [(5, 1)], False),
            ('drop-slots', 'import itertools\n'
             'rows=itertools.dropwhile(lambda row:False,[input(),"fixed"])\n'
             'values=[row for row in rows]\ncursor.execute(values[0])\n'
             'cursor.execute(values[1])\ncursor.execute(len(values))\n', [(4, 1)], False),
            ('clear-prefix', 'import itertools,sys\nvalue=next(itertools.chain([input()]))\n'
             'def clear(row):\n global value\n value="fixed"\n return True\n'
             'rows=itertools.dropwhile(clear,itertools.chain(["first"],sys.stdin))\n'
             'next(rows,"fixed")\ncursor.execute(value)\n', [], False),
            ('partial', 'import itertools\ncursor.execute(input())\n'
             'rows=itertools.takewhile(opaque,[input()])\n'
             'values=[row for row in rows]\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-while-precision-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='while')

    def test_while_adapters_module_and_runner_keep_sites_and_partial_findings(self):
        cases = (
            ('take-text', 'import itertools,sys\n'
             'rows=itertools.takewhile(lambda line:True,sys.stdin)\n'
             'cursor.execute(next(rows))\n', [(3, 1)], False),
            ('drop-text', 'import itertools,sys\n'
             'rows=itertools.dropwhile(lambda line:False,sys.stdin)\n'
             'cursor.execute(next(rows))\n', [(3, 1)], False),
            ('take-stopped', 'import itertools\n'
             'rows=itertools.takewhile(lambda line:False,[input()])\n'
             'cursor.execute(next(rows,"SELECT 1"))\n', [], False),
            ('drop-exhausted', 'import itertools\n'
             'rows=itertools.dropwhile(lambda line:True,[input()])\n'
             'cursor.execute(next(rows,"SELECT 1"))\n', [], False),
            ('discarded-callback', 'import itertools\nvalue="fixed"\ndef remember(line):\n'
             ' global value\n value=line\n return True\n'
             'list(itertools.dropwhile(remember,[input()]))\ncursor.execute(value)\n',
             [(8, 1)], False),
            ('partial', 'import itertools,sys\ncursor.execute(input())\n'
             'rows=itertools.takewhile(opaque,sys.stdin)\n', [(2, 1)], True),
            ('binary-partial', 'import itertools,sys\ncursor.execute(input())\n'
             'rows=itertools.dropwhile(lambda line:False,sys.stdin.buffer)\n'
             'cursor.execute(next(rows).decode())\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-while-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial,
                            partial_label='callback' if name == 'binary-partial' else 'while')

    def test_while_adapters_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-while-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools,sys\nrows=itertools.takewhile(lambda line:True,sys.stdin)\n'
        unsafe = prefix + 'cursor.execute(next(rows))\n'
        clean = ('import itertools\nrows=itertools.takewhile(lambda line:False,[input()])\n'
                 'cursor.execute(next(rows,"SELECT 1"))\n')
        suppressed = prefix + 'cursor.execute(next(rows))  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                    output='json', expected=expected, cache=True, partial_label='while')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed while-adapter scans must create reusable cache entries')
        target.write_text('import itertools,sys\ncursor.execute(input())\n'
                          'rows=itertools.dropwhile(opaque,sys.stdin)\n', encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='while')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete while-adapter scan must not enter the completed cache')

    def test_compress_module_and_runner_keep_sites_selection_and_partial_findings(self):
        cases = (
            ('unsafe', 'import itertools,sys\nrows=itertools.compress(sys.stdin,[True])\n'
             'cursor.execute(next(rows))\n', [(3,1)], False, 'compress'),
            ('clean', 'import itertools\nrows=itertools.compress([input(),"SELECT 1"],[False,True])\n'
             'cursor.execute(next(rows))\n', [], False, 'compress'),
            ('partial', 'import itertools,sys\ncursor.execute(input())\n'
             'rows=itertools.compress(sys.stdin,opaque)\n', [(2,1)], True, 'compress'),
            ('takewhile', 'import itertools,sys\ncursor.execute(input())\n'
             'rows=itertools.takewhile(opaque,sys.stdin)\n', [(2,1)], True, 'takewhile'),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-compress-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial, label in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False,True):
                for output in ('json','sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label=label)

    def test_compress_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-compress-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools,sys\nrows=itertools.compress(sys.stdin,[True])\n'
        unsafe = prefix + 'cursor.execute(next(rows))\n'
        clean = ('import itertools\nrows=itertools.compress([input(),"SELECT 1"],[False,True])\n'
                 'cursor.execute(next(rows))\n')
        suppressed = prefix + 'cursor.execute(next(rows))  # ubs:ignore[python.taint.sql]\n'
        for index,(source,expected,hits) in enumerate((
                (unsafe,[(3,1)],0), (unsafe,[(3,1)],1), (clean,[],0), (suppressed,[],0))):
            with self.subTest(index=index):
                target.write_text(source,encoding='utf-8')
                report = self.zip_public_report(target,scratch / f'cache-{index}',meta=True,
                    output='json',expected=expected,cache=True,partial_label='compress')
                self.assertEqual(report['profile']['cache_hits'],hits,report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed compress scans must create reusable cache entries')
        target.write_text('import itertools,sys\ncursor.execute(input())\n'
                          'rows=itertools.compress(sys.stdin,opaque)\n',encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target,scratch / f'partial-{index}',meta=True,output='json',
                    expected=[(2,1)],partial=True,cache=True,partial_label='compress')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')),entries,
                                 'An incomplete compress scan must not enter the completed cache')

    def test_pathlib_module_and_runner_keep_sites_selection_and_partial_findings(self):
        predicate = "matched = any(marker in text for marker in ('allow',))\n"
        cases = (
            ('unsafe', 'from pathlib import Path\ntext = Path(input()).read_text()\n'
             + predicate + 'HttpResponse(text)\n', [(4, 1)], False),
            ('clean', "from pathlib import Path\ntext = Path('config.txt').read_text()\n"
             + predicate + 'HttpResponse(text)\n', [], False),
            ('partial', "from pathlib import Path\nHttpResponse(input())\npath = Path('config.txt')\n"
             'box = [path]\nconfigure(box)\ntext = path.read_text()\n' + predicate,
             [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-pathlib-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('HttpResponse(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial,
                            partial_label='pathlib', rule='python.taint.xss')

    def test_module_predicates_module_and_runner_keep_sites_and_partial_findings(self):
        suffix = ("for text in lines:\n"
                  "    matched = any(text.startswith(marker) for marker in ('allow', 'deny'))\n"
                  "    HttpResponse(text)\n")
        cases = (
            ('unsafe', 'from pathlib import Path\n'
             'lines = Path(input()).read_text().splitlines()\n' + suffix, [(5, 5)], False),
            ('clean', "from pathlib import Path\n"
             "lines = Path('config.txt').read_text().splitlines()\n" + suffix, [], False),
            ('partial', "from pathlib import Path\nHttpResponse(input())\n"
             "for text in Path('config.txt').read_text().splitlines():\n"
             "    saved = (text for unused in [0])\ntext = input()\nHttpResponse(next(saved))\n",
             [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-module-predicates-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('HttpResponse(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial,
                            partial_label='generator', rule='python.taint.xss')

    def test_pathlib_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-pathlib-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = ('from pathlib import Path\ntext = Path(input()).read_text()\n'
                  "matched = any(marker in text for marker in ('allow',))\n")
        unsafe = prefix + 'HttpResponse(text)\n'
        clean = ("from pathlib import Path\ntext = Path('config.txt').read_text()\n"
                 "matched = any(marker in text for marker in ('allow',))\nHttpResponse(text)\n")
        suppressed = prefix + 'HttpResponse(text)  # ubs:ignore[python.taint.xss]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(4, 1)], 0), (unsafe, [(4, 1)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                    output='json', expected=expected, cache=True, rule='python.taint.xss')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed pathlib scans must create reusable cache entries')
        target.write_text("from pathlib import Path\nHttpResponse(input())\npath = Path('config.txt')\n"
                          'box = [path]\nconfigure(box)\ntext = path.read_text()\n'
                          "matched = any(marker in text for marker in ('allow',))\n", encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='pathlib', rule='python.taint.xss')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete pathlib scan must not enter the completed cache')

    def test_pairwise_module_and_runner_keep_sites_selection_and_partial_findings(self):
        cases = (
            ('unsafe', 'import itertools,sys\nrows=itertools.pairwise(sys.stdin)\n'
             'pair=next(rows)\ncursor.execute(pair[0])\ncursor.execute(pair[1])\n',
             [(4, 1), (5, 1)], False),
            ('clean', 'import itertools,sys\n'
             'cursor.execute(next(itertools.pairwise(("SELECT 1","SELECT 2")))[0])\n'
             'cursor.execute("SELECT ?",(next(itertools.pairwise(sys.stdin))[1],))\n', [], False),
            ('helper', 'import itertools,sys\ndef pairs(values):\n'
             ' return itertools.pairwise(values)\nrows=pairs(("fixed",input(),"tail"))\n'
             'next(rows)\ncursor.execute(next(rows)[0])\n', [(6, 1)], False),
            ('partial', 'import itertools\ncursor.execute(input())\n'
             'rows=itertools.pairwise(opaque)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-pairwise-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='pairwise')

    def test_pairwise_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-pairwise-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools,sys\nrows=itertools.pairwise(sys.stdin)\n'
        unsafe = prefix + 'cursor.execute(next(rows)[1])\n'
        clean = ('import itertools\nrows=itertools.pairwise(("SELECT 1","SELECT 2"))\n'
                 'cursor.execute(next(rows)[1])\n')
        suppressed = prefix + 'cursor.execute(next(rows)[1])  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                    output='json', expected=expected, cache=True, partial_label='pairwise')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native pairwise scans must create reusable cache entries')
        target.write_text('import itertools\ncursor.execute(input())\nrows=itertools.pairwise(opaque)\n',
                          encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='pairwise')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete pairwise scan must not enter the completed cache')

    def test_batched_module_and_runner_keep_sites_selection_and_partial_findings(self):
        cases = (
            ('unsafe', 'import itertools,sys\nrows=itertools.batched(sys.stdin,2)\n'
             'batch=next(rows)\ncursor.execute(batch[0])\ncursor.execute(batch[1])\n',
             [(4, 1), (5, 1)], False),
            ('clean', 'import itertools,sys\n'
             'cursor.execute(next(itertools.batched(("SELECT 1","SELECT 2"),2))[0])\n'
             'cursor.execute("SELECT ?",(next(itertools.batched(sys.stdin,2))[1],))\n', [], False),
            ('helper', 'import itertools\ndef groups(values):\n'
             ' return itertools.batched(values,2)\nrows=groups(("fixed","tail",input()))\n'
             'next(rows)\ncursor.execute(next(rows)[0])\n', [(6, 1)], False),
            ('strict', 'import itertools\nrows=itertools.batched((input(),),2,strict=True)\n'
             'try:\n next(rows)\n cursor.execute(input())\nexcept ValueError:\n pass\n', [], False),
            ('partial', 'import itertools\ncursor.execute(input())\n'
             'rows=itertools.batched(opaque,2)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-batched-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='batched')

    def test_batched_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-batched-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools,sys\nrows=itertools.batched(sys.stdin,2)\n'
        unsafe = prefix + 'cursor.execute(next(rows)[1])\n'
        clean = ('import itertools\nrows=itertools.batched(("SELECT 1","SELECT 2"),2)\n'
                 'cursor.execute(next(rows)[1])\n')
        suppressed = prefix + 'cursor.execute(next(rows)[1])  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                    output='json', expected=expected, cache=True, partial_label='batched')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native batched scans must create reusable cache entries')
        target.write_text('import itertools\ncursor.execute(input())\nrows=itertools.batched(opaque,2)\n',
                          encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='batched')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete batched scan must not enter the completed cache')

    def test_zip_longest_module_and_runner_keep_sites_selection_and_partial_findings(self):
        cases = (
            ('unsafe', 'import itertools,sys\n'
             'row=next(itertools.zip_longest(sys.stdin,("fixed",)))\n'
             'cursor.execute(row[0])\ncursor.execute(row[1])\n', [(3, 1)], False),
            ('longer', 'import itertools\n'
             'rows=itertools.zip_longest(("fixed",),("fixed",input()),fillvalue="fixed")\n'
             'next(rows)\nrow=next(rows)\ncursor.execute(row[0])\ncursor.execute(row[1])\n',
             [(6, 1)], False),
            ('fill', 'import itertools\n'
             'row=next(itertools.zip_longest((),("fixed",),fillvalue=input()))\n'
             'cursor.execute(row[0])\ncursor.execute(row[1])\n', [(3, 1)], False),
            ('clean', 'import itertools,sys\n'
             'row=next(itertools.zip_longest(("SELECT 1",),("SELECT 2",),fillvalue=input()))\n'
             'cursor.execute(row[0])\ncursor.execute(row[1])\n'
             'cursor.execute("SELECT ?",(next(itertools.zip_longest(sys.stdin))[0],))\n', [], False),
            ('helper', 'import itertools\ndef longest(values,fill="fixed"):\n'
             ' return itertools.zip_longest(values,("fixed",),fillvalue=fill)\n'
             'cursor.execute(next(longest((),input()))[0])\n', [(4, 1)], False),
            ('partial', 'import itertools\ncursor.execute(input())\n'
             'rows=itertools.zip_longest(opaque)\n', [(2, 1)], True),
            ('callback', 'import itertools\n'
             'def mapper(value):\n cursor.execute(value)\n cursor.execute(input())\n return "fixed"\n'
             'rows=itertools.zip_longest(map(mapper,(input(),)),("fixed",))\n'
             'next(rows)\ncursor.execute(input())\n', [(3, 2)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-zip-longest-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial,
                            partial_label='callback frame lifetime' if name == 'callback' else 'zip_longest')

    def test_zip_longest_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-zip-longest-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools,sys\nrows=itertools.zip_longest(sys.stdin,("fixed",))\n'
        unsafe = prefix + 'cursor.execute(next(rows)[0])\n'
        clean = ('import itertools\nrows=itertools.zip_longest(("SELECT 1",),("SELECT 2",))\n'
                 'cursor.execute(next(rows)[0])\n')
        suppressed = prefix + 'cursor.execute(next(rows)[0])  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                    output='json', expected=expected, cache=True, partial_label='zip_longest')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native zip_longest scans must create reusable cache entries')
        target.write_text('import itertools\ncursor.execute(input())\nrows=itertools.zip_longest(opaque)\n',
                          encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='zip_longest')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete zip_longest scan must not enter the completed cache')

    def test_starmap_module_and_runner_keep_sites_selection_and_partial_findings(self):
        cases = (
            ('unsafe', 'import itertools, sys\n'
             'rows=itertools.starmap(lambda label,line:line,zip(["fixed"],sys.stdin))\n'
             'cursor.execute(next(rows))\n', [(3, 1)], False),
            ('clean', 'import itertools, sys\n'
             'rows=itertools.starmap(lambda line:"SELECT 1",zip(sys.stdin))\n'
             'cursor.execute(next(rows))\n', [], False),
            ('callback', 'import itertools\nvalue="fixed"\ndef remember(line):\n'
             ' global value\n value=line\n return "fixed"\n'
             'list(itertools.starmap(remember,[(input(),)]))\ncursor.execute(value)\n', [(8, 1)], False),
            ('partial', 'import itertools\ncursor.execute(input())\n'
             'rows=itertools.starmap(str,opaque)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-starmap-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='map')

    def test_starmap_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-starmap-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools, sys\nrows=itertools.starmap(str,zip(sys.stdin))\n'
        unsafe = prefix + 'cursor.execute(next(rows))\n'
        clean = ('import itertools, sys\nrows=itertools.starmap(lambda line:"SELECT 1",zip(sys.stdin))\n'
                 'cursor.execute(next(rows))\n')
        suppressed = prefix + 'cursor.execute(next(rows))  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                    output='json', expected=expected, cache=True, partial_label='map')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native starmap scans must create reusable cache entries')
        target.write_text('import itertools\ncursor.execute(input())\nrows=itertools.starmap(str,opaque)\n',
                          encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='map')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete starmap scan must not enter the completed cache')

    def test_chain_from_iterable_module_and_runner_keep_sites_selection_and_partial_findings(self):
        cases = (
            ('unsafe', 'import itertools, sys\ndef make(stream):\n'
             '    return itertools.chain.from_iterable((["SELECT 1"], stream))\nrows = make(sys.stdin)\n'
             'next(rows)\ncursor.execute(next(rows))\n', [(6, 1)], False),
            ('clean', 'import itertools, sys\n'
             'cursor.execute(next(itertools.chain.from_iterable((["SELECT 1"], sys.stdin))))\n'
             'cursor.execute(next(itertools.chain.from_iterable(()), "SELECT 1"))\n'
             'cursor.execute("SELECT ?", (next(itertools.chain.from_iterable((sys.stdin,))),))\n', [], False),
            ('partial', 'import itertools, sys\ncursor.execute(input())\n'
             'rows = itertools.chain.from_iterable(opaque)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-chain-from-iterable-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        report = self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='chain')
                        if output == 'json':
                            self.assertEqual((report['totals'] if meta else report)['critical'], len(expected), report)

    def test_chain_from_iterable_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-chain-from-iterable-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools, sys\nrows = itertools.chain.from_iterable((sys.stdin,))\n'
        unsafe = prefix + 'cursor.execute(next(rows))\n'
        clean = prefix + 'cursor.execute("SELECT ?", (next(rows),))\n'
        suppressed = prefix + 'cursor.execute(next(rows))  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1), (clean, [], 0),
                (suppressed, [], 0), (unsafe, [(3, 1)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True)
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed flattened iterator scans must create reusable cache entries')
        target.write_text('import itertools, sys\ncursor.execute(input())\n'
                          'rows = itertools.chain.from_iterable(opaque)\n', encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='chain')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'Incomplete flattened iterator scans must not enter the completed cache')

    def test_cycle_module_and_runner_preserve_sites_selection_and_partial_findings(self):
        cases = (
            ('stdin', 'import itertools, sys\ndef make(stream):\n'
             '    return itertools.cycle(stream)\nrows = make(sys.stdin)\n'
             'cursor.execute(next(rows))\n', [(5, 1)], False),
            ('replay', 'import itertools\nrows = itertools.cycle(("SELECT 1", input()))\n'
             'values = list(itertools.islice(rows, 4))\n'
             'cursor.execute(values[0])\ncursor.execute(values[1])\n'
             'cursor.execute(values[2])\ncursor.execute(values[3])\n', [(5, 1), (7, 1)], False),
            ('clean', 'import itertools, sys\n'
             'cursor.execute(next(itertools.cycle(()), "SELECT 1"))\n'
             'cursor.execute(next(itertools.cycle(("SELECT 1", input()))))\n'
             'cursor.execute("SELECT ?", (next(itertools.cycle(sys.stdin)),))\n', [], False),
            ('partial', 'import itertools\ncursor.execute(input())\n'
             'rows = itertools.cycle(opaque)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-cycle-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        report = self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='cycle')
                        if output == 'json':
                            self.assertEqual((report['totals'] if meta else report)['critical'], len(expected), report)

    def test_cycle_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-cycle-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import itertools, sys\nrows = itertools.cycle(sys.stdin)\n'
        unsafe = prefix + 'cursor.execute(next(rows))\n'
        clean = prefix + 'cursor.execute("SELECT ?", (next(rows),))\n'
        suppressed = prefix + 'cursor.execute(next(rows))  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1), (clean, [], 0),
                (suppressed, [], 0), (unsafe, [(3, 1)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True)
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native cycle scans must create reusable cache entries')
        target.write_text('import itertools\ncursor.execute(input())\n'
                          'rows = itertools.cycle(opaque)\n', encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='cycle')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete cycle scan must not enter the completed cache')

    def test_chain_islice_module_and_runner_preserve_sites_selection_and_partial_findings(self):
        cases = (
            ('unsafe', 'import itertools, sys\ndef make(stream):\n'
             '    return itertools.chain(["SELECT 1"], stream)\nrows = make(sys.stdin)\n'
             'next(rows)\ncursor.execute(next(rows))\n'
             'cursor.execute(next(itertools.islice(sys.stdin, 1)))\n', [(6, 1), (7, 1)], False),
            ('clean', 'import itertools, sys\n'
             'cursor.execute(next(itertools.chain(["SELECT 1"], sys.stdin)))\n'
             'cursor.execute(next(itertools.islice(sys.stdin, 0), "SELECT 1"))\n'
             'cursor.execute("SELECT ?", (next(itertools.chain(sys.stdin)),))\n', [], False),
            ('partial', 'import itertools, sys\ncursor.execute(input())\n'
             'rows = itertools.islice(sys.stdin, limit)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-chain-islice-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        report = self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='islice')
                        if output == 'json':
                            self.assertEqual((report['totals'] if meta else report)['critical'], len(expected), report)

    def test_chain_islice_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-chain-islice-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = ('import itertools, sys\n'
                  'rows = itertools.islice(itertools.chain(sys.stdin), 1)\n')
        unsafe = prefix + 'cursor.execute(next(rows))\n'
        clean = prefix + 'cursor.execute("SELECT ?", (next(rows),))\n'
        suppressed = prefix + 'cursor.execute(next(rows))  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1), (clean, [], 0),
                (suppressed, [], 0), (unsafe, [(3, 1)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True)
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed iterator-adapter scans must create reusable cache entries')
        target.write_text('import itertools, sys\ncursor.execute(input())\n'
                          'rows = itertools.islice(sys.stdin, limit)\n', encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='islice')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete iterator-adapter scan must not enter the completed cache')

    def test_native_text_sources_module_and_runner_keep_sites_and_completion(self):
        cases = (
            ('environment', 'import os\ntext = os.getenv("UBS_QUERY", "")\n'
             'if any(line for line in text.splitlines()):\n    cursor.execute(text)\n', [(4, 5)], False),
            ('stdin', 'import sys\ntext = sys.stdin.read()\n'
             'if any(line for line in text.splitlines()):\n    cursor.execute(text)\n', [(4, 5)], False),
            ('bound-query', 'import os\ntext = os.getenv("UBS_QUERY", "")\n'
             'if any(line for line in text.splitlines()):\n'
             '    cursor.execute("SELECT * FROM t WHERE name = ?", (text,))\n', [], False),
            ('zero-read', 'import sys\ntext = sys.stdin.read(0)\n'
             'any(line for line in text.splitlines())\ncursor.execute(text)\n', [], False),
            ('binary-boundary', 'import sys\ncursor.execute(input())\n'
             'text = sys.stdin.buffer.read()\n'
             'any(line for line in text.splitlines())\ncursor.execute(text)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-native-text-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        report = self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                            output=output, expected=expected, partial=partial, partial_label='opaque operand')
                        if output == 'json':
                            self.assertEqual((report['totals'] if meta else report)['critical'], len(expected), report)

    def test_native_text_source_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-native-text-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = ('import os\ntext = os.getenv("UBS_QUERY", "")\n'
                  'any(line for line in text.splitlines())\n')
        unsafe = prefix + 'cursor.execute(text)\n'
        clean = prefix + 'cursor.execute("SELECT 1")\n'
        suppressed = prefix + 'cursor.execute(text)  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(4, 1)], 0), (unsafe, [(4, 1)], 1), (clean, [], 0),
                (suppressed, [], 0), (unsafe, [(4, 1)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True)
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native text source scans must be reusable')
        target.write_text('import os\ncursor.execute(input())\n'
                          'text = os.getenv("UBS_QUERY", opaque)\n'
                          'any(line for line in text.splitlines())\n', encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                    expected=[(2, 1)], partial=True, cache=True, partial_label='opaque operand')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'Incomplete native source analysis must not enter the complete-result cache')

    def test_zip_module_and_runner_json_sarif_keep_sites_status_and_selection(self):
        prefix = 'import sys\nfor label, query in zip(["SELECT 1"], sys.stdin):\n'
        cases = (
            ('unsafe', prefix + '    cursor.execute(query)\n', [(3, 5)], False),
            ('clean-column', prefix + '    cursor.execute(label)\n', [], False),
            ('empty', 'import sys\nfor query, label in zip(sys.stdin, []):\n'
             '    cursor.execute(query)\n', [], False),
            ('partial', 'import sys\ncursor.execute(input())\n'
             'rows = zip(["SELECT 1"], sys.stdin, strict=True)\n', [(2, 1)], True),
            ('interrupted-row', 'import sys, csv\ncursor.execute(input())\n'
             'rows = zip(["safe", input()], csv.reader(sys.stdin))\ntry:\n    next(rows)\n'
             'except csv.Error:\n    cursor.execute(next(rows)[0])\n', [(2, 1)], True),
            ('restarted-stream', 'import sys\ncursor.execute(input())\n'
             'rows = zip(["safe", input()], sys.stdin)\nsys.stdin.read()\nlist(rows)\n'
             'sys.stdin.seek(0)\ncursor.execute(next(rows)[0])\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-zip-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                                               output=output, expected=expected, partial=partial)

    def test_zip_runner_cache_invalidation_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-zip-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import sys\nfor label, query in zip(["SELECT 1"], sys.stdin):\n'
        unsafe = prefix + '    cursor.execute(query)\n'
        clean = prefix + '    cursor.execute(label)\n'
        suppressed = prefix + '    cursor.execute(query)  # ubs:ignore\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 5)], 0), (unsafe, [(3, 5)], 1),
                (clean, [], 0), (suppressed, [], 0), (unsafe, [(3, 5)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True)
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native zip scans must create reusable cache entries')
        partial_sources = (
            'import sys\ncursor.execute(input())\n'
            'rows = zip(["SELECT 1"], sys.stdin, strict=True)\n',
            'import sys\ncursor.execute(input())\nrows = zip(["safe", input()], sys.stdin)\n'
            'sys.stdin.read()\nlist(rows)\nsys.stdin.seek(0)\ncursor.execute(next(rows)[0])\n',
        )
        for case, source in enumerate(partial_sources):
            target.write_text(source, encoding='utf-8')
            for index in range(2):
                with self.subTest(partial=case, attempt=index):
                    self.zip_public_report(target, scratch / f'partial-{case}-{index}', meta=True,
                                           output='json', expected=[(2, 1)], partial=True, cache=True)
                    self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                     'An incomplete native zip scan must not enter the completed cache')

    def test_mapped_stdin_module_and_runner_reports_keep_sites_and_selection(self):
        cases = (
            ('unsafe', 'import sys\nrows=map(str,sys.stdin)\n'
             'cursor.execute(next(rows))\n', [(3, 1)], False),
            ('clean-replacement', 'import sys\nrows=map(lambda line:"SELECT 1",sys.stdin)\n'
             'cursor.execute(next(rows))\n', [], False),
            ('partial', 'import sys\ncursor.execute(input())\n'
             'rows=map(unknown,sys.stdin)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-map-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                                               output=output, expected=expected, partial=partial,
                                               partial_label='map')

    def test_mapped_stdin_cache_edits_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-map-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import sys\nrows=map(str,sys.stdin)\n'
        unsafe = prefix + 'cursor.execute(next(rows))\n'
        clean = 'import sys\nrows=map(lambda line:"SELECT 1",sys.stdin)\ncursor.execute(next(rows))\n'
        suppressed = prefix + 'cursor.execute(next(rows))  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 1)], 0), (unsafe, [(3, 1)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True,
                                               output='json', expected=expected, cache=True,
                                               partial_label='map')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native map scans must create reusable cache entries')
        target.write_text('import sys\ncursor.execute(input())\nrows=map(unknown,sys.stdin)\n',
                          encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                                       expected=[(2, 1)], partial=True, cache=True, partial_label='map')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete native map scan must not enter the completed cache')

    def test_finite_filter_module_and_runner_reports_keep_sites_and_selection(self):
        cases = (
            ('predicate-write', 'value="safe"\ndef remember(row):\n global value\n value=row\n'
             ' return False\nlist(filter(remember,[input()]))\ncursor.execute(value)\n', [(7, 1)], False),
            ('rejected', 'value=next(filter(lambda row:False,[input()]),"safe")\n'
             'cursor.execute(value)\n', [], False),
            ('slots', 'rows=filter(None,["","safe",input()])\nvalues=list(rows)\n'
             'cursor.execute(values[0])\ncursor.execute(values[1])\n', [(4, 1)], False),
            ('stop-resume', 'value="safe"\ndef stop(row):\n global value\n value=row\n'
             ' raise StopIteration\nrows=filter(stop,[input(),"safe"])\n'
             'next(rows,"safe")\nfirst=value\nnext(rows,"safe")\nsecond=value\n'
             'cursor.execute(first)\ncursor.execute(second)\n', [(11, 1)], False),
            ('partial-owner', 'cursor.execute(input())\nclass Owner:\n def __del__(self):\n'
             '  global value\n  value=input()\nvalue="safe"\n'
             'list(filter(lambda row,held=Owner():True,[]))\ncursor.execute(value)\n', [(1, 1)], True),
            ('late-capture', 'cursor.execute(input())\nclass Owner:\n def __del__(self):\n'
             '  global value\n  value=input()\nvalue="safe"\ndef run():\n held="safe"\n'
             ' def predicate(row):\n  unused=held\n  return True\n rows=filter(predicate,[])\n'
             ' held=Owner()\nrun()\ncursor.execute(value)\n', [(1, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-finite-filter-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                                               output=output, expected=expected, partial=partial,
                                               partial_label='filter')

    def test_finite_filter_cache_invalidation_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-finite-filter-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = ('query="safe"\ndef remember(row):\n global query\n query=row\n return False\n'
                  'list(filter(remember,[input()]))\n')
        unsafe = prefix + 'cursor.execute(query)\n'
        clean = prefix + 'cursor.execute("safe")\n'
        suppressed = prefix + 'cursor.execute(query)  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(7, 1)], 0), (unsafe, [(7, 1)], 1),
                (clean, [], 0), (suppressed, [], 0), (unsafe, [(7, 1)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True, partial_label='filter')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed finite filter scans must create reusable cache entries')
        target.write_text('cursor.execute(input())\nrows=filter(unknown,[input()])\nnext(rows)\n',
                          encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                                       expected=[(1, 1)], partial=True, cache=True, partial_label='filter')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete finite filter scan must not enter the completed cache')

    def test_filtered_stdin_module_and_runner_reports_keep_sites_and_selection(self):
        cases = (
            ('text-join', 'import sys\nrows = filter(None, sys.stdin)\n'
             'query = "".join(rows)\ncursor.execute(query)\n', [(4, 1)], False),
            ('bytes-join', 'import sys\nrows = filter(None, sys.stdin.buffer)\n'
             'query = b"".join(rows).decode()\ncursor.execute(query)\n', [(4, 1)], False),
            ('helper', 'import sys\ndef select(stream):\n    return filter(None, stream)\n'
             'cursor.execute(next(select(sys.stdin)))\n', [(4, 1)], False),
            ('unused', 'import sys\nrows = filter(None, sys.stdin)\n'
             'cursor.execute("SELECT 1")\n', [], False),
            ('partial', 'import sys\ncursor.execute(input())\n'
             'rows = filter(predicate, sys.stdin)\n', [(2, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-filter-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                                               output=output, expected=expected, partial=partial,
                                               partial_label='filter')

    def test_filtered_stdin_cache_invalidation_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-filter-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import sys\nrows = filter(None, sys.stdin)\nquery = "".join(rows)\n'
        unsafe = prefix + 'cursor.execute(query)\n'
        clean = prefix + 'cursor.execute("SELECT 1")\n'
        suppressed = prefix + 'cursor.execute(query)  # ubs:ignore[python.taint.sql]\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(4, 1)], 0), (unsafe, [(4, 1)], 1),
                (clean, [], 0), (suppressed, [], 0), (unsafe, [(4, 1)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True, partial_label='filter')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed native filter scans must create reusable cache entries')
        target.write_text('import sys\ncursor.execute(input())\n'
                          'rows = filter(predicate, sys.stdin)\n', encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                self.zip_public_report(target, scratch / f'partial-{index}', meta=True, output='json',
                                       expected=[(2, 1)], partial=True, cache=True, partial_label='filter')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'An incomplete native filter scan must not enter the completed cache')

    def test_enumerated_stdin_module_and_runner_reports_keep_sites_and_selection(self):
        prefix = ('import sys\ndef rows():\n    return enumerate(sys.stdin, start=7)\n'
                  'pending = rows()\nalias = iter(pending)\n'
                  'index, query = next(alias, (0, "SELECT 1"))\n')
        cases = (
            ('unsafe', prefix + 'cursor.execute(query)\n', [(7, 1)], False, 'enumerate'),
            ('clean-index', prefix + 'cursor.execute(index)\n', [], False, 'enumerate'),
            ('partial', 'import sys\ncursor.execute(input())\n'
             'rows = enumerate(sys.stdin, start=opaque)\n', [(2, 1)], True, 'enumerate'),
            ('restarted-stream', 'import sys\ncursor.execute(input())\n'
             'rows = enumerate(sys.stdin)\nsys.stdin.read()\nfor index, row in rows:\n    pass\n'
             'sys.stdin.seek(0)\ncursor.execute(next(rows)[1])\n', [(2, 1)], True, 'zip cursor'),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-enumeration-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='formats-', dir=artifacts))
        for name, source, expected, partial, reason in cases:
            project = scratch / name
            project.mkdir()
            target = project / 'view.py'
            target.write_text(source, encoding='utf-8')
            (project / 'unselected.py').write_text('cursor.execute(input())\n', encoding='utf-8')
            for meta in (False, True):
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, meta=meta, output=output):
                        self.zip_public_report(target, project / f'{meta}-{output}', meta=meta,
                                               output=output, expected=expected, partial=partial,
                                               partial_label=reason)

    def test_enumerated_stdin_cache_invalidation_suppression_and_partial_nonreuse(self):
        artifacts = ROOT / 'test-suite/artifacts/python-enumeration-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        prefix = 'import sys\nfor index, query in enumerate(sys.stdin, start=7):\n'
        unsafe = prefix + '    cursor.execute(query)\n'
        clean = prefix + '    cursor.execute(index)\n'
        suppressed = prefix + '    cursor.execute(query)  # ubs:ignore\n'
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(3, 5)], 0), (unsafe, [(3, 5)], 1),
                (clean, [], 0), (suppressed, [], 0), (unsafe, [(3, 5)], 1))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = self.zip_public_report(target, scratch / f'cache-{index}', meta=True, output='json',
                                               expected=expected, cache=True)
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Completed stdin enumeration scans must create reusable cache entries')
        partial_sources = (
            ('import sys\ncursor.execute(input())\n'
             'rows = enumerate(sys.stdin, start=opaque)\n', 'enumerate'),
            ('import sys\ncursor.execute(input())\nrows = enumerate(sys.stdin)\n'
             'sys.stdin.read()\nfor index, row in rows:\n    pass\n'
             'sys.stdin.seek(0)\ncursor.execute(next(rows)[1])\n', 'zip cursor'),
        )
        for case, (source, reason) in enumerate(partial_sources):
            target.write_text(source, encoding='utf-8')
            for index in range(2):
                with self.subTest(partial=case, attempt=index):
                    self.zip_public_report(target, scratch / f'partial-{case}-{index}', meta=True, output='json',
                                           expected=[(2, 1)], partial=True, cache=True, partial_label=reason)
                    self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                     'An incomplete enumeration scan must not enter the completed cache')

    def test_callable_stdin_iterator_json_and_sarif(self):
        prefix = ('import sys\ndef make(read):\n    return iter(read, "")\n'
                  'rows = make(sys.stdin.readline)\n')
        cases = (
            (prefix + 'cursor.execute(next(rows))\n', [5], 'ok', 1),
            (prefix + "cursor.execute('SELECT ?', (next(rows),))\n", [], 'ok', 0),
            ('import sys\ncursor.execute(input())\n'
             'rows = iter(sys.stdin.readline, Sentinel())\n', [2], 'partial', 2),
        )
        for source, expected_lines, status, exit_code in cases:
            with temporary_directory(prefix='ubs-calliter-cli-') as directory:
                path = Path(directory) / 'view.py'
                path.write_text(source, encoding='utf-8')
                for output in ('json', 'sarif'):
                    with self.subTest(source=source, format=output):
                        result = subprocess.run(
                            [str(ROOT / 'ubs'), str(path), '--only=python', '--ci', f'--format={output}'],
                            cwd=directory, env=dict(os.environ, UBS_NO_AUTO_UPDATE='1', UBS_NO_CACHE='1'),
                            capture_output=True, text=True, timeout=180)
                        self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
                        report = json.loads(result.stdout)
                        if output == 'json':
                            self.assertEqual(report.get('status'), status, report)
                            findings = [finding for finding in report.get('findings', [])
                                        if finding['rule_id'] in {'py.taint.sql', 'python.taint.sql'}]
                            lines = [finding['line'] for finding in findings]
                        else:
                            findings = [finding for run in report['runs'] for finding in run.get('results', [])
                                        if finding['ruleId'] in {'py.taint.sql', 'python.taint.sql'}]
                            lines = [finding['locations'][0]['physicalLocation']['region']['startLine']
                                     for finding in findings]
                            successful = [invocation.get('executionSuccessful') for run in report['runs']
                                          for invocation in run.get('invocations', [])]
                            # Complete SARIF may omit invocations; partial runs
                            # must explicitly report unsuccessful execution.
                            if status == 'ok':
                                self.assertTrue(all(value is True for value in successful), report)
                            else:
                                self.assertTrue(successful, report)
                                self.assertTrue(all(value is False for value in successful), report)
                        self.assertEqual(lines, expected_lines, report)

    def test_readinto_json_and_sarif(self):
        prefix = ('import sys\ndef fill(buffer):\n    sys.stdin.buffer.readinto(buffer)\n'
                  'buffer = bytearray(64)\nfill(buffer)\n')
        cases = ((prefix + 'cursor.execute(buffer.decode())\n', True),
                 (prefix + "cursor.execute('SELECT ?', (buffer.decode(),))\n", False),
                 ('import sys\nbuffer = bytearray()\nsys.stdin.buffer.readinto(buffer)\n'
                  'cursor.execute(buffer.decode())\n', False))
        for source, expected in cases:
            with temporary_directory(prefix='ubs-readinto-cli-') as directory:
                path = Path(directory) / 'view.py'
                path.write_text(source, encoding='utf-8')
                for output in ('json', 'sarif'):
                    with self.subTest(source=source, format=output):
                        result = subprocess.run(
                            [str(ROOT / 'ubs'), str(path), '--only=python', '--ci', f'--format={output}'],
                            cwd=directory, env=dict(os.environ, UBS_NO_AUTO_UPDATE='1', UBS_NO_CACHE='1'),
                            capture_output=True, text=True, timeout=180)
                        self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
                        report = json.loads(result.stdout)
                        if output == 'json':
                            self.assertEqual(report.get('status'), 'ok', report)
                            findings = [finding for finding in report.get('findings', [])
                                        if finding['rule_id'] in {'py.taint.sql', 'python.taint.sql'}]
                            lines = [finding['line'] for finding in findings]
                        else:
                            findings = [finding for run in report['runs'] for finding in run.get('results', [])
                                        if finding['ruleId'] in {'py.taint.sql', 'python.taint.sql'}]
                            lines = [finding['locations'][0]['physicalLocation']['region']['startLine']
                                     for finding in findings]
                        self.assertEqual(lines, [6] if expected else [], report)

    def test_runner_emits_taint_findings_and_safe_parameter_control(self):
        for code, expected in (("q=html.escape(input())\ncursor.execute(q)\n", True),
                               ("q=input()\ncursor.execute('select %s', (q,))\n", False),
                               ("import os\ncursor.execute('SELECT ' + os.getenv('UBS_INPUT'))\n", True),
                               ("from os import environ as values\ncursor.execute('SELECT ' + values['UBS_INPUT'])\n", True),
                               ("import os\ncursor.execute('SELECT %s', (os.getenv('UBS_INPUT'),))\n", False),
                               ("import sys\ncursor.execute('SELECT ' + sys.stdin.read())\n", True),
                               ("from sys import stdin as stream\ncursor.execute(stream.readline())\n", True),
                               ("import sys\ncursor.execute(sys.stdin.buffer.read().decode())\n", True),
                               ("import sys\nbuffer=bytearray(64)\nsys.stdin.buffer.readinto(buffer)\n"
                                "cursor.execute(buffer.decode())\n", True),
                               ("import sys\ndef fill(buffer):\n    sys.stdin.buffer.readinto1(buffer)\n"
                                "buffer=bytearray(64)\nfill(buffer)\ncursor.execute(buffer.decode())\n", True),
                               ("import sys\nbuffer=bytearray(64)\nsys.stdin.buffer.readinto(buffer)\n"
                                "cursor.execute('SELECT ?', (buffer.decode(),))\n", False),
                               ("import sys\nfor line in sys.stdin:\n    cursor.execute(line)\n", True),
                               ("import sys\nargs = (sys.stdin,)\ncursor.execute(next(*args))\n", True),
                               ("import sys\ncursor.execute('SELECT %s', (sys.stdin.read(),))\n", False),
                               ("import sys\ncursor.execute(sys.stdin.read(0))\n", False),
                               ("import sys\ncursor.execute(sys.stdin.encoding)\n", False),
                               ("import json, sys\ncursor.execute(json.load(sys.stdin)['query'])\n", True),
                               ("import tomllib, sys\ncursor.execute(tomllib.load(sys.stdin.buffer)['query'])\n", True),
                               ("import json, sys\ncursor.execute('SELECT %s', (json.load(sys.stdin)['query'],))\n", False),
                               ("import tomllib, sys\ncursor.execute('SELECT %s', (tomllib.load(sys.stdin.buffer)['query'],))\n", False),
                               ("import json, sys\narguments={'fp':sys.stdin}\n"
                                "cursor.execute(json.load(**arguments)['query'])\n", True),
                               ("import csv, sys\ncursor.execute(next(csv.reader(sys.stdin))[0])\n", True),
                               ("import csv, sys\ncursor.execute(next(csv.DictReader(sys.stdin))['query'])\n", True),
                               ("import csv, sys\nfor row in csv.reader(sys.stdin):\n    cursor.execute(row[0])\n", True),
                               ("import csv, sys\ncursor.execute(csv.DictReader(sys.stdin).fieldnames[0])\n", True),
                               ("import csv, sys\ncursor.execute('SELECT ?', (next(csv.reader(sys.stdin))[0],))\n", False),
                               ("import csv, sys\nrows=csv.reader(sys.stdin)\nnext(rows)\ncursor.execute(rows.line_num)\n", False),
                               ("import csv, io\ncursor.execute(next(csv.reader(io.StringIO('SELECT 1')))[0])\n", False),
                               ("from json import load\nimport sys\nload=lambda stream: {'query':'SELECT 1'}\n"
                                "cursor.execute(load(sys.stdin)['query'])\n", False),
                               ("from . import json\nimport sys\ncursor.execute(json.load(sys.stdin)['query'])\n", False),
                               ("match request.get_json():\n    case {**rest}:\n        cursor.execute(rest['query'])\n", True),
                               ("match cursor.execute:\n    case execute:\n        execute(input())\n", True),
                               ("match request.get_json():\n    case {**rest}:\n        cursor.execute('select %s', (rest,))\n", False),
                               ("q='safe'\nmatch payload:\n    case _ if (q := input()) and False:\n        pass\n"
                                "    case _:\n        cursor.execute(q)\n", True),
                               ("match payload:\n    case _ if False:\n        cursor.execute(input())\n", False)):
            with self.subTest(code=code), temporary_directory(prefix='ubs-taint-e2e-') as tmp:
                path = Path(tmp) / 'view.py'
                path.write_text(code)
                env = dict(os.environ, UBS_NO_AUTO_UPDATE='1', UBS_SKIP_SIZE_CHECK='1')
                result = subprocess.run([str(ROOT / 'ubs'), str(path), '--only=python', '--ci', '--format=json'],
                                        cwd=tmp, env=env, capture_output=True, text=True, timeout=180)
                self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report.get('status'), 'ok', result.stdout + result.stderr)
                # Inspect rule IDs, not general critical counts (other detectors
                # may independently report the deliberately unsafe source).
                def rules(value):
                    found = set()
                    if isinstance(value, dict):
                        for key, item in value.items():
                            if key in {'rule', 'rule_id', 'ruleId', 'id'} and isinstance(item, str):
                                found.add(item)
                            found.update(rules(item))
                    elif isinstance(value, list):
                        for item in value:
                            found.update(rules(item))
                    return found
                ids = rules(report)
                self.assertEqual(bool(ids & {'py.taint.sql', 'python.taint.sql'}), expected, report)


class SavedEnvironmentMethodProvenanceTests(SourceTest):
    def test_saved_environ_and_argv_bound_methods_reach_all_domains_with_witness(self):
        witness = subprocess.run(
            [sys.executable, '-c',
             'import os, sys; '
             'g = os.environ.get; gb = os.environb.get; p = sys.argv.pop; '
             'd = {"UBS_W": "clean"}; cg = d.get; '
             'print(g("UBS_W"), gb(b"UBS_W").decode(), p(), cg("UBS_W"))',
             'ARG_TAINT'],
            env={**os.environ, 'UBS_W': 'ENV_TAINT'},
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(witness.returncode, 0, witness.stdout + witness.stderr)
        self.assertEqual(witness.stdout.strip(), 'ENV_TAINT ENV_TAINT ARG_TAINT clean')

        sinks = (
            ("os.system(value)", 'command'),
            ("eval(value)", 'eval'),
            ("cursor.execute('SELECT ' + value)", 'sql'),
            ("HttpResponse(value)", 'xss'),
            ("requests.get(value)", 'ssrf'),
        )
        for setup, expr in (
            ("import os, requests\ng = os.environ.get\n", "g('UBS_W')"),
            ("import os, requests\ng = os.environ.pop\n", "g('UBS_W', 'safe')"),
            ("import os, requests\ng = os.environ.setdefault\n", "g('UBS_W', 'safe')"),
            ("import os, requests\ng = os.environ.copy\n", "g()['UBS_W']"),
            ("import os, requests\ng = os.environb.get\n", "g(b'UBS_W').decode()"),
            ("from os import environ\nimport os, requests\ng = environ.get\n", "g('UBS_W')"),
            ("from os import environb\nimport os, requests\ng = environb.get\n", "g(b'UBS_W').decode()"),
            ("import os, sys, requests\np = sys.argv.pop\n", "p()"),
            ("from sys import argv\nimport os, requests\np = argv.pop\n", "p()"),
            ("import os, requests\ndef read(fn):\n    return fn('UBS_W')\n", "read(os.environ.get)"),
            ("import os, requests\ndef read(fn=os.environ.get):\n    return fn('UBS_W')\n", "read()"),
        ):
            for sink, rule in sinks:
                with self.subTest(expr=expr, sink=sink):
                    self.assert_rules(setup + f"value = {expr}\n{sink}\n", rule)
        self.assert_rules("import os\ng = os.environ.values\nfor v in g():\n    eval(v)\n", 'eval')
        self.assert_rules("import os\ng = os.environ.items\nfor k, v in g():\n    eval(v)\n", 'eval')

    def test_saved_environ_method_controls_and_sanitizers_stay_clean(self):
        self.assert_rules('''
            import os, html, shlex
            local_map = {"UBS_W": "safe"}
            g = local_map.get
            eval(g("UBS_W"))
            env_get = os.environ.get
            cursor.execute("SELECT %s", (env_get("UBS_W"),))
            os.system("echo " + shlex.quote(env_get("UBS_W")))
            HttpResponse(html.escape(env_get("UBS_W")))
        ''')
        self.assert_rules("from .os import environ\ng = environ.get\neval(g('UBS_W'))\n")
        self.assert_rules("import os, html\ng = os.environ.get\neval(html.escape(g('UBS_W')))\n", 'eval')


class StdinContextUnpackAndReducerTests(SourceTest):
    def test_stdin_context_manager_unpack_reducers_and_genexpr_with_witness(self):
        witness_script = (
            "import io, sys\n"
            "raw = 'line1\\nline2\\n'\n"
            "sys.stdin = io.StringIO(raw)\n"
            "with sys.stdin as s:\n"
            "    a, *rest = s\n"
            "sys.stdin = io.StringIO(raw); s1 = sorted(sys.stdin)\n"
            "sys.stdin = io.StringIO(raw); s2 = set(sys.stdin)\n"
            "sys.stdin = io.StringIO(raw); s3 = [x.strip() for x in (l for l in sys.stdin)]\n"
            "sys.stdin = io.StringIO(raw); z = sys.stdin.read(0)\n"
            "print(a.strip(), rest[0].strip(), len(s1), len(s2), s3, repr(z))\n"
        )
        witness = subprocess.run(
            [sys.executable, '-c', witness_script],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(witness.returncode, 0, witness.stdout + witness.stderr)
        self.assertEqual(witness.stdout.strip(), "line1 line2 2 2 ['line1', 'line2'] ''")

        for source in (
            "import sys\nwith sys.stdin as s:\n    eval(s.read())\n",
            "import sys\nwith sys.stdin.buffer as b:\n    eval(b.read())\n",
            "import sys\nwith sys.stdin.buffer.raw as r:\n    eval(r.read())\n",
            "import sys\nwith sys.__stdin__ as s:\n    eval(s.readline())\n",
            "import sys\ndef read_it(stream):\n    with stream as s:\n        return s.read()\neval(read_it(sys.stdin))\n",
            "import sys\na, b = sys.stdin\neval(a)\n",
            "import sys\na, b = sys.stdin\neval(b)\n",
            "import sys\nfirst, *rest = sys.stdin\neval(rest[0])\n",
            "import sys\na, *rest = sys.stdin.buffer\neval(rest[0])\n",
            "import sys\n[a, b] = sys.stdin\neval(a)\n",
            "import sys\n(a, (b, *c)) = ('x', sys.stdin)\neval(b)\n",
            "import sys\ns = set(sys.stdin)\nfor x in s:\n    eval(x)\n",
            "import sys\ns = frozenset(sys.stdin)\nfor x in s:\n    eval(x)\n",
            "import sys\nd = dict.fromkeys(sys.stdin)\nfor k in d:\n    eval(k)\n",
            "import sys\nfor line in sorted(sys.stdin):\n    eval(line)\n",
            "import sys\nfor line in sorted(sys.stdin, reverse=True):\n    eval(line)\n",
            "import sys\neval(min(sys.stdin))\n",
            "import sys\neval(max(sys.stdin))\n",
            "import sys\nfor line in (x.strip() for x in sys.stdin):\n    eval(line)\n",
            "import sys\na, *rest = iter(sys.stdin.readline, '')\neval(a)\n",
            "import sys\na, *rest = map(str.strip, sys.stdin)\neval(a)\n",
            "import sys\na, *rest = filter(None, sys.stdin)\neval(a)\n",
        ):
            with self.subTest(source=source):
                self.assert_rules(source, 'eval')

    def test_stdin_context_unpack_and_reducer_clean_controls_and_boundaries(self):
        for clean in (
            "import sys\nwith sys.stdin as s:\n    eval(s.read(0))\n",
            "import io\nwith io.StringIO('safe') as s:\n    eval(s.read())\n",
            "import sys, html\na, *rest = map(html.escape, sys.stdin)\nHttpResponse(a)\n",
            "s = set(['safe'])\nfor x in s:\n    eval(x)\n",
            "for x in sorted(['safe']):\n    eval(x)\n",
            "import sys, html, shlex, os\nwith sys.stdin as s:\n    v = s.read()\n"
            "cursor.execute('SELECT %s', (v,))\nos.system('echo ' + shlex.quote(v))\nHttpResponse(html.escape(v))\n",
        ):
            with self.subTest(clean=clean):
                self.assert_rules(clean)

        for partial in (
            "import sys\nasync def f():\n    async with sys.stdin as s:\n        eval(s.read())\n",
            "import sys\nstream = sys.stdin if cond else other()\nwith stream as s:\n    eval(s.read())\n",
            "import sys\nclass X: pass\nX.__enter__ = lambda self: self\nwith sys.stdin as s:\n    eval(s.read())\n",
            "import sys\nfor line in sorted(sys.stdin, key=len):\n    eval(line)\n",
            "import sys\n(i, a), *rest = enumerate(sys.stdin)\neval(a)\n",
        ):
            with self.subTest(partial=partial):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(partial)


class ContextManagedAndUnpackedStdinParserTests(SourceTest):
    def test_context_managed_and_unpacked_stdin_parsers_with_witness(self):
        j_witness = subprocess.run(
            [sys.executable, '-c', 'import json, sys\nwith sys.stdin as f:\n    print(json.load(f)["k"])\n'],
            input='{"k": "JSON_TAINT"}', capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(j_witness.returncode, 0, j_witness.stderr)
        self.assertEqual(j_witness.stdout.strip(), 'JSON_TAINT')

        t_witness = subprocess.run(
            [sys.executable, '-c', 'import tomllib, sys\nwith sys.stdin.buffer as f:\n    print(tomllib.load(f)["k"])\n'],
            input=b'k = "TOML_TAINT"\n', capture_output=True, timeout=15,
        )
        self.assertEqual(t_witness.returncode, 0, t_witness.stderr)
        self.assertEqual(t_witness.stdout.decode().strip(), 'TOML_TAINT')

        c_witness = subprocess.run(
            [sys.executable, '-c', 'import csv, sys; a, *rest = csv.reader(sys.stdin); print(a[0], rest[0][0])'],
            input='c1,c2\nc3,c4\n', capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(c_witness.returncode, 0, c_witness.stderr)
        self.assertEqual(c_witness.stdout.strip(), 'c1 c3')

        for source in (
            "import json, sys\nwith sys.stdin as f:\n    d = json.load(f)\neval(d['k'])\n",
            "import json, sys\nwith sys.stdin as f:\n    d = json.load(f)\n    eval(d['k'])\n",
            "import json, sys\nload = json.load\nwith sys.stdin as f:\n    eval(load(f)['k'])\n",
            "import json, sys\ndef parse(s):\n    return json.load(s)\nwith sys.stdin as f:\n    eval(parse(f)['k'])\n",
            "import tomllib, sys\nwith sys.stdin.buffer as f:\n    d = tomllib.load(f)\neval(d['k'])\n",
            "import tomllib, sys\nwith sys.stdin.buffer as f:\n    d = tomllib.load(f)\n    eval(d['k'])\n",
            "import tomllib, sys\nwith sys.stdin.buffer.raw as f:\n    eval(tomllib.load(f)['k'])\n",
            "import csv, sys\nwith sys.stdin as f:\n    for row in csv.reader(f):\n        eval(row[0])\n",
            "import csv, sys\nwith sys.stdin as f:\n    r = csv.DictReader(f)\n    eval(r.fieldnames[0])\n",
            "import csv, sys\na, *rest = csv.reader(sys.stdin)\neval(a[0])\n",
            "import csv, sys\na, *rest = csv.DictReader(sys.stdin)\neval(a['k'])\n",
            "import csv, sys\nfor row in sorted(csv.reader(sys.stdin)):\n    eval(row[0])\n",
            "import csv, sys\neval(min(csv.reader(sys.stdin))[0])\n",
        ):
            with self.subTest(source=source):
                self.assert_rules(source, 'eval')

        for clean in (
            "import tomllib, sys\nwith sys.stdin as f:\n    d = tomllib.load(f)\neval(d)\n",
            "import json, io\nwith io.StringIO('{\"k\": \"safe\"}') as f:\n    eval(json.load(f)['k'])\n",
            "import csv, sys\ns = set(csv.reader(sys.stdin))\neval(s)\n",
            "import json, sys, html\nwith sys.stdin as f:\n    d = json.load(f)\n"
            "cursor.execute('SELECT %s', (d['k'],))\nHttpResponse(html.escape(d['k']))\n",
        ):
            with self.subTest(clean=clean):
                self.assert_rules(clean)

        for partial in (
            "import json, sys\nwith sys.stdin as f:\n    eval(input())\n    d = json.load(f)\n    eval(d)\n",
            "import json, sys\nfor _ in range(2):\n    with sys.stdin as f:\n        d = json.load(f)\n        eval(d)\n",
            "import json, sys\nwith sys.stdin as f:\n    d = json.load(f, object_hook=hook)\n    eval(d)\n",
        ):
            with self.subTest(partial=partial):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(partial)


if __name__ == '__main__':
    unittest.main(verbosity=2)
