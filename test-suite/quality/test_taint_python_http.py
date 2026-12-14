"""Source-only HTTP destination regressions; no fixture makes network calls."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import time
import unittest

from test_taint_python_dataflow import ROOT, SourceTest
from ubs_core.analyzers import taint_py
from ubs_core.io import temporary_directory
from ubs_core.registry import RunContext


class HTTPDestinationTests(SourceTest):
    def setUp(self):
        self.started = time.monotonic()
        print(f'[{self.id()}] RUN', flush=True)

    def tearDown(self):
        print(f'[{self.id()}] END ({time.monotonic() - self.started:.3f}s)', flush=True)

    def test_convenience_methods_track_only_url(self):
        for module in ('requests', 'requests.api', 'httpx'):
            for method in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options'):
                with self.subTest(module=module, method=method):
                    call = f'{module}.{method}'
                    self.assert_rules(f'import {module}\n{call}(input())\n', 'ssrf')
                    self.assert_rules(f'import {module}\n{call}(url=input())\n', 'ssrf')
                    self.assert_rules(f'''import {module}
{call}('https://example.invalid', params={{'q': input()}}, headers={{'X-Value': input()}})
''')
        for module in ('requests', 'httpx'):
            self.assert_rules(f"import {module}\n{module}.post('https://example.invalid', data=input())\n")
            self.assert_rules(f"import {module}\n{module}.post('https://example.invalid', json={{'q': input()}})\n")

    def test_method_argument_is_not_the_destination(self):
        for call in ('requests.request', 'requests.api.request', 'httpx.request', 'httpx.stream'):
            module = call.rsplit('.', 1)[0]
            with self.subTest(call=call):
                self.assert_rules(f'import {module}\n{call}("GET", input())\n', 'ssrf')
                self.assert_rules(f'import {module}\n{call}("GET", url=input())\n', 'ssrf')
                self.assert_rules(f'import {module}\n{call}(method="GET", url=input())\n', 'ssrf')
                self.assert_rules(f'import {module}\n{call}(input(), "https://example.invalid", data=input())\n')

    def test_imports_aliases_callable_alternatives_and_shadowing(self):
        self.assert_rules('from requests import get as fetch\nfetch(input())\n', 'ssrf')
        self.assert_rules('import httpx as client\nfetch = client.get\nfetch(input())\n', 'ssrf')
        self.assert_rules('''
            import requests
            import httpx
            fetch = requests.get if choose else httpx.get
            fetch(input())
        ''', 'ssrf')
        for source in (
            'def get(value):\n    return value\nget(input())\n',
            'cache.get(input())\n',
            'requests.get(input())\n',
            'import requests\nrequests = cache\nrequests.get(input())\n',
            'from requests import get\nget = unrelated\nget(input())\n',
            'import requests\ndef use(requests):\n    requests.get(input())\n',
        ):
            with self.subTest(source=source):
                self.assert_rules(source)

    def test_literal_and_opaque_argument_expansions(self):
        self.assert_rules('import requests\nrequests.request(*["GET", input()])\n', 'ssrf')
        self.assert_rules('import requests\nrequests.request(*[input(), "https://example.invalid"])\n')
        self.assert_rules('import httpx\nhttpx.request(**{"method": "GET", "url": input()})\n', 'ssrf')
        self.assert_rules('import httpx\nhttpx.get(**{"url": "https://example.invalid", "params": input()})\n')
        self.assert_rules('import requests\nrequests.request("GET", *input())\n', 'ssrf')
        self.assert_rules('import requests\nrequests.request(*input(), "https://example.invalid")\n', 'ssrf')
        self.assert_rules('import requests\nrequests.request("GET", "https://example.invalid", *input())\n')
        self.assert_rules('import requests\nrequests.get(**input())\n', 'ssrf')

    def test_local_helpers_defaults_and_callable_returns(self):
        findings = self.assert_rules('''
            import requests
            def fetch(destination):
                return requests.get(destination)
            def forward(value):
                return fetch(value)
            forward(input())
        ''', 'ssrf')
        self.assertEqual(findings[0]['line'], 3)
        self.assertIn('fetch()', findings[0]['message'])
        self.assertEqual(findings[0]['severity'], 'critical')
        self.assert_rules('''
            import requests
            def fetch(destination='https://example.invalid'):
                return requests.get(destination)
            fetch()
            fetch(destination='https://example.invalid/safe')
        ''')
        self.assert_rules('''
            import requests
            def choose():
                return requests.get
            choose()(input())
        ''', 'ssrf')

    def test_control_flow_and_reassignment(self):
        self.assert_rules('''
            import httpx
            target = input()
            if condition:
                target = 'https://example.invalid'
            httpx.get(target)
        ''', 'ssrf')
        self.assert_rules('import requests\ntarget = input()\ntarget = "https://example.invalid"\nrequests.get(target)\n')
        self.assert_rules('''
            import httpx
            def fetch(value):
                if again:
                    return fetch(value)
                return httpx.get(value)
            fetch(input())
        ''', 'ssrf')

    def test_other_domains_do_not_sanitize_a_destination(self):
        for expression in ('html.escape(input())', 'shlex.quote(input())', 'urllib.parse.quote(input())'):
            with self.subTest(expression=expression):
                self.assert_rules(f'import requests, html, shlex, urllib.parse\nrequests.get({expression})\n', 'ssrf')

    @staticmethod
    def url_guard_source(condition='parsed.scheme == "https" and parsed.hostname in HOSTS'):
        return f'''import requests
from urllib.parse import urlparse
HOSTS = {{"api.example.com", "images.example.com"}}
def approved(target):
    if not target:
        return False
    parsed = urlparse(target)
    return {condition}
'''

    def test_exact_url_guard_and_terminating_validator(self):
        source = self.url_guard_source()
        self.assert_rules(source + '''
target = input()
if not approved(target):
    raise ValueError("blocked")
requests.get(target)
''')
        self.assert_rules(source + '''
def validate(target):
    if not approved(target):
        raise ValueError("blocked")
    return target
def forward(target):
    return validate(target)
requests.get(forward(input()))
''')
        self.assert_rules(source + '''
target = input()
if approved(target):
    requests.get(target)
''')

    def test_helper_url_guard_preserves_parser_binding_and_failure_paths(self):
        validator = '''
def validate(target):
    if not approved(target):
        raise ValueError("blocked")
    return target
'''
        for body, rules in (
            ('return validate(target)', ()),
            ('checked = validate(target)\n    return checked', ()),
            ('validate(target)\n    return input()', ('ssrf',)),
            ('try:\n        return validate(target)\n    except ValueError:\n        return target', ('ssrf',)),
        ):
            with self.subTest(body=body):
                self.assert_rules(self.url_guard_source() + validator +
                                  '\ndef forward(target):\n    ' + body +
                                  '\nrequests.get(forward(input()))\n', *rules)
        # A restored module binding must not certify the earlier call made
        # while the parser was replaced.
        self.assert_rules(self.url_guard_source() + validator + '''
saved_parser = urlparse
urlparse = unknown_parser
requests.get(validate(input()))
urlparse = saved_parser
''', 'ssrf')
        # A same-named closure is a different binding from the module import.
        self.assert_rules('''
import requests
from urllib.parse import urlparse
HOSTS = {"api.example.com"}
def forward(target, parser):
    urlparse = parser
    def approved(value):
        parsed = urlparse(value)
        return parsed.scheme == "https" and parsed.hostname in HOSTS
    if not approved(target):
        raise ValueError("blocked")
    return target
requests.get(forward(input(), unknown_parser))
''', 'ssrf')

    def test_url_guard_requires_both_exact_checks_and_a_real_parser(self):
        suffix = '''
target = input()
if not approved(target):
    raise ValueError("blocked")
requests.get(target)
'''
        for condition in (
            'parsed.scheme == "http" and parsed.hostname in HOSTS',
            'parsed.scheme == "https" or parsed.hostname in HOSTS',
            'parsed.scheme == "https" and parsed.hostname not in HOSTS',
            'parsed.scheme == "https" and parsed.hostname.startswith("api.example.com")',
            'parsed.hostname in HOSTS',
        ):
            with self.subTest(condition=condition):
                self.assert_rules(self.url_guard_source(condition) + suffix, 'ssrf')
        for alteration in (
            '\nHOSTS.add(input())\n',
            '\nHOSTS = {input()}\n',
            '\nother = HOSTS\nother.add(input())\n',
            '\nopaque(HOSTS)\n',
            '\nfrom config import HOSTS\n',
            '\nimport config as HOSTS\n',
            '\nglobals()["HOSTS"] = {input()}\n',
            '\nurlparse = unknown_parser\n',
            '\ndef approved(target):\n    return True\n',
        ):
            with self.subTest(alteration=alteration):
                self.assert_rules(self.url_guard_source() + alteration + suffix, 'ssrf')
        self.assert_rules(self.url_guard_source() + '''
urlparse = unknown_parser
def forward(urlparse):
    target = input()
    if not approved(target):
        raise ValueError("blocked")
    requests.get(target)
from urllib.parse import urlparse as stdlib_parser
forward(stdlib_parser)
''', 'ssrf')

    def test_url_guard_is_branch_value_and_domain_specific(self):
        for continuation, rule in (
            ('if not approved(target):\n    pass\nrequests.get(target)\n', 'ssrf'),
            ('if not approved(target):\n    raise ValueError()\ntarget = input()\nrequests.get(target)\n', 'ssrf'),
            ('try:\n    if not approved(target):\n        raise ValueError()\nexcept ValueError:\n    pass\nrequests.get(target)\n', 'ssrf'),
            ('if not approved(target):\n    raise ValueError()\neval(target)\n', 'eval'),
        ):
            with self.subTest(continuation=continuation):
                self.assert_rules(self.url_guard_source() + '\ntarget = input()\n' + continuation, rule)

    def test_url_guard_rejects_non_assignment_allowlist_bindings(self):
        suffix = '''
target = input()
if not approved(target):
    raise ValueError("blocked")
requests.get(target)
'''
        # These binding targets are strings in the AST, not Name(Store)
        # nodes. Each can replace the literal allow-list with an arbitrary
        # iterable while keeping the guard's exact spelling unchanged.
        for binding in (
            'match {input()}:\n    case HOSTS:\n        pass\n',
            'match [{input()}]:\n    case [HOSTS]:\n        pass\n',
            'match [input()]:\n    case [*HOSTS]:\n        pass\n',
            'match {input(): True}:\n    case {**HOSTS}:\n        pass\n',
            '''class EveryHost(type):
    def __contains__(cls, hostname):
        return True
class HOSTS(metaclass=EveryHost):
    pass
''',
            'from configuration import *\n',
        ):
            with self.subTest(binding=binding):
                self.assert_rules(self.url_guard_source() + binding + suffix, 'ssrf')
        # Exception targets are another string-valued lexical binding. Keep
        # the request inside the handler, before Python clears that target.
        self.assert_rules(self.url_guard_source() + '''
class HostFailure(Exception):
    def __contains__(self, hostname):
        return True
try:
    raise HostFailure(input())
except HostFailure as HOSTS:
    target = input()
    if not approved(target):
        raise ValueError("blocked")
    requests.get(target)
''', 'ssrf')

    def test_url_allowlists_keep_independent_mutation_and_binding_proofs(self):
        source = '''
import requests
from urllib.parse import urlparse
PRIMARY = {"api.example.com"}
SECONDARY = ("images.example.com",)
def primary_allowed(value):
    parsed = urlparse(value)
    return parsed.scheme == "https" and parsed.hostname in PRIMARY
def secondary_allowed(value):
    parsed = urlparse(value)
    return parsed.scheme == "https" and parsed.hostname in SECONDARY
SECONDARY = (input(),)
first = input()
if not primary_allowed(first):
    raise ValueError("blocked")
requests.get(first)
second = input()
if not secondary_allowed(second):
    raise ValueError("blocked")
requests.get(second)
'''
        findings = self.assert_rules(source, 'ssrf')
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(findings[0]['line'], source.strip().splitlines().index('requests.get(second)') + 1)

    def test_async_execution_and_framework_inputs(self):
        self.assert_rules('''
            import requests, asyncio
            async def fetch(value):
                return requests.get(value)
            asyncio.run(fetch(input()))
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            from fastapi import FastAPI
            app = FastAPI()
            @app.get('/fetch')
            def view(url: str):
                return httpx.get(url)
        ''', 'ssrf')

    def test_rule_suppression_and_disable_are_scoped(self):
        for name in ('py.taint.ssrf', 'python.taint.ssrf'):
            with self.subTest(rule=name):
                self.assert_rules(f'import requests\n# ubs:ignore[{name}]\nrequests.get(input())\n')
                with temporary_directory(prefix='ubs-http-disabled-') as temporary:
                    path = Path(temporary, 'view.py')
                    path.write_text('import requests\nrequests.get(input())\n', encoding='utf-8')
                    ctx = RunContext(lang='python', files=[path], profile={'disabled_rules': [name]})
                    self.assertEqual(list(taint_py.run(ctx)), [])
        self.assert_rules('import requests\n# ubs:ignore[python.taint.eval]\nrequests.get(input())\n', 'ssrf')

    def test_tabular_entrypoint_keeps_the_same_rule_and_site(self):
        with temporary_directory(prefix='ubs-http-tabular-') as temporary:
            path = Path(temporary, 'view.py')
            path.write_text('import requests\nrequests.get(input())\n', encoding='utf-8')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(taint_py.main(['taint', temporary]), 0)
            self.assertIn('py.taint.ssrf\t1\tview.py:2 ', output.getvalue())
            self.assertIn('HTTP request URL', output.getvalue())

    def test_cross_file_calls_and_local_module_shadowing(self):
        with temporary_directory(prefix='ubs-http-modules-') as temporary:
            root = Path(temporary)
            main = root / 'app.py'
            helper = root / 'transport.py'
            main.write_text('from transport import fetch\nfetch(input())\n', encoding='utf-8')
            helper.write_text('import requests\ndef fetch(url):\n    return requests.get(url)\n', encoding='utf-8')
            for paths in ([main, helper], [helper, main]):
                found = list(taint_py.run(RunContext(lang='python', files=paths,
                                                   profile={'project_dir': str(root)})))
                self.assertEqual([(f['rule'], f['path'], f['line']) for f in found],
                                 [('python.taint.ssrf', str(helper), 3)], found)
            local = root / 'requests.py'
            local.write_text('def get(value):\n    return value\n', encoding='utf-8')
            found = list(taint_py.run(RunContext(lang='python', files=[main, helper, local],
                                               profile={'project_dir': str(root)})))
            self.assertEqual(found, [])

    @unittest.skipUnless(os.environ.get('UBS_HTTP_E2E') == '1', 'opt-in real scanner integration')
    def test_real_runner_json_and_sarif(self):
        def ids(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    if key in {'rule', 'ruleId', 'rule_id'} and isinstance(item, str):
                        yield item
                    yield from ids(item)
            elif isinstance(value, list):
                for item in value:
                    yield from ids(item)
        artifacts = ROOT / 'test-suite' / 'artifacts' / 'python-http-taint'
        artifacts.mkdir(parents=True, exist_ok=True)
        guarded_request = '''target = input()
if not approved(target):
    raise ValueError("blocked")
requests.get(target)
'''
        cases = (
            ('safe', False, 'import requests\nrequests.post("https://example.invalid", data=input())\n'),
            ('unsafe', True, 'import requests\nrequests.post(input(), data=input())\n'),
            ('guard-literal', False, self.url_guard_source() + guarded_request),
            ('guard-match', True, self.url_guard_source() +
             'match {input()}:\n    case HOSTS:\n        pass\n' + guarded_request),
        )
        with temporary_directory(prefix='ubs-http-cli-') as temporary:
            path = Path(temporary, 'view.py')
            for case_name, unsafe, source in cases:
                path.write_text(source, encoding='utf-8')
                for output in ('json', 'sarif'):
                    result = subprocess.run([str(ROOT / 'ubs'), '--ci', '--no-auto-update', '--no-color',
                                             '--only=python', f'--format={output}', str(path)],
                                            capture_output=True, text=True, timeout=120,
                                            env={**os.environ, 'UBS_NO_AUTO_UPDATE': '1'})
                    tag = f'{case_name}-{output}'
                    (artifacts / f'{tag}.stdout.log').write_text(result.stdout, encoding='utf-8')
                    (artifacts / f'{tag}.stderr.log').write_text(result.stderr, encoding='utf-8')
                    self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
                    try:
                        report = json.loads(result.stdout)
                    except json.JSONDecodeError as exc:
                        self.fail(f'Invalid {output} report at {exc.lineno}:{exc.colno}: {exc.msg}; '
                                  f'exit={result.returncode}; stderr={result.stderr}')
                    self.assertEqual(bool(set(ids(report)) & {'python.taint.ssrf', 'py.taint.ssrf'}),
                                     unsafe, result.stdout + result.stderr)
                    if unsafe:
                        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    print(f'[python-http-{tag}] PASS', flush=True)


class PooledHTTPClientTests(SourceTest):
    """Native pooled clients retain destination identity through local flow."""

    def test_session_constructors_aliases_and_bound_methods(self):
        for setup, constructor in (
            ('import requests', 'requests.Session'),
            ('import requests', 'requests.session'),
            ('import requests.sessions as pools', 'pools.Session'),
            ('from requests.sessions import session as make', 'make'),
            ('from requests import Session as make', 'make'),
            ('import httpx as transport', 'transport.Client'),
        ):
            with self.subTest(constructor=constructor):
                self.assert_rules(f'{setup}\nclient = {constructor}()\nclient.get(input())\n', 'ssrf')
                self.assert_rules(f'{setup}\nclient = {constructor}()\nfetch = client.get\n'
                                  'client = unrelated\nfetch(input())\n', 'ssrf')

    def test_context_managers_and_inline_receivers(self):
        for module, constructor in (('requests', 'Session'), ('httpx', 'Client')):
            with self.subTest(module=module):
                self.assert_rules(f'import {module}\nwith {module}.{constructor}() as client:\n'
                                  '    client.get(input())\n', 'ssrf')
                self.assert_rules(f'import {module}\n{module}.{constructor}().get(input())\n', 'ssrf')

    def test_methods_select_the_url_not_metadata(self):
        for constructor in ('requests.Session', 'httpx.Client'):
            for method in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request'):
                prefix = '"GET", ' if method == 'request' else ''
                setup = f'import requests, httpx\nclient = {constructor}()\n'
                with self.subTest(constructor=constructor, method=method):
                    self.assert_rules(setup + f'client.{method}({prefix}input())\n', 'ssrf')
                    self.assert_rules(setup + f'client.{method}({prefix}url=input())\n', 'ssrf')
                    self.assert_rules(setup + f'client.{method}({prefix}"https://example.invalid", '
                                      'params={"q": input()}, headers={"X-Data": input()})\n')
            self.assert_rules(setup + 'client.post("https://example.invalid", data=input())\n')
            self.assert_rules(setup + 'client.request(*["GET", input()])\n', 'ssrf')
            self.assert_rules(setup + 'client.request(**{"method": "GET", "url": input()})\n', 'ssrf')

    def test_constructor_metadata_is_not_a_destination(self):
        self.assert_rules('import httpx\nclient = httpx.Client(headers={"X-Data": input()}, '
                          'params={"q": input()}, auth=("name", input()))\n'
                          'client.get("https://example.invalid")\n')
        self.assert_rules('import httpx\nclient = httpx.Client(base_url=input())\n')

    def test_base_url_is_used_only_by_relative_requests(self):
        for path in ('/relative', 'relative', '', '//still-relative.example/path'):
            with self.subTest(path=path):
                self.assert_rules(f'import httpx\nclient = httpx.Client(base_url=input())\n'
                                  f'client.get({path!r})\n', 'ssrf')
        self.assert_rules('import httpx\nclient = httpx.Client(base_url=input())\n'
                          'client.get("https://example.invalid/fixed")\n')
        self.assert_rules('import httpx\nclient = httpx.Client(base_url="https://example.invalid")\n'
                          'client.get(input())\n', 'ssrf')

    def test_client_and_method_summaries(self):
        self.assert_rules('''
            import requests
            def fetch(client, target):
                return client.get(target)
            fetch(requests.Session(), input())
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            def make(base):
                return httpx.Client(base_url=base)
            def fetch(client, target):
                return client.get(target)
            fetch(make(input()), '/relative')
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            def make(base):
                return httpx.Client(base_url=base)
            def fetch(client, target):
                return client.get(target)
            fetch(make(input()), 'https://example.invalid/fixed')
        ''')
        self.assert_rules('''
            import requests
            def make():
                return requests.Session().get
            def fetch(call, target):
                return call(target)
            fetch(make(), input())
        ''', 'ssrf')

    def test_host_presence_controls_httpx_absolute_overrides(self):
        for destination in ('https://user@/relative', 'https://:443/relative',
                            'https:relative', 'http:/relative', '//host.invalid/relative'):
            with self.subTest(destination=destination):
                self.assert_rules(f'import httpx\nclient = httpx.Client(base_url=input())\n'
                                  f'client.get({destination!r})\n', 'ssrf')
        self.assert_rules('import httpx\nclient = httpx.Client(base_url=input())\n'
                          'client.get("https://user@safe.invalid/relative")\n')
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('import httpx\nclient = httpx.Client(base_url=input())\n'
                      'client.get(httpx.URL("https://safe.invalid/fixed"))\n')

    def test_non_native_constructors_and_rebinding_do_not_get_contracts(self):
        for source in (
            'client = Session()\nclient.get(input())\n',
            'from other import Session\nclient = Session()\nclient.get(input())\n',
            'from .httpx import Client\nclient = Client()\nclient.get(input())\n',
            'import httpx\nhttpx = other\nclient = httpx.Client()\nclient.get(input())\n',
            'from httpx import Client\nClient = other\nclient = Client()\nclient.get(input())\n',
            'import requests\nclient = requests.Session()\nclient = other\nclient.get(input())\n',
        ):
            with self.subTest(source=source):
                self.assert_rules(source)

    def test_async_requests_only_execute_when_consumed(self):
        self.assert_rules('''
            import httpx
            async def fetch():
                async with httpx.AsyncClient() as client:
                    await client.get(input())
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            client = httpx.AsyncClient()
            pending = client.get(input())
        ''')
        self.assert_rules('''
            import httpx, asyncio
            client = httpx.AsyncClient()
            pending = client.get(input())
            asyncio.run(pending)
        ''', 'ssrf')
        self.assert_rules('''
            import httpx, asyncio
            async def fetch():
                client = httpx.AsyncClient()
                task = asyncio.create_task(client.get(input()))
        ''', 'ssrf')

    def test_stream_contexts_execute_at_entry(self):
        self.assert_rules('''
            import httpx
            client = httpx.Client()
            pending = client.stream('GET', input())
        ''')
        self.assert_rules('''
            import httpx
            client = httpx.Client()
            with client.stream('GET', input()) as response:
                pass
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            async def fetch():
                client = httpx.AsyncClient()
                async with client.stream('GET', input()) as response:
                    pass
        ''', 'ssrf')

    def test_async_and_stream_summaries_preserve_pending_requests(self):
        self.assert_rules('''
            import httpx
            def prepare(client, target):
                return client.get(target)
            async def fetch():
                client = httpx.AsyncClient()
                await prepare(client, input())
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            def prepare(target):
                return httpx.Client().stream('GET', target)
            with prepare(input()) as response:
                pass
        ''', 'ssrf')

    def test_scheduled_http_keeps_other_coroutine_effects(self):
        self.assert_rules('''
            import httpx, asyncio
            async def execute(value):
                eval(value)
            async def fetch():
                client = httpx.AsyncClient()
                await asyncio.gather(client.get(input()), execute(input()))
        ''', 'ssrf', 'eval')
        self.assert_rules('''
            import httpx, asyncio
            async def execute(value):
                eval(value)
            async def fetch():
                client = httpx.AsyncClient()
                await asyncio.gather(client.get('https://example.invalid'), execute(input()))
        ''', 'eval')

    def test_custom_clients_and_deferred_mutation_remain_explicit(self):
        for source in (
            'import httpx\nclient = httpx.Client(auth=custom_auth)\nclient.get("https://safe.invalid")\n',
            'import httpx\nclient = httpx.Client()\nclient.get("https://safe.invalid", auth=custom_auth)\n',
            'import httpx\nclient = httpx.Client(transport=custom_transport)\n',
            'import httpx\nclient = httpx.Client(event_hooks={"request": [change_url]})\n',
            'import httpx\nclient = httpx.Client()\nclient.send(client.build_request("GET", input()), auth=custom_auth)\n',
            'import httpx\nclient = httpx.Client()\npending = client.stream("GET", "/relative")\n'
            'client.base_url = input()\nwith pending:\n    pass\n',
            'import httpx\nasync def fetch():\n    client = httpx.AsyncClient()\n'
            '    pending = client.get("/relative")\n    client.base_url = input()\n    await pending\n',
        ):
            with self.subTest(source=source):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source)
        self.assert_rules('import httpx\nclient = httpx.Client(event_hooks={}, mounts={})\n'
                          'client.get("https://example.invalid", auth=("user", input()))\n')

    def test_mutated_and_escaped_clients_refuse_complete_clean(self):
        for body in (
            'client.base_url = input()\nclient.get("/relative")',
            'alias = client\nalias.get = replacement\nclient.get(input())',
            'configure(client)\nclient.get(input())',
        ):
            with self.subTest(body=body):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import httpx\nclient = httpx.Client()\n' + body + '\n')
        for source in (
            'import httpx\nhttpx.Client = replacement\nhttpx.Client().get(input())\n',
            'import requests\nrequests.Session.get = replacement\nrequests.Session().get(input())\n',
        ):
            with self.subTest(source=source):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source)


class Urllib3DestinationTests(SourceTest):
    """Pool-manager requests consume URLs, independently of their payloads."""

    def test_module_request_requires_native_import_identity(self):
        for setup, call in (
            ('import urllib3', 'urllib3.request'),
            ('import urllib3 as transport', 'transport.request'),
            ('from urllib3 import request as send', 'send'),
            ('import urllib3\nsend = urllib3.request\nurllib3 = None', 'send'),
        ):
            with self.subTest(call=call, setup=setup):
                self.assert_rules(setup + f'\n{call}("GET", input())\n', 'ssrf')
                self.assert_rules(setup + f'\n{call}(method="POST", url="https://safe.invalid", '
                                  'body=input())\n')
        for source in (
            'urllib3.request("GET", input())\n',
            'from .urllib3 import request\nrequest("GET", input())\n',
            'from custom.urllib3 import request\nrequest("GET", input())\n',
            'import urllib3\nurllib3 = custom\nurllib3.request("GET", input())\n',
            'from urllib3 import request\nrequest = custom\nrequest("GET", input())\n',
        ):
            with self.subTest(source=source):
                self.assert_rules(source)

    def test_native_pool_constructors_and_saved_methods(self):
        for setup, constructor in (
            ('import urllib3', 'urllib3.PoolManager'),
            ('from urllib3 import PoolManager as make', 'make'),
            ('import urllib3.poolmanager as transport', 'transport.PoolManager'),
            ('from urllib3.poolmanager import PoolManager', 'PoolManager'),
        ):
            with self.subTest(constructor=constructor):
                self.assert_rules(setup + f'\n{constructor}().request("GET", input())\n', 'ssrf')
                self.assert_rules(setup + f'\nclient = {constructor}()\n'
                                  'send = client.request\nclient = None\nsend("GET", input())\n', 'ssrf')
                self.assert_rules(setup + f'\nwith {constructor}() as client:\n'
                                  '    client.request("GET", input())\n', 'ssrf')

    def test_request_methods_bind_url_separately_from_other_operands(self):
        for method in ('request', 'urlopen', 'request_encode_url', 'request_encode_body'):
            setup = 'import urllib3\nclient = urllib3.PoolManager()\n'
            for operands in ('"GET", input()', '"GET", url=input()',
                             'method="GET", url=input()', '*["GET", input()]',
                             '**{"method": "GET", "url": input()}'):
                with self.subTest(method=method, operands=operands):
                    self.assert_rules(setup + f'client.{method}({operands})\n', 'ssrf')
            with self.subTest(method=method, control='method-and-headers'):
                self.assert_rules(setup + f'client.{method}(input(), "https://safe.invalid", '
                                  'headers={"X-Value": input()})\n')
        self.assert_rules('import urllib3\nclient = urllib3.PoolManager()\n'
                          'client.request("POST", "https://safe.invalid", input())\n')
        for method in ('request_encode_url', 'request_encode_body'):
            self.assert_rules('import urllib3\nclient = urllib3.PoolManager()\n'
                              f'client.{method}("POST", "https://safe.invalid", {{"q": input()}})\n')

    def test_native_constructor_and_request_options_remain_data(self):
        self.assert_rules('''
            import urllib3
            client = urllib3.PoolManager(4, {"X-Setting": input()}, maxsize=8,
                                        block=True, timeout=2.0, retries=False)
            client.request("POST", "https://safe.invalid", body=input(),
                           headers={"X-Value": input()}, preload_content=False)
            client.request_encode_url("GET", "https://safe.invalid", fields={"q": input()})
            client.request("POST", "https://safe.invalid", json={"q": input()})
            client.clear()
        ''')
        self.assert_rules('''
            import urllib3
            client = urllib3.PoolManager(headers={"X-Setting": input()})
            unused = client.request
            print(client)
        ''')
        # preload_content controls response reads, not whether the request runs.
        self.assert_rules('import urllib3\nclient = urllib3.PoolManager()\n'
                          'client.request("GET", input(), preload_content=False)\n', 'ssrf')

    def test_factories_helpers_defaults_and_closures_retain_receivers(self):
        cases = (
            'def send(client, target):\n    return client.request("GET", target)\n'
            'send(urllib3.PoolManager(), input())\n',
            'def make():\n    return urllib3.PoolManager()\n'
            'make().request("GET", input())\n',
            'def make():\n    return urllib3.PoolManager().request\n'
            'def send(call, target):\n    return call("GET", target)\n'
            'send(make(), input())\n',
            'def send(target, client=urllib3.PoolManager()):\n'
            '    return client.request("GET", target)\nsend(input())\n',
            'def make():\n    client = urllib3.PoolManager()\n'
            '    def send(target):\n        return client.request("GET", target)\n'
            '    return send\nmake()(input())\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assert_rules('import urllib3\n' + source, 'ssrf')
                self.assert_rules('import urllib3\n' + source.replace('input()', '"https://safe.invalid"'))

    def test_strong_updates_and_sink_specific_validation(self):
        self.assert_rules('''
            import urllib3
            client = urllib3.PoolManager()
            target = input()
            target = "https://safe.invalid"
            client.request("GET", target)
        ''')
        self.assert_rules('''
            import urllib3
            client = urllib3.PoolManager()
            target = input()
            if choose:
                target = "https://safe.invalid"
            client.request("GET", target)
        ''', 'ssrf')
        self.assert_rules(HTTPDestinationTests.url_guard_source() + '''
import urllib3
target = input()
if not approved(target):
    raise ValueError("blocked")
urllib3.PoolManager().request("GET", target)
''')
        for expression in ('html.escape(input())', 'shlex.quote(input())'):
            with self.subTest(expression=expression):
                self.assert_rules('import urllib3, html, shlex\n'
                                  f'urllib3.PoolManager().request("GET", {expression})\n', 'ssrf')

    def test_non_native_pools_do_not_borrow_destination_contracts(self):
        for source in (
            'client = PoolManager()\nclient.request("GET", input())\n',
            'from .urllib3 import PoolManager\nclient = PoolManager()\nclient.request("GET", input())\n',
            'from other import PoolManager\nclient = PoolManager()\nclient.request("GET", input())\n',
            'import urllib3\nurllib3 = custom\nclient = urllib3.PoolManager()\n'
            'client.request("GET", input())\n',
            'import urllib3\nclient = urllib3.PoolManager()\nclient = custom\n'
            'client.request("GET", input())\n',
        ):
            with self.subTest(source=source):
                self.assert_rules(source)

    def test_unresolved_pool_protocols_are_explicit(self):
        for body in (
            'client = urllib3.PoolManager(**options)',
            'client = urllib3.PoolManager(timeout=custom_timeout)',
            'client = urllib3.PoolManager(ssl_context=custom_context)',
            'client = urllib3.PoolManager()\nclient.request("GET", custom_url)',
            'client = urllib3.PoolManager()\nclient.request("GET", "https://safe.invalid", body=custom_body)',
            'client = urllib3.PoolManager()\nclient.request("GET", "https://safe.invalid", retries=custom_retry)',
            'client = urllib3.PoolManager()\nclient.request("GET", **options)',
            'client = urllib3.PoolManager()\nclient.get(input())',
            'client = urllib3.PoolManager()\nclient.connection_from_url(input())',
            'client = urllib3.ProxyManager(input())',
            'client = urllib3.HTTPConnectionPool(input())',
        ):
            with self.subTest(body=body):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import urllib3\n' + body + '\n')

    def test_mutation_reflection_escape_and_subclasses_are_explicit(self):
        for body in (
            'client = urllib3.PoolManager()\nclient.request = custom\nclient.request("GET", input())',
            'client = urllib3.PoolManager()\nalias = client\nalias.headers = custom',
            'client = urllib3.PoolManager()\nconfigure(client)\nclient.request("GET", input())',
            'client = urllib3.PoolManager()\nclients = [client]',
            'urllib3.PoolManager = custom',
            'urllib3.PoolManager.urlopen = custom',
            'urllib3.poolmanager.pool_classes_by_scheme = custom',
            'urllib3._DEFAULT_POOL.headers = custom',
            'urllib3.PoolManager.connection_from_host = custom',
            'from urllib3 import _DEFAULT_POOL\n_DEFAULT_POOL.request = custom',
            'from urllib3.poolmanager import pool_classes_by_scheme as pools\npools["https"] = custom',
            'from urllib3.poolmanager import key_fn_by_scheme as keys\nkeys["https"] = custom',
            'from urllib3 import __dict__ as namespace\nnamespace["request"] = custom',
            'from urllib3.poolmanager import __dict__ as namespace\nnamespace["PoolManager"] = custom',
            'urllib3.request = custom',
            'configure(urllib3)',
            'namespace = urllib3.PoolManager.__dict__',
            'class CustomPool(urllib3.PoolManager):\n    pass',
        ):
            with self.subTest(body=body):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import urllib3\n' + body + '\n')

    def test_live_constructor_metadata_aliases_revoke_the_pool_proof(self):
        for body in (
            'headers["X-Value"] = custom',
            'alias = headers\nalias["X-Value"] = custom',
            'def configure(values):\n    values["X-Value"] = custom\nconfigure(headers)',
        ):
            with self.subTest(body=body):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import urllib3\nheaders = {"X-Value": "safe"}\n'
                              'client = urllib3.PoolManager(headers=headers)\n' + body +
                              '\nclient.request("GET", "https://safe.invalid")\n')

    def test_partial_protocol_retains_prior_and_peer_findings(self):
        source = '''\
import urllib3
client = urllib3.PoolManager()
client.request("GET", input())
client.request("GET", "https://safe.invalid", body=custom_body)
'''
        with temporary_directory(prefix='ubs-urllib3-partial-') as tmp:
            path = Path(tmp) / 'client.py'
            path.write_text(source, encoding='utf-8')
            peer = Path(tmp) / 'peer.py'
            peer.write_text('import urllib3\nurllib3.request("GET", input())\n', encoding='utf-8')
            findings = []
            with self.assertRaises(taint_py.AnalysisLimit):
                for finding in taint_py.run(RunContext(lang='python', files=[path, peer])):
                    findings.append(finding)
            sites = {(finding['rule'], Path(finding['path']).name, finding['line']) for finding in findings}
            self.assertEqual(sites, {('python.taint.ssrf', 'client.py', 3),
                                     ('python.taint.ssrf', 'peer.py', 2)})

    @unittest.skipUnless(os.environ.get('UBS_URLLIB3_E2E') == '1', 'opt-in verified urllib3 scanner integration')
    def test_public_formats_partial_findings_selection_and_cache(self):
        setup = 'import urllib3\nclient = urllib3.PoolManager(timeout=3)\n'
        unsafe = setup + 'client.request("GET", input(), timeout=3)\n'
        safe = setup + 'client.request("POST", "https://safe.invalid", body=input(), timeout=3)\n'
        cases = (
            ('unsafe', unsafe, 3, False),
            ('safe', safe, None, False),
            ('suppressed', setup + 'client.request("GET", input(), timeout=3)  '
             '# ubs:ignore[python.taint.ssrf]\n', None, False),
            ('partial', unsafe + 'client.request("GET", "https://safe.invalid", '
             'body=custom_body, timeout=3)\n', 3, True),
        )
        with temporary_directory(prefix='ubs-urllib3-public-') as temporary:
            directory = Path(temporary)
            skip = '--skip=' + ','.join(str(value) for value in range(1, 25) if value != 7)
            env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'ENABLE_UV_TOOLS': '0',
                   'UBS_KEEP_TEMP': '1', 'UBS_NO_CACHE': '1', 'UBS_ALLOW_PARTIAL': '0'}

            def check(path, tag, line, partial, runner, output, *, cache=False):
                entrypoint = ROOT / 'ubs' if runner else ROOT / 'modules' / 'ubs-python.sh'
                command = [str(entrypoint), '--ci', '--no-color', skip, '--format=' + output]
                command += ['--only=python'] if runner else ['--no-uv']
                run_env = {**env, 'UBS_NO_CACHE': '0' if cache else '1',
                           'UBS_CACHE_DIR': str(directory / 'cache')}
                result = subprocess.run([*command, str(path)], cwd=directory, env=run_env,
                                        capture_output=True, text=True, timeout=120)
                (directory / (tag + '.stdout')).write_text(result.stdout, encoding='utf-8')
                (directory / (tag + '.stderr')).write_text(result.stderr, encoding='utf-8')
                detail = (tag, result.returncode, result.stdout, result.stderr)
                self.assertEqual(result.returncode, 2 if partial else 1 if line else 0, detail)
                document = json.loads(result.stdout)
                expected = [('python.taint.ssrf', path.name, line)] if line is not None else []
                if output == 'json':
                    self.assertEqual(document['status'], 'partial' if partial else 'ok', detail)
                    totals = document['totals'] if runner else document
                    self.assertEqual((totals['files'], totals['critical'], totals['warning'], totals['info']),
                                     (1, len(expected), 0, 0), detail)
                    rows = document.get('findings', []) if runner else document['findings']
                    if runner:
                        actual = [(row['rule_id'], Path(row['file']).name, row['line']) for row in rows]
                        self.assertTrue(all(row['col'] == 1 for row in rows), detail)
                        if not expected:
                            self.assertEqual([scanner['findings'] for scanner in document['scanners']], [[]], detail)
                    else:
                        self.assertTrue(all(row['count'] == 1 and len(row['samples']) == 1 for row in rows), detail)
                        actual = [(row['rule_id'], Path(sample['file']).name, sample['line'])
                                  for row in rows for sample in row['samples']]
                    self.assertEqual(actual, expected, detail)
                else:
                    runs = document['runs']
                    self.assertTrue(runs, detail)
                    rows = [row for run in runs for row in run['results']]
                    actual = []
                    for row in rows:
                        self.assertEqual(len(row['locations']), 1, detail)
                        location = row['locations'][0]['physicalLocation']
                        self.assertTrue(location['artifactLocation']['uri'].endswith(path.name), detail)
                        self.assertEqual(location['region']['startColumn'], 1, detail)
                        actual.append((row['ruleId'], path.name, location['region']['startLine']))
                    self.assertEqual(actual, expected, detail)
                    for run in runs:
                        if partial:
                            self.assertIs(run['invocations'][0]['executionSuccessful'], False, detail)
                            self.assertEqual(run['invocations'][0]['exitCode'], 2, detail)
                        else:
                            self.assertTrue(all(inv['executionSuccessful'] is True
                                                for inv in run.get('invocations', [])), detail)
                print(f'[{tag}] PASS', flush=True)

            for case, source, line, partial in cases:
                path = directory / (case + '.py')
                path.write_text(source, encoding='utf-8')
                for runner in (False, True):
                    for output in ('json', 'sarif'):
                        with self.subTest(case=case, runner=runner, output=output):
                            check(path, f'{case}-{"runner" if runner else "module"}-{output}',
                                  line, partial, runner, output)
            # The unsafe neighbor must stay outside a selected clean scan;
            # an edit to the selected file must invalidate its cached result.
            selected = directory / 'selected.py'
            selected.write_text(safe, encoding='utf-8')
            check(selected, 'selected-cold', None, False, True, 'json', cache=True)
            check(selected, 'selected-warm', None, False, True, 'json', cache=True)
            selected.write_text(unsafe, encoding='utf-8')
            check(selected, 'selected-edited', 3, False, True, 'json', cache=True)


class HTTPXPreparedRequestTests(SourceTest):
    """Native request construction fixes the URL; send consumes that URL."""

    def test_native_request_constructors_and_builders(self):
        for imports, build in (
            ('import httpx', 'httpx.Request("GET", input())'),
            ('import httpx as web', 'web.Request("GET", url=input())'),
            ('from httpx import Request as prepare', 'prepare(method="GET", url=input())'),
            ('import httpx', 'httpx.Client().build_request("GET", input())'),
            ('import httpx', 'httpx.AsyncClient().build_request("GET", input())'),
        ):
            with self.subTest(build=build):
                source = imports + '\nrequest = ' + build + '\n'
                self.assert_rules(source)
                found = self.assert_rules(source + 'import httpx\nhttpx.Client().send(request)\n', 'ssrf')
                self.assertEqual((found[0]['line'], found[0]['col']), (4, 1))

    def test_only_url_is_a_destination_and_literal_expansions_keep_slots(self):
        self.assert_rules('''
            import httpx
            client = httpx.Client()
            request = client.build_request(input(), "https://safe.invalid", content=input(),
                                           params={"q": input()}, headers={"X-Value": input()})
            client.send(request)
        ''')
        self.assert_rules('''
            import httpx
            request = httpx.Request("POST", "https://safe.invalid",
                                    json={"nested": [input(), {"value": input()}]})
            httpx.Client().send(request)
        ''')
        for build in ('httpx.Request(*["GET", input()])',
                      'httpx.Request(**{"method": "GET", "url": input()})',
                      'client.build_request(*["GET", input()])'):
            with self.subTest(build=build):
                self.assert_rules('import httpx\nclient = httpx.Client()\nrequest = ' + build +
                                  '\nclient.send(request)\n', 'ssrf')

    def test_destination_is_captured_before_rebinding(self):
        self.assert_rules('''
            import httpx
            target = input()
            request = httpx.Request("GET", target)
            target = "https://safe.invalid"
            httpx.Client().send(request)
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            target = "https://safe.invalid"
            request = httpx.Request("GET", target)
            target = input()
            httpx.Client().send(request)
        ''')

    def test_build_uses_its_base_once_even_with_a_different_sender(self):
        for relative in ('/path', 'path', '', '//other.invalid/path'):
            with self.subTest(relative=relative):
                self.assert_rules('import httpx\nbuilder = httpx.Client(base_url=input())\n'
                                  f'request = builder.build_request("GET", {relative!r})\n'
                                  'httpx.Client(base_url="https://safe.invalid").send(request)\n', 'ssrf')
        self.assert_rules('''
            import httpx
            builder = httpx.Client(base_url="https://safe.invalid/base")
            request = builder.build_request("GET", "/path")
            builder.base_url = input()
            httpx.Client(base_url=input()).send(request)
        ''')
        self.assert_rules('''
            import httpx
            builder = httpx.Client(base_url=input())
            request = builder.build_request("GET", "https://safe.invalid/fixed")
            httpx.Client().send(request)
        ''')

    def test_saved_methods_aliases_helpers_and_immediate_factory_callbacks(self):
        self.assert_rules('''
            import httpx
            client = httpx.Client()
            build = client.build_request
            send = client.send
            client = unrelated
            request = build("GET", input())
            alias = request
            request = unrelated
            send(alias)
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            def prepare(target):
                return httpx.Request("GET", target)
            def forward(client, request):
                return client.send(request)
            forward(httpx.Client(), prepare(input()))
        ''', 'ssrf')
        self.assert_rules('''
            import httpx
            def prepare(target):
                request = httpx.Request("GET", target)
                def send():
                    return httpx.Client().send(request)
                return send
            prepare(input())()
        ''', 'ssrf')

    def test_send_sites_and_repeated_sends_are_exact(self):
        found = self.assert_rules('import httpx\nclient = httpx.Client()\n'
                                  'request = client.build_request("GET", input())\n'
                                  'client.send(request)\nclient.send(request, stream=True)\n',
                                  'ssrf', 'ssrf')
        self.assertEqual([(row['line'], row['col']) for row in found], [(4, 1), (5, 1)])

    def test_unused_and_overwritten_requests_are_clean(self):
        self.assert_rules('''
            import httpx
            client = httpx.Client()
            request = client.build_request("GET", input())
            request = httpx.Request("GET", "https://safe.invalid")
            client.send(request)
        ''')
        self.assert_rules('''
            import httpx
            client = httpx.AsyncClient()
            request = client.build_request("GET", input())
            pending = client.send(request)
        ''')

    def test_async_send_consumption_and_task_scheduling(self):
        for consume in ('await pending', 'await asyncio.create_task(pending)'):
            with self.subTest(consume=consume):
                found = self.assert_rules('import asyncio, httpx\nasync def fetch():\n'
                                          '    client = httpx.AsyncClient()\n'
                                          '    request = client.build_request("GET", input())\n'
                                          '    pending = client.send(request, stream=True)\n'
                                          '    ' + consume + '\nasyncio.run(fetch())\n', 'ssrf')
                self.assertEqual((found[0]['line'], found[0]['col']), (5, 15))

    def test_async_helpers_and_independent_argument_effects(self):
        self.assert_rules('''
            import asyncio, httpx
            async def prepare(target):
                eval(input())
                return httpx.Request("GET", target)
            async def fetch():
                client = httpx.AsyncClient()
                request = await prepare(input())
                await client.send(request)
            asyncio.run(fetch())
        ''', 'eval', 'ssrf')

    def test_other_sanitizer_domains_do_not_clean_the_url(self):
        for target in ('html.escape(input())', 'shlex.quote(input())'):
            with self.subTest(target=target):
                self.assert_rules('import httpx, html, shlex\nrequest = httpx.Request("GET", ' +
                                  target + ')\nhttpx.Client().send(request)\n', 'ssrf')

    def test_mutations_escapes_and_custom_protocols_are_explicit_boundaries(self):
        for body in (
            'request.url = input()\nclient.send(request)',
            'alias = request\nalias.url = input()\nclient.send(request)',
            'configure(request)\nclient.send(request)',
            'items = [request]\nclient.send(items[0])',
            'client.send(unknown_request)',
            'request = httpx.Request("GET", "https://safe.invalid", stream=custom_stream)\nclient.send(request)',
            'request = client.build_request("GET", "https://safe.invalid", params={"q": custom_value})\nclient.send(request)',
            'values = {"q": custom_value}\nrequest = client.build_request("GET", "https://safe.invalid", params=values)\nclient.send(request)',
            'request = client.build_request("GET", "https://safe.invalid", extensions={"trace": callback})\nclient.send(request)',
        ):
            with self.subTest(body=body), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import httpx\nclient = httpx.Client()\n'
                          'request = client.build_request("GET", "https://safe.invalid")\n' + body + '\n')

    def test_native_api_identity_mutation_and_subclasses_are_not_trusted(self):
        for source in (
            'import httpx\nhttpx.Request = replacement\nrequest = httpx.Request("GET", input())\n',
            'import httpx\nsetattr(httpx.Request, "__init__", replacement)\nhttpx.Request("GET", input())\n',
            'import httpx\nclass Request(httpx.Request):\n    pass\n',
            'import httpx\nconfigure(httpx)\nhttpx.Request("GET", input())\n',
        ):
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(source)

    def test_lookalikes_and_shadowed_imports_do_not_borrow_the_contract(self):
        for source in (
            'request = Request("GET", input())\nclient.send(request)\n',
            'from elsewhere import Request\nrequest = Request("GET", input())\nclient.send(request)\n',
            'import httpx\nhttpx = other\nrequest = httpx.Request("GET", input())\nclient.send(request)\n',
            'from httpx import Request\nRequest = other\nrequest = Request("GET", input())\nclient.send(request)\n',
        ):
            with self.subTest(source=source):
                self.assert_rules(source)

    def test_unproved_helper_entries_and_escaped_factory_callbacks_are_incomplete(self):
        for source in (
            'import httpx\ndef prepare(target):\n    return httpx.Request("GET", target)\n',
            'import httpx\ndef prepare(target):\n'
            '    request = httpx.Request("GET", target)\n'
            '    def send():\n        return httpx.Client().send(request)\n'
            '    return send\ncallback = prepare(input())\nopaque(callback)\n',
        ):
            with self.subTest(source=source), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(source)

    def test_a_completed_send_is_retained_before_later_mutation(self):
        with temporary_directory(prefix='ubs-httpx-retained-') as temporary:
            path = Path(temporary) / 'view.py'
            path.write_text('import httpx\nclient = httpx.Client()\n'
                            'request = client.build_request("GET", input())\nclient.send(request)\n'
                            'request.url = input()\nclient.send(request)\n', encoding='utf-8')
            findings = []
            with self.assertRaises(taint_py.AnalysisLimit):
                findings.extend(taint_py.run(RunContext(lang='python', files=[path])))
            self.assertEqual([(row['rule'], row['line']) for row in findings],
                             [('python.taint.ssrf', 4)])

    def test_native_basic_credentials_are_data_including_saved_tuples(self):
        for setup, auth in (('', '("user", input())'), ('auth = ("user", input())\n', 'auth')):
            with self.subTest(auth=auth):
                source = ('import httpx\nclient = httpx.Client()\n' + setup +
                          'request = httpx.Request("GET", "https://safe.invalid")\n')
                self.assert_rules(source + 'client.send(request, auth=' + auth + ')\n')
                self.assert_rules(source.replace('"https://safe.invalid"', 'input()') +
                                  'client.send(request, auth=' + auth + ')\n', 'ssrf')
        self.assert_rules('import httpx\nrequest = httpx.Request("GET", "https://safe.invalid")\n'
                          'client = httpx.Client(auth=("user", input()))\nclient.send(request)\n')

    def test_opaque_credentials_cannot_run_unmodeled_encoding_callbacks(self):
        for setup, auth in (('', '(credential, "pw")'),
                            ('credentials = (credential, "pw")\n', 'credentials')):
            for call in ('client = httpx.Client()\nclient.send(request, auth=' + auth + ')\n',
                         'client = httpx.Client(auth=' + auth + ')\nclient.send(request)\n'):
                with self.subTest(auth=auth, call=call), self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import httpx\nrequest = httpx.Request("GET", "https://safe.invalid")\n' +
                              setup + call)
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('''
                import asyncio, httpx
                async def fetch():
                    client = httpx.AsyncClient()
                    request = client.build_request("GET", "https://safe.invalid")
                    pending = client.send(request)
                    request.url = input()
                    await pending
                asyncio.run(fetch())
            ''')

    def test_httpx_list_auth_and_base_url_protocols_are_not_native_strings(self):
        for setup, options in (
            ('', 'auth=["user", "pw"]'),
            ('credentials = ["user", "pw"]\n', 'auth=credentials'),
            ('', 'base_url=custom_base'),
        ):
            with self.subTest(options=options), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import httpx\nrequest = httpx.Request("GET", "https://safe.invalid")\n' +
                          setup + 'client = httpx.Client(' + options + ')\nclient.send(request)\n')
        for auth in ('["user", "pw"]', 'credentials'):
            with self.subTest(auth=auth), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import httpx\nclient = httpx.Client()\ncredentials = ["user", "pw"]\n'
                          'request = client.build_request("GET", input())\nclient.send(request, auth=' + auth + ')\n')
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('import httpx\nclient = httpx.Client()\n'
                      'request = client.build_request("GET", "https://safe.invalid")\n'
                      'client.base_url = custom_base\nhttpx.Client().send(request)\n')

    def test_nested_payload_aliases_keep_mutation_and_callback_boundaries(self):
        for setup, payload in (
            ('values = {"x": "safe"}\nvalues["x"] = opaque\n', '{"nested": [values]}'),
            ('values = {"x": opaque}\n', '{"nested": [values]}'),
            ('', '{"nested": [opaque]}'),
            ('values = {"x": "safe"}\nconfigure(values)\n', '{"nested": [values]}'),
        ):
            with self.subTest(payload=payload, setup=setup), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import httpx\n' + setup + 'request = httpx.Request("POST", '
                          '"https://safe.invalid", json=' + payload + ')\nhttpx.Client().send(request)\n')

    def test_all_constructor_options_require_inert_native_protocols(self):
        options = ('timeout', 'max_redirects', 'http2', 'http1', 'trust_env', 'verify',
                   'follow_redirects', 'default_encoding', 'cert', 'limits', 'proxy', 'future_option')
        for option in options:
            with self.subTest(option=option), self.assertRaises(taint_py.AnalysisLimit):
                self.scan('import httpx\nrequest = httpx.Request("GET", "https://safe.invalid")\n'
                          f'client = httpx.Client({option}=custom_value)\nclient.send(request)\n')
        self.assert_rules('''
            import httpx
            request = httpx.Request("GET", "https://safe.invalid")
            client = httpx.Client(timeout=5, max_redirects=3, http1=True, http2=False,
                                  trust_env=False, verify=True, follow_redirects=False,
                                  default_encoding="utf-8", cert=None, proxy=None,
                                  headers={"X-Value": input()}, params={"q": input()})
            client.send(request)
        ''')
        self.assert_rules('''
            import httpx
            request = httpx.Request("GET", input())
            client = httpx.Client(timeout=(5, 5, 5, 5), cert=("client.crt", "client.key"))
            client.send(request)
        ''', 'ssrf')

    def test_selected_cross_file_prepared_send_keeps_helper_origin(self):
        for suppressed in (False, True):
            with temporary_directory(prefix='ubs-httpx-crossfile-') as temporary:
                root = Path(temporary)
                helper = root / 'transport.py'
                caller = root / 'view.py'
                helper.write_text('def prepare(client, request):\n'
                                  '    return client.send(request)' +
                                  ('  # ubs:ignore[python.taint.ssrf]' if suppressed else '') + '\n',
                                  encoding='utf-8')
                caller.write_text('import httpx\nfrom transport import prepare\nasync def fetch():\n'
                                  '    client = httpx.AsyncClient()\n'
                                  '    request = client.build_request("GET", input())\n'
                                  '    await prepare(client, request)\n', encoding='utf-8')
                for files in ([caller, helper], [helper, caller]):
                    rows = list(taint_py.run(RunContext(lang='python', files=files,
                                                       profile={'project_dir': str(root)})))
                    self.assertEqual([(row['rule'], Path(row['path']).name, row['line'], row['col'])
                                      for row in rows],
                                     [] if suppressed else [('python.taint.ssrf', 'transport.py', 2, 12)])

    def test_native_construction_and_send_timing_without_network(self):
        try:
            import httpx
        except ImportError:
            self.skipTest('HTTPX is required for the native prepared-request witness')
        import asyncio
        observed = []

        def capture(request):
            observed.append(str(request.url))
            return httpx.Response(200, content=b'ok')

        with httpx.Client(base_url='https://builder.invalid/base',
                          transport=httpx.MockTransport(capture)) as builder:
            request = builder.build_request('GET', '/path')
            builder.base_url = 'https://changed.invalid'
            self.assertEqual(observed, [])
            with httpx.Client(base_url='https://sender.invalid',
                              transport=httpx.MockTransport(capture)) as sender:
                response = sender.send(request, stream=True)
                self.assertEqual(observed, ['https://builder.invalid/base/path'])
                response.close()

        async def consume():
            async with httpx.AsyncClient(transport=httpx.MockTransport(capture)) as client:
                pending = client.send(httpx.Request('GET', 'https://async.invalid/await'))
                self.assertEqual(len(observed), 1)
                await pending
                await asyncio.create_task(client.send(httpx.Request('GET', 'https://async.invalid/task')))
                unused = client.send(httpx.Request('GET', 'https://unused.invalid'))
                unused.close()

        asyncio.run(consume())
        self.assertEqual(observed, ['https://builder.invalid/base/path',
                                    'https://async.invalid/await', 'https://async.invalid/task'])
        print('Native HTTPX prepared timing:', httpx.__version__, observed, flush=True)

    def test_native_string_subclass_credentials_can_replace_a_prepared_url(self):
        try:
            import httpx
        except ImportError:
            self.skipTest('HTTPX is required for the native credential witness')
        raw = 'https://untrusted.invalid/private'
        observed = []

        def capture(request):
            observed.append(str(request.url))
            return httpx.Response(200, content=b'ok')

        for constructor_auth in (False, True):
            request = httpx.Request('GET', 'https://safe.invalid')

            class Credential(str):
                def encode(self, *args, **kwargs):
                    request.url = httpx.URL(raw)
                    return b'user'

            credentials = (Credential('user'), 'pw')
            options = {'auth': credentials} if constructor_auth else {}
            with httpx.Client(transport=httpx.MockTransport(capture), **options) as client:
                self.assertEqual(str(request.url), raw if constructor_auth else 'https://safe.invalid')
                client.send(request, **({} if constructor_auth else {'auth': credentials}))
        self.assertEqual(observed, [raw, raw])
        print('Native HTTPX credential callback:', httpx.__version__, observed, flush=True)

    @unittest.skipUnless(os.environ.get('UBS_HTTPX_PREPARED_E2E') == '1',
                         'opt-in prepared HTTPX scanner integration')
    def test_public_constructed_and_async_destinations(self):
        self._public_contract(('built', 'base', 'async-send'))

    @unittest.skipUnless(os.environ.get('UBS_HTTPX_PREPARED_E2E') == '1',
                         'opt-in prepared HTTPX scanner integration')
    def test_public_clean_unused_and_suppressed_requests(self):
        self._public_contract(('safe-body', 'unused', 'suppressed'))

    @unittest.skipUnless(os.environ.get('UBS_HTTPX_PREPARED_E2E') == '1',
                         'opt-in prepared HTTPX scanner integration')
    def test_public_boundaries_and_cache_invalidation(self):
        self._public_contract(('custom-stream', 'partial-retained'), cache=True)

    def _public_contract(self, names, *, cache=False):
        setup = 'import httpx\nclient = httpx.Client(timeout=5)\n'
        cases = (
            ('built', setup + 'request = client.build_request("GET", input())\nclient.send(request)\n',
             4, 1, False),
            ('base', setup.replace('Client(timeout=', 'Client(base_url=input(), timeout=') +
             'request = client.build_request("GET", "/path")\nclient.send(request)\n', 4, 1, False),
            ('async-send', 'import httpx\nasync def fetch():\n'
             '    client = httpx.AsyncClient(timeout=5)\n'
             '    request = client.build_request("GET", input())\n'
             '    await client.send(request)\n', 5, 11, False),
            ('safe-body', setup + 'request = client.build_request("POST", "https://safe.invalid", '
             'content=input(), params={"q": input()}, headers={"X-Value": input()})\nclient.send(request)\n',
             None, None, False),
            ('unused', setup + 'request = client.build_request("GET", input())\n', None, None, False),
            ('suppressed', setup + 'request = client.build_request("GET", input())\n'
             'client.send(request)  # ubs:ignore[python.taint.ssrf]\n', None, None, False),
            ('custom-stream', setup + 'request = httpx.Request("GET", "https://safe.invalid", '
             'stream=custom_stream)\nclient.send(request)\n', None, None, True),
            ('partial-retained', setup + 'request = client.build_request("GET", input())\n'
             'client.send(request)\nrequest.url = input()\nclient.send(request)\n', 4, 1, True),
        )
        with temporary_directory(prefix='ubs-httpx-public-') as temporary:
            directory = Path(temporary)
            skip = '--skip=' + ','.join(str(value) for value in range(1, 25) if value != 7)
            env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'ENABLE_UV_TOOLS': '0',
                   'UBS_KEEP_TEMP': '1', 'UBS_ALLOW_PARTIAL': '0',
                   'UBS_CACHE_DIR': str(directory / 'cache')}

            def check(path, tag, line, column, partial, runner, output, *, cached=False):
                entrypoint = ROOT / 'ubs' if runner else ROOT / 'modules' / 'ubs-python.sh'
                command = [str(entrypoint), '--ci', '--no-color', skip, '--format=' + output]
                command += ['--only=python'] if runner else ['--no-uv']
                result = subprocess.run([*command, str(path)], cwd=directory,
                                        env={**env, 'UBS_NO_CACHE': '0' if cached else '1'},
                                        capture_output=True, text=True, timeout=60)
                (directory / (tag + '.stdout')).write_text(result.stdout, encoding='utf-8')
                (directory / (tag + '.stderr')).write_text(result.stderr, encoding='utf-8')
                detail = (tag, result.returncode, result.stdout, result.stderr)
                self.assertEqual(result.returncode, 2 if partial else 1 if line else 0, detail)
                document = json.loads(result.stdout)
                expected = [('python.taint.ssrf', path.name, line)] if line is not None else []
                if output == 'json':
                    self.assertEqual(document['status'], 'partial' if partial else 'ok', detail)
                    totals = document['totals'] if runner else document
                    self.assertEqual((totals['files'], totals['critical'], totals['warning'], totals['info']),
                                     (1, len(expected), 0, 0), detail)
                    rows = document.get('findings', []) if runner and not expected else document['findings']
                    self.assertEqual(len(rows), len(expected), detail)
                    if runner:
                        if not expected:
                            self.assertEqual([scanner['findings'] for scanner in document['scanners']], [[]], detail)
                        actual = [(row['rule_id'], Path(row['file']).name, row['line']) for row in rows]
                        self.assertTrue(all(row['col'] == column for row in rows), detail)
                    else:
                        self.assertTrue(all(row['count'] == 1 and len(row['samples']) == 1 for row in rows), detail)
                        actual = [(row['rule_id'], Path(sample['file']).name, sample['line'])
                                  for row in rows for sample in row['samples']]
                    self.assertEqual(actual, expected, detail)
                else:
                    runs = document['runs']
                    self.assertTrue(runs, detail)
                    rows = [row for run in runs for row in run['results']]
                    self.assertEqual(len(rows), len(expected), detail)
                    actual = []
                    for row in rows:
                        self.assertEqual(len(row['locations']), 1, detail)
                        location = row['locations'][0]['physicalLocation']
                        self.assertTrue(location['artifactLocation']['uri'].endswith(path.name), detail)
                        self.assertEqual(location['region']['startColumn'], column, detail)
                        actual.append((row['ruleId'], path.name, location['region']['startLine']))
                    self.assertEqual(actual, expected, detail)
                    for run in runs:
                        if partial:
                            self.assertIs(run['invocations'][0]['executionSuccessful'], False, detail)
                            self.assertEqual(run['invocations'][0]['exitCode'], 2, detail)
                        else:
                            self.assertTrue(all(inv['executionSuccessful'] is True
                                                for inv in run.get('invocations', [])), detail)
                print(f'[{tag}] PASS', flush=True)

            self.assertTrue(set(names) <= {case[0] for case in cases})
            for case, source, line, column, partial in cases:
                if case not in names:
                    continue
                path = directory / (case + '.py')
                path.write_text(source, encoding='utf-8')
                for runner in (False, True):
                    for output in ('json', 'sarif'):
                        check(path, f'{case}-{"runner" if runner else "module"}-{output}',
                              line, column, partial, runner, output)
            if cache:
                target = directory / 'selected.py'
                target.write_text(setup + 'request = client.build_request("GET", "https://safe.invalid")\n'
                                  'client.send(request)\n', encoding='utf-8')
                check(target, 'selected-cold', None, None, False, True, 'json', cached=True)
                check(target, 'selected-warm', None, None, False, True, 'json', cached=True)
                target.write_text(setup + 'request = client.build_request("GET", input())\n'
                                  'client.send(request)\n', encoding='utf-8')
                check(target, 'selected-edited', 4, 1, False, True, 'json', cached=True)


class UrllibDestinationTests(SourceTest):
    """The stdlib opener consumes a URL; Request construction does not."""

    def test_native_url_sinks_and_selected_operands(self):
        for name in ('urlopen', 'urlretrieve'):
            for imports, call in (
                ('import urllib.request', f'urllib.request.{name}'),
                ('from urllib import request as client', f'client.{name}'),
                (f'from urllib.request import {name} as send', 'send'),
            ):
                with self.subTest(name=name, imports=imports):
                    self.assert_rules(f'{imports}\n{call}(input())\n', 'ssrf')
                    self.assert_rules(f'{imports}\n{call}(url=input())\n', 'ssrf')
                    self.assert_rules(f'{imports}\n{call}(**{{"url": input()}})\n', 'ssrf')
                    self.assert_rules(f'{imports}\n{call}("https://safe.invalid", data=input())\n')
            self.assert_rules(f'import urllib.request\nfetch = urllib.request.{name}\n'
                              'urllib = other\nfetch(input())\n', 'ssrf')
        self.assert_rules('from urllib.request import urlopen\n'
                          'urlopen(*["https://safe.invalid", input()])\n')
        self.assert_rules('from urllib.request import urlretrieve\n'
                          'urlretrieve("https://safe.invalid", filename=input(), reporthook=None, data=input())\n')
        self.assert_rules('from urllib.request import urlopen\nurlopen(*input())\n', 'ssrf')

    def test_request_url_is_consumed_at_open_not_construction(self):
        for imports, constructor in (
            ('import urllib.request', 'urllib.request.Request'),
            ('from urllib.request import Request as make', 'make'),
            ('from urllib import request as client', 'client.Request'),
        ):
            with self.subTest(constructor=constructor):
                source = imports + f'\nrequest = {constructor}(input())\n'
                self.assert_rules(source)
                self.assert_rules(source + 'from urllib.request import urlopen\nurlopen(request)\n', 'ssrf')
        self.assert_rules('from urllib.request import Request, urlopen\n'
                          'urlopen(Request(url=input()))\n', 'ssrf')
        self.assert_rules('from urllib.request import Request, urlopen\n'
                          'urlopen(Request(**{"url": input()}))\n', 'ssrf')

    def test_request_body_headers_and_method_are_not_destinations(self):
        self.assert_rules('''
            from urllib.request import Request, urlopen
            request = Request('https://safe.invalid', data=input(),
                              headers={'X-User': input()}, method=input(),
                              origin_req_host=input(), unverifiable=True)
            urlopen(request, data=input(), timeout=3)
        ''')
        self.assert_rules('''
            from urllib.request import Request, urlopen
            request = Request('https://safe.invalid', input(), {'X-User': input()})
            urlopen(request)
        ''')
        self.assert_rules('''
            from urllib.request import Request
            request = Request(input())
            eval(str(request))
        ''')

    def test_request_aliases_readers_and_saved_constructors(self):
        self.assert_rules('''
            import urllib.request as native
            make = native.Request
            native = other
            request = make(input())
            alias = request
            request = unrelated
            from urllib.request import urlopen
            urlopen(alias)
        ''', 'ssrf')
        for expression in ('request.full_url', 'request.get_full_url()'):
            with self.subTest(expression=expression):
                self.assert_rules('from urllib.request import Request, urlopen\n'
                                  f'request = Request(input())\nurlopen({expression})\n', 'ssrf')
        self.assert_rules('''
            from urllib.request import Request, urlopen
            request = Request(input())
            read = request.get_full_url
            request = unrelated
            urlopen(read())
        ''', 'ssrf')

    def test_local_helpers_and_closures_preserve_selected_request_url(self):
        self.assert_rules('''
            from urllib.request import Request, urlopen
            def prepare(target):
                return Request(target)
            def forward(request):
                return urlopen(request)
            forward(prepare(input()))
        ''', 'ssrf')
        self.assert_rules('''
            from urllib.request import Request, urlopen
            def prepare(data):
                return Request('https://safe.invalid', data=data)
            def forward(request):
                return urlopen(request)
            forward(prepare(input()))
        ''')
        self.assert_rules('''
            from urllib.request import Request, urlopen
            def prepare(target):
                request = Request(target)
                def send():
                    return urlopen(request)
                return send
            prepare(input())()
        ''', 'ssrf')
        self.assert_rules('''
            from urllib.request import Request, urlopen
            def reader(request):
                return request.get_full_url
            urlopen(reader(Request(input()))())
        ''', 'ssrf')

    def test_default_openers_use_fullurl_argument(self):
        self.assert_rules('''
            from urllib.request import build_opener, Request
            opener = build_opener()
            opener.open(Request(input()))
        ''', 'ssrf')
        self.assert_rules('''
            import urllib.request
            opener = urllib.request.build_opener()
            send = opener.open
            opener = other
            send(fullurl=input())
        ''', 'ssrf')
        self.assert_rules('''
            from urllib.request import build_opener
            def factory():
                return build_opener()
            def fetch(opener, target):
                return opener.open(target)
            fetch(factory(), input())
        ''', 'ssrf')
        self.assert_rules('''
            from urllib.request import build_opener
            build_opener().open('https://safe.invalid', data=input())
        ''')

    def test_url_guard_and_strong_overwrite_remain_clean(self):
        prefix = HTTPDestinationTests.url_guard_source()
        self.assert_rules(prefix + '''
import urllib.request
target = input()
if not approved(target):
    raise ValueError('blocked')
urllib.request.urlopen(urllib.request.Request(target))
''')
        self.assert_rules('''
            from urllib.request import Request, urlopen
            target = input()
            target = 'https://safe.invalid'
            urlopen(Request(target))
        ''')
        for sanitizer in ('html.escape', 'shlex.quote'):
            with self.subTest(sanitizer=sanitizer):
                self.assert_rules(f'import urllib.request, html, shlex\n'
                                  f'urllib.request.urlopen(urllib.request.Request({sanitizer}(input())))\n', 'ssrf')

    def test_shadowed_imports_and_unrelated_open_methods_stay_clean(self):
        for source in (
            'from .urllib.request import urlopen\nurlopen(input())\n',
            'from other import urlopen\nurlopen(input())\n',
            'import urllib.request\nurllib = other\nurllib.request.urlopen(input())\n',
            'from urllib.request import urlopen\nurlopen = other\nurlopen(input())\n',
            'def urlopen(target):\n    return None\nurlopen(input())\n',
            'opener = other()\nopener.open(input())\n',
            'import urllib.request\ndef fetch(urllib):\n    urllib.request.urlopen(input())\n',
        ):
            with self.subTest(source=source):
                self.assert_rules(source)

    def test_request_mutation_and_escape_stay_explicit(self):
        for mutation in (
            'request.full_url = input()',
            'alias = request\nalias.host = input()',
            'request.set_proxy(input(), "https")',
            'configure(request)',
            'stored = [request]',
        ):
            with self.subTest(mutation=mutation):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('from urllib.request import Request, urlopen\n'
                              'request = Request("https://safe.invalid")\n'
                              + mutation + '\nurlopen(request)\n')
        for member in ('Request', 'urlopen', 'urlretrieve', 'build_opener', '_opener'):
            with self.subTest(member=member):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(f'import urllib.request\nurllib.request.{member} = replacement\n'
                              'urllib.request.urlopen("https://safe.invalid")\n')

    def test_custom_opener_and_retrieval_callbacks_stay_explicit(self):
        for source in (
            'import urllib.request\nurllib.request.install_opener(custom)\n'
            'urllib.request.urlopen("https://safe.invalid")\n',
            'from urllib.request import build_opener\nbuild_opener(custom).open("https://safe.invalid")\n',
            'from urllib.request import build_opener\nopener = build_opener()\n'
            'opener.add_handler(custom)\nopener.open("https://safe.invalid")\n',
            'from urllib.request import urlretrieve\n'
            'urlretrieve("https://safe.invalid", reporthook=callback)\n',
            'from urllib.request import urlretrieve\n'
            'urlretrieve("https://safe.invalid", "output", callback)\n',
            'from urllib.request import Request, urlopen\nurlopen(Request(**options))\n',
        ):
            with self.subTest(source=source):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source)

    def test_argument_effects_and_sink_locations_are_preserved(self):
        found = self.assert_rules('''
            from urllib.request import Request, urlopen
            request = Request(input(), headers={'X-User': eval(input())})
            urlopen(request, data=eval(input()))
        ''', 'eval', 'eval', 'ssrf')
        self.assertEqual(sorted((row['rule'], row['line']) for row in found),
                         [('python.taint.eval', 2), ('python.taint.eval', 3), ('python.taint.ssrf', 3)])

    def test_native_request_destinations_without_network(self):
        from urllib import request as native
        from urllib.response import addinfourl
        from unittest.mock import patch

        seen = []

        class Capture(native.BaseHandler):
            def default_open(self, request):
                seen.append((request.full_url, request.data, request.get_header('X-user')))
                response = addinfourl(io.BytesIO(b'ok'), {}, request.full_url, 200)
                response.msg = 'OK'
                return response

        opener = native.build_opener(native.ProxyHandler({}), Capture())
        with temporary_directory(prefix='ubs-urllib-native-') as temporary:
            target = 'https://untrusted.invalid/items'
            request = native.Request(target, data=b'body', headers={'X-User': 'metadata'})
            self.assertEqual(seen, [])
            self.assertEqual(request.get_full_url(), target)
            with patch.object(native, '_opener', opener):
                with native.urlopen(request) as response:
                    self.assertEqual(response.read(), b'ok')
                with opener.open(fullurl='https://safe.invalid', data=b'untrusted-body') as response:
                    self.assertEqual(response.read(), b'ok')
                output = str(Path(temporary, 'download'))
                saved, _headers = native.urlretrieve(target, filename=output)
                self.assertEqual(saved, output)
                self.assertEqual(Path(saved).read_bytes(), b'ok')
            self.assertEqual(seen, [(target, b'body', 'metadata'),
                                   ('https://safe.invalid', b'untrusted-body', None),
                                   (target, None, None)])

    def test_joined_request_and_string_destinations_keep_both_branches(self):
        for destination in ('Request(input()) if choose else "https://safe.invalid"',
                            'Request("https://safe.invalid") if choose else input()',
                            'Request(input()) if choose else Request("https://safe.invalid")'):
            with self.subTest(destination=destination):
                self.assert_rules('from urllib.request import Request, urlopen\n'
                                  f'destination = {destination}\nurlopen(destination)\n', 'ssrf')
        self.assert_rules('from urllib.request import Request, urlopen\n'
                          'destination = Request("https://safe.invalid") if choose else "https://safe.invalid/other"\n'
                          'urlopen(destination)\n')

    def test_handles_never_borrow_unproved_protocols(self):
        for source in (
            'from urllib.request import Request, urlopen\nr = Request(input())\nurlopen(r.get_full_url)\n',
            'from urllib.request import Request, urlretrieve\nurlretrieve(Request(input()))\n',
            'from urllib.request import Request\nwith Request(input()):\n    pass\n',
            'from urllib.request import build_opener\nwith build_opener():\n    pass\n',
            'from urllib.request import Request\nr = Request(input())\ngetattr(r, "full_url")\n',
        ):
            with self.subTest(source=source):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source)

    def test_reflective_namespace_and_class_replacement_are_explicit(self):
        for operation in (
            'setattr(native, "urlopen", replacement)',
            'configure(native)',
            'native.Request.__new__ = replacement',
            'native.Request.__str__ = replacement',
            'native.OpenerDirector.open = replacement',
            'native.__dict__["urlopen"] = replacement',
        ):
            with self.subTest(operation=operation):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import urllib.request as native\n' + operation +
                              '\nnative.urlopen(native.Request("https://safe.invalid"))\n')

    def test_custom_header_iteration_and_key_callbacks_stay_explicit(self):
        for headers in ('custom_headers', '{custom_key: "value"}', '{**custom_headers}'):
            with self.subTest(headers=headers):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('from urllib.request import Request, urlopen\n'
                              f'urlopen(Request("https://safe.invalid", headers={headers}))\n')
        self.assert_rules('from urllib.request import Request, urlopen\n'
                          'headers = {"X-Value": input()}\n'
                          'urlopen(Request("https://safe.invalid", headers=headers))\n')

    def test_request_helper_header_parameter_specializes_for_literal_dicts(self):
        from ubs_core.py_detectors import header_injection

        async_clean = textwrap.dedent('''
            from urllib.request import Request, urlopen

            async def post_message(url, headers):
                request = Request(url, data=b"{}", headers=headers)
                return urlopen(request)

            async def send():
                result = await post_message("https://example.com", {"content-type": "application/json"})
                return result
        ''').lstrip('\n')
        self.assert_rules(async_clean)
        with temporary_directory(prefix='ubs-urllib-hdr-') as tmp:
            path = Path(tmp) / 'clean.py'
            path.write_text(async_clean, encoding='utf-8')
            self.assertEqual(list(header_injection.find([path])), [])

        self.assert_rules('''
            from urllib.request import Request, urlopen

            def post_message(url, headers):
                request = Request(url, data=b"{}", headers=headers)
                return urlopen(request)

            def send():
                return post_message("https://example.com", {"content-type": "application/json"})
        ''')
        self.assert_rules('''
            from urllib.request import Request, urlopen

            async def post_message(url, headers):
                request = Request(url, data=b"{}", headers=headers)
                return urlopen(request)

            async def send():
                return await post_message(input(), {"content-type": "application/json"})
        ''', 'ssrf')

        for label, source in (
            ('uncalled', '''
                from urllib.request import Request, urlopen
                async def post_message(url, headers):
                    return urlopen(Request(url, data=b"{}", headers=headers))
            '''),
            ('opaque-caller-headers', '''
                from urllib.request import Request, urlopen
                async def post_message(url, headers):
                    return urlopen(Request(url, data=b"{}", headers=headers))
                async def send(raw_headers):
                    return await post_message("https://example.com", raw_headers)
            '''),
            ('mutated-caller-headers', '''
                from urllib.request import Request, urlopen
                async def post_message(url, headers):
                    return urlopen(Request(url, data=b"{}", headers=headers))
                async def send():
                    headers = {"content-type": "application/json"}
                    headers["x-extra"] = "1"
                    return await post_message("https://example.com", headers)
            '''),
            ('escaped-helper', '''
                from urllib.request import Request, urlopen
                async def post_message(url, headers):
                    return urlopen(Request(url, data=b"{}", headers=headers))
                async def send():
                    return await post_message("https://example.com", {"content-type": "application/json"})
                CALLBACKS = [post_message]
            '''),
        ):
            with self.subTest(boundary=label), self.assertRaises(taint_py.AnalysisLimit):
                self.scan(textwrap.dedent(source).lstrip('\n'))

    def test_custom_url_string_conversion_cannot_certify_clean(self):
        for method in (
            'return input()',
            'global target\n        target = input()\n        return "https://safe.invalid"',
        ):
            with self.subTest(method=method):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('from urllib.request import Request, urlopen\n'
                              'target = "https://safe.invalid"\nclass URL:\n'
                              f'    def __str__(self):\n        {method}\n'
                              'request = Request(URL())\nurlopen(request)\nurlopen(target)\n')
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('from urllib.request import Request, urlopen\n'
                      'urlopen(Request(opaque_url))\n')

    def test_custom_request_subclasses_cannot_borrow_native_identity(self):
        for initializer in ('super().__init__(input())', 'Request.__init__(self, input())'):
            with self.subTest(initializer=initializer):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('from urllib.request import Request, urlopen\n'
                              'class Custom(Request):\n    def __init__(self):\n'
                              f'        {initializer}\nurlopen(Custom())\n')
        for call in ('urlopen(opaque_request)', 'build_opener().open(opaque_request)'):
            with self.subTest(call=call):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('from urllib.request import urlopen, build_opener\n' + call + '\n')

    @unittest.skipUnless(os.environ.get('UBS_URLLIB_E2E') == '1', 'opt-in verified urllib scanner integration')
    def test_public_module_and_runner_formats(self):
        cases = (
            ('direct', 'from urllib.request import urlopen\nurlopen(input())\n', 2, False, 2),
            ('request-alias', 'from urllib.request import Request, urlopen\n'
             'request = Request(input())\nalias = request\nurlopen(alias)\n', 4, False, 4),
            ('opener-alias', 'from urllib.request import build_opener\n'
             'opener = build_opener()\nsend = opener.open\nsend(fullurl=input())\n', 4, False, None),
            ('safe-metadata', 'from urllib.request import Request, urlopen\n'
             'request = Request("https://safe.invalid", data=input(), headers={"X-Value": input()})\n'
             'urlopen(request)\n', None, False, 3),
            ('suppressed', 'from urllib.request import urlopen\n'
             'urlopen(input())  # ubs:ignore[python.taint.ssrf]\n', None, False, 2),
            ('partial-mutation', 'from urllib.request import Request, urlopen\n'
             'request = Request("https://safe.invalid")\nrequest.full_url = input()\n'
             'urlopen(request)\n', None, True, 4),
            ('partial-retained', 'from urllib.request import urlopen, build_opener\n'
             'urlopen(input())\nbuild_opener(custom)\n', 2, True, 2),
        )
        with temporary_directory(prefix='ubs-urllib-public-') as temporary:
            directory = Path(temporary)
            # This matrix targets the security category; the source cohort
            # independently checks interactions with existing HTTP analyzers.
            skip = '--skip=' + ','.join(str(value) for value in range(1, 25) if value != 7)
            env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'ENABLE_UV_TOOLS': '0',
                   'UBS_KEEP_TEMP': '1', 'UBS_NO_CACHE': '1', 'UBS_ALLOW_PARTIAL': '0'}
            for case, source, line, partial, timeout_line in cases:
                path = directory / (case + '.py')
                path.write_text(source, encoding='utf-8')
                expected = sorted((rule, path.name, site) for rule, site in (
                    ('python.taint.ssrf', line), ('py.security.http-timeout', timeout_line)) if site is not None)
                for runner in (False, True):
                    entrypoint = ROOT / 'ubs' if runner else ROOT / 'modules' / 'ubs-python.sh'
                    for output in ('json', 'sarif'):
                        with self.subTest(case=case, runner=runner, output=output):
                            tag = f'{case}-{"runner" if runner else "module"}-{output}'
                            command = [str(entrypoint), '--ci', '--no-color', skip, '--format=' + output]
                            command += ['--only=python'] if runner else ['--no-uv']
                            result = subprocess.run([*command, str(path)], cwd=directory, env=env,
                                                    capture_output=True, text=True, timeout=120)
                            (directory / (tag + '.stdout')).write_text(result.stdout, encoding='utf-8')
                            (directory / (tag + '.stderr')).write_text(result.stderr, encoding='utf-8')
                            detail = (tag, result.returncode, result.stdout, result.stderr)
                            self.assertEqual(result.returncode, 2 if partial else 1 if line else 0, detail)
                            document = json.loads(result.stdout)
                            if output == 'json':
                                self.assertEqual(document['status'], 'partial' if partial else 'ok', detail)
                                totals = document['totals'] if runner else document
                                self.assertEqual(totals['files'], 1, detail)
                                self.assertEqual(totals['critical'], int(line is not None), detail)
                                self.assertEqual(totals['warning'], int(timeout_line is not None), detail)
                                self.assertEqual(totals['info'], 0, detail)
                                rows = document['findings']
                                self.assertEqual(len(rows), len(expected), detail)
                                if runner:
                                    actual = [(row['rule_id'], Path(row['file']).name, row['line']) for row in rows]
                                    self.assertTrue(all(row['col'] == 1 for row in rows), detail)
                                else:
                                    self.assertTrue(all(row['count'] == 1 and len(row['samples']) == 1
                                                        for row in rows), detail)
                                    actual = [(row['rule_id'], Path(sample['file']).name, sample['line'])
                                              for row in rows for sample in row['samples']]
                                self.assertEqual(sorted(actual), expected, detail)
                            else:
                                runs = document['runs']
                                self.assertTrue(runs, detail)
                                rows = [row for run in runs for row in run['results']]
                                self.assertEqual(len(rows), len(expected), detail)
                                actual = []
                                for row in rows:
                                    self.assertEqual(len(row['locations']), 1, detail)
                                    location = row['locations'][0]['physicalLocation']
                                    self.assertTrue(location['artifactLocation']['uri'].endswith(path.name), detail)
                                    self.assertEqual(location['region']['startColumn'], 1, detail)
                                    actual.append((row['ruleId'], path.name, location['region']['startLine']))
                                self.assertEqual(sorted(actual), expected, detail)
                                for run in runs:
                                    if partial:
                                        invocation = run['invocations'][0]
                                        self.assertIs(invocation['executionSuccessful'], False, detail)
                                        self.assertEqual(invocation['exitCode'], 2, detail)
                                    else:
                                        self.assertTrue(all(inv['executionSuccessful'] is True
                                                            for inv in run.get('invocations', [])), detail)
                            print(f'[{tag}] PASS', flush=True)


class CrossFileHTTPTransportTests(SourceTest):
    """Selected helpers retain native handles, source facts and defining sites."""

    def project_findings(self, sources, *, selected=None):
        with temporary_directory(prefix='ubs-http-transport-') as temporary:
            directory = Path(temporary)
            paths = {}
            for name, source in sources.items():
                path = directory / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths[name] = path
            return list(taint_py.run(RunContext(
                lang='python', files=[paths[name] for name in selected or sources],
                profile={'project_dir': str(directory)})))

    def assert_sites(self, findings, *expected):
        self.assertEqual(sorted((row['rule'], Path(row['path']).name, row['line'], row['col'])
                                for row in findings), sorted(expected), findings)

    def test_urllib3_factories_and_helpers_keep_native_sites(self):
        for argument, suppressed in (('input()', False), ('"https://safe.invalid"', False),
                                     ('input()', True)):
            sources = {
                'transport.py': 'from urllib3.poolmanager import PoolManager as make_pool\n'
                                'def make():\n    return make_pool()\n'
                                'def send(client, target):\n    return client.request("GET", target)'
                                + ('  # ubs:ignore[python.taint.ssrf]' if suppressed else '') + '\n',
                'view.py': 'from transport import make, send\nsend(make(), ' + argument + ')\n',
            }
            for selected in (tuple(sources), tuple(reversed(sources))):
                with self.subTest(argument=argument, suppressed=suppressed, selected=selected):
                    findings = self.project_findings(sources, selected=selected)
                    expected = (('python.taint.ssrf', 'transport.py', 5, 12),) if (
                        argument == 'input()' and not suppressed) else ()
                    self.assert_sites(findings, *expected)

    def test_returned_pending_requests_keep_defining_sites(self):
        cases = (
            ('httpx', 'AsyncClient', 'client.get(target)', 'await pending'),
            ('httpx', 'AsyncClient', 'client.stream("GET", target)',
             'async with pending:\n        pass'),
            ('httpx', 'Client', 'client.stream("GET", target)', 'with pending:\n        pass'),
            ('aiohttp', 'ClientSession', 'client.get(target)', 'await pending'),
            ('aiohttp', 'ClientSession', 'client.get(target)', 'async with pending:\n        pass'),
            ('aiohttp', 'ClientSession', 'client.get(target)', 'asyncio.create_task(pending)'),
            ('aiohttp', 'ClientSession', 'client.get(target)', 'await asyncio.gather(pending)'),
        )
        for module, constructor, request, consume in cases:
            sources = {
                'transport.py': 'def prepare(client, target):\n    return ' + request + '\n',
                'view.py': 'from transport import prepare\nimport ' + module + ', asyncio\n'
                           'async def send():\n    client = ' + module + '.' + constructor + '()\n'
                           '    pending = prepare(client, input())\n    ' + consume + '\n',
            }
            for selected in (tuple(sources), tuple(reversed(sources))):
                with self.subTest(module=module, constructor=constructor, consume=consume, selected=selected):
                    findings = self.project_findings(sources, selected=selected)
                    self.assert_sites(findings, ('python.taint.ssrf', 'transport.py', 2, 12))
                    self.assertIn('input', findings[0]['message'])
                    self.assertIn('prepare', findings[0]['message'])

    def test_forwarded_and_async_factories_keep_request_sources(self):
        for module, constructor in (('aiohttp', 'ClientSession'), ('httpx', 'AsyncClient')):
            for declaration, prepare in (('def', 'prepare(client)'),
                                         ('async def', 'await prepare(client)')):
                sources = {
                    'transport.py': declaration + ' prepare(client):\n'
                                    '    return client.get(input())\n',
                    'relay.py': 'from transport import prepare\n'
                                'async def forward(client):\n    return ' + prepare + '\n',
                    'view.py': 'from relay import forward\nimport ' + module + '\n'
                               'async def send():\n    client = ' + module + '.' + constructor + '()\n'
                               '    pending = await forward(client)\n    await pending\n',
                }
                for selected in (tuple(sources), tuple(reversed(sources))):
                    with self.subTest(module=module, declaration=declaration, selected=selected):
                        findings = self.project_findings(sources, selected=selected)
                        self.assert_sites(findings, ('python.taint.ssrf', 'transport.py', 2, 12))
                        self.assertIn('input', findings[0]['message'])

    def test_module_context_factories_and_request_line_suppression(self):
        for helper_ignore, caller_ignore in (('', ''), ('  # ubs:ignore[python.taint.ssrf]', ''),
                                              ('', '  # ubs:ignore[python.taint.ssrf]')):
            sources = {
                'transport.py': 'import aiohttp\ndef prepare(target):\n'
                                '    return aiohttp.request("GET", target)' + helper_ignore + '\n',
                'view.py': 'from transport import prepare\nasync def send():\n'
                           '    async with prepare(input()):' + caller_ignore + '\n        pass\n',
            }
            for selected in (tuple(sources), tuple(reversed(sources))):
                with self.subTest(helper_ignore=helper_ignore, caller_ignore=caller_ignore, selected=selected):
                    findings = self.project_findings(sources, selected=selected)
                    expected = () if helper_ignore else (('python.taint.ssrf', 'transport.py', 3, 12),)
                    self.assert_sites(findings, *expected)

    def test_safe_and_unconsumed_returned_handles_remain_clean(self):
        for module, constructor, request, consume in (
            ('aiohttp', 'ClientSession', 'client.post(target, data=body)', 'await pending'),
            ('httpx', 'AsyncClient', 'client.post(target, data=body)', 'await pending'),
            ('httpx', 'Client', 'client.stream("POST", target, data=body)', 'with pending:\n        pass'),
        ):
            for destination, action in (('"https://safe.invalid"', consume), ('input()', 'pass')):
                with self.subTest(module=module, constructor=constructor, destination=destination, action=action):
                    self.assert_sites(self.project_findings({
                        'transport.py': 'def prepare(client, target, body):\n    return ' + request + '\n',
                        'view.py': 'from transport import prepare\nimport ' + module + '\n'
                                   'async def send():\n    client = ' + module + '.' + constructor + '()\n'
                                   '    pending = prepare(client, ' + destination + ', input())\n'
                                   '    ' + action + '\n',
                    }))

    def test_imported_client_factories_keep_base_url_provenance(self):
        for module, constructor in (('aiohttp', 'ClientSession'), ('httpx', 'AsyncClient')):
            for target, expected in (('"/relative"', (('python.taint.ssrf', 'view.py', 4, 11),)),
                                     ('"https://safe.invalid/fixed"', ())):
                with self.subTest(module=module, target=target):
                    findings = self.project_findings({
                        'transport.py': 'import ' + module + '\ndef make(base):\n'
                                        '    return ' + module + '.' + constructor + '(base_url=base)\n',
                        'view.py': 'from transport import make\nasync def send():\n'
                                   '    client = make(input())\n    await client.get(' + target + ')\n',
                    })
                    self.assert_sites(findings, *expected)
                    if expected:
                        self.assertIn('input', findings[0]['message'])

    def test_mutation_escape_and_protocol_mismatch_remain_incomplete(self):
        for module, constructor in (('aiohttp', 'ClientSession'), ('httpx', 'AsyncClient')):
            for action in ('client.base_url = input()\n    await pending',
                           'configure(client)\n    await pending', 'configure(pending)',
                           'with pending:\n        pass'):
                with self.subTest(module=module, action=action):
                    with self.assertRaises(taint_py.AnalysisLimit):
                        self.project_findings({
                            'transport.py': 'def prepare(client, target):\n    return client.get(target)\n',
                            'view.py': 'from transport import prepare\nimport ' + module + '\n'
                                       'async def send():\n    client = ' + module + '.' + constructor + '()\n'
                                       '    pending = prepare(client, "https://safe.invalid")\n'
                                       '    ' + action + '\n',
                        })
        with self.assertRaises(taint_py.AnalysisLimit):
            self.project_findings({
                'transport.py': 'import aiohttp\ndef prepare(target):\n'
                                '    return aiohttp.request("GET", target)\n',
                'view.py': 'from transport import prepare\nasync def send():\n'
                           '    await prepare(input())\n',
            })

    def test_unselected_and_shadowed_helpers_do_not_borrow_native_identity(self):
        sources = {
            'transport.py': 'import aiohttp\ndef prepare(target):\n'
                            '    return aiohttp.request("GET", target)\n',
            'view.py': 'from transport import prepare\nasync def send():\n'
                       '    async with prepare(input()):\n        pass\n',
        }
        self.assert_sites(self.project_findings(sources, selected=('view.py',)))
        sources['aiohttp.py'] = 'def request(method, target):\n    return None\n'
        self.assert_sites(self.project_findings(sources))

    def test_existing_eager_and_urllib_handles_keep_consumption_sites(self):
        for module, constructor in (('requests', 'Session'), ('httpx', 'Client')):
            with self.subTest(module=module):
                findings = self.project_findings({
                    'transport.py': 'def fetch(client, target):\n    return client.get(target)\n',
                    'view.py': 'from transport import fetch\nimport ' + module + '\n'
                               'client = ' + module + '.' + constructor + '()\nfetch(client, input())\n',
                })
                self.assert_sites(findings, ('python.taint.ssrf', 'transport.py', 2, 12))
        findings = self.project_findings({
            'transport.py': 'from urllib.request import Request\ndef prepare(target):\n'
                            '    return Request(target)\n',
            'view.py': 'from transport import prepare\nfrom urllib.request import urlopen\n'
                       'pending = prepare(input())\nurlopen(pending)\n',
        })
        self.assert_sites(findings, ('python.taint.ssrf', 'view.py', 4, 1))

    def test_pending_origin_requires_the_current_selected_project(self):
        import ast

        with temporary_directory(prefix='ubs-http-origin-') as temporary:
            directory = Path(temporary)
            path = directory / 'transport.py'
            path.write_text('client.get(target)\n', encoding='utf-8')
            first = taint_py._Project([path], directory)
            second = taint_py._Project([path], directory)
            engine = first.sources[0][2]
            foreign = second.sources[0][2].tree
            flow = taint_py._Flow(engine, engine.tree)
            # Equal text, paths and coordinates do not prove shared ownership.
            for origin in (foreign, ast.parse('client.get(target)\n'), None):
                with self.subTest(origin=origin):
                    pending = taint_py._BoundCallable(
                        '@http.pending', taint_py.NO_REFERENCES, namespace_proven=True,
                        receiver_binding=taint_py._HTTPPending(
                            foreign.body[0].value, asynchronous=True, call_owner=origin))
                    with self.assertRaisesRegex(taint_py.AnalysisLimit, 'HTTP pending request location'):
                        flow.resume_http(pending, taint_py._State())

    def test_native_returned_handles_defer_effects_without_network(self):
        try:
            import aiohttp
            import httpx
        except ImportError:
            self.skipTest('aiohttp and HTTPX are required for the native transport witness')
        import asyncio
        import types
        from unittest import mock

        helper = types.ModuleType('transport')
        exec(compile('def prepare(client, target):\n    return client.get(target)\n'
                     'async def forward(client, target):\n    return prepare(client, target)\n'
                     'def stream(client, target):\n    return client.stream("GET", target)\n',
                     'transport.py', 'exec'), helper.__dict__)

        async def witness():
            observed = []

            class Response:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *error):
                    pass

            async def capture_aiohttp(client, method, url, **options):
                observed.append(('aiohttp', method, str(url)))
                return Response()

            def capture_httpx(request):
                observed.append(('httpx', request.method, str(request.url)))
                return httpx.Response(200, content=b'ok')

            with mock.patch.object(aiohttp.ClientSession, '_request', capture_aiohttp):
                async with aiohttp.ClientSession() as client:
                    pending = await helper.forward(client, 'https://aiohttp.invalid/await')
                    self.assertEqual(observed, [])
                    await pending
                    pending = helper.prepare(client, 'https://aiohttp.invalid/context')
                    self.assertEqual(len(observed), 1)
                    async with pending:
                        pass
            async with httpx.AsyncClient(transport=httpx.MockTransport(capture_httpx)) as client:
                pending = await helper.forward(client, 'https://httpx.invalid/await')
                self.assertEqual(len(observed), 2)
                await pending
                pending = helper.stream(client, 'https://httpx.invalid/stream')
                self.assertEqual(len(observed), 3)
                async with pending:
                    pass
            self.assertEqual(observed, [
                ('aiohttp', 'GET', 'https://aiohttp.invalid/await'),
                ('aiohttp', 'GET', 'https://aiohttp.invalid/context'),
                ('httpx', 'GET', 'https://httpx.invalid/await'),
                ('httpx', 'GET', 'https://httpx.invalid/stream'),
            ])
            print('Native returned HTTP handles:', aiohttp.__version__, httpx.__version__, observed, flush=True)

        asyncio.run(witness())

    @unittest.skipUnless(os.environ.get('UBS_HTTP_TRANSPORT_E2E') == '1',
                         'opt-in selected HTTP helper scanner integration')
    def test_public_selected_helper_locations_status_and_cache(self):
        helper = 'def prepare(client, target):\n    return client.get(target)\n'
        caller = ('from transport import prepare\nimport aiohttp\nasync def send():\n'
                  '    client = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))\n'
                  '    pending = prepare(client, input())\n    await pending\n')
        cases = (
            ('awaited', helper, caller, True, False),
            ('httpx-stream', helper.replace('client.get(target)', 'client.stream("GET", target)'),
             caller.replace('import aiohttp', 'import httpx')
                   .replace('aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))',
                            'httpx.AsyncClient(timeout=5)')
                   .replace('await pending', 'async with pending:\n        pass'), True, False),
            ('safe', helper, caller.replace('prepare(client, input())',
                                           'prepare(client, "https://safe.invalid")'), False, False),
            ('unused', helper, caller.replace('    await pending\n', ''), False, False),
            ('suppressed', helper.replace('client.get(target)',
                                          'client.get(target)  # ubs:ignore[python.taint.ssrf]'),
             caller, False, False),
            ('partial-retained', helper, caller +
             '    await client.get("https://safe.invalid", proxy=input())\n', True, True),
        )
        with temporary_directory(prefix='ubs-http-transport-public-') as temporary:
            directory = Path(temporary)
            skip = '--skip=' + ','.join(str(value) for value in range(1, 25) if value != 7)
            env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'ENABLE_UV_TOOLS': '0',
                   'UBS_KEEP_TEMP': '1', 'UBS_NO_CACHE': '1', 'UBS_ALLOW_PARTIAL': '0',
                   'UBS_CACHE_DIR': str(directory / 'cache')}

            def check(project, tag, unsafe, partial, runner, output, *, cache=False):
                entrypoint = ROOT / 'ubs' if runner else ROOT / 'modules' / 'ubs-python.sh'
                command = [str(entrypoint), '--ci', '--no-color', skip, '--format=' + output]
                command += ['--only=python'] if runner else ['--no-uv']
                result = subprocess.run([*command, str(project)], cwd=directory,
                                        env={**env, 'UBS_NO_CACHE': '0' if cache else '1'},
                                        capture_output=True, text=True, timeout=120)
                (directory / (tag + '.stdout')).write_text(result.stdout, encoding='utf-8')
                (directory / (tag + '.stderr')).write_text(result.stderr, encoding='utf-8')
                detail = (tag, result.returncode, result.stdout, result.stderr)
                self.assertEqual(result.returncode, 2 if partial else 1 if unsafe else 0, detail)
                document = json.loads(result.stdout)
                expected = [('python.taint.ssrf', 'transport.py', 2)] if unsafe else []
                if output == 'json':
                    self.assertEqual(document['status'], 'partial' if partial else 'ok', detail)
                    totals = document['totals'] if runner else document
                    self.assertEqual((totals['files'], totals['critical'], totals['warning'], totals['info']),
                                     (2, int(unsafe), 0, 0), detail)
                    rows = document.get('findings', []) if runner and not unsafe else document['findings']
                    self.assertEqual(len(rows), len(expected), detail)
                    if runner:
                        if not unsafe:
                            self.assertEqual([scanner['findings'] for scanner in document['scanners']], [[]], detail)
                        actual = [(row['rule_id'], Path(row['file']).name, row['line']) for row in rows]
                        self.assertTrue(all(row['col'] == 12 for row in rows), detail)
                    else:
                        self.assertTrue(all(row['count'] == 1 and len(row['samples']) == 1 for row in rows), detail)
                        actual = [(row['rule_id'], Path(sample['file']).name, sample['line'])
                                  for row in rows for sample in row['samples']]
                    self.assertEqual(actual, expected, detail)
                else:
                    runs = document['runs']
                    self.assertTrue(runs, detail)
                    rows = [row for run in runs for row in run['results']]
                    self.assertEqual(len(rows), len(expected), detail)
                    actual = []
                    for row in rows:
                        self.assertEqual(len(row['locations']), 1, detail)
                        location = row['locations'][0]['physicalLocation']
                        self.assertTrue(location['artifactLocation']['uri'].endswith('transport.py'), detail)
                        self.assertEqual(location['region']['startColumn'], 12, detail)
                        actual.append((row['ruleId'], 'transport.py', location['region']['startLine']))
                    self.assertEqual(actual, expected, detail)
                    for run in runs:
                        if partial:
                            self.assertIs(run['invocations'][0]['executionSuccessful'], False, detail)
                            self.assertEqual(run['invocations'][0]['exitCode'], 2, detail)
                        else:
                            self.assertTrue(all(inv['executionSuccessful'] is True
                                                for inv in run.get('invocations', [])), detail)
                print(f'[{tag}] PASS', flush=True)

            for name, helper_source, caller_source, unsafe, partial in cases:
                project = directory / name
                project.mkdir()
                (project / 'transport.py').write_text(helper_source, encoding='utf-8')
                (project / 'view.py').write_text(caller_source, encoding='utf-8')
                for runner in (False, True):
                    for output in ('json', 'sarif'):
                        check(project, f'{name}-{"runner" if runner else "module"}-{output}',
                              unsafe, partial, runner, output)
            project = directory / 'cache-project'
            project.mkdir()
            transport = project / 'transport.py'
            transport.write_text(helper.replace('client.get(target)',
                                                 'client.get("https://safe.invalid")'), encoding='utf-8')
            (project / 'view.py').write_text(caller, encoding='utf-8')
            check(project, 'helper-cold', False, False, True, 'json', cache=True)
            check(project, 'helper-warm', False, False, True, 'json', cache=True)
            transport.write_text(helper, encoding='utf-8')
            check(project, 'helper-edited', True, False, True, 'json', cache=True)


class AiohttpDestinationTests(SourceTest):
    """Native aiohttp requests are lazy, awaitable async context managers.

    Fixed behavior oracle from aiohttp's ClientSession/request implementations:
    https://docs.aiohttp.org/en/stable/_modules/aiohttp/client.html
    No source fixture opens a network connection.
    """

    def test_native_constructor_imports_and_saved_methods(self):
        for setup, constructor in (
            ('import aiohttp', 'aiohttp.ClientSession'),
            ('import aiohttp.client as native', 'native.ClientSession'),
            ('from aiohttp import ClientSession as make', 'make'),
            ('from aiohttp.client import ClientSession as make', 'make'),
        ):
            for consumer in ('await fetch(input())', 'async with fetch(input()):\n        pass'):
                with self.subTest(constructor=constructor, consumer=consumer):
                    self.assert_rules(f'{setup}\nasync def send():\n'
                                      f'    client = {constructor}()\n'
                                      '    fetch = client.get\n    client = unrelated\n'
                                      f'    {consumer}\n', 'ssrf')

    def test_session_context_and_each_url_operand(self):
        for method in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request'):
            prefix = '"GET", ' if method == 'request' else ''
            setup = 'import aiohttp\nasync def send():\n    async with aiohttp.ClientSession() as client:\n'
            with self.subTest(method=method):
                self.assert_rules(setup + f'        await client.{method}({prefix}input())\n', 'ssrf')
                self.assert_rules(setup + f'        await client.{method}({prefix}url=input())\n', 'ssrf')
                self.assert_rules(setup + f'        await client.{method}({prefix}"https://safe.invalid", '
                                  'params={"q": input()}, headers={"X-Data": input()})\n')
        self.assert_rules('import aiohttp\nasync def send():\n'
                          '    client = aiohttp.ClientSession(headers={"X-Data": input()}, '
                          'cookies={"value": input()})\n'
                          '    await client.post("https://safe.invalid", data=input())\n')

    def test_pending_requests_require_execution(self):
        setup = 'import aiohttp, asyncio\nasync def send():\n    client = aiohttp.ClientSession()\n'
        self.assert_rules(setup + '    pending = client.get(input())\n')
        for consumption in ('await pending', 'async with pending:\n        pass',
                            'asyncio.create_task(pending)', 'asyncio.ensure_future(pending)',
                            'await asyncio.gather(pending)'):
            with self.subTest(consumption=consumption):
                self.assert_rules(setup + '    pending = client.get(input())\n'
                                  f'    {consumption}\n', 'ssrf')
        self.assert_rules(setup + '    pending = client.get(input())\n'
                          '    pending = unrelated\n    await pending\n')

    def test_base_url_and_absolute_destination_have_distinct_provenance(self):
        for constructor in ('aiohttp.ClientSession(input())', 'aiohttp.ClientSession(base_url=input())'):
            setup = 'import aiohttp\nasync def send():\n    client = ' + constructor + '\n'
            self.assert_rules(setup)
            for relative in ('/relative', 'relative', ''):
                with self.subTest(constructor=constructor, relative=relative):
                    self.assert_rules(setup + f'    await client.get({relative!r})\n', 'ssrf')
            self.assert_rules(setup + '    await client.get("https://safe.invalid/fixed")\n')
        self.assert_rules('import aiohttp\nasync def send():\n'
                          '    client = aiohttp.ClientSession("https://safe.invalid")\n'
                          '    await client.get(input())\n', 'ssrf')

    def test_helpers_aliases_and_closures_preserve_pending_identity(self):
        source = '''
            import aiohttp
            def make(base):
                return aiohttp.ClientSession(base_url=base)
            def prepare(client, url):
                return client.get(url)
            async def send():
                client = make(input())
                alias = client
                pending = prepare(alias, '/relative')
                await pending
        '''
        self.assert_rules(source, 'ssrf')
        self.assert_rules(source.replace("'/relative'", "'https://safe.invalid/fixed'"))
        self.assert_rules('''
            import aiohttp
            def prepare(url):
                client = aiohttp.ClientSession()
                def send():
                    return client.get(url)
                return send
            async def consume():
                async with prepare(input())():
                    pass
        ''', 'ssrf')

    def test_literal_argument_expansion_and_scalar_overwrites(self):
        setup = 'import aiohttp\nasync def send():\n    client = aiohttp.ClientSession()\n'
        for call in ('client.request(*["GET", input()])',
                     'client.request(**{"method": "GET", "url": input()})',
                     'client.get(**{"url": input(), "params": {"q": "fixed"}})'):
            with self.subTest(call=call):
                self.assert_rules(setup + f'    await {call}\n', 'ssrf')
        self.assert_rules(setup + '    target = input()\n    target = "https://safe.invalid"\n'
                          '    await client.get(target)\n')
        self.assert_rules(setup + '    await client.request(input(), "https://safe.invalid")\n')

    def test_shadowed_apis_and_lexical_decoys_stay_clean(self):
        for setup, constructor in (
            ('', 'ClientSession'),
            ('from unrelated import ClientSession', 'ClientSession'),
            ('from .aiohttp import ClientSession', 'ClientSession'),
            ('import aiohttp\naiohttp = unrelated', 'aiohttp.ClientSession'),
            ('from aiohttp import ClientSession\nClientSession = unrelated', 'ClientSession'),
        ):
            with self.subTest(setup=setup):
                self.assert_rules(setup + '\nasync def send():\n'
                                  f'    client = {constructor}()\n    await client.get(input())\n')
        self.assert_rules('import aiohttp\ntext = "await aiohttp.ClientSession().get(input())"\n'
                          '# async with aiohttp.ClientSession().get(input()): pass\n')

    def test_argument_effects_and_other_coroutines_are_not_lost(self):
        self.assert_rules('''
            import aiohttp, asyncio
            async def execute(value):
                eval(value)
            async def send():
                client = aiohttp.ClientSession()
                await asyncio.gather(client.get(input()), execute(input()))
        ''', 'ssrf', 'eval')
        findings = self.assert_rules('import aiohttp\nasync def send():\n'
                                    '    client = aiohttp.ClientSession()\n'
                                    '    await client.post("https://safe.invalid", data=eval(input()))\n', 'eval')
        self.assertEqual((findings[0]['line'], findings[0]['severity']), (4, 'critical'))

    def test_module_request_is_context_only(self):
        for setup, request in (('import aiohttp', 'aiohttp.request'),
                               ('from aiohttp.client import request as send', 'send')):
            with self.subTest(request=request):
                self.assert_rules(setup + '\nasync def fetch():\n'
                                  f'    pending = {request}("GET", input())\n')
                self.assert_rules(setup + '\nasync def fetch():\n'
                                  f'    async with {request}("GET", input()):\n        pass\n', 'ssrf')
                self.assert_rules(setup + '\nasync def fetch():\n'
                                  f'    async with {request}(input(), "https://safe.invalid", data=input()):\n'
                                  '        pass\n')
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(setup + '\nasync def fetch():\n'
                              f'    await {request}("GET", input())\n')

    def test_custom_transports_callbacks_and_protocols_stay_explicit(self):
        for option in ('connector=custom', 'trace_configs=[trace]', 'middlewares=[rewrite]',
                       'request_class=CustomRequest', 'response_class=CustomResponse',
                       'json_serialize=custom', 'raise_for_status=callback'):
            with self.subTest(option=option):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import aiohttp\nasync def send():\n'
                              f'    client = aiohttp.ClientSession({option})\n'
                              '    await client.get("https://safe.invalid")\n')
        for options in ('middlewares=[rewrite]', 'raise_for_status=callback', 'auth=custom'):
            with self.subTest(options=options):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import aiohttp\nasync def send():\n    client = aiohttp.ClientSession()\n'
                              f'    await client.get("https://safe.invalid", {options})\n')
        self.assert_rules('import aiohttp\nasync def send():\n'
                          '    client = aiohttp.ClientSession(trace_configs=[], middlewares=(), raise_for_status=True)\n'
                          '    await client.get("https://safe.invalid", middlewares=(), raise_for_status=False)\n')

    def test_receiver_and_class_mutation_stay_explicit(self):
        for body in ('client._base_url = input()\n    await client.get("/relative")',
                     'alias = client\n    alias.get = replacement\n    await client.get(input())',
                     'pending = client.get("/relative")\n    configure(client)\n    await pending',
                     'storage = [client]\n    await client.get(input())'):
            with self.subTest(body=body):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import aiohttp\nasync def send():\n    client = aiohttp.ClientSession()\n'
                              '    ' + body + '\n')
        for source in ('import aiohttp\naiohttp.ClientSession = replacement\n',
                       'import aiohttp\naiohttp.ClientSession.get = replacement\n'):
            with self.subTest(source=source):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source + 'async def send():\n    await aiohttp.ClientSession().get(input())\n')

    def test_native_aiohttp_lazy_request_protocol_without_network(self):
        try:
            import aiohttp
        except ImportError:
            self.skipTest('aiohttp is unavailable for the native no-network witness')
        import asyncio
        from unittest import mock

        async def witness():
            observed = []

            class Response:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *error):
                    pass

                def close(self):
                    pass

                def release(self):
                    pass

                async def wait_for_close(self):
                    pass

            async def capture(client, method, url, **options):
                observed.append((method, url))
                return Response()

            with mock.patch.object(aiohttp.ClientSession, '_request', capture):
                async with aiohttp.ClientSession() as client:
                    pending = client.get('https://await.invalid')
                    self.assertEqual(observed, [])
                    await pending
                    async with client.post('https://context.invalid'):
                        pass
                    await asyncio.create_task(client.request('PUT', 'https://task.invalid'))
                async with aiohttp.request('HEAD', 'https://module.invalid'):
                    pass
            self.assertEqual(observed, [('GET', 'https://await.invalid'), ('POST', 'https://context.invalid'),
                                        ('PUT', 'https://task.invalid'), ('HEAD', 'https://module.invalid')])
            print('Native aiohttp witness:', aiohttp.__version__, observed, flush=True)

        asyncio.run(witness())

    def test_proxy_and_reflective_api_changes_remain_explicit(self):
        for source in (
            'import aiohttp\nasync def send():\n'
            '    client = aiohttp.ClientSession(proxy=input())\n'
            '    await client.get("https://safe.invalid")\n',
            'import aiohttp\nasync def send():\n'
            '    client = aiohttp.ClientSession()\n'
            '    await client.get("https://safe.invalid", proxy=input())\n',
            'import aiohttp\naiohttp.__dict__["ClientSession"] = replacement\n',
            'import aiohttp\nsetattr(aiohttp.ClientSession, "_request", replacement)\n',
            'import aiohttp\nconfigure(aiohttp.client)\n',
            'import aiohttp\nclass Client(aiohttp.ClientSession):\n    pass\n'
            'async def send():\n    await Client().get(input())\n',
        ):
            with self.subTest(source=source):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan(source)

    def test_request_metadata_callbacks_and_later_argument_mutation_remain_explicit(self):
        for option in ('headers=custom', 'cookies=custom', 'params=custom',
                       'headers={custom_key: "fixed"}', 'params={**custom}'):
            with self.subTest(option=option):
                with self.assertRaises(taint_py.AnalysisLimit):
                    self.scan('import aiohttp\nasync def send():\n'
                              '    client = aiohttp.ClientSession()\n'
                              f'    await client.get("https://safe.invalid", {option})\n')
        with self.assertRaises(taint_py.AnalysisLimit):
            self.scan('''
                import aiohttp
                async def send():
                    client = aiohttp.ClientSession()
                    headers = {"X-Data": "fixed"}
                    pending = client.get("https://safe.invalid", headers=headers)
                    headers["Other"] = custom
                    await pending
            ''')
        self.assert_rules('''
            import aiohttp
            async def send():
                client = aiohttp.ClientSession()
                headers = {"X-Data": input()}
                await client.get("https://safe.invalid", headers=headers)
        ''')

    def test_cross_file_pending_requests_do_not_invent_caller_locations(self):
        with temporary_directory(prefix='ubs-aiohttp-cross-file-') as temporary:
            directory = Path(temporary)
            helper = directory / 'transport.py'
            helper.write_text('def prepare(client, url):\n    return client.get(url)\n', encoding='utf-8')
            caller = directory / 'view.py'
            caller.write_text('from transport import prepare\nimport aiohttp\nasync def send():\n'
                              '    client = aiohttp.ClientSession()\n    await prepare(client, input())\n',
                              encoding='utf-8')
            for selected in ([caller, helper], [helper, caller]):
                with self.subTest(selected=selected):
                    findings = list(taint_py.run(RunContext(lang='python', files=selected,
                                                          profile={'project_dir': str(directory)})))
                    self.assertEqual([(row['rule'], row['path'], row['line'], row['col'])
                                      for row in findings],
                                     [('python.taint.ssrf', str(helper), 2, 12)])

    @unittest.skipUnless(os.environ.get('UBS_AIOHTTP_E2E') == '1', 'opt-in verified aiohttp scanner integration')
    def test_public_awaited_context_and_base_contract(self):
        self._public_module_runner_and_cache_contract(('awaited', 'context-alias', 'base-url'))

    @unittest.skipUnless(os.environ.get('UBS_AIOHTTP_E2E') == '1', 'opt-in verified aiohttp scanner integration')
    def test_public_safe_unused_and_suppressed_contract(self):
        self._public_module_runner_and_cache_contract(('safe-data', 'unused', 'suppressed'))

    @unittest.skipUnless(os.environ.get('UBS_AIOHTTP_E2E') == '1', 'opt-in verified aiohttp scanner integration')
    def test_public_partial_module_and_cache_contract(self):
        self._public_module_runner_and_cache_contract(
            ('custom-transport', 'partial-retained', 'module-context'), cache=True)

    def _public_module_runner_and_cache_contract(self, names, *, cache=False):
        setup = ('import aiohttp\nasync def send():\n'
                 '    client = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))\n')
        cases = (
            ('awaited', setup + '    await client.get(input())\n', 4, 11, False),
            ('context-alias', setup + '    fetch = client.get\n    pending = fetch(input())\n'
             '    async with pending:\n        pass\n', 5, 15, False),
            ('base-url', setup.replace('ClientSession(timeout=', 'ClientSession(base_url=input(), timeout=')
             + '    await client.get("/relative")\n', 4, 11, False),
            ('safe-data', setup + '    await client.post("https://safe.invalid", data=input(), '
             'params={"q": input()}, headers={"X-Data": input()})\n', None, None, False),
            ('unused', setup + '    pending = client.get(input())\n', None, None, False),
            ('suppressed', setup + '    await client.get(input())  # ubs:ignore[python.taint.ssrf]\n', None, None, False),
            ('custom-transport', setup.replace('ClientSession(timeout=', 'ClientSession(connector=custom, timeout=')
             + '    await client.get("https://safe.invalid")\n', None, None, True),
            ('partial-retained', setup + '    await client.get(input())\n'
             '    await client.get("https://safe.invalid", proxy=input())\n', 4, 11, True),
            ('module-context', 'import aiohttp\nasync def send():\n'
             '    async with aiohttp.request("GET", input(), timeout=aiohttp.ClientTimeout(total=5)):\n'
             '        pass\n', 3, 16, False),
        )
        with temporary_directory(prefix='ubs-aiohttp-public-') as temporary:
            directory = Path(temporary)
            skip = '--skip=' + ','.join(str(value) for value in range(1, 25) if value != 7)
            env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'ENABLE_UV_TOOLS': '0',
                   'UBS_KEEP_TEMP': '1', 'UBS_NO_CACHE': '1', 'UBS_ALLOW_PARTIAL': '0'}

            def check(path, tag, line, column, partial, runner, output, *, cache=False):
                entrypoint = ROOT / 'ubs' if runner else ROOT / 'modules' / 'ubs-python.sh'
                command = [str(entrypoint), '--ci', '--no-color', skip, '--format=' + output]
                command += ['--only=python'] if runner else ['--no-uv']
                run_env = {**env, 'UBS_NO_CACHE': '0' if cache else '1',
                           'UBS_CACHE_DIR': str(directory / 'cache')}
                result = subprocess.run([*command, str(path)], cwd=directory, env=run_env,
                                        capture_output=True, text=True, timeout=120)
                (directory / (tag + '.stdout')).write_text(result.stdout, encoding='utf-8')
                (directory / (tag + '.stderr')).write_text(result.stderr, encoding='utf-8')
                detail = (tag, result.returncode, result.stdout, result.stderr)
                self.assertEqual(result.returncode, 2 if partial else 1 if line else 0, detail)
                document = json.loads(result.stdout)
                expected = [('python.taint.ssrf', path.name, line)] if line is not None else []
                if output == 'json':
                    self.assertEqual(document['status'], 'partial' if partial else 'ok', detail)
                    totals = document['totals'] if runner else document
                    self.assertEqual((totals['files'], totals['critical'], totals['warning'], totals['info']),
                                     (1, len(expected), 0, 0), detail)
                    # The runner schema permits the canonical array to be
                    # absent when no finding records were produced.
                    rows = document.get('findings', []) if runner and not expected else document['findings']
                    self.assertEqual(len(rows), len(expected), detail)
                    if runner and not expected:
                        self.assertEqual([scanner['findings'] for scanner in document['scanners']], [[]], detail)
                    if runner:
                        actual = [(row['rule_id'], Path(row['file']).name, row['line']) for row in rows]
                        self.assertTrue(all(row['col'] == column for row in rows), detail)
                    else:
                        self.assertTrue(all(row['count'] == 1 and len(row['samples']) == 1 for row in rows), detail)
                        actual = [(row['rule_id'], Path(sample['file']).name, sample['line'])
                                  for row in rows for sample in row['samples']]
                    self.assertEqual(actual, expected, detail)
                else:
                    runs = document['runs']
                    self.assertTrue(runs, detail)
                    rows = [row for run in runs for row in run['results']]
                    self.assertEqual(len(rows), len(expected), detail)
                    actual = []
                    for row in rows:
                        self.assertEqual(len(row['locations']), 1, detail)
                        location = row['locations'][0]['physicalLocation']
                        self.assertTrue(location['artifactLocation']['uri'].endswith(path.name), detail)
                        self.assertEqual(location['region']['startColumn'], column, detail)
                        actual.append((row['ruleId'], path.name, location['region']['startLine']))
                    self.assertEqual(actual, expected, detail)
                    for run in runs:
                        if partial:
                            self.assertIs(run['invocations'][0]['executionSuccessful'], False, detail)
                            self.assertEqual(run['invocations'][0]['exitCode'], 2, detail)
                        else:
                            self.assertTrue(all(inv['executionSuccessful'] is True
                                                for inv in run.get('invocations', [])), detail)
                print(f'[{tag}] PASS', flush=True)

            self.assertTrue(set(names) <= {case[0] for case in cases})
            for case, source, line, column, partial in cases:
                if case not in names:
                    continue
                path = directory / (case + '.py')
                path.write_text(source, encoding='utf-8')
                for runner in (False, True):
                    for output in ('json', 'sarif'):
                        check(path, f'{case}-{"runner" if runner else "module"}-{output}',
                              line, column, partial, runner, output)
            # The other intentionally unsafe files must stay out of a
            # selected-file scan, and editing that file must invalidate cache.
            if cache:
                target = directory / 'selected.py'
                target.write_text(setup + '    await client.get("https://safe.invalid")\n', encoding='utf-8')
                check(target, 'selected-cold', None, None, False, True, 'json', cache=True)
                check(target, 'selected-warm', None, None, False, True, 'json', cache=True)
                target.write_text(setup + '    await client.get(input())\n', encoding='utf-8')
                check(target, 'selected-edited', 4, 11, False, True, 'json', cache=True)


if __name__ == '__main__':
    unittest.main()
