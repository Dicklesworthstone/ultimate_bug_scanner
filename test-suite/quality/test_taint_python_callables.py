"""Finite callable identities, receiver snapshots, and recursive lambda summaries."""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

from test_taint_python_dataflow import ROOT, SourceTest, taint_py


class CallableFlowTests(SourceTest):
    def test_builtin_and_qualified_sink_aliases(self):
        for name, kind in (('eval', 'eval'), ('exec', 'eval'), ('os.system', 'command'),
                           ('subprocess.run', 'command'), ('cursor.execute', 'sql'), ('HttpResponse', 'xss')):
            with self.subTest(name=name):
                self.assert_rules(f'run = {name}\nrun(input())\n', kind)

    def test_source_callable_aliases(self):
        for source in ('input', 'builtins.input', 'request.args.get'):
            with self.subTest(source=source):
                self.assert_rules(f'obtain = {source}\neval(obtain())\n', 'eval')

    def test_module_alias_and_import_alias_chains(self):
        self.assert_rules('import subprocess as process\nmodule = process\nrun = module.run\nrun(input())', 'command')
        self.assert_rules('from os import system as execute\nrun = execute\nrun(input())', 'command')

    def test_tuple_unpacking_and_literal_selection(self):
        self.assert_rules('run, read = eval, input\nrun(read())', 'eval')
        self.assert_rules('run = (eval, print)[0]\nrun(input())', 'eval')
        self.assert_rules('run = (eval, print)[1]\nrun(input())')

    def test_conditional_callable_preserves_possible_sink(self):
        self.assert_rules('run = eval if flag else print\nrun(input())', 'eval')
        self.assert_rules('if flag:\n    run = eval\nelse:\n    run = print\nrun(input())', 'eval')
        self.assert_rules('run = eval\nif flag:\n    run = print\nrun(input())', 'eval')

    def test_join_with_unassigned_builtin_preserves_the_builtin_path(self):
        self.assert_rules('if flag:\n    eval = print\neval(input())', 'eval')

    def test_reassignment_is_a_strong_update(self):
        self.assert_rules('run = eval if flag else print\nrun = print\nrun(input())')

    def test_every_possible_sanitizer_must_be_safe_for_the_sink(self):
        self.assert_rules('escape = html.escape if flag else str\nHttpResponse(escape(input()))', 'xss')
        self.assert_rules('escape = html.escape if flag else markupsafe.escape\nHttpResponse(escape(input()))')
        self.assert_rules('escape = html.escape if flag else shlex.quote\ncursor.execute(escape(input()))', 'sql')

    def test_branch_qualified_modules_preserve_command_sink(self):
        self.assert_rules('module = os if flag else other\nrun = module.system\nrun(input())', 'command')

    def test_returned_known_callable_is_invoked(self):
        self.assert_rules('def executor():\n    return eval\nexecutor()(input())', 'eval')
        self.assert_rules('def source():\n    return input\neval(source()())', 'eval')
        self.assert_rules('def escape():\n    return html.escape\nHttpResponse(escape()(input()))')

    def test_source_alias_is_snapshotted_before_prompt_evaluation(self):
        self.assert_rules('read = input\nq = read((read := print))\neval(q)', 'eval')

    def test_safe_shadowed_callables_are_not_builtins(self):
        self.assert_rules('eval = print\nrun = eval\nrun(input())')
        self.assert_rules('def route(eval):\n    run = eval\n    run(input())\nroute(print)')
        self.assert_rules('from project import eval as run\nrun(input())')
        self.assert_rules('HttpResponse = print\nHttpResponse(input())')

    def test_possible_helpers_preserve_sink_and_mutation_effects(self):
        self.assert_rules("def fill(dst):\n    dst['code'] = input()\ndef ignore(dst):\n    pass\nrun = fill if flag else ignore\npayload = {}\nrun(payload)\neval(str(payload))", 'eval')
        self.assert_rules('def execute(code):\n    eval(code)\nrun = execute if flag else print\nrun(input())', 'eval')

    def test_recursive_factory_has_no_spurious_unknown_return(self):
        self.assert_rules('def factory():\n    if flag:\n        return factory()\n    return html.escape\nHttpResponse(factory()(input()))')

    def test_bound_mutator_alias_preserves_its_receiver(self):
        self.assert_rules('payload = []\nappend = payload.append\nappend(input())\neval(str(payload))', 'eval')
        self.assert_rules('payload = []\nalias = payload\nappend = payload.append\npayload = []\nappend(input())\neval(str(alias))', 'eval')
        self.assert_rules('payload = []\nappend = payload.append\npayload = []\nappend(input())\neval(str(payload))')

    def test_returned_bound_mutator_preserves_argument_identity(self):
        self.assert_rules('def adder(dst):\n    return dst.append\npayload = []\nadd = adder(payload)\nadd(input())\neval(str(payload))', 'eval')

    def test_conditional_qualified_source_preserves_possible_input(self):
        self.assert_rules('module = sys if flag else other\neval(module.argv[1])', 'eval')
        self.assert_rules('module = os if flag else other\neval(module.environ["CODE"])', 'eval')

    def test_alternative_target_mutations_are_joined(self):
        self.assert_rules('a = []\nb = []\nappend = a.append if flag else b.append\nappend(input())\neval(str(a))\neval(str(b))', 'eval', 'eval')

    def test_known_callables_do_not_execute_fixture_code(self):
        self.assert_rules("run = eval\nrun('raise SystemExit(12)')")

    def test_framework_source_reaches_an_aliased_sink(self):
        self.assert_rules('from fastapi import Query\ndef route(code=Query()):\n    run = eval if condition else print\n    run(code)', 'eval')

    def test_typed_request_bound_source_alias(self):
        self.assert_rules('from fastapi import Request\nasync def route(req: Request):\n    read = req.body\n    code = await read()\n    eval(code)', 'eval')

    def test_fastapi_router_identity_survives_callable_resolution(self):
        self.assert_rules('from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef route(code: str):\n    run = eval\n    run(code)', 'eval')

    def test_generator_yielded_callable_is_not_its_final_return(self):
        for yielded, returned, expected in (('html.escape', 'eval', ()), ('eval', 'html.escape', ('eval',))):
            with self.subTest(yielded=yielded):
                self.assert_rules(f'def provider():\n    yield {yielded}\n    return {returned}\nfor run in provider():\n    ' +
                                  ('HttpResponse(run(input()))' if not expected else 'run(input())'), *expected)


class ClassCallableFlowTests(SourceTest):
    """Class-qualified function identity, without inventing instance dispatch."""

    def test_static_helpers_propagate_sinks_sources_and_clean_returns(self):
        for body, call, rules in (
                ('eval(value)', 'Service.run(input())', ('eval',)),
                ('return input()', 'eval(Service.run("safe"))', ('eval',)),
                ('return "safe"', 'eval(Service.run(input()))', ()),
                ('return value', 'eval(Service.run(input()))', ('eval',))):
            with self.subTest(body=body):
                self.assert_rules('class Service:\n    @staticmethod\n    def run(value):\n        ' +
                                  body + '\n' + call, *rules)

    def test_static_sanitizer_domains_are_not_interchangeable(self):
        definition = ('class Service:\n    @staticmethod\n    def escape(value):\n'
                      '        return html.escape(value)\n')
        self.assert_rules(definition + 'HttpResponse(Service.escape(input()))')
        self.assert_rules(definition + 'eval(Service.escape(input()))', 'eval')
        self.assert_rules(definition + 'cursor.execute(Service.escape(input()))', 'sql')

    def test_class_alias_and_captured_static_callback(self):
        definition = 'class Service:\n    @staticmethod\n    def run(value):\n        eval(value)\n'
        for use in ('Alias = Service\nAlias.run(input())',
                    'run = Service.run\nrun(input())',
                    'def apply(callback, value):\n    callback(value)\napply(Service.run, input())'):
            with self.subTest(use=use):
                self.assert_rules(definition + use, 'eval')

    def test_staticmethod_identity_is_binding_based(self):
        for imported, descriptor in (('', 'staticmethod'), ('import builtins\n', 'builtins.staticmethod'),
                                     ('from builtins import staticmethod as static\n', 'static'),
                                     ('static = staticmethod\n', 'static')):
            with self.subTest(descriptor=descriptor):
                self.assert_rules(imported + f'class Service:\n    @{descriptor}\n'
                                  '    def run(value):\n        eval(value)\nService.run(input())', 'eval')
        # A same-spelled decorator can replace its function. It cannot prove
        # that its return is the original clean method.
        for binding in ('staticmethod = unknown\n', 'from application import staticmethod\n'):
            with self.subTest(binding=binding):
                self.assert_rules(binding + 'class Service:\n    @staticmethod\n'
                                  '    def clean(value):\n        return "safe"\n'
                                  'eval(Service.clean(input()))', 'eval')

    def test_unbound_method_uses_explicit_receiver_argument(self):
        definition = 'class Service:\n    def run(self, value):\n        eval(value)\n'
        self.assert_rules(definition + 'Service.run(None, input())', 'eval')
        self.assert_rules(definition + 'Service.run(input(), "safe")')
        self.assert_rules(definition + 'Service.run(value=input(), self=None)', 'eval')

    def test_class_passed_to_or_returned_from_helper_keeps_identity(self):
        definition = 'class Service:\n    @staticmethod\n    def run(value):\n        eval(value)\n'
        self.assert_rules(definition + 'def apply(cls, value):\n    cls.run(value)\n'
                          'apply(Service, input())', 'eval')
        self.assert_rules(definition + 'def select():\n    return Service\nselect().run(input())', 'eval')

    def test_class_global_namespace_is_not_its_method_closure(self):
        # The class assignment must not shadow the module's input() binding
        # inside the method. The reverse case protects benign module bindings.
        self.assert_rules('class Service:\n    input = "safe"\n    @staticmethod\n'
                          '    def run():\n        eval(input())\nService.run()', 'eval')
        self.assert_rules('input = str\nclass Service:\n    @staticmethod\n'
                          '    def run():\n        eval(input())\nService.run()')

    def test_class_namespace_does_not_inherit_module_bindings(self):
        self.assert_rules('clean = html.escape\nclass Service:\n    pass\n'
                          'HttpResponse(Service.clean(input()))', 'xss')

    def test_rebinding_class_name_does_not_rebind_captured_method(self):
        definition = 'class Service:\n    @staticmethod\n    def run(value):\n        eval(value)\n'
        self.assert_rules(definition + 'run = Service.run\nService = other\nrun(input())', 'eval')
        self.assert_rules(definition + 'Service = other\nService.run(input())')

    def test_class_mutations_revoke_known_clean_member_contract(self):
        definition = 'class Service:\n    @staticmethod\n    def clean(value):\n        return "safe"\n'
        for mutation in ('Service.clean = unknown', 'alias = Service\nalias.clean = unknown',
                         'configure(Service)', 'if flag:\n    Service.clean = unknown',
                         'def change(cls):\n    cls.clean = unknown\nchange(Service)'):
            with self.subTest(mutation=mutation):
                self.assert_rules(definition + mutation + '\neval(Service.clean(input()))', 'eval')
        self.assert_rules(definition + 'clean = Service.clean\nService.clean = unknown\n'
                          'eval(clean(input()))')

    def test_mutual_class_method_recursion_reaches_fixed_point(self):
        self.assert_rules('class Service:\n    @staticmethod\n    def first(value, stop):\n'
                          '        return Service.second(value, stop)\n    @staticmethod\n'
                          '    def second(value, stop):\n        if stop:\n            return value\n'
                          '        return Service.first(value, stop)\neval(Service.first(input(), flag))', 'eval')

    def test_helper_global_class_lookup_uses_invocation_time_contract(self):
        definition = ('class Service:\n    @staticmethod\n    def clean(value):\n        return "safe"\n'
                      'def run(value):\n    return Service.clean(value)\n')
        self.assert_rules(definition + 'Service.clean = unknown\neval(run(input()))', 'eval')
        # The same helper has distinct proven and revoked class contexts.
        # Later mutation does not retroactively change its earlier return.
        findings = self.assert_rules(definition + 'eval(run(input()))\nService.clean = unknown\n'
                                     'eval(run(input()))', 'eval')
        self.assertEqual(findings[0]['line'], 9)
        self.assert_rules(definition + 'def change(cls):\n    cls.clean = unknown\n'
                          'change(Service)\neval(run(input()))', 'eval')

    def test_class_helpers_propagate_heap_effects_and_raised_payloads(self):
        self.assert_rules('class Service:\n    @staticmethod\n    def fill(box, value):\n'
                          '        box.append(value)\nbox=[]\nService.fill(box,input())\neval(box[0])', 'eval')
        self.assert_rules('class Service:\n    @staticmethod\n    def raise_value(value):\n'
                          '        raise ValueError(value)\ntry:\n    Service.raise_value(input())\n'
                          'except ValueError as error:\n    eval(str(error))', 'eval')

    def test_async_static_helpers_run_only_when_awaited(self):
        definition = 'class Service:\n    @staticmethod\n    async def run(value):\n        eval(value)\n'
        self.assert_rules(definition + 'Service.run(input())')
        self.assert_rules(definition + 'async def app():\n    await Service.run(input())', 'eval')

    def test_unsupported_class_construction_does_not_prove_clean(self):
        for prefix in ('@decorate\nclass Service:', 'class Service(Base):',
                       'class Service(metaclass=Factory):'):
            with self.subTest(prefix=prefix):
                self.assert_rules(prefix + '\n    @staticmethod\n    def clean(value):\n'
                                  '        return "safe"\neval(Service.clean(input()))', 'eval')
        for decorator in ('classmethod', 'property', 'unknown'):
            with self.subTest(decorator=decorator):
                self.assert_rules(f'class Service:\n    @{decorator}\n    def clean(value):\n'
                                  '        return "safe"\neval(Service.clean(input()))', 'eval')

    def test_captured_method_does_not_bypass_unsupported_descriptor_guard(self):
        for decorator in ('unknown', 'property'):
            for body in ('prefix', 'pass'):
                with self.subTest(decorator=decorator, captured=body == 'prefix'):
                    self.assert_rules(f'''
                        def invoke(prefix, code):
                            class Service:
                                @{decorator}
                                def clean(value):
                                    {body}
                                    return 'fixed'
                            eval(Service.clean(code))
                        invoke('fixed', input())
                    ''', 'eval')


class LocalInstanceTests(SourceTest):
    """Ordinary objects retain selected methods and their actual receiver."""

    def test_instance_arguments_and_constructors_reach_each_sink_domain(self):
        for sink, kind in (('eval(code)', 'eval'), ('os.system(code)', 'command'),
                           ('cursor.execute(code)', 'sql'), ('HttpResponse(code)', 'xss'),
                           ('requests.get(code)', 'ssrf')):
            for method, call in (('run', 'Service().run(input())'),
                                 ('__init__', 'Service(input())')):
                with self.subTest(sink=sink, method=method):
                    self.assert_rules(f'import requests\nclass Service:\n    def {method}(self, code):\n'
                                      f'        {sink}\n{call}\n', kind)

    def test_saved_method_keeps_its_original_receiver(self):
        definition = ('class Service:\n    def __init__(self, code):\n        self.code = code\n'
                      '    def run(self):\n        eval(self.code)\n')
        self.assert_rules(definition + "service = Service(input())\nrun = service.run\n"
                          "service = Service('fixed')\nrun()\n", 'eval')
        self.assert_rules(definition + "service = Service('fixed')\nrun = service.run\n"
                          "service = Service(input())\nrun()\n")
        self.assert_rules(definition + "service = Service(input())\nservice = Service('fixed')\nservice.run()\n")

    def test_helpers_transport_instances_methods_and_returned_receivers(self):
        definition = ('class Service:\n    def run(self, code):\n        eval(code)\n'
                      '    def identity(self):\n        return self\n')
        for helper, call in (
            ('def invoke(service, code):\n    service.run(code)\n', 'invoke(Service(), input())'),
            ('def invoke(callback, code):\n    callback(code)\n', 'invoke(Service().run, input())'),
            ('def identity(value):\n    return value\n', 'identity(Service()).run(input())'),
            ('def create():\n    return Service()\n', 'create().run(input())'),
            ('def callback(service):\n    return service.run\n', 'callback(Service())(input())'),
            ('', 'Service().identity().run(input())'),
        ):
            with self.subTest(call=call):
                self.assert_rules(definition + helper + call + '\n', 'eval')

    def test_initializer_fields_methods_and_alias_writes_share_heap(self):
        definition = ('class Service:\n    def __init__(self, code):\n        self.code = code\n'
                      '    def run(self):\n        eval(self.code)\n'
                      '    def set(self, code):\n        self.code = code\n'
                      '    def get(self):\n        return self.code\n')
        for body in (
            'Service(input()).run()',
            'eval(Service(input()).get())',
            "service = Service('fixed')\nalias = service\nalias.code = input()\nservice.run()",
            "service = Service('fixed')\nservice.set(input())\nservice.run()",
            "def fill(service, code):\n    service.set(code)\n"
            "service = Service('fixed')\nfill(service, input())\nservice.run()",
            "def create(code):\n    return Service(code)\ncreate(input()).run()",
        ):
            with self.subTest(body=body):
                self.assert_rules(definition + body + '\n', 'eval')

    def test_distinct_allocations_and_field_read_snapshots_stay_separate(self):
        definition = ('class Box:\n    def __init__(self, code):\n        self.code = code\n'
                      '    def get(self):\n        return self.code\n')
        self.assert_rules(definition + "unsafe = Box(input())\nsafe = Box('fixed')\neval(safe.get())\n")
        self.assert_rules(definition + "def create(code):\n    return Box(code)\n"
                          "unsafe = create(input())\nsafe = create('fixed')\neval(safe.get())\n")
        self.assert_rules(definition + "box = Box('fixed')\nsaved = box.code\n"
                          "box.code = input()\neval(saved)\n")

    def test_helper_parameter_and_callback_receiver_aliases(self):
        definition = ('class Service:\n    def __init__(self):\n        self.code = "fixed"\n'
                      '    def run(self):\n        eval(self.code)\n')
        helper = 'def write(first, second):\n    first.code = input()\n    second.run()\n'
        self.assert_rules(definition + helper + 'service = Service()\nwrite(service, service)\n', 'eval')
        self.assert_rules(definition + helper + 'write(Service(), Service())\n')
        helper = 'def write(first, callback):\n    first.code = input()\n    callback()\n'
        self.assert_rules(definition + helper + 'service = Service()\nwrite(service, service.run)\n', 'eval')
        self.assert_rules(definition + helper + 'write(Service(), Service().run)\n')

    def test_closure_and_parameter_aliases_reach_the_original_receiver(self):
        definition = ('class Box:\n    def __init__(self):\n        self.code = "fixed"\n'
                      '    def run(self):\n        eval(self.code)\n')
        for capture, invocation in (('', 'box.run()'), ('    callback = box.run\n', 'callback()')):
            for argument, expected in (('box', ('eval',)), ('Box()', ())):
                with self.subTest(callback=bool(capture), argument=argument):
                    self.assert_rules(definition + 'def route():\n    box = Box()\n' + capture
                        + '    def fill(other):\n        other.code = input()\n        ' + invocation
                        + '\n    fill(' + argument + ')\nroute()\n', *expected)

    def test_positional_only_receiver_keywords_belong_to_keyword_pack(self):
        for method, call in (('__init__', 'Box(self=input())'), ('run', 'Box().run(self=input())')):
            with self.subTest(method=method):
                self.assert_rules(f'class Box:\n    def {method}(self, /, **kwargs):\n'
                                  f'        eval(kwargs["self"])\n{call}\n', 'eval')
        self.assert_rules('def run(value, /, **kwargs):\n    eval(kwargs["value"])\n'
                          'run("fixed", value=input())\n', 'eval')
        self.assert_rules('def run(value, /, **kwargs):\n    eval(value)\n'
                          'run("fixed", value=input())\n')

    def test_local_class_capture_native_descriptors_and_call_defaults(self):
        # Separate class allocations can own different lexical cells. The
        # ordinary instance marker intentionally grants no such identity.
        with self.assertRaisesRegex(taint_py.AnalysisLimit, 'instance class lexical captures'):
            self.scan('''
                def create(code):
                    class Service:
                        def run(self):
                            eval(code)
                    return Service()
                create(input()).run()
            ''')
        self.assert_rules('''
            class Service:
                @staticmethod
                def run(code):
                    eval(code)
                @classmethod
                def call(cls, code):
                    cls.run(code)
            Service().call(input())
        ''', 'eval')
        self.assert_rules('''
            class Service:
                def run(self, code='fixed', *, ignored=None):
                    eval(code)
            Service().run(ignored=input())
        ''')
        self.assert_rules('''
            class Service:
                def run(self, code, /):
                    eval(code)
            try:
                Service().run(code=input())
            except TypeError:
                pass
        ''')

    def test_method_return_values_keep_sink_specific_sanitizers(self):
        for sanitizer, sink, expected in (
            ('html.escape', 'HttpResponse', ()), ('html.escape', 'eval', ('eval',)),
            ('shlex.quote', 'os.system', ()), ('shlex.quote', 'cursor.execute', ('sql',)),
        ):
            with self.subTest(sanitizer=sanitizer, sink=sink):
                self.assert_rules(f'class Service:\n    def clean(self, code):\n'
                                  f'        return {sanitizer}(code)\n'
                                  f'{sink}(Service().clean(input()))\n', *expected)
        self.assert_rules("class Service:\n    def query(self, value):\n"
                          "        cursor.execute('select * from t where k = ?', (value,))\n"
                          "Service().query(input())\n")
        self.assert_rules("class Service:\n    def clean(self, value):\n        return 'fixed'\n"
                          "eval(Service().clean(input()))\n")

    def test_argument_evaluation_keeps_the_captured_instance(self):
        self.assert_rules('''
            class Service:
                def __init__(self, code):
                    self.code = code
                def run(self, ignored):
                    eval(self.code)
            service = Service(input())
            def replace():
                global service
                service = Service('fixed')
            service.run(replace())
        ''', 'eval')

    def test_constructor_and_method_exceptions_keep_ordered_effects(self):
        self.assert_rules('''
            class Service:
                def __init__(self, code):
                    eval(code)
                    raise ValueError('stopped')
                def run(self, code):
                    eval(code)
            Service(input()).run(input())
        ''', 'eval')
        self.assert_rules('''
            class Service:
                def fail(self, code):
                    raise ValueError(code)
            try:
                Service().fail(input())
            except ValueError as error:
                eval(str(error))
        ''', 'eval')
        self.assert_rules('''
            class Service:
                def __init__(self, code):
                    self.code = code
                def fail(self):
                    try:
                        raise ValueError('stopped')
                    finally:
                        eval(self.code)
            Service(input()).fail()
        ''', 'eval')

    def test_async_instance_methods_execute_when_awaited(self):
        definition = 'class Service:\n    async def run(self, code):\n        eval(code)\n'
        self.assert_rules(definition + 'Service().run(input())\n')
        self.assert_rules(definition + 'asyncio.run(Service().run(input()))\n', 'eval')

    def test_unsupported_instance_protocols_and_escapes_remain_explicit(self):
        for source in (
            'class Service(Base):\n    def run(self, code):\n        eval(code)\nService().run(input())',
            'class Service(metaclass=Factory):\n    pass\nService()',
            '@decorate\nclass Service:\n    pass\nService()',
            'class Service:\n    def __new__(cls):\n        return other\nService()',
            'class Service:\n    @property\n    def code(self):\n        return input()\neval(Service().code)',
            'class Service:\n    def __getattribute__(self, name):\n        return other\nService().run(input())',
            'class Service:\n    def __del__(self):\n        pass\nService().run(input())',
            'class Service:\n    def run(self, code):\n        eval(code)\nservice = Service()\nservice.run = other\nservice.run(input())',
            'class Service:\n    def run(self, code):\n        eval(code)\nservice = Service()\nService.run = other\nservice.run(input())',
            'class Service:\n    def run(self, code):\n        eval(code)\nservice = Service()\nunknown(service)\nservice.run(input())',
            'class Service:\n    def run(self, code):\n        eval(code)\nunknown(Service)\nService().run(input())',
            'class Service:\n    def run(self, code):\n        eval(code)\nunknown(Service().run)',
            'class Service:\n    def __init__(self, value):\n        self.value = value\nbox = []\nservice = Service(box)\nbox.append(input())\neval(service.value[0])',
            'class Service:\n    def __init__(self):\n        return 1\nService()',
        ):
            with self.subTest(source=source), self.assertRaisesRegex(taint_py.AnalysisLimit, 'instance|constructor'):
                self.scan(source)

    def test_partial_instance_analysis_retains_independent_findings(self):
        engine = taint_py._Analysis(ast.parse("eval(input())\nclass Service(Base):\n    pass\nService()\n"))
        with self.assertRaises(taint_py.AnalysisLimit) as raised:
            engine.analyze()
        self.assertIn(('eval', 1, 1), {key[:3] for key in raised.exception.effects})

    def test_unowned_custom_finalizers_keep_disposal_explicit(self):
        definition = ("value = 'fixed'\nclass Box:\n    def __del__(self):\n"
                      '        global value\n        value = input()\n')
        for disposal in ('Box()\n', 'box = Box()\ndel box\n',
                         'def ignore(value):\n    pass\nignore(Box())\n'):
            with self.subTest(disposal=disposal), self.assertRaisesRegex(taint_py.AnalysisLimit, 'finalizer disposal'):
                self.scan(definition + disposal + 'eval(value)\n')
        self.assert_rules(definition + 'box = Box()\nalias = box\ndel alias\neval(value)\n')

    def test_native_instance_witnesses(self):
        """Execute ordinary CPython objects with harmless sink recorders."""
        cases = {
            'direct': "class Service:\n    def run(self, value):\n        record(value)\nService().run(source)",
            'saved': "class Service:\n    def __init__(self, value):\n        self.value = value\n"
                     "    def run(self):\n        record(self.value)\nservice = Service(source)\n"
                     "run = service.run\nservice = Service('fixed')\nrun()",
            'helper': "class Service:\n    def run(self, value):\n        record(value)\n"
                      "def invoke(service, value):\n    service.run(value)\ninvoke(Service(), source)",
            'constructor': "class Service:\n    def __init__(self, value):\n        record(value)\nService(source)",
            'field-write': "class Service:\n    def __init__(self):\n        self.value = 'fixed'\n"
                           "    def run(self):\n        record(self.value)\nservice = Service()\n"
                           "alias = service\nalias.value = source\nservice.run()",
            'constructor-raises': "class Service:\n    def __init__(self, value):\n        record(value)\n"
                                  "        raise ValueError('stopped')\n    def run(self):\n        record('unreachable')\n"
                                  "try:\n    Service(source).run()\nexcept ValueError:\n    pass",
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                observed = []
                exec(source, {'source': 'external-value', 'record': observed.append})
                self.assertEqual(observed, ['external-value'], label)
                print(f'[instance-native-{label}] PASS', flush=True)


class EscapingClosureCellTests(SourceTest):
    """Escaped lexical cells stay live and separate from evaluated defaults."""

    CELL_FACTORY = (
        'def factory(value):\n'
        '    def read():\n'
        '        return value\n'
        '    def write(new):\n'
        '        nonlocal value\n'
        '        value = new\n'
        '        return read\n'
        '    return write\n'
    )

    def test_returned_def_and_lambda_keep_captured_sink_values(self):
        for definition in (
            'def factory(code):\n    def run():\n        eval(code)\n    return run\n',
            'def factory(code):\n    return lambda: eval(code)\n',
        ):
            for actual, expected in (('input()', ('eval',)), ('"fixed"', ())):
                with self.subTest(definition=definition, actual=actual):
                    self.assert_rules(definition + f'factory({actual})()\n', *expected)
            with self.subTest(definition=definition, invoked=False):
                self.assert_rules(definition + 'saved = factory(input())\n')

    def test_returned_def_and_lambda_keep_captured_return_values(self):
        for definition in (
            'def factory(code):\n    def read():\n        return code\n    return read\n',
            'def factory(code):\n    return lambda: code\n',
        ):
            for actual, expected in (('input()', ('eval',)), ('"fixed"', ())):
                with self.subTest(definition=definition, actual=actual):
                    self.assert_rules(definition + f'eval(factory({actual})())\n', *expected)

    def test_returned_closure_keeps_captured_callable_identities(self):
        definition = ('def factory(callback):\n    def run(code):\n'
                      '        return callback(code)\n    return run\n')
        self.assert_rules(definition + 'factory(eval)(input())\n', 'eval')
        self.assert_rules(definition + 'factory(print)(input())\n')
        self.assert_rules('''
            def factory(obtain):
                return lambda: obtain()
            eval(factory(input)())
        ''', 'eval')

    def test_captured_sanitizers_remain_domain_specific(self):
        definition = 'def factory(escape):\n    return lambda value: escape(value)\n'
        for expression, expected in (
            ('HttpResponse(factory(html.escape)(input()))', ()),
            ('eval(factory(html.escape)(input()))', ('eval',)),
            ('os.system(factory(shlex.quote)(input()))', ()),
            ('eval(factory(shlex.quote)(input()))', ('eval',)),
        ):
            with self.subTest(expression=expression):
                self.assert_rules(definition + expression, *expected)

    def test_caller_locals_do_not_replace_captured_cells(self):
        for captured, local, expected in (
            ('input()', '"fixed"', ('eval',)),
            ('"fixed"', 'input()', ()),
        ):
            with self.subTest(captured=captured, local=local):
                self.assert_rules(f'''
                    def factory(code):
                        return lambda: code
                    saved = factory({captured})
                    def caller(callback):
                        code = {local}
                        eval(callback())
                    caller(saved)
                ''', *expected)

    def test_caller_globals_do_not_replace_captured_cells(self):
        for captured, global_value, expected in (
            ('input()', '"fixed"', ('eval',)),
            ('"fixed"', 'input()', ()),
        ):
            with self.subTest(captured=captured, global_value=global_value):
                self.assert_rules(f'''
                    def factory(code):
                        def read():
                            return code
                        return read
                    saved = factory({captured})
                    code = {global_value}
                    eval(saved())
                ''', *expected)

    def test_factory_invocations_keep_independent_cells(self):
        for create in ('factory', 'forward'):
            with self.subTest(create=create):
                source = (
                    'def factory(value):\n    return lambda: value\n'
                    'def forward(value):\n    return factory(value)\n'
                    f'dirty = {create}(input())\n'
                    f'clean = {create}("fixed")\n'
                    'eval(clean())\neval(dirty())\n'
                )
                findings = self.assert_rules(source, 'eval')
                self.assertEqual(findings[0]['line'], len(source.splitlines()))

    def test_recursive_invocation_does_not_replace_the_callers_cell(self):
        for actual, expected in (('input()', ('eval',)), ('"fixed"', ())):
            with self.subTest(actual=actual):
                self.assert_rules(f'''
                    def make(value, stop):
                        def read():
                            return value
                        if stop:
                            return read
                        make('fixed', True)
                        eval(read())
                    make({actual}, False)
                ''', *expected)

    def test_nested_closures_resolve_the_nearest_lexical_owner(self):
        self.assert_rules('''
            def outer(value):
                def middle():
                    def read():
                        return value
                    return read
                return middle
            eval(outer(input())()())
        ''', 'eval')
        self.assert_rules('''
            def outer(value):
                def middle():
                    value = 'fixed'
                    return lambda: value
                return middle
            eval(outer(input())()())
        ''')
        for global_value, actual, expected in (
            ('input()', '"fixed"', ('eval',)),
            ('"fixed"', 'input()', ()),
        ):
            with self.subTest(explicit_global=global_value):
                self.assert_rules(f'''
                    value = {global_value}
                    def factory(value):
                        def read():
                            global value
                            return value
                        return read
                    eval(factory({actual})())
                ''', *expected)

    def test_intermediate_global_declaration_blocks_outer_cell_capture(self):
        for global_value, actual, expected in (
            ('input()', '"fixed"', ('eval',)),
            ('"fixed"', 'input()', ()),
        ):
            with self.subTest(global_value=global_value, actual=actual):
                self.assert_rules(f'''
                    value = {global_value}
                    def outer(value):
                        def middle():
                            global value
                            def read():
                                return value
                            return read
                        return middle
                    eval(outer({actual})()())
                ''', *expected)

    def test_rebinding_before_return_updates_the_live_closure(self):
        for closure in ('def read():\n        return value', 'read = lambda: value'):
            for initial, final, expected in (
                ('"fixed"', 'input()', ('eval',)),
                ('input()', '"fixed"', ()),
            ):
                with self.subTest(closure=closure, initial=initial, final=final):
                    source = ('def factory(initial, final):\n    value = initial\n'
                              f'    {closure}\n    value = final\n    return read\n'
                              f'eval(factory({initial}, {final})())\n')
                    self.assert_rules(source, *expected)

    def test_branch_join_keeps_values_before_lazy_cell_allocation(self):
        # Only one branch creates a closure before the join. The other
        # branch's value must still reach the cell used by the final closure.
        for first, second in (
            ('unused = lambda: value', 'value = replacement'),
            ('value = replacement', 'unused = lambda: value'),
        ):
            for initial, replacement, expected in (
                ('"fixed"', 'input()', ('eval',)),
                ('input()', '"fixed"', ('eval',)),
                ('"fixed"', '"other fixed"', ()),
            ):
                with self.subTest(first=first, initial=initial, replacement=replacement):
                    self.assert_rules(f'''
                        def factory(initial, replacement):
                            value = initial
                            if flag:
                                {first}
                            else:
                                {second}
                            return lambda: value
                        eval(factory({initial}, {replacement})())
                    ''', *expected)

    def test_evaluated_defaults_are_snapshots_not_live_cells(self):
        for initial, final, expected in (
            ('input()', '"fixed"', ('eval',)),
            ('"fixed"', 'input()', ()),
        ):
            with self.subTest(initial=initial, final=final):
                self.assert_rules(f'''
                    def factory(initial, final):
                        value = initial
                        def read(captured=value):
                            return captured
                        value = final
                        return read
                    eval(factory({initial}, {final})())
                ''', *expected)

    def test_escaped_nonlocal_setter_updates_a_sibling_reader(self):
        self.assert_rules(self.CELL_FACTORY + '''
setter = factory('fixed')
reader = setter('fixed')
setter(input())
eval(reader())
''', 'eval')
        self.assert_rules(self.CELL_FACTORY + '''
first = factory('fixed')
second = factory('fixed')
dirty = first(input())
clean = second('fixed')
eval(clean())
eval(dirty())
''', 'eval')

    def test_clean_nonlocal_overwrite_kills_previous_taint(self):
        self.assert_rules(self.CELL_FACTORY + '''
setter = factory('fixed')
reader = setter(input())
setter('fixed')
eval(reader())
''')
        self.assert_rules(self.CELL_FACTORY + '''
setter = factory(input())
reader = setter('fixed')
eval(reader())
''')

    def test_shared_sibling_cells_survive_callback_arguments(self):
        for initial, new, expected in (
            ('"fixed"', 'input()', ('eval',)),
            ('input()', '"fixed"', ()),
        ):
            with self.subTest(initial=initial, new=new):
                self.assert_rules(f'''
                    def factory(value):
                        def read():
                            return value
                        def write(new):
                            nonlocal value
                            value = new
                        def apply(callback, new):
                            return callback(read, write, new)
                        return apply
                    def change_and_read(read, write, new):
                        write(new)
                        return read()
                    eval(factory({initial})(change_and_read, {new}))
                ''', *expected)

    def test_callback_identity_rebinding_uses_the_shared_cell(self):
        for before, after, expected in (('print', 'eval', ('eval',)), ('eval', 'print', ())):
            with self.subTest(before=before, after=after):
                self.assert_rules(f'''
                    def factory(callback):
                        def run(value):
                            callback(value)
                        def write(new):
                            nonlocal callback
                            callback = new
                            return run
                        return write
                    setter = factory({before})
                    run = setter({before})
                    setter({after})
                    run(input())
                ''', *expected)

    def test_nonlocal_delete_does_not_fall_back_to_a_caller_name(self):
        self.assert_rules('''
            def factory(value):
                def read():
                    return value
                def erase():
                    nonlocal value
                    del value
                    return read
                return erase
            value = input()
            reader = factory(input())()
            eval(reader())
        ''')

    def test_deleted_nonlocal_can_be_reinitialized(self):
        for actual, expected in (('input()', ('eval',)), ('"fixed"', ())):
            with self.subTest(actual=actual):
                self.assert_rules(f'''
                    def factory(value):
                        def read():
                            return value
                        def replace(new):
                            nonlocal value
                            del value
                            value = new
                            return read
                        return replace
                    reader = factory(input())({actual})
                    eval(reader())
                ''', *expected)

    def test_finally_writes_update_the_returned_closure(self):
        for initial, final, expected in (
            ('"fixed"', 'input()', ('eval',)),
            ('input()', '"fixed"', ()),
        ):
            with self.subTest(initial=initial, final=final):
                self.assert_rules(f'''
                    def factory(initial, final):
                        value = initial
                        def read():
                            return value
                        try:
                            return read
                        finally:
                            value = final
                    eval(factory({initial}, {final})())
                ''', *expected)

    def test_exceptional_nonlocal_writes_reach_a_sibling_reader(self):
        for initial, new, expected in (
            ('"fixed"', 'input()', ('eval',)),
            ('input()', '"fixed"', ()),
        ):
            with self.subTest(initial=initial, new=new):
                self.assert_rules(f'''
                    def factory(value):
                        def read():
                            return value
                        def write(new):
                            nonlocal value
                            value = new
                            raise ValueError()
                        def apply(callback, new):
                            return callback(read, write, new)
                        return apply
                    def change_and_read(read, write, new):
                        try:
                            write(new)
                        except ValueError:
                            return read()
                    eval(factory({initial})(change_and_read, {new}))
                ''', *expected)

    def test_escaped_async_closure_reads_its_captured_value(self):
        for actual, expected in (('input()', ('eval',)), ('"fixed"', ())):
            with self.subTest(actual=actual):
                self.assert_rules(f'''
                    import asyncio
                    def factory(code):
                        async def read():
                            return code
                        return read
                    async def route(value):
                        read = factory(value)
                        return await read()
                    eval(asyncio.run(route({actual})))
                ''', *expected)

    def test_async_cell_reads_happen_when_the_coroutine_resumes(self):
        for initial, final, expected in (
            ('"fixed"', 'input()', ('eval',)),
            ('input()', '"fixed"', ()),
        ):
            with self.subTest(initial=initial, final=final):
                self.assert_rules(f'''
                    import asyncio
                    def factory(value):
                        async def read():
                            return value
                        def write(new):
                            nonlocal value
                            value = new
                            return read
                        return write
                    async def route(initial, final):
                        setter = factory(initial)
                        read = setter(initial)
                        waiting = read()
                        setter(final)
                        return await waiting
                    eval(asyncio.run(route({initial}, {final})))
                ''', *expected)

    def test_unawaited_escaped_async_closure_has_no_sink_effect(self):
        self.assert_rules('''
            def factory(code):
                async def run():
                    eval(code)
                return run
            pending = factory(input())()
        ''')

    def test_live_cell_generator_requires_resume_analysis_without_hiding_effects(self):
        definition = (
            'def factory(value):\n'
            '    def values():\n        yield value\n'
            '    def change(new):\n'
            '        nonlocal value\n        value = new\n        return values\n'
            '    return change\n'
        )
        for consume in ('eval(next(iterator))\n', 'for code in iterator:\n    eval(code)\n'):
            with self.subTest(consume=consume):
                source = ('eval(input())\n' + definition
                          + "change = factory('fixed')\nvalues = change('fixed')\n"
                          + 'iterator = values()\nchange(input())\n' + consume)
                with self.assertRaisesRegex(
                    taint_py.AnalysisLimit,
                    'generator with live lexical cells requires resume-state analysis.*incomplete',
                ) as raised:
                    taint_py._Analysis(ast.parse(source)).analyze()
                self.assertIn(('eval', 1, 1), {key[:3] for key in raised.exception.effects})

        # Creating a generator closure does not execute it or require its
        # resume state. Plain arguments and evaluated defaults stay supported.
        self.assert_rules(definition + 'change = factory(input())\nvalues = change(input())\n')
        for actual, expected in (('input()', ('eval',)), ('"fixed"', ())):
            for provider in (
                f'def values(code):\n    yield code\nfor code in values({actual}):\n    eval(code)\n',
                'def factory(code):\n    def values(saved=code):\n        yield saved\n'
                f'    return values\nfor code in factory({actual})():\n    eval(code)\n',
            ):
                with self.subTest(actual=actual, provider=provider):
                    self.assert_rules(provider, *expected)

    def test_generator_admits_only_stable_write_only_list_captures(self):
        self.assert_rules('''
            import json
            def observe():
                consumed = []
                def lines():
                    for index in range(3):
                        consumed.append(index)
                        yield json.dumps({'index': index})
                for record in lines():
                    print(record)
            observe()
        ''')
        for mutation in ('append(input())', 'extend([input()])', 'insert(0, input())'):
            with self.subTest(mutation=mutation):
                self.assert_rules(f'''
                    def observe():
                        consumed = []
                        def lines():
                            consumed.{mutation}
                            yield 'fixed'
                        for record in lines():
                            pass
                        eval(consumed[0])
                    observe()
                ''', 'eval')

        for source in (
            '''
            def observe():
                consumed = []
                def lines():
                    consumed.append('fixed')
                    yield consumed[0]
                iterator = lines()
            observe()
            ''',
            '''
            def observe():
                consumed = Custom()
                def lines():
                    consumed.append('fixed')
                    yield 'fixed'
                iterator = lines()
            observe()
            ''',
            '''
            def observe():
                consumed = []
                def lines():
                    consumed.append('fixed')
                    yield 'fixed'
                def replace():
                    nonlocal consumed
                    consumed = []
                iterator = lines()
                replace()
                for record in iterator:
                    pass
            observe()
            ''',
        ):
            with self.subTest(incomplete=source), self.assertRaisesRegex(
                taint_py.AnalysisLimit,
                'generator with live lexical cells requires resume-state analysis.*incomplete',
            ):
                taint_py._Analysis(ast.parse(textwrap.dedent(source))).analyze()

    def test_captured_mutable_object_retains_its_original_alias(self):
        self.assert_rules('''
            def factory(box):
                return lambda: box[0]
            box = ['fixed']
            read = factory(box)
            alias = box
            box = ['fixed']
            alias[0] = input()
            eval(read())
        ''', 'eval')
        self.assert_rules('''
            def factory(box):
                return lambda: box[0]
            box = ['fixed']
            read = factory(box)
            box = [input()]
            eval(read())
        ''')

    def test_escaped_process_receiver_keeps_its_stdin_contract(self):
        for argv, expected in (
            ('["python3"]', ('command',)),
            ('["echo"]', ()),
            ('["python3", "-c", "print(1)"]', ()),
        ):
            with self.subTest(argv=argv):
                self.assert_rules(f'''
                    import subprocess
                    def factory(proc):
                        def send(code):
                            proc.communicate(code)
                        return send
                    send = factory(subprocess.Popen({argv}, stdin=subprocess.PIPE))
                    send(input())
                ''', *expected)

    def test_escaped_vectors_keep_program_and_data_positions(self):
        for argv, expected in (
            ('[input(), "data"]', ('command',)),
            ('["echo", input()]', ()),
            ('["python3", "-c", input()]', ('command',)),
            ('["python3", "-c", "print(1)", input()]', ()),
        ):
            with self.subTest(argv=argv):
                self.assert_rules(f'''
                    import subprocess
                    def factory(argv):
                        def run():
                            subprocess.run(argv)
                        return run
                    factory({argv})()
                ''', *expected)


class FiniteCallableTests(SourceTest):
    def scan(self, source):
        # These fixtures are parsed in a bounded subprocess, never executed.
        probe = ('import json,sys;sys.path.insert(0,sys.argv[1]);'
                 'from test_taint_python_dataflow import SourceTest;'
                 'print(json.dumps(SourceTest().scan(sys.stdin.read())))')
        result = subprocess.run([sys.executable, '-B', '-c', probe, str(Path(__file__).resolve().parent)],
                                input=source, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_loop_callable_joins_converge(self):
        self.assert_rules('run = print\nwhile flag:\n    run = eval if other else run\nrun(input())', 'eval')

    def test_nonreturning_recursive_lambda_does_not_crash(self):
        self.assert_rules('spin = lambda value: spin(value)\neval(spin(input()))')

    def test_recursive_lambda_return_reaches_fixed_point(self):
        self.assert_rules('choose = lambda value: choose(value) if condition else value\neval(choose(input()))', 'eval')

    def test_recursive_lambda_preserves_sanitizer_domain(self):
        self.assert_rules('clean = lambda value: clean(value) if condition else html.escape(value)\nHttpResponse(clean(input()))')
        self.assert_rules('clean = lambda value: clean(value) if condition else html.escape(value)\neval(clean(input()))', 'eval')

    def test_mutually_recursive_lambdas_share_summaries(self):
        self.assert_rules('first = lambda value: second(value)\nsecond = lambda value: first(value) if condition else value\neval(first(input()))', 'eval')

    def test_recursive_lambda_sink_effect_is_not_lost(self):
        self.assert_rules('run = lambda value: (eval(value), run(value))\nrun(input())', 'eval')

    def test_recursive_lambda_mutation_reaches_caller_alias(self):
        self.assert_rules('fill = lambda box, value: fill(box, value) if condition else box.append(value)\nbox = []\nfill(box, input())\neval(str(box))', 'eval')

    def test_deep_lambda_chain_has_no_inline_depth_limit(self):
        source = '\n'.join(f'f{i} = lambda value: f{i + 1}(value)' for i in range(40))
        self.assert_rules(source + '\nf40 = lambda value: value\neval(f0(input()))', 'eval')

    def test_lambda_capture_is_symbolic_and_isolated(self):
        self.assert_rules('def wrap(value):\n    obtain = lambda: value\n    return obtain()\neval(wrap(input()))', 'eval')
        self.assert_rules("value = input()\ndef wrap(value):\n    obtain = lambda: value\n    return obtain()\neval(wrap('safe'))")

    def test_lambda_return_dependencies_remain_parameter_specific(self):
        self.assert_rules("choose = lambda selected, ignored: selected\neval(choose('safe', input()))")
        self.assert_rules("choose = lambda selected, ignored: selected\neval(choose(input(), 'safe'))", 'eval')

    def test_lambda_defaults_and_keywords(self):
        self.assert_rules('run = lambda *, value=input(): eval(value)\nrun()', 'eval')
        self.assert_rules("run = lambda *, value=input(): eval(value)\nrun(value='safe')")

    def test_lambda_returned_alias_observes_mutation(self):
        self.assert_rules("identity = lambda box: box\nsource = {}\nalias = identity(source)\nalias['x'] = input()\neval(str(source))", 'eval')

    def test_lambda_returned_callable_keeps_sink_identity(self):
        self.assert_rules('obtain = lambda: eval\nexecute = obtain()\nexecute(input())', 'eval')

    def test_attribute_alias_loop_has_a_finite_identity_domain(self):
        self.assert_rules('def walk(node):\n    while condition:\n        node = node.parent\n    return node\neval(walk(input()))', 'eval')

    def test_branching_attribute_aliases_reach_a_fixed_point(self):
        self.assert_rules('node = root\nwhile condition:\n    node = node.left if branch else node.right\neval(input())', 'eval')

    def test_loop_attribute_identity_preserves_heap_receiver(self):
        self.assert_rules('values = []\nnode = values\nwhile condition:\n    node = node.next\nnode.append(input())\neval(str(values))', 'eval')

    def test_loop_attribute_identity_preserves_request_sources(self):
        self.assert_rules('node = root\nwhile condition:\n    node = node.next\neval(node.request.args["code"])', 'eval')

    def test_recursive_attribute_alias_does_not_erase_input(self):
        self.assert_rules('def walk(node):\n    return walk(node.next) if condition else node\neval(walk(input()))', 'eval')

    def test_long_unknown_paths_never_become_trusted_sanitizers(self):
        prefix = 'root' + '.next' * 60
        self.assert_rules(f'HttpResponse({prefix}.html.escape(input()))', 'xss')
        self.assert_rules(f'eval({prefix}.django.http.request.body)', 'eval')
        self.assert_rules('HttpResponse(django.utils.html.escape(input()))')


class BoundClassMethodFlowTests(SourceTest):
    def scan(self, source):
        ast.parse(textwrap.dedent(source).lstrip('\n'))
        return super().scan(source)

    def test_implicit_receiver_does_not_consume_the_source_argument(self):
        for sink, rule in (('eval(code)', 'eval'), ('os.system(code)', 'command'),
                           ('cursor.execute(code)', 'sql'), ('HttpResponse(code)', 'xss')):
            with self.subTest(sink=sink):
                self.assert_rules(f'''
                    class Service:
                        @classmethod
                        def run(owner, code):
                            {sink}
                    Service.run(input())
                ''', rule)

    def test_sources_and_clean_returns_keep_method_identity(self):
        self.assert_rules('''
            class Service:
                @classmethod
                def read(cls):
                    return input()
            eval(Service.read())
        ''', 'eval')
        self.assert_rules('''
            class Service:
                @classmethod
                def clean(cls, ignored):
                    return 'fixed'
            eval(Service.clean(input()))
        ''')

    def test_receiver_dispatches_to_static_and_bound_helpers(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def sink(value):
                    eval(value)
                @classmethod
                def middle(cls, value):
                    cls.sink(value)
                @classmethod
                def run(cls, value):
                    cls.middle(value)
            Service.run(input())
        ''', 'eval')

    def test_aliases_callbacks_and_returned_bound_methods(self):
        for invocation in ('alias(input())', 'apply(alias, input())',
                           'choose()(input())', 'apply(choose(), input())'):
            with self.subTest(invocation=invocation):
                self.assert_rules(textwrap.dedent('''
                    class Service:
                        @classmethod
                        def run(cls, code):
                            eval(code)
                    def apply(callback, value):
                        return callback(value)
                    def choose():
                        return Service.run
                    alias = Service.run
                ''') + '\n' + invocation, 'eval')

    def test_positional_only_keyword_and_literal_unpacking(self):
        for invocation, expected in (("Service.run(code=input())", ('eval',)),
                                     ("Service.run(*[input()])", ('eval',)),
                                     ("Service.run(**{'code': input()})", ('eval',)),
                                     ("Service.run()", ())):
            with self.subTest(invocation=invocation):
                self.assert_rules(textwrap.dedent('''
                    class Service:
                        @classmethod
                        def run(owner, /, code='1'):
                            eval(code)
                ''') + '\n' + invocation, *expected)

    def test_returning_receiver_retains_class_identity(self):
        self.assert_rules('''
            class Service:
                @classmethod
                def identity(cls):
                    return cls
                @classmethod
                def run(cls, value):
                    eval(value)
            Service.identity().run(input())
        ''', 'eval')

    def test_sanitizers_remain_sink_specific(self):
        for sink, expected in (('HttpResponse', ()), ('eval', ('eval',))):
            with self.subTest(sink=sink):
                self.assert_rules(textwrap.dedent('''
                    class Service:
                        @classmethod
                        def clean(cls, value):
                            return html.escape(value)
                ''') + f'\n{sink}(Service.clean(input()))', *expected)

    def test_recursive_bound_methods_converge(self):
        self.assert_rules('''
            class Service:
                @classmethod
                def left(cls, value):
                    return cls.right(value) if again else html.escape(value)
                @classmethod
                def right(cls, value):
                    return cls.left(value)
            HttpResponse(Service.left(input()))
        ''')

    def test_class_writes_in_bound_calls_invalidate_outer_proofs(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def replace(cls):
                    cls.clean = other
            Service.replace()
            eval(Service.clean(input()))
        ''', 'eval')

    def test_callback_receiver_writes_propagate_through_helper(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def replace(cls):
                    cls.clean = other
            def apply(callback):
                callback()
            apply(Service.replace)
            eval(Service.clean(input()))
        ''', 'eval')

    def test_captured_callable_survives_rebinding_but_receiver_proofs_do_not(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def convert(cls, value):
                    return cls.clean(value)
            convert = Service.convert
            eval(convert(input()))
            Service.clean = other
            eval(convert(input()))
        ''', 'eval')
        self.assert_rules('''
            class Service:
                @classmethod
                def run(cls, value):
                    eval(value)
            run = Service.run
            Service = other
            run(input())
        ''', 'eval')

    def test_awaited_calls_defer_effects_until_execution(self):
        for invocation, expected in (('Service.run(input())', ()),
                                     ('asyncio.run(Service.run(input()))', ('eval',))):
            with self.subTest(invocation=invocation):
                self.assert_rules(textwrap.dedent('''
                    class Service:
                        @classmethod
                        async def run(cls, value):
                            eval(value)
                ''') + '\n' + invocation, *expected)

    def test_mutable_arguments_and_exception_payloads(self):
        self.assert_rules('''
            class Service:
                @classmethod
                def write(cls, box, value):
                    box['data'] = value
            box = {}
            Service.write(box, input())
            eval(box['data'])
        ''', 'eval')
        self.assert_rules('''
            class Service:
                @classmethod
                def fail(cls, value):
                    raise ValueError(value)
            try:
                Service.fail(input())
            except ValueError as error:
                eval(str(error))
        ''', 'eval')

    def test_descriptor_identity_and_shadowing(self):
        self.assert_rules('''
            from builtins import classmethod as method
            class Service:
                @method
                def run(cls, value):
                    eval(value)
            Service.run(input())
        ''', 'eval')
        self.assert_rules('''
            classmethod = other
            class Service:
                @classmethod
                def clean(cls, value):
                    return 'fixed'
            eval(Service.clean(input()))
        ''', 'eval')

    def test_opaque_callback_escape_revokes_receiver_contract(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def convert(cls, value):
                    return cls.clean(value)
            convert = Service.convert
            unknown(convert)
            eval(convert(input()))
        ''', 'eval')

    def test_coroutine_receiver_is_revalidated_when_resumed(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                async def convert(cls, value):
                    return cls.clean(value)
            pending = Service.convert(input())
            Service.clean = other
            eval(asyncio.run(pending))
        ''', 'eval')

    def test_class_parameter_receiver_writes_return_to_original_object(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def replace(cls):
                    cls.clean = other
            def replace(klass):
                alias = klass.replace
                alias()
            replace(Service)
            eval(Service.clean(input()))
        ''', 'eval')

    def test_returned_callback_receiver_writes_are_not_lost(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def replace(cls):
                    cls.clean = other
            def select(klass):
                return klass.replace
            def apply(callback):
                callback()
            apply(select(Service))
            eval(Service.clean(input()))
        ''', 'eval')

    def test_exceptional_receiver_writes_are_observed(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def replace(cls):
                    cls.clean = other
                    raise ValueError('changed')
            def apply(callback):
                callback()
            try:
                apply(Service.replace)
            except ValueError:
                eval(Service.clean(input()))
        ''', 'eval')

    def test_argument_evaluation_keeps_callable_and_invalidates_receiver(self):
        self.assert_rules('''
            class Service:
                @staticmethod
                def clean(value):
                    return 'fixed'
                @classmethod
                def convert(cls, value, ignored):
                    return cls.clean(value)
            def replace(klass):
                klass.clean = other
            eval(Service.convert(input(), replace(Service)))
        ''', 'eval')

    def test_branch_methods_and_receivers_are_not_conflated(self):
        self.assert_rules('''
            class Safe:
                @classmethod
                def clean(cls, value):
                    return 'fixed'
            class Unsafe:
                @classmethod
                def clean(cls, value):
                    return value
            def apply(callback, value):
                return callback(value)
            choice = Safe.clean if flag else Unsafe.clean
            eval(apply(choice, input()))
        ''', 'eval')

    def test_recursive_higher_order_receiver_has_a_finite_context(self):
        self.assert_rules('''
            class Service:
                @classmethod
                def clean(cls, value):
                    return html.escape(value)
            def apply(callback, value):
                return apply(callback, value) if again else callback(value)
            HttpResponse(apply(Service.clean, input()))
        ''')

    def test_method_attribute_replacement_preserves_captured_function(self):
        self.assert_rules('''
            class Service:
                @classmethod
                def run(cls, value):
                    eval(value)
            captured = Service.run
            Service.run = print
            captured(input())
        ''', 'eval')


@unittest.skipUnless(os.environ.get('UBS_TAINT_E2E') == '1', 'Set UBS_TAINT_E2E=1 for real CLI scans')
class CallableCliTests(unittest.TestCase):
    def test_local_instances_module_runner_formats_and_selection(self):
        from test_taint_python_dataflow import RunnerIntegrationTests

        definition = ('class Repository:\n    def __init__(self, query):\n        self.query = query\n'
                      '    def execute(self):\n        cursor.execute(self.query)\n')
        cases = (
            ('field', definition + 'Repository(input()).execute()\n', [(5, 9)], False),
            ('saved', definition + 'repository = Repository(input())\nexecute = repository.execute\n'
             'repository = Repository("SELECT 1")\nexecute()\n', [(5, 9)], False),
            ('constructor', 'class Repository:\n    def __init__(self, query):\n'
             '        cursor.execute(query)\nRepository(input())\n', [(3, 9)], False),
            ('clean', definition + 'Repository("SELECT 1").execute()\n', [], False),
            ('partial', 'cursor.execute(input())\nclass Repository(Base):\n    pass\nRepository()\n',
             [(1, 1)], True),
        )
        artifacts = ROOT / 'test-suite/artifacts/python-local-instance-public'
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
                        RunnerIntegrationTests.zip_public_report(self, target, project / f'{meta}-{output}',
                            meta=meta, output=output, expected=expected, partial=partial, partial_label='instance')

    def test_local_instances_cache_edits_suppression_and_partial_nonreuse(self):
        from test_taint_python_dataflow import RunnerIntegrationTests

        artifacts = ROOT / 'test-suite/artifacts/python-local-instance-public'
        artifacts.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix='cache-', dir=artifacts))
        target = scratch / 'view.py'
        definition = ('class Repository:\n    def __init__(self, query):\n        self.query = query\n'
                      '    def execute(self):\n        cursor.execute(self.query)\n')
        unsafe = definition + 'Repository(input()).execute()\n'
        clean = definition + 'Repository("SELECT 1").execute()\n'
        suppressed = (definition.replace('cursor.execute(self.query)',
                        'cursor.execute(self.query)  # ubs:ignore[python.taint.sql]')
                      + 'Repository(input()).execute()\n')
        for index, (source, expected, hits) in enumerate((
                (unsafe, [(5, 9)], 0), (unsafe, [(5, 9)], 1),
                (clean, [], 0), (suppressed, [], 0))):
            with self.subTest(index=index):
                target.write_text(source, encoding='utf-8')
                report = RunnerIntegrationTests.zip_public_report(self, target, scratch / f'cache-{index}',
                    meta=True, output='json', expected=expected, cache=True, partial_label='instance')
                self.assertEqual(report['profile']['cache_hits'], hits, report)
        entries = set((scratch / 'cache').glob('*/files/**/*.json'))
        self.assertTrue(entries, 'Complete ordinary instance scans must be reusable')
        target.write_text('cursor.execute(input())\nclass Repository(Base):\n    pass\nRepository()\n',
                          encoding='utf-8')
        for index in range(2):
            with self.subTest(partial=index):
                RunnerIntegrationTests.zip_public_report(self, target, scratch / f'partial-{index}',
                    meta=True, output='json', expected=[(1, 1)], partial=True, cache=True, partial_label='instance')
                self.assertEqual(set((scratch / 'cache').glob('*/files/**/*.json')), entries,
                                 'Incomplete instance analysis must not enter the completed cache')

    def test_settled_global_callable_is_visible_in_json_and_sarif(self):
        source = '''import os
def harmless(value):
    return None
def build():
    callback = harmless
    if condition:
        callback = get_executor()
    return callback
def get_executor():
    return os.system
command = build()
def handler():
    command(input())
'''
        artifacts = ROOT / 'test-suite' / 'artifacts' / 'python-callable-effects'
        artifacts.mkdir(parents=True, exist_ok=True)
        for name, text, expected in (
            ('late-global-sink', source, True),
            ('late-global-clean', source.replace('return os.system', 'return harmless'), False),
            ('late-global-suppressed', source.replace('command(input())',
                 'command(input())  # ubs:ignore[python.taint.command]'), False),
        ):
            with tempfile.TemporaryDirectory(prefix='ubs-global-callable-') as tmp:
                target = Path(tmp) / 'route.py'
                target.write_text(text, encoding='utf-8')
                for output in ('json', 'sarif'):
                    with self.subTest(case=name, format=output):
                        result = subprocess.run(
                            [str(ROOT / 'ubs'), str(target), '--only=python', '--ci',
                             '--skip=1,2,3,4,5,6,8,9,10,11,12,13,14,15,16,17,18,19,20,21',
                             f'--format={output}'],
                            cwd=tmp, text=True, capture_output=True, timeout=90,
                            env=dict(os.environ, UBS_NO_AUTO_UPDATE='1', UBS_NO_CACHE='1'))
                        (artifacts / f'{name}-{output}.json').write_text(result.stdout, encoding='utf-8')
                        (artifacts / f'{name}-{output}.stderr.log').write_text(result.stderr, encoding='utf-8')
                        self.assertEqual(result.returncode, int(expected), result.stdout + result.stderr)
                        report = json.loads(result.stdout)
                        if output == 'json':
                            self.assertEqual(report['status'], 'ok', report)
                            findings = [(item['rule_id'], item['line']) for item in report.get('findings', [])
                                        if item['rule_id'].startswith(('py.taint.', 'python.taint.'))]
                            self.assertEqual(report['totals']['critical'], int(expected), report)
                        else:
                            self.assertEqual(report['version'], '2.1.0', report)
                            self.assertTrue(report['runs'], report)
                            findings = [(item['ruleId'], item['locations'][0]['physicalLocation']['region']['startLine'])
                                        for run in report['runs'] for item in run.get('results', [])
                                        if item['ruleId'].startswith(('py.taint.', 'python.taint.'))]
                            self.assertFalse(any(invocation.get('executionSuccessful') is False
                                                 for run in report['runs']
                                                 for invocation in run.get('invocations', [])), report)
                        self.assertEqual(findings, [('python.taint.command', 13)] if expected else [], report)

    def test_real_json_and_sarif_preserve_callable_flows_and_clean_controls(self):
        cases = (
            ('alias', 'run = eval if condition else print\nrun(input())\n', 'eval'),
            ('alias-cleared', 'run = eval if condition else print\nrun = print\nrun(input())\n', None),
            ('recursive', 'choose = lambda value: choose(value) if condition else value\neval(choose(input()))\n', 'eval'),
            ('recursive-clean', 'clean = lambda value: clean(value) if condition else html.escape(value)\nHttpResponse(clean(input()))\n', None),
            ('class-sink', 'class Service:\n    @staticmethod\n    def run(value):\n        eval(value)\nService.run(input())\n', 'eval'),
            ('class-clean', 'class Service:\n    @staticmethod\n    def clean(value):\n        return "safe"\neval(Service.clean(input()))\n', None),
            ('class-replaced', 'class Service:\n    @staticmethod\n    def clean(value):\n        return "safe"\ndef run(value):\n    return Service.clean(value)\nService.clean = other\neval(run(input()))\n', 'eval'),
            ('bound-sink', 'class Service:\n    @classmethod\n    def run(cls, value):\n        eval(value)\nService.run(input())\n', 'eval'),
            ('bound-clean', 'class Service:\n    @classmethod\n    def clean(cls, value):\n        return "fixed"\neval(Service.clean(input()))\n', None),
            ('bound-callback', 'class Service:\n    @classmethod\n    def run(cls, value):\n        eval(value)\ndef apply(callback, value): return callback(value)\napply(Service.run, input())\n', 'eval'),
            ('bound-replaced', 'class Service:\n    @staticmethod\n    def clean(value): return "fixed"\n    @classmethod\n    def replace(cls): cls.clean = other\nService.replace()\neval(Service.clean(input()))\n', 'eval'),
        )
        artifacts = ROOT / 'test-suite' / 'artifacts' / 'python-callable-effects'
        artifacts.mkdir(parents=True, exist_ok=True)

        def collect(value):
            if isinstance(value, dict):
                return {item for key, item in value.items() if key in {'rule', 'rule_id', 'ruleId'}
                        and isinstance(item, str)} | set().union(*(collect(child) for child in value.values()))
            if isinstance(value, list):
                return set().union(*(collect(child) for child in value))
            return set()

        for name, source, expected in cases:
            for output in ('json', 'sarif'):
                with self.subTest(case=name, format=output), tempfile.TemporaryDirectory(prefix='ubs-callable-cli-') as tmp:
                    target = Path(tmp) / 'route.py'
                    target.write_text(source, encoding='utf-8')
                    result = subprocess.run(
                        [str(ROOT / 'ubs'), str(target), '--only=python', '--ci', f'--format={output}'],
                        cwd=tmp, text=True, capture_output=True, timeout=90,
                        env=dict(os.environ, UBS_NO_AUTO_UPDATE='1', UBS_SKIP_SIZE_CHECK='1', UBS_NO_CACHE='1'))
                    (artifacts / f'{name}-{output}.json').write_text(result.stdout, encoding='utf-8')
                    (artifacts / f'{name}-{output}.stderr.log').write_text(result.stderr, encoding='utf-8')
                    self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
                    report = json.loads(result.stdout)
                    if output == 'sarif':
                        rules = {item.get('ruleId', '') for run in report.get('runs', []) for item in run.get('results', [])}
                    else:
                        self.assertEqual(report.get('status'), 'ok', report)
                        rules = collect(report)
                    relevant = {rule.split('.')[-1] for rule in rules if rule.startswith(('py.taint.', 'python.taint.'))}
                    self.assertEqual(relevant, {expected} if expected else set(), report)
                    print('CALLABLE_CLI_PASS', name, output, flush=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
