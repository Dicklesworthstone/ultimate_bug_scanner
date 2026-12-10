"""Shared Swift switch parsing preserves lifecycle obligations and lexical names."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import textwrap
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'modules/helpers'))
from ubs_core.analyzers.lifecycle_swift import scan_text


class SwiftLifecycleSwitchSyntaxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = ROOT / 'test-suite/artifacts' / ('swift-lifecycle-switch-syntax-' + uuid.uuid4().hex)
        cls.artifacts.mkdir(parents=True)

    @staticmethod
    def resource_source(body):
        body = textwrap.indent(textwrap.dedent(body).strip('\n'), '    ')
        return (
            'import Foundation\n'
            'func tick(kind: Int, other: Timer?, ok: Bool) {\n'
            '    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in print("tick") }\n'
            + body + '\n'
            '}\n'
        )

    def check(self, source, clean, suffix, limitations=()):
        source = textwrap.dedent(source).strip('\n') + '\n'
        path = self.artifacts / (self._testMethodName + '-' + suffix + '.swift')
        path.write_text(source, encoding='utf-8')
        findings = scan_text(path, source, self.artifacts)
        path.with_suffix('.json').write_text(json.dumps(findings, indent=2), encoding='utf-8')

        def location(needle):
            offset = source.index(needle)
            return source.count('\n', 0, offset) + 1, offset - source.rfind('\n', 0, offset)

        expected = [] if clean else [('timer', *location('let timer ='))]
        expected.extend(('analysis-limited', *location(needle)) for needle, _ in limitations)
        actual = [(kind, line, column) for kind, _, _, line, column in findings]
        self.assertEqual(sorted(actual), sorted(expected), findings)
        for kind, message, relative_path, line, column in findings:
            self.assertEqual(relative_path, path.name)
            if kind == 'timer':
                self.assertIn('(timer)', message)
            else:
                matching = [fragment for needle, fragment in limitations if location(needle) == (line, column)]
                self.assertTrue(any(fragment in message for fragment in matching), findings)

    def test_supported_switch_syntax_cannot_abort_an_independent_resource_check(self):
        bodies = (
            ('member', 'case 0: let manager = FileManager.default; return 0\ndefault: return 1'),
            ('if-case', 'case 0: if case .some(let item) = candidate { return item }; return 0\ndefault: return 1'),
            ('comma-case', 'case 0: if ok, case .some(let item) = candidate { return item }; return 0\ndefault: return 1'),
            ('directive', 'case 0: return 0\n#if DEBUG\ncase 1: return 1\n#endif\ndefault: return 2'),
            ('directive-default', '#if DEBUG\ndefault: return 0\n#else\ndefault: return 1\n#endif'),
        )
        for label, body in bodies:
            for clean in (False, True):
                action = 'timer.invalidate()' if clean else 'print(timer)'
                switch_body = textwrap.indent(body, '        ')
                source = self.resource_source(action) + (
                    'func choose(_ kind: Int, _ candidate: Int?, _ ok: Bool) -> Int {\n'
                    '    switch kind {\n' + switch_body + '\n'
                    '    }\n'
                    '}\n'
                )
                with self.subTest(syntax=label, clean=clean):
                    self.check(source, clean, f'{label}-{clean}')

    def test_each_compilation_layout_must_release_its_own_resource(self):
        for clean in (False, True):
            alternative = 'timer.invalidate()' if clean else 'break'
            bodies = (
                ('defaults', f'''
                    switch kind {{
                    case 0: timer.invalidate()
                    #if DEBUG
                    default: timer.invalidate()
                    #else
                    default: {alternative}
                    #endif
                    }}
                '''),
                ('cases', f'''
                    switch kind {{
                    case 0: timer.invalidate()
                    #if DEBUG
                    case 1: timer.invalidate()
                    #else
                    case 2: {alternative}
                    #endif
                    default: timer.invalidate()
                    }}
                '''),
            )
            for label, body in bodies:
                with self.subTest(layout=label, clean=clean):
                    self.check(self.resource_source(body), clean, f'{label}-{clean}')

    def test_conditional_payload_names_shadow_outer_resource_only_on_success(self):
        clauses = (
            ('if-case', 'if case .some(let timer) = other { timer.invalidate() } else { timer.invalidate() }'),
            ('comma-case', 'if ok, case .some(let timer) = other { timer.invalidate() } else { timer.invalidate() }'),
            ('comma-case-tail', 'if ok, case .some(let timer) = other, timer.isValid { timer.invalidate() } else { timer.invalidate() }'),
            ('guard-case', 'guard case .some(let timer) = other else { timer.invalidate(); return }; timer.invalidate()'),
        )
        for label, clause in clauses:
            for clean in (False, True):
                body = (
                    'switch kind {\n'
                    f'case 0: {clause}\n'
                    'default: timer.invalidate()\n'
                    '}\n'
                )
                if clean:
                    # Leaving the case restores the outer binding, so this
                    # cleanup closes the resource missed by the inner name.
                    body += 'timer.invalidate()\n'
                with self.subTest(condition=label, clean=clean):
                    self.check(self.resource_source(body), clean, f'{label}-{clean}')

    def test_loop_payload_bindings_cannot_release_an_outer_resource(self):
        bodies = (
            ('while-case', 'while case .some(let timer) = other { timer.invalidate(); break }', ()),
            ('for-case', 'for case .some(let timer) in [other] { timer.invalidate() }',
             (('case .some(let timer) in', 'loop pattern bindings are approximated; resource obligations remain live'),)),
        )
        for label, loop, limitations in bodies:
            for clean in (False, True):
                body = (
                    'switch kind {\n'
                    f'case 0: {loop}\n'
                    'default: timer.invalidate()\n'
                    '}\n'
                )
                if clean:
                    body += 'timer.invalidate()\n'
                with self.subTest(loop=label, clean=clean):
                    self.check(self.resource_source(body), clean, f'{label}-{clean}', limitations)

    def test_irrefutable_case_alias_cleanup_has_no_impossible_failure_path(self):
        for clean in (False, True):
            action = 'alias.invalidate()' if clean else 'print(alias)'
            bodies = (
                ('if-case', f'if case let alias = timer {{ {action} }}'),
                ('guard-case', f'guard case let alias = timer else {{ return }}; {action}'),
            )
            for label, body in bodies:
                with self.subTest(condition=label, clean=clean):
                    self.check(self.resource_source(body), clean, f'{label}-{clean}')


if __name__ == '__main__':
    unittest.main()
