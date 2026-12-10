"""Swift switch syntax must retain real flows and all compilation layouts (GH #237)."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import textwrap
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'modules/helpers'))
from ubs_core.analyzers.taint_swift_traversal import flow_findings
from ubs_core.taint_flow import AnalysisLimit


class SwiftSwitchSyntaxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = ROOT / 'test-suite/artifacts' / ('swift-switch-syntax-' + uuid.uuid4().hex)
        cls.artifacts.mkdir(parents=True)

    @staticmethod
    def switch_source(body):
        body = textwrap.indent(textwrap.dedent(body).strip('\n'), '        ')
        return (
            'import Vapor\n'
            'import Foundation\n'
            'func route(req: Request, kind: Int, ok: Bool, candidate: Int?) -> String? {\n'
            '    var name = "index"\n'
            '    switch kind {\n' + body + '\n'
            '    }\n'
            '    return try? String(contentsOfFile: name)\n'
            '}\n'
        )

    def scan(self, source, suffix):
        source = textwrap.dedent(source).strip('\n') + '\n'
        path = self.artifacts / (self._testMethodName + '-' + suffix + '.swift')
        path.write_text(source, encoding='utf-8')
        findings = flow_findings(path, source, recover=True)
        path.with_suffix('.json').write_text(json.dumps(findings, indent=2), encoding='utf-8')
        return source, path, findings

    def check(self, source, unsafe, suffix):
        source, path, findings = self.scan(source, suffix)
        offset = source.index('String(contentsOfFile:')
        line = source.count('\n', 0, offset) + 1
        column = offset - source.rfind('\n', 0, offset)
        expected = [('swift.taint.request_path_traversal', line, column)] if unsafe else []
        self.assertEqual([(row['rule'], row['line'], row['col']) for row in findings], expected, findings)
        for finding in findings:
            self.assertEqual(finding['path'], str(path.resolve()))
            self.assertEqual(finding['severity'], 'critical')
            trace = finding['extras']['taint_path']
            self.assertEqual(trace[0]['kind'], 'source')
            self.assertEqual(trace[-1]['kind'], 'sink')
            self.assertEqual(trace[-1]['line'], line)

    def test_member_names_and_conditional_patterns_are_not_new_case_labels(self):
        bodies = (
            ('member', 'case 0: let manager = FileManager.default; name = VALUE\ndefault: break'),
            ('if-case', 'case 0: if case .some(let item) = candidate { name = VALUE }\ndefault: break'),
            ('comma-case', 'case 0: if ok, case .some(let item) = candidate { name = VALUE }\ndefault: break'),
            ('comma-case-tail', 'case 0: if ok, case .some(let item) = candidate, item > 0 { name = VALUE }\ndefault: break'),
        )
        for label, body in bodies:
            for unsafe in (False, True):
                value = 'req.query["file"] ?? "index"' if unsafe else '"index"'
                with self.subTest(shape=label, unsafe=unsafe):
                    self.check(self.switch_source(body.replace('VALUE', value)), unsafe, f'{label}-{unsafe}')

    def test_conditional_cases_preserve_each_complete_switch(self):
        bodies = (
            ('branches', '''
                case 0: break
                #if DEBUG
                case 1: name = VALUE
                #elseif RELEASE
                case 2: name = "release"
                #else
                case 3: name = "fallback"
                #endif
                default: break
            '''),
            ('defaults', '''
                case 0: break
                #if DEBUG
                default: name = "debug"
                #else
                default: name = VALUE
                #endif
            '''),
            ('nested', '''
                #if DEBUG
                    #if os(Linux)
                    case 0: name = "linux"
                    #else
                    case 1: name = VALUE
                    #endif
                #endif
                default: break
            '''),
        )
        for label, body in bodies:
            for unsafe in (False, True):
                value = 'req.query["file"] ?? "index"' if unsafe else '"index"'
                with self.subTest(layout=label, unsafe=unsafe):
                    self.check(self.switch_source(body.replace('VALUE', value)), unsafe, f'{label}-{unsafe}')

    def test_fallthrough_cannot_use_cleanup_from_another_configuration(self):
        for unsafe in (False, True):
            fallback = 'break' if unsafe else 'name = "safe"'
            with self.subTest(unsafe=unsafe):
                self.check(self.switch_source(f'''
                    case 0:
                        name = req.query["file"] ?? "index"
                        fallthrough
                    #if DEBUG
                    case 1: name = "safe"
                    #else
                    case 2: {fallback}
                    #endif
                    default: break
                '''), unsafe, str(unsafe))

    def test_directives_inside_an_arm_retain_statement_branching(self):
        for unsafe in (False, True):
            fallback = 'break' if unsafe else 'name = "safe"'
            with self.subTest(unsafe=unsafe):
                self.check(self.switch_source(f'''
                    case 0:
                        name = req.query["file"] ?? "index"
                        #if DEBUG
                        name = "safe"
                        #else
                        {fallback}
                        #endif
                    default: break
                '''), unsafe, str(unsafe))

    def test_switch_expressions_preserve_directive_line_boundaries(self):
        for unsafe in (False, True):
            value = 'req.query["file"] ?? "index"' if unsafe else '"index"'
            for parenthesized in (False, True):
                expression = (
                    'switch kind {\n'
                    '        case 0: "index"\n'
                    '        #if DEBUG\n'
                    f'        case 1: {value}\n'
                    '        #else\n'
                    '        case 2: "release"\n'
                    '        #endif\n'
                    '        default: "index"\n'
                    '    }'
                )
                if parenthesized:
                    expression = '(' + expression + ')'
                source = (
                    'import Vapor\n'
                    'func route(req: Request, kind: Int) -> String? {\n'
                    f'    let name = {expression}\n'
                    '    return try? String(contentsOfFile: name)\n'
                    '}\n'
                )
                with self.subTest(unsafe=unsafe, parenthesized=parenthesized):
                    self.check(source, unsafe, f'{unsafe}-{parenthesized}')

    def test_malformed_conditional_directives_never_become_a_clean_scan(self):
        bodies = (
            ('unterminated', '#if DEBUG\ncase 0: break'),
            ('extra-end', '#if DEBUG\ncase 0: break\n#endif\n#endif'),
            ('duplicate-else', '#if DEBUG\ncase 0: break\n#else\ncase 1: break\n#else\ncase 2: break\n#endif'),
            ('elseif-after-else', '#if DEBUG\ncase 0: break\n#else\ncase 1: break\n#elseif OTHER\ncase 2: break\n#endif'),
            ('orphan-else', '#else\ncase 0: break'),
        )
        for label, body in bodies:
            with self.subTest(directive=label):
                with self.assertRaisesRegex(ValueError, 'analysis is incomplete'):
                    self.scan(self.switch_source(body + '\ndefault: break'), label)

    def test_conditional_layout_limit_fails_closed_after_supported_boundary(self):
        def source(groups):
            body = '\n'.join(
                f'#if FLAG{index}\ncase {index}: name = req.query["file"] ?? "index"\n#endif'
                for index in range(groups)
            )
            return self.switch_source(body + '\ndefault: break')

        # Distinct compilation layouts reaching the same sink must coalesce
        # to one diagnostic, while exceeding the finite budget stays explicit.
        self.check(source(5), True, '32-layouts')
        with self.assertRaisesRegex(AnalysisLimit, 'conditional switch layout limit'):
            self.scan(source(6), '64-layouts')


if __name__ == '__main__':
    unittest.main()
