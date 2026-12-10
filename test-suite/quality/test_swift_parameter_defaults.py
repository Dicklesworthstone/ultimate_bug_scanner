"""Swift parameter defaults preserve binding and executable source flow (GH #237)."""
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


class SwiftParameterDefaultsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = ROOT / 'test-suite/artifacts' / ('swift-parameter-defaults-' + uuid.uuid4().hex)
        cls.artifacts.mkdir(parents=True)

    def check(self, source, unsafe, suffix):
        source = textwrap.dedent(source).strip('\n') + '\n'
        path = self.artifacts / (self._testMethodName + '-' + suffix + '.swift')
        path.write_text(source, encoding='utf-8')
        findings = flow_findings(path, source, recover=True)
        path.with_suffix('.json').write_text(json.dumps(findings, indent=2), encoding='utf-8')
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

    def test_parameters_after_operator_defaults_keep_their_argument_binding(self):
        defaults = (
            ('shift', 'Int', '8 << 30'),
            ('comparison', 'Bool', '8 < 30'),
            ('ternary', 'Int', 'ProcessInfo.processInfo.isLowPowerModeEnabled ? 1 : 2'),
            ('nested-ternary', 'Int', 'true ? (false ? 1 : 2) : 3'),
        )
        for label, declaration, default in defaults:
            for unsafe in (False, True):
                value = 'req.query["file"] ?? "index"' if unsafe else '"index"'
                with self.subTest(default=label, unsafe=unsafe):
                    self.check(f'''
                        import Foundation
                        import Vapor
                        func read(budget: {declaration} = {default}, name: String, tail: Bool = true) -> String? {{
                            return try? String(contentsOfFile: name)
                        }}
                        func route(req: Request) -> String? {{
                            return read(name: {value})
                        }}
                    ''', unsafe, f'{label}-{unsafe}')

    def test_omitted_default_executes_only_its_selected_ternary_branch(self):
        for condition, unsafe in (('true', True), ('false', False)):
            with self.subTest(condition=condition):
                self.check(f'''
                    import Vapor
                    func requestedName(req: Request) -> String {{
                        return req.query["file"] ?? "index"
                    }}
                    func read(name: String = {condition} ? requestedName(req: currentRequest()) : "index") -> String? {{
                        return try? String(contentsOfFile: name)
                    }}
                    func route(req: Request) -> String? {{ return read() }}
                ''', unsafe, condition)

    def test_generic_constructor_defaults_do_not_split_at_type_argument_commas(self):
        declarations = (
            ('integer', 'func process(values: InlineArray<4, Int> = InlineArray<4, Int>(repeating: 0), name: String) { print(name) }'),
            ('trailing-closure', 'func process(values: Box<Int, String> = Box<Int, String> { "safe" }, name: String) { print(name) }'),
            ('nested', 'func process(values: Box<Result<Int, Error>, String> = Box<Result<Int, Error>, String>(), name: String) { print(name) }'),
        )
        for label, declaration in declarations:
            for unsafe in (False, True):
                value = 'req.query["file"] ?? "index"' if unsafe else '"index"'
                with self.subTest(default=label, unsafe=unsafe):
                    # An unrelated generic default must not abort the real
                    # request-to-file check later in the same source.
                    self.check(f'''
                        import Vapor
                        {declaration}
                        func route(req: Request) -> String? {{
                            return try? String(contentsOfFile: {value})
                        }}
                    ''', unsafe, f'{label}-{unsafe}')


if __name__ == '__main__':
    unittest.main()
