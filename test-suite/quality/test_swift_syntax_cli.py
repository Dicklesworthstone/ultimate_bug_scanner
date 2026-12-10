"""Swift syntax fixes retain findings and completion state in public reports."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import textwrap
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[2]


class SwiftSyntaxPublicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = ROOT / 'test-suite/artifacts' / ('swift-syntax-cli-' + uuid.uuid4().hex)
        cls.artifacts.mkdir(parents=True)

    def scan(self, project, fmt, label):
        evidence = self.artifacts / label
        evidence.mkdir()
        environment = {
            **os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'UBS_ENABLE_AUTO_UPDATE': '0',
            'UBS_NO_CACHE': '1', 'PYTHONDONTWRITEBYTECODE': '1', 'NO_COLOR': '1',
            'UBS_TEST_FORCE_NO_AST_GREP': '1',
            'XDG_DATA_HOME': str(evidence / 'data'),
            'XDG_CONFIG_HOME': str(evidence / 'config'),
            'XDG_CACHE_HOME': str(evidence / 'cache'),
        }
        result = subprocess.run(
            [str(ROOT / 'ubs'), '--only=swift', '--ci', '--no-cache', '--format=' + fmt, str(project)],
            cwd=evidence, env=environment, text=True, capture_output=True, timeout=120,
        )
        (evidence / 'stdout.log').write_text(result.stdout, encoding='utf-8')
        (evidence / 'stderr.log').write_text(result.stderr, encoding='utf-8')
        (evidence / 'exit.txt').write_text(str(result.returncode) + '\n', encoding='utf-8')
        payload = json.loads(result.stdout)
        if fmt == 'json':
            findings = [(row['rule_id'], Path(row['file']).name, row['line'], row['col'])
                        for row in payload['findings']]
        else:
            findings = []
            for run in payload['runs']:
                for row in run.get('results', []):
                    if not row.get('locations'):
                        continue
                    location = row['locations'][0]['physicalLocation']
                    region = location['region']
                    findings.append((row['ruleId'], Path(location['artifactLocation']['uri']).name,
                                     region['startLine'], region.get('startColumn', 1)))
        return result, payload, findings

    @staticmethod
    def location(source, expression):
        offset = source.index(expression)
        return source.count('\n', 0, offset) + 1, offset - source.rfind('\n', 0, offset)

    def test_valid_switch_syntax_preserves_security_and_cleanup_results(self):
        for unsafe in (False, True):
            project = self.artifacts / ('source-' + str(unsafe))
            project.mkdir()
            value = 'req.query["file"] ?? "/fixed"' if unsafe else '"/fixed"'
            cleanup = '' if unsafe else 'defer { timer.invalidate() }'
            source = textwrap.dedent(f'''
                import Foundation
                import Vapor
                func read(budget: Int = 8 << 30, name: String) -> String? {{
                    return try? String(contentsOfFile: name)
                }}
                func route(req: Request, kind: Int, other: Timer?) -> String? {{
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) {{ _ in }}
                    {cleanup}
                    var path = "/fixed"
                    switch kind {{
                    #if DEBUG
                    case 0:
                        _ = FileManager.default
                        if true, case .some(let timer) = other {{ timer.invalidate() }}
                        else {{ timer.invalidate() }}
                        path = {value}
                    #elseif RELEASE
                    case 1:
                        path = {value}
                        timer.invalidate()
                    #else
                    case 2:
                        path = {value}
                        timer.invalidate()
                    #endif
                    default: timer.invalidate()
                    }}
                    return read(name: path)
                }}
            ''').lstrip('\n')
            (project / 'Syntax.swift').write_text(source, encoding='utf-8')
            for fmt in ('json', 'sarif'):
                with self.subTest(unsafe=unsafe, format=fmt):
                    result, payload, findings = self.scan(project, fmt, f'{unsafe}-{fmt}')
                    self.assertEqual(result.returncode, 1 if unsafe else 0, (payload, result.stderr))
                    if fmt == 'json':
                        self.assertEqual(payload['status'], 'ok', payload)
                        self.assertEqual(payload['failed_modules'], [], payload)
                        self.assertEqual(payload['totals']['files'], 1, payload)
                    else:
                        self.assertEqual(payload['version'], '2.1.0')
                        for run in payload['runs']:
                            self.assertTrue(all(invocation.get('executionSuccessful', True)
                                                for invocation in run.get('invocations', [])), run)
                    security = [row for row in findings if row[0] == 'swift.taint.request_path_traversal']
                    resources = [row for row in findings if row[0] == 'swift.lifecycle.timer']
                    self.assertEqual(security, [('swift.taint.request_path_traversal', 'Syntax.swift',
                                                *self.location(source, 'String(contentsOfFile:'))] if unsafe else [])
                    self.assertEqual(resources, [('swift.lifecycle.timer', 'Syntax.swift',
                                                 *self.location(source, 'let timer ='))] if unsafe else [])

    def test_layout_limit_remains_incomplete_and_keeps_another_files_finding(self):
        project = self.artifacts / 'limited'
        project.mkdir()
        alternatives = '\n'.join(f'#if FLAG{index}\ncase {index}: break\n#endif' for index in range(6))
        (project / 'Limited.swift').write_text(
            f'func classify(req: Request, value: Int) {{\n switch value {{\n{alternatives}\ndefault: break\n }}\n'
            ' _ = String(contentsOfFile: req.query["file"]!)\n}\n',
            encoding='utf-8',
        )
        source = 'func read(req: Request) {\n    _ = String(contentsOfFile: req.query["file"]!)\n}\n'
        (project / 'Independent.swift').write_text(source, encoding='utf-8')
        for fmt in ('json', 'sarif'):
            with self.subTest(format=fmt):
                result, payload, findings = self.scan(project, fmt, 'limited-' + fmt)
                self.assertEqual(result.returncode, 2, (payload, result.stderr))
                if fmt == 'json':
                    self.assertEqual(payload['status'], 'partial', payload)
                    self.assertTrue(payload['failed_modules'], payload)
                else:
                    invocations = [item for run in payload['runs'] for item in run.get('invocations', [])]
                    self.assertTrue(invocations, payload)
                    self.assertTrue(any(not item['executionSuccessful'] for item in invocations), payload)
                security = [row for row in findings if row[0] == 'swift.taint.request_path_traversal']
                self.assertEqual(security, [('swift.taint.request_path_traversal', 'Independent.swift',
                                            *self.location(source, 'String(contentsOfFile:'))])


if __name__ == '__main__':
    unittest.main()
