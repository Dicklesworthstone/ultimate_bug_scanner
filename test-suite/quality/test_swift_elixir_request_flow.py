"""Independent Swift/Elixir request-flow oracle (mj1j.7 and mj1j.9).

Authored against the original line-based passes before their replacements.
Expected results describe language bindings and actual sink arguments, never
the spelling of a helper name. Real CLI companions run with
UBS_SCOPED_REQUEST_E2E=1; all generated sources and evidence stay in artifacts.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'modules/helpers'))
from ubs_core.analyzers import (
    taint_elixir_redirect, taint_elixir_traversal,
    taint_swift_redirect, taint_swift_traversal,
)
from ubs_core.registry import RunContext

RULES = {
    ('swift', 'redirect'): 'swift.taint.request_open_redirect',
    ('swift', 'path'): 'swift.taint.request_path_traversal',
    ('elixir', 'redirect'): 'elixir.taint.open_redirect',
    ('elixir', 'path'): 'elixir.taint.request_path_traversal',
}
ANALYZERS = {
    ('swift', 'redirect'): taint_swift_redirect,
    ('swift', 'path'): taint_swift_traversal,
    ('elixir', 'redirect'): taint_elixir_redirect,
    ('elixir', 'path'): taint_elixir_traversal,
}
SWIFT_LOCAL = (
    r'target.hasPrefix("/") && !target.hasPrefix("//") && '
    r'!target.contains("\\") && !target.contains("\n") && '
    r'!target.contains("\r") && !target.contains("\t")'
)
ELIXIR_LOCAL = (
    r'String.starts_with?(target, "/") and not String.starts_with?(target, "//") '
    r'and not String.contains?(target, ["\\", "\n", "\r", "\t"])'
)


@dataclass(frozen=True)
class Case:
    lang: str
    kind: str
    name: str
    code: str
    lines: tuple[int, ...]

    @property
    def source(self):
        return textwrap.dedent(self.code).strip('\n') + '\n'

    @property
    def rule(self):
        return RULES[self.lang, self.kind]


CASES = (
    Case('swift', 'redirect', 'direct', '''
        func handle(req: Request) -> Response {
            return req.redirect(to: req.query["next"] ?? "/")
        }''', (2,)),
    Case('swift', 'redirect', 'safe_named_identity', '''
        func safeRedirect(_ value: String) -> String {
            return value
        }
        func handle(req: Request) -> Response {
            return req.redirect(to: safeRedirect(req.query["next"] ?? "/"))
        }''', (5,)),
    Case('swift', 'redirect', 'alpha_renamed_identity', '''
        func identity(_ value: String) -> String {
            return value
        }
        func handle(req: Request) -> Response {
            return req.redirect(to: identity(req.query["next"] ?? "/"))
        }''', (5,)),
    Case('swift', 'redirect', 'literal_kill', '''
        func handle(req: Request) -> Response {
            var target = req.query["next"] ?? "/"
            target = "/home"
            return req.redirect(to: target)
        }''', ()),
    Case('swift', 'redirect', 'post_declaration_source', '''
        func handle(req: Request) -> Response {
            var target = "/home"
            target = req.query["next"] ?? "/"
            return req.redirect(to: target)
        }''', (4,)),
    Case('swift', 'redirect', 'selected_sink_helper', '''
        func dispatch(_ target: String) -> Response {
            return Response.redirect(to: target)
        }
        func handle(req: Request) -> Response {
            return dispatch(req.query["next"] ?? "/")
        }''', (2,)),
    Case('swift', 'redirect', 'constant_helper', '''
        func destination(_ value: String) -> String {
            return "/home"
        }
        func handle(req: Request) -> Response {
            return req.redirect(to: destination(req.query["next"] ?? "/"))
        }''', ()),
    Case('swift', 'redirect', 'argument_labels', '''
        func dispatch(to target: String, ignoring other: String) -> Response {
            return Response.redirect(to: target)
        }
        func handle(req: Request) -> Response {
            return dispatch(to: "/home", ignoring: req.query["next"] ?? "/")
        }''', ()),
    Case('swift', 'redirect', 'full_local_guard', f'''
        func handle(req: Request) -> Response {{
            let target = req.query["next"] ?? "/"
            guard {SWIFT_LOCAL} else {{
                return req.redirect(to: "/home")
            }}
            return req.redirect(to: target)
        }}''', ()),
    Case('swift', 'redirect', 'weak_local_guard', '''
        func handle(req: Request) -> Response {
            let target = req.query["next"] ?? "/"
            guard target.hasPrefix("/") && !target.hasPrefix("//") else {
                return req.redirect(to: "/home")
            }
            return req.redirect(to: target)
        }''', (6,)),
    Case('swift', 'redirect', 'unrelated_guard', f'''
        func handle(req: Request) -> Response {{
            let untrusted = req.query["next"] ?? "/"
            let target = "/home"
            guard {SWIFT_LOCAL} else {{
                return req.redirect(to: "/home")
            }}
            return req.redirect(to: untrusted)
        }}''', (7,)),
    Case('swift', 'redirect', 'proof_invalidated_by_rebinding', f'''
        func handle(req: Request) -> Response {{
            var target = req.query["next"] ?? "/"
            guard {SWIFT_LOCAL} else {{
                return req.redirect(to: "/home")
            }}
            target = req.query["other"] ?? "/"
            return req.redirect(to: target)
        }}''', (7,)),
    Case('swift', 'redirect', 'branch_join', '''
        func handle(req: Request, flag: Bool) -> Response {
            var target = req.query["next"] ?? "/"
            if flag {
                target = "/home"
            }
            return req.redirect(to: target)
        }''', (6,)),
    Case('swift', 'redirect', 'both_branches_kill', '''
        func handle(req: Request, flag: Bool) -> Response {
            var target = req.query["next"] ?? "/"
            if flag {
                target = "/home"
            } else {
                target = "/about"
            }
            return req.redirect(to: target)
        }''', ()),
    Case('swift', 'redirect', 'scope_isolation', '''
        func remember(req: Request) {
            let target = req.query["next"] ?? "/"
        }
        func clean() -> Response {
            let target = "/home"
            return Response.redirect(to: target)
        }''', ()),
    Case('swift', 'redirect', 'source_suppression_retains_flow', '''
        func handle(req: Request) -> Response {
            let target = req.query["next"] ?? "/" // ubs:ignore
            return req.redirect(to: target)
        }''', (3,)),
    Case('swift', 'redirect', 'sink_suppression', '''
        func handle(req: Request) -> Response {
            let target = req.query["next"] ?? "/"
            return req.redirect(to: target) // ubs:ignore
        }''', ()),
    Case('swift', 'redirect', 'lexical_decoy', '''
        func clean() -> Response {
            let text = #"req.redirect(to: req.query["next"])"#
            return Response.redirect(to: "/home")
        }''', ()),
    Case('swift', 'path', 'direct_file', '''
        func handle(req: Request) throws -> String {
            return try String(contentsOfFile: req.query["path"] ?? "")
        }''', (2,)),
    Case('swift', 'path', 'path_literal_kill', '''
        func handle(req: Request) throws -> String {
            var target = req.query["path"] ?? ""
            target = "/srv/files/help.txt"
            return try String(contentsOfFile: target)
        }''', ()),
    Case('swift', 'path', 'path_selected_helper', '''
        func readTarget(_ target: String) throws -> String {
            return try String(contentsOfFile: target)
        }
        func handle(req: Request) throws -> String {
            return try readTarget(req.query["path"] ?? "")
        }''', (2,)),
    Case('swift', 'path', 'checked_standardized_file_url', '''
        func handle(req: Request) throws -> String {
            let root = URL(fileURLWithPath: "/srv/files").standardizedFileURL
            let target = root.appendingPathComponent(req.query["path"] ?? "").standardizedFileURL
            guard target.path.hasPrefix(root.path + "/") else {
                return "blocked"
            }
            return try String(contentsOf: target)
        }''', ()),
    Case('swift', 'path', 'late_guard_cannot_protect_prior_sink', '''
        func handle(req: Request) throws -> String {
            let root = URL(fileURLWithPath: "/srv/files").standardizedFileURL
            let target = root.appendingPathComponent(req.query["path"] ?? "").standardizedFileURL
            let result = try String(contentsOf: target)
            guard target.path.hasPrefix(root.path + "/") else {
                return "blocked"
            }
            return result
        }''', (4,)),
    Case('elixir', 'redirect', 'direct', '''
        defmodule Handler do
          def handle(conn, params) do
            redirect(conn, external: params["next"])
          end
        end''', (3,)),
    Case('elixir', 'redirect', 'safe_named_identity', '''
        defmodule Handler do
          defp safe_redirect(value), do: value
          def handle(conn, params) do
            redirect(conn, external: safe_redirect(params["next"]))
          end
        end''', (4,)),
    Case('elixir', 'redirect', 'alpha_renamed_identity', '''
        defmodule Handler do
          defp identity(value), do: value
          def handle(conn, params) do
            redirect(conn, external: identity(params["next"]))
          end
        end''', (4,)),
    Case('elixir', 'redirect', 'literal_kill', '''
        defmodule Handler do
          def handle(conn, params) do
            target = params["next"]
            target = "/home"
            redirect(conn, external: target)
          end
        end''', ()),
    Case('elixir', 'redirect', 'selected_sink_helper', '''
        defmodule Handler do
          defp dispatch(conn, target) do
            redirect(conn, external: target)
          end
          def handle(conn, params) do
            dispatch(conn, params["next"])
          end
        end''', (3,)),
    Case('elixir', 'redirect', 'constant_helper', '''
        defmodule Handler do
          defp destination(_value), do: "/home"
          def handle(conn, params) do
            redirect(conn, external: destination(params["next"]))
          end
        end''', ()),
    Case('elixir', 'redirect', 'request_value_pipeline', '''
        defmodule Handler do
          defp safe_redirect(value), do: value
          def handle(conn, params) do
            target = params["next"] |> safe_redirect()
            conn |> redirect(external: target)
          end
        end''', (5,)),
    Case('elixir', 'redirect', 'map_fetch_tuple', '''
        defmodule Handler do
          def handle(conn, params) do
            {:ok, target} = Map.fetch(params, "next")
            redirect(conn, external: target)
          end
        end''', (4,)),
    Case('elixir', 'redirect', 'map_fetch_case', '''
        defmodule Handler do
          def handle(conn, params) do
            case Map.fetch(params, "next") do
              {:ok, target} -> redirect(conn, external: target)
              :error -> redirect(conn, external: "/home")
            end
          end
        end''', (4,)),
    Case('elixir', 'redirect', 'selected_function_clause', '''
        defmodule Handler do
          defp pick(:safe, _value), do: "/home"
          defp pick(:raw, value), do: value
          def handle(conn, params) do
            redirect(conn, external: pick(:raw, params["next"]))
          end
        end''', (5,)),
    Case('elixir', 'redirect', 'safe_function_clause', '''
        defmodule Handler do
          defp pick(:safe, _value), do: "/home"
          defp pick(:raw, value), do: value
          def handle(conn, params) do
            redirect(conn, external: pick(:safe, params["next"]))
          end
        end''', ()),
    Case('elixir', 'redirect', 'branch_assignment_does_not_escape', '''
        defmodule Handler do
          def handle(conn, params) do
            target = "/home"
            if params["flag"] do
              target = params["next"]
            end
            redirect(conn, external: target)
          end
        end''', ()),
    Case('elixir', 'redirect', 'branch_result_join', '''
        defmodule Handler do
          def handle(conn, params) do
            target = if params["flag"] do
              params["next"]
            else
              "/home"
            end
            redirect(conn, external: target)
          end
        end''', (8,)),
    Case('elixir', 'redirect', 'full_local_guard', f'''
        defmodule Handler do
          def handle(conn, params) do
            target = params["next"]
            if {ELIXIR_LOCAL} do
              redirect(conn, external: target)
            else
              redirect(conn, external: "/home")
            end
          end
        end''', ()),
    Case('elixir', 'redirect', 'weak_local_guard', '''
        defmodule Handler do
          def handle(conn, params) do
            target = params["next"]
            if String.starts_with?(target, "/") and not String.starts_with?(target, "//") do
              redirect(conn, external: target)
            else
              redirect(conn, external: "/home")
            end
          end
        end''', (5,)),
    Case('elixir', 'redirect', 'source_suppression_retains_flow', '''
        defmodule Handler do
          def handle(conn, params) do
            target = params["next"] # ubs:ignore
            redirect(conn, external: target)
          end
        end''', (4,)),
    Case('elixir', 'redirect', 'sink_suppression', '''
        defmodule Handler do
          def handle(conn, params) do
            target = params["next"]
            redirect(conn, external: target) # ubs:ignore
          end
        end''', ()),
    Case('elixir', 'redirect', 'lexical_decoy', '''
        defmodule Handler do
          def handle(conn, _params) do
            text = ~S(redirect(conn, external: params["next"]))
            redirect(conn, external: "/home")
          end
        end''', ()),
    Case('elixir', 'path', 'direct_file', '''
        defmodule Handler do
          def handle(_conn, params) do
            File.read!(params["path"])
          end
        end''', (3,)),
    Case('elixir', 'path', 'path_literal_kill', '''
        defmodule Handler do
          def handle(_conn, params) do
            target = params["path"]
            target = "/srv/files/help.txt"
            File.read!(target)
          end
        end''', ()),
    Case('elixir', 'path', 'path_selected_helper', '''
        defmodule Handler do
          defp read_target(target), do: File.read!(target)
          def handle(_conn, params) do
            read_target(params["path"])
          end
        end''', (2,)),
    Case('elixir', 'path', 'checked_expanded_path', '''
        defmodule Handler do
          def handle(_conn, params) do
            root = Path.expand("/srv/files")
            target = Path.expand(params["path"], root)
            if String.starts_with?(target, root <> "/") do
              File.read!(target)
            else
              "blocked"
            end
          end
        end''', ()),
    Case('elixir', 'path', 'late_guard_cannot_protect_prior_sink', '''
        defmodule Handler do
          def handle(_conn, params) do
            root = Path.expand("/srv/files")
            target = Path.expand(params["path"], root)
            result = File.read!(target)
            if String.starts_with?(target, root <> "/") do
              result
            else
              "blocked"
            end
          end
        end''', (5,)),
)
BY_NAME = {(case.lang, case.name): case for case in CASES}


class LoggedCase(unittest.TestCase):
    def setUp(self):
        self.artifact = ROOT / 'test-suite/artifacts/scoped-request-flow' / (
            self.id().split('.')[-1] + '-' + uuid.uuid4().hex)
        self.artifact.mkdir(parents=True)

    def source_file(self, case):
        directory = self.artifact / (case.lang + '-' + case.name)
        directory.mkdir(exist_ok=True)
        target = directory / ('selected source.' + ('swift' if case.lang == 'swift' else 'ex'))
        if not target.exists() or target.read_text(encoding='utf-8') != case.source:
            target.write_text(case.source, encoding='utf-8')
        return directory, target

    def observe(self, case):
        directory, target = self.source_file(case)
        started = time.monotonic()
        try:
            findings = list(ANALYZERS[case.lang, case.kind].run(
                RunContext(lang=case.lang, files=[target])))
        except Exception as exc:
            (directory / 'error.txt').write_text(repr(exc), encoding='utf-8')
            raise
        (directory / 'findings.json').write_text(json.dumps(findings, indent=2), encoding='utf-8')
        (directory / 'identity.json').write_text(json.dumps({
            'python': sys.version, 'executable': sys.executable,
            'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
            'elapsed': time.monotonic() - started,
        }, indent=2), encoding='utf-8')
        return findings


class ScopedRequestSemanticTests(LoggedCase):
    def check_case(self, case):
        findings = self.observe(case)
        self.assertEqual(sorted((row['rule'], row['line']) for row in findings),
                         [(case.rule, line) for line in case.lines], findings)
        for row in findings:
            self.assertEqual(row['severity'], 'critical', row)

    def test_alpha_renaming_preserves_bindings_and_findings(self):
        for lang, old_name in (('swift', 'safeRedirect'), ('elixir', 'safe_redirect')):
            first = BY_NAME[lang, 'safe_named_identity']
            second = BY_NAME[lang, 'alpha_renamed_identity']
            self.assertEqual(first.source.replace(old_name, 'identity'), second.source)
            with self.subTest(lang=lang):
                self.check_case(first)
                self.check_case(second)

    def test_malformed_selected_source_is_explicit(self):
        cases = (
            Case('swift', 'redirect', 'malformed',
                 'func handle(req: Request) -> Response {\nreturn req.redirect(to: req.query["next"] ?? "/")', ()),
            Case('elixir', 'redirect', 'malformed',
                 'defmodule Handler do\ndef handle(conn, params) do\nredirect(conn, external: params["next"])', ()),
        )
        for case in cases:
            with self.subTest(lang=case.lang):
                with self.assertRaisesRegex(ValueError, 'incomplete|unclosed|unterminated|parse|syntax'):
                    self.observe(case)

    def test_selected_helper_trace_ends_at_the_actual_sink(self):
        for lang in ('swift', 'elixir'):
            with self.subTest(lang=lang):
                case = BY_NAME[lang, 'selected_sink_helper']
                findings = self.observe(case)
                self.assertEqual(len(findings), 1, findings)
                trace = findings[0].get('extras', {}).get('taint_path', [])
                self.assertTrue(any(step.get('kind') == 'source' for step in trace), findings)
                self.assertEqual((trace[-1].get('kind'), trace[-1].get('line')),
                                 ('sink', case.lines[0]), findings)


def semantic_test(case):
    def test(self):
        self.check_case(case)
    return test


for _case in CASES:
    setattr(ScopedRequestSemanticTests, 'test_' + _case.lang + '_' + _case.name,
            semantic_test(_case))


@unittest.skipUnless(os.environ.get('UBS_SCOPED_REQUEST_E2E') == '1',
                     'set UBS_SCOPED_REQUEST_E2E=1 for actual CLI scans')
class ScopedRequestPublicTests(LoggedCase):
    def test_native_request_and_exit_recovery_through_json_and_sarif(self):
        cases = (
            Case('swift', 'path', 'vision_native_request', '''
                #if canImport(Vision)
                import Vision
                func extract() {
                    let request = VNGenerateImageFeaturePrintRequest()
                    let work = { consume(request) }
                    _ = Data(contentsOf: bundledURL)
                }
                #endif
            ''', ()),
            Case('swift', 'redirect', 'vision_real_web_request', '''
                import Vision
                func handle(req: Request) {
                    _ = req.redirect(to: req.query["next"])
                }
            ''', (3,)),
            Case('swift', 'redirect', 'process_exit_guard', f'''
                func handle(req: Request) {{
                    let target = req.query["next"]
                    guard {SWIFT_LOCAL} else {{ exit(1) }}
                    _ = req.redirect(to: target)
                }}
            ''', ()),
        )
        for case in cases:
            for fmt in ('json', 'sarif'):
                with self.subTest(case=case.name, format=fmt):
                    result, payload, target = self.scan(case, fmt, ('--no-cache',))
                    self.assert_result(case, fmt, result, payload, target)

    def scan(self, case, fmt, extra=(), attempt='scan'):
        directory, target = self.source_file(case)
        evidence = directory / (fmt + '-' + attempt)
        evidence.mkdir(exist_ok=True)
        command = [str(ROOT / 'ubs'), '--only=' + case.lang, '--ci',
                   '--format=' + fmt, *extra, str(target)]
        env = {**os.environ, 'UBS_NO_AUTO_UPDATE': '1', 'UBS_ENABLE_AUTO_UPDATE': '0',
               'NO_COLOR': '1', 'CI': '1', 'PYTHONDONTWRITEBYTECODE': '1',
               'UBS_CACHE_DIR': str(directory / 'cache')}
        started = time.monotonic()
        result = subprocess.run(command, cwd=directory, env=env, text=True,
                                capture_output=True, timeout=180)
        (evidence / 'stdout.log').write_text(result.stdout, encoding='utf-8')
        (evidence / 'stderr.log').write_text(result.stderr, encoding='utf-8')
        (evidence / 'identity.json').write_text(json.dumps({
            'command': command, 'cwd': str(directory), 'exit': result.returncode,
            'elapsed': time.monotonic() - started, 'python': sys.version,
            'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
            'path': env['PATH'],
        }, indent=2), encoding='utf-8')
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            self.fail((command, result.returncode, result.stdout, result.stderr))
        return result, payload, target

    def assert_result(self, case, fmt, result, payload, target):
        self.assertEqual(result.returncode, int(bool(case.lines)),
                         (result.stdout, result.stderr))
        if fmt == 'json':
            self.assertEqual(payload['status'], 'ok', payload)
            self.assertEqual(payload['failed_modules'], [], payload)
            self.assertEqual(payload['totals']['files'], 1, payload)
            self.assertEqual(payload['totals']['critical'], len(case.lines), payload)
            records = [row for row in (payload.get('findings') or [])
                       if row['rule_id'] in RULES.values()]
            observed = [(row['rule_id'], row['line']) for row in records]
            paths = [row['file'] for row in records]
        else:
            records = [row for run in payload['runs'] for row in run.get('results', [])
                       if row['ruleId'] in RULES.values()]
            observed = [(row['ruleId'], row['locations'][0]['physicalLocation']['region']['startLine'])
                        for row in records]
            paths = [row['locations'][0]['physicalLocation']['artifactLocation']['uri'] for row in records]
        self.assertEqual(sorted(observed), [(case.rule, line) for line in case.lines], payload)
        from urllib.parse import unquote
        for path in paths:
            self.assertEqual(Path(unquote(path)).name, target.name, payload)

    def test_original_oracle_through_json_and_sarif(self):
        names = ('direct', 'safe_named_identity', 'alpha_renamed_identity',
                 'literal_kill', 'selected_sink_helper', 'constant_helper',
                 'full_local_guard', 'weak_local_guard', 'source_suppression_retains_flow',
                 'direct_file', 'checked_standardized_file_url', 'checked_expanded_path',
                 'late_guard_cannot_protect_prior_sink')
        for case in CASES:
            if case.name not in names:
                continue
            directory, target = self.source_file(case)
            sibling = directory / ('unselected.' + target.suffix.lstrip('.'))
            sibling.write_text(BY_NAME[case.lang, 'direct'].source, encoding='utf-8')
            for fmt in ('json', 'sarif'):
                with self.subTest(lang=case.lang, case=case.name, format=fmt):
                    result, payload, target = self.scan(case, fmt, ('--no-cache',))
                    self.assert_result(case, fmt, result, payload, target)
                    print('SCOPED_REQUEST_PUBLIC', case.lang, case.name, fmt, 'PASS', flush=True)

    def test_warm_cache_replays_and_helper_edits_invalidate(self):
        for lang in ('swift', 'elixir'):
            original = BY_NAME[lang, 'safe_named_identity']
            if lang == 'swift':
                safe_code = '''
                    func safeRedirect(_ value: String) -> String {
                        return "/home"
                    }
                    func handle(req: Request) -> Response {
                        return req.redirect(to: safeRedirect(req.query["next"] ?? "/"))
                    }'''
            else:
                safe_code = '''
                    defmodule Handler do
                      defp safe_redirect(_value), do: "/home"
                      def handle(conn, params) do
                        redirect(conn, external: safe_redirect(params["next"]))
                      end
                    end'''
            safe = Case(lang, 'redirect', original.name, safe_code, ())
            for attempt, case in enumerate((original, original, safe, safe)):
                with self.subTest(lang=lang, attempt=attempt):
                    result, payload, target = self.scan(
                        case, 'json', attempt='cache-' + str(attempt))
                    self.assert_result(case, 'json', result, payload, target)
                    profile = payload['scanners'][0]['extras']['profile']
                    self.assertEqual(profile['cache_hits'], int(attempt in (1, 3)), payload)

    def test_malformed_scans_remain_partial_and_are_not_cached(self):
        sources = {
            'swift': 'func handle(req: Request) -> Response {\nreturn req.redirect(to: req.query["next"] ?? "/")',
            'elixir': 'defmodule Handler do\ndef handle(conn, params) do\nredirect(conn, external: params["next"])',
        }
        for lang, source in sources.items():
            case = Case(lang, 'redirect', 'malformed-public', source, ())
            for attempt in range(2):
                with self.subTest(lang=lang, attempt=attempt):
                    result, payload, _target = self.scan(
                        case, 'json', attempt='malformed-' + str(attempt))
                    self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                    self.assertEqual(payload['status'], 'partial', payload)
                    self.assertTrue(any(row.get('language') == lang and
                                        row.get('module_error') == 'ANALYZER_ERROR'
                                        for row in payload['failed_modules']), payload)
                    profile = payload['scanners'][0]['extras']['profile']
                    self.assertEqual(profile['cache_hits'], 0, payload)

    def test_security_category_selection_does_not_change_later_answers(self):
        for lang, category in (('swift', 6), ('elixir', 4)):
            original = BY_NAME[lang, 'direct']
            suppressed = Case(lang, original.kind, original.name, original.code, ())
            for attempt, (case, extra) in enumerate((
                    (original, ()),
                    (suppressed, ('--skip=' + str(category),)),
                    (original, ()))):
                with self.subTest(lang=lang, attempt=attempt):
                    result, payload, target = self.scan(
                        case, 'json', extra, attempt='policy-' + str(attempt))
                    self.assert_result(case, 'json', result, payload, target)


class SwiftLifecycleBindings(LoggedCase):
    """Independent acquisition/cleanup identity and Foundation API oracles.

    Apple Timer documentation distinguishes repeating timers from one-shot
    timers and TimerPublisher values. FileHandle owns URL-created descriptors
    and closes them on deallocation. Neither API fact depends on the spelling
    of a local variable or on an unrelated cleanup call elsewhere in a file.
    """

    @staticmethod
    def collection_cases():
        # Swift Array has value semantics. A for-in loop captures its sequence
        # and forEach calls its body for every element, even after body returns.
        # https://docs.swift.org/swift-book/documentation/the-swift-programming-language/collectiontypes/
        # https://developer.apple.com/documentation/swift/sequence/foreach(_:)
        header = ('import Foundation\nfunc run(flag: Bool, session: URLSession, url: URL) {\n'
                  ' let first = session.dataTask(with: url)\n let second = session.dataTask(with: url)\n')
        for name, body, lines in (
            ('array_for_all', 'let tasks = [first, second]\nfor task in tasks { task.resume() }', ()),
            ('array_for_alias', 'let tasks = [first, second]\nlet saved = tasks\nfor task in saved { task.cancel() }', ()),
            ('array_for_literal', 'for task in [first, second] { task.resume() }', ()),
            ('array_for_defer', 'for task in [first, second] { defer { task.resume() } }', ()),
            ('array_for_break', 'for task in [first, second] { task.resume(); break }', (4,)),
            ('array_for_early_return', 'for task in [first, second] { task.resume(); return }', (4,)),
            ('array_for_skipped_cleanup', 'for task in [first, second] { if flag { continue }; task.resume() }', (3, 4)),
            ('array_for_cleanup_then_continue', 'for task in [first, second] { task.resume(); continue }', ()),
            ('array_for_shadow', 'for first in [second] { first.resume() }', (3,)),
            ('array_index_second', 'let tasks = [first, second]\ntasks[1].resume()', (3,)),
            ('array_index_alias', 'let tasks = [first, second]\nlet saved = tasks[0]\nsaved.resume()\ntasks[1].cancel()', ()),
            ('array_index_unknown', 'let tasks = [first, second]\ntasks[index].resume()', (3, 4)),
            ('array_copy_survives_clear', 'var tasks = [first, second]\nlet saved = tasks\ntasks.removeAll()\nfor task in saved { task.resume() }', ()),
            ('array_clear_loses_ownership', 'var tasks = [first, second]\ntasks.removeAll()\nfor task in tasks { task.resume() }', (3, 4)),
            ('array_iteration_captures_copy', 'var tasks = [first, second]\nfor task in tasks { tasks.removeAll(); task.resume() }', ()),
            ('array_append', 'var tasks = [first]\ntasks.append(second)\nfor task in tasks { task.resume() }', ()),
            ('array_append_assignment', 'var tasks = [first]\ntasks += [second]\nfor task in tasks { task.resume() }', ()),
            ('array_append_after_copy', 'var tasks = [first]\nlet saved = tasks\ntasks.append(second)\nfor task in saved { task.resume() }', (4,)),
            ('array_replace_index', 'var tasks = [first, second]\ntasks[0] = second\nfor task in tasks { task.resume() }', (3,)),
            ('array_alias_retains_old_index', 'var tasks = [first, second]\nlet saved = tasks\ntasks[0] = second\nfor task in saved { task.resume() }', ()),
            ('array_foreach', 'let tasks = [first, second]\ntasks.forEach { task in task.resume() }', ()),
            ('array_foreach_argument', 'let tasks = [first, second]\ntasks.forEach({ task in task.resume() })', ()),
            ('array_foreach_implicit', '[first, second].forEach { $0.resume() }', ()),
            ('array_foreach_return', '[first, second].forEach { task in task.resume(); return }', ()),
            ('array_foreach_skipped_cleanup', '[first, second].forEach { task in if flag { return }; task.resume() }', (3, 4)),
            ('array_foreach_callback', 'let stop = { (task: URLSessionDataTask) in task.cancel() }\n[first, second].forEach(stop)', ()),
            ('array_foreach_throws', 'try [first, second].forEach { task in task.resume(); throw failure }', (4,)),
            ('array_foreach_catch_cleanup', 'do { try [first, second].forEach { task in task.resume(); throw failure } }\ncatch { second.resume() }', ()),
            ('array_foreach_catch_wrong_member', 'do { try [first, second].forEach { task in task.resume(); throw failure } }\ncatch { first.resume() }', (4,)),
            ('array_foreach_throw_skips_later_acquisition', 'try [first, second].forEach { task in task.resume(); throw failure }\nlet unreachable = session.dataTask(with: url)', (4,)),
            ('array_foreach_maybe_throws', 'do { try [first, second].forEach { task in if flag { throw failure }; task.resume() } }\ncatch { first.resume(); second.resume() }', ()),
            ('array_typed', 'let tasks: [URLSessionDataTask] = [first, second]\nfor task in tasks { task.resume() }', ()),
            ('array_typed_generic', 'let tasks: Array<URLSessionDataTask> = [first, second]\nfor task in tasks { task.resume() }', ()),
            ('array_duplicate_aliases', 'for task in [first, first, second] { task.resume() }', ()),
            ('array_escaping_clear', 'var tasks = [first, second]\nlet clear = { tasks.removeAll() }\nschedule(clear)\nfor task in tasks { task.resume() }', (3, 4)),
            ('array_value_capture_survives_clear', 'var tasks = [first, second]\nlet stop = { [tasks] in tasks.forEach { $0.cancel() } }\ntasks.removeAll()\nstop()', ()),
            ('array_unrelated_number_array', 'let values = [1, 2]\nvalues.map(transform)\nfirst.resume()\nsecond.resume()', ()),
            ('array_element_evaluation_order', 'var selected = first\nlet replace = { selected = second; return first }\nlet tasks = [selected, replace()]\nfor task in tasks { task.resume() }', (4,)),
            ('array_element_evaluation_order_clean', 'var selected = first\nlet replace = { selected = second; return second }\nlet tasks = [selected, replace()]\nfor task in tasks { task.resume() }', ()),
            ('array_element_observes_earlier_mutation', 'var selected = first\nlet replace = { selected = second; return first }\nlet tasks = [replace(), selected]\nfor task in tasks { task.resume() }', ()),
            ('array_foreach_receiver_before_captures', 'first.resume()\nvar tasks: [URLSessionDataTask] = []\nlet mutate = { tasks = [second]; return 0 }\ntasks.forEach { [ignored = mutate()] task in task.resume() }', (4,)),
            ('array_foreach_argument_receiver_before_captures', 'first.resume()\nvar tasks: [URLSessionDataTask] = []\nlet mutate = { tasks = [second]; return 0 }\ntasks.forEach({ [ignored = mutate()] task in task.resume() })', (4,)),
            ('array_foreach_original_members_before_captures', 'var tasks = [first]\nlet mutate = { tasks = [second]; return 0 }\ntasks.forEach { [ignored = mutate()] task in task.resume() }', (4,)),
        ):
            yield name, header + body + '\n}\n', [('swift.lifecycle.urlsession_task', line) for line in lines]

    def test_collection_boundaries_preserve_unresolved_ownership(self):
        from ubs_core.analyzers import lifecycle_swift
        header = ('import Foundation\nfunc run(session: URLSession, url: URL) {\n'
                  ' let first = session.dataTask(with: url)\n let second = session.dataTask(with: url)\n')
        for name, body, ending in (
            ('inout_mutation', 'var tasks = [first, second]\nmutate(&tasks)\nfor task in tasks { task.resume() }', ''),
            ('inout_callback', 'var tasks = [first, second]\nlet clear = { (items: inout [URLSessionDataTask]) in items.removeAll() }\nclear(&tasks)\nfor task in tasks { task.resume() }', ''),
            ('unknown_mutation', 'var tasks = [first, second]\ntasks.shuffle()\nfor task in tasks { task.resume() }', ''),
            ('compound_index_mutation', 'var tasks = [first, second]\ntasks[0] += second\nfor task in tasks { task.resume() }', ''),
            ('contextual_type', 'let tasks: TaskBag = [first, second]\nfor task in tasks { task.resume() }', ''),
            ('custom_foreach', 'let tasks = [first, second]\ntasks.forEach { $0.resume() }',
             '\nextension Array { func forEach(_ body: (Element) -> Void) { } }'),
            ('custom_iterator', 'let tasks = [first, second]\nfor task in tasks { task.resume() }',
             '\nextension Array { func makeIterator() -> EmptyIterator<Element> { EmptyIterator() } }'),
            ('custom_mutable_collection', 'let tasks = [first, second]\ntasks.forEach { $0.resume() }',
             '\nextension MutableCollection { func forEach(_ body: (Element) -> Void) { } }'),
            ('custom_range_replaceable_collection', 'let tasks = [first, second]\ntasks.forEach { $0.resume() }',
             '\nextension RangeReplaceableCollection { func forEach(_ body: (Element) -> Void) { } }'),
            ('custom_random_access_collection', 'let tasks = [first, second]\ntasks.forEach { $0.resume() }',
             '\nextension RandomAccessCollection { func forEach(_ body: (Element) -> Void) { } }'),
            ('custom_bidirectional_collection', 'let tasks = [first, second]\ntasks.forEach { $0.resume() }',
             '\nextension BidirectionalCollection { func forEach(_ body: (Element) -> Void) { } }'),
            ('collection_bound', 'let tasks = [' + ', '.join(['first', 'second'] * 33) + ']\nfor task in tasks { task.resume() }', ''),
        ):
            with self.subTest(case=name):
                source = header + body + '\n}\n' + ending
                target = self.artifact / (name + '.swift')
                target.write_text(source, encoding='utf-8')
                findings = list(lifecycle_swift.run(RunContext(lang='swift', files=[target])))
                self.assertEqual(sorted((row['rule'], row['line']) for row in findings),
                                 [('swift.lifecycle.analysis-limited', 5),
                                  ('swift.lifecycle.urlsession_task', 3),
                                  ('swift.lifecycle.urlsession_task', 4)], (source, findings))

    def test_source_defined_array_addition_assignment_cannot_prove_cleanup(self):
        from ubs_core.analyzers import lifecycle_swift
        source = ('func +=(lhs: inout [URLSessionDataTask], rhs: [URLSessionDataTask]) {}\n'
                  'func run(session: URLSession, url: URL) {\n'
                  ' let first = session.dataTask(with: url)\n'
                  ' let second = session.dataTask(with: url)\n'
                  ' var tasks = [first]\n tasks += [second]\n'
                  ' for task in tasks { task.resume() }\n}')
        target = self.artifact / 'overloaded-array-addition.swift'
        target.write_text(source, encoding='utf-8')
        findings = list(lifecycle_swift.run(RunContext(lang='swift', files=[target])))
        self.assertEqual(sorted((row['rule'], row['line']) for row in findings),
                         [('swift.lifecycle.analysis-limited', 6),
                          ('swift.lifecycle.urlsession_task', 3),
                          ('swift.lifecycle.urlsession_task', 4)], findings)

    def test_inline_collection_acquisitions_keep_their_own_identity(self):
        from ubs_core.analyzers import lifecycle_swift
        for name, body, lines in (
            ('literal_clean', 'let tasks = [\n session.dataTask(with: url),\n session.dataTask(with: url)\n]\nfor task in tasks { task.resume() }', ()),
            ('literal_partial', 'let tasks = [\n session.dataTask(with: url),\n session.dataTask(with: url)\n]\ntasks[1].resume()', (3,)),
            ('inline_for', 'for task in [session.dataTask(with: url)] { task.resume() }', ()),
            ('inline_for_abandoned', 'for task in [session.dataTask(with: url)] { break }', (2,)),
            ('inline_append_clean', 'var tasks: [URLSessionDataTask] = []\ntasks.append(session.dataTask(with: url))\nfor task in tasks { task.resume() }', ()),
            ('inline_append_abandoned', 'var tasks: [URLSessionDataTask] = []\ntasks.append(session.dataTask(with: url))\ntasks.removeAll()', (3,)),
            ('inline_replace_abandoned', 'var tasks = [session.dataTask(with: url)]\ntasks[0] = session.dataTask(with: url)\nfor task in tasks { task.resume() }', (2,)),
            ('indexed_factory_receiver_abandoned', 'let task = [session][0].dataTask(with: url)', (2,)),
            ('indexed_factory_receiver_clean', 'let task = [session][0].dataTask(with: url)\ntask.resume()', ()),
            ('inline_indexed_cleanup', '[session.dataTask(with: url)][0].resume()', ()),
            ('inline_foreach_cleanup', '[session.dataTask(with: url)].forEach { $0.resume() }', ()),
        ):
            with self.subTest(case=name):
                source = 'func run(session: URLSession, url: URL) {\n' + body + '\n}'
                target = self.artifact / (name + '.swift')
                target.write_text(source, encoding='utf-8')
                findings = list(lifecycle_swift.run(RunContext(lang='swift', files=[target])))
                self.assertEqual(sorted((row['rule'], row['line']) for row in findings),
                                 [('swift.lifecycle.urlsession_task', line) for line in lines], (source, findings))

    def test_finite_resource_collections_preserve_member_ownership(self):
        from ubs_core.analyzers import lifecycle_swift
        for name, source, expected in self.collection_cases():
            with self.subTest(case=name):
                target = self.artifact / (name + '.swift')
                target.write_text(source, encoding='utf-8')
                findings = list(lifecycle_swift.run(RunContext(lang='swift', files=[target])))
                self.assertEqual(sorted((row['rule'], row['line']) for row in findings), expected,
                                 (source, findings))

    def test_publish_without_subscription_has_no_resource_obligation(self):
        from ubs_core.analyzers.lifecycle_swift import scan_text
        source = ('func update() { switch value {\n'
                  'case let .publicKey(id): control.publish(panes: id)\n'
                  'default: break\n} }')
        self.assertEqual(scan_text(self.artifact / 'publish.swift', source, self.artifact), [])
        for cleanup, count in (('', 1), ('subscription.cancel()', 0)):
            subscribed = ('func start() {\n'
                          'let subscription = Timer.publish(every: 1, on: .main, in: .common)'
                          '.autoconnect().sink(receiveValue: consume)\n'
                          + cleanup + '\n}')
            with self.subTest(cleanup=cleanup):
                findings = scan_text(self.artifact / 'subscribed.swift', subscribed, self.artifact)
                self.assertEqual(len(findings), count, findings)
                self.assertTrue(all(item[0] == 'combine_sink' for item in findings), findings)

    def test_switch_cleanup_paths_keep_resource_identity(self):
        from ubs_core.analyzers.lifecycle_swift import scan_text
        cases = (
            ('all_arms', 'case .cold: timer.invalidate()\n@unknown default: timer.invalidate()', 0),
            ('missing_cleanup', 'case .cold: timer.invalidate()\ndefault: break', 1),
            ('not_proven_exhaustive', 'case .cold: timer.invalidate()', 1),
            ('local_defer', 'case .cold: defer { timer.invalidate() }; break\ndefault: timer.invalidate()', 0),
            ('early_return', 'case .cold: return\ndefault: timer.invalidate()', 1),
            ('nested', 'case .cold: switch other { case .one: timer.invalidate()\ndefault: timer.invalidate() }\ndefault: timer.invalidate()', 0),
        )
        for name, arms, expected in cases:
            source = ('func run() {\n'
                      'let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }\n'
                      'switch state {\n' + arms + '\n}\n}')
            with self.subTest(case=name):
                path = self.artifact / (name + '.swift')
                path.write_text(source)
                findings = scan_text(path, source, self.artifact)
                self.assertEqual(len(findings), expected, findings)
                self.assertTrue(all(item[0] == 'timer' for item in findings), findings)

    def test_switch_bindings_and_local_limits_preserve_resource_obligations(self):
        from ubs_core.analyzers.lifecycle_swift import scan_text
        for arm in ('case let .some(timer): timer.invalidate()',
                    'case .cold where test(): timer.invalidate()',
                    'case .cold: break outer\ndefault: timer.invalidate()',
                    'case .cold: fallthrough\ndefault: timer.invalidate()'):
            source = ('func run() {\n'
                      'let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }\n'
                      'switch state {\n' + arm + '\n}\n}')
            with self.subTest(arm=arm):
                findings = scan_text(self.artifact / 'unsupported-switch.swift', source, self.artifact)
                self.assertEqual(sum(item[0] == 'timer' for item in findings), 1, findings)
                if 'case let' not in arm:
                    self.assertTrue(any(item[0] == 'analysis-limited' for item in findings), findings)

    def test_equivalent_switch_paths_compact_without_losing_leaks(self):
        from ubs_core.analyzers.lifecycle_swift import scan_text
        switches = '\n'.join('switch state { case .cold: break\ndefault: break }' for _ in range(12))
        for cleanup, count in (('timer.invalidate()', 0), ('', 1)):
            source = ('func run() {\n'
                      'let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }\n'
                      + switches + '\n' + cleanup + '\n}')
            with self.subTest(cleanup=cleanup):
                self.assertEqual(len(scan_text(self.artifact / 'many-switches.swift', source, self.artifact)), count)

    def test_taint_repeat_support_does_not_authorize_lifecycle_cleanup(self):
        from ubs_core.analyzers.lifecycle_swift import scan_text
        cases = (
            ('body_cleanup', '', 'repeat { timer.invalidate() } while false', 1),
            ('conditional_cleanup', '',
             'repeat { if again { continue }; timer.invalidate() } while again', 1),
            ('prior_cleanup', 'timer.invalidate()\n', 'repeat { consume(state) } while false', 0),
        )
        for name, before, repeated, leaks in cases:
            source = ('func run() {\n'
                      'let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }\n'
                      + before + repeated + '\n}')
            with self.subTest(case=name):
                path = self.artifact / ('repeat-boundary-' + name + '.swift')
                path.write_text(source)
                findings = scan_text(path, source, self.artifact)
                self.assertEqual(sum(item[0] == 'timer' for item in findings), leaks, findings)
                self.assertTrue(any(item[0] == 'analysis-limited' and 'repeat control flow' in item[1]
                                    for item in findings), findings)

    def test_whole_file_platform_guard_analyzes_enabled_body_at_original_lines(self):
        from ubs_core.analyzers.lifecycle_swift import scan_text
        for cleanup, count in (('timer.invalidate()', 0), ('', 1)):
            source = ('#if canImport(UIKit) && canImport(MetalKit)\nfunc run() {\n'
                      'let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }\n'
                      + cleanup + '\n}\n#endif\n')
            with self.subTest(cleanup=cleanup):
                findings = scan_text(self.artifact / 'platform.swift', source, self.artifact)
                self.assertEqual(len(findings), count)
                if findings:
                    self.assertEqual(findings[0][3], 3)

    def test_iteration_recovery_does_not_swallow_budget_or_internal_failures(self):
        from unittest.mock import patch
        from ubs_core.analyzers import lifecycle_swift
        from ubs_core.taint_flow import AnalysisLimit
        source = ('func start() {\n'
                  'let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }\n'
                  'for item in items { consume(item) }\n'
                  'timer.invalidate()\n}\n')
        for failure in (AnalysisLimit('iteration budget exhausted'), ValueError('unexpected parser failure')):
            with self.subTest(failure=type(failure).__name__):
                with patch.object(lifecycle_swift.SwiftParser, 'iteration_names', side_effect=failure):
                    with self.assertRaises(type(failure)) as raised:
                        lifecycle_swift.scan_text(self.artifact / 'iteration.swift', source, self.artifact)
                    self.assertEqual(str(raised.exception), str(failure))

    def test_mutable_callback_uncertainty_still_visits_known_bodies(self):
        from ubs_core.analyzers.lifecycle_swift import scan_text
        for invoke in ('install()', 'schedule(install)'):
            source = ('import Foundation\nfunc start() {\n'
                      'var install = { let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } }\n'
                      'Task { ' + invoke + ' }\n}\n')
            with self.subTest(invoke=invoke):
                findings = scan_text(self.artifact / 'mutable-callback.swift', source, self.artifact)
                self.assertEqual(sorted((finding[0], finding[3]) for finding in findings),
                                 [('analysis-limited', 4), ('timer', 3)], findings)
                self.assertTrue(any('mutable callback target is uncertain' in finding[1] for finding in findings))

    def test_text_renderer_preserves_resource_findings_and_limitations(self):
        from types import SimpleNamespace
        from ubs_core.analyzers import lifecycle_swift
        from ubs_core.swift_scan import _Renderer

        args = SimpleNamespace(project='lifecycle fixtures', project_dir=str(self.artifact),
                               detail_limit=3, max_detailed=250, ast_available=False)
        good = 'All tracked resource acquisitions show matching cleanup or usage'

        def render(records):
            renderer = _Renderer(args, records)
            renderer.render(set(range(1, 24)) - {16})
            return renderer.text()

        self.assertIn(good, render([]))
        records = []
        for relative in ('buggy/d_acquire_in_closure.swift', 'clean/d_closure_capture_release.swift',
                         'clean/d_nested_closure_release.swift'):
            path = ROOT / 'test-suite/swift' / relative
            findings = list(lifecycle_swift.run(RunContext(lang='swift', files=[path])))
            self.assertEqual(len(findings), 1, findings)
            output = render(findings)
            for finding in findings:
                self.assertIn(finding['message'], output)
                self.assertIn(f"{path}:{finding['line']}:{finding['col']} [rule:{finding['rule']}]", output)
            self.assertIn('⚠ Warning (1 found)', output)
            self.assertNotIn(good, output)
            records.extend(findings)

        legacy = {'rule': 'swift.lifecycle', 'severity': 'critical', 'count': 1,
                  'message': 'Legacy resource obligation remains live', 'path': 'Legacy.swift', 'line': 2, 'col': 4}
        limited = {'rule': 'swift.lifecycle.analysis-limited', 'severity': 'warning', 'count': 1,
                   'message': 'Resource transfer has unknown ownership', 'path': 'Limited.swift', 'line': 7, 'col': 9}
        output = render([*records, legacy, limited])
        self.assertIn('🔥 CRITICAL (1 found)', output)
        self.assertIn(legacy['message'], output)
        self.assertIn('Legacy.swift:2:4 [rule:swift.lifecycle]', output)
        self.assertEqual(output.count(limited['message']), 1, output)
        self.assertIn('Limited.swift:7:9 [rule:swift.lifecycle.analysis-limited]', output)
        self.assertNotIn(good, output)
        limited_only = render([limited])
        self.assertIn(limited['message'], limited_only)
        self.assertNotIn(good, limited_only)

    @staticmethod
    def cases():
        cases = (
            ('selector_observer_with_unrelated_catch', '''
                import Foundation
                final class Listener: NSObject {
                  override init() {
                    super.init()
                    NotificationCenter.default.addObserver(self, selector: #selector(refresh), name: nil, object: nil)
                  }
                  deinit { NotificationCenter.default.removeObserver(self) }
                  @objc func refresh() {}
                  func loadBalance() async {
                    do { try await fetchBalance() } catch { refresh() }
                  }
                  func fetchBalance() async throws {}
                }
            '''),
            ('catch_cleans_exception_but_not_success', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { try work() } catch { timer.invalidate() }
                }
            '''),
            ('success_and_catch_both_clean', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  do { try work(); timer.invalidate() }
                  catch { timer.invalidate() }
                }
            '''),
            ('catch_cannot_clean_success_return', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { try work(); return } catch { timer.invalidate() }
                }
            '''),
            ('do_defer_runs_before_catch', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  do { defer { timer.invalidate() }; try work() } catch { recover() }
                }
            '''),
            ('outer_defer_covers_catch_rethrow', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  defer { timer.invalidate() }
                  do { try work() } catch { throw error }
                }
            '''),
            ('filtered_catch_keeps_unmatched_throw', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { try work(); timer.invalidate() }
                  catch let error where shouldHandle(error) { timer.invalidate() }
                }
            '''),
            ('typed_catch_then_fallback_cleans', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  do { try work(); timer.invalidate() }
                  catch is NetworkError { timer.invalidate() }
                  catch { timer.invalidate() }
                }
            '''),
            ('catch_binding_shadows_outer_resource', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { try work(); timer.invalidate() } catch let timer { timer.invalidate() }
                }
            '''),
            ('implicit_error_shadows_outer_resource', '''
                func start() {
                  let error = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { try work(); error.invalidate() } catch { error.invalidate() }
                }
            '''),
            ('catch_throw_reaches_outer_handler', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  do {
                    do { try work(); timer.invalidate() } catch { throw error }
                  } catch { timer.invalidate() }
                }
            '''),
            ('catch_throw_does_not_reenter_sibling_handler', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { try work(); timer.invalidate() }
                  catch is NetworkError { throw error }
                  catch { timer.invalidate() }
                }
            '''),
            ('throwing_condition_reaches_catch', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { if try check() { timer.invalidate() } else { timer.invalidate() } }
                  catch { recover() }
                }
            '''),
            ('optional_try_does_not_enter_catch', '''
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  do { try? work(); timer.invalidate() } catch { recover() }
                }
            '''),
            ('direct_timer_control', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                }
            '''),
            ('selected_invalidate_control', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  timer.invalidate()
                }
            '''),
            ('different_timer_invalidation', '''
                import Foundation
                func start() {
                  let first = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let second = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  second.invalidate()
                }
            '''),
            ('conditional_invalidation', '''
                import Foundation
                func start(stop: Bool) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  if stop {
                    timer.invalidate()
                  }
                }
            '''),
            ('callback_join_loses_optional_receiver', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { if drop { timer = nil } }
                  change()
                  timer?.invalidate()
                }
            '''),
            ('callback_join_cleanup_before_losing_receiver', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let change = { if drop { timer?.invalidate(); timer = nil } }
                  change()
                  timer?.invalidate()
                }
            '''),
            ('callback_join_preserves_original_alias_cleanup', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let original = timer
                  let change = { if drop { timer = nil } }
                  change()
                  original?.invalidate()
                }
            '''),
            ('callback_join_propagates_uncertainty_to_alias', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { if drop { timer = nil } }
                  change()
                  let selected = timer
                  selected?.invalidate()
                }
            '''),
            ('callback_join_propagates_uncertainty_to_snapshot', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { if drop { timer = nil } }
                  change()
                  let stop = { [saved = timer] in saved?.invalidate() }
                  stop()
                }
            '''),
            ('callback_join_propagates_uncertainty_to_parameter', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { if drop { timer = nil } }
                  change()
                  let stop = { (selected: Timer?) in selected?.invalidate() }
                  stop(timer)
                }
            '''),
            ('callback_return_can_omit_live_resource', '''
                import Foundation
                func start(drop: Bool) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let choose = { () -> Timer? in if drop { return nil }; return timer }
                  let selected = choose()
                  selected?.invalidate()
                }
            '''),
            ('callback_return_after_cleanup_can_omit_resource', '''
                import Foundation
                func start(drop: Bool) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let choose = { () -> Timer? in
                    if drop { timer.invalidate(); return nil }
                    return timer
                  }
                  let selected = choose()
                  selected?.invalidate()
                }
            '''),
            ('uncertain_return_does_not_transfer_missing_resource', '''
                import Foundation
                func start(drop: Bool) -> Timer? {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { if drop { timer = nil } }
                  change()
                  return timer
                }
            '''),
            ('ternary_callback_alias_write_is_conditional', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { timer = nil }
                  drop ? change() : ()
                  timer?.invalidate()
                }
            '''),
            ('ternary_callback_cleanup_covers_missing_receiver', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let change = { timer?.invalidate(); timer = nil }
                  drop ? change() : ()
                  timer?.invalidate()
                }
            '''),
            ('and_callback_alias_write_is_conditional', '''
                import Foundation
                func start(drop: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { timer = nil; return true }
                  _ = drop && change()
                  timer?.invalidate()
                }
            '''),
            ('or_callback_alias_write_is_conditional', '''
                import Foundation
                func start(keep: Bool) {
                  var timer: Timer? = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let change = { timer = nil; return true }
                  _ = keep || change()
                  timer?.invalidate()
                }
            '''),
            ('nil_coalescing_cleanup_is_conditional', '''
                import Foundation
                func start(existing: Bool?) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  _ = existing ?? { timer.invalidate(); return true }()
                }
            '''),
            ('nil_coalescing_nil_always_executes_cleanup', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let existing: Bool? = nil
                  _ = existing ?? { timer.invalidate(); return true }()
                }
            '''),
            ('nil_coalescing_value_skips_acquisition', '''
                import Foundation
                func start() {
                  let existing: Bool? = true
                  _ = existing ?? {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    return true
                  }()
                }
            '''),
            ('and_false_skips_acquisition', '''
                import Foundation
                func start() {
                  _ = false && {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    return true
                  }()
                }
            '''),
            ('unrelated_function_invalidation', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                }
                func stop(other: Timer) {
                  other.invalidate()
                }
            '''),
            ('alias_invalidation_control', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let alias = timer
                  alias.invalidate()
                }
            '''),
            ('defer_invalidation_control', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  defer { timer.invalidate() }
                }
            '''),
            ('returned_timer_ownership_transfer', '''
                import Foundation
                func start() -> Timer {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  return timer
                }
            '''),
            ('both_branches_invalidate', '''
                import Foundation
                func start(stop: Bool) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  if stop { timer.invalidate() } else { timer.invalidate() }
                }
            '''),
            ('early_return_before_cleanup', '''
                import Foundation
                func start(stop: Bool) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  if stop { return }
                  timer.invalidate()
                }
            '''),
            ('defer_registered_after_early_return', '''
                import Foundation
                func start(stop: Bool) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  if stop { return }
                  defer { timer.invalidate() }
                }
            '''),
            ('defer_reads_rebound_variable', '''
                import Foundation
                func start() {
                  var timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  defer { timer.invalidate() }
                  timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in }
                }
            '''),
            ('defer_keeps_saved_alias', '''
                import Foundation
                func start() {
                  var timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let saved = timer
                  defer { saved.invalidate() }
                  timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in } // LEAK:timer
                }
            '''),
            ('inner_binding_does_not_close_outer_timer', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do {
                    let timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in }
                    timer.invalidate()
                  }
                }
            '''),
            ('class_parameter_does_not_close_property', '''
                import Foundation
                class Worker {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  func stop(timer: Timer) { timer.invalidate() }
                }
            '''),
            ('class_deinit_closes_selected_property', '''
                import Foundation
                class Worker {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  deinit { timer.invalidate() }
                }
            '''),
            ('class_method_closes_selected_property_control', '''
                import Foundation
                class Worker {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  func stop() { self.timer.invalidate() }
                }
            '''),
            ('different_class_property_cleanup', '''
                import Foundation
                class Worker {
                  let first = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let second = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in }
                  deinit { second.invalidate() }
                }
            '''),
            ('conditional_alias_cannot_close_both_timers', '''
                import Foundation
                func start(flag: Bool) {
                  let first = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let second = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in } // LEAK:timer
                  var selected = first
                  if flag { selected = second }
                  selected.invalidate()
                }
            '''),
            ('one_shot_timer_invalidates_itself', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: false) { _ in }
                }
            '''),
            ('constant_false_repetition_control', '''
                import Foundation
                func start() {
                  let repeats = false
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in }
                }
            '''),
            ('unknown_repetition_keeps_obligation', '''
                import Foundation
                func start(repeats: Bool) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in } // LEAK:timer
                }
            '''),
            ('unconnected_timer_publisher_is_not_a_timer_obligation', '''
                import Foundation
                import Combine
                func start() {
                  let publisher = Timer.publish(every: 1, on: .main, in: .common)
                }
            '''),
            ('autoconnect_without_subscriber_is_not_scheduled', '''
                import Foundation
                import Combine
                func start() {
                  let publisher = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
                }
            '''),
            ('owning_file_handle_closes_on_local_deallocation', '''
                import Foundation
                func read(url: URL) throws {
                  let handle = try FileHandle(forReadingFrom: url)
                  _ = try handle.readToEnd()
                }
            '''),
            ('owning_file_handle_closes_on_throw', '''
                import Foundation
                enum Failure: Error { case stopped }
                func read(url: URL) throws {
                  let handle = try FileHandle(forReadingFrom: url)
                  throw Failure.stopped
                }
            '''),
            ('owning_file_handle_property_closes_with_owner', '''
                import Foundation
                class Reader {
                  let handle = try? FileHandle(forReadingFrom: URL(fileURLWithPath: "/tmp/input"))
                }
            '''),
            ('owning_write_and_update_handles_close_on_deallocation', '''
                import Foundation
                func write(url: URL) throws {
                  let writer = try FileHandle(forWritingTo: url)
                  let updater = try FileHandle(forUpdating: url)
                }
            '''),
            ('notification_cleanup_uses_observer_argument', '''
                import Foundation
                func start(other: NSObjectProtocol) {
                  let token = NotificationCenter.default.addObserver(forName: nil, object: nil, queue: nil) { _ in } // LEAK:notification_token
                  NotificationCenter.default.removeObserver(other)
                }
            '''),
            ('notification_selected_token_cleanup', '''
                import Foundation
                func start() {
                  let token = NotificationCenter.default.addObserver(forName: nil, object: nil, queue: nil) { _ in }
                  NotificationCenter.default.removeObserver(token)
                }
            '''),
            ('notification_object_argument_is_not_observer_argument', '''
                import Foundation
                func start(other: NSObjectProtocol) {
                  let token = NotificationCenter.default.addObserver(forName: nil, object: nil, queue: nil) { _ in } // LEAK:notification_token
                  NotificationCenter.default.removeObserver(other, name: nil, object: token)
                }
            '''),
            ('notification_name_filter_must_match', '''
                import Foundation
                func start() {
                  let token = NotificationCenter.default.addObserver(forName: Notification.Name("first"), object: nil, queue: nil) { _ in } // LEAK:notification_token
                  NotificationCenter.default.removeObserver(token, name: Notification.Name("second"), object: nil)
                }
            '''),
            ('notification_matching_name_filter_control', '''
                import Foundation
                func start() {
                  let token = NotificationCenter.default.addObserver(forName: Notification.Name("first"), object: nil, queue: nil) { _ in }
                  NotificationCenter.default.removeObserver(token, name: Notification.Name("first"), object: nil)
                }
            '''),
            ('different_notification_center_cannot_remove_token', '''
                import Foundation
                func start() {
                  let token = NotificationCenter.default.addObserver(forName: nil, object: nil, queue: nil) { _ in } // LEAK:notification_token
                  let other = NotificationCenter()
                  other.removeObserver(token)
                }
            '''),
            ('different_url_task_resume', '''
                import Foundation
                func start(session: URLSession, url: URL) {
                  let first = session.dataTask(with: url) // LEAK:urlsession_task
                  let second = session.dataTask(with: url)
                  second.resume()
                }
            '''),
            ('returned_url_task_transfers_ownership', '''
                import Foundation
                func start(session: URLSession, url: URL) -> URLSessionDataTask {
                  let task = session.dataTask(with: url)
                  return task
                }
            '''),
            ('unused_cleanup_closure_does_not_invalidate', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let stop = { timer.invalidate() }
                }
            '''),
            ('escaping_cleanup_is_not_guaranteed', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  DispatchQueue.main.async { timer.invalidate() }
                }
            '''),
            ('escaping_cleanup_after_return_is_unreachable', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  Task { return; timer.invalidate() }
                }
            '''),
            ('callback_local_acquisition_is_reported', '''
                import Foundation
                func start() {
                  DispatchQueue.main.async {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  }
                }
            '''),
            ('callback_local_defer_cleans_all_exits', '''
                import Foundation
                func start() {
                  DispatchQueue.main.async {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    defer { timer.invalidate() }
                    if cancelled { return }
                    consume(timer)
                  }
                }
            '''),
            ('callback_conditional_cleanup_keeps_the_leak', '''
                import Foundation
                func start() {
                  DispatchQueue.main.async {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    if enabled { timer.invalidate() }
                  }
                }
            '''),
            ('task_actor_capture_guard_and_typed_catches', '''
                import Foundation
                final class Owner {
                  func start() {
                    Task { @MainActor [weak self] in
                      guard let self else { return }
                      let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                      defer { timer.invalidate() }
                      do { try await self.work() }
                      catch is CancellationError { return }
                      catch { recover(error) }
                    }
                  }
                  func work() async throws {}
                }
            '''),
            ('task_typed_catch_cannot_clean_success_exit', '''
                import Foundation
                func start() {
                  Task { @MainActor in
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    do { try await work() }
                    catch is CancellationError { timer.invalidate() }
                    catch { timer.invalidate() }
                  }
                }
            '''),
            ('catch_associated_value_shadows_outer_resource', '''
                import Foundation
                enum Failure: Error { case selected(Timer) }
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  do { try work(); timer.invalidate() }
                  catch let Failure.selected(timer) { timer.invalidate() }
                  catch { timer.invalidate() }
                }
            '''),
            ('nested_task_acquisition_keeps_local_identity', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  Task {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  }
                  timer.invalidate()
                }
            '''),
            ('direct_stored_callback_can_prove_cleanup', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let stop = { timer.invalidate() }
                  stop()
                }
            '''),
            ('unused_capture_initializer_still_acquires_resource', '''
                import Foundation
                func start() {
                  let stop = { [timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }] in // LEAK:timer
                    timer.invalidate()
                  }
                }
            '''),
            ('invoked_capture_initializer_has_matching_cleanup', '''
                import Foundation
                func start() {
                  let stop = { [timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }] in
                    timer.invalidate()
                  }
                  stop()
                }
            '''),
            ('escaping_capture_initializer_cleanup_is_optional', '''
                import Foundation
                func start() {
                  Task { [timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }] in // LEAK:timer
                    timer.invalidate()
                  }
                }
            '''),
            ('async_write_invalidates_later_repeat_constant', '''
                import Foundation
                func start() {
                  var repeats = false
                  Task { repeats = true }
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in } // LEAK:timer
                }
            '''),
            ('async_write_can_follow_a_caller_reassignment', '''
                import Foundation
                func start() {
                  var repeats = false
                  Task { repeats = true }
                  repeats = false
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in } // LEAK:timer
                }
            '''),
            ('delayed_callback_reads_mutable_repeat_binding', '''
                import Foundation
                func start() {
                  var repeats = false
                  Task {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in } // LEAK:timer
                  }
                  repeats = true
                }
            '''),
            ('explicit_repeat_capture_preserves_immutable_snapshot', '''
                import Foundation
                func start() {
                  var repeats = false
                  Task { [repeats] in
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in }
                  }
                  repeats = true
                }
            '''),
            ('immutable_repeat_capture_stays_known', '''
                import Foundation
                func start() {
                  let repeats = false
                  Task {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in }
                  }
                }
            '''),
            ('callback_parameter_shadows_mutable_repeat_capture', '''
                import Foundation
                func start() {
                  var repeats = false
                  let callback = { (repeats: Bool) in
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: repeats) { _ in } // LEAK:timer
                  }
                  schedule(callback)
                }
            '''),
            ('nested_callback_helper_acquisition', '''
                import Foundation
                func start() {
                  Task {
                    func install() {
                      let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    }
                    install()
                  }
                }
            '''),
            ('callback_local_type_field_acquisition', '''
                import Foundation
                func start() {
                  Task {
                    final class Holder {
                      let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    }
                    consume(Holder())
                  }
                }
            '''),
            ('callback_local_type_field_has_deinit_cleanup', '''
                import Foundation
                func start() {
                  Task {
                    final class Holder {
                      let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                      deinit { timer.invalidate() }
                    }
                    consume(Holder())
                  }
                }
            '''),
            ('callback_local_type_nested_helper_is_not_cleanup_contract', '''
                import Foundation
                func start() {
                  Task {
                    final class Holder {
                      let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                      func install() {
                        func unusedCleanup() { timer.invalidate() }
                      }
                    }
                    consume(Holder())
                  }
                }
            '''),
            ('observer_filter_join_keeps_both_registrations', '''
                import Foundation
                func start(flag: Bool) {
                  let make = { () -> NSObjectProtocol in
                    var sender = "first"
                    if flag { sender = "second" }
                    return NotificationCenter.default.addObserver(forName: nil, object: sender, queue: nil) { _ in } // LEAK:notification_token
                  }
                  let token = make()
                  NotificationCenter.default.removeObserver(token, name: nil, object: "first")
                }
            '''),
            ('observer_filter_join_unfiltered_cleanup', '''
                import Foundation
                func start(flag: Bool) {
                  let make = { () -> NSObjectProtocol in
                    var sender = "first"
                    if flag { sender = "second" }
                    return NotificationCenter.default.addObserver(forName: nil, object: sender, queue: nil) { _ in }
                  }
                  let token = make()
                  NotificationCenter.default.removeObserver(token)
                }
            '''),
            ('tuple_iteration_binding_shadows_outer_resource', '''
                import Foundation
                func start(items: [(Int, Timer)]) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  for (_, timer) in items { timer.invalidate() }
                }
            '''),
            ('direct_stored_callback_respects_early_return', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let stop = { if cancelled { return }; timer.invalidate() }
                  stop()
                }
            '''),
            ('explicit_capture_saves_resource_before_rebinding', '''
                import Foundation
                func start() {
                  var timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let stop = { [saved = timer] in saved.invalidate() }
                  timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in } // LEAK:timer
                  stop()
                }
            '''),
            ('implicit_capture_reads_resource_at_invocation', '''
                import Foundation
                func start() {
                  var timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let stop = { timer.invalidate() }
                  timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in }
                  stop()
                }
            '''),
            ('callback_parameter_shadows_outer_timer', '''
                import Foundation
                func start(other: Timer) {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  let stop = { (timer: Timer) in timer.invalidate() }
                  stop(other)
                }
            '''),
            ('callback_parameter_cleans_actual_argument', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let stop = { (selected: Timer) in selected.invalidate() }
                  stop(timer)
                }
            '''),
            ('callback_shorthand_cleans_actual_argument', '''
                import Foundation
                func start() {
                  let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                  let stop: (Timer) -> Void = { $0.invalidate() }
                  stop(timer)
                }
            '''),
            ('callback_mutation_can_abandon_a_captured_resource', '''
                import Foundation
                func start(other: Timer) {
                  var timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                  Task { timer = other }
                  timer.invalidate()
                }
            '''),
            ('returned_callback_resource_is_bound_to_caller', '''
                import Foundation
                func start() {
                  let make = { Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } }
                  let timer = make()
                  timer.invalidate()
                }
            '''),
            ('returned_callback_resource_needs_caller_cleanup', '''
                import Foundation
                func start() {
                  let make = { Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } } // LEAK:timer
                  let timer = make()
                }
            '''),
            ('immediately_invoked_closure_transfers_resource', '''
                import Foundation
                func start() {
                  let timer = ({ Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } })()
                  timer.invalidate()
                }
            '''),
            ('stored_property_assignment_and_local_cleanup', '''
                import Foundation
                final class Owner {
                  var timer: Timer?
                  func start() {
                    self.timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    timer?.invalidate()
                  }
                }
            '''),
            ('notification_cleanup_on_both_branches', '''
                import Foundation
                func start(flag: Bool) {
                  let token = NotificationCenter.default.addObserver(forName: nil, object: nil, queue: nil) { _ in }
                  if flag {
                    NotificationCenter.default.removeObserver(token)
                  } else {
                    NotificationCenter.default.removeObserver(token)
                  }
                }
            '''),
            ('short_circuit_cleanup_does_not_close_false_path', '''
                import Foundation

                func observe(_ value: Void) -> Bool { return true }

                func conditionalCleanup(_ enabled: Bool) {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    let _ = enabled && observe(timer.invalidate())
                }
            '''),
            ('ternary_cleanup_does_not_close_other_arm', '''
                import Foundation

                func ternaryCleanup(_ enabled: Bool) {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    let _ = enabled ? () : timer.invalidate()
                }
            '''),
            ('uncalled_nested_cleanup_does_not_close_property', '''
                import Foundation

                final class Owner {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer

                    func install() {
                        func unusedCleanup() {
                            timer.invalidate()
                        }
                    }
                }
            '''),
            ('loop_alias_rotation_reaches_second_iteration', '''
                import Foundation

                func loopAliasRotation() {
                    let first = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    let second = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    var current = first
                    var saved = second
                    var spare = first
                    for _ in 0..<2 {
                        current = saved
                        saved = spare
                        spare = first
                    }
                    current.invalidate()
                    saved.invalidate()
                }
            '''),
            ('unrelated_invalidate_overload_is_not_cleanup', '''
                import Foundation

                extension Timer {
                    func invalidate(_ reason: Int) {}
                }

                func overloadedInvalidate() {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    timer.invalidate(7)
                }
            '''),
            ('combine_local_cycle_wrong_receiver', '''
                import Combine
                func start(_ publisher: PassthroughSubject<Int, Never>) {
                  var selected: AnyCancellable?
                  selected = publisher.sink(receiveValue: { _ in _ = selected }) // LEAK:combine_sink
                  let other = publisher.sink(receiveValue: { _ in })
                  other.cancel()
                }
            '''),
            ('combine_local_cycle_selected_cleanup', '''
                import Combine
                func start(_ publisher: PassthroughSubject<Int, Never>) {
                  var selected: AnyCancellable?
                  selected = publisher.sink(receiveValue: { _ in _ = selected })
                  let other = publisher.sink(receiveValue: { _ in })
                  selected?.cancel()
                  other.cancel()
                }
            '''),
            ('dispatch_timer_wrong_receiver', '''
                import Dispatch
                func start() {
                  let selected = DispatchSource.makeTimerSource(queue: .main) // LEAK:dispatch_source
                  selected.setEventHandler(handler: {})
                  selected.schedule(deadline: .now(), repeating: 1)
                  let other = DispatchSource.makeTimerSource(queue: .main)
                  other.setEventHandler(handler: {})
                  other.resume()
                  other.cancel()
                }
            '''),
            ('dispatch_timer_selected_activation', '''
                import Dispatch
                func start() {
                  let selected = DispatchSource.makeTimerSource(queue: .main)
                  selected.setEventHandler(handler: {})
                  selected.schedule(deadline: .now(), repeating: 1)
                  let other = DispatchSource.makeTimerSource(queue: .main)
                  other.setEventHandler(handler: {})
                  selected.resume()
                  selected.cancel()
                  other.resume()
                  other.cancel()
                }
            '''),
            ('displaylink_wrong_receiver', '''
                import Foundation
                import QuartzCore
                final class Animator: NSObject {
                  @objc func tick(_ displayLink: CADisplayLink) {}
                  func start() {
                    let selected = CADisplayLink(target: self, selector: #selector(tick(_:))) // LEAK:cadisplaylink
                    selected.add(to: .main, forMode: .default)
                    let other = CADisplayLink(target: self, selector: #selector(tick(_:)))
                    other.add(to: .main, forMode: .default)
                    other.invalidate()
                  }
                }
            '''),
            ('displaylink_selected_cleanup', '''
                import Foundation
                import QuartzCore
                final class Animator: NSObject {
                  @objc func tick(_ displayLink: CADisplayLink) {}
                  func start() {
                    let selected = CADisplayLink(target: self, selector: #selector(tick(_:)))
                    selected.add(to: .main, forMode: .default)
                    let other = CADisplayLink(target: self, selector: #selector(tick(_:)))
                    other.add(to: .main, forMode: .default)
                    selected.invalidate()
                    other.invalidate()
                  }
                }
            '''),
            # do/catch is modeled now. Retain each former refusal as an exact
            # leak oracle and pair it with cleanup on every reachable exit.
            ('resource_acquired_inside_catch_scope', '''
                import Foundation
                func start() {
                    do {
                        let timer: Timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    } catch { }
                }
            '''),
            ('resource_acquired_inside_catch_scope_cleanup', '''
                import Foundation
                func start() {
                    do {
                        let timer: Timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                        timer.invalidate()
                    } catch { }
                }
            '''),
            ('resource_acquired_inside_catch_arm', '''
                import Foundation
                func start() {
                    do { try work() } catch {
                        let timer: Timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    }
                }
            '''),
            ('resource_acquired_inside_catch_arm_cleanup', '''
                import Foundation
                func start() {
                    do { try work() } catch {
                        let timer: Timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                        timer.invalidate()
                    }
                }
            '''),
            ('selected_resource_crosses_catch_scope', '''
                import Foundation
                func start() {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in } // LEAK:timer
                    do { try work(); timer.invalidate() } catch { }
                }
            '''),
            ('selected_resource_crosses_catch_scope_cleanup', '''
                import Foundation
                func start() {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    do { try work(); timer.invalidate() } catch { timer.invalidate() }
                }
            '''),
        )
        for name, body in cases:
            source = textwrap.dedent(body).strip('\n') + '\n'
            expected = []
            for line_no, line in enumerate(source.splitlines(), 1):
                if '// LEAK:' in line:
                    expected.append(('swift.lifecycle.' + line.split('// LEAK:', 1)[1].strip(), line_no))
            yield name, source, expected

    def test_selected_resource_bindings_and_actual_api_ownership(self):
        from ubs_core.analyzers import lifecycle_swift
        for name, source, expected in self.cases():
            with self.subTest(case=name):
                target = self.artifact / (name + '.swift')
                target.write_text(source, encoding='utf-8')
                started = time.monotonic()
                print(f'[swift-lifecycle-{name}] RUN', flush=True)
                try:
                    findings = list(lifecycle_swift.run(RunContext(lang='swift', files=[target])))
                except Exception as exc:
                    (self.artifact / (name + '.error.txt')).write_text(repr(exc), encoding='utf-8')
                    raise
                (self.artifact / (name + '.findings.json')).write_text(json.dumps(findings, indent=2), encoding='utf-8')
                (self.artifact / (name + '.identity.json')).write_text(json.dumps({
                    'python': sys.version, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                    'elapsed': time.monotonic() - started,
                }, indent=2), encoding='utf-8')
                actual = sorted((f['rule'], f['line']) for f in findings)
                self.assertEqual(actual, sorted(expected), (source, findings))
                self.assertTrue(all(Path(f['path']) == target and f['col'] > 0 for f in findings), findings)
                print(f'[swift-lifecycle-{name}] PASS ({time.monotonic() - started:.3f}s)', flush=True)

    @staticmethod
    def ownership_boundary_cases():
        return {
            'malformed_catch_scope': '''
                import Foundation
                func start() {
                    NotificationCenter.default.addObserver(self, selector: #selector(refresh), name: nil, object: nil)
                    do { try work() } catch
                }
            ''',
            'selected_callback_execution': '''
                import Foundation
                func start() {
                    let timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    let stop = { timer.invalidate() }
                    stop()
                }
            ''',
            'field_initialization_requires_owner_flow': '''
                import Foundation
                class Worker {
                    var timer: Timer?
                    func start() {
                        self.timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    }
                }
            ''',
            'container_method_is_not_member_cleanup': '''
                import Foundation
                extension Array where Element == Timer {
                    func invalidate() {}
                }
                func start() {
                    let first = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    let second = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in }
                    let timers = [first, second]
                    timers.invalidate()
                }
            ''',
            'combine_owner_cycle_wrong_receiver': '''
                import Combine
                final class Listener {
                  var selected: AnyCancellable?
                  var other: AnyCancellable?
                  func start(_ publisher: AnyPublisher<Int, Never>) {
                    self.selected = publisher.sink(receiveValue: { value in self.consume(value) })
                    self.other = publisher.sink(receiveValue: { _ in })
                  }
                  func stop() { self.other?.cancel() }
                  func consume(_ value: Int) {}
                }
            ''',
            'combine_owner_cycle_selected_cleanup': '''
                import Combine
                final class Listener {
                  var selected: AnyCancellable?
                  var other: AnyCancellable?
                  func start(_ publisher: AnyPublisher<Int, Never>) {
                    self.selected = publisher.sink(receiveValue: { value in self.consume(value) })
                    self.other = publisher.sink(receiveValue: { _ in })
                  }
                  func stop() {
                    self.selected?.cancel()
                    self.other?.cancel()
                  }
                  func consume(_ value: Int) {}
                }
            ''',
        }

    @staticmethod
    def ownership_boundary_expectations():
        return {
            'malformed_catch_scope': None,
            'selected_callback_execution': [],
            'field_initialization_requires_owner_flow': [('timer', 5), ('analysis-limited', 5)],
            'container_method_is_not_member_cleanup': [('timer', 6), ('timer', 7), ('analysis-limited', 8)],
            'combine_owner_cycle_wrong_receiver': [('combine_sink', 6), ('combine_sink', 7),
                                                   ('analysis-limited', 6), ('analysis-limited', 7)],
            'combine_owner_cycle_selected_cleanup': [('combine_sink', 6), ('combine_sink', 7),
                                                     ('analysis-limited', 6), ('analysis-limited', 7)],
        }

    def test_ownership_limits_are_local_and_malformed_syntax_stays_incomplete(self):
        from ubs_core.analyzers import lifecycle_swift
        for name, source in self.ownership_boundary_cases().items():
            with self.subTest(case=name):
                target = self.artifact / (name + '.swift')
                target.write_text(textwrap.dedent(source).strip() + '\n', encoding='utf-8')
                expected = self.ownership_boundary_expectations()[name]
                if expected is None:
                    with self.assertRaisesRegex(ValueError, 'analysis is incomplete'):
                        list(lifecycle_swift.run(RunContext(lang='swift', files=[target])))
                    continue
                findings = list(lifecycle_swift.run(RunContext(lang='swift', files=[target])))
                actual = sorted((item['rule'], item['line']) for item in findings)
                self.assertEqual(actual, sorted(('swift.lifecycle.' + kind, line) for kind, line in expected))
                for finding in findings:
                    if finding['rule'] == 'swift.lifecycle.analysis-limited':
                        self.assertEqual(finding['severity'], 'warning')
                        self.assertEqual(finding['extras']['analysis'], 'conservative')
                        self.assertIn('reason', finding['extras'])

    @unittest.skipUnless(os.environ.get('UBS_SWIFT_LIFECYCLE_E2E') == '1',
                         'set UBS_SWIFT_LIFECYCLE_E2E=1 for real ownership-boundary scans')
    def test_ownership_limits_and_fatal_syntax_errors_in_public_reports(self):
        for name, source in self.ownership_boundary_cases().items():
            target = self.artifact / (name + '.swift')
            target.write_text(textwrap.dedent(source).strip() + '\n', encoding='utf-8')
            for fmt in ('json', 'sarif'):
                with self.subTest(case=name, format=fmt):
                    command = [str(ROOT / 'modules/ubs-swift.sh'), '--ci', '--only=16', '--fail-on-warning',
                               '--no-color', '--format=' + fmt, str(target)]
                    env = dict(os.environ, UBS_NO_AUTO_UPDATE='1', UBS_NO_CACHE='1',
                               PYTHONDONTWRITEBYTECODE='1', ENABLE_UV_TOOLS='0')
                    started = time.monotonic()
                    result = subprocess.run(command, cwd=self.artifact, env=env, text=True,
                                            capture_output=True, timeout=120)
                    label = name + '-' + fmt
                    (self.artifact / (label + '.stdout.log')).write_text(result.stdout, encoding='utf-8')
                    (self.artifact / (label + '.stderr.log')).write_text(result.stderr, encoding='utf-8')
                    (self.artifact / (label + '.identity.json')).write_text(json.dumps({
                        'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                        'python': sys.version, 'exit': result.returncode, 'elapsed': time.monotonic() - started,
                    }, indent=2), encoding='utf-8')
                    context = (command, result.returncode, result.stdout, result.stderr)
                    expected = self.ownership_boundary_expectations()[name]
                    incomplete = expected is None or any(kind == 'analysis-limited' for kind, _ in expected)
                    expected_exit = 2 if incomplete else int(bool(expected))
                    self.assertEqual(result.returncode, expected_exit, context)
                    try:
                        payload = json.loads(result.stdout)
                    except json.JSONDecodeError as exc:
                        self.fail(f'Invalid public report JSON: {exc}; {context!r}')
                    if fmt == 'json':
                        self.assertEqual(payload['status'], 'partial' if incomplete else 'ok', context)
                        if incomplete:
                            self.assertEqual(payload['module_error'], 'ANALYZER_ERROR', context)
                            self.assertIn('analysis is incomplete', payload['message'], context)
                        if expected is not None:
                            findings = [f for f in payload['findings'] if f['severity'] in {'critical', 'warning'}]
                            actual = sorted((f['rule'], f['line']) for f in findings)
                            self.assertEqual(actual, sorted(('swift.lifecycle.' + kind, line) for kind, line in expected))
                    else:
                        invocations = [invocation for run in payload['runs'] for invocation in run.get('invocations', [])]
                        if incomplete:
                            self.assertTrue(invocations, context)
                        for invocation in invocations:
                            self.assertIs(invocation['executionSuccessful'], not incomplete, context)
                            self.assertEqual(invocation['exitCode'], expected_exit, context)
                        if expected is not None:
                            findings = [f for run in payload['runs'] for f in run.get('results', [])
                                        if f.get('level') in {'error', 'warning'}]
                            actual = sorted((f['ruleId'], f['locations'][0]['physicalLocation']['region']['startLine'])
                                            for f in findings)
                            self.assertEqual(actual, sorted(('swift.lifecycle.' + kind, line) for kind, line in expected))

    def check_public_resource_cases(self, cases):
        # Resource controls also use safe error handling, so enabling the AST
        # rules cannot add an unrelated force-try warning to a clean control.
        for name, source, expected in cases:
            public_expected = sorted(expected)
            incomplete = any(kind == 'analysis-limited' for kind, _ in expected)
            target = self.artifact / (name + '.swift')
            target.write_text(source, encoding='utf-8')
            for fmt in ('json', 'sarif'):
                with self.subTest(case=name, format=fmt):
                    label = name + '-' + fmt
                    started = time.monotonic()
                    print(f'[swift-lifecycle-{label}] RUN', flush=True)
                    command = [str(ROOT / 'modules/ubs-swift.sh'), '--ci', '--only=16',
                               '--fail-on-warning', '--no-color', '--format=' + fmt, str(target)]
                    env = dict(os.environ, UBS_NO_AUTO_UPDATE='1', UBS_NO_CACHE='1',
                               PYTHONDONTWRITEBYTECODE='1', ENABLE_UV_TOOLS='0')
                    result = subprocess.run(command, cwd=self.artifact, env=env, text=True,
                                            capture_output=True, timeout=120)
                    (self.artifact / (label + '.stdout.log')).write_text(result.stdout, encoding='utf-8')
                    (self.artifact / (label + '.stderr.log')).write_text(result.stderr, encoding='utf-8')
                    (self.artifact / (label + '.identity.json')).write_text(json.dumps({
                        'command': command, 'source_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                        'python': sys.version, 'exit': result.returncode, 'elapsed': time.monotonic() - started,
                    }, indent=2), encoding='utf-8')
                    context = (command, result.returncode, result.stdout, result.stderr)
                    self.assertEqual(result.returncode, 2 if incomplete else int(bool(public_expected)), context)
                    try:
                        payload = json.loads(result.stdout)
                    except json.JSONDecodeError as exc:
                        self.fail(f'Invalid public report JSON: {exc}; {context!r}')
                    if fmt == 'json':
                        self.assertEqual(payload['status'], 'partial' if incomplete else 'ok', context)
                        self.assertEqual(payload['critical'], 0, context)
                        self.assertEqual(payload['warning'], len(public_expected), context)
                        findings = [f for f in payload['findings'] if f['severity'] in {'critical', 'warning'}]
                        actual = sorted((f['rule'], f['line']) for f in findings)
                        self.assertTrue(all(Path(f['path']) == target and f['col'] > 0 for f in findings), context)
                    else:
                        findings = [f for run in payload['runs'] for f in run.get('results', [])
                                    if f.get('level') in {'error', 'warning'}]
                        actual = sorted((f['ruleId'], f['locations'][0]['physicalLocation']['region']['startLine'])
                                        for f in findings)
                        from urllib.parse import unquote, urlparse
                        # SARIF 2.1.0 section 3.10: an absolute path is a file URI.
                        self.assertTrue(all(Path(unquote(urlparse(
                            f['locations'][0]['physicalLocation']['artifactLocation']['uri']).path)) == target
                                            for f in findings), context)
                    self.assertEqual(actual, public_expected, context)
                    print(f'[swift-lifecycle-{label}] PASS ({time.monotonic() - started:.3f}s)', flush=True)

    @unittest.skipUnless(os.environ.get('UBS_SWIFT_LIFECYCLE_E2E') == '1',
                         'set UBS_SWIFT_LIFECYCLE_E2E=1 for real Swift lifecycle JSON/SARIF scans')
    def test_selected_resource_bindings_through_public_json_and_sarif(self):
        self.check_public_resource_cases(self.cases())

    @unittest.skipUnless(os.environ.get('UBS_SWIFT_LIFECYCLE_E2E') == '1',
                         'set UBS_SWIFT_LIFECYCLE_E2E=1 for real Swift collection JSON/SARIF scans')
    def test_resource_collections_through_public_json_and_sarif(self):
        self.check_public_resource_cases(self.collection_cases())


if __name__ == '__main__':
    unittest.main()
