#!/usr/bin/env python3
"""Precision regressions for security detectors and native rule packs.

Each false positive from the report is pinned by a clean fixture and paired
with the true positives the rule exists for:

* JS ``js.security.hardcoded-secrets`` — SCREAMING_SNAKE error/enum codes
  (``CREDENTIALS: 'E_CREDENTIALS'``) are not secrets; real literals, uppercase
  keys, ``Object.freeze`` wrappers and ``E_*`` env fallbacks still are.
* Python yaml Loader classification — SafeLoader subclasses (trivial, or with a
  strict mapping constructor) are safe; ``Loader``/``UnsafeLoader``/``FullLoader``/
  ``None``, python/ tag registrations, eval-ing constructors and reassuring
  class names stay critical; imported/dynamic loaders are reported for review.
  The no-Loader shape is covered by ``py.yaml-unsafe`` (ast-grep, when the
  binary is available) and the category-7 regex.
* Python ``python.ctcompare.secret_eq`` — an unkeyed hashlib digest of public
  bytes checked against a public manifest is an integrity check; keyed MACs,
  hashes of secrets, secret-fed hash objects and unresolved receivers stay
  reported. The clean fixture's runtime contract (accept intact, reject
  modified) is executed here so it cannot be weakened to please the scanner.
* Java hardcoded secrets require literal assignments; blocking Future calls
  require scoped receiver evidence and an applicable exception handler.
"""
from __future__ import annotations

import importlib.util
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPERS_DIR = REPO_ROOT / "modules" / "helpers"
if str(HELPERS_DIR) not in sys.path:
    sys.path.insert(0, str(HELPERS_DIR))

from ubs_core.analyzers import ctcompare_py  # noqa: E402
from ubs_core.analyzers import ctcompare_rust  # noqa: E402
from ubs_core.analyzers import sec_hardcoded_secrets  # noqa: E402
from ubs_core.py_detectors import unsafe_deserialization  # noqa: E402
from ubs_core.py_patterns.security_rg import PATTERNS  # noqa: E402
from ubs_core.py_rules import _RULES  # noqa: E402
from ubs_core.py_scan import iter_matches  # noqa: E402


def sarif_location_path(uri: str, base: Path | None = None) -> Path:
    """The native path a SARIF artifactLocation.uri names (SARIF 2.1.0 section 3.10).

    A file URI is decoded to its absolute path; a relative reference is decoded
    and, when `base` is given, resolved against it.
    """
    from urllib.parse import unquote, urlparse

    parsed = urlparse(uri)
    if parsed.scheme == "file":
        return Path(unquote(parsed.path))
    relative = Path(unquote(uri))
    return base / relative if base is not None else relative
from ubs_core.rust_detectors import jwt_verification  # noqa: E402
from ubs_core.rust_detectors import hardcoded_secrets as rust_hardcoded_secrets  # noqa: E402
from ubs_core.rust_detectors import security_randomness  # noqa: E402
from ubs_core.rust_detectors import (  # noqa: E402
    archive_entry_path, host_header_url, open_redirect, request_regex, request_url,
    response_header, sql_injection,
)
from ubs_core import rust_rules  # noqa: E402
from ubs_core.swift_detectors import security_randomness as swift_randomness  # noqa: E402
from ubs_core.ruby_detectors import security_randomness as ruby_randomness  # noqa: E402
from ubs_core.csharp_detectors import (  # noqa: E402
    archive_extraction as cs_archive, header_injection as cs_header,
    outbound_url as cs_outbound, security_randomness as cs_random,
)

JS_SECURITY = REPO_ROOT / "test-suite" / "js" / "security"
PY_SECURITY = REPO_ROOT / "test-suite" / "python" / "security"


class RubyRandomnessPrecisionTests(unittest.TestCase):
    """Native entropy sources, executable syntax and local binding controls."""

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / 'test-suite' / 'artifacts'
        artifacts.mkdir(exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix='ruby-randomness-', dir=artifacts))

    def check_source(self, source, expected):
        name = hashlib.sha256(source.encode()).hexdigest()[:20]
        path = self.root / (name + '.rb')
        path.write_text(source, encoding='utf-8')
        records = list(ruby_randomness.find([path]))
        (self.root / (name + '.json')).write_text(json.dumps(records, indent=2), encoding='utf-8')
        self.assertEqual(ruby_randomness.RULE_ID, 'ruby.security.non-crypto-random')
        self.assertEqual(sorted(record[1] for record in records), expected,
                         {'source': source, 'records': records})

    def test_reassuring_names_do_not_suppress_native_sources(self):
        for name in ('safe_token', 'secure_token', 'csrf_token', 'signed_token', 'crypto_secret'):
            for expression in ('rand(1_000_000)', 'Random.rand(1_000_000)',
                               'Random.new(7).rand(1_000_000)', 'Kernel.rand(1_000_000)'):
                with self.subTest(name=name, expression=expression):
                    self.check_source(f'{name} = {expression}.to_s\n', [1])
        self.check_source('safe_token = Time.now.to_i.to_s\n', [1])

    def test_cryptographic_call_does_not_hide_weak_siblings(self):
        for expression in ('SecureRandom.hex(32) + rand(1000).to_s',
                           '[SecureRandom.hex(32), rand(1000).to_s].join',
                           "'SecureRandom.hex(32)' + rand(1000).to_s",
                           '"#{SecureRandom.hex(32)}-#{Kernel.rand(1000)}"'):
            with self.subTest(expression=expression):
                self.check_source('token = ' + expression + '\n', [1])

    def test_literal_comment_regex_and_escaped_text_are_inert(self):
        for expression in ("'rand(1000)'", '"rand(1000)"', '%q(rand(1000))',
                           '%r(rand\\(1000\\))', '/rand\\(1000\\)/',
                           r'"\#{rand(1000)}"'):
            with self.subTest(expression=expression):
                self.check_source('token = ' + expression + '\n', [])
        self.check_source('# token = rand(1000)\nvalue = 1\n', [])
        self.check_source('=begin\ntoken = rand(1000)\n=end\nvalue = 1\n', [])
        self.check_source("token = <<'TEXT'\nrand(1000)\nTEXT\n", [])

    def test_interpolation_is_executable_in_each_supported_literal(self):
        for expression in ('"prefix-#{rand(1000)}"', '%Q(prefix-#{rand(1000)})',
                           '%W(prefix-#{rand(1000)})', '%r(prefix-#{rand(1000)})',
                           '/prefix-#{rand(1000)}/'):
            with self.subTest(expression=expression):
                self.check_source('safe_token = ' + expression + '\n', [1])
        self.check_source('safe_token = <<~TEXT\nprefix-#{rand(1000)}\nTEXT\n', [2])

    def test_native_cryptographic_size_arguments_are_not_token_material(self):
        for expression in ('SecureRandom.hex(32 + rand(16))',
                           'SecureRandom.urlsafe_base64(32 + Random.rand(16))',
                           'OpenSSL::Random.random_bytes(32 + Kernel.rand(16))',
                           '::SecureRandom.hex(32 + ::Kernel.rand(16))',
                           'SecureRandom.hex 32 + rand(16)'):
            with self.subTest(expression=expression):
                self.check_source('token = ' + expression + '\n', [])
        self.check_source('def rand(size)\n  SecureRandom.hex(size)\nend\n'
                          'token = SecureRandom.hex(32 + Kernel.rand(16))\n', [])
        self.check_source('token = SecureRandom.hex((secret = Kernel.rand(1000); 32))\n', [1])

    def test_local_names_parameters_and_labels_are_not_calls(self):
        for source in ('rand = SecureRandom.hex(32)\ntoken = rand\n',
                       "srand = 'fixed'\ntoken = srand\n",
                       'def token(rand)\n  rand.to_s\nend\n',
                       'def token\n  rand = SecureRandom.hex(32)\n  rand\nend\n',
                       '[SecureRandom.hex(32)].each do |rand|\n  token = rand.to_s\nend\n',
                       'token = {rand: SecureRandom.hex(32)}\n',
                       'token = custom.rand(1000)\n'):
            with self.subTest(source=source):
                self.check_source(source, [])
        self.check_source('token = rand\n', [1])
        self.check_source('rand = SecureRandom.hex(32)\ntoken = rand(1000)\n', [2])

    def test_scoped_method_shadows_and_definition_order(self):
        definition = 'def rand(size)\n  SecureRandom.hex(size)\nend\n'
        self.check_source(definition + 'token = rand(32)\n', [])
        self.check_source('token = rand(1000)\n' + definition, [1])
        self.check_source(definition + 'token = Kernel.rand(1000)\n', [4])
        self.check_source('def token\n  rand(32)\nend\n' + definition + 'token\n', [])
        self.check_source('def token\n  rand(32)\nend\ntoken\n' + definition, [2])
        self.check_source('class Display\n' + definition + 'end\ntoken = rand(1000)\n', [6])
        self.check_source('class Display\n' + definition + 'end\n'
                          'class Tokens\n  def token\n    rand(1000)\n  end\nend\n', [8])

    def test_opaque_early_invocations_cannot_borrow_later_method_definitions(self):
        definition = 'def rand(size)\n  SecureRandom.hex(size)\nend\n'
        body = 'def token\n  rand(32)\nend\n'
        for call in ('method(:token).call\n', 'send(:token)\n', 'public_send(:token)\n',
                     'callback = method(:token)\ncallback.call\n', 'send(selected_name)\n'):
            with self.subTest(call=call):
                self.check_source(body + call + definition, [2])
                self.check_source(body + call + definition + 'token\n', [2])
        # Reading a local with the same spelling is not an invocation proof.
        self.check_source(body + 'invoke_callback\n' + definition + 'token = 1\ntoken\n', [2])

    def test_indirect_early_invocations_do_not_borrow_later_definitions(self):
        body = 'def token\n  rand(32)\nend\ndef invoke\n  token\nend\n'
        definition = 'def rand(size)\n  SecureRandom.hex(size)\nend\n'
        for call in ('invoke()\n', 'invoke\n', 'ignored = invoke\n'):
            with self.subTest(call=call):
                self.check_source(body + call + definition + 'token()\n', [2])
                self.check_source(body + definition + call + 'token()\n', [])
        # A proven local read cannot invoke the helper before the override.
        self.check_source(body + 'invoke = 1\nignored = invoke\n'
                          + definition + 'token()\n', [])

    def test_constant_lookalikes_and_native_root_qualification(self):
        definition = ('module App\n  class Random\n    def self.rand(size)\n'
                      '      SecureRandom.hex(size)\n    end\n  end\n')
        self.check_source(definition + '  token = Random.rand(32)\nend\n', [])
        self.check_source(definition + '  token = ::Random.rand(1000)\nend\n', [7])
        self.check_source('Random = custom\ntoken = Random.rand(32)\n', [])
        self.check_source('OpenSSL = custom\ntoken = OpenSSL::Random.random_bytes(rand(1000))\n', [2])
        self.check_source('SecureRandom = custom\ntoken = SecureRandom.hex(rand(1000))\n', [2])

    def test_generator_aliases_rebinding_and_scope_isolation(self):
        self.check_source('rng = Random.new(7)\ncopy = rng\n'
                          'safe_token = copy.rand(1000)\n', [3])
        self.check_source('rng = Random.new(7)\ncopy = rng\nrng = custom\n'
                          'token = copy.rand(1000)\n', [4])
        self.check_source('rng = Random.new(7)\nrng = custom\ntoken = rng.rand(1000)\n', [])
        self.check_source('def sample\n  rng = Random.new(7)\nend\n'
                          'def token(rng)\n  rng.rand(1000)\nend\n', [])
        self.check_source('token_generator = Random.new(7)\n', [])

    def test_branch_rebinding_preserves_each_reachable_generator(self):
        self.check_source('rng = Random.new(7)\nif enabled\n  rng = custom\nend\n'
                          'token = rng.rand(1000)\n', [5])
        self.check_source('rng = Random.new(7)\nif enabled\n  rng = custom\n'
                          'else\n  rng = replacement\nend\ntoken = rng.rand(1000)\n', [])
        self.check_source('if enabled\n  rng = Random.new(7)\nelse\n'
                          '  rng = custom\nend\ntoken = rng.rand(1000)\n', [6])

    def test_nonsecurity_sampling_and_parser_metadata_remain_clean(self):
        for name in ('sample', 'public_checksum', 'parser_token_index', 'lexer_token_kind'):
            with self.subTest(name=name):
                self.check_source(f'{name} = rand(1000).to_s\n', [])
        self.check_source('parser_token_index = rand(2)\nsecret = rand(1000)\n', [2])

    def test_only_owned_suppression_comments_hide_findings(self):
        self.check_source('token = rand(1000) # ubs:ignore[ruby.security.non-crypto-random]\n', [])
        self.check_source('token = rand(1000) # ubs:ignore[another.rule]\n', [1])
        self.check_source("token = 'ubs:ignore[ruby.security.non-crypto-random]' + rand(1000).to_s\n", [1])

    def test_unsupported_executable_syntax_is_not_complete_clean(self):
        source = 'token = proc { rand(1000) }\n'
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            ruby_randomness.analyze(source.splitlines(), [], 'opaque.rb')

    def test_original_randomness_fixture_sites_remain_exact(self):
        for name, expected in (('security_randomness_buggy', [3, 8, 13, 18, 23]),
                               ('security_randomness_clean', [])):
            with self.subTest(name=name):
                path = REPO_ROOT / 'test-suite' / 'ruby' / name / 'tokens.rb'
                self.assertEqual(sorted(row[1] for row in ruby_randomness.find([path])), expected)


class SwiftPredictableMaterialTests(unittest.TestCase):
    """Clock reads are not tokens; predictable credential material still is."""

    def findings(self, source):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Example.swift"
            path.write_text(source)
            return swift_randomness.collect_findings(SimpleNamespace(project_dir=path.parent, files=[path]))

    def test_discarded_calendar_argument_in_security_function_is_not_material(self):
        source = """func rejectsInvalidBearer() async throws {
    _ = try await api.load(.month(containing: Date()))
}
"""
        self.assertEqual(self.findings(source), [])

    def test_predictable_sources_still_reach_security_destinations(self):
        for expression in ("Date()", "Date.now", "NSDate()", "Date().timeIntervalSince1970",
                           "DispatchTime.now().uptimeNanoseconds", "ProcessInfo.processInfo.processIdentifier",
                           "ObjectIdentifier(instance).hashValue", "CFAbsoluteTimeGetCurrent()"):
            with self.subTest(expression=expression):
                source = f"func createValue() {{\n    let bearerToken = {expression}\n}}\n"
                self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_security_return_and_materialization_remain_suspicious(self):
        for expression in ('return "reset-\\(Date().timeIntervalSince1970)"',
                           'return Date()', 'return String(Date().timeIntervalSince1970)',
                           'let value = SHA256.hash(data: Data(Date().description.utf8))'):
            with self.subTest(expression=expression):
                self.assertEqual([row[1] for row in self.findings(f"func resetToken() {{\n    {expression}\n}}\n")], [2])

    def test_source_stays_reported_before_alias_conversion_and_return(self):
        source = """func resetToken() -> String {
    let observed = Date()
    let copied = observed
    let material = String(copied)
    return material
}
"""
        self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_source_stays_reported_before_helper_return(self):
        source = """func sessionToken() -> String {
    let observed = Date()
    return encode(observed)
}
"""
        self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_named_source_stays_reported_across_nested_function_uncertainty(self):
        source = """func sessionToken() -> String {
    let observed = Date()
    func identity(_ x: String) -> String { return x }
    return encode(observed)
}
"""
        self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_named_timing_value_keeps_conservative_security_context_warning(self):
        source = """func rejectsInvalidBearer() async throws {
    let started = Date()
    recordElapsed(started)
}
"""
        self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_conditional_overwrite_does_not_erase_predictable_origin(self):
        source = """func sessionToken() -> String {
    var observed = Date()
    if condition { observed = secureValue() }
    return encode(observed)
}
"""
        self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_later_and_conditional_assignments_retain_predictable_origins(self):
        for assignment in ('observed = Date()', 'if condition { observed = Date() }',
                           'observed += Date().timeIntervalSince1970'):
            with self.subTest(assignment=assignment):
                source = f"""func sessionToken() -> String {{
    var observed = initialValue()
    {assignment}
    return encode(observed)
}}
"""
                self.assertEqual([row[1] for row in self.findings(source)], [3])

    def test_predictable_alias_does_not_leak_into_sibling_function(self):
        source = """func observe() {
    let observed = Date()
}
func sessionToken() -> String {
    let observed = secureToken()
    return observed
}
"""
        self.assertEqual(self.findings(source), [])

    def test_tuple_subscript_and_unknown_helpers_keep_baseline_warnings(self):
        for statement in ('let (observed, spare) = (Date(), 0)',
                          'state[0] = Date()', 'seed(Date())',
                          'recordElapsed(Date().timeIntervalSince(started))'):
            with self.subTest(statement=statement):
                source = f"func sessionToken() {{\n    {statement}\n}}\n"
                self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_discarded_security_material_remains_suspicious(self):
        for statement in ('_ = String(Date().timeIntervalSince1970)',
                          '_ = bearerToken(Date())',
                          '_ = build { return Date() }',
                          '_ = build { state[0] = Date() }',
                          '_ = read(); state[0] = Date()',
                          '_ = "value-\\(Date().timeIntervalSince1970)"'):
            with self.subTest(statement=statement):
                source = f"func sessionToken() {{\n    {statement}\n}}\n"
                self.assertEqual([row[1] for row in self.findings(source)], [2])

    def test_existing_weak_random_fixtures_remain_effective(self):
        buggy = REPO_ROOT / "test-suite/swift/security_randomness_buggy/Tokens.swift"
        clean = REPO_ROOT / "test-suite/swift/security_randomness_clean/Tokens.swift"
        self.assertEqual([row[1] for row in self.findings(buggy.read_text())], [5, 9, 13, 14, 18, 22, 23])
        self.assertEqual(self.findings(clean.read_text()), [])


class JVMArchiveDataflowTests(unittest.TestCase):
    """Archive names reach actual destinations under value-specific root proofs."""

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="jvm-archive-", dir=artifacts))

    @staticmethod
    def program(language, body, helper=""):
        signature = ("void unpack(ZipEntry entry, HttpServletRequest request, boolean enabled, Path destination)" if language == "java" else
                     "fun unpack(entry: ZipEntry, request: HttpServletRequest, enabled: Boolean, destination: Path)")
        return ("import java.nio.file.Path;\nimport java.nio.file.Paths;\nimport java.nio.file.Files;\n"
                "import java.io.File;\nimport java.io.FileOutputStream;\nimport java.io.RandomAccessFile;\n"
                "import java.util.zip.ZipEntry;\nimport java.util.zip.ZipFile;\n"
                "import javax.servlet.http.HttpServletRequest;\nclass ArchiveProbe {\n" + helper + "\n" +
                signature + " {\n" + body + "\n}\n}\n")

    @staticmethod
    def cases(language):
        path = "Path" if language == "java" else "var"
        string = "String" if language == "java" else "var"
        name = "entry.getName()" if language == "java" else "entry.name"
        root = path + ' root = Paths.get("/srv/out").toAbsolutePath().normalize();\n'
        source = path + ' target = root.resolve(' + name + ');\n'
        canonical = source.replace(');', ').normalize();')
        reject = 'throw new IllegalArgumentException("outside");' if language == "java" else 'throw IllegalArgumentException("outside");'
        guard = 'if (!target.startsWith(root)) { ' + reject + ' }\n'
        unsafe = 'Files.writeString(target, "data"); // expect-finding\n'
        safe = 'Files.writeString(target, "data");\n'
        identity = ('Path safeDestination(Path value) { return value; }' if language == "java" else
                    'fun safeDestination(value: Path): Path { return value }')
        checked = (('Path checked(Path root, String name) {\n' if language == "java" else
                    'fun checked(root: Path, name: String): Path {\n') +
                   path + ' target = root.resolve(name).normalize();\n' + guard + 'return target;\n}')
        checked_sink = checked.replace('Path checked(', 'void checked(').replace('): Path {', ') {').replace(
            'return target;', unsafe.rstrip())
        untrusted_root = root.replace('"/srv/out"', 'request.getParameter("root")')
        cases = [
            ("direct_destination", root + source + unsafe, ""),
            ("construction_only", root + source, ""),
            ("identity_helper_name_is_not_proof", root + source +
             'Files.writeString(safeDestination(target), "data"); // expect-finding\n', identity),
            ("unknown_helper_name_is_not_proof", root + source +
             'Files.writeString(safeDestination(target), "data"); // expect-finding\n', ""),
            ("literal_overwrite", root + source + 'target = Paths.get("/srv/out/fixed");\n' + safe, ""),
            ("one_branch_overwrite", root + source + 'if (enabled) { target = Paths.get("/srv/out/fixed"); }\n' + unsafe, ""),
            ("both_branches_overwrite", root + source +
             'if (enabled) { target = Paths.get("/srv/out/a"); } else { target = Paths.get("/srv/out/b"); }\n' + safe, ""),
            ("normalization_alone", root + canonical + unsafe, ""),
            ("same_target_rejecting_guard", root + canonical + guard + safe, ""),
            ("positive_guard", root + canonical + 'if (target.startsWith(root)) {\n' + safe + '}\n', ""),
            ("fallthrough_guard", root + canonical + 'if (!target.startsWith(root)) { audit(); }\n' + unsafe, ""),
            ("post_sink_guard", root + canonical + unsafe + guard, ""),
            ("conditional_guard", root + canonical + 'if (enabled) {\n' + guard + '}\n' + unsafe, ""),
            ("wrong_receiver_guard", root + canonical + path + ' audit = root.resolve("fixed").normalize();\n' +
             guard.replace('!target.', '!audit.') + unsafe, ""),
            ("target_reassigned_after_guard", root + canonical + guard + 'target = root.resolve(' + name + ');\n' + unsafe, ""),
            ("immutable_alias_guard", root + canonical + path + ' alias = target;\n' +
             guard.replace('!target.', '!alias.') + safe, ""),
            ("alias_reassigned_before_guard", root + canonical + path + ' alias = target;\n'
             'alias = root.resolve("fixed").normalize();\n' + guard.replace('!target.', '!alias.') + unsafe, ""),
            ("target_reassigned_before_alias_guard", root + canonical + path + ' alias = target;\n'
             'target = root.resolve(' + name + ');\n' + guard.replace('!target.', '!alias.') + unsafe, ""),
            ("alias_created_before_target_guard", root + canonical + path + ' alias = target;\n' + guard +
             safe.replace('(target,', '(alias,'), ""),
            ("checked_helper_trusted_root", root + path + ' target = checked(root, ' + name + ');\n' + safe, checked),
            ("checked_helper_attacker_root", untrusted_root + path + ' target = checked(root, ' + name + ');\n' + unsafe, checked),
            ("checked_sink_attacker_root", untrusted_root + 'checked(root, ' + name + ');\n', checked_sink),
            ("checked_sink_trusted_root", root + 'checked(root, ' + name + ');\n', checked_sink.replace(' // expect-finding', '')),
            ("direct_attacker_root", untrusted_root + canonical + guard + unsafe, ""),
            ("trusted_actual_guard_root", untrusted_root + canonical +
             'root = Paths.get("/srv/out").toAbsolutePath().normalize();\n' + guard + safe, ""),
            ("request_only_not_archive_rule", root + source.replace(name, 'request.getParameter("name")') + safe, ""),
            ("copy_source_only", root + source + 'Files.copy(target, root.resolve("fixed"));\n', ""),
            ("copy_destination", root + source + 'Files.copy(root.resolve("fixed"), target); // expect-finding\n', ""),
            ("move_destination", root + source + 'Files.move(root.resolve("fixed"), target); // expect-finding\n', ""),
            ("content_argument", root + 'Files.writeString(root.resolve("fixed"), ' + name + ');\n', ""),
            ("output_stream_destination", root + source +
             ('new ' if language == "java" else '') + 'FileOutputStream(target.toFile()); // expect-finding\n', ""),
            ("readonly_random_access", root + source +
             ('new ' if language == "java" else '') + 'RandomAccessFile(target.toFile(), "r");\n', ""),
            ("writable_random_access", root + source +
             ('new ' if language == "java" else '') + 'RandomAccessFile(target.toFile(), "rw"); // expect-finding\n', ""),
            ("contained_parent_preparation", root + canonical + guard + 'Files.createDirectories(target.getParent());\n' + safe, ""),
            ("contained_parent_write_is_not_proven", root + canonical + guard +
             'Files.writeString(target.getParent(), "data"); // expect-finding\n', ""),
            ("contained_parent_nonrecursive_mkdir", root + canonical + guard +
             'Files.createDirectory(target.getParent()); // expect-finding\n', ""),
            ("twice_parent_preparation", root + canonical + guard +
             'Files.createDirectories(target.getParent().getParent()); // expect-finding\n', ""),
            ("canonical_string_separator_guard", root + string + ' base = root.toFile().getCanonicalPath();\n' +
             string + ' target = root.resolve(' + name + ').toFile().getCanonicalPath();\n' +
             guard.replace('startsWith(root)', 'startsWith(base + File.separator)') +
             ('new ' if language == "java" else '') + 'FileOutputStream(target);\n', ""),
            ("canonical_string_unsafe_prefix", root + string + ' base = root.toFile().getCanonicalPath();\n' +
             string + ' target = root.resolve(' + name + ').toFile().getCanonicalPath();\n' +
             guard.replace('startsWith(root)', 'startsWith(base)') +
             ('new ' if language == "java" else '') + 'FileOutputStream(target); // expect-finding\n', ""),
            ("literal_entry_constructor", root +
             ('ZipEntry local = new ' if language == "java" else 'val local = ') + 'ZipEntry("fixed");\n' +
             source.replace(name, 'local.getName()') + safe, ""),
            ("tainted_entry_constructor", root +
             ('ZipEntry local = new ' if language == "java" else 'val local = ') + 'ZipEntry(' + name + ');\n' +
             source.replace(name, 'local.getName()') + unsafe, ""),
        ]
        if language == "kotlin":
            cases.append(("require_guard", root + canonical + 'require(target.startsWith(root))\n' + safe, ""))
        return cases

    def scan(self, language, name, source):
        from ubs_core.java_detectors import archive_extraction

        path = self.root / (language + "-" + name + (".java" if language == "java" else ".kt"))
        path.write_text(source, encoding="utf-8")
        findings = list(archive_extraction.find([path], language=language, rule_id=language + ".security.archive-extraction"))
        return path, findings

    def test_value_root_and_destination_semantics(self):
        for language in ("java", "kotlin"):
            for name, body, helper in self.cases(language):
                with self.subTest(language=language, case=name):
                    source = self.program(language, body, helper)
                    _, findings = self.scan(language, name, source)
                    expected = [number for number, line in enumerate(source.splitlines(), 1) if "// expect-finding" in line]
                    self.assertEqual([row[1] for row in findings], expected, findings)

    def test_original_archive_fixtures_at_actual_sinks(self):
        from ubs_core.java_detectors import archive_extraction

        for language, relative, expected in (
                ("java", "java/security/ArchiveExtractionBuggy.java", [17, 20, 21, 31, 34]),
                ("java", "java/security/ArchiveExtractionClean.java", []),
                ("kotlin", "kotlin/archive_extraction_buggy/zip_slip.kt", [12, 14, 16, 27, 34]),
                ("kotlin", "kotlin/archive_extraction_clean/zip_slip_safe.kt", [])):
            with self.subTest(path=relative):
                findings = list(archive_extraction.find([REPO_ROOT / "test-suite" / relative],
                    language=language, rule_id=language + ".security.archive-extraction"))
                self.assertEqual([row[1] for row in findings], expected, findings)

    def test_archive_identity_selected_helper_and_iteration(self):
        for language in ("java", "kotlin"):
            helper = ("ZipEntry relay(ZipEntry value) { return value; }" if language == "java" else
                      "fun relay(value: ZipEntry): ZipEntry { return value }")
            body = ("ZipEntry forwarded = relay(entry);" if language == "java" else "val forwarded = relay(entry)")
            body += '\nFiles.writeString(Paths.get("/srv/out").resolve(forwarded.getName()), "data"); // expect-finding\n'
            source = self.program(language, body, helper)
            _, findings = self.scan(language, "entry-helper", source)
            self.assertEqual([row[1] for row in findings], [number for number, line in enumerate(source.splitlines(), 1)
                                                         if "// expect-finding" in line])
        source = self.program("kotlin", 'val zip = ZipFile("archive.zip")\n'
            'for (item in zip.entries()) {\n'
            'Files.writeString(Paths.get("/srv/out").resolve(item.name), "data"); // expect-finding\n}\n')
        _, findings = self.scan("kotlin", "for-loop", source)
        expected = [number for number, line in enumerate(source.splitlines(), 1) if "// expect-finding" in line]
        self.assertEqual([row[1] for row in findings], expected, findings)

    def test_suppression_belongs_to_the_actual_sink(self):
        for language in ("java", "kotlin"):
            _, body, helper = self.cases(language)[0]
            rule = language + ".security.archive-extraction"
            for owner, marker, expected in (
                    ("source", "ubs:ignore[" + rule + "]", True),
                    ("sink", "ubs:ignore[" + rule + "]", False),
                    ("sink", "ubs:ignore[unrelated.rule]", True)):
                with self.subTest(language=language, owner=owner, marker=marker):
                    changed = body.replace("// expect-finding", "// " + marker) if owner == "sink" else body.replace(
                        ');\nFiles.writeString', '); // ' + marker + '\nFiles.writeString')
                    _, findings = self.scan(language, "suppressed-" + owner + str(expected), self.program(language, changed, helper))
                    self.assertEqual(len(findings), int(expected), findings)

    def test_annotated_request_root_is_not_a_trusted_helper_argument(self):
        for language in ("java", "kotlin"):
            body, helper = next((body, helper) for name, body, helper in self.cases(language)
                                if name == "checked_helper_attacker_root")
            source = self.program(language, body.replace('request.getParameter("root")', 'rootName'), helper)
            source = source.replace("Path destination", "@RequestParam String rootName") if language == "java" else source.replace(
                "destination: Path", "@RequestParam rootName: String")
            _, findings = self.scan(language, "annotated-root", source)
            expected = [number for number, line in enumerate(source.splitlines(), 1) if "// expect-finding" in line]
            self.assertEqual([row[1] for row in findings], expected, findings)

    def test_unrelated_entry_types_do_not_become_archive_sources(self):
        for language in ("java", "kotlin"):
            _, body, _ = self.cases(language)[0]
            source = self.program(language, body).replace("import java.util.zip.ZipEntry;", "import example.ZipEntry;")
            _, findings = self.scan(language, "unrelated-entry", source)
            self.assertEqual(findings, [])

    def test_unsupported_archive_state_is_partial_and_keeps_independent_findings(self):
        from ubs_core.java_detectors import archive_extraction
        from ubs_core.taint_flow import AnalysisLimit

        for language in ("java", "kotlin"):
            _, body, _ = self.cases(language)[0]
            source = self.program(language, body + '\nexternal(entry);\n')
            path = self.root / ("unknown-state." + ("java" if language == "java" else "kt"))
            path.write_text(source, encoding="utf-8")
            findings = []
            with self.assertRaisesRegex(AnalysisLimit, "archive state escapes"):
                findings.extend(archive_extraction.find([path], language=language))
            self.assertEqual([row[1] for row in findings], [number for number, line in enumerate(source.splitlines(), 1)
                                                         if "// expect-finding" in line], findings)
            engine = archive_extraction.ArchiveEngine(path, self.program(language, body))
            engine.budget.remaining = 0
            with self.assertRaises(AnalysisLimit):
                engine.analyze()

    def test_malformed_or_unsupported_files_keep_independent_supported_findings(self):
        from ubs_core.java_detectors import archive_extraction

        for language in ("java", "kotlin"):
            _, body, _ = self.cases(language)[0]
            source = self.program(language, body)
            supported, expected = self.scan(language, "supported", source)
            invalid = self.root / ("malformed." + ("java" if language == "java" else "kt"))
            invalid.write_text(source + "{", encoding="utf-8")
            findings = []
            with self.assertRaisesRegex(ValueError, "incomplete"):
                findings.extend(archive_extraction.find([invalid, supported], language=language))
            self.assertEqual(findings, expected)

    def test_source_to_actual_sink_witness(self):
        from ubs_core.java_detectors import archive_extraction

        _, body, _ = self.cases("java")[0]
        source = self.program("java", body)
        path, _ = self.scan("java", "witness", source)
        facts = archive_extraction.ArchiveEngine(path, source).analyze()
        sink = next(number for number, line in enumerate(source.splitlines(), 1) if "// expect-finding" in line)
        origin = next(number for number, line in enumerate(source.splitlines(), 1) if "entry.getName()" in line)
        self.assertEqual(list(facts), [sink])
        for fact in facts.values():
            for trace in fact:
                self.assertEqual((trace.evidence[0].line, trace.evidence[0].kind), (origin, "source"))
                self.assertEqual((trace.evidence[-1].line, trace.evidence[-1].kind), (sink, "sink"))

    @unittest.skipUnless(os.environ.get("UBS_JVM_ARCHIVE_E2E") == "1",
                         "set UBS_JVM_ARCHIVE_E2E=1 for actual CLI scans")
    def test_module_and_runner_json_sarif_and_partial_status(self):
        for language in ("java", "kotlin"):
            rule = language + ".security.archive-extraction"
            selected_cases = {name: (body, helper) for name, body, helper in self.cases(language)}
            unsafe, helper = selected_cases["identity_helper_name_is_not_proof"]
            clean, clean_helper = selected_cases["checked_helper_trusted_root"]
            cases = (("unsafe", unsafe, helper, False), ("clean", clean, clean_helper, False),
                     ("partial", unsafe + "\nexternal(entry);\n", helper, True))
            for label, body, helper, partial in cases:
                directory = self.root / (language + "-" + label + "-cli")
                directory.mkdir()
                source = self.program(language, body, helper)
                path = directory / ("ArchiveProbe.java" if language == "java" else "ArchiveProbe.kt")
                path.write_text(source, encoding="utf-8")
                expected = [number for number, line in enumerate(source.splitlines(), 1) if "// expect-finding" in line]
                env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_AUTO_UPDATE="1", UBS_ENABLE_AUTO_UPDATE="0",
                           UBS_NO_CACHE="1", ENABLE_UV_TOOLS="0", CI="1", NO_COLOR="1",
                           XDG_CACHE_HOME=str(directory / "cache"), XDG_CONFIG_HOME=str(directory / "config"),
                           XDG_DATA_HOME=str(directory / "data"))
                for surface in ("module", "runner"):
                    for format_ in ("json", "sarif"):
                        with self.subTest(language=language, case=label, surface=surface, format=format_):
                            entry = (REPO_ROOT / "modules" / ("ubs-" + language + ".sh")
                                     if surface == "module" else REPO_ROOT / "ubs")
                            command = ("bash", str(entry), "--only=4" if surface == "module" else "--only=" + language,
                                       "--format=" + format_, "--ci", str(path))
                            started = time.monotonic()
                            proc = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=180, env=env)
                            output = directory / (surface + "-" + format_)
                            output.with_suffix(".stdout").write_text(proc.stdout, encoding="utf-8")
                            output.with_suffix(".stderr").write_text(proc.stderr, encoding="utf-8")
                            output.with_suffix(".command.json").write_text(json.dumps({
                                "command": command, "exit": proc.returncode, "seconds": time.monotonic() - started,
                                "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                            }, indent=2), encoding="utf-8")
                            context = f"exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
                            self.assertEqual(proc.returncode, 2 if partial else int(bool(expected)), context)
                            try:
                                report = json.loads(proc.stdout)
                            except json.JSONDecodeError as error:
                                self.fail(f"Invalid scanner JSON: {error}\n{context}")
                            if format_ == "json":
                                self.assertEqual(report["status"], "partial" if partial else "ok", context)
                                rule_key = "rule" if surface == "module" else "rule_id"
                                rows = [row for row in report.get("findings", []) if row[rule_key] == rule]
                                self.assertEqual([(row["line"], row["severity"]) for row in rows],
                                                 [(line, "critical") for line in expected], context)
                                for row in rows:
                                    self.assertEqual(Path(row["path" if surface == "module" else "file"]).resolve(), path, context)
                                    self.assertIn("archive filesystem destination", row["message"], context)
                                totals = report if surface == "module" else report["totals"]
                                self.assertEqual((totals["critical"], totals["warning"]), (len(expected), 0), context)
                            else:
                                rows = [row for run in report["runs"] for row in run.get("results", []) if row["ruleId"] == rule]
                                sites = [row["locations"][0]["physicalLocation"] for row in rows]
                                self.assertEqual([(site["region"]["startLine"], row["level"]) for site, row in zip(sites, rows)],
                                                 [(line, "error") for line in expected], context)
                                for site in sites:
                                    self.assertEqual(sarif_location_path(site["artifactLocation"]["uri"], directory).resolve(), path, context)
                                invocations = [item for run in report["runs"] for item in run.get("invocations", [])]
                                if partial:
                                    self.assertTrue(invocations, context)
                                    self.assertTrue(all(item["executionSuccessful"] is False for item in invocations), context)
                                else:
                                    self.assertTrue(all(item.get("executionSuccessful") is not False for item in invocations), context)


@unittest.skipUnless(os.environ.get("UBS_SPRING_SQL_E2E") == "1",
                     "set UBS_SPRING_SQL_E2E=1 for actual Spring SQL CLI scans")
class SpringSqlPublicTests(unittest.TestCase):
    """The SQL text and bound values have different roles at Spring sinks."""

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / "spring-sql-public"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="run-", dir=artifacts))

    @staticmethod
    def programs(language, clean):
        fixtures = (
            ("ListProbe", "org.springframework.jdbc.core.JdbcOperations",
             'jdbc.queryForList(sql, request.getParameter("id"));',
             '"SELECT id FROM users WHERE id = ?"'),
            ("NamedProbe", "org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations",
             'jdbc.queryForList(sql, java.util.Map.of("id", request.getParameter("id")));',
             '"SELECT id FROM users WHERE id = :id"'),
            ("ExecuteProbe", "org.springframework.jdbc.core.JdbcTemplate",
             'jdbc.execute(sql);', '"CREATE TABLE example (id integer)"'),
        )
        result = []
        for name, api, call, literal in fixtures:
            value = literal if clean else 'request.getParameter("query")'
            imports = 'import jakarta.servlet.http.HttpServletRequest;\nimport ' + api + ';\n'
            receiver = api.rsplit(".", 1)[-1]
            if language == "java":
                text = (imports + 'class ' + name + ' {\n'
                        '  void run(HttpServletRequest request, ' + receiver + ' jdbc) {\n'
                        '    String sql = ' + value + ';\n    ' + call + '\n  }\n}\n')
                suffix, line = ".java", 6
            else:
                text = (imports + 'fun run(request: HttpServletRequest, jdbc: ' + receiver + ') {\n'
                        '    val sql = ' + value + ';\n    ' + call + '\n}\n')
                suffix, line = ".kt", 5
            result.append((name + suffix, text, line))
        return result

    def test_module_and_runner_exact_sql_sites_and_partial_results(self):
        for language in ("java", "kotlin"):
            rule = language + ".security.sql-injection"
            for label in ("unsafe", "clean", "partial"):
                directory = self.root / (language + "-" + label)
                directory.mkdir()
                programs = self.programs(language, label == "clean")
                expected = [] if label == "clean" else sorted(
                    (name, rule, line, 5, "critical") for name, _text, line in programs)
                for name, source, _line in programs:
                    (directory / name).write_text(source, encoding="utf-8")
                if label == "partial":
                    # A broken selected neighbor must not erase the three
                    # independently supported findings or claim a clean scan.
                    suffix = ".java" if language == "java" else ".kt"
                    broken = programs[0][1].replace("ListProbe", "Broken") + "{\n"
                    (directory / ("Broken" + suffix)).write_text(broken, encoding="utf-8")
                env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_AUTO_UPDATE="1",
                           UBS_ENABLE_AUTO_UPDATE="0", UBS_NO_CACHE="1", ENABLE_UV_TOOLS="0",
                           CI="1", NO_COLOR="1", UBS_CACHE_DIR=str(directory / "cache"),
                           XDG_CACHE_HOME=str(directory / "xdg-cache"),
                           XDG_CONFIG_HOME=str(directory / "config"), XDG_DATA_HOME=str(directory / "data"))
                for surface in ("module", "runner"):
                    for format_ in ("json", "sarif"):
                        case = "-".join((language, label, surface, format_))
                        with self.subTest(case=case):
                            entry = (REPO_ROOT / "modules" / ("ubs-" + language + ".sh")
                                     if surface == "module" else REPO_ROOT / "ubs")
                            selection = ("--only=" + ("4" if language == "java" else "13")
                                         if surface == "module" else "--only=" + language)
                            command = ["bash", str(entry), selection, "--format=" + format_, "--ci", str(directory)]
                            print("[spring-sql-" + case + "] RUN", flush=True)
                            started = time.monotonic()
                            proc = subprocess.run(command, cwd=directory, env=env, capture_output=True,
                                                  text=True, timeout=180)
                            elapsed = time.monotonic() - started
                            output = directory / (surface + "-" + format_)
                            output.with_suffix(".stdout").write_text(proc.stdout, encoding="utf-8")
                            output.with_suffix(".stderr").write_text(proc.stderr, encoding="utf-8")
                            sources = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                       for path in directory.glob("*.java" if language == "java" else "*.kt")}
                            tools = {path: hashlib.sha256((REPO_ROOT / path).read_bytes()).hexdigest()
                                     for path in ("ubs", "modules/helpers/ubs_core/analyzers/taint_java_sql.py",
                                                  "modules/helpers/ubs_core/analyzers/taint_kotlin_sql.py")}
                            output.with_suffix(".receipt.json").write_text(json.dumps({
                                "case": case, "command": command, "exit": proc.returncode, "seconds": elapsed,
                                "sources": sources, "tools": tools, "python": sys.version,
                                "ast_grep": shutil.which("ast-grep"),
                            }, indent=2), encoding="utf-8")
                            context = f"{command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
                            self.assertEqual(proc.returncode, 2 if label == "partial" else int(bool(expected)), context)
                            try:
                                report = json.loads(proc.stdout)
                            except json.JSONDecodeError as error:
                                self.fail(f"Invalid scanner JSON: {error}\n{context}")
                            if format_ == "json":
                                self.assertEqual(report["status"], "partial" if label == "partial" else "ok", context)
                                rows = report.get("findings", [])
                                actual = []
                                for row in rows:
                                    path = Path(row["path" if surface == "module" else "file"])
                                    self.assertEqual(path.resolve().parent, directory, context)
                                    actual.append((path.name, row["rule" if surface == "module" else "rule_id"],
                                                   row["line"], row["col"], row["severity"]))
                                    evidence = row["extras"]["taint_path"]
                                    self.assertEqual((evidence[0]["kind"], evidence[0]["line"]),
                                                     ("source", row["line"] - 1), context)
                                    self.assertEqual((evidence[-1]["kind"], evidence[-1]["line"]),
                                                     ("sink", row["line"]), context)
                                totals = report if surface == "module" else report["totals"]
                                self.assertEqual((totals["critical"], totals["warning"], totals["info"]),
                                                 (len(expected), 0, 0), context)
                            else:
                                actual = []
                                for run in report["runs"]:
                                    for row in run.get("results", []):
                                        location = row["locations"][0]["physicalLocation"]
                                        path = sarif_location_path(location["artifactLocation"]["uri"], directory).resolve()
                                        self.assertEqual(path.parent, directory, context)
                                        self.assertEqual(row["level"], "error", context)
                                        actual.append((path.name, row["ruleId"], location["region"]["startLine"],
                                                       location["region"]["startColumn"], "critical"))
                                        self.assertTrue(row.get("codeFlows"), context)
                                invocations = [item for run in report["runs"] for item in run.get("invocations", [])]
                                if label == "partial":
                                    self.assertTrue(invocations, context)
                                    self.assertTrue(all(item["executionSuccessful"] is False for item in invocations), context)
                                else:
                                    self.assertTrue(all(item.get("executionSuccessful") is not False for item in invocations), context)
                            self.assertEqual(sorted(actual), expected, context)
                            print(f"[spring-sql-{case}] PASS ({elapsed:.3f}s)", flush=True)


class JVMOutboundDataflowTests(unittest.TestCase):
    """An HTTP destination is a value, not all text in a nearby statement."""

    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp(prefix="ubs-jvm-outbound-", dir="/tmp"))

    @staticmethod
    def program(language, body, helper="", fields=""):
        signature = ("void handle(HttpServletRequest request, boolean enabled)" if language == "java" else
                     "fun handle(request: HttpServletRequest, enabled: Boolean)")
        return ("import java.net.URI;\nimport java.net.URL;\nimport java.net.http.HttpRequest;\n"
                "import java.util.Set;\nimport javax.servlet.http.HttpServletRequest;\nclass OutboundProbe {\n" +
                fields + "\n" + helper + "\n" + signature + " {\n" + body + "}\n}\n")

    @staticmethod
    def cases(language):
        declaration = "String" if language == "java" else "var"
        uri = "URI" if language == "java" else "var"
        reject = 'throw new IllegalArgumentException("blocked");' if language == "java" else 'throw IllegalArgumentException("blocked");'
        source = declaration + ' target = request.getParameter("url");\n'
        parsed = uri + ' target = URI.create(request.getParameter("url"));\n'
        safe = 'client.get(target);\n'
        unsafe = 'client.get(target); // expect-finding\n'
        scheme = '"https".equals(target.getScheme())' if language == "java" else 'target.scheme == "https"'
        host = '"api.example.com".equals(target.getHost())' if language == "java" else 'target.host == "api.example.com"'
        guard = 'if (!(' + scheme + ') || !(' + host + ')) { ' + reject + ' }\n'
        identity = ('String safeURL(String value) { return value; }' if language == "java" else
                    'fun safeURL(value: String): String { return value }')
        constant = ('String endpoint(String value) { return "https://api.example.com"; }' if language == "java" else
                    'fun endpoint(value: String): String { return "https://api.example.com" }')
        origin = ('String endpoint() { return request.getParameter("url"); }' if language == "java" else
                  'fun endpoint(): String { return request.getParameter("url") }')
        validating = (('String endpoint(String raw) {\n' if language == "java" else
                       'fun endpoint(raw: String): String {\n') + parsed.replace('request.getParameter("url")', 'raw') +
                      guard + 'return target.toString();\n}')
        cases = [
            ("direct", source + unsafe, ""),
            ("identity_safe_name", source + 'client.get(safeURL(target)); // expect-finding\n', identity),
            ("renamed_identity", source + 'client.get(relay(target)); // expect-finding\n', identity.replace("safeURL", "relay")),
            ("constant_helper_discards_input", 'client.get(endpoint(request.getParameter("url")));\n', constant),
            ("helper_returns_request", 'client.get(endpoint()); // expect-finding\n', origin),
            ("unknown_safe_named_helper", 'client.get(validateOutboundUrl(request.getParameter("url"))); // expect-finding\n', ""),
            ("constant_overwrite", source + 'target = "https://api.example.com";\n' + safe, ""),
            ("conditional_constant_overwrite", source + 'if (enabled) { target = "https://api.example.com"; }\n' + unsafe, ""),
            ("both_branches_overwrite", source + 'if (enabled) { target = "https://api.example.com"; } else { target = "https://hooks.example.com"; }\n' + safe, ""),
            ("full_guard", parsed + guard + safe, ""),
            ("scheme_only_guard", parsed + 'if (!(' + scheme + ')) { ' + reject + ' }\n' + unsafe, ""),
            ("host_only_guard", parsed + 'if (!(' + host + ')) { ' + reject + ' }\n' + unsafe, ""),
            ("unsafe_host_suffix", parsed + guard.replace(host, 'target.getHost().endsWith("example.com")') + unsafe, ""),
            ("fallthrough_guard", parsed + guard.replace(reject, 'log("blocked");') + unsafe, ""),
            ("unrelated_uri_guard", parsed + uri + ' audit = URI.create("https://api.example.com");\n' +
             guard.replace("target.", "audit.") + unsafe, ""),
            ("reassignment_after_guard", parsed + guard + 'target = URI.create(request.getParameter("other"));\n' + unsafe, ""),
            ("guarded_alias", parsed + guard + uri + ' alias = target;\nclient.get(alias);\n', ""),
            ("alias_before_guard", parsed + uri + ' alias = target;\n' + guard + 'client.get(alias);\n', ""),
            ("positive_branch_guard", parsed + 'if (' + scheme + ' && ' + host + ') {\n' + safe + '} else {\n' + unsafe + '}\n', ""),
            ("real_helper_validation", 'client.get(endpoint(request.getParameter("url")));\n', validating),
            ("renamed_real_helper", 'client.get(ordinary(request.getParameter("url")));\n', validating.replace("endpoint", "ordinary")),
            ("helper_partial_validation", 'client.get(endpoint(request.getParameter("url"))); // expect-finding\n', validating.replace(guard, 'if (!(' + scheme + ')) { ' + reject + ' }\n')),
            ("resolve_overrides_authority", uri + ' target = URI.create("https://api.example.com/").resolve(request.getParameter("url"));\n' + unsafe, ""),
            ("resolve_invalidates_guard", parsed + guard + 'target = target.resolve(request.getParameter("other"));\n' + unsafe, ""),
            ("resolve_then_validate", uri + ' target = URI.create("https://api.example.com/").resolve(request.getParameter("url"));\n' + guard + safe, ""),
            ("string_change_invalidates_guard", parsed + guard + 'client.get("https://" + target.toString()); // expect-finding\n', ""),
            ("helper_unknown_transformation", parsed + guard + 'client.get(transform(target.toString())); // expect-finding\n',
             ('String transform(String value) { return mystery(value); }' if language == "java" else
              'fun transform(value: String): String { return mystery(value) }')),
            ("direct_open_stream", 'new URL(request.getParameter("url")).openStream(); // expect-finding\n' if language == "java" else
             'URL(request.getParameter("url")).openStream(); // expect-finding\n', ""),
            ("request_body_is_not_destination", 'restTemplate.postForObject("https://api.example.com", request.getParameter("payload"), String.class);\n', ""),
            ("post_destination_is_first_argument", 'restTemplate.postForObject(request.getParameter("url"), "fixed", String.class); // expect-finding\n', ""),
            ("uri_path_query_are_not_destination", uri + ' target = ' + ('new ' if language == "java" else '') +
             'URI("https", null, "api.example.com", -1, request.getParameter("path"), request.getParameter("query"), null);\n' + safe, ""),
            ("uri_component_host_is_destination", uri + ' target = ' + ('new ' if language == "java" else '') +
             'URI("https", null, request.getParameter("host"), -1, "/", null, null);\n' + unsafe, ""),
            ("uri_component_port_is_destination", uri + ' target = ' + ('new ' if language == "java" else '') +
             'URI("https", null, "api.example.com", parseInt(request.getParameter("port")), "/", null, null);\n' + unsafe, ""),
            ("uri_null_host_path_can_supply_authority", uri + ' target = ' + ('new ' if language == "java" else '') +
             'URI("https", null, null, -1, request.getParameter("path"), null, null);\n' + unsafe, ""),
            ("uri_null_authority_path_can_supply_authority", uri + ' target = ' + ('new ' if language == "java" else '') +
             'URI("https", null, request.getParameter("path"), null, null);\n' + unsafe, ""),
            ("uri_short_null_host_path_can_supply_authority", uri + ' target = ' + ('new ' if language == "java" else '') +
             'URI("https", null, request.getParameter("path"), null);\n' + unsafe, ""),
            ("uri_unknown_host_path_can_supply_authority", uri + ' target = ' + ('new ' if language == "java" else '') +
             'URI("https", host, request.getParameter("path"), null);\n' + unsafe, ""),
            ("inert_check_comment", source + '// URI.create(target); getHost(); getScheme(); throw\n' + unsafe, ""),
        ]
        if language == "kotlin":
            cases.extend([
                ("template_change_invalidates_guard", parsed + guard + 'client.get("https://$target"); // expect-finding\n', ""),
                ("named_url_operand", source + 'client.get(body = "fixed", urlString = target); // expect-finding\n', ""),
            ])
        return cases

    def check_source(self, language, name, text):
        from ubs_core.java_detectors import ssrf_outbound_url

        path = self.root / (language + "-" + name + (".java" if language == "java" else ".kt"))
        path.write_text(text, encoding="utf-8")
        rows = list(ssrf_outbound_url.find([path], language=language, rule_id=language + ".security.ssrf-outbound-url"))
        expected = [number for number, line in enumerate(text.splitlines(), 1) if "// expect-finding" in line]
        self.assertEqual([(Path(row[0]), row[1], row[2]) for row in rows], [(path, line, 1) for line in expected], rows)
        return path, expected

    def test_value_and_control_flow(self):
        for language in ("java", "kotlin"):
            for name, body, helper in self.cases(language):
                with self.subTest(language=language, case=name):
                    self.check_source(language, name, self.program(language, body, helper))

    def test_builder_destination_state(self):
        for language in ("java", "kotlin"):
            builder = "HttpRequest.Builder" if language == "java" else "var"
            request = "HttpRequest" if language == "java" else "var"
            clean = builder + ' builder = HttpRequest.newBuilder(URI.create("https://api.example.com"));\n'
            unsafe = builder + ' builder = HttpRequest.newBuilder(URI.create(request.getParameter("url")));\n'
            badbuild = 'builder.build(); // expect-finding\n'
            cases = [
                ("header_is_not_destination", clean + 'builder.header("X-Value", request.getParameter("value"));\nbuilder.build();\n'),
                ("fluent_header_is_not_destination", request + ' outgoing = HttpRequest.newBuilder(URI.create("https://api.example.com"))\n.header("X-Value", request.getParameter("value")).build();\nclient.send(outgoing, handler);\n'),
                ("body_is_not_destination", clean + 'builder.POST(HttpRequest.BodyPublishers.ofString(request.getParameter("body")));\nbuilder.build();\n'),
                ("destination_survives_headers", unsafe + 'builder.header("X-Value", "fixed");\n' + badbuild),
                ("destination_overwrite", unsafe + 'builder.uri(URI.create("https://api.example.com"));\nbuilder.build();\n'),
                ("unsafe_destination_mutation", clean + 'builder.uri(URI.create(request.getParameter("url")));\n' + badbuild),
                ("conditional_mutation", unsafe + 'if (enabled) { builder.uri(URI.create("https://api.example.com")); }\n' + badbuild),
                ("alias_mutation", clean + builder + ' alias = builder;\nalias.uri(URI.create(request.getParameter("url")));\n' + badbuild),
                ("alias_overwrite", unsafe + builder + ' alias = builder;\nalias.uri(URI.create("https://api.example.com"));\nbuilder.build();\n'),
                ("fluent_alias_mutation", clean + builder + ' alias = builder;\nalias.header("X-Value", "fixed").uri(URI.create(request.getParameter("url")));\n' + badbuild),
                ("copied_builder_is_distinct", unsafe + builder + ' copy = builder.copy();\ncopy.uri(URI.create("https://api.example.com"));\n' + badbuild + 'copy.build();\n'),
                ("copy_retains_destination", unsafe + builder + ' copy = builder.copy();\nbuilder.uri(URI.create("https://api.example.com"));\ncopy.build(); // expect-finding\n'),
                ("request_is_immutable_snapshot", clean + request + ' outgoing = builder.build();\nbuilder.uri(URI.create(request.getParameter("url")));\nclient.send(outgoing, handler);\n' + badbuild),
                ("request_snapshot_retains_destination", unsafe + request + ' outgoing = builder.build(); // expect-finding\nbuilder.uri(URI.create("https://api.example.com"));\nclient.send(outgoing, handler); // expect-finding\n'),
                ("send_async", unsafe + 'client.sendAsync(builder.build(), handler); // expect-finding\n'),
                ("joined_receiver_overwrite", clean.replace(' builder =', ' first =') +
                 unsafe.replace(' builder =', ' second =') + builder + ' selected = first;\n' +
                 'if (enabled) { selected = first; } else { selected = second; }\n' +
                 'selected.uri(URI.create("https://api.example.com"));\nselected.build();\n' +
                 'second.build(); // expect-finding\n'),
                ("other_joined_alias_stays_weak", clean.replace(' builder =', ' first =') +
                 unsafe.replace(' builder =', ' second =') + builder + ' selected = first;\n' +
                 builder + ' other = second;\n' +
                 'if (enabled) { selected = first; other = second; } else { selected = second; other = first; }\n' +
                 'selected.uri(URI.create("https://api.example.com"));\nselected.build();\n' +
                 'other.build(); // expect-finding\n'),
            ]
            for name, body in cases:
                with self.subTest(language=language, case=name):
                    self.check_source(language, name, self.program(language, body))

    def test_factory_and_allowlist_identity(self):
        for language in ("java", "kotlin"):
            fields = ('private static final Set<String> HOSTS = Set.of("api.example.com");' if language == "java" else
                      'private val HOSTS = setOf("api.example.com")')
            reject = 'throw new IllegalArgumentException();' if language == "java" else 'throw IllegalArgumentException();'
            parsed = ('URI' if language == "java" else 'var') + ' target = URI.create(request.getParameter("url"));\n'
            guard = ('if (!"https".equals(target.getScheme()) || !HOSTS.contains(target.getHost()))' if language == "java" else
                     'if (target.scheme != "https" || target.host !in HOSTS)') + ' { ' + reject + ' }\n'
            clean = self.program(language, parsed + guard + 'client.get(target);\n', fields=fields)
            with self.subTest(language=language, case="verified_host_set"):
                self.check_source(language, "host_set", clean)
            unsafe = clean.replace('client.get(target);', 'client.get(target); // expect-finding')
            for name, text in (
                ("foreign_uri_import", unsafe.replace('import java.net.URI;', 'import example.URI;')),
                ("local_uri_factory", unsafe.replace(parsed, ('Object URI = factory;\n' if language == "java" else
                                                              'val URI = factory;\n') + parsed)),
                ("field_uri_factory", unsafe.replace(fields, fields + ('\nObject URI;' if language == "java" else '\nval URI: Factory'))),
                ("local_host_set", unsafe.replace(parsed, ('Set<String> HOSTS = requestHosts;\n' if language == "java" else
                                                           'val HOSTS = requestHosts;\n') + parsed)),
                ("mutated_host_set", unsafe.replace(parsed, 'HOSTS.add(request.getParameter("host"));\n' + parsed)),
                ("foreign_set_factory", unsafe.replace('import java.util.Set;', 'import example.Set;')),
            ):
                with self.subTest(language=language, case=name):
                    self.check_source(language, name, text)

    def test_original_ssrf_fixtures(self):
        from ubs_core.java_detectors import ssrf_outbound_url

        for language, name, expected in (
            ("java", "java/security/SsrfBuggy.java", [20, 21, 26, 31, 36, 43, 50]),
            ("java", "java/security/SsrfClean.java", []),
            ("kotlin", "kotlin/ssrf_buggy/RequestUrls.kt", [20, 25]),
            ("kotlin", "kotlin/ssrf_clean/RequestUrlsSafe.kt", []),
        ):
            with self.subTest(path=name):
                rows = list(ssrf_outbound_url.find([REPO_ROOT / "test-suite" / name], language=language,
                                                  rule_id=language + ".security.ssrf-outbound-url"))
                self.assertEqual([row[1] for row in rows], expected, rows)

    def test_annotated_parameters_are_scoped_sources(self):
        for language in ("java", "kotlin"):
            for annotation in ("RequestParam", "RequestHeader", "QueryParam", "PathVariable", "CookieValue"):
                signature = ("void annotated(@" + annotation + " String target)" if language == "java" else
                             "fun annotated(@" + annotation + " target: String)")
                helper = signature + ' {\nclient.get(target); // expect-finding\n}\n'
                body = ('String' if language == "java" else 'val') + ' target = "https://api.example.com";\nclient.get(target);\n'
                with self.subTest(language=language, annotation=annotation):
                    self.check_source(language, "annotated-" + annotation, self.program(language, body, helper))

    def test_unsupported_state_and_budget_are_explicit(self):
        from ubs_core.java_detectors import ssrf_outbound_url
        from ubs_core.taint_flow import AnalysisLimit

        cases = (
            ('restTemplate.getForObject("https://{host}/", String.class, request.getParameter("host"));', ""),
            ('HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("https://api.example.com"));\n'
             'change(builder, request.getParameter("url"));\nbuilder.build();',
             'void change(HttpRequest.Builder builder, String target) { builder.uri(URI.create(target)); }'),
            ('HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("https://api.example.com"));\n'
             'unknown(builder, request.getParameter("url"));\nbuilder.build();', ""),
            ('switch (request.getParameter("url")) { default: client.get(request.getParameter("other")); }', ""),
        )
        for index, (body, helper) in enumerate(cases):
            with self.subTest(case=index):
                path = self.root / ("unsupported-" + str(index) + ".java")
                path.write_text(self.program("java", body, helper), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    list(ssrf_outbound_url.find([path]))
        engine = ssrf_outbound_url.SSRFEngine(self.root / "budget.java", self.program("java",
            'client.get(request.getParameter("url"));'))
        engine.budget.remaining = 0
        with self.assertRaises(AnalysisLimit):
            engine.analyze()

    def test_deferred_kotlin_request_initializers_are_incomplete(self):
        """tz17: deferred blocks can read fields after a request handler writes."""
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        imports = ('import org.springframework.http.RequestEntity\n'
                   'import okhttp3.Request\n')
        requests = (
            'RequestEntity.get(destination!!).build()',
            'org.springframework.http.RequestEntity.post(destination!!).header("X", "fixed").build()',
            'Request.Builder().url(destination!!.toString()).build()',
            'HttpRequest.newBuilder(destination!!).build()',
        )
        wrappers = ('lazy { %s }', 'lazy(LazyThreadSafetyMode.NONE) { %s }',
                    'kotlin.lazy { %s }', '{ %s }',
                    'lazy { if (enabled) { %s } else { null } }')
        for request in requests:
            for wrapper in wrappers:
                for assignment in ('=', 'by') if not wrapper.startswith('{') else ('=',):
                    fields = ('var destination: URI? = null\nval enabled: Boolean = true\nval later '
                              + assignment + ' '
                              + wrapper % request + '\n')
                    text = imports + self.program('kotlin',
                        'destination = URI.create(request.getParameter("url"))\n', fields=fields)
                    with self.subTest(request=request, wrapper=wrapper, assignment=assignment):
                        with self.assertRaisesRegex(ValueError, 'class initialization.*incomplete'):
                            SSRFEngine(self.root / 'deferred.kt', text).analyze()

        aliases = (
            ('import org.springframework.http.RequestEntity as Entity\n',
             'lazy { Entity.get(destination!!).build() }'),
            ('import org.springframework.http.RequestEntity\nimport kotlin.lazy as defer\n',
             'defer { RequestEntity.get(destination!!).build() }'),
        )
        for imports, expression in aliases:
            text = imports + self.program('kotlin',
                'destination = URI.create(request.getParameter("url"))\n',
                fields='var destination: URI? = null\nval later by ' + expression + '\n')
            with self.subTest(imports=imports):
                with self.assertRaisesRegex(ValueError, 'class initialization.*incomplete'):
                    SSRFEngine(self.root / 'import-alias.kt', text).analyze()

    def test_generic_kotlin_deferred_request_initializers_are_incomplete(self):
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        requests = ('RequestEntity.get(destination!!).build()',
                    'RequestEntity.post(destination!!).header("X", "fixed").build()')
        wrappers = ('lazy<RequestEntity<Void>> { %s }',
                    'lazy<RequestEntity<Void>>(LazyThreadSafetyMode.NONE) { %s }',
                    'kotlin.lazy<RequestEntity<Void>> { %s }')
        for request in requests:
            for wrapper in wrappers:
                for assignment in ('=', 'by'):
                    fields = ('var destination: URI? = null\nval later ' + assignment + ' '
                              + wrapper % request + '\n')
                    text = 'import org.springframework.http.RequestEntity\n' + self.program(
                        'kotlin', 'destination = URI.create(request.getParameter("url"))\n', fields=fields)
                    with self.subTest(request=request, wrapper=wrapper, assignment=assignment):
                        with self.assertRaisesRegex(ValueError, 'class initialization.*incomplete'):
                            SSRFEngine(self.root / 'generic-deferred.kt', text).analyze()

    def test_client_builders_do_not_become_request_initializers(self):
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        kotlin_fields = (
            'val client by lazy { OkHttpClient.Builder().build() }',
            'val client by lazy<OkHttpClient> { OkHttpClient.Builder().build() }',
            'val client = lazy { OkHttpClient.Builder().build() }',
            'val client = { OkHttpClient.Builder().build() }',
            'val client by lazy { WebClient.builder().build() }',
            'val client by lazy { HttpClient.newBuilder().build() }',
            'val settings = Settings.builder().build()',
            'val client by lazy { OkHttpClient.Builder().build() }\n'
            'val fixed = RequestEntity.get(fixedUrl).build()',
            'val client by lazy {\nval unused = RequestEntity.get(fixedUrl)\n'
            'OkHttpClient.Builder().build()\n}',
            'val client by lazy {\n// RequestEntity.get(destination!!).build()\n'
            'OkHttpClient.Builder().build()\n}',
            'val example = "lazy { RequestEntity.get(destination!!).build() }"',
        )
        for index, fields in enumerate(kotlin_fields):
            fields = 'val fixedUrl = URI.create("https://api.example.com")\n' + fields
            imports = ('import org.springframework.http.RequestEntity\n'
                       'import okhttp3.OkHttpClient\n'
                       'import org.springframework.web.reactive.function.client.WebClient\n'
                       'import java.net.http.HttpClient\n')
            text = imports + self.program(
                'kotlin', 'request.getHeader("X-Request-ID")\n', fields=fields)
            with self.subTest(fields=fields):
                self.assertEqual(SSRFEngine(self.root / f'client-{index}.kt', text).analyze(), {})

        for fields in ('private static final Settings settings = Settings.builder().build();',
                       'private static final Object[] clients = { Settings.builder().build() };'):
            text = self.program('java', 'request.getHeader("X-Request-ID");', fields=fields)
            with self.subTest(java=fields):
                self.assertEqual(SSRFEngine(self.root / 'client.java', text).analyze(), {})

    def test_deferred_kotlin_initializers_report_partial_in_json_and_sarif(self):
        imports = ('import org.springframework.http.RequestEntity\n'
                   'import okhttp3.OkHttpClient\n')
        cases = (
            ('request', 'val later by lazy<RequestEntity<Void>> { RequestEntity.get(destination!!).build() }', True),
            ('client', 'val client by lazy<OkHttpClient> { OkHttpClient.Builder().build() }', False),
        )
        for name, declaration, partial in cases:
            directory = self.root / ('deferred-' + name + '-cli')
            directory.mkdir()
            fields = 'var destination: URI? = null\n' + declaration + '\n'
            text = imports + self.program(
                'kotlin', 'destination = URI.create(request.getParameter("url"))\n', fields=fields)
            path = directory / 'DeferredProbe.kt'
            path.write_text(text, encoding='utf-8')
            for surface in ('module', 'runner'):
                for format_ in ('json', 'sarif'):
                    with self.subTest(case=name, surface=surface, format=format_):
                        entry = REPO_ROOT / ('modules/ubs-kotlin.sh' if surface == 'module' else 'ubs')
                        command = (str(entry), '--only=4' if surface == 'module' else '--only=kotlin',
                                   '--format=' + format_, '--ci', str(path))
                        started = time.monotonic()
                        proc = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=180,
                                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1', UBS_NO_AUTO_UPDATE='1',
                                                       UBS_NO_CACHE='1', UBS_KEEP_TEMP='1', UBS_ALLOW_PARTIAL='0',
                                                       UBS_ALLOW_NO_SCAN='0', UBS_PYTHON=sys.executable,
                                                       TMPDIR=str(directory), ENABLE_UV_TOOLS='0'))
                        label = surface + '-' + format_
                        (directory / (label + '.stdout')).write_text(proc.stdout, encoding='utf-8')
                        (directory / (label + '.stderr')).write_text(proc.stderr, encoding='utf-8')
                        (directory / (label + '.command.json')).write_text(json.dumps({
                            'command': command, 'exit': proc.returncode, 'seconds': time.monotonic() - started,
                            'source_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                        }, indent=2), encoding='utf-8')
                        context = f'exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}'
                        self.assertEqual(proc.returncode, 2 if partial else 0, context)
                        report = json.loads(proc.stdout)
                        rule = 'kotlin.security.ssrf-outbound-url'
                        if format_ == 'json':
                            self.assertEqual(report['status'], 'partial' if partial else 'ok', context)
                            if partial:
                                error = report if surface == 'module' else report['failed_modules'][0]
                                self.assertEqual(error['module_error'], 'ANALYZER_ERROR', context)
                                self.assertIn('class initialization', error['message'], context)
                            records = report.get('findings', [])
                            key = 'rule' if surface == 'module' else 'rule_id'
                            self.assertFalse(any(row[key] == rule for row in records), context)
                        else:
                            invocations = [item for run in report['runs'] for item in run.get('invocations', [])]
                            if partial:
                                self.assertTrue(invocations, context)
                                for invocation in invocations:
                                    self.assertIs(invocation['executionSuccessful'], False, context)
                                self.assertIn('class initialization', proc.stdout, context)
                            else:
                                self.assertFalse(any(item.get('executionSuccessful') is False
                                                     for item in invocations), context)
                            records = [row for run in report['runs'] for row in run.get('results', [])]
                            self.assertFalse(any(row.get('ruleId') == rule for row in records), context)

    def test_module_and_runner_json_sarif(self):
        for language in ("java", "kotlin"):
            for name, body, helper in self.cases(language):
                if name not in {"identity_safe_name", "real_helper_validation"}:
                    continue
                text = self.program(language, body, helper)
                directory = self.root / (language + "-" + name + "-cli")
                directory.mkdir()
                path = directory / ("OutboundProbe.java" if language == "java" else "OutboundProbe.kt")
                path.write_text(text, encoding="utf-8")
                expected = [number for number, line in enumerate(text.splitlines(), 1) if "// expect-finding" in line]
                for surface in ("module", "runner"):
                    for format_ in ("json", "sarif"):
                        with self.subTest(language=language, case=name, surface=surface, format=format_):
                            entry = (REPO_ROOT / "modules" / ("ubs-" + language + ".sh")
                                     if surface == "module" else REPO_ROOT / "ubs")
                            command = (str(entry), "--only=4" if surface == "module" else "--only=" + language,
                                       "--format=" + format_, "--ci", str(path))
                            started = time.monotonic()
                            proc = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=180,
                                                  env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_AUTO_UPDATE="1",
                                                           UBS_NO_CACHE="1", ENABLE_UV_TOOLS="0"))
                            label = surface + "-" + format_
                            (directory / (label + ".stdout")).write_text(proc.stdout, encoding="utf-8")
                            (directory / (label + ".stderr")).write_text(proc.stderr, encoding="utf-8")
                            (directory / (label + ".command.json")).write_text(json.dumps({
                                "command": command, "exit": proc.returncode, "seconds": time.monotonic() - started,
                                "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                            }, indent=2), encoding="utf-8")
                            context = f"exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
                            self.assertEqual(proc.returncode, int(bool(expected)), context)
                            try:
                                report = json.loads(proc.stdout)
                            except json.JSONDecodeError as error:
                                self.fail(f"Invalid scanner JSON: {error}\n{context}")
                            rule = language + ".security.ssrf-outbound-url"
                            if format_ == "json":
                                records = report.get("findings", []) if surface == "runner" else report["findings"]
                                key = "rule_id" if surface == "runner" else "rule"
                                actual = [(row[key], row["line"], row["severity"]) for row in records]
                                self.assertEqual(actual, [(rule, line, "critical") for line in expected], context)
                                totals = report["totals"] if surface == "runner" else report
                                self.assertEqual((totals["critical"], totals["warning"]), (len(expected), 0), context)
                            else:
                                records = [row for run in report["runs"] for row in run.get("results", [])]
                                unexpected = [row for row in records if row.get("ruleId") != rule
                                              and row.get("level", "warning") in {"error", "warning"}]
                                self.assertEqual(unexpected, [], context)
                                actual = [(row["ruleId"], row["locations"][0]["physicalLocation"]["region"]["startLine"],
                                           row["level"]) for row in records if row["ruleId"] == rule]
                                self.assertEqual(actual, [(rule, line, "error") for line in expected], context)


class JVMHeaderDataflowTests(unittest.TestCase):
    """Header safety belongs to the value and branch, never a helper's name."""

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite/artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="jvm-header-flow-", dir=artifacts))

    @staticmethod
    def cases(language):
        declaration = "String" if language == "java" else "var"
        thrown = 'throw new IllegalArgumentException("bad");' if language == "java" else 'throw IllegalArgumentException("bad");'
        source = declaration + ' value = request.getParameter("value");\n'
        unsafe = 'response.setHeader("X-Value", value); // expect-finding\n'
        safe = 'response.setHeader("X-Value", value);\n'
        guard = 'if (value.contains("\\r") || value.contains("\\n")) { ' + thrown + ' }\n'
        identity = ('String safeHeaderValue(String raw) { return raw; }' if language == "java" else
                    'fun safeHeaderValue(raw: String): String { return raw }')
        strip = ('String clean(String raw) { return raw.replace("\\r", "").replace("\\n", ""); }'
                 if language == "java" else
                 'fun clean(raw: String): String { return raw.replace("\\r", "").replace("\\n", "") }')
        recursive = ('String relay(String raw, boolean repeat) { if (repeat) return relay(raw, false); return raw; }'
                     if language == "java" else
                     'fun relay(raw: String, repeat: Boolean): String { if (repeat) return relay(raw, false); return raw }')
        writer = ('void write(String raw, HttpServletResponse response) {\n' if language == "java" else
                  'fun write(raw: String, response: HttpServletResponse) {\n')
        writer += 'response.setHeader("X-Value", raw); // expect-finding\n}\n'
        cases = [
            ("direct", source + unsafe, ""),
            ("safe_name_identity", declaration + ' value = safeHeaderValue(request.getParameter("value"));\n' + unsafe, identity),
            ("renamed_identity", declaration + ' value = identity(request.getParameter("value"));\n' + unsafe,
             identity.replace("safeHeaderValue", "identity")),
            ("recursive_identity", declaration + ' value = relay(request.getParameter("value"), enabled);\n' + unsafe, recursive),
            ("selected_helper_sink", 'write(request.getParameter("value"), response);\n', writer),
            ("selected_helper_safe_argument", 'write(request.getParameter("value").replace("\\r", "").replace("\\n", ""), response);\n',
             writer.replace(" // expect-finding", "")),
            ("constant_overwrite", source + 'value = "fixed";\n' + safe, ""),
            ("branch_overwrite", source + 'if (enabled) { value = "fixed"; }\n' + unsafe, ""),
            ("both_branches_overwrite", source + 'if (enabled) { value = "first"; } else { value = "second"; }\n' + safe, ""),
            ("real_reject", source + guard + safe, ""),
            ("partial_reject", source + 'if (value.contains("\\r")) { ' + thrown + ' }\n' + unsafe, ""),
            ("fallthrough_check", source + 'if (value.contains("\\r") || value.contains("\\n")) { log("bad"); }\n' + unsafe, ""),
            ("different_value_check", source + declaration + ' other = request.getParameter("other");\n' +
             guard.replace("value.contains", "other.contains") + unsafe, ""),
            ("rebound_after_guard", source + guard + 'value = request.getParameter("other");\n' + unsafe, ""),
            ("guarded_branch_only", source + 'if (!value.contains("\\r") && !value.contains("\\n")) {\n' +
             safe + '} else {\n' + unsafe + '}\n', ""),
            ("helper_real_strip", declaration + ' value = clean(request.getParameter("value"));\n' + safe, strip),
            ("inline_real_strip", source + 'value = value.replace("\\r", "").replace("\\n", "");\n' + safe, ""),
            ("strip_one_character", source + 'value = value.replace("\\r", "");\n' + unsafe, ""),
            ("replace_first_is_not_safe", source + 'value = value.replaceFirst("[\\r\\n]", "");\n' + unsafe, ""),
            ("unrelated_strip_argument", source + 'response.setHeader("X-Value".replace("\\r", "").replace("\\n", ""), value); // expect-finding\n', ""),
            ("partial_strip_in_helper", declaration + ' value = clean(request.getParameter("value"));\n' + unsafe,
             strip.replace('.replace("\\n", "")', "")),
            ("sanitized_and_raw_concat", source + 'value = value.replace("\\r", "").replace("\\n", "") + request.getParameter("other");\n' + unsafe, ""),
            ("guard_then_control_concat", source + guard + 'value = value + "\\r\\n";\n' + unsafe, ""),
            ("guard_then_control_append", source + guard + 'value += "\\r\\n";\n' + unsafe, ""),
            ("guard_then_safe_prefix", source + guard + 'value = "prefix=" + value;\n' + safe, ""),
            ("encoded_value", source + 'value = URLEncoder.encode(value, StandardCharsets.UTF_8);\n' + safe, ""),
            ("unknown_safe_named_helper", declaration + ' value = sanitizeHeader(request.getParameter("value"));\n' + unsafe, ""),
            ("inert_guard_text", source + declaration + ' decoy = "\\r\\n throw return";\n' + unsafe, ""),
        ]
        if language == "java":
            cases.extend([
                ("indexof_reject", source + "if (value.indexOf('\\r') >= 0 || value.indexOf('\\n') >= 0) { " + thrown + " }\n" + safe, ""),
                ("regex_strip", source + 'value = value.replaceAll("[\\r\\n]", "");\n' + safe, ""),
                ("regex_reinserts_match", source + 'value = value.replaceAll("[\\r\\n]", "$0");\n' + unsafe, ""),
            ])
        else:
            cases.extend([
                ("require_reject", source + "require(!value.contains('\\r') && !value.contains('\\n'))\n" + safe, ""),
                ("named_header_arguments", source + 'response.header(value = value, name = "X-Value"); // expect-finding\n', ""),
                ("template_replacement_reintroduces_controls", source + 'val replacement = request.getParameter("other");\n' +
                 'value = value.replace("\\n", "").replace("\\r", "$replacement");\n' + unsafe, ""),
                ("braced_template_replacement_reintroduces_controls", source + 'val replacement = request.getParameter("other");\n' +
                 'value = value.replace("\\n", "").replace("\\r", "${replacement}");\n' + unsafe, ""),
            ])
        return cases

    @staticmethod
    def program(language, body, helper=""):
        imports = "\n".join((
            "import javax.servlet.http.HttpServletRequest;", "import javax.servlet.http.HttpServletResponse;",
            "import java.net.URLEncoder;", "import java.nio.charset.StandardCharsets;"))
        signature = ("void handle(HttpServletRequest request, HttpServletResponse response, boolean enabled)" if language == "java" else
                     "fun handle(request: HttpServletRequest, response: HttpServletResponse, enabled: Boolean)")
        if language == "kotlin" and "response.header(value =" in body:
            imports = imports.replace("javax.servlet.http.HttpServletResponse", "io.ktor.server.response.ApplicationResponse")
            imports += "\nimport io.ktor.server.response.header;"
            signature = signature.replace("HttpServletResponse", "ApplicationResponse")
        return imports + "\nclass HeaderProbe {\n" + helper + "\n" + signature + " {\n" + body + "}\n}\n"

    def test_value_and_control_flow(self):
        from ubs_core.java_detectors import header_injection

        for language in ("java", "kotlin"):
            for name, body, helper in self.cases(language):
                with self.subTest(language=language, case=name):
                    text = self.program(language, body, helper)
                    path = self.root / (language + "-" + name + (".java" if language == "java" else ".kt"))
                    path.write_text(text, encoding="utf-8")
                    rule = language + ".security.header-injection"
                    findings = list(header_injection.find([path], language=language, rule_id=rule))
                    expected = [number for number, line in enumerate(text.splitlines(), 1) if "// expect-finding" in line]
                    (path.with_suffix(path.suffix + ".result.json")).write_text(
                        json.dumps({"expected_lines": expected, "findings": findings}, default=str, indent=2), encoding="utf-8")
                    self.assertEqual([row[1] for row in findings], expected, findings)

    def test_original_header_fixtures(self):
        from ubs_core.java_detectors import header_injection

        cases = (
            ("java", "java/security/HeaderInjectionBuggy.java", [13, 18, 23, 30, 35, 40]),
            ("java", "java/security/HeaderInjectionClean.java", []),
            ("java", "java/security/HeaderInjectionMultilineBuggy.java", [9]),
            ("java", "java/security/HeaderInjectionMultilineClean.java", []),
            ("kotlin", "kotlin/header_injection_buggy/HeaderInjectionBuggy.kt", [22, 27, 32]),
            ("kotlin", "kotlin/header_injection_clean/HeaderInjectionClean.kt", []),
        )
        for language, relative, expected in cases:
            with self.subTest(path=relative):
                findings = list(header_injection.find([REPO_ROOT / "test-suite" / relative],
                                                     language=language, rule_id=language + ".security.header-injection"))
                self.assertEqual([row[1] for row in findings], expected, findings)

    def test_shadowed_encoder_does_not_confer_safety(self):
        from ubs_core.java_detectors import header_injection

        for language in ("java", "kotlin"):
            body = next(body for name, body, _ in self.cases(language) if name == "encoded_value")
            text = self.program(language, body).replace("import java.net.URLEncoder;", "")
            text += ('class URLEncoder { static String encode(String raw, Object charset) { return raw; } }\n'
                     if language == "java" else
                     'object URLEncoder { fun encode(raw: String, charset: Any): String { return raw } }\n')
            path = self.root / ("shadowed-encoder." + ("java" if language == "java" else "kt"))
            path.write_text(text, encoding="utf-8")
            hits = list(header_injection.find([path], language=language, rule_id=language + ".security.header-injection"))
            expected = [number for number, line in enumerate(text.splitlines(), 1) if 'response.setHeader(' in line]
            self.assertEqual([row[1] for row in hits], expected, hits)

    def test_unsupported_control_flow_is_explicit(self):
        from ubs_core.java_detectors import header_injection
        from ubs_core.taint_flow import AnalysisLimit

        text = self.program("java", 'String value = request.getParameter("value");\n'
                            'switch (value) { default: response.setHeader("X-Value", value); }')
        path = self.root / "unsupported.java"
        path.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            list(header_injection.find([path]))
        engine = header_injection.HeaderEngine(path, self.program("java",
            'response.setHeader("X-Value", request.getParameter("value"));'))
        engine.budget.remaining = 0
        with self.assertRaises(AnalysisLimit):
            engine.analyze()

    def test_module_and_runner_json_sarif(self):
        for language in ("java", "kotlin"):
            for name, body, helper in self.cases(language):
                positive = "safe_name_identity" if language == "java" else "template_replacement_reintroduces_controls"
                if name not in {positive, "constant_overwrite"}:
                    continue
                text = self.program(language, body, helper)
                directory = self.root / (language + "-" + name + "-cli")
                directory.mkdir()
                path = directory / ("HeaderProbe.java" if language == "java" else "HeaderProbe.kt")
                path.write_text(text, encoding="utf-8")
                expected = [number for number, line in enumerate(text.splitlines(), 1) if "// expect-finding" in line]
                for surface in ("module", "runner"):
                    for format_ in ("json", "sarif"):
                        with self.subTest(language=language, case=name, surface=surface, format=format_):
                            entry = (REPO_ROOT / "modules" / ("ubs-" + language + ".sh")
                                     if surface == "module" else REPO_ROOT / "ubs")
                            command = (str(entry), "--only=4" if surface == "module" else "--only=" + language,
                                       "--format=" + format_, "--ci", str(path))
                            started = time.monotonic()
                            proc = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=180,
                                                  env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_AUTO_UPDATE="1",
                                                           UBS_NO_CACHE="1", ENABLE_UV_TOOLS="0"))
                            label = surface + "-" + format_
                            (directory / (label + ".stdout")).write_text(proc.stdout, encoding="utf-8")
                            (directory / (label + ".stderr")).write_text(proc.stderr, encoding="utf-8")
                            (directory / (label + ".command.json")).write_text(json.dumps({
                                "command": command, "exit": proc.returncode, "seconds": time.monotonic() - started,
                                "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                            }, indent=2), encoding="utf-8")
                            context = f"exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
                            self.assertEqual(proc.returncode, int(bool(expected)), context)
                            try:
                                report = json.loads(proc.stdout)
                            except json.JSONDecodeError as error:
                                self.fail(f"Invalid scanner JSON: {error}\n{context}")
                            rule = language + ".security.header-injection"
                            if format_ == "json":
                                records = report.get("findings", []) if surface == "runner" else report["findings"]
                                key = "rule_id" if surface == "runner" else "rule"
                                actual = [(row[key], row["line"], row["severity"]) for row in records]
                                self.assertEqual(actual, [(rule, line, "critical") for line in expected], context)
                                totals = report["totals"] if surface == "runner" else report
                                self.assertEqual((totals["critical"], totals["warning"]), (len(expected), 0), context)
                            else:
                                records = [row for run in report["runs"] for row in run.get("results", [])]
                                actual = [(row["ruleId"], row["locations"][0]["physicalLocation"]["region"]["startLine"],
                                           row["level"]) for row in records]
                                self.assertEqual(actual, [(rule, line, "error") for line in expected], context)


class JVMRequestReceiverIdentityTests(unittest.TestCase):
    """Request provenance survives receiver renaming without blessing lookalikes."""

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite/artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="jvm-request-identity-", dir=artifacts))

    @staticmethod
    def cases(language, namespace):
        declaration = "String" if language == "java" else "var"
        typed_alias = "HttpServletRequest alias" if language == "java" else "val alias: HttpServletRequest"
        inferred_alias = "var alias" if language == "java" else "val alias"
        read = ("String read(HttpServletRequest selected) { return selected.getParameter(\"next\"); }"
                if language == "java" else
                "fun read(selected: HttpServletRequest): String { return selected.getParameter(\"next\") }")
        same = ("HttpServletRequest same(HttpServletRequest selected) { return selected; }"
                if language == "java" else
                "fun same(selected: HttpServletRequest): HttpServletRequest { return selected }")
        fake = ("static class Local { String getParameter(String key) { return \"/fixed\"; } }"
                if language == "java" else
                "class Local { fun getParameter(key: String): String { return \"/fixed\" } }")
        cases = [
            ("renamed_receiver", "HttpServletRequest", "incoming", "", 'incoming.getParameter("next")', "", True),
            ("conventional_receiver", "HttpServletRequest", "request", "", 'request.getParameter("next")', "", True),
            ("typed_alias", "HttpServletRequest", "incoming", typed_alias + " = incoming;\n",
             'alias.getParameter("next")', "", True),
            ("inferred_alias", "HttpServletRequest", "incoming", inferred_alias + " = incoming;\n",
             'alias.getParameter("next")', "", True),
            ("servlet_base", "ServletRequest", "incoming", "", 'incoming.getParameter("next")', "", True),
            ("helper_getter", "HttpServletRequest", "incoming", "", "read(incoming)", read, True),
            ("helper_receiver", "HttpServletRequest", "incoming", "", 'same(incoming).getParameter("next")', same, True),
            ("fully_qualified", namespace + ".servlet.http.HttpServletRequest", "incoming", "",
             'incoming.getParameter("next")', "", True),
            ("http_header", "HttpServletRequest", "incoming", "", 'incoming.getHeader("X-Next")', "", True),
            ("http_query", "HttpServletRequest", "incoming", "", "incoming.getQueryString()", "", True),
            ("fake_named_request", "Local", "request", "", 'request.getParameter("next")', fake, False),
            ("fake_renamed_request", "Local", "incoming", "", 'incoming.getParameter("next")', fake, False),
            ("shadowed_api", "HttpServletRequest", "request", "", 'request.getParameter("next")',
             fake.replace("Local", "HttpServletRequest"), False),
            ("fixed_literal", "HttpServletRequest", "incoming", "", '"/fixed"', "", False),
        ]
        for name, kind, receiver, prefix, expression, members, unsafe in cases:
            imports = (f"import {namespace}.servlet.http.HttpServletRequest;\n"
                       f"import {namespace}.servlet.ServletRequest;\n"
                       f"import {namespace}.servlet.http.HttpServletResponse;\n"
                       "import java.nio.file.Files;\nimport java.nio.file.Path;\n"
                       "import java.net.URI;\nimport java.net.http.HttpRequest;\n"
                       "import java.net.http.HttpClient;\nimport java.net.http.HttpResponse;\n")
            signature = (f"void handle({kind} {receiver}, HttpServletResponse response, HttpClient client) throws Exception"
                         if language == "java" else
                         f"fun handle({receiver}: {kind}, response: HttpServletResponse, client: HttpClient)")
            body = prefix + f"{declaration} value = {expression};\n"
            sinks = (
                ('response.sendRedirect(value);', "redirect"),
                ('response.setHeader("X-Value", value);', "header"),
                ('client.send(HttpRequest.newBuilder(URI.create(value)).build(), HttpResponse.BodyHandlers.discarding());', "ssrf"),
                ('Files.readString(Path.of(value));', "path"),
            )
            body += "\n".join(statement + (" // expect-" + policy if unsafe else "")
                              for statement, policy in sinks)
            yield name, imports + "class RequestProbe {\n" + members + "\n" + signature + " {\n" + body + "\n}\n}\n"

    def test_servlet_sources_bind_to_api_receivers(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        policies = (("redirect", RedirectEngine), ("header", HeaderEngine),
                    ("ssrf", SSRFEngine), ("path", Engine))
        observations = []
        for language in ("java", "kotlin"):
            for namespace in ("jakarta", "javax"):
                for name, text in self.cases(language, namespace):
                    path = self.root / f"{language}-{namespace}-{name}{'.java' if language == 'java' else '.kt'}"
                    path.write_text(text, encoding="utf-8")
                    for policy, engine in policies:
                        with self.subTest(language=language, namespace=namespace, case=name, policy=policy):
                            expected = [line for line, content in enumerate(text.splitlines(), 1)
                                        if "// expect-" + policy in content]
                            started = time.monotonic()
                            actual = sorted(engine(path, text).analyze())
                            observations.append({"language": language, "namespace": namespace,
                                                 "case": name, "policy": policy,
                                                 "source_sha256": hashlib.sha256(text.encode()).hexdigest(),
                                                 "expected_lines": expected, "actual_lines": actual,
                                                 "elapsed_s": time.monotonic() - started})
                            self.assertEqual(actual, expected)
        (self.root / "observations.json").write_text(json.dumps(observations, indent=2), encoding="utf-8")

    @classmethod
    def servlet_bodies(cls, language, namespace):
        """Real Servlet body readers expose contents, not availability metadata.

        These expectations follow the Servlet/JDK contracts independently of
        the scanner. readLine/readAllBytes return body data; ready/available
        report boolean/numeric state and do not return the request's text.
        https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/ServletRequest.html
        https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/io/BufferedReader.html
        https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/io/InputStream.html
        """
        original = dict(cls.cases(language, namespace))["renamed_receiver"]
        original = ("import java.io.BufferedReader;\nimport java.io.InputStream;\n"
                    "import java.io.InputStreamReader;\nimport java.io.StringReader;\n"
                    "import java.nio.charset.StandardCharsets;\nimport java.sql.Statement;\n" + original)
        original = original.replace("HttpClient client)", "HttpClient client, Statement statement)").replace(
            "client: HttpClient)", "client: HttpClient, statement: Statement)")
        original = original.replace("Files.readString(Path.of(value)); // expect-path",
            "Files.readString(Path.of(value)); // expect-path\n"
            'statement.executeQuery("SELECT * FROM accounts WHERE name = \'" + value + "\'"); // expect-sql')
        getter = 'incoming.getParameter("next")'
        declaration = "String value" if language == "java" else "var value"

        def probe(expression, *, prefix="", members="", unsafe=True):
            result = original.replace(getter, expression).replace(declaration + " = ", prefix + declaration + " = ")
            result = result.replace("class RequestProbe {", "class RequestProbe {\n" + members)
            return result if unsafe else re.sub(r" // expect-(?:redirect|header|ssrf|path|sql)", "", result)

        yield "reader_line", probe("incoming.getReader().readLine()")
        alias = "BufferedReader body" if language == "java" else "val body: BufferedReader"
        yield "reader_alias", probe("body.readLine()", prefix=alias + " = incoming.getReader();\n")
        helper = ("BufferedReader same(BufferedReader selected) { return selected; }" if language == "java" else
                  "fun same(selected: BufferedReader): BufferedReader { return selected }")
        yield "reader_helper_return", probe("same(incoming.getReader()).readLine()", members=helper)
        helper = ("String read(BufferedReader selected) throws Exception { return selected.readLine(); }"
                  if language == "java" else
                  "fun read(selected: BufferedReader): String { return selected.readLine() }")
        yield "reader_helper_consume", probe("read(incoming.getReader())", members=helper)
        yield "reader_transform", probe("incoming.getReader().readLine().trim()")
        constructor = "new String" if language == "java" else "String"
        yield "stream_bytes", probe(constructor + "(incoming.getInputStream().readAllBytes(), StandardCharsets.UTF_8)")
        alias = "InputStream body" if language == "java" else "val body: InputStream"
        yield "stream_alias", probe(constructor + "(body.readAllBytes(), StandardCharsets.UTF_8)",
            prefix=alias + " = incoming.getInputStream();\n")
        helper = ("InputStream same(InputStream selected) { return selected; }" if language == "java" else
                  "fun same(selected: InputStream): InputStream { return selected }")
        yield "stream_helper_return", probe(constructor +
            "(same(incoming.getInputStream()).readAllBytes(), StandardCharsets.UTF_8)", members=helper)
        yield "servlet_base_body", probe("incoming.getReader().readLine()").replace(
            "HttpServletRequest incoming", "ServletRequest incoming").replace(
            "incoming: HttpServletRequest", "incoming: ServletRequest")
        yield "reader_ready", probe("java.lang.String.valueOf(incoming.getReader().ready())", unsafe=False)
        yield "reader_mark_supported", probe("java.lang.String.valueOf(incoming.getReader().markSupported())", unsafe=False)
        yield "stream_available", probe("java.lang.String.valueOf(incoming.getInputStream().available())", unsafe=False)
        yield "stream_mark_supported", probe("java.lang.String.valueOf(incoming.getInputStream().markSupported())", unsafe=False)
        fixed = "new BufferedReader(new StringReader(\"/fixed\"))" if language == "java" else "BufferedReader(StringReader(\"/fixed\"))"
        yield "fixed_reader", probe(fixed + ".readLine()", unsafe=False)
        fake = ('static class Local { BufferedReader getReader() { return new BufferedReader(new StringReader("/fixed")); } }'
                if language == "java" else
                'class Local { fun getReader(): BufferedReader { return BufferedReader(StringReader("/fixed")) } }')
        yield "lookalike_request", probe("incoming.getReader().readLine()", members=fake, unsafe=False).replace(
            "HttpServletRequest incoming", "Local incoming").replace("incoming: HttpServletRequest", "incoming: Local")
        yield "reassigned_value", probe('"/fixed"', prefix=declaration + "Before = incoming.getReader().readLine();\n", unsafe=False)
        yield "grouped_reader", probe("(incoming.getReader()).readLine()")
        yield "grouped_reader_metadata", probe("java.lang.String.valueOf((incoming.getReader()).ready())", unsafe=False)
        prefix = "new " if language == "java" else ""
        yield "wrapped_stream_reader", probe(prefix + "BufferedReader(" + prefix +
            "InputStreamReader(incoming.getInputStream(), StandardCharsets.UTF_8)).readLine()")
        array_size = ".length" if language == "java" else ".size"
        yield "byte_array_size", probe("java.lang.String.valueOf(incoming.getInputStream().readAllBytes()" + array_size + ")", unsafe=False)
        overwritten = probe("incoming.getReader().readLine()", unsafe=False)
        yield "overwritten_value", overwritten.replace(
            declaration + " = incoming.getReader().readLine();", declaration +
            ' = incoming.getReader().readLine();\nvalue = "/fixed";')
        yield "reader_header_controls_removed", probe('incoming.getReader().readLine().replace("\\r", "").replace("\\n", "")').replace(
            "// expect-header", "// controls removed")
        fake_consumer = ('interface LocalReader { String ready(String value); }' if language == "java" else
                         'interface LocalReader { fun ready(value: String): String }')
        lookalike = probe("given.ready(incoming.getReader().readLine())", members=fake_consumer)
        yield "custom_consumer_name", lookalike.replace("Statement statement)", "Statement statement, LocalReader given)").replace(
            "statement: Statement)", "statement: Statement, given: LocalReader)")
        if language == "kotlin":
            yield "reader_property", probe("incoming.reader.readLine()")
            yield "stream_property", probe("String(incoming.inputStream.readAllBytes(), StandardCharsets.UTF_8)")
            yield "reader_native_member_extension", probe("body.readLine()",
                prefix="val body: BufferedReader = incoming.getReader();\n") + (
                '\nfun BufferedReader.readLine(): String { return "/fixed" }\n')
            yield "stream_native_member_extension", probe("String(body.readAllBytes(), StandardCharsets.UTF_8)",
                prefix="val body: InputStream = incoming.getInputStream();\n") + (
                '\nfun InputStream.readAllBytes(): ByteArray { return byteArrayOf(47, 111, 107) }\n')
            yield "reader_native_metadata_extension", probe("java.lang.String.valueOf(body.ready())",
                prefix="val body: BufferedReader = incoming.getReader();\n", unsafe=False) + (
                '\nfun BufferedReader.ready(): String { return this.readLine() }\n')

    def test_servlet_request_bodies_preserve_value_and_metadata(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.analyzers import taint_java_sql, taint_kotlin_sql
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        policies = (("redirect", RedirectEngine), ("header", HeaderEngine),
                    ("ssrf", SSRFEngine), ("path", Engine), ("sql", None))
        observations = []
        for language in ("java", "kotlin"):
            for namespace in ("jakarta", "javax"):
                for name, text in self.servlet_bodies(language, namespace):
                    path = self.root / f"body-{language}-{namespace}-{name}{'.java' if language == 'java' else '.kt'}"
                    path.write_text(text, encoding="utf-8")
                    for policy, engine in policies:
                        with self.subTest(language=language, namespace=namespace, case=name, policy=policy):
                            expected = [line for line, content in enumerate(text.splitlines(), 1)
                                        if "// expect-" + policy in content]
                            started = time.monotonic()
                            actual, error = [], None
                            try:
                                if engine is not None:
                                    actual = sorted(engine(path, text).analyze())
                                else:
                                    module = taint_java_sql if language == "java" else taint_kotlin_sql
                                    actual = sorted(row["line"] for row in module.analyze_source(path, text))
                            except Exception as exc:
                                error = f"{type(exc).__name__}: {exc}"
                            observations.append({"language": language, "namespace": namespace,
                                "case": name, "policy": policy, "source_sha256": hashlib.sha256(text.encode()).hexdigest(),
                                "expected_lines": expected, "actual_lines": actual, "error": error,
                                "elapsed_s": time.monotonic() - started})
                            self.assertIsNone(error)
                            self.assertEqual(actual, expected)
        (self.root / "body-observations.json").write_text(json.dumps(observations, indent=2), encoding="utf-8")
        print(f"[jvm-servlet-bodies] {self.root}", flush=True)

    @classmethod
    def servlet_body_protocols(cls, language):
        original = dict(cls.servlet_bodies(language, "jakarta"))["reader_line"]
        for name, expression in (("lazy_lines", "incoming.getReader().lines().findFirst().orElse(\"/fixed\")"),
                                 ("buffer_write", "java.lang.String.valueOf(incoming.getReader().read(buffer))"),
                                 ("single_character", "java.lang.String.valueOf(incoming.getReader().read())"),
                                 ("handle_string", "java.lang.String.valueOf(incoming.getReader())"),
                                 ("handle_concat", '\"reader=\" + incoming.getReader()'),
                                 ("fluent_consumer", ("new " if language == "java" else "") + "String(buffer)")):
            text = original.replace("incoming.getReader().readLine()", expression)
            if name in {"buffer_write", "fluent_consumer"}:
                text = text.replace("String value =", "char[] buffer = new char[32];\nString value =") if language == "java" else (
                    text.replace("var value =", "val buffer = CharArray(32);\nvar value ="))
            if name == "fluent_consumer":
                declaration = "String value" if language == "java" else "var value"
                text = text.replace(declaration + " =", "consumer.self().fill(incoming.getReader(), buffer);\n" + declaration + " =")
                contract = ("interface Consumer { Consumer self(); void fill(BufferedReader body, char[] buffer) throws Exception; }"
                            if language == "java" else
                            "interface Consumer { fun self(): Consumer; fun fill(body: BufferedReader, buffer: CharArray) }")
                text = text.replace("class RequestProbe {", "class RequestProbe {\n" + contract)
                text = text.replace("Statement statement)", "Statement statement, Consumer consumer)").replace(
                    "statement: Statement)", "statement: Statement, consumer: Consumer)")
            yield name, text

        if language == "kotlin":
            source = dict(cls.servlet_bodies(language, "jakarta"))["reader_alias"]
            source = source.replace("body.readLine()", "java.lang.String.valueOf(body.read(buffer))").replace(
                "var value =", "val buffer = CharArray(32);\nvar value =")
            source += "\nfun BufferedReader.read(buffer: CharArray): Int { return 0 }\n"
            yield "native_buffer_extension", source

    def test_servlet_body_protocol_boundaries_remain_explicit(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.analyzers import taint_java_sql, taint_kotlin_sql
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        observations = []
        for language in ("java", "kotlin"):
            for name, text in self.servlet_body_protocols(language):
                path = self.root / ("body-incomplete-" + language + "-" + name + (".java" if language == "java" else ".kt"))
                path.write_text(text, encoding="utf-8")
                for policy, engine in (("redirect", RedirectEngine), ("header", HeaderEngine),
                                       ("ssrf", SSRFEngine), ("path", Engine), ("sql", None)):
                    with self.subTest(language=language, case=name, policy=policy):
                        error = None
                        try:
                            if engine is not None:
                                engine(path, text).analyze()
                            else:
                                (taint_java_sql if language == "java" else taint_kotlin_sql).analyze_source(path, text)
                        except ValueError as exc:
                            error = str(exc)
                        observations.append({"language": language, "case": name, "policy": policy,
                            "source_sha256": hashlib.sha256(text.encode()).hexdigest(), "error": error})
                        self.assertIsNotNone(error)
                        self.assertRegex(error, "(?:Request body consumer|Kotlin SQL member/extension overload).*incomplete")
        (self.root / "body-incomplete-observations.json").write_text(json.dumps(observations, indent=2), encoding="utf-8")

    def test_kotlin_body_library_extensions_keep_local_binding(self):
        from ubs_core.analyzers import taint_kotlin_sql

        original = dict(self.servlet_bodies("kotlin", "jakarta"))["reader_alias"]
        for name, returned, unsafe in (("fixed", '\"/fixed\"', False), ("body", "this.readLine()", True)):
            source = "package jvm_body_extension_" + name + "\n" + original.replace("body.readLine()", "body.readText()")
            source += "\nfun BufferedReader.readText(): String { return " + returned + " }\n"
            path = self.root / ("body-local-extension-" + name + ".kt")
            path.write_text(source, encoding="utf-8")
            with self.subTest(case=name):
                actual = taint_kotlin_sql.analyze_source(path, source)
                expected = [line for line, text in enumerate(source.splitlines(), 1) if "// expect-sql" in text] if unsafe else []
                (self.root / ("body-local-extension-" + name + ".json")).write_text(json.dumps({
                    "source_sha256": hashlib.sha256(source.encode()).hexdigest(), "findings": actual,
                    "expected_lines": expected}, indent=2), encoding="utf-8")
                self.assertEqual([row["line"] for row in actual], expected)

    @classmethod
    def servlet_collections(cls, language, namespace):
        """Servlet parameters/headers expose values; their sizes do not.

        ServletRequest.getParameterMap returns Map<String, String[]> and
        getParameterNames/getHeaders return Enumeration<String>. These API
        contracts are independent of the receiving variable's name.
        https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/ServletRequest.html
        https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/http/HttpServletRequest.html
        """
        original = dict(cls.cases(language, namespace))["renamed_receiver"]
        getter = 'incoming.getParameter("next")'

        def case(expression, *, before="", members="", unsafe=True):
            source = original.replace(getter, expression).replace(
                "class RequestProbe {", "class RequestProbe {\n" + members)
            declaration = "String value" if language == "java" else "var value"
            source = source.replace(declaration + " = ", before + declaration + " = ")
            if not unsafe:
                for policy in ("redirect", "header", "ssrf", "path"):
                    source = source.replace("// expect-" + policy, "// fixed or metadata")
            return source

        values = 'incoming.getParameterValues("next")'
        mapping = 'incoming.getParameterMap()'
        enumerated = 'incoming.getHeaders("X-Next")'
        map_element = '.get("next")[0]' if language == "java" else '.get("next")!![0]'
        yield "parameter_array", case(values + "[0]")
        yield "parameter_map", case(mapping + map_element)
        yield "parameter_names", case("incoming.getParameterNames().nextElement()")
        yield "header_values", case(enumerated + ".nextElement()")
        yield "header_names", case("incoming.getHeaderNames().nextElement()")
        yield "parameter_keys", case(mapping + ".keySet().iterator().next()") if language == "java" else case(
            mapping + ".keys.iterator().next()")
        yield "parameter_value_view", case(mapping + ".values().iterator().next()[0]") if language == "java" else case(
            mapping + ".values.iterator().next()[0]")
        yield "header_iterator", case(enumerated + ".asIterator().next()")
        yield "base_parameter_array", case(values + "[0]").replace(
            "HttpServletRequest incoming", "ServletRequest incoming").replace(
            "incoming: HttpServletRequest", "incoming: ServletRequest")
        yield "base_parameter_map", case(mapping + map_element).replace(
            "HttpServletRequest incoming", "ServletRequest incoming").replace(
            "incoming: HttpServletRequest", "incoming: ServletRequest")
        array_declaration = "String[] selected" if language == "java" else "val selected"
        map_declaration = "java.util.Map<String, String[]> selected" if language == "java" else "val selected"
        yield "array_alias", case("selected[0]", before=array_declaration + " = " + values + ";\n")
        yield "map_alias", case('selected' + map_element, before=map_declaration + " = " + mapping + ";\n")
        element = case(values + "[0]")
        declaration = "String value" if language == "java" else "var value"
        loop = "for (String value : " + values + ") {" if language == "java" else "for (value in " + values + ") {"
        element = element.replace(declaration + " = " + values + "[0];", loop).replace("\n}\n}\n", "\n}\n}\n}\n")
        yield "array_iteration", element
        yield "array_iteration_sanitizer", element.replace(
            'response.setHeader("X-Value", value); // expect-header',
            'response.setHeader("X-Value", value.replace("\\r", "").replace("\\n", "")); // controls removed')
        helper = ("String[] read(HttpServletRequest selected) { return selected.getParameterValues(\"next\"); }"
                  if language == "java" else
                  'fun read(selected: HttpServletRequest): Array<String> { return selected.getParameterValues("next") }')
        yield "helper_array", case("read(incoming)[0]", members=helper)
        helper = ("String first(String[] selected) { return selected[0]; }" if language == "java" else
                  "fun first(selected: Array<String>): String { return selected[0] }")
        yield "helper_element", case("first(" + values + ")", members=helper)
        yield "header_sanitizer", case(enumerated + '.nextElement().replace("\\r", "").replace("\\n", "")').replace(
            "// expect-header", "// header controls removed")
        yield "array_overwrite", case('"/fixed"', before=array_declaration + " = " + values + ";\n", unsafe=False)
        if language == "java":
            length, size = values + ".length", mapping + ".size()"
            literal_array = 'new String[] {"/fixed"}'
            local = ('static class Local { String[] getParameterValues(String key) { return ' + literal_array + '; }\n'
                     'java.util.Map<String, String[]> getParameterMap() { return java.util.Map.of("next", '
                     + literal_array + '); } }')
            count_helper = "int count(String[] selected) { return selected.length; }"
            wrap = lambda expression: "String.valueOf(" + expression + ")"
        else:
            length, size = values + ".size", mapping + ".size"
            local = ('class Local { fun getParameterValues(key: String): Array<String> { return arrayOf("/fixed") }\n'
                     'fun getParameterMap(): Map<String, Array<String>> { return mapOf("next" to arrayOf("/fixed")) } }')
            count_helper = "fun count(selected: Array<String>): Int { return selected.size }"
            wrap = lambda expression: "(" + expression + ").toString()"
            yield "property_map", case('incoming.parameterMap["next"]!![0]')
            yield "property_names", case("incoming.parameterNames.nextElement()")
            yield "property_header_names", case("incoming.headerNames.nextElement()")
            yield "property_map_size", case("incoming.parameterMap.size.toString()", unsafe=False)
            yield "property_map_nullable", case('incoming?.parameterMap?.get("next")!![0]').replace(
                "incoming: HttpServletRequest", "incoming: HttpServletRequest?")
            overload = ('\nfun HttpServletRequest.getParameterValues(index: Int): Array<String> '
                        '{ return arrayOf("/fixed") }\n')
            for receiver in ("incoming", "request"):
                yield "numeric_getter_extension_" + receiver, case(
                    "incoming.getParameterValues(0)[0]", unsafe=False).replace("incoming", receiver) + overload
            yield "list_getter_extension", case('incoming.getParameterValues(listOf("next"))[0]', unsafe=False) + (
                '\nfun HttpServletRequest.getParameterValues(keys: List<String>): Array<String> '
                '{ return arrayOf("/fixed") }\n')
            yield "contains_all_string_extension", case(
                'incoming.parameterMap.keys.containsAll(incoming.getParameter("next"))') + (
                '\nfun Collection<String>.containsAll(text: String): String { return text }\n')
            yield "contains_int_extension", case("incoming.parameterMap.keys.contains(0)") + (
                '\nfun Collection<String>.contains(index: Int): String { return first() }\n')
            yield "contains_transformed_string_extension", case(
                'incoming.parameterMap.keys.contains(incoming.getParameter("next").toBox())') + (
                '\nclass Box\nfun String.toBox(): Box { return Box() }\n'
                'fun Collection<String>.contains(value: Box): String { return first() }\n')
            yield "array_get_string_extension", case(
                values + '.get("selected").replace("\\r", "").replace("\\n", "")') + (
                '\nfun Array<String>.get(key: String): StringBuilder { return StringBuilder(this[0]) }\n'
                'fun StringBuilder.replace(old: String, replacement: String): String { return toString() }\n')
            yield "array_get_index_sanitizer", case(
                values + '.get(0).replace("\\r", "").replace("\\n", "")').replace(
                "// expect-header", "// header controls removed")
            yield "array_get_long_extension", case(
                values + '.get(0L).replace("\\r", "").replace("\\n", "")') + (
                '\nfun Array<String>.get(key: Long): StringBuilder { return StringBuilder(this[0]) }\n'
                'fun StringBuilder.replace(old: String, replacement: String): String { return toString() }\n')
            yield "map_contains_key", case(
                'incoming.parameterMap.containsKey(incoming.getParameter("next")).toString()', unsafe=False)
            yield "collection_contains_value", case(
                'incoming.parameterMap.keys.contains(incoming.getParameter("next")).toString()', unsafe=False)
            yield "collection_contains_all_values", case(
                "incoming.parameterMap.keys.containsAll(incoming.parameterMap.keys).toString()", unsafe=False)
        yield "array_length", case(wrap(length), unsafe=False)
        yield "map_size", case(wrap(size), unsafe=False)
        yield "map_is_empty", case(wrap(mapping + ".isEmpty()"), unsafe=False)
        yield "enumeration_has_more", case(wrap(enumerated + ".hasMoreElements()"), unsafe=False)
        yield "iterator_has_next", case(wrap(enumerated + ".asIterator().hasNext()"), unsafe=False)
        yield "helper_length", case(wrap("count(" + values + ")"), members=count_helper, unsafe=False)
        for name, expression in (("local_array", values + "[0]"), ("local_map", mapping + map_element)):
            yield name, case(expression, members=local, unsafe=False).replace(
                "HttpServletRequest incoming", "Local incoming").replace(
                "incoming: HttpServletRequest", "incoming: Local")
        yield "shadowed_api_array", case(values + "[0]", members=local.replace("Local", "HttpServletRequest"), unsafe=False)
        yield "conventional_name_local_array", case(values + "[0]", members=local, unsafe=False).replace(
            "HttpServletRequest incoming", "Local incoming").replace(
            "incoming: HttpServletRequest", "incoming: Local").replace("incoming", "request")

    def test_servlet_collection_values_and_metadata(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        observations = []
        for language in ("java", "kotlin"):
            for namespace in ("jakarta", "javax"):
                for name, source in self.servlet_collections(language, namespace):
                    path = self.root / (language + "_" + namespace + "_" + name + (".java" if language == "java" else ".kt"))
                    path.write_text(source, encoding="utf-8")
                    for policy, engine in (("redirect", RedirectEngine), ("header", HeaderEngine),
                                           ("ssrf", SSRFEngine), ("path", Engine)):
                        with self.subTest(language=language, namespace=namespace, case=name, policy=policy):
                            expected = [line for line, content in enumerate(source.splitlines(), 1)
                                        if "// expect-" + policy in content]
                            started = time.monotonic()
                            actual = sorted(engine(path, source).analyze())
                            observations.append({"language": language, "namespace": namespace, "case": name, "policy": policy,
                                                 "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                                                 "expected_lines": expected, "actual_lines": actual,
                                                 "elapsed_s": time.monotonic() - started})
                            self.assertEqual(actual, expected)
        (self.root / "collection-observations.json").write_text(json.dumps(observations, indent=2), encoding="utf-8")

    def test_servlet_collection_initializers_and_limits_remain_explicit(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine
        from ubs_core.taint_flow import AnalysisLimit

        for language in ("java", "kotlin"):
            source = dict(self.servlet_collections(language, "jakarta"))["parameter_array"]
            if language == "java":
                field = source.replace("class RequestProbe {", "class RequestProbe {\n"
                    'HttpServletRequest incoming;\nString[] selected = incoming.getParameterValues("next");').replace(
                    "HttpServletRequest incoming, ", "").replace('incoming.getParameterValues("next")[0]', "selected[0]")
            else:
                field = source.replace("class RequestProbe {", "class RequestProbe(val incoming: HttpServletRequest) {\n"
                    'val selected = incoming.getParameterValues("next")').replace(
                    "incoming: HttpServletRequest, ", "").replace('incoming.getParameterValues("next")[0]', "selected[0]")
            path = self.root / ("CollectionField.java" if language == "java" else "CollectionField.kt")
            path.write_text(field, encoding="utf-8")
            for engine in (RedirectEngine, HeaderEngine, SSRFEngine, Engine):
                with self.subTest(language=language, engine=engine.__name__):
                    with self.assertRaisesRegex(ValueError, "initialization.*incomplete"):
                        engine(path, field).analyze()
                    bounded = engine(path, source)
                    bounded.budget.remaining = 0
                    with self.assertRaises(AnalysisLimit):
                        bounded.analyze()
                    with self.assertRaisesRegex(ValueError, "Unbalanced.*incomplete"):
                        engine(path, source + "{").analyze()
                    if language == "kotlin":
                        unknown_key = source.replace('getParameterValues("next")', 'getParameterValues(key())') + (
                            '\nfun key(): String { return "next" }\n')
                        shadowed_factory = source.replace('getParameterValues("next")',
                                                          'getParameterValues(listOf("next"))') + (
                            '\nfun listOf(key: String): String { return key }\n')
                        for unresolved in (unknown_key, shadowed_factory):
                            with self.assertRaisesRegex(ValueError, "String-key type proof.*incomplete"):
                                engine(path, unresolved).analyze()

    @classmethod
    def kotlin_properties(cls, namespace):
        """Java no-argument getters and Kotlin synthetic properties are equivalent.

        Kotlin's Java interoperability contract exposes getQueryString(),
        getRequestURI(), getPathInfo() and getServletPath() as properties.
        The same spelling on a local Kotlin type has no such request contract.
        https://kotlinlang.org/docs/java-interop.html#getters-and-setters
        """
        original = dict(cls.cases("kotlin", namespace))["http_query"]
        getter = "incoming.getQueryString()"

        def clean(source):
            for policy in ("redirect", "header", "ssrf", "path"):
                source = source.replace("// expect-" + policy, "// fixed value")
            return source

        for property_, method in (("queryString", "getQueryString"), ("requestURI", "getRequestURI"),
                                  ("pathInfo", "getPathInfo"), ("servletPath", "getServletPath")):
            yield "getter_" + property_, original.replace(getter, "incoming." + method + "()")
            yield "property_" + property_, original.replace(getter, "incoming." + property_)
        yield "property_typed_alias", original.replace("var value = " + getter,
            "val alias: HttpServletRequest = incoming;\nvar value = alias.queryString")
        yield "property_inferred_alias", original.replace("var value = " + getter,
            "val alias = incoming;\nvar value = alias.queryString")
        yield "property_helper_receiver", original.replace(getter, "same(incoming).queryString").replace(
            "class RequestProbe {", "class RequestProbe {\n"
            "fun same(selected: HttpServletRequest): HttpServletRequest { return selected }")
        yield "property_helper_value", original.replace(getter, "read(incoming)").replace(
            "class RequestProbe {", "class RequestProbe {\n"
            "fun read(selected: HttpServletRequest): String { return selected.queryString }")
        yield "property_qualified_type", original.replace(getter, "incoming.requestURI").replace(
            "incoming: HttpServletRequest", "incoming: " + namespace + ".servlet.http.HttpServletRequest")
        yield "property_import_alias", original.replace(getter, "incoming.pathInfo").replace(
            "import " + namespace + ".servlet.http.HttpServletRequest;",
            "import " + namespace + ".servlet.http.HttpServletRequest as Inbound").replace(
            "incoming: HttpServletRequest", "incoming: Inbound")
        yield "property_member_chain", original.replace(getter, "incoming.queryString.orEmpty().trim()")
        yield "property_grouped_receiver", original.replace(getter, "(incoming).queryString")
        yield "property_header_sanitizer", original.replace(getter,
            'incoming.queryString.replace("\\r", "").replace("\\n", "")').replace(
            "// expect-header", "// controls removed")
        nullable = original.replace("incoming: HttpServletRequest", "incoming: HttpServletRequest?")
        yield "property_safe_call", nullable.replace(getter, 'incoming?.queryString ?: "/fixed"')
        yield "property_asserted_receiver", nullable.replace(getter, "incoming!!.queryString")
        yield "property_nullable_alias", nullable.replace("var value = " + getter,
            'val alias = incoming;\nvar value = alias?.requestURI ?: "/fixed"')
        yield "property_nullable_helper", nullable.replace(getter, 'same(incoming)?.queryString ?: "/fixed"').replace(
            "class RequestProbe {", "class RequestProbe {\n"
            "fun same(selected: HttpServletRequest?): HttpServletRequest? { return selected }")
        yield "property_reassigned", clean(original.replace("var value = " + getter + ";",
            'var value = incoming.queryString;\nvalue = "/fixed";'))
        local = 'class Local { val queryString: String = "/fixed" }\n'
        yield "property_local", clean(original.replace(getter, "incoming.queryString").replace(
            "incoming: HttpServletRequest", "incoming: Local").replace("class RequestProbe {", local + "class RequestProbe {"))
        yield "property_nullable_local", clean(nullable.replace(getter, 'incoming?.queryString ?: "/fixed"').replace(
            "incoming: HttpServletRequest?", "incoming: Local?").replace("class RequestProbe {", local + "class RequestProbe {"))
        yield "property_shadowed_api", clean(original.replace(getter, "incoming.queryString").replace(
            "class RequestProbe {", "class RequestProbe {\n" + local.replace("Local", "HttpServletRequest")))
        # Calling an extension named like the property is a different API.
        extension = '\nfun HttpServletRequest.queryString(): String { return "/fixed" }\n'
        yield "property_extension_call", clean(original.replace(getter, "incoming.queryString()")) + extension
        yield "property_extension_argument", original.replace(getter,
            "incoming.queryString(incoming.queryString)") + (
                '\nfun HttpServletRequest.queryString(value: String): String { return value }\n')
        # A local getter/property override cannot manufacture Servlet identity.
        local_override = ('open class Local { open val queryString: String = "/base" }\n'
                          'class Fixed : Local() { override val queryString: String = "/fixed" }\n')
        yield "property_local_override", clean(original.replace(getter, "incoming.queryString").replace(
            "incoming: HttpServletRequest", "incoming: Fixed").replace(
            "class RequestProbe {", local_override + "class RequestProbe {"))

    def test_kotlin_synthetic_properties_preserve_request_provenance(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        observations = []
        for namespace in ("jakarta", "javax"):
            for name, source in self.kotlin_properties(namespace):
                path = self.root / (namespace + "_" + name + ".kt")
                path.write_text(source, encoding="utf-8")
                for policy, engine in (("redirect", RedirectEngine), ("header", HeaderEngine),
                                       ("ssrf", SSRFEngine), ("path", Engine)):
                    with self.subTest(namespace=namespace, case=name, policy=policy):
                        expected = [line for line, content in enumerate(source.splitlines(), 1)
                                    if "// expect-" + policy in content]
                        started = time.monotonic()
                        actual = sorted(engine(path, source).analyze())
                        observations.append({"namespace": namespace, "case": name, "policy": policy,
                                             "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                                             "expected_lines": expected, "actual_lines": actual,
                                             "elapsed_s": time.monotonic() - started})
                        self.assertEqual(actual, expected)
        (self.root / "property-observations.json").write_text(json.dumps(observations, indent=2), encoding="utf-8")

    def test_synthetic_property_boundaries_are_explicit(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        original = dict(self.kotlin_properties("jakarta"))["property_queryString"]
        field = original.replace("class RequestProbe {", "class RequestProbe(val incoming: HttpServletRequest) {\n"
                                 "val selected = incoming.queryString").replace(
            "incoming: HttpServletRequest, ", "").replace("var value = incoming.queryString;", "var value = selected;")
        default = original.replace("client: HttpClient)", "client: HttpClient, selected: String = incoming.queryString)").replace(
            "var value = incoming.queryString;", "var value = selected;")
        java = dict(self.cases("java", "jakarta"))["http_query"].replace(
            "incoming.getQueryString()", "incoming.queryString").replace(
            "HttpServletRequest incoming", "Local incoming").replace(
            "class RequestProbe {", 'class RequestProbe {\nstatic class Local { String queryString = "/fixed"; }')
        for name, source, suffix, error in (("field", field, ".kt", "Servlet initialization.*incomplete"),
                                          ("default", default, ".kt", "Servlet parameter default.*incomplete"),
                                          ("java_field", java, ".java", None)):
            path = self.root / (name + suffix)
            path.write_text(source, encoding="utf-8")
            for engine in (RedirectEngine, HeaderEngine, SSRFEngine, Engine):
                with self.subTest(case=name, engine=engine.__name__):
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            engine(path, source).analyze()
                    else:
                        self.assertEqual(engine(path, source).analyze(), {})

    @staticmethod
    def expected_sites(language, source, filename):
        rules = {"redirect": ".taint.open_redirect", "header": ".security.header-injection",
                 "ssrf": ".security.ssrf-outbound-url", "path": ".taint.path_traversal",
                 "sql": ".security.sql-injection"}
        return sorted((filename, language + suffix, line, 1) for policy, suffix in rules.items()
                      for line, content in enumerate(source.splitlines(), 1) if "// expect-" + policy in content)

    @classmethod
    def kotlin_overloads(cls):
        original = dict(cls.cases("kotlin", "jakarta"))["renamed_receiver"]
        extension = ('\nfun HttpServletRequest.getParameter(key: String, fallback: String): String {\n'
                     '    return fallback\n}\n')
        for receiver in ("incoming", "request"):
            source = original.replace("incoming", receiver)
            getter = receiver + '.getParameter("next")'
            unsafe = source.replace('var value = ' + getter + ';',
                                    'val raw = ' + getter + ';\nvar value = ' + receiver + '.getParameter("next", raw);')
            yield "overload_tainted_" + receiver, unsafe + extension
            clean = source.replace(getter, receiver + '.getParameter("next", "/fixed")')
            for policy in ("redirect", "header", "ssrf", "path"):
                clean = clean.replace("// expect-" + policy, "// fixed fallback")
            yield "overload_fixed_" + receiver, clean + extension

    def test_getter_overloads_preserve_arguments_without_promoting_sources(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        for name, source in self.kotlin_overloads():
            path = self.root / (name + ".kt")
            path.write_text(source, encoding="utf-8")
            for policy, engine in (("redirect", RedirectEngine), ("header", HeaderEngine),
                                   ("ssrf", SSRFEngine), ("path", Engine)):
                with self.subTest(case=name, policy=policy):
                    expected = [line for line, content in enumerate(source.splitlines(), 1)
                                if "// expect-" + policy in content]
                    self.assertEqual(sorted(engine(path, source).analyze()), expected)

    def test_class_initializer_getter_requires_real_api_identity(self):
        from ubs_core.analyzers.taint_java_traversal import Engine

        clean = '''import java.nio.file.Files;
import java.nio.file.Path;
class Example {
  static class Local {
    String getParameter(String key) { return "/fixed"; }
  }
  static final Local config = new Local();
  static final String selected = config.getParameter("file");
  void read() throws Exception {
    Files.readString(Path.of(selected));
  }
}
'''
        real = '''import jakarta.servlet.http.HttpServletRequest;
import java.nio.file.Files;
import java.nio.file.Path;
class Example {
  HttpServletRequest incoming;
  String selected = incoming.getParameter("file");
  void read() throws Exception {
    Files.readString(Path.of(selected));
  }
}
'''
        clean_path, real_path = self.root / "LocalInitializer.java", self.root / "ServletInitializer.java"
        clean_path.write_text(clean, encoding="utf-8")
        real_path.write_text(real, encoding="utf-8")
        self.assertEqual(Engine(clean_path, clean).analyze(), {})
        with self.assertRaisesRegex(ValueError, "Servlet initialization.*incomplete"):
            Engine(real_path, real).analyze()

    def scan(self, language, target, surface, format_, expected, label, *, options=(), cache=False,
             files=1, warnings=(), select_categories=True):
        entry = REPO_ROOT / ("modules/ubs-" + language + ".sh" if surface == "module" else "ubs")
        directory = target if target.is_dir() else target.parent
        categories = "4,13" if language == "kotlin" else "4"
        # Runner --only selects languages. Use its public category skips so
        # both surfaces execute the same security policies and exact oracle.
        selection = ["--only=" + (categories if surface == "module" else language)]
        if surface == "runner" and select_categories:
            selection.append("--skip=" + ",".join(str(category) for category in range(1, 23)
                                                   if str(category) not in categories.split(",")))
        command = [str(entry), *selection, "--format=" + format_, "--ci", *options, str(target)]
        stats = directory / (label + ".cache.json")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_AUTO_UPDATE="1", ENABLE_UV_TOOLS="0",
                   UBS_NO_CACHE="0" if cache else "1", UBS_CACHE_DIR=str(directory / "cache"),
                   UBS_CACHE_FILE=str(stats), UBS_CATEGORY_FILTER=categories)
        started = time.monotonic()
        proc = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=180, env=env)
        (directory / (label + ".stdout")).write_text(proc.stdout, encoding="utf-8")
        (directory / (label + ".stderr")).write_text(proc.stderr, encoding="utf-8")
        sources = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                   for path in directory.iterdir() if path.suffix in {".java", ".kt"}}
        (directory / (label + ".command.json")).write_text(json.dumps({
            "command": command, "exit": proc.returncode, "seconds": time.monotonic() - started,
            "source_sha256": sources,
            "engine_sha256": hashlib.sha256((HELPERS_DIR / "ubs_core/analyzers/taint_java_traversal.py").read_bytes()).hexdigest(),
            "python": sys.executable, "python_version": sys.version,
            "environment": {name: env.get(name) for name in ("UBS_KEEP_TEMP", "UBS_NO_CACHE", "UBS_CATEGORY_FILTER",
                                                             "UBS_TEST_FORCE_NO_AST_GREP", "UBS_NO_AUTO_UPDATE")},
        }, indent=2), encoding="utf-8")
        context = f"command={command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        self.assertEqual(proc.returncode, int(bool(expected)), context)
        payload = json.loads(proc.stdout)
        if format_ == "json":
            self.assertEqual(payload["status"], "ok", context)
            key = "rule_id" if surface == "runner" else "rule"
            path_key = "file" if surface == "runner" else "path"
            rows = payload["findings"]
            actual = sorted((Path(row[path_key]).name, row[key], row["line"], row["col"]) for row in rows
                            if row["severity"] in {"critical", "warning"})
            actual_warnings = sorted((Path(row[path_key]).name, row[key], row["line"], row["col"])
                                     for row in rows if row["severity"] == "warning")
            totals = payload["totals"] if surface == "runner" else payload
            self.assertEqual((totals["critical"], totals["warning"]), (len(expected), len(warnings)), context)
            self.assertEqual(totals["files"], files, context)
        else:
            rows = [row for run in payload["runs"] for row in run.get("results", [])
                    if row.get("level", "warning") in {"error", "warning"}]
            actual = sorted((sarif_location_path(row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]).name,
                             row["ruleId"], row["locations"][0]["physicalLocation"]["region"]["startLine"],
                             row["locations"][0]["physicalLocation"]["region"]["startColumn"]) for row in rows)
            actual_warnings = sorted((sarif_location_path(row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]).name,
                                      row["ruleId"], row["locations"][0]["physicalLocation"]["region"]["startLine"],
                                      row["locations"][0]["physicalLocation"]["region"]["startColumn"])
                                     for row in rows if row["level"] == "warning")
            for run in payload["runs"]:
                self.assertTrue(all(invocation.get("executionSuccessful", True)
                                    for invocation in run.get("invocations", [])), context)
        self.assertEqual(actual_warnings, sorted(warnings), context)
        self.assertEqual(actual, sorted([*expected, *warnings]), context)
        return json.loads(stats.read_text()) if cache else None

    def test_public_json_sarif_api_identity(self):
        for language in ("java", "kotlin"):
            cases = dict(self.cases(language, "jakarta"))
            directory = self.root / ("public-" + language)
            directory.mkdir()
            expected = []
            selected = [(name, cases[name]) for name in ("renamed_receiver", "helper_receiver", "fake_named_request")]
            collections = dict(self.servlet_collections(language, "jakarta"))
            for name in ("parameter_array", "parameter_map", "header_values", "array_iteration_sanitizer",
                         "helper_element", "array_length", "map_size", "conventional_name_local_array"):
                selected.append((name, collections[name]))
            bodies = dict(self.servlet_bodies(language, "jakarta"))
            for name in ("reader_line", "reader_helper_consume", "stream_bytes", "wrapped_stream_reader",
                         "reader_ready", "byte_array_size", "fixed_reader", "lookalike_request"):
                selected.append(("body_" + name, bodies[name]))
            if language == "kotlin":
                for name in ("reader_native_member_extension", "stream_native_member_extension", "reader_native_metadata_extension"):
                    selected.append(("body_" + name, bodies[name]))
                selected.extend(self.kotlin_overloads())
                for name in ("property_map", "property_map_nullable", "property_header_names", "numeric_getter_extension_request"):
                    selected.append((name, collections[name]))
                properties = dict(self.kotlin_properties("jakarta"))
                for name in (
                    "property_queryString", "property_helper_value", "property_member_chain",
                    "property_safe_call", "property_asserted_receiver", "property_nullable_helper",
                    "property_local", "property_extension_call", "property_header_sanitizer"):
                    selected.append((name, properties[name]))
            for name, source in selected:
                source = source.replace("class RequestProbe", "class Probe_" + name)
                if language == "kotlin":
                    source = "package jvm_probe_" + name + "\n" + source
                path = directory / ("Probe_" + name + (".java" if language == "java" else ".kt"))
                path.write_text(source, encoding="utf-8")
                expected.extend(self.expected_sites(language, source, path.name))
            for surface in ("module", "runner"):
                for format_ in ("json", "sarif"):
                    with self.subTest(language=language, surface=surface, format=format_):
                        self.scan(language, directory, surface, format_, sorted(expected), surface + "-" + format_, files=len(selected))
            if language == "java":
                # Ordinary scans retain unrelated resource/SQL-style warnings
                # as well as the exact source-flow sites checked above.
                warnings = [
                    ("Probe_body_lookalike_request.java", "java.io.twr", 17, 1),
                    ("Probe_body_lookalike_request.java", "java.sql.concat", 25, 1),
                    ("Probe_body_lookalike_request.java", "java.sql.exec-concat", 25, 1),
                    ("Probe_body_wrapped_stream_reader.java", "java.io.twr", 20, 1),
                    ("Probe_body_fixed_reader.java", "java.io.twr", 20, 1),
                    ("Probe_body_fixed_reader.java", "java.sql.concat", 25, 1),
                    ("Probe_body_fixed_reader.java", "java.sql.exec-concat", 25, 1),
                ]
                for format_ in ("json", "sarif"):
                    with self.subTest(language=language, surface="runner-default", format=format_):
                        self.scan(language, directory, "runner", format_, sorted(expected), "default-" + format_,
                                  files=len(selected), warnings=warnings, select_categories=False)

    def test_public_selection_suppression_and_cache_identity(self):
        for language in ("java", "kotlin"):
            with self.subTest(language=language):
                directory = self.root / ("selection-" + language)
                directory.mkdir()
                cases = dict(self.cases(language, "javax"))
                source = cases["renamed_receiver"]
                clean_source = cases["fake_named_request"]
                if language == "kotlin":
                    properties = dict(self.kotlin_properties("javax"))
                    source, clean_source = properties["property_safe_call"], properties["property_nullable_local"]
                suffix = ".java" if language == "java" else ".kt"
                selected = directory / ("Selected" + suffix)
                selected.write_text(source, encoding="utf-8")
                (directory / ("Unselected" + suffix)).write_text("class Broken {", encoding="utf-8")
                listing = directory / "files.nul"
                listing.write_bytes(os.fsencode(selected) + b"\0")
                options = ("--files-from=" + str(listing),)
                expected = self.expected_sites(language, source, selected.name)
                cold = self.scan(language, directory, "module", "json", expected, "cold", options=options, cache=True)
                warm = self.scan(language, directory, "module", "sarif", expected, "warm", options=options, cache=True)
                self.assertEqual((cold["hits"], cold["misses"]), (0, 1), cold)
                self.assertEqual((warm["hits"], warm["misses"]), (1, 0), warm)
                self.scan(language, selected, "runner", "json", expected, "selected-runner")

                suppressed = source.replace("// expect-redirect", "// ubs:ignore[" + language + ".taint.open_redirect]")
                selected.write_text(suppressed, encoding="utf-8")
                expected_suppressed = self.expected_sites(language, suppressed, selected.name)
                changed = self.scan(language, directory, "module", "json", expected_suppressed, "suppressed",
                                    options=options, cache=True)
                self.assertEqual((changed["hits"], changed["misses"]), (0, 1), changed)
                disabled = self.scan(language, directory, "module", "json", [], "disabled-security",
                                     options=(*options, "--only=1"), cache=True)
                self.assertEqual(disabled["hits"], 0, disabled)

                selected.write_text(clean_source, encoding="utf-8")
                repaired = self.scan(language, directory, "module", "json", [], "changed-receiver",
                                     options=options, cache=True)
                self.assertEqual((repaired["hits"], repaired["misses"]), (0, 1), repaired)
                selected.write_text(source, encoding="utf-8")
                restored = self.scan(language, directory, "module", "json", expected, "restored-receiver",
                                     options=options, cache=True)
                self.assertEqual((restored["hits"], restored["misses"]), (1, 0), restored)

    def test_public_servlet_collection_selection_suppression_and_cache(self):
        for language in ("java", "kotlin"):
            with self.subTest(language=language):
                directory = self.root / ("collection-selection-" + language)
                directory.mkdir()
                cases = dict(self.servlet_collections(language, "javax"))
                source = cases["parameter_map"] if language == "java" else cases["parameter_array"]
                suffix = ".java" if language == "java" else ".kt"
                selected = directory / ("Selected" + suffix)
                selected.write_text(source, encoding="utf-8")
                (directory / ("Unselected" + suffix)).write_text("class Broken {", encoding="utf-8")
                listing = directory / "files.nul"
                listing.write_bytes(os.fsencode(selected) + b"\0")
                options = ("--files-from=" + str(listing),)
                expected = self.expected_sites(language, source, selected.name)
                cold = self.scan(language, directory, "module", "json", expected, "collection-cold", options=options, cache=True)
                warm = self.scan(language, directory, "module", "sarif", expected, "collection-warm", options=options, cache=True)
                self.assertEqual((cold["hits"], cold["misses"]), (0, 1), cold)
                self.assertEqual((warm["hits"], warm["misses"]), (1, 0), warm)
                self.scan(language, selected, "runner", "json", expected, "collection-selected-runner")

                suppressed = source.replace("// expect-redirect", "// ubs:ignore[" + language + ".taint.open_redirect]")
                selected.write_text(suppressed, encoding="utf-8")
                changed = self.scan(language, directory, "module", "json",
                                    self.expected_sites(language, suppressed, selected.name), "collection-suppressed",
                                    options=options, cache=True)
                self.assertEqual((changed["hits"], changed["misses"]), (0, 1), changed)
                disabled = self.scan(language, directory, "module", "json", [], "collection-disabled-security",
                                     options=(*options, "--only=1"), cache=True)
                self.assertEqual(disabled["hits"], 0, disabled)
                selected.write_text(cases["conventional_name_local_array"], encoding="utf-8")
                repaired = self.scan(language, directory, "module", "json", [], "collection-local-receiver",
                                     options=options, cache=True)
                self.assertEqual((repaired["hits"], repaired["misses"]), (0, 1), repaired)
                selected.write_text(source, encoding="utf-8")
                restored = self.scan(language, directory, "module", "json", expected, "collection-restored",
                                     options=options, cache=True)
                self.assertEqual((restored["hits"], restored["misses"]), (1, 0), restored)


class KtorRequestReceiverIdentityTests(unittest.TestCase):
    """Actual Ktor request members carry input; similarly named maps do not.

    API contracts: https://ktor.io/docs/server-requests.html and the
    ApplicationCall/ApplicationRequest/RoutingCall members at api.ktor.io.
    No implicit routing-lambda receiver or extension-only request API is assumed.
    """

    expected_sites = staticmethod(JVMRequestReceiverIdentityTests.expected_sites)
    scan = JVMRequestReceiverIdentityTests.scan

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite/artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="ktor-request-identity-", dir=artifacts))

    @staticmethod
    def program(kind, expression, *, receiver="incoming", prefix="", after="", members="", top="", unsafe=True):
        imports = """import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.PipelineCall
import io.ktor.server.request.ApplicationRequest
import io.ktor.server.request.PipelineRequest
import io.ktor.server.routing.RoutingCall
import io.ktor.server.routing.RoutingRequest
import io.ktor.http.Parameters
import io.ktor.http.Headers
import jakarta.servlet.http.HttpServletResponse
import java.nio.file.Files
import java.nio.file.Path
import java.net.URI
import java.net.http.HttpRequest
import java.net.http.HttpClient
import java.net.http.HttpResponse
"""
        sinks = (
            ('response.sendRedirect(value);', "redirect"),
            ('response.setHeader("X-Value", value);', "header"),
            ('client.send(HttpRequest.newBuilder(URI.create(value)).build(), HttpResponse.BodyHandlers.discarding());', "ssrf"),
            ('Files.readString(Path.of(value));', "path"),
        )
        body = prefix + "var value = " + expression + ";\n" + after
        body += "\n".join(statement + (" // expect-" + policy if unsafe else "") for statement, policy in sinks)
        return (imports + top + "\nclass KtorProbe {\n" + members + "\n"
                f"fun handle({receiver}: {kind}, response: HttpServletResponse, client: HttpClient, enabled: Boolean) {{\n"
                + body + "\n}\n}\n")

    @classmethod
    def cases(cls):
        p = cls.program
        query = 'incoming.request.queryParameters["next"] ?: "/fixed"'
        parameters = 'incoming.parameters["next"] ?: "/fixed"'
        yield "application_parameters", p("ApplicationCall", parameters)
        yield "conventional_call", p("ApplicationCall", parameters.replace("incoming", "call"), receiver="call")
        yield "request_query", p("ApplicationCall", query)
        yield "request_raw_query", p("ApplicationCall", query.replace("queryParameters", "rawQueryParameters"))
        yield "request_headers", p("ApplicationCall", query.replace('queryParameters["next"]', 'headers["X-Next"]'))
        yield "pipeline_call", p("PipelineCall", parameters)
        yield "routing_path", p("RoutingCall", parameters.replace("parameters", "pathParameters"))
        yield "routing_query", p("RoutingCall", parameters.replace("parameters", "queryParameters"))
        yield "application_request", p("ApplicationRequest", 'incoming.queryParameters["next"] ?: "/fixed"')
        yield "pipeline_request", p("PipelineRequest", 'incoming.rawQueryParameters["next"] ?: "/fixed"')
        yield "routing_request", p("RoutingRequest", 'incoming.headers["X-Next"] ?: "/fixed"')
        yield "fully_qualified", p("io.ktor.server.application.ApplicationCall", parameters)
        yield "import_alias", p("Inbound", parameters,
                                top="import io.ktor.server.application.ApplicationCall as Inbound\n")
        yield "type_alias", p("Inbound", parameters, top="typealias Inbound = ApplicationCall\n")
        yield "typed_alias", p("ApplicationCall", query.replace("incoming", "selected"),
                               prefix="val selected: ApplicationCall = incoming;\n")
        yield "inferred_alias", p("ApplicationCall", parameters.replace("incoming", "selected"),
                                  prefix="val selected = incoming;\n")
        yield "request_alias", p("ApplicationCall", 'selected.queryParameters["next"] ?: "/fixed"',
                                 prefix="val selected = incoming.request;\n")
        yield "parameter_map_alias", p("ApplicationCall", 'selected["next"] ?: "/fixed"',
                                       prefix="val selected = incoming.parameters;\n")
        yield "header_map_alias", p("ApplicationCall", 'selected["X-Next"] ?: "/fixed"',
                                    prefix="val selected = incoming.request.headers;\n")
        yield "helper_getter", p("ApplicationCall", "read(incoming)",
            members='fun read(selected: ApplicationCall): String { return selected.parameters["next"] ?: "/fixed" }\n')
        yield "helper_receiver", p("ApplicationCall", 'same(incoming).parameters["next"] ?: "/fixed"',
            members="fun same(selected: ApplicationCall): ApplicationCall { return selected }\n")
        yield "helper_map", p("ApplicationCall", "read(incoming.parameters)",
            members='fun read(selected: Parameters): String { return selected["next"] ?: "/fixed" }\n')
        yield "branch_source", p("ApplicationCall", '"/fixed"',
                                 after='if (enabled) { value = incoming.parameters["next"] ?: "/fixed"; }\n')
        yield "literal_kill", p("ApplicationCall", parameters, after='value = "/fixed";\n', unsafe=False)
        yield "fixed_literal", p("ApplicationCall", '"/fixed"', unsafe=False)
        local_call = 'class LocalCall { val parameters = mapOf("next" to "/fixed") }\n'
        yield "local_named_call", p("LocalCall", 'call.parameters["next"] ?: "/fixed"',
                                    receiver="call", members=local_call, unsafe=False)
        yield "local_renamed_call", p("LocalCall", parameters, members=local_call, unsafe=False)
        yield "inferred_local_constructor", p("ApplicationCall", 'call.parameters["next"] ?: "/fixed"',
                                               prefix="val call = LocalCall();\n", members=local_call, unsafe=False)
        yield "delegating_request_constructor", p("ApplicationCall", 'call.parameters["next"] ?: "/fixed"',
            prefix="val call = DelegatingCall(incoming);\n",
            members="class DelegatingCall(private val selected: ApplicationCall) : ApplicationCall by selected {}\n")
        yield "same_named_request_factory", p("ApplicationCall", 'call.parameters["next"] ?: "/fixed"',
            prefix="val call = LocalCall(incoming);\n", members=local_call +
            "fun LocalCall(selected: ApplicationCall): ApplicationCall { return selected }\n")
        yield "shadowed_call_type", p("ApplicationCall", 'call.parameters["next"] ?: "/fixed"', receiver="call",
                                      members=local_call.replace("LocalCall", "ApplicationCall"), unsafe=False)
        local_request = 'class LocalRequest { val queryParameters = mapOf("next" to "/fixed") }\n'
        yield "local_named_request", p("LocalRequest", 'request.queryParameters["next"] ?: "/fixed"',
                                       receiver="request", members=local_request, unsafe=False)
        yield "shadowed_request_type", p("ApplicationRequest", 'request.queryParameters["next"] ?: "/fixed"',
                                         receiver="request", members=local_request.replace("LocalRequest", "ApplicationRequest"),
                                         unsafe=False)
        yield "bare_parameters", p("Parameters", 'parameters["next"] ?: "/fixed"', receiver="parameters", unsafe=False)
        yield "bare_headers", p("Headers", 'headers["X-Next"] ?: "/fixed"', receiver="headers", unsafe=False)
        yield "ordinary_map", p("Map<String, String>", 'parameters["next"] ?: "/fixed"',
                                receiver="parameters", unsafe=False)
        yield "string_named_call", p("String", "call", receiver="call", unsafe=False)
        yield "request_extension_call", p("ApplicationCall", "incoming.request()", unsafe=False,
            top='fun ApplicationCall.request(): String { return "/fixed" }\n')
        yield "query_extension_call", p("ApplicationRequest", "incoming.queryParameters()", unsafe=False,
            top='fun ApplicationRequest.queryParameters(): String { return "/fixed" }\n')
        extension = 'fun ApplicationRequest.headers(fallback: String): String { return fallback }\n'
        yield "header_extension_fixed", p("ApplicationRequest", 'incoming.headers("/fixed")',
                                          top=extension, unsafe=False)
        yield "header_extension_tainted", p("ApplicationRequest",
            'incoming.headers(incoming.queryParameters["next"] ?: "/fixed")', top=extension)
        yield "routing_extension_call", p("RoutingCall", "incoming.pathParameters()", unsafe=False,
            top='fun RoutingCall.pathParameters(): String { return "/fixed" }\n')

    def test_member_sources_and_binding_controls(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        policies = (("redirect", RedirectEngine), ("header", HeaderEngine), ("ssrf", SSRFEngine), ("path", Engine))
        observations = []
        for name, text in self.cases():
            path = self.root / (name + ".kt")
            path.write_text(text, encoding="utf-8")
            for policy, engine in policies:
                with self.subTest(case=name, policy=policy):
                    expected = [line for line, content in enumerate(text.splitlines(), 1) if "// expect-" + policy in content]
                    started = time.monotonic()
                    observation = {"case": name, "policy": policy, "expected_lines": expected,
                                   "source_sha256": hashlib.sha256(text.encode()).hexdigest()}
                    try:
                        actual = sorted(engine(path, text).analyze())
                    except Exception as exc:
                        observation.update(error=repr(exc), elapsed_s=time.monotonic() - started)
                        observations.append(observation)
                        raise
                    observation.update(actual_lines=actual, elapsed_s=time.monotonic() - started)
                    observations.append(observation)
                    self.assertEqual(actual, expected)
        (self.root / "observations.json").write_text(json.dumps(observations, indent=2), encoding="utf-8")

    def test_typed_initializers_are_incomplete_but_local_properties_stay_clean(self):
        from ubs_core.analyzers.taint_java_traversal import Engine

        real = '''import io.ktor.server.application.ApplicationCall
import java.nio.file.Files
import java.nio.file.Path
class Example {
  lateinit var incoming: ApplicationCall
  val selected = incoming.request.rawQueryParameters["file"] ?: "/fixed"
  fun read() { Files.readString(Path.of(selected)); }
}
'''
        clean = '''import java.nio.file.Files
import java.nio.file.Path
class Example {
  class LocalRequest { val rawQueryParameters = mapOf("file" to "/fixed") }
  class LocalCall { val request = LocalRequest() }
  val config = LocalCall()
  val selected = config.request.rawQueryParameters["file"] ?: "/fixed"
  fun read() { Files.readString(Path.of(selected)); }
}
'''
        for name, text in (("KtorInitializer", real), ("LocalInitializer", clean)):
            path = self.root / (name + ".kt")
            path.write_text(text, encoding="utf-8")
            with self.subTest(case=name):
                if name == "KtorInitializer":
                    with self.assertRaisesRegex(ValueError, "incomplete"):
                        Engine(path, text).analyze()
                else:
                    self.assertEqual(Engine(path, text).analyze(), {})

    def test_request_object_field_alias_requires_incomplete_analysis(self):
        from ubs_core.analyzers.taint_java_traversal import Engine

        real = '''import io.ktor.server.application.ApplicationCall
import java.nio.file.Files
import java.nio.file.Path
class Example(private val incoming: ApplicationCall) {
  private val selectedRequest = incoming.request
  private val selectedPath = selectedRequest.rawQueryParameters["file"] ?: "/fixed"
  fun read() { Files.readString(Path.of(selectedPath)); }
}
'''
        clean = '''import java.nio.file.Files
import java.nio.file.Path
class LocalRequest { val rawQueryParameters = mapOf("file" to "/fixed") }
class LocalCall { val request = LocalRequest() }
class Example(private val incoming: LocalCall) {
  private val selectedRequest = incoming.request
  private val selectedPath = selectedRequest.rawQueryParameters["file"] ?: "/fixed"
  fun read() { Files.readString(Path.of(selectedPath)); }
}
'''
        for name, text in (("KtorFieldAlias", real), ("LocalFieldAlias", clean)):
            path = self.root / (name + ".kt")
            path.write_text(text, encoding="utf-8")
            with self.subTest(case=name):
                if name == "KtorFieldAlias":
                    with self.assertRaisesRegex(ValueError, "incomplete"):
                        Engine(path, text).analyze()
                else:
                    self.assertEqual(Engine(path, text).analyze(), {})

    def test_local_class_request_capture_requires_incomplete_analysis(self):
        from ubs_core.analyzers.taint_java_redirect import RedirectEngine
        from ubs_core.analyzers.taint_java_traversal import Engine
        from ubs_core.java_detectors.header_injection import HeaderEngine
        from ubs_core.java_detectors.ssrf_outbound_url import SSRFEngine

        cases = (
            ("direct", "class LocalCall { val parameters = incoming.parameters }\n", True),
            ("request_alias", "class LocalCall {\n  val selected = incoming.request\n"
                              "  val parameters = selected.queryParameters\n}\n", True),
            ("outer_map_alias", "val selected = incoming.parameters;\n"
                                "class LocalCall { val parameters = selected }\n", True),
            ("outer_alias_chain", "val selected = incoming.parameters;\nval chosen = selected;\n"
                                  "class LocalCall { val parameters = chosen }\n", True),
            ("fixed", 'class LocalCall { val parameters = mapOf("next" to "/fixed") }\n', False),
            ("outer_fixed_map", 'val selected = mapOf("next" to "/fixed");\n'
                                'class LocalCall { val parameters = selected }\n', False),
        )
        observations = []
        policies = (("redirect", RedirectEngine), ("header", HeaderEngine), ("ssrf", SSRFEngine), ("path", Engine))
        for name, declaration, incomplete in cases:
            text = self.program("ApplicationCall", 'call.parameters["next"] ?: "/fixed"',
                                prefix=declaration + "val call = LocalCall();\n", unsafe=False)
            path = self.root / ("LocalCapture_" + name + ".kt")
            path.write_text(text, encoding="utf-8")
            for policy, engine in policies:
                with self.subTest(case=name, policy=policy):
                    observation = {"case": name, "policy": policy, "incomplete_expected": incomplete,
                                   "source_sha256": hashlib.sha256(text.encode()).hexdigest()}
                    try:
                        actual = sorted(engine(path, text).analyze())
                    except ValueError as exc:
                        observation["error"] = str(exc)
                        observations.append(observation)
                        self.assertTrue(incomplete, repr(observation))
                        self.assertRegex(str(exc), "Ktor initialization.*incomplete")
                    else:
                        observation["actual_lines"] = actual
                        observations.append(observation)
                        self.assertFalse(incomplete, repr(observation))
                        self.assertEqual(actual, [])
        (self.root / "local-capture-observations.json").write_text(json.dumps(observations, indent=2), encoding="utf-8")

    def public_project(self, label):
        directory = self.root / label
        directory.mkdir()
        cases = dict(self.cases())
        expected = []
        names = ("request_raw_query", "request_alias", "helper_map", "local_named_call", "bare_parameters",
                 "request_extension_call", "header_extension_tainted")
        for name in names:
            source = "package ktor_probe_" + name + "\n" + cases[name].replace("class KtorProbe", "class Probe_" + name)
            path = directory / ("Probe_" + name + ".kt")
            path.write_text(source, encoding="utf-8")
            expected.extend(self.expected_sites("kotlin", source, path.name))
        return directory, sorted(expected), len(names)

    def native_scan(self, target, format_, expected, label, *, listing=None, cache=False, files=1, enabled=True):
        """Exercise the real Python scanner/report adapters with retained files.

        This is separate from the shell/runner qualification below: those
        entrypoints have independent lifetime and integrity responsibilities.
        """
        directory = target if target.is_dir() else target.parent
        evidence = directory / label
        evidence.mkdir()
        if listing is None:
            paths = sorted(target.glob("*.kt")) if target.is_dir() else [target]
            listing = evidence / "files.nul"
            listing.write_bytes(b"".join(os.fsencode(path) + b"\0" for path in paths))
        sink, summary_path = evidence / "findings.jsonl", evidence / "summary.json"
        stats = evidence / "cache.json"
        skipped = ",".join(str(category) for category in range(1, 23) if not enabled or category != 4)
        command = [sys.executable, "-m", "ubs_core.kotlin_scan", "--files-from", str(listing),
                   "--sink", str(sink), "--json-out", str(summary_path), "--project-dir", str(directory),
                   "--project", str(directory), "--skip", skipped]
        env = dict(os.environ, PYTHONPATH=str(HELPERS_DIR), PYTHONDONTWRITEBYTECODE="1", UBS_KEEP_TEMP="1",
                   UBS_NO_CACHE="0" if cache else "1", UBS_CACHE_DIR=str(directory / "native-cache"),
                   UBS_CACHE_FILE=str(stats), UBS_NO_AUTO_UPDATE="1")
        started = time.monotonic()
        print(f"[ktor-native:{label}] RUN", flush=True)
        proc = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=180, env=env)
        (evidence / "stdout.log").write_text(proc.stdout, encoding="utf-8")
        (evidence / "stderr.log").write_text(proc.stderr, encoding="utf-8")
        (evidence / "command.json").write_text(json.dumps({
            "command": command, "exit": proc.returncode, "seconds": time.monotonic() - started,
            "format_adapter": format_, "python": sys.executable, "python_version": sys.version,
            "sources": {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                        for path in directory.glob("*.kt")},
            "engine_sha256": hashlib.sha256((HELPERS_DIR / "ubs_core/analyzers/taint_java_traversal.py").read_bytes()).hexdigest(),
            "scanner_sha256": hashlib.sha256((HELPERS_DIR / "ubs_core/kotlin_scan.py").read_bytes()).hexdigest(),
            "environment": {key: env[key] for key in ("UBS_KEEP_TEMP", "UBS_NO_CACHE", "UBS_CACHE_DIR", "UBS_CACHE_FILE")},
        }, indent=2), encoding="utf-8")
        context = f"command={command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        self.assertEqual(proc.returncode, int(bool(expected)), context)
        self.assertEqual(proc.stdout, "", context)
        payload = json.loads(summary_path.read_text(encoding="utf-8"))
        context += "\nsummary:\n" + json.dumps(payload, indent=2)
        self.assertEqual(payload["status"], "ok", context)
        self.assertEqual((payload["critical"], payload["warning"], payload["files"]), (len(expected), 0, files), context)
        if format_ == "sarif":
            from ubs_core.kotlin_scan import _render_sarif
            counters = {severity: payload[severity] for severity in ("critical", "warning", "info")}
            selected_files = [Path(os.fsdecode(raw)) for raw in listing.read_bytes().split(b"\0") if raw]
            report = _render_sarif(payload["findings"], counters, str(directory), selected_files, summary=payload)
            (evidence / "report.sarif").write_text(json.dumps(report, indent=2), encoding="utf-8")
            rows = [row for run in report["runs"] for row in run.get("results", [])
                    if row.get("level", "warning") in {"error", "warning"}]
            self.assertTrue(all(row["level"] == "error" for row in rows), context)
            actual = sorted((sarif_location_path(row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]).name,
                             row["ruleId"], row["locations"][0]["physicalLocation"]["region"]["startLine"],
                             row["locations"][0]["physicalLocation"]["region"]["startColumn"]) for row in rows)
            for run in report["runs"]:
                self.assertTrue(all(invocation.get("executionSuccessful", True)
                                    for invocation in run.get("invocations", [])), context)
        else:
            actual = sorted((Path(row["path"]).name, row["rule"], row["line"], row["col"])
                            for row in payload["findings"] if row["severity"] in {"critical", "warning"})
        self.assertEqual(actual, expected, context)
        print(f"[ktor-native:{label}] PASS ({time.monotonic() - started:.3f}s)", flush=True)
        return json.loads(stats.read_text(encoding="utf-8")) if cache else None

    def test_native_scanner_json_sarif(self):
        directory, expected, files = self.public_project("native-formats")
        for format_ in ("json", "sarif"):
            with self.subTest(format=format_):
                self.native_scan(directory, format_, expected, "native-" + format_, files=files)

    def test_native_selection_suppression_and_cache(self):
        directory = self.root / "native-selection"
        directory.mkdir()
        cases = dict(self.cases())
        source = cases["request_raw_query"]
        path = directory / "Selected.kt"
        path.write_text(source, encoding="utf-8")
        (directory / "Unselected.kt").write_text("class Broken {", encoding="utf-8")
        listing = directory / "files.nul"
        listing.write_bytes(os.fsencode(path) + b"\0")
        expected = self.expected_sites("kotlin", source, path.name)
        cold = self.native_scan(directory, "json", expected, "cold", listing=listing, cache=True)
        warm = self.native_scan(directory, "sarif", expected, "warm", listing=listing, cache=True)
        self.assertEqual((cold["hits"], cold["misses"]), (0, 1), cold)
        self.assertEqual((warm["hits"], warm["misses"]), (1, 0), warm)
        suppressed = source.replace("// expect-redirect", "// ubs:ignore[kotlin.taint.open_redirect]")
        path.write_text(suppressed, encoding="utf-8")
        changed = self.native_scan(directory, "json", self.expected_sites("kotlin", suppressed, path.name),
                                   "suppressed", listing=listing, cache=True)
        self.assertEqual((changed["hits"], changed["misses"]), (0, 1), changed)
        disabled = self.native_scan(directory, "json", [], "disabled-security", listing=listing, cache=True, enabled=False)
        self.assertEqual(disabled["hits"], 0, disabled)
        path.write_text(cases["local_named_call"], encoding="utf-8")
        repaired = self.native_scan(directory, "json", [], "changed-api-identity", listing=listing, cache=True)
        self.assertEqual((repaired["hits"], repaired["misses"]), (0, 1), repaired)
        path.write_text(source, encoding="utf-8")
        restored = self.native_scan(directory, "json", expected, "restored-api-identity", listing=listing, cache=True)
        self.assertEqual((restored["hits"], restored["misses"]), (1, 0), restored)

    def test_public_module_json_sarif(self):
        directory, expected, files = self.public_project("public-module")
        for format_ in ("json", "sarif"):
            with self.subTest(format=format_):
                self.scan("kotlin", directory, "module", format_, expected, "module-" + format_, files=files)

    def test_public_runner_json_sarif(self):
        directory, expected, files = self.public_project("public-runner")
        for format_ in ("json", "sarif"):
            with self.subTest(format=format_):
                self.scan("kotlin", directory, "runner", format_, expected, "runner-" + format_, files=files)

    def test_public_selection_suppression_and_cache(self):
        directory = self.root / "selection"
        directory.mkdir()
        cases = dict(self.cases())
        source = cases["request_raw_query"]
        path = directory / "Selected.kt"
        path.write_text(source, encoding="utf-8")
        (directory / "Unselected.kt").write_text("class Broken {", encoding="utf-8")
        listing = directory / "files.nul"
        listing.write_bytes(os.fsencode(path) + b"\0")
        options = ("--files-from=" + str(listing),)
        expected = self.expected_sites("kotlin", source, path.name)
        cold = self.scan("kotlin", directory, "module", "json", expected, "cold", options=options, cache=True)
        warm = self.scan("kotlin", directory, "module", "sarif", expected, "warm", options=options, cache=True)
        self.assertEqual((cold["hits"], cold["misses"]), (0, 1), cold)
        self.assertEqual((warm["hits"], warm["misses"]), (1, 0), warm)
        suppressed = source.replace("// expect-redirect", "// ubs:ignore[kotlin.taint.open_redirect]")
        path.write_text(suppressed, encoding="utf-8")
        changed = self.scan("kotlin", directory, "module", "json",
                            self.expected_sites("kotlin", suppressed, path.name), "suppressed", options=options, cache=True)
        self.assertEqual((changed["hits"], changed["misses"]), (0, 1), changed)
        disabled = self.scan("kotlin", directory, "module", "json", [], "disabled-security",
                             options=(*options, "--only=1"), cache=True)
        self.assertEqual(disabled["hits"], 0, disabled)
        path.write_text(cases["local_named_call"], encoding="utf-8")
        repaired = self.scan("kotlin", directory, "module", "json", [], "changed-api-identity", options=options, cache=True)
        self.assertEqual((repaired["hits"], repaired["misses"]), (0, 1), repaired)
        path.write_text(source, encoding="utf-8")
        restored = self.scan("kotlin", directory, "module", "json", expected, "restored-api-identity", options=options, cache=True)
        self.assertEqual((restored["hits"], restored["misses"]), (1, 0), restored)


class JavaRulePrecisionTests(unittest.TestCase):
    """Exercise generated Java rules and the public module on real sources."""

    FUTURE_RULE = "java.async.future-get-no-try"
    SECRET_RULE = "java.secrets.string-decl"  # ubs:ignore[py.security.hardcoded-secrets] — public diagnostic rule ID, not a secret
    LITERAL_RULE = "java.secrets.hardcoded"
    POSITIVE = """import java.util.concurrent.*;
import java.util.*;
class Positive {
    Future<String> fieldFuture;
    void secrets() {
        String apiToken = "literal-credential-value"; // secret:token
        String PASSWORD = "literal-password-value"; // secret:password
    }
    void local() throws Exception {
        Future<String> pending = CompletableFuture.completedFuture("ready");
        pending.get(); // future:local
        pending.get(1, TimeUnit.SECONDS); // future:timed
    }
    void parameter(Future<String> pending) throws Exception {
        pending.get(); // future:parameter
    }
    void qualified(java.util.concurrent.CompletableFuture<String> pending) {
        pending.join(); // future:qualified
    }
    void fields() throws Exception {
        fieldFuture.get(); // future:field
        this.fieldFuture.get(); // future:explicit_field
    }
    void factories() throws Exception {
        CompletableFuture.supplyAsync(() -> "ready").get(); // future:factory
        CompletableFuture.completedFuture("ready").copy().join(); // future:factory_chain
        new CompletableFuture<String>().get(); // future:constructor
        var inferred = CompletableFuture.completedFuture("ready");
        inferred.get(); // future:inferred
        CompletableFuture<String> typed = CompletableFuture.completedFuture("ready");
        typed.copy().join(); // future:typed_chain
    }
    void capturedParameter(Future<String> pending) {
        Callable<String> work = () -> pending.get(); // future:captured_parameter
    }
    void capturedLocal() {
        Future<String> pending = CompletableFuture.completedFuture("ready");
        Callable<String> work = () -> pending.get(); // future:captured_local
    }
    void delayed(CompletableFuture<String> pending) {
        try {
            Runnable work = () -> pending.join(); // future:delayed
        } catch (Exception error) {}
    }
    void wrongGetCatch(Future<String> pending) throws ExecutionException {
        try {
            pending.get(); // future:wrong_get_catch
        } catch (InterruptedException error) {}
    }
    void wrongJoinCatch(CompletableFuture<String> pending) {
        try {
            pending.join(); // future:wrong_join_catch
        } catch (IllegalArgumentException error) {}
    }
    void catchBody(Future<String> pending) throws Exception {
        try { throw new IllegalArgumentException(); }
        catch (Exception error) {
            pending.get(); // future:catch_body
        }
    }
    void loops(List<Future<String>> tasks) throws Exception {
        for (Future<String> pending : tasks) {
            pending.get(); // future:enhanced_loop
        }
        for (Future<String> pending = tasks.get(0); pending != null; pending = null) {
            pending.get(); // future:basic_loop
        }
    }
}
"""
    NEGATIVE = """import java.util.*;
import java.util.concurrent.*;
import java.util.function.*;
import java.io.*;
class Negative {
    Future<String> fieldFuture;
    void ordinary(Optional<String> maybe, String configured) {
        String greeting = "hello";
        String url = "https://example.invalid";
        String apiToken = System.getenv("API_TOKEN");
        String PASSWORD = configured;
        if (maybe.isPresent()) {
            String present = maybe.get();
        }
    }
    void unrelated(Supplier<String> pending, Map<String, String> lookup) {
        pending.get();
        lookup.get("key");
    }
    void otherMethod(Future<String> pending) {}
    void localShadow() {
        Supplier<String> fieldFuture = () -> "ready";
        fieldFuture.get();
    }
    void parameterShadow(Supplier<String> fieldFuture) {
        fieldFuture.get();
        Runnable work = () -> { fieldFuture.get(); };
    }
    void mapCapture(Map<String, String> fieldFuture) {
        Runnable work = () -> { fieldFuture.get("key"); };
    }
    void lambdaShadow() {
        Function<Supplier<String>, String> first = fieldFuture -> fieldFuture.get();
        Function<Supplier<String>, String> second = (fieldFuture) -> fieldFuture.get();
        Function<Supplier<String>, String> third = (Supplier<String> fieldFuture) -> fieldFuture.get();
    }
    void loopShadow(List<Supplier<String>> sources) {
        for (Supplier<String> fieldFuture : sources) { fieldFuture.get(); }
        for (Supplier<String> fieldFuture = sources.get(0); fieldFuture != null; fieldFuture = null) {
            fieldFuture.get();
        }
    }
    void expiredLocal() {
        { Future<String> pending = CompletableFuture.completedFuture("ready"); }
        Supplier<String> pending = () -> "ready";
        pending.get();
    }
    void nestedClass() {
        class Inner {
            Supplier<String> fieldFuture;
            void run() { fieldFuture.get(); }
        }
    }
    void handled(Future<String> pending, CompletableFuture<String> complete) throws Exception {
        try { pending.get(); } catch (ExecutionException error) {}
        try { pending.get(); } catch (InterruptedException | ExecutionException error) {}
        try { complete.join(); } catch (CompletionException error) {}
        try { complete.join(); } catch (RuntimeException error) {}
        try { complete.join(); } catch (java.lang.Exception error) {}
        complete.handle((value, error) -> "recovered").join();
        complete.exceptionally(error -> "recovered").get();
    }
    void handledResource(Future<InputStream> pending) {
        try (InputStream stream = pending.get()) {} catch (Exception error) {}
    }
}
"""
    FUTURE_ANCHORS = {
        "local": "pending.get()", "timed": "pending.get(1, TimeUnit.SECONDS)",
        "parameter": "pending.get()", "qualified": "pending.join()",
        "field": "fieldFuture.get()", "explicit_field": "this.fieldFuture.get()",
        "factory": 'CompletableFuture.supplyAsync(() -> "ready").get()',
        "factory_chain": 'CompletableFuture.completedFuture("ready").copy().join()',
        "constructor": "new CompletableFuture<String>().get()", "inferred": "inferred.get()",
        "typed_chain": "typed.copy().join()", "captured_parameter": "pending.get()",
        "captured_local": "pending.get()", "delayed": "pending.join()",
        "wrong_get_catch": "pending.get()", "wrong_join_catch": "pending.join()",
        "catch_body": "pending.get()", "enhanced_loop": "pending.get()",
        "basic_loop": "pending.get()",
    }

    def setUp(self) -> None:
        from ubs_core import java_rules

        self.assertIsNotNone(shutil.which("ast-grep"), "Java precision regression requires real ast-grep")
        self.temp = tempfile.TemporaryDirectory(prefix="ubs_java_precision_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.positive = self.project / "Positive.java"
        self.negative = self.project / "Negative.java"
        self.positive.write_text(self.POSITIVE, encoding="utf-8")
        self.negative.write_text(self.NEGATIVE, encoding="utf-8")
        self.rules = self.root / "rules"
        self.manifest = java_rules.generate(self.rules)

    def _process(self, command: list[str], *, no_ast: bool = False) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_CACHE="0",
                   UBS_CACHE_DIR=str(self.root / ("fallback-cache" if no_ast else "cache")),
                   UBS_CACHE_FILE=str(self.root / "cache-stats.json"), UBS_PROFILE="1",
                   UBS_TEST_FORCE_NO_AST_GREP=str(int(no_ast)), NO_COLOR="1")
        proc = subprocess.run(command, cwd=self.root, env=env, text=True,
                              capture_output=True, timeout=180)
        self.assertIn(proc.returncode, (0, 1), f"{command!r}; stdout={proc.stdout!r}; stderr={proc.stderr!r}")
        return proc

    def _json(self, proc: subprocess.CompletedProcess[str]) -> dict | list:
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"invalid Java scanner JSON: {exc}; stdout={proc.stdout!r}; stderr={proc.stderr!r}")

    def _cache_counts(self, proc: subprocess.CompletedProcess[str], hits: int, misses: int) -> None:
        context = f"stdout={proc.stdout!r}; stderr={proc.stderr!r}"
        try:
            stats = json.loads((self.root / "cache-stats.json").read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            self.fail(f"invalid Java scanner cache statistics: {exc}; {context}")
        self.assertEqual((stats["hits"], stats["misses"]), (hits, misses), context)

    def _expected(self, rule: str) -> list[tuple[str, int, int]]:
        if rule == self.FUTURE_RULE:
            anchors = {f"future:{tag}": code for tag, code in self.FUTURE_ANCHORS.items()}
        else:
            anchors = {"secret:token": "String apiToken", "secret:password": "String PASSWORD"}
        sites = []
        for tag, code in anchors.items():
            matches = [(number, line) for number, line in enumerate(self.POSITIVE.splitlines(), 1)
                       if line.endswith(f"// {tag}")]
            self.assertEqual(len(matches), 1, tag)
            number, line = matches[0]
            sites.append((str(self.positive), number, 1 if rule == self.LITERAL_RULE else line.index(code) + 1))
        return sorted(sites)

    def test_generated_rules_require_literals_and_scoped_future_evidence(self) -> None:
        for rule in (self.SECRET_RULE, "java.hardcoded-secrets", self.FUTURE_RULE):
            with self.subTest(rule=rule):
                proc = self._process(["ast-grep", "scan", "--rule",
                                      str(self.rules / self.manifest[rule]["file"]),
                                      "--json", str(self.positive), str(self.negative)])
                records = self._json(proc)
                actual = []
                for record in records:
                    self.assertEqual(record["ruleId"], rule)
                    self.assertEqual(record["severity"], "warning")
                    start = record["range"]["start"]
                    actual.append((str((self.root / record["file"]).resolve()),
                                   start["line"] + 1, start["column"] + 1))
                self.assertEqual(sorted(actual), self._expected(rule), proc.stdout + proc.stderr)

    def test_public_module_json_sarif_cache_and_literal_fallback_precision(self) -> None:
        rules = (self.SECRET_RULE, self.LITERAL_RULE, self.FUTURE_RULE)

        def scan(paths: list[Path], output_format: str, hits: int, *, positive: bool,
                 no_ast: bool = False) -> list[tuple]:
            inputs = self.root / "inputs"
            inputs.write_bytes(b"\0".join(os.fsencode(path) for path in paths) + b"\0")
            proc = self._process([str(REPO_ROOT / "modules/ubs-java.sh"), "--no-build", "--ci",
                                  "--no-color", "--fail-on-warning", "--only=3,21",
                                  f"--format={output_format}", "--files-from", str(inputs),
                                  str(self.project)], no_ast=no_ast)
            context = f"stdout={proc.stdout!r}; stderr={proc.stderr!r}"
            self.assertEqual(proc.returncode, int(positive), context)
            payload = self._json(proc)
            self._cache_counts(proc, hits, len(paths) - hits)
            expected = sorted((rule, *site, "warning") for rule in rules
                              if positive and (not no_ast or rule == self.LITERAL_RULE)
                              for site in self._expected(rule))
            expected_ast = [site for site in expected if site[0] != self.LITERAL_RULE]
            actual = []
            if output_format == "json":
                self.assertEqual(payload["status"], "ok", context)
                self.assertEqual(payload["critical"], 0, context)
                self.assertEqual(payload["warning"], len(expected), context)
                self.assertEqual(payload["info"], 0, context)
                for record in payload["findings"]:
                    actual.append((record["rule"], str((self.root / record["path"]).resolve()),
                                   record["line"], record["col"], record["severity"]))
                self.assertEqual(sorted((record["rule"], str((self.root / record["path"]).resolve()),
                                         record["line"], record["col"], record["severity"])
                                        for record in payload["extras"]["ast_findings"]), expected_ast, context)
            else:
                self.assertEqual(payload["version"], "2.1.0", context)
                by_driver = {}
                for run in payload["runs"]:
                    driver = run["tool"]["driver"]["name"]
                    self.assertNotIn(driver, by_driver, context)
                    run_sites = []
                    for result in run.get("results", []):
                        self.assertEqual(result["level"], "warning", context)
                        self.assertEqual(len(result["locations"]), 1, context)
                        location = result["locations"][0]["physicalLocation"]
                        region = location["region"]
                        run_sites.append((result["ruleId"], str(sarif_location_path(location["artifactLocation"]["uri"], self.root).resolve()),
                                          region["startLine"], region["startColumn"], "warning"))
                    by_driver[driver] = sorted(run_sites)
                # SARIF keeps the original AST evidence in a separate run,
                # including counted AST sites already present in heuristics.
                self.assertEqual(by_driver, {"ubs-java-heuristics": expected,
                                             "ubs-java-ast": expected_ast}, context)
                actual = by_driver["ubs-java-heuristics"]
            self.assertEqual(sorted(actual), expected, context)
            return sorted(actual)

        paths = [self.positive, self.negative]
        cold = scan(paths, "json", 0, positive=True)
        self.assertEqual(scan(paths, "sarif", 2, positive=True), cold)
        scan([self.negative], "json", 1, positive=False)
        self.positive.write_text(self.NEGATIVE.replace("class Negative", "class Positive"), encoding="utf-8")
        scan(paths, "json", 1, positive=False)
        scan(paths, "sarif", 2, positive=False)
        self.positive.write_text(self.POSITIVE, encoding="utf-8")
        scan(paths, "json", 0, positive=True, no_ast=True)
        scan([self.negative], "json", 1, positive=False, no_ast=True)

    def test_optional_category_filter_preserves_enabled_json_sarif_and_text(self) -> None:
        optional_rule = "java.optional-isPresent-then-get"
        detector_rule = "java.null-optional.optional-get"
        inputs = self.root / "inputs"
        inputs.write_bytes(os.fsencode(self.negative) + b"\0")
        for categories, enabled in (("1", True), ("3,21", False)):
            for index, output_format in enumerate(("json", "sarif", "text")):
                with self.subTest(categories=categories, output_format=output_format):
                    proc = self._process([
                        str(REPO_ROOT / "modules/ubs-java.sh"), "--no-build", "--ci", "--no-color",
                        "--fail-on-warning", f"--only={categories}", f"--format={output_format}",
                        "--files-from", str(inputs), str(self.project),
                    ])
                    context = f"stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                    self.assertEqual(proc.returncode, int(enabled), context)
                    self._cache_counts(proc, int(index > 0), int(index == 0))
                    expected_info = [(optional_rule, str(self.negative), 12, 9, "info")] if enabled else []
                    # The separate legacy Optional.get detector remains a
                    # warning even for this guarded call; retain its exact
                    # source alongside the AST style recommendation.
                    expected = sorted(expected_info + (
                        [(detector_rule, str(self.negative), 13, 1, "warning")] if enabled else []))
                    if output_format == "text":
                        self.assertIn("Critical issues: 0", proc.stdout, context)
                        self.assertIn(f"Warning issues: {int(enabled)}", proc.stdout, context)
                        self.assertIn(f"Info items: {int(enabled)}", proc.stdout, context)
                        if enabled:
                            self.assertEqual(proc.stdout.count("1. NULL & OPTIONAL PITFALLS"), 1, context)
                            self.assertIn(f"{self.negative}:12", proc.stdout, context)
                            self.assertIn(f"{self.negative}:13", proc.stdout, context)
                            self.assertIn(optional_rule, proc.stdout, context)
                            self.assertIn(detector_rule, proc.stdout, context)
                            self.assertLess(proc.stdout.index("1. NULL & OPTIONAL PITFALLS"),
                                            proc.stdout.index(optional_rule), context)
                        else:
                            self.assertNotIn("1. NULL & OPTIONAL PITFALLS", proc.stdout, context)
                            self.assertNotIn(optional_rule, proc.stdout, context)
                            self.assertNotIn(detector_rule, proc.stdout, context)
                        self.assertNotIn("15. AST-GREP RULE PACK FINDINGS", proc.stdout.upper(), context)
                        continue
                    payload = self._json(proc)
                    if output_format == "json":
                        self.assertEqual(payload["status"], "ok", context)
                        self.assertEqual((payload["critical"], payload["warning"], payload["info"]),
                                         (0, int(enabled), int(enabled)), context)
                        self.assertEqual(sorted((record["rule"], record["path"], record["line"],
                                                 record["col"], record["severity"])
                                                for record in payload["findings"]), expected, context)
                        self.assertEqual([(record["rule"], record["path"], record["line"],
                                           record["col"], record["severity"])
                                          for record in payload["extras"]["ast_findings"]], expected_info, context)
                        for record in payload["extras"]["ast_findings"]:
                            self.assertEqual(record["category_id"], 1, context)
                    else:
                        self.assertEqual(payload["version"], "2.1.0", context)
                        by_driver = {}
                        for run in payload["runs"]:
                            driver = run["tool"]["driver"]["name"]
                            self.assertNotIn(driver, by_driver, context)
                            sites = []
                            for result in run.get("results", []):
                                self.assertEqual(len(result["locations"]), 1, context)
                                location = result["locations"][0]["physicalLocation"]
                                region = location["region"]
                                self.assertIn(result["level"], ("note", "warning"), context)
                                sites.append((result["ruleId"], str(sarif_location_path(location["artifactLocation"]["uri"])),
                                              region["startLine"], region["startColumn"],
                                              "info" if result["level"] == "note" else "warning"))
                            by_driver[driver] = sorted(sites)
                        self.assertEqual(by_driver, {"ubs-java-heuristics": expected,
                                                     "ubs-java-ast": expected_info}, context)


class PublicScopedSuppressionTests(unittest.TestCase):
    """Real module reports must agree on scoped sites, counts, and exit status."""

    CASES = {
        "cpp": ("cpp", "3", [], "#include <mutex>\nvoid check(std::mutex &m) {\n", "}\n",
                "m.lock();", 'const char *note = "{marker}"; ',
                (("cpp.concurrency.manual-lock", "warning"),), "cpp.raw-new"),
        "rust": ("rs", "1,23", [], "fn check(raw: &str) {\n", "}\n",
                 "let parsed: i32 = raw.parse().unwrap();", 'let note = "{marker}"; ',
                 (("rust.ownership.unwrap-expect", "warning"),
                  ("rust.parsing.parse-unwrap", "warning")), "rust.panic.assert-macros"),
        "java": ("java", "19", ["--no-build"],
                 "import java.sql.*;\nclass Case {\n void check(Connection conn) throws SQLException {\n",
                 " }\n}\n", "Statement handle{index} = conn.createStatement();",
                 'String note = "{marker}"; ',
                 (("java.resource.statement-no-close", "warning"),), "java.optional-isPresent-then-get"),
        "swift": ("swift", "1,11", [], "func check() throws {\n", "}\n",
                  "let value{index} = try! operation()", 'let note = "{marker}"; ',
                  (("swift.force-try", "warning"), ("swift.optionals.try-bang", "warning"),
                   ("swift.optionals.force-some", "info")), "swift.force-cast"),
        "csharp": ("cs", "3,17", ["--no-dotnet"],
                   "using System.Threading;\nclass Case {\n void Check() {\n", " }\n}\n",
                   "Thread.Sleep(5);", 'string note = "{marker}"; ',
                   (("cs.pattern.thread-sleep", "warning"), ("cs-thread-sleep", "warning")),
                   "cs-md5-create"),
    }

    def _exercise(self, language: str) -> None:
        self.assertIsNotNone(shutil.which("ast-grep"), "public suppression regression requires real ast-grep")
        suffix, categories, flags, opening, closing, statement, literal, rules, wrong = self.CASES[language]
        with tempfile.TemporaryDirectory(prefix=f"ubs_{language}_public_scope_") as td:
            root = Path(td)
            project = root / "project"
            project.mkdir()
            marker = "ubs:ignore"
            all_scope = marker + "[" + ",".join(rule for rule, _ in rules) + "]"
            variants = ("wrong", "unknown", "literal", "baseline", "above", "trailing", "bare", "selective")
            expected: list[tuple[str, str, int, str]] = []
            paths = []
            sources = {}
            for index, variant in enumerate(variants):
                path = project / f"{index:02d}_{variant}.{suffix}"
                paths.append(path)
                body = []
                if variant == "above":
                    body.append("    // " + all_scope)
                code = statement.format(index=index)
                if variant == "literal":
                    # Both a bare token and a valid matching scope are ordinary
                    # string contents on the actual hazardous source line.
                    code = literal.format(marker=marker + " " + all_scope) + code
                scope = {
                    "wrong": marker + "[" + wrong + "]",
                    "unknown": marker + "[unknown.public.rule]",
                    "trailing": all_scope,
                    "bare": marker,
                    "selective": marker + "[" + rules[0][0] + "]",
                }.get(variant)
                body.append("    " + code + (" // " + scope if scope else ""))
                line = len(opening.splitlines()) + len(body)
                retained = rules if variant in ("wrong", "unknown", "literal", "baseline") else (
                    rules[1:] if variant == "selective" else ())
                expected.extend((rule, str(path), line, severity) for rule, severity in retained)
                if variant == "above":
                    # The comment belongs to the first statement. A following
                    # unmarked statement remains a real positive control.
                    body.append("    " + statement.format(index="adjacent"))
                    expected.extend((rule, str(path), line + 1, severity) for rule, severity in rules)
                header = opening.replace("class Case", f"class Case{index}")
                if language == "swift":
                    header = header.replace("func check", f"func check{index}")
                source = header + "\n".join(body) + "\n" + closing
                path.write_text(source, encoding="utf-8")
                sources[variant] = source
            if language == "swift":
                control = project / "08_print.swift"
                control.write_text('func trace() {\n    print("retained control")\n}\n', encoding="utf-8")
                paths.append(control)
                expected.extend((rule, str(control), 2, "info")
                                for rule in ("swift.print-call", "swift.debug.print-minimal"))

            scan_sequence = 0

            def scan(selected: list[Path], output_format: str,
                     sites: list[tuple[str, str, int, str]], hits: int, *, meta: bool = False) -> list[tuple]:
                nonlocal scan_sequence
                scan_sequence += 1
                inputs = root / "inputs"
                inputs.write_bytes(b"\0".join(os.fsencode(path) for path in selected) + b"\0")
                stats_file = root / "cache-stats.json"
                records_file = root / f"findings-{scan_sequence}.ndjson"
                env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_CACHE="0",
                           UBS_CACHE_DIR=str(root / "cache"), UBS_CACHE_FILE=str(stats_file),
                           UBS_PROFILE="1", UBS_SKIP_TYPE_NARROWING="1",
                           UBS_TEST_FORCE_NO_AST_GREP="0", NO_COLOR="1")
                command = [str(REPO_ROOT / "modules" / f"ubs-{language}.sh"), "--ci", "--no-color",
                           "--fail-on-warning", f"--only={categories}", f"--format={output_format}",
                           "--files-from", str(inputs), *flags, str(project)]
                if language == "rust" and output_format == "json":
                    # Rust's public JSON stdout is a summary; this public
                    # option retains the actual source findings separately.
                    command.insert(-1, f"--report-json={records_file}")
                if meta:
                    self.assertEqual(output_format, "text")
                    self.assertTrue(selected == paths or len(selected) == 1)
                    skip = ",".join(str(category) for category in range(1, 25)
                                    if str(category) not in categories.split(","))
                    command = [str(REPO_ROOT / "ubs"), "--ci", "--no-color", "--no-auto-update",
                               "--fail-on-warning", f"--only={language}", f"--skip-{language}={skip}",
                               "--format=text", *flags,
                               str(selected[0] if len(selected) == 1 else project)]
                proc = subprocess.run(command, cwd=root, env=env, text=True,
                                      capture_output=True, timeout=180)
                context = f"{command!r}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                totals = {severity: sum(site[3] == severity for site in sites)
                          for severity in ("critical", "warning", "info")}
                self.assertEqual(proc.returncode, int(totals["critical"] + totals["warning"] > 0), context)
                if not meta:
                    try:
                        stats = json.loads(stats_file.read_text(encoding="utf-8"))
                    except (json.JSONDecodeError, OSError) as exc:
                        self.fail(f"invalid public suppression cache statistics: {exc}; {context}")
                    self.assertEqual((stats["hits"], stats["misses"]), (hits, len(selected) - hits), context)
                if output_format == "text":
                    text = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
                    for severity, label in (("critical", "Critical issues"),
                                            ("warning", "Warning issues"), ("info", "Info items")):
                        self.assertRegex(text, rf"{label}:\s+{totals[severity]}\b", context)
                    # Renderers deliberately cap previews. Every preview must
                    # still identify a retained finding using trusted metadata.
                    printed = []
                    location = (rf"(?P<path>\S+\.{suffix}):(?P<line>\d+)(?::\d+)?:?\s+"
                                r"\[rule:(?P<rule>[A-Za-z0-9_.:-]+)\]")
                    for match in re.finditer(location, text):
                        site = (match["rule"], str((root / match["path"]).resolve()), int(match["line"]))
                        self.assertIn(site, [item[:3] for item in sites], context)
                        printed.append(site)
                    if sites:
                        self.assertTrue(printed, context)
                        self.assertIn(rules[0][0], {site[0] for site in printed}, context)
                        if meta and (language != "swift" or len(selected) == 1):
                            # Swift's AST traversal order is independent of
                            # input order. Its three preview controls each get
                            # a separate real meta scan below, so a preview cap
                            # cannot hide lost wrong/unknown/literal findings.
                            controls = {str(paths[variants.index(name)])
                                        for name in ("wrong", "unknown", "literal")}
                            for site in sites:
                                if site[0] == rules[0][0] and site[1] in controls:
                                    self.assertIn(site[:3], printed, context)
                    else:
                        self.assertEqual(printed, [], context)
                        for path in selected:
                            self.assertNotRegex(text, re.escape(path.name) + r":\d+", context)
                    return printed
                try:
                    payload = json.loads(proc.stdout)
                except json.JSONDecodeError as exc:
                    self.fail(f"invalid public suppression report: {exc}; {context}")
                if output_format == "json":
                    self.assertEqual(payload["status"], "ok", context)
                    self.assertEqual({severity: payload[severity] for severity in totals}, totals, context)
                    if language == "rust":
                        try:
                            records = [json.loads(line) for line in
                                       records_file.read_text(encoding="utf-8").splitlines()]
                        except (json.JSONDecodeError, OSError) as exc:
                            self.fail(f"invalid Rust public source findings: {exc}; {context}")
                    else:
                        records = payload["findings"]
                    actual = []
                    for record in records:
                        self.assertIs(type(record["col"]), int, context)
                        self.assertGreaterEqual(record["col"], 1, context)
                        self.assertEqual(record.get("count", 1), 1, context)
                        actual.append((record["rule"], str((root / record["path"]).resolve()),
                                       record["line"], record["severity"], record["col"]))
                    self.assertEqual(sorted(item[:4] for item in actual), sorted(sites), context)
                    return sorted(actual)
                self.assertEqual(payload["version"], "2.1.0", context)
                by_driver = {}
                for run in payload["runs"]:
                    driver = run["tool"]["driver"]["name"]
                    self.assertNotIn(driver, by_driver, context)
                    actual = []
                    for record in run.get("results", []):
                        self.assertEqual(len(record["locations"]), 1, context)
                        loc = record["locations"][0]["physicalLocation"]
                        actual.append((record["ruleId"], str(sarif_location_path(loc["artifactLocation"]["uri"], root).resolve()),
                                       loc["region"]["startLine"],
                                       "info" if record["level"] == "note" else record["level"],
                                       loc["region"]["startColumn"]))
                    self.assertEqual(sorted(item[:4] for item in actual), sorted(sites), context)
                    by_driver[driver] = sorted(actual)
                drivers = {f"ubs-{language}"} if language != "java" else {
                    "ubs-java-heuristics", "ubs-java-ast"}
                self.assertEqual(set(by_driver), drivers, context)
                return next(iter(by_driver.values()))

            cold = scan(paths, "json", expected, 0)
            self.assertEqual(scan(paths, "json", expected, len(paths)), cold)
            self.assertEqual(scan(paths, "sarif", expected, len(paths)), cold)
            scan(paths, "text", expected, len(paths))
            scan(paths, "text", expected, len(paths), meta=True)
            if language == "swift":
                for name in ("wrong", "unknown", "literal"):
                    selected = paths[variants.index(name)]
                    sites = [site for site in expected if site[1] == str(selected)]
                    scan([selected], "text", sites, 1, meta=True)
            suppressed = [paths[variants.index(name)] for name in ("trailing", "bare")]
            for output_format in ("json", "sarif", "text"):
                scan(suppressed, output_format, [], len(suppressed))
            wrong_path = paths[variants.index("wrong")]
            wrong_path.write_text(sources["wrong"].replace(marker + "[" + wrong + "]", all_scope),
                                  encoding="utf-8")
            partial_sites = [site for site in expected if site[1] != str(wrong_path)]
            partial = scan(paths, "json", partial_sites, len(paths) - 1)
            self.assertEqual(scan(paths, "sarif", partial_sites, len(paths)), partial)

    def test_cpp_public_rule_scopes(self) -> None:
        self._exercise("cpp")

    def test_rust_public_rule_scopes(self) -> None:
        self._exercise("rust")

    def test_java_public_rule_scopes(self) -> None:
        self._exercise("java")

    def test_swift_public_rule_scopes_and_unmarked_prints(self) -> None:
        self._exercise("swift")

    def test_csharp_public_rule_scopes_preserve_independent_ast_findings(self) -> None:
        self._exercise("csharp")


class NativeSourceIdentityTests(unittest.TestCase):
    def scan(self, root: Path, language: str, paths: list[Path], extra_args: list[str],
             expected: dict[str, list[tuple[Path, int, int, str]]], hits: int) -> list[dict]:
        sink = root / "identity.ndjson"
        stats = root / "identity-cache.json"
        env = dict(os.environ, PYTHONPATH=str(HELPERS_DIR), PYTHONDONTWRITEBYTECODE="1",
                   UBS_NO_CACHE="0", UBS_CACHE_DIR=str(root / "cache"), UBS_CACHE_FILE=str(stats))
        proc = subprocess.run(
            [sys.executable, "-m", f"ubs_core.{language}_scan", "--files-from", "-",
             "--sink", str(sink), "--project-dir", str(root / "project"),
             "--fail-on-warning", *extra_args],
            input="\0".join(str(path) for path in paths) + "\0", cwd=root, env=env,
            text=True, capture_output=True, timeout=180,
        )
        context = f"{language} paths={paths}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
        owners = {source for sites in expected.values() for source, _, _, _ in sites}
        self.assertEqual(proc.returncode, int(bool(owners)), context)
        self.assertTrue(sink.is_file(), context)
        self.assertTrue(stats.is_file(), context)
        try:
            records = [json.loads(line) for line in sink.read_text(encoding="utf-8").splitlines()]
            cache_stats = json.loads(stats.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            self.fail(f"invalid native scanner output: {exc}; {context}")
        self.assertEqual((cache_stats["hits"], cache_stats["misses"]),
                         (hits, len(paths) - hits), context)
        actual: dict[str, list[tuple[Path, int, int, str]]] = {rule: [] for rule in expected}
        for record in records:
            source = (root / record["path"]).resolve()
            self.assertIn(source, owners, context)
            if record["rule"] in actual:
                actual[record["rule"]].append((source, record["line"], record["col"], record["severity"]))
        self.assertEqual({rule: sorted(sites) for rule, sites in actual.items()},
                         {rule: sorted(sites) for rule, sites in expected.items()}, context)
        if not owners:
            self.assertEqual(records, [], context)
        return sorted(records, key=lambda record: (record["path"], record["rule"],
                                                   record["line"], record["col"]))

    def test_generated_ast_paths_keep_distinct_same_display_sources(self) -> None:
        from ubs_core import csharp_rules, elixir_rules

        cases = (
            ("csharp", csharp_rules, ".cs", 17, "cs-md5-create", "warning", 3, 9,
             "class Example {\n    void Run() {\n        MD5.Create();\n    }\n}\n",
             "class Example {\n    void Run() {\n        MD5.Create();\n        MD5.Create();\n    }\n}\n",
             "class Clean {}\n"),
            ("elixir", elixir_rules, ".ex", 4, "elixir.code-eval-string", "critical", 1, 1,
             "Code.eval_string(input)\n", "Code.eval_string(input)\nCode.eval_string(input)\n",
             "value = 42\n"),
        )
        for language, pack, suffix, category, rule, severity, line, col, hazard, changed, clean in cases:
            with self.subTest(language=language), tempfile.TemporaryDirectory(prefix="ubs_ast_source_identity_") as td:
                root = Path(td)
                outside = Path(f"outside/Case{suffix}")
                inside = Path(f"project/outside/Case{suffix}")
                clean_paths = [Path(f"Clean{suffix}"), Path(f"project/Clean{suffix}")]
                for path, source in ((outside, hazard), (inside, hazard),
                                     *((path, clean) for path in clean_paths)):
                    (root / path).parent.mkdir(parents=True, exist_ok=True)
                    (root / path).write_text(source, encoding="utf-8")
                rules = root / "rules"
                manifest = pack.generate(rules)
                self.assertIn(rule, manifest)
                extra = ["--ast-rule-dir", str(rules), "--skip",
                         ",".join(str(n) for n in range(1, 25) if n != category)]
                paths = [outside, inside, *clean_paths]
                # Before canonical dedup, both positives were "outside/Case"
                # despite denoting different source files at the same site.
                expected = {rule: [(root / outside, line, col, severity),
                                   (root / inside, line, col, severity)]}
                cold = self.scan(root, language, paths, extra, expected, 0)
                self.assertEqual(self.scan(root, language, paths, extra, expected, 4), cold)
                self.scan(root, language, clean_paths, extra, {rule: []}, 2)
                for source in (outside, inside):
                    subset = self.scan(root, language, [source], extra,
                                       {rule: [(root / source, line, col, severity)]}, 1)
                    self.assertEqual(subset, [record for record in cold
                                              if (root / record["path"]).resolve() == root / source])
                (root / inside).write_text(changed, encoding="utf-8")
                expected[rule].append((root / inside, line + 1, col, severity))
                partial = self.scan(root, language, paths, extra, expected, 3)
                self.assertEqual(self.scan(root, language, paths, extra, expected, 4), partial)

    def test_rust_root_relative_detectors_ignore_existing_cwd_shadows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs_rust_source_identity_") as td:
            root = Path(td)
            positives = [Path("project/Same.rs"), Path("project/nested/Same.rs")]
            shadows = [Path("Same.rs"), Path("nested/Same.rs")]
            hazard = (
                "fn settings() {\n"
                '    let api_key = "abcd1234efgh5678";\n'
                "    let disabled = true;\n"
                "    client.danger_accept_invalid_certs(disabled);\n"
                "}\n"
            )
            for path in positives + shadows:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(hazard if path in positives else "fn clean() {}\n",
                                         encoding="utf-8")
            secrets = "rust.security.hardcoded-secrets"
            tls = "rust.security.tls-verification"
            expected = {
                secrets: [(root / path, 2, 1, "critical") for path in positives],
                tls: [(root / path, 4, 1, "critical") for path in positives],
            }
            extra = ["--skip-type-narrowing", "--quiet", "--skip",
                     ",".join(str(n) for n in range(1, 25) if n != 8)]
            paths = positives + shadows
            cold = self.scan(root, "rust", paths, extra, expected, 0)
            self.assertEqual(self.scan(root, "rust", paths, extra, expected, 4), cold)
            self.scan(root, "rust", shadows, extra, {secrets: [], tls: []}, 2)
            for path in positives:
                subset_expected = {rule: [site for site in sites if site[0] == root / path]
                                   for rule, sites in expected.items()}
                subset = self.scan(root, "rust", [path], extra, subset_expected, 1)
                self.assertEqual(subset, [record for record in cold
                                          if (root / record["path"]).resolve() == root / path])
            (root / positives[0]).write_text(hazard.replace("disabled = true", "disabled = false"),
                                             encoding="utf-8")
            expected[tls] = [site for site in expected[tls] if site[0] == root / positives[1]]
            partial = self.scan(root, "rust", paths, extra, expected, 3)
            self.assertEqual(self.scan(root, "rust", paths, extra, expected, 4), partial)


class CSharpSourcePathTests(unittest.TestCase):
    def test_outside_relative_detector_paths_do_not_transfer_to_project_shadow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs_csharp_source_paths_") as td:
            root = Path(td)
            project = root / "project"
            outside = Path("outside/Case.cs")
            shadow = Path("project/outside/Case.cs")
            inside = Path("project/Inside.cs")
            hazard = 'var url = Request.Query["url"];\nclient.GetAsync(url);\n'
            for path, source in ((outside, hazard), (shadow, "class Safe {}\n"), (inside, hazard)):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(source, encoding="utf-8")
            sink = root / "findings.ndjson"
            stats = root / "cache.json"
            env = dict(os.environ, PYTHONPATH=str(HELPERS_DIR), PYTHONDONTWRITEBYTECODE="1",
                       UBS_NO_CACHE="0", UBS_CACHE_DIR=str(root / "cache"), UBS_CACHE_FILE=str(stats))
            rule_id = "csharp.security.outbound-url"

            def scan(paths: list[Path], hits: int, expected: dict[Path, list[int]]) -> list[dict]:
                self.assertTrue(all(not path.is_absolute() for path in paths))
                proc = subprocess.run(
                    [sys.executable, "-m", "ubs_core.csharp_scan", "--sink", str(sink),
                     "--project-dir", str(project),
                     "--skip", ",".join(str(n) for n in range(1, 25) if n != 8)],
                    input="\0".join(str(path) for path in paths) + "\0",
                    cwd=root, env=env, text=True, capture_output=True, timeout=180,
                )
                context = f"paths={paths}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                self.assertEqual(proc.returncode, int(bool(expected)), context)
                self.assertTrue(sink.is_file(), context)
                self.assertTrue(stats.is_file(), context)
                try:
                    records = [json.loads(line) for line in sink.read_text(encoding="utf-8").splitlines()]
                    cache_stats = json.loads(stats.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    self.fail(f"invalid C# scanner output: {exc}; {context}")
                self.assertEqual((cache_stats["hits"], cache_stats["misses"]),
                                 (hits, len(paths) - hits), context)
                actual: dict[Path, list[int]] = {}
                for record in records:
                    source = (root / record["path"]).resolve()
                    self.assertIn(source, expected, context)
                    if record["rule"] == rule_id:
                        self.assertEqual(record["severity"], "critical", context)
                        self.assertEqual(record["col"], 1, context)
                        actual.setdefault(source, []).append(record["line"])
                self.assertEqual({path: sorted(lines) for path, lines in actual.items()}, expected, context)
                if not expected:
                    self.assertEqual(records, [], context)
                return sorted(records, key=lambda record: (record["path"], record["rule"],
                                                           record["line"], record["col"]))

            outside_source = root / outside
            inside_source = root / inside
            paths = [outside, shadow, inside]
            expected = {outside_source: [2], inside_source: [2]}
            cold = scan(paths, 0, expected)
            self.assertEqual(scan(paths, 3, expected), cold)
            scan([shadow], 1, {})
            outside_records = [record for record in cold
                               if (root / record["path"]).resolve() == outside_source]
            self.assertEqual(scan([outside], 1, {outside_source: [2]}), outside_records)
            inside_records = [record for record in cold
                              if (root / record["path"]).resolve() == inside_source]
            self.assertEqual(scan([inside], 1, {inside_source: [2]}), inside_records)

            outside_source.write_text(hazard + "client.GetAsync(url);\n", encoding="utf-8")
            changed = {outside_source: [2, 3], inside_source: [2]}
            partial = scan(paths, 2, changed)
            self.assertEqual(scan(paths, 3, changed), partial)
            scan([shadow], 1, {})


class RustPanicContextTests(unittest.TestCase):
    """Use the actual scanner and ast-grep, never pre-populated AST hits."""

    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory(prefix="ubs_panic_context_")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.rules = self.root / "rules"
        rust_rules.generate(self.rules)

    def package(self, name: str, extra: str = "", source: str = "tests/receipt.rs") -> Path:
        root = self.root / name
        root.mkdir(parents=True)
        (root / "Cargo.toml").write_text(
            '[package]\nname = "panic_context"\nversion = "0.1.0"\nedition = "2024"\n' + extra,
            encoding="utf-8",
        )
        target = root / source
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('fn receipt() { panic!("wire input receipt required") }\n', encoding="utf-8")
        return target

    def scan(self, paths: list[Path], *, fail_on_warning: bool = False,
             cache: bool = False, without_tomllib: bool = False,
             categories: tuple[int, ...] = (1,), ast: bool = True) -> tuple[int, dict]:
        inputs = self.root / "inputs"
        inputs.write_bytes(b"\0".join(os.fsencode(path) for path in paths) + b"\0")
        output = self.root / "scan.json"
        args = [
            "--files-from", str(inputs), "--sink", str(self.root / "findings.ndjson"),
            "--project-dir", str(self.root),
            "--skip", ",".join(str(n) for n in range(1, 25) if n not in categories),
            "--skip-type-narrowing",
            "--quiet", "--json-out", str(output),
        ]
        if ast:
            args.extend(["--ast-rule-dir", str(self.rules)])
        if fail_on_warning:
            args.append("--fail-on-warning")
        python_args = ["-m", "ubs_core.rust_scan"]
        if without_tomllib:
            python_args = ["-c", (
                "import runpy,sys; sys.modules['tomllib']=None; "
                "runpy.run_module('ubs_core.rust_scan',run_name='__main__')"
            )]
        env = dict(os.environ, PYTHONPATH=str(HELPERS_DIR), PYTHONDONTWRITEBYTECODE="1",
                   UBS_NO_CACHE="0" if cache else "1", UBS_CACHE_DIR=str(self.root / "cache"))
        result = subprocess.run([sys.executable, *python_args, *args], cwd=self.root, env=env,
                                text=True, capture_output=True, timeout=30)
        self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
        try:
            document = json.loads(output.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            self.fail(f"scanner returned invalid JSON: {exc}")
        return result.returncode, document

    def test_assertion_inventory_counts_each_macro_once(self) -> None:
        targets = [self.package(name) for name in ("first", "second")]
        for target in targets:
            target.write_text(
                "fn receipt() { assert!(true); assert_eq!(1, 1); }\n"
                "fn other() { assert_ne!(1, 2); }\n",
                encoding="utf-8",
            )
        code, doc = self.scan(targets, categories=(21,), fail_on_warning=True)
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.panic.assert-macros"]
        self.assertEqual(code, 1)
        self.assertEqual(len(hits), 6)
        self.assertEqual(doc["warning"], 6)
        for target in targets:
            sites = [hit for hit in hits if Path(hit["path"]) == target]
            self.assertEqual(sorted(hit["line"] for hit in sites), [1, 1, 2])
            first_line = [hit["col"] for hit in sites if hit["line"] == 1]
            self.assertEqual(len(set(first_line)), 2)

    def test_assertion_inventory_retains_line_fallback_without_ast(self) -> None:
        target = self.package("fallback")
        target.write_text(
            "fn receipt() {\n    assert!(true);\n    assert_eq!(1, 1);\n"
            "    assert_ne!(1, 2);\n}\n",
            encoding="utf-8",
        )
        code, doc = self.scan([target], categories=(21,), ast=False, fail_on_warning=True)
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.panic.assert-macros"]
        self.assertEqual(code, 1)
        self.assertEqual(sorted(hit["line"] for hit in hits), [2, 3, 4])
        self.assertEqual(doc["warning"], 3)

    def test_resource_aggregate_weights_survive_full_and_partial_cache_replay(self) -> None:
        first = self.package("aggregate_first", source="src/lib.rs")
        second = self.package("aggregate_second", source="src/lib.rs")
        first_source = (
            "fn launch() {\n"
            "    let first = std::thread::spawn(|| {});\n"
            "    let second = std::thread::spawn(|| {});\n"
            "    assert!(true);\n"
            "    assert_eq!(1, 1);\n"
            "}\n"
        )
        first.write_text(first_source, encoding="utf-8")
        second.write_text(
            "fn independent() {\n"
            "    std::thread::spawn(|| {});\n"
            "    std::thread::spawn(|| {});\n"
            "    std::thread::spawn(|| {});\n"
            "    assert!(true);\n"
            "    assert_ne!(1, 2);\n"
            "}\n",
            encoding="utf-8",
        )
        aggregate_rule = "rust.resource-lifecycle.thread_join"
        concrete_rule = "rust.panic.assert-macros"

        def scan_counts(expected: dict[Path, int], hits: int, misses: int) -> list[dict]:
            code, document = self.scan([first, second], categories=(19, 21), ast=False,
                                       cache=True, fail_on_warning=True)
            self.assertEqual(code, 1)
            self.assertEqual(document["status"], "ok")
            self.assertEqual(document["files"], 2)
            profile = document["extras"]["profile"]
            self.assertEqual((profile["cache_hits"], profile["cache_misses"]), (hits, misses))
            records = document["findings"]
            self.assertEqual({record["rule"] for record in records},
                             {aggregate_rule, concrete_rule})
            aggregates = [record for record in records if record["rule"] == aggregate_rule]
            self.assertEqual(len(aggregates), 2)
            self.assertEqual({Path(record["path"]): record.get("count", 1)
                              for record in aggregates}, expected)
            for record in aggregates:
                self.assertEqual((record["severity"], record["line"], record["col"]),
                                 ("critical", 1, 1))
                if expected[Path(record["path"])] > 1:
                    self.assertEqual(record["count"], expected[Path(record["path"])])
            concrete = [record for record in records if record["rule"] == concrete_rule]
            self.assertEqual(len(concrete), 4)
            self.assertEqual(sorted((Path(record["path"]), record["line"]) for record in concrete),
                             [(first, 4), (first, 5), (second, 5), (second, 6)])
            self.assertTrue(all(record["severity"] == "warning" and record.get("count", 1) == 1
                                for record in concrete), concrete)
            self.assertEqual((document["critical"], document["warning"], document["info"]),
                             (sum(expected.values()), 4, 0))
            for severity in ("critical", "warning", "info"):
                self.assertEqual(sum(record.get("count", 1) for record in records
                                     if record["severity"] == severity), document[severity])
            return sorted(records, key=lambda record: (record["path"], record["rule"],
                                                       record["line"], record["col"]))

        cold = scan_counts({first: 2, second: 3}, 0, 2)
        warm = scan_counts({first: 2, second: 3}, 2, 0)
        self.assertEqual(warm, cold)

        # Repair only one acquisition. The other file must replay its weight
        # of three while the changed file contributes a freshly scanned one.
        first.write_text(first_source.replace("    assert_eq!(1, 1);\n",
                                              "    assert_eq!(1, 1);\n    let _ = first.join();\n"),
                         encoding="utf-8")
        partial = scan_counts({first: 1, second: 3}, 1, 1)
        self.assertEqual([record for record in partial if Path(record["path"]) == second],
                         [record for record in cold if Path(record["path"]) == second])
        self.assertEqual(scan_counts({first: 1, second: 3}, 2, 0), partial)

    def test_async_lock_inventory_does_not_duplicate_line_fallbacks(self) -> None:
        for name, acquisition, rule in (
            ("blocking", "mutex.lock().unwrap()", "rust.async-locking.std-lock-async"),
            ("async", "mutex.lock().await", "rust.async-locking.tokio-guard-await"),
        ):
            with self.subTest(acquisition=acquisition):
                targets = [self.package(f"{name}_{suffix}") for suffix in ("first", "second")]
                for target in targets:
                    target.write_text(
                        f"async fn receipt() {{ let guard = {acquisition}; pending().await; }}\n",
                        encoding="utf-8",
                    )
                code, doc = self.scan(targets, categories=(20,), fail_on_warning=True)
                hits = [hit for hit in doc["findings"] if hit["rule"] == rule]
                self.assertEqual(code, 1)
                self.assertEqual(len(hits), 2)
                self.assertEqual({Path(hit["path"]) for hit in hits}, set(targets))
                self.assertTrue(all(hit["severity"] == "warning" for hit in hits))

    def test_integration_panic_stays_visible_and_warning_gate_still_fails(self) -> None:
        target = self.package("native")
        code, doc = self.scan([target])
        self.assertEqual(code, 0)
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.ownership.panic-macro"]
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]["severity"], hits[0]["line"]), ("warning", 1))
        self.assertEqual(Path(hits[0]["path"]), target)
        self.assertEqual((doc["files"], doc["critical"], doc["warning"]), (1, 0, 1))
        self.assertEqual(self.scan([target], fail_on_warning=True)[0], 1)

    def test_production_and_ambiguous_paths_remain_critical(self) -> None:
        targets = [
            self.package("production", source="src/lib.rs"),
            self.package("misleading", source="src/tests/helper.rs"),
            self.package("tests/ancestor", source="src/lib.rs"),
            self.package("disabled", "autotests = false\n"),
            self.package("bin_overlap", '\n[[bin]]\nname="receipt"\npath="tests/receipt.rs"\n'),
            self.package("lib_overlap", '\n[lib]\npath="tests/receipt.rs"\n'),
            self.package("build_overlap", 'build="tests/receipt.rs"\n'),
            self.package("custom_harness", '\n[[test]]\nname="receipt"\nharness=false\n'),
        ]
        missing = self.root / "missing/tests/receipt.rs"
        missing.parent.mkdir(parents=True)
        missing.write_text('fn receipt() { panic!("missing metadata") }\n', encoding="utf-8")
        targets.append(missing)
        invalid = self.package("invalid")
        (invalid.parent.parent / "Cargo.toml").write_text("[package\n", encoding="utf-8")
        targets.append(invalid)
        after = self.package("after", source="src/lib.rs")
        after.write_text('#[cfg(test)]\nmod tests {}\nfn production() { panic!("still production") }\n',
                         encoding="utf-8")
        targets.append(after)
        linked = self.root / "production/tests/linked.rs"
        linked.parent.mkdir()
        linked.symlink_to(targets[0])
        targets.append(linked)
        code, doc = self.scan(targets)
        self.assertEqual(code, 1)
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.ownership.panic-macro"]
        self.assertEqual({Path(hit["path"]) for hit in hits}, set(targets))
        self.assertTrue(all(hit["severity"] == "critical" for hit in hits), hits)

    def test_original_default_test_module_panics_remain_critical(self) -> None:
        fixture = REPO_ROOT / "test-suite/rust/exclude_tests_mod/src"
        code, doc = self.scan([fixture / "lib.rs", fixture / "tests_support.rs"])
        self.assertEqual(code, 1)
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.ownership.panic-macro"]
        self.assertEqual(len(hits), 2)
        self.assertTrue(all(hit["severity"] == "critical" for hit in hits))

    def test_proven_test_scopes_warn_but_shared_unknown_and_boundary_sites_stay_critical(self) -> None:
        target = self.package("scoped", source="src/lib.rs")
        source = '''fn production() { panic!("runtime"); } // critical
#[cfg(test)]
mod checks {
    fn helper() { panic!("unit helper"); } // warning
}
#[cfg(all(test, feature = "wire"))]
fn gated() { panic!("test-only cfg"); } // warning
#[test]
fn unit() { panic!("unit runner"); } // warning
#[cfg(any(test, unix))]
fn shared() { panic!("also runtime"); } // critical
#[custom::test]
fn unknown() { panic!("unproven runner"); } // critical
#[cfg(test)] fn one() { panic!("boundary test"); } fn two() { panic!("boundary runtime"); } // critical
#[cfg(test)]
mod incomplete {
    fn unknown() { panic!("unclosed scope"); } // critical
'''
        target.write_text(source, encoding="utf-8")
        code, doc = self.scan([target])
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.ownership.panic-macro"]
        expected = [(number, line.rsplit("// ", 1)[1])
                    for number, line in enumerate(source.splitlines(), 1) if "panic!" in line]
        expected.append((14, "critical"))  # Both sites on the mixed boundary stay visible.
        self.assertEqual(code, 1)
        self.assertEqual(sorted((hit["line"], hit["severity"]) for hit in hits), sorted(expected))
        self.assertEqual((doc["critical"], doc["warning"]), (6, 3))
        self.assertEqual(self.scan([target], fail_on_warning=True)[0], 1)

    def test_all_test_only_panic_sites_still_fail_warning_gate(self) -> None:
        target = self.package("all_scoped", source="src/lib.rs")
        target.write_text('#[cfg(test)]\nmod checks {\n    fn helper() { panic!("failure path"); }\n}\n',
                          encoding="utf-8")
        code, doc = self.scan([target])
        self.assertEqual((code, doc["critical"], doc["warning"]), (0, 0, 1))
        self.assertEqual(doc["findings"][0]["severity"], "warning")
        self.assertEqual(self.scan([target], fail_on_warning=True)[0], 1)

    def test_missing_toml_parser_keeps_critical(self) -> None:
        target = self.package("native")
        code, doc = self.scan([target], without_tomllib=True)
        self.assertEqual((code, doc["critical"]), (1, 1))

    def test_legacy_autodiscovery_and_workspace_metadata_are_respected(self) -> None:
        target = self.package("legacy", '\n[lib]\npath="src/lib.rs"\n')
        (target.parent.parent / "src").mkdir()
        (target.parent.parent / "src/lib.rs").write_text("", encoding="utf-8")
        manifest = target.parent.parent / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace('edition = "2024"', 'edition = "2015"'))
        self.assertEqual(self.scan([target])[0], 1)
        inherited = self.package("workspace/native", '\n[lib]\npath="src/lib.rs"\n')
        (inherited.parent.parent / "src").mkdir()
        (inherited.parent.parent / "src/lib.rs").write_text("", encoding="utf-8")
        manifest = inherited.parent.parent / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace('edition = "2024"', 'edition.workspace = true'))
        self.assertEqual(self.scan([inherited])[0], 1)
        workspace = self.root / "workspace/Cargo.toml"
        workspace.write_text('[workspace]\nmembers=["native"]\n[workspace.package]\nedition="2024"\n')
        self.assertEqual(self.scan([inherited], cache=True)[0], 0)
        workspace.write_text(workspace.read_text().replace('"2024"', '"2015"'))
        self.assertEqual(self.scan([inherited], cache=True)[0], 1)

    def test_manifest_changes_invalidate_cached_severity(self) -> None:
        target = self.package("native")
        self.assertEqual(self.scan([target], cache=True)[0], 0)
        code, cached = self.scan([target], cache=True)
        self.assertEqual(code, 0)
        self.assertEqual(cached["extras"]["profile"]["cache_hits"], 1)
        manifest = target.parent.parent / "Cargo.toml"
        manifest.write_text(manifest.read_text(encoding="utf-8") + "autotests=false\n", encoding="utf-8")
        code, changed = self.scan([target], cache=True)
        self.assertEqual((code, changed["critical"]), (1, 1))
        self.assertEqual(changed["extras"]["profile"]["cache_hits"], 0)


class RustRestoredDiagnosticTests(unittest.TestCase):
    """Exercise the real generated pack and public reports at original fixture sites."""

    # Independent expectations from the legacy diagnostic contract. A generic
    # unwrap, cast, or filesystem finding at these lines cannot satisfy them.
    EXPECTED = {
        "rust.casts.ptr-cast": ("info", "Raw pointer cast; verify layouts and lifetimes", (
            (126, "ptr as *mut u8"), (139, "bytes as *const [u8]"), (140, "ptr as *mut u8"))),
        "rust.parsing.parse-float-no-finite-check": ("info", "validate with is_finite() after parsing", (
            (150, "input.parse::<f64>().unwrap_or(0.0)"),)),
        "rust.numeric.instant-now-elapsed": ("warning", "you likely want elapsed() on a previously-stored Instant", (
            (159, "Instant::now().elapsed()"),)),
        "rust.numeric.instant-subtraction": ("warning", "use checked_sub()", (
            (160, "Instant::now() - Duration::from_secs(1)"),)),
        "rust.panic.from-slice-panic": ("warning", "validate length first or use try_from", (
            (176, "Nonce::from_slice(data)"), (177, "GenericArray::from_slice(data)"),
            (178, "Key::from_slice(data)"))),
        "rust.numeric.i64-negate-overflow": ("info", "consider checked_neg() or promote to i128", (
            (154, "1_i64.wrapping_neg()"), (155, "-(values.len() as i64)"))),
        "rust.numeric.wrapping-arithmetic": ("info", "verify this is intentional and not masking a bug", (
            (156, "1_u64.wrapping_add(values.len() as u64)"),
            (157, "1_u64.wrapping_sub(values.len() as u64)"),
            (158, "1_u64.wrapping_mul(values.len() as u64)"))),
        "rust.async.tokio-spawn-no-move": ("info", "consider `async move` to avoid borrow across await", (
            (61, "tokio::spawn(async { async_work().await })"),)),
        "rust.async.tokio-block-in-place": ("info", "ensure this is truly needed and guarded", (
            (64, "tokio::task::block_in_place("),)),
        "rust.filesystem.write-not-atomic": ("info", "for durability, write to a temp file and rename", (
            (185, "std::fs::write("),)),
        "rust.collections.map-clone": ("info", "can often be replaced with .cloned()", (
            (96, "items.iter().map(|item| item.clone())"),)),
        "rust.parsing.strict-utf8": ("warning", "consider from_utf8_lossy() for untrusted input", (
            (152, "String::from_utf8("), (153, "str::from_utf8("))),
        "rust.perf.regex-new-unwrap": ("info", "consider compile-time regex! or handle error with context", (
            (108, "regex::Regex::new("), (117, "regex::Regex::new("))),
        "rust.panic.debug-assert-macros": ("info", "ensure invariants are also enforced where needed", (
            (73, "debug_assert!("), (74, "debug_assert_eq!("), (75, "debug_assert_ne!("))),
    }

    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory(prefix="ubs_rust_restored_")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.fixture = self.root / "coverage.rs"
        shutil.copyfile(REPO_ROOT / "test-suite/rust/buggy/ast_grep_rule_pack_coverage.rs", self.fixture)
        self.source = self.fixture.read_text(encoding="utf-8")
        self.rules = self.root / "rules"
        rust_rules.generate(self.rules)

    def _process(self, command: list[str], cache_name: str, *, cache: bool = True) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, PYTHONPATH=str(HELPERS_DIR), PYTHONDONTWRITEBYTECODE="1",
                   UBS_NO_CACHE="0" if cache else "1", UBS_CACHE_DIR=str(self.root / cache_name),
                   UBS_CACHE_FILE=str(self.root / f"{cache_name}.stats"),
                   UBS_ENABLE_AUTO_UPDATE="0", UBS_PROFILE="1", NO_COLOR="1")
        proc = subprocess.run(command, cwd=self.root, env=env, text=True,
                              capture_output=True, timeout=180, check=False)
        self.assertIn(proc.returncode, (0, 1), proc.stdout + proc.stderr)
        return proc

    def _json(self, text: str, proc: subprocess.CompletedProcess[str]) -> dict:
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            self.fail(f"Invalid Rust report: {exc}; report={text!r}; stdout={proc.stdout!r}; stderr={proc.stderr!r}")

    def _native(self, target: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
        paths = self.root / "inputs"
        paths.write_bytes(os.fsencode(target) + b"\0")
        output = self.root / "native.json"
        proc = self._process([
            sys.executable, "-m", "ubs_core.rust_scan", "--files-from", str(paths),
            "--sink", str(self.root / "native.ndjson"), "--json-out", str(output),
            "--project-dir", str(self.root), "--ast-rule-dir", str(self.rules),
            "--skip-type-narrowing", "--quiet",
        ], "native-cache")
        self.assertTrue(output.is_file(), proc.stdout + proc.stderr)
        return proc, self._json(output.read_text(encoding="utf-8"), proc)

    def _cli(self, meta: bool, output_format: str, *, cache: bool = True) -> tuple[subprocess.CompletedProcess[str], dict]:
        command = ([str(REPO_ROOT / "ubs"), "--only=rust", "--no-auto-update"] if meta
                   else [str(REPO_ROOT / "modules/ubs-rust.sh")])
        proc = self._process([
            *command, "--no-cargo", f"--format={output_format}", str(self.fixture),
        ], f"cli-cache-{meta}", cache=cache)
        return proc, self._json(proc.stdout, proc)

    def _cli_cache_counts(self, meta: bool, payload: dict, proc: subprocess.CompletedProcess[str]) -> tuple[int, int]:
        if meta:
            return payload["profile"]["cache_hits"], payload["profile"]["cache_misses"]
        # The standalone Rust summary omits profile fields; its native scanner
        # still writes this real cache-statistics sidecar on every invocation.
        stats_path = self.root / f"cli-cache-{meta}.stats"
        self.assertTrue(stats_path.is_file(), proc.stdout + proc.stderr)
        stats = self._json(stats_path.read_text(encoding="utf-8"), proc)
        return stats["hits"], stats["misses"]

    def _expected_sites(self, anchors: tuple[tuple[int, str], ...]) -> list[tuple[int, int]]:
        lines = self.source.splitlines()
        return sorted((line, lines[line - 1].index(anchor) + 1) for line, anchor in anchors)

    def _assert_native(self, records: list[dict]) -> None:
        for rule, (severity, guidance, anchors) in self.EXPECTED.items():
            with self.subTest(rule=rule):
                hits = [record for record in records if record["rule"] == rule]
                self.assertEqual(sorted((hit["line"], hit["col"]) for hit in hits),
                                 self._expected_sites(anchors), hits)
                for hit in hits:
                    self.assertEqual(Path(hit["path"]).resolve(), self.fixture)
                    self.assertEqual(hit["severity"], severity)
                    self.assertIn(guidance, hit["message"])
        ordinary_asserts = [record for record in records if record["rule"] == "rust.panic.assert-macros"]
        self.assertFalse(any(record["line"] in (73, 74, 75) for record in ordinary_asserts))

    def _assert_sarif(self, payload: dict) -> list[tuple]:
        self.assertEqual(payload["version"], "2.1.0")
        results = [result for run in payload["runs"] for result in run.get("results", [])]
        normalized = []
        for rule, (severity, guidance, anchors) in self.EXPECTED.items():
            with self.subTest(rule=rule):
                hits = [result for result in results if result["ruleId"] == rule]
                sites = []
                for hit in hits:
                    location = hit["locations"][0]["physicalLocation"]
                    self.assertTrue(location["artifactLocation"]["uri"].endswith(self.fixture.name), location)
                    region = location["region"]
                    sites.append((region["startLine"], region["startColumn"]))
                    self.assertEqual(hit["level"], "note" if severity == "info" else severity)
                    self.assertIn(guidance, hit["message"]["text"])
                    normalized.append((rule, hit["level"], *sites[-1], hit["message"]["text"]))
                self.assertEqual(sorted(sites), self._expected_sites(anchors), hits)
        ordinary_asserts = [result for result in results if result["ruleId"] == "rust.panic.assert-macros"]
        self.assertFalse(any(result["locations"][0]["physicalLocation"]["region"]["startLine"] in (73, 74, 75)
                             for result in ordinary_asserts))
        return sorted(normalized)

    def test_original_sites_and_guidance_survive_native_cache_hits(self) -> None:
        cold_proc, cold = self._native(self.fixture)
        self.assertEqual(cold_proc.returncode, 1)
        self.assertEqual(cold["status"], "ok")
        self.assertEqual(cold["files"], 1)
        self.assertEqual((cold["profile"]["cache_hits"], cold["profile"]["cache_misses"]), (0, 1))
        self._assert_native(cold["findings"])
        cold_bytes = (self.root / "native.ndjson").read_bytes()
        warm_proc, warm = self._native(self.fixture)
        self.assertEqual(warm_proc.returncode, cold_proc.returncode)
        self.assertEqual((warm["profile"]["cache_hits"], warm["profile"]["cache_misses"]), (1, 0))
        self._assert_native(warm["findings"])
        self.assertEqual(warm["findings"], cold["findings"])
        self.assertEqual((self.root / "native.ndjson").read_bytes(), cold_bytes)

    def test_module_and_meta_sarif_preserve_uncached_and_cached_diagnostics(self) -> None:
        for meta in (False, True):
            with self.subTest(meta=meta):
                cold_proc, cold = self._cli(meta, "json")
                self.assertEqual(cold_proc.returncode, 1)
                self.assertEqual(self._cli_cache_counts(meta, cold, cold_proc), (0, 1))
                warm_proc, warm = self._cli(meta, "json")
                self.assertEqual(warm_proc.returncode, cold_proc.returncode)
                self.assertEqual(self._cli_cache_counts(meta, warm, warm_proc), (1, 0))
                cached_proc, cached = self._cli(meta, "sarif")
                self.assertEqual(cached_proc.returncode, cold_proc.returncode)
                cached_sites = self._assert_sarif(cached)
                uncached_proc, uncached = self._cli(meta, "sarif", cache=False)
                self.assertEqual(uncached_proc.returncode, cold_proc.returncode)
                self.assertEqual(self._assert_sarif(uncached), cached_sites)

    def test_safe_variants_comments_and_strings_do_not_trigger_restored_checks(self) -> None:
        target = self.root / "safe_variants.rs"
        target.write_text(
            "fn safe(input: &str, bytes: &[u8], value: i64, items: &[String]) {\n"
            "    let _ = value as usize;\n"
            "    let _ = input.parse::<f64>();\n"
            "    let started = Instant::now();\n"
            "    let _ = started.elapsed();\n"
            "    let _ = started.checked_sub(Duration::from_secs(1));\n"
            "    let _ = Nonce::try_from(bytes);\n"
            "    let _ = GenericArray::try_from(bytes);\n"
            "    let _ = Key::try_from(bytes);\n"
            "    let _ = value.checked_neg();\n"
            "    let _ = value.checked_add(1);\n"
            "    let _ = value.checked_sub(1);\n"
            "    let _ = value.checked_mul(1);\n"
            "    let _ = std::fs::rename(\"staged\", \"live\");\n"
            "    let _ = items.iter().cloned();\n"
            "    let _ = String::from_utf8_lossy(bytes);\n"
            "    let _ = str::from_utf8(bytes);\n"
            "    let _ = regex::Regex::new(input);\n"
            "    assert!(value != 0);\n"
            "    tokio::task::block_in_place(|| work());\n"
            "}\n"
            "async fn scheduled() { let task = tokio::spawn(async move { work() }); task.await; }\n"
            "fn work() {}\n"
            "// Instant::now().elapsed(); debug_assert!(false); Nonce::from_slice(bytes);\n"
            'const TEXT: &str = "tokio::spawn(async { work() }); value.wrapping_neg();";\n',
            encoding="utf-8",
        )
        _, doc = self._native(target)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual(doc["files"], 1)
        restored = [record for record in doc["findings"] if record["rule"] in self.EXPECTED]
        self.assertEqual(restored, [])


class RustJwtDecoderIdentityTests(unittest.TestCase):
    @staticmethod
    def hits(source: str) -> list[int]:
        with tempfile.TemporaryDirectory(prefix="ubs_rust_jwt_") as tmp:
            target = Path(tmp) / "input.rs"
            target.write_text(source, encoding="utf-8")
            return [line for _, line, _, _ in jwt_verification.find([target])]

    def test_binary_decoder_names_are_not_jwt_evidence(self) -> None:
        source = (
            "fn decode(bytes: &[u8]) -> Option<u8> { bytes.first().copied() }\n"
            "fn exercise(bytes: &[u8]) {\n"
            "    let _ = decode(bytes);\n"
            "    let _ = base64::decode(bytes);\n"
            "    let _ = Frame::decode(bytes);\n"
            "    let _ = codec.decode(bytes);\n"
            "}\n"
            "// use jsonwebtoken::decode;\n"
            'const DOC: &str = "use jsonwebtoken::decode;";\n'
            'const RAW_DOC: &str = r#"use jsonwebtoken::*;"#;\n'
            "/* use jsonwebtoken as jwt; */\n"
        )
        self.assertEqual(self.hits(source), [])

    def test_imported_and_qualified_jwt_decoders_still_require_binding(self) -> None:
        cases = [
            ("", "jsonwebtoken::decode"),
            ("", "::jsonwebtoken::decode"),
            ("use jsonwebtoken::decode;", "decode"),
            ("use jsonwebtoken::{Algorithm, decode, Validation};", "decode"),
            ("use jsonwebtoken::decode as parse_token;", "parse_token"),
            ("use jsonwebtoken::{decode as parse_token, Validation};", "parse_token"),
            ("use {base64::decode as bytes, jsonwebtoken::{decode as parse_token}};", "parse_token"),
            ("use jsonwebtoken as jwt;", "jwt::decode"),
            ("use jsonwebtoken::{self as jwt, Validation};", "jwt::decode"),
            ("extern crate jsonwebtoken as jwt;", "jwt::decode"),
            ("use jsonwebtoken::*;", "decode"),
            ("use jsonwebtoken as jwt; use jwt::decode as parse_token;", "parse_token"),
            ("use ::jsonwebtoken::{decode as parse_token};", "parse_token"),
        ]
        for imports, call in cases:
            with self.subTest(imports=imports, call=call):
                source = (
                    imports + "\n"
                    "fn verify(token: &str, key: &DecodingKey) {\n"
                    "    let validation = Validation::default();\n"
                    f"    let _ = {call}::<Claims>(token, key, &validation);\n"
                    "}\n"
                )
                self.assertEqual(self.hits(source), [4])
                bound = source.replace(
                    "    let validation = Validation::default();\n",
                    "    let mut validation = Validation::default();\n"
                    '    validation.set_issuer(&["issuer"]);\n'
                    '    validation.set_audience(&["audience"]);\n'
                    '    validation.set_required_spec_claims(&["exp", "iss", "aud"]);\n',
                )
                self.assertEqual(self.hits(bound), [])

    def test_unrelated_qualified_calls_do_not_inherit_a_jwt_import(self) -> None:
        self.assertEqual(self.hits(
            "use jsonwebtoken::decode;\n"
            "fn exercise(bytes: &[u8]) {\n"
            "    let _ = base64::decode(bytes);\n"
            "    let _ = Frame::decode(bytes);\n"
            "    let _ = codec.decode(bytes);\n"
            "}\n"
            "mod binary { fn decode(bytes: &[u8]) {} }\n"
        ), [])

    def test_imports_do_not_escape_their_rust_scope(self) -> None:
        cases = [
            "mod auth { use jsonwebtoken::decode; }\n"
            "mod binary {\n"
            "    fn decode(bytes: &[u8]) {}\n"
            "    fn run(bytes: &[u8]) { decode(bytes); }\n"
            "}\n",
            "fn auth(token: &str) { use jsonwebtoken::decode; }\n"
            "fn decode(bytes: &[u8]) {}\n"
            "fn binary(bytes: &[u8]) { decode(bytes); }\n",
            "use jsonwebtoken::decode;\n"
            "mod binary {\n"
            "    fn decode(bytes: &[u8]) {}\n"
            "    fn run(bytes: &[u8]) { decode(bytes); }\n"
            "}\n",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(self.hits(source), [])

    def test_local_bindings_shadow_imports_only_in_their_scope(self) -> None:
        source = (
            "use jsonwebtoken::decode;\n"
            "fn auth(token: &str, key: &DecodingKey) {\n"
            "    decode::<Claims>(token, key, &Validation::default());\n"
            "    {\n"
            "        let decode = |bytes: &[u8]| bytes.len();\n"
            "        decode(b\"binary\");\n"
            "    }\n"
            "    decode::<Claims>(token, key, &Validation::default());\n"
            "}\n"
            "fn binary(decode: fn(&[u8]), bytes: &[u8]) { decode(bytes); }\n"
        )
        self.assertEqual(self.hits(source), [3, 8])

    def test_value_bindings_do_not_hide_crate_namespaces_or_initializers(self) -> None:
        self.assertEqual(self.hits(
            "use jsonwebtoken::{self as jwt, decode};\n"
            "fn auth(token: &str, key: &DecodingKey) {\n"
            "    let jwt = 7;\n"
            "    jwt::decode::<Claims>(token, key, &Validation::default());\n"
            "    let decode = decode::<Claims>(token, key, &Validation::default());\n"
            "}\n"
        ), [4, 5])

    def test_local_module_names_do_not_impersonate_external_crates(self) -> None:
        self.assertEqual(self.hits(
            "mod jsonwebtoken { pub fn decode(bytes: &[u8]) {} }\n"
            "fn binary(bytes: &[u8]) { jsonwebtoken::decode(bytes); }\n"
            "use ::jsonwebtoken::decode as parse_token;\n"
            "fn auth(token: &str, key: &DecodingKey) {\n"
            "    parse_token::<Claims>(token, key, &Validation::default());\n"
            "}\n"
        ), [5])

    def test_unsafe_decoder_names_require_jwt_identity(self) -> None:
        self.assertEqual(self.hits(
            "fn insecure_decode(bytes: &[u8]) {}\n"
            "fn dangerous_unsafe_decode(bytes: &[u8]) {}\n"
            "fn run(bytes: &[u8]) {\n"
            "    insecure_decode(bytes);\n"
            "    dangerous_unsafe_decode(bytes);\n"
            "    binary::dangerous::insecure_decode(bytes);\n"
            "}\n"
        ), [])

    def test_unsafe_jwt_decoder_aliases_and_globs_still_report(self) -> None:
        cases = [
            ("", "jsonwebtoken::dangerous::insecure_decode"),
            ("use jsonwebtoken::dangerous::insecure_decode as parse;", "parse"),
            ("use jsonwebtoken::{dangerous::{insecure_decode as parse}};", "parse"),
            ("use jsonwebtoken::dangerous as unchecked;", "unchecked::insecure_decode"),
            ("use jsonwebtoken::dangerous::*;", "insecure_decode"),
            ("use jsonwebtoken::dangerous_unsafe_decode as parse;", "parse"),
            ("use jsonwebtoken::*;", "dangerous_unsafe_decode"),
            ("extern crate jsonwebtoken as jwt; use jwt::dangerous as unchecked;", "unchecked::insecure_decode"),
        ]
        for imports, call in cases:
            with self.subTest(imports=imports, call=call):
                self.assertEqual(self.hits(
                    imports + "\n"
                    "fn auth(token: &str) {\n"
                    f"    {call}::<Claims>(token);\n"
                    "}\n"
                ), [3])

    def test_nested_module_explicit_imports_keep_jwt_identity(self) -> None:
        source = (
            "use jsonwebtoken as jwt;\n"
            "mod auth {\n"
            "    use super::jwt::{decode as verify, dangerous::insecure_decode as parse};\n"
            "    fn run(token: &str, key: &DecodingKey) {\n"
            "        verify::<Claims>(token, key, &jwt::Validation::default());\n"
            "        parse::<Claims>(token);\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(self.hits(source), [5, 6])

    def test_original_jwt_security_fixtures_remain_classified(self) -> None:
        rust = REPO_ROOT / "test-suite" / "rust"
        self.assertEqual(list(jwt_verification.find([rust / "clean/jwt_verification.rs"])), [])
        self.assertEqual(
            [line for _, line, _, _ in jwt_verification.find([rust / "buggy/jwt_verification.rs"])],
            [11, 15, 23, 24, 32, 33, 41, 44, 52, 65],
        )


def expected_lines(path: Path, marker: str) -> list[int]:
    """1-based line numbers carrying ``expect: <marker>`` in a fixture."""
    token = f"expect: {marker}"
    return [
        idx
        for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if token in line
    ]


class HardcodedSecretsSymbolicConstantTests(unittest.TestCase):
    def hits(self, source: str) -> list[int]:
        with tempfile.TemporaryDirectory(prefix="ubs_fetch_credentials_") as tmp:
            target = Path(tmp) / "request.ts"
            target.write_text(source, encoding="utf-8")
            return [line for line, _ in sec_hardcoded_secrets.scan_file_findings(target)]

    def test_fetch_credentials_modes_are_not_secret_material(self) -> None:
        for mode in ("omit", "same-origin", "include"):
            for key in ("credentials", '"credentials"', "'credentials'"):
                for quote in ('"', "'", '`'):
                    with self.subTest(mode=mode, key=key, quote=quote):
                        value = f"{quote}{mode}{quote}"
                        self.assertEqual(self.hits(
                            f"await fetch(path, {{ {key}: {value}, headers: {{ Accept: 'application/json' }} }});\n"
                        ), [])

    def test_multiline_and_standalone_request_options_are_clean(self) -> None:
        self.assertEqual(self.hits(
            "const init: RequestInit = {\n"
            "  credentials: /* Fetch cookie policy */ 'same-origin',\n"
            "  headers: { Accept: 'application/json' },\n"
            "};\n"
            "await fetch(path, init);\n"
            "const request = new Request(path, { credentials: 'same-origin' });\n"
        ), [])

    def test_mode_text_does_not_exempt_other_secret_locations(self) -> None:
        cases = (
            "const credentials = 'same-origin';",
            "this.credentials = 'same-origin';",
            "const config = { password: 'same-origin' };",
            "const config = { apiKey: 'same-origin' };",
            "const config = { clientCredentials: 'same-origin' };",
            "const config = { CREDENTIALS: 'same-origin' };",
            "const config = { credentials: 'same-origin-secret' };",
            "const config = { credentials: ' same-origin ' };",
            "const config = { credentials: 'same-origin' + suffix };",
            "const config = { credentials: process.env.CREDENTIALS || 'same-origin' };",
            "const config = { credentials: process.env['API_KEY'] ?? 'same-origin' };",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(self.hits(source + '\n'), [1])

    def test_mode_property_does_not_hide_adjacent_or_nested_secrets(self) -> None:
        cases = (
            "credentials: 'same-origin', apiKey: 'live-key-973bc621'",
            "apiKey: 'live-key-973bc621', credentials: 'same-origin'",
            "credentials: 'same-origin', headers: { apiKey: 'live-key-973bc621' }",
            "credentials: 'same-origin', method: 'POST', password: 'live-key-973bc621'",
            "credentials: 'same-origin', 'apiKey': 'live-key-973bc621'",
            "credentials: 'same-origin', headers: { Accept: 'application/json' }, password: 'live-key-973bc621'",
        )
        for properties in cases:
            with self.subTest(properties=properties):
                self.assertEqual(self.hits(f"await fetch(path, {{ {properties} }});\n"), [1])

    def test_later_properties_ignore_inert_punctuation(self) -> None:
        cases = (
            "const config = { credentials: 'same-origin', note: \"{ password: 'live-key-973bc621' }\" };",
            "const config = { credentials: 'same-origin', note: `{ password: 'live-key-973bc621' }` };",
            "const config = { credentials: 'same-origin', pattern: /{ password: 'live-key-973bc621' }/ };",
            "const config = { credentials: 'same-origin' /* , password: 'live-key-973bc621' */ };",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(self.hits(source + '\n'), [])

    def test_error_code_dictionary_is_clean(self) -> None:
        findings = list(sec_hardcoded_secrets.scan_file_findings(JS_SECURITY / "error-code-constants-clean.mjs"))
        self.assertEqual(findings, [])

    def test_issue_snippet_is_clean(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs_gh102_js_") as tmp:
            target = Path(tmp) / "error-codes.mjs"
            target.write_text(
                "const CODES = Object.freeze({ CREDENTIALS: 'E_CREDENTIALS' });\n"
                "throw new Error(CODES.CREDENTIALS);\n",
                encoding="utf-8",
            )
            self.assertEqual(list(sec_hardcoded_secrets.scan_file_findings(target)), [])

    def test_credential_material_still_reported(self) -> None:
        fixture = JS_SECURITY / "error-code-constants-buggy.mjs"
        findings = list(sec_hardcoded_secrets.scan_file_findings(fixture))
        self.assertEqual(sorted(line for line, _ in findings), expected_lines(fixture, "secret"))

    def test_symbolic_constant_shape(self) -> None:
        for literal in ("'E_CREDENTIALS'", '"ERR-TOKEN-EXPIRED-401"', "`HTTP_401`", "'API_KEY_MISSING'"):
            self.assertTrue(sec_hardcoded_secrets.is_symbolic_constant(literal), literal)
        for literal in (
            "'sk_live_4f8a2b91cd77e530'", "'AKIAIOSFODNN7EXAMPLE'", "'SESSION_SECRET_9f3a7c1e2b4d'",
            "'e_credentials'", "'CREDENTIALS'", "'E_CREDENTIALS_'", "'4F8A_2B91'", "''",
        ):
            self.assertFalse(sec_hardcoded_secrets.is_symbolic_constant(literal), literal)


class YamlLoaderClassificationTests(unittest.TestCase):
    UNSAFE = unsafe_deserialization.YAML_UNSAFE_LOADER_RULE_ID
    UNRESOLVED = unsafe_deserialization.YAML_LOADER_UNRESOLVED_RULE_ID

    @staticmethod
    def hits(path: Path) -> dict[str, list[int]]:
        grouped: dict[str, list[int]] = {}
        for rule_id, _path, line, _col, _detail in unsafe_deserialization.find([path]):
            grouped.setdefault(rule_id, []).append(line)
        return grouped

    def test_safe_loader_subclasses_are_clean(self) -> None:
        self.assertEqual(self.hits(PY_SECURITY / "yaml_loader_clean.py"), {})

    def test_issue_snippet_is_clean(self) -> None:
        source = (
            "import yaml\n"
            "\n"
            "class StrictSafeLoader(yaml.SafeLoader):\n"
            "    pass\n"
            "\n"
            'yaml.load("title: fixture", Loader=StrictSafeLoader)\n'
        )
        self.assertEqual(unsafe_deserialization.analyze_source(source), [])

    def test_unsafe_and_unresolved_loaders_are_reported(self) -> None:
        fixture = PY_SECURITY / "yaml_loader_buggy.py"
        hits = self.hits(fixture)
        self.assertEqual(sorted(hits.get(self.UNSAFE, [])), expected_lines(fixture, "unsafe"))
        self.assertEqual(sorted(hits.get(self.UNRESOLVED, [])), expected_lines(fixture, "unresolved"))
        # The no-Loader call belongs to py.yaml-unsafe / py.security.yaml-load.
        for line in expected_lines(fixture, "no-loader"):
            for lines in hits.values():
                self.assertNotIn(line, lines)

    def test_reassuring_name_and_dynamic_tag_are_not_evidence(self) -> None:
        source = (
            "import yaml\n"
            "class SafeLoader(yaml.Loader):\n"
            "    pass\n"
            "class DynamicTagLoader(yaml.SafeLoader):\n"
            "    pass\n"
            "DynamicTagLoader.add_constructor(TAG, lambda loader, node: node.value)\n"
            "yaml.load(s, Loader=SafeLoader)\n"
            "yaml.load(s, Loader=DynamicTagLoader)\n"
            "yaml.load(s, Loader=yaml.SafeLoader)  # ubs:ignore\n"
        )
        self.assertEqual(
            [(rule.rsplit(".", 1)[-1], line) for rule, line, _ in unsafe_deserialization.analyze_source(source)],
            [("yaml-unsafe-loader", 7), ("yaml-loader-unresolved", 8)],
        )

    def test_registrations_via_alias_classmethod_and_library_constructors(self) -> None:
        source = (
            "import yaml as y\n"
            "from yaml import SafeLoader\n"
            "class A(y.SafeLoader):\n"
            "    pass\n"
            "y.add_constructor('tag:yaml.org,2002:python/object/apply', lambda l, n: None, Loader=A)\n"
            "class B(y.SafeLoader):\n"
            "    @classmethod\n"
            "    def install(cls):\n"
            "        cls.add_constructor('!!python/name:os.system', cls.construct_scalar)\n"
            "class C(SafeLoader):\n"
            "    pass\n"
            "C.add_constructor('!pair', y.SafeLoader.construct_mapping)\n"
            "C.add_multi_constructor('!x', SafeLoader.construct_yaml_map)\n"
            "y.load(s, Loader=A)\n"
            "y.load(s, Loader=B)\n"
            "y.load(s, Loader=C)\n"
        )
        self.assertEqual(
            [(rule.rsplit(".", 1)[-1], line) for rule, line, _ in unsafe_deserialization.analyze_source(source)],
            [("yaml-unsafe-loader", 14), ("yaml-unsafe-loader", 15)],
        )

    def test_legacy_pickle_loader_rule_unchanged(self) -> None:
        hits = self.hits(PY_SECURITY / "unsafe_deserialization_buggy.py")
        self.assertGreaterEqual(len(hits.get(unsafe_deserialization.RULE_ID, [])), 12)
        self.assertEqual(self.hits(PY_SECURITY / "unsafe_deserialization_clean.py"), {})


YAML_VARIANTS = "\n".join([
    "import yaml",
    "yaml.load(stream)",                                  # 2  no loader
    "yaml.load_all(stream)",                              # 3  no loader
    "yaml.load(open(path))",                              # 4  no loader, nested call
    "yaml.load(stream, Loader=yaml.SafeLoader)",          # 5
    "yaml.load(stream, yaml.SafeLoader)",                 # 6  positional loader
    "yaml.load(stream, Loader=StrictSafeLoader)",         # 7
    "yaml.load_all(stream, Loader=yaml.SafeLoader)",      # 8
    "yaml.load(stream, Loader=yaml.Loader)",              # 9  classified by the AST detector
    "yaml.safe_load(stream)",                             # 10
    "",
])
NO_LOADER_LINES = [2, 3, 4]


class YamlNoLoaderLayersTests(unittest.TestCase):
    def test_category7_regex_matches_single_argument_calls_only(self) -> None:
        pattern = next(p for p in PATTERNS if p.rule_id == "py.security.yaml-load")
        self.assertEqual([line for line, _ in iter_matches(pattern, YAML_VARIANTS)], NO_LOADER_LINES)

    def test_ast_grep_rule_matches_single_argument_calls_only(self) -> None:
        binary = shutil.which("ast-grep") or shutil.which("sg")
        if not binary:
            self.skipTest("ast-grep not installed")
        rule_text = dict(_RULES)["yaml-unsafe"]
        with tempfile.TemporaryDirectory(prefix="ubs_gh102_sg_") as tmp:
            rule = Path(tmp) / "yaml-unsafe.yml"
            rule.write_text(rule_text, encoding="utf-8")
            target = Path(tmp) / "variants.py"
            target.write_text(YAML_VARIANTS, encoding="utf-8")
            proc = subprocess.run(
                [binary, "scan", "-r", str(rule), "--report-style", "short", str(target)],
                capture_output=True, text=True, check=False, timeout=30,
            )
        lines = sorted(
            int(part.split(":")[1])
            for part in proc.stdout.splitlines()
            if part.startswith(str(target))
        )
        self.assertEqual(lines, NO_LOADER_LINES, proc.stdout + proc.stderr)


class ConstantTimeCompareDigestRoleTests(unittest.TestCase):
    @staticmethod
    def issue_lines(path: Path) -> list[int]:
        issues: list = []
        ctcompare_py.analyze(path, issues)
        return sorted(line for _path, line, _code in issues)

    def test_public_checksum_fixture_is_clean(self) -> None:
        self.assertEqual(self.issue_lines(PY_SECURITY / "public_checksum_compare_clean.py"), [])

    def test_authentication_comparisons_still_reported(self) -> None:
        fixture = PY_SECURITY / "public_checksum_compare_buggy.py"
        self.assertEqual(self.issue_lines(fixture), expected_lines(fixture, "secret_eq"))

    def test_existing_pairs_unchanged(self) -> None:
        self.assertEqual(self.issue_lines(PY_SECURITY / "constant_time_compare_clean.py"), [])
        self.assertEqual(self.issue_lines(PY_SECURITY / "parser_token_compare_clean.py"), [])
        self.assertEqual(len(self.issue_lines(PY_SECURITY / "constant_time_compare_buggy.py")), 6)
        self.assertEqual(len(self.issue_lines(PY_SECURITY / "parser_token_compare_buggy.py")), 5)

    def test_runtime_integrity_check_accepts_intact_and_rejects_modified_payload(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "public_checksum_compare_clean", PY_SECURITY / "public_checksum_compare_clean.py"
        )
        fixture = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(fixture)
        with tempfile.TemporaryDirectory(prefix="ubs_gh102_ct_") as tmp:
            root = Path(tmp)
            fixture.prepare_public_fixture(root)
            fixture.verify_public_fixture(root)  # intact payload verifies
            manifest_sha256 = __import__("json").loads((root / "manifest.json").read_text())["sha256"]
            self.assertTrue(fixture.verify_streamed(root, manifest_sha256))
            self.assertTrue(fixture.verify_named_algorithm(b"public article bytes", "sha256", manifest_sha256))
            (root / "article.html").write_bytes(b"public article bytes, edited")
            with self.assertRaises(RuntimeError):
                fixture.verify_public_fixture(root)
            self.assertFalse(fixture.verify_streamed(root, manifest_sha256))
            # Same length, different bytes: the size check alone must not pass it.
            (root / "article.html").write_bytes(b"public article BYTES")
            with self.assertRaises(RuntimeError):
                fixture.verify_public_fixture(root)


class RustPublicCredentialMetadataTests(unittest.TestCase):
    """Public locator labels and material values are different evidence classes."""

    CLEAN = '''const SEARCH_API_KEY_CREDENTIAL_HANDLE: &str = "cred_search_api_key";
const SEARCH_CREDENTIAL_ENV_VAR: &str = "SEARCH_API_KEY";
const CLIENT_SECRET_ENV_VAR: &str = "SEARCH_CLIENT_SECRET";
fn catalogue() {
    let secret_label = "credential-ref:catalog/live_api_key";
    let credential_ref = "credential-ref:catalog/client_secret";
    settings.insert("credential_handle", "cred_search_api_key");
}
'''
    MATERIAL = '''const SEARCH_API_KEY_CREDENTIAL_HANDLE: &str = "sk_live_abc123xyz";
const SEARCH_CREDENTIAL_ENV_VAR: &str = "actual-secret-credential";
const CLIENT_SECRET_ENV_VAR: &str = "literal-password-value";
fn catalogue() {
    let secret_label = "literal-secret-value";
    let credential_ref = "literal-token-value";
    settings.insert("credential_handle", "literal-token-value");
    let password = "credential-ref:catalog/client_secret";
    let auth_token = "ABC12345SECRET67890";
    let token = "opaque-continuation-value";
    let credential_handle = std::env::var("AUTH_TOKEN").unwrap_or("live-default-token".to_owned());
}
'''

    def setUp(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        self.scratch = tempfile.TemporaryDirectory(prefix="rust-credential-metadata-", dir=artifacts)
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)

    def test_metadata_requires_both_a_locator_target_and_a_locator_literal(self) -> None:
        clean = self.root / "metadata.rs"
        material = self.root / "material.rs"
        clean.write_text(self.CLEAN, encoding="utf-8")
        material.write_text(self.MATERIAL, encoding="utf-8")
        self.assertEqual(list(rust_hardcoded_secrets.find([clean], self.root)), [])
        self.assertEqual([hit[1] for hit in rust_hardcoded_secrets.find([material], self.root)],
                         [1, 2, 3, 5, 6, 7, 8, 9, 10, 11])

    def test_credential_locations_point_to_material_not_enclosing_headers(self) -> None:
        source = '''fn access_token_loader() {
    let access_token = "credential-material-731-retain";
}
fn api_token_cache() {
    if let Ok(mut cache) = token_cache.lock() {
        *cache = Some(Token {
            access_token: "credential-material-731-retain".to_owned(),
            id: 1,
            refresh_token: "credential-material-732-retain".to_owned(),
        });
    }
    let password =
        "credential-material-733-retain";
}
'''
        material = self.root / "material_locations.rs"
        material.write_text(source, encoding="utf-8")
        findings = list(rust_hardcoded_secrets.find([material], self.root))
        self.assertEqual([hit[1] for hit in findings], [2, 7, 9, 12])
        self.assertEqual([hit[3] for hit in findings],
                         [source.splitlines()[index - 1].strip() for index in [2, 7, 9, 12]])
        code, doc = RustPanicContextTests.scan(self, [material], categories=(8,), ast=False)
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.security.hardcoded-secrets"]
        self.assertEqual(code, 1)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual([hit["line"] for hit in hits], [2, 7, 9, 12])
        self.assertTrue(all(hit["severity"] == "critical" for hit in hits), hits)

    def test_multiline_env_fallback_location_retains_the_critical_default(self) -> None:
        source = '''fn access_token_fallback() -> String {
    let value =
        std::env::var("ACCESS_TOKEN")
            .unwrap_or("credential-material-734-retain".to_owned());
    value
}
'''
        material = self.root / "env_fallback_location.rs"
        material.write_text(source, encoding="utf-8")
        findings = list(rust_hardcoded_secrets.find([material], self.root))
        self.assertEqual([hit[1] for hit in findings], [3])
        self.assertEqual(findings[0][3], source.splitlines()[2].strip())

    def test_dynamic_credentials_without_a_literal_fallback_remain_clean(self) -> None:
        source = '''fn access_token_loader() -> Result<String, Error> {
    let access_token = std::env::var("ACCESS_TOKEN")?;
    Ok(access_token)
}
'''
        clean = self.root / "dynamic_credentials.rs"
        clean.write_text(source, encoding="utf-8")
        self.assertEqual(list(rust_hardcoded_secrets.find([clean], self.root)), [])

    def test_public_scanner_keeps_material_values_critical(self) -> None:
        clean = self.root / "metadata.rs"
        material = self.root / "material.rs"
        clean.write_text(self.CLEAN, encoding="utf-8")
        material.write_text(self.MATERIAL, encoding="utf-8")
        code, doc = RustPanicContextTests.scan(self, [clean, material], categories=(8,), ast=False)
        hits = [hit for hit in doc["findings"] if hit["rule"] == "rust.security.hardcoded-secrets"]
        self.assertEqual(code, 1)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual([hit["line"] for hit in hits], [1, 2, 3, 5, 6, 7, 8, 9, 10, 11])
        self.assertTrue(all(hit["severity"] == "critical" and Path(hit["path"]) == material
                            for hit in hits), hits)
        self.assertEqual(RustPanicContextTests.scan(self, [clean], categories=(8,), ast=False)[0], 0)


class RustComparisonBoundaryTests(unittest.TestCase):
    """Namespace arms and boolean destinations are not secret operands."""

    RULE = "rust.security.constant-time-compare"
    # Preserve the actual CASS ordering: a later diagnostic match arm used to
    # taint `doctor` in the fixpoint pass, corrupting both earlier comparisons.
    RESTORE = '''fn restore(command: doctor::DoctorBackupCommand,
           execution_mode: doctor::DoctorExecutionMode) {
    if command == doctor::DoctorBackupCommand::Restore {
        let apply_requested = execution_mode == doctor::DoctorExecutionMode::RestoreApply;
        let (restore_plan, plan_fingerprint) = doctor_restore_plan_payload(
            &data_dir,
            &db_path,
            &backup_id_text,
            &verification,
            apply_requested,
            requested_plan_fingerprint.clone(),
        );
        consume(restore_plan, plan_fingerprint);
    }
    match command {
        doctor::DoctorBackupCommand::Verify => {
            println!(
                "doctor backup {} verification: {}",
                backup_id_text,
                payload["backup_verification"]["status"]
            );
        }
        doctor::DoctorBackupCommand::Restore => {}
    }
}
'''
    COMPARISONS = '''fn verify(expected_signature: &str, provided: &str, ordinary: &str, expected: &str) {
    let alias: &str = expected_signature;
    alias != provided; // expect: typed-alias
    let mut value = ordinary;
    value = expected_signature;
    value == provided; // expect: assigned-alias
    expected_signature == (
        provided); // multiline right operand
    let password_matches = ordinary == expected;
    let _ = expected_signature == provided; // expect: discard-positive
    let _ = ordinary == expected;
    // ubs:ignore[unknown.public.rule]
    alias == provided; // expect: unrelated-scope
    // ubs:ignore[rust.security.constant-time-compare]
    alias == provided;
    alias == provided; // expect: adjacent-unmarked
}
fn comparison_is_not_assignment(candidate: &str, expected_signature: &str, ordinary: &str) {
    candidate == expected_signature; // expect: direct-positive
    candidate == ordinary;
}
fn local_namespace_shadow(provided: &str) {
    let doctor: &str = load_secret();
    doctor == provided; // expect: namespace-shadow
}
fn unrelated_function(doctor: &str, ordinary: &str) {
    doctor == ordinary;
}
fn branch_neighbors(mode: Mode, expected_signature: &str, provided: &str) {
    if mode == Mode::Restore {
        expected_signature == provided; // expect: branch-body
    }
    if expected_signature != provided { // expect: branch-condition
        consume(provided);
    }
    mode == Mode::Restore;
}
fn timing_safe(expected_signature: &[u8], provided: &[u8]) -> bool {
    expected_signature.ct_eq(provided).into()
}
'''
    PUBLIC_SIGNATURES = '''use std::collections::BTreeMap;

pub fn still_pending(
    model: &BTreeMap<String, String>,
    entries: &[BTreeMap<String, String>],
) -> bool {
    let Some(original) = model.get("sig") else {
        return false;
    };
    entries.iter().any(|entry| {
        let candidate = entry.get("sig");
        candidate == Some(original)
    })
}
'''

    def classified_sites(self, source: str) -> list[tuple[int, str]]:
        """Exercise the analyzer's existing public records, retaining inputs."""
        from ubs_core.registry import RunContext

        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="rust-signature-evidence-", dir=artifacts))
        path = root / "source.rs"
        path.write_text(source, encoding="utf-8")
        records = list(ctcompare_rust.run(RunContext(lang="rust", files=[path])))
        self.assertTrue(all(row["rule"] == "rust.ctcompare.secret_compare" for row in records), records)
        return [(row["line"], row["severity"]) for row in records]

    def test_bare_signature_map_keys_are_review_warnings(self) -> None:
        # A string key alone does not distinguish public transaction IDs from
        # authentication material. Keep a visible review finding, not a claim
        # that the value is secret or that the comparison is proven safe.
        self.assertEqual(self.classified_sites(self.PUBLIC_SIGNATURES), [(12, "warning")])
        for key in ("sig", "signature", "SIG", "Signature"):
            for expression in (f'row.get("{key}")', f'row["{key}"]',
                               f'row.get_mut("{key}")', f'row.get(r#"{key}"#)'):
                with self.subTest(expression=expression):
                    source = ('fn contains(row: Row, other: Value) {\n'
                              f'    let value = {expression};\n'
                              '    let alias = value;\n'
                              '    alias != other;\n}\n')
                    self.assertEqual(self.classified_sites(source), [(4, "warning")])
        direct = ('fn contains(row: Row, other: Value) {\n'
                  '    row.get("sig") == other;\n'
                  '    row["signature"] != other;\n}\n')
        self.assertEqual(self.classified_sites(direct), [(2, "warning"), (3, "warning")])

    def test_signature_authentication_evidence_stays_critical(self) -> None:
        bodies = (
            ('qualified-key', '    let value = row.get("webhook_signature");\n'
             '    value == supplied;\n'),
            ('hmac-key', '    row.get("hmac_sig") != supplied;\n'),
            ('auth-token', '    row.get("auth_token") == supplied;\n'),
            ('environment', '    let value = std::env::var("SIG");\n'
             '    value != supplied;\n'),
            ('signature-binding', '    let signature = row.get("sig");\n'
             '    signature == supplied;\n'),
            ('sig-binding', '    let sig = row.get("signature");\n'
             '    sig != supplied;\n'),
            ('expected-operand', '    let value = row.get("sig");\n'
             '    value == expected_signature;\n'),
            ('keyed-output', '    let value = row.get("signature");\n'
             '    let expected = hmac.finalize().into_bytes();\n'
             '    value == expected;\n'),
            ('later-secret-write', '    let value = row.get("sig");\n'
             '    value = row.get("api_key");\n'
             '    value == supplied;\n'),
            ('earlier-secret-write', '    let value = row.get("api_key");\n'
             '    value = row.get("sig");\n'
             '    value == supplied;\n'),
            ('mixed-clause', '    let value = row.get("sig");\n'
             '    value == supplied && expected_signature == supplied;\n'),
            ('verification-call', '    authenticate_request(row);\n'
             '    let value = row.get("sig");\n'
             '    value == supplied;\n'),
            ('multiline-verification-call', '    verify\n        (row);\n'
             '    let value = row.get("signature");\n'
             '    value == supplied;\n'),
            ('generic-authentication-call', '    authenticate::<User>(row);\n'
             '    row.get("sig") == supplied;\n'),
            ('nested-generic-authentication-call', '    authenticate::<Vec<User>>(row);\n'
             '    row.get("sig") == supplied;\n'),
        )
        for name, body in bodies:
            with self.subTest(case=name):
                source = 'fn compare(row: Row, supplied: Value) {\n' + body + '}\n'
                line = next(number for number, text in enumerate(source.splitlines(), 1)
                            if ' == ' in text or ' != ' in text)
                self.assertEqual(self.classified_sites(source), [(line, "critical")])
        for name in ("verify", "verify_signature", "authenticate", "verifyWebhook"):
            with self.subTest(function=name):
                source = (f'fn {name}(\n    row: Row,\n    supplied: Value,\n) -> bool {{\n'
                          '    let value = row.get("sig");\n'
                          '    value == supplied\n}\n')
                self.assertEqual(self.classified_sites(source), [(6, "critical")])
        self.assertEqual(self.classified_sites(
            'fn contains(row: Row, supplied: Value) { authenticate(); row.get("sig") == supplied; }'),
            [(1, "critical")])
        for source in (
            'fn unrelated() {} fn verify(row: Row, supplied: Value) { row.get("sig") == supplied; }',
            'fn verify() {} fn contains(row: Row, supplied: Value) { row.get("sig") == supplied; }',
        ):
            with self.subTest(same_line=source):
                self.assertEqual(self.classified_sites(source), [(1, "critical")])
        self.assertEqual(self.classified_sites(
            'fn unrelated() {} fn verify(row: Row, supplied: Value) {\n'
            '    row.get("sig") == supplied;\n}\n'), [(2, "critical")])
        self.assertEqual(self.classified_sites(
            'fn verify(){fn unrelated(){}\n    row.get("sig") == supplied;\n}\n'),
            [(2, "critical")])

    def test_signature_lookup_scope_alias_and_lexical_boundaries(self) -> None:
        source = '''fn verify_signature(row: Row, supplied: Value) {
    let candidate = row.get("sig");
    candidate == supplied;
}
fn contains(row: Row, supplied: Value) {
    let candidate = row.get("sig");
    // verify_signature(candidate, supplied) is documentation only.
    let description = "authenticate(row.get(\\\"sig\\\"))";
    candidate == supplied;
}
fn other(candidate: Value, supplied: Value) {
    candidate == supplied;
}
fn safe(row: Row, supplied: Value) {
    let candidate = row.get("sig");
    candidate.is_none() == true;
    candidate == None;
    candidate.ct_eq(supplied);
}
'''
        self.assertEqual(self.classified_sites(source), [(3, "critical"), (9, "warning")])
        for marker, expected in (("rust.security.constant-time-compare", []),
                                 ("rust.security.other", [(4, "warning")])):
            with self.subTest(marker=marker):
                marked = ('fn contains(row: Row, supplied: Value) {\n'
                          '    let candidate = row.get("sig");\n'
                          f'    // ubs:ignore[{marker}]\n'
                          '    candidate == supplied;\n}\n')
                self.assertEqual(self.classified_sites(marked), expected)
        for evidence in ('build::<AuthContext>();', 'Vec::<auth::Context>::new();',
                         'let text = r#"authenticate::<User>(row)"#;'):
            with self.subTest(type_or_text=evidence):
                source = ('fn contains(row: Row, supplied: Value) {\n'
                          f'    {evidence}\n    row.get("sig") == supplied;\n}}\n')
                self.assertEqual(self.classified_sites(source), [(3, "warning")])
        self.assertEqual(self.classified_sites(
            'fn unrelated() {} fn contains(row: Row, supplied: Value) { row.get("sig") == supplied; }'),
            [(1, "warning")])
        self.assertEqual(self.classified_sites(
            'fn contains(){fn verify(){}\n    row.get("sig") == supplied;\n}\n'),
            [(2, "warning")])

    def test_timing_safe_calls_do_not_hide_other_secret_comparisons(self) -> None:
        bodies = {
            "safe-before-and": '    bool::from(expected_signature.ct_eq(supplied)) && password == candidate; // expect-critical\n',
            "safe-after-or": '    password != candidate || bool::from(expected_signature.ct_eq(supplied)); // expect-critical\n',
            "neighboring-statement": '    crypto_memcmp(expected_signature, supplied); password == candidate; // expect-critical\n',
            "continued-expression": ('    password == candidate // expect-critical\n'
                                     '        && constant_time_eq(expected_signature, supplied);\n'),
            "nested-comparison": ('    constant_time_eq(if password == candidate { b"y" } else { b"n" }, expected); // expect-critical\n'),
            "quoted-decoy": '    let example = r#"signature.ct_eq(supplied)"#; password == candidate; // expect-critical\n',
            "trait-import": '    use subtle::ConstantTimeEq; password == candidate; // expect-critical\n',
            "alias-before-call": ('    let value = password; crypto_memcmp(expected_signature, supplied);\n'
                                  '    value == candidate; // expect-critical\n'),
            "mixed-result-alias": ('    let value = (password, bool::from(expected_signature.ct_eq(supplied))).0;\n'
                                    '    value == candidate; // expect-critical\n'),
            "plain-unsafe": '    password == candidate; // expect-critical\n',
            "plain-safe": '    expected_signature.ct_eq(supplied);\n',
            "safe-result": '    bool::from(expected_signature.ct_eq(supplied)) == ready;\n',
            "safe-receiver-chain": '    bool::from(expected_signature.as_ref().ct_eq(supplied)) == ready;\n',
            "safe-generic-receiver": '    bool::from(std::convert::AsRef::<[u8]>::as_ref(expected_signature).ct_eq(supplied)) == ready;\n',
            "safe-trait-qualified": '    bool::from(subtle::ConstantTimeEq::ct_eq(expected_signature, supplied)) == ready;\n',
            "safe-ufcs": '    bool::from(<[u8] as subtle::ConstantTimeEq>::ct_eq(expected_signature, supplied)) == ready;\n',
            "safe-free-call-result": '    constant_time_eq(expected_signature, supplied) == ready;\n',
            "safe-alias": ('    let value = bool::from(expected_signature.ct_eq(supplied));\n'
                           '    value == ready;\n'),
            "safe-conjunction-alias": ('    let value = bool::from(expected_signature.ct_eq(supplied)) && ready;\n'
                                       '    value == ready;\n'),
            "public-neighbor": '    bool::from(expected_signature.ct_eq(supplied)) && mode == "read";\n',
            "comment-decoy": '    mode /* password */ == "read" && bool::from(expected_signature.ct_eq(supplied));\n',
            "raw-string-decoy": '    let example = r#"password == candidate signature.ct_eq(supplied)"#; mode == "read";\n',
            "length-guard": '    expected_signature.len() == supplied.len() && bool::from(expected_signature.ct_eq(supplied));\n',
            "suppressed": ('    password == candidate || bool::from(expected_signature.ct_eq(supplied)); '
                           '// ubs:ignore[rust.security.constant-time-compare]\n'),
        }
        for name, body in bodies.items():
            with self.subTest(case=name):
                source = ('fn check(password: &str, candidate: &str, expected_signature: &[u8],\n'
                          '         supplied: &[u8], ready: bool, mode: &str) {\n' + body + '}\n')
                expected = [(line, "critical") for line, text in enumerate(source.splitlines(), 1)
                            if "// expect-critical" in text]
                self.assertEqual(self.classified_sites(source), expected, source)
        ambiguous = ('fn contains(row: Row, supplied: Value, other: Value) {\n'
                     '    row.get("sig") == supplied || bool::from(expected_signature.ct_eq(other));\n}\n')
        self.assertEqual(self.classified_sites(ambiguous), [(2, "warning")])
        independent_range = ('fn check(secret_byte: u8, provided: u8, expected: std::ops::Range<u8>) {\n'
                             '    let _ = (secret_byte..provided.ct_eq(&0).unwrap_u8()) == expected;\n}\n')
        self.assertEqual(self.classified_sites(independent_range), [(2, "critical")])
        macro_receiver = ('fn check(provided: &[u8], expected: bool) {\n'
                          '    let _ = bool::from(secret_value!().ct_eq(provided)) == expected;\n}\n')
        self.assertEqual(self.classified_sites(macro_receiver), [])

    def test_timing_safe_neighbors_public_json_sarif_and_cache(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="rust-safe-neighbor-public-", dir=artifacts))
        project = root / "project"
        project.mkdir()
        unsafe = project / "unsafe.rs"
        unsafe.write_text('''use subtle::ConstantTimeEq;
fn check(password: &str, candidate: &str, expected_signature: &[u8], supplied: &[u8]) -> bool {
    password == candidate || bool::from(expected_signature.ct_eq(supplied))
}
''', encoding="utf-8")
        safe = project / "safe.rs"
        safe.write_text('''use subtle::ConstantTimeEq;
fn check(expected_signature: &[u8], supplied: &[u8], ready: bool) -> bool {
    bool::from(expected_signature.ct_eq(supplied)) == ready
}
''', encoding="utf-8")
        for entry in ("module", "runner"):
            statistics = root / f"{entry}-stats.json"
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_CACHE="0",
                       UBS_CACHE_DIR=str(root / f"{entry}-cache"),
                       UBS_CACHE_FILE=str(statistics), UBS_PROFILE="1", NO_COLOR="1")
            for output_format in ("json", "sarif"):
                with self.subTest(entry=entry, format=output_format):
                    report = root / f"{entry}-{output_format}.ndjson"
                    if entry == "module":
                        command = [str(REPO_ROOT / "modules/ubs-rust.sh"), "--no-cargo", "--only=8",
                                   f"--report-json={report}"]
                    else:
                        command = [str(REPO_ROOT / "ubs"), "--only=rust", "--no-cargo",
                                   "--no-auto-update", "--no-config"]
                    command += ["--ci", "--no-color", f"--format={output_format}", str(project)]
                    started = time.monotonic()
                    proc = subprocess.run(command, cwd=root, env=env, text=True,
                                          capture_output=True, timeout=180)
                    prefix = root / f"{entry}-{output_format}"
                    prefix.with_suffix(".stdout").write_text(proc.stdout, encoding="utf-8")
                    prefix.with_suffix(".stderr").write_text(proc.stderr, encoding="utf-8")
                    prefix.with_suffix(".receipt.json").write_text(json.dumps({
                        "command": command, "exit": proc.returncode, "seconds": time.monotonic() - started,
                        "source_sha256": hashlib.sha256(unsafe.read_bytes()).hexdigest(),
                        "helper_sha256": hashlib.sha256(Path(ctcompare_rust.__file__).read_bytes()).hexdigest(),
                    }, indent=2) + "\n", encoding="utf-8")
                    context = f"{command!r}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                    self.assertEqual(proc.returncode, 1, context)
                    document = json.loads(proc.stdout)
                    if output_format == "json":
                        self.assertEqual(document["status"], "ok", context)
                        totals = document if entry == "module" else document["totals"]
                        self.assertEqual((totals["files"], totals["critical"], totals["warning"]), (2, 1, 0), context)
                        records = (document["findings"] if entry == "runner" else
                                   [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()])
                        rows = [row for row in records
                                if row.get("rule", row.get("rule_id")) == self.RULE]
                        self.assertEqual([(row["line"], row["severity"]) for row in rows], [(3, "critical")], context)
                        path = rows[0]["path"] if entry == "module" else rows[0]["file"]
                        self.assertEqual((root / path).resolve(), unsafe, context)
                    else:
                        rows = [row for run in document["runs"] for row in run["results"]
                                if row["ruleId"] == self.RULE]
                        self.assertEqual(len(rows), 1, context)
                        self.assertEqual(rows[0]["level"], "error", context)
                        location = rows[0]["locations"][0]["physicalLocation"]
                        self.assertEqual(location["region"]["startLine"], 3, context)
                        self.assertEqual(sarif_location_path(location["artifactLocation"]["uri"], root).resolve(),
                                         unsafe, context)
                    if entry == "module":
                        stats = json.loads(statistics.read_text(encoding="utf-8"))
                        self.assertEqual((stats["hits"], stats["misses"]),
                                         (0, 2) if output_format == "json" else (2, 0), context)

    def test_signature_review_public_formats_cache_and_exit_policy(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="rust-signature-public-", dir=artifacts))
        project = root / "project"
        project.mkdir()
        source = project / "ledger.rs"
        source.write_text(self.PUBLIC_SIGNATURES, encoding="utf-8")
        authentication = ('fn compare(row: Row, supplied: Value) {\n'
                          '    authenticate::<User>(row);\n'
                          '    let value = row.get("sig");\n'
                          '    value == supplied;\n}\n')
        receipts = []
        for entry in ("module", "runner"):
            statistics = root / f"{entry}-cache.json"
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_CACHE="0",
                       UBS_CACHE_DIR=str(root / f"{entry}-cache"),
                       UBS_CACHE_FILE=str(statistics), UBS_PROFILE="1", NO_COLOR="1")
            for phase, output_format, fail_warning in (
                ("cold", "json", False), ("warm", "sarif", False),
                ("text", "text", False), ("strict", "json", True),
            ):
                with self.subTest(entry=entry, phase=phase):
                    report = root / f"{entry}-{phase}.ndjson"
                    if entry == "module":
                        command = [str(REPO_ROOT / "modules/ubs-rust.sh"), "--no-cargo", "--ci",
                                   "--no-color", "--only=8", f"--report-json={report}"]
                    else:
                        command = [str(REPO_ROOT / "ubs"), "--only=rust", "--no-cargo",
                                   "--no-auto-update", "--no-config", "--no-color"]
                    command += [f"--format={output_format}"]
                    if fail_warning:
                        command.append("--fail-on-warning")
                    command.append(str(project))
                    started = time.monotonic()
                    proc = subprocess.run(command, cwd=root, env=env, text=True,
                                          capture_output=True, timeout=180)
                    (root / f"{entry}-{phase}.stdout").write_text(proc.stdout, encoding="utf-8")
                    (root / f"{entry}-{phase}.stderr").write_text(proc.stderr, encoding="utf-8")
                    receipts.append({"entry": entry, "phase": phase, "command": command,
                                     "returncode": proc.returncode,
                                     "elapsed": time.monotonic() - started,
                                     "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest()})
                    (root / "receipts.json").write_text(json.dumps(receipts, indent=2) + "\n", encoding="utf-8")
                    context = f"{command!r}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                    self.assertEqual(proc.returncode, int(fail_warning), context)
                    if output_format == "text":
                        self.assertIn("review authentication context", proc.stdout, context)
                        rendered = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
                        samples = re.findall(r"^\s+(.+):(\d+):(\d+) \[rule:"
                                             + re.escape(self.RULE) + r"\]", rendered, re.MULTILINE)
                        self.assertEqual([((root / path).resolve(), int(line), int(col))
                                          for path, line, col in samples], [(source, 12, 1)], context)
                        continue
                    document = json.loads(proc.stdout)
                    if output_format == "sarif":
                        rows = [row for run in document["runs"] for row in run["results"]
                                if row["ruleId"] == self.RULE]
                        self.assertEqual(len(rows), 1, context)
                        self.assertEqual(rows[0]["level"], "warning", context)
                        location = rows[0]["locations"][0]["physicalLocation"]
                        self.assertEqual(location["region"]["startLine"], 12, context)
                        self.assertEqual(sarif_location_path(location["artifactLocation"]["uri"], root).resolve(),
                                         source, context)
                    else:
                        rows = (document["findings"] if entry == "runner" else
                                [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()])
                        rows = [row for row in rows if row.get("rule_id", row.get("rule")) == self.RULE]
                        self.assertEqual([(row["line"], row["severity"]) for row in rows],
                                         [(12, "warning")], context)
                        totals = document["totals"] if entry == "runner" else document
                        self.assertEqual((totals["critical"], totals["warning"]), (0, 1), context)
                    if entry == "module":
                        stats = json.loads(statistics.read_text(encoding="utf-8"))
                        self.assertEqual((stats["hits"], stats["misses"]),
                                         (0, 1) if phase == "cold" else (1, 0), context)

        # One public ID can have both severities in the same cached report.
        # A real verification context must still make ordinary CI fail.
        positive = project / "authenticate.rs"
        positive.write_text(authentication, encoding="utf-8")
        for phase in ("mixed-cold", "mixed-warm"):
            report = root / f"{phase}.ndjson"
            command = [str(REPO_ROOT / "modules/ubs-rust.sh"), "--no-cargo", "--ci", "--no-color",
                       "--only=8", "--format=json", f"--report-json={report}", str(project)]
            proc = subprocess.run(command, cwd=root, env=env, text=True, capture_output=True, timeout=180)
            (root / f"{phase}.stdout").write_text(proc.stdout, encoding="utf-8")
            (root / f"{phase}.stderr").write_text(proc.stderr, encoding="utf-8")
            context = f"{command!r}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
            self.assertEqual(proc.returncode, 1, context)
            document = json.loads(proc.stdout)
            self.assertEqual((document["critical"], document["warning"]), (1, 1), context)
            rows = [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(sorted((row["rule"], row["line"], row["severity"]) for row in rows),
                             [(self.RULE, 4, "critical"), (self.RULE, 12, "warning")], context)

    def expected_sites(self, source: str) -> list[tuple[int, str]]:
        return [(number, line.strip()) for number, line in enumerate(source.splitlines(), 1)
                if "// expect:" in line or line.strip() == "expected_signature == ("]

    def test_real_restore_match_arm_does_not_taint_namespace(self) -> None:
        self.assertEqual(ctcompare_rust.scan_file(self.RESTORE), [])

    def test_tainted_local_names_do_not_taint_members_paths_or_patterns(self) -> None:
        # These reads have the same meaning before and after renaming the
        # unrelated secret local. In particular, fields, types and macros
        # are not references to a value binding with the same spelling.
        cases = (
            ("field", "hash", "a.hash == b.hash"),
            ("raw-field", "hash", "a.r#hash == b.r#hash"),
            ("method", "tip", "chain.tip() == height"),
            ("method-comment", "tip", "chain. /* member */ tip() == height"),
            ("path-member", "now", "Instant::now() == at"),
            ("path-root", "Instant", "Instant::now() == at"),
            ("path-middle", "time", "std::time::Instant::now() == at"),
            ("path-alias", "now", "let start = Instant::now();\n    start == at"),
            ("member-alias", "hash", "let selected = a.hash;\n    selected == b.hash"),
            ("macro", "stamp", "stamp!() == other"),
            ("discard", "_", "pairs.iter().any(|(first, _)| *first == height)"),
            ("lifetime", "data", "let selected = value as &'data str;\n    selected == other"),
        )
        for kind, name, expression in cases:
            for binding in (name, "stored"):
                with self.subTest(case=kind, binding=binding):
                    source = ("fn compare<'data>(password: &str, other: &str) {\n"
                              f"    let {binding} = hash_password(password);\n"
                              f"    {expression};\n}}\n")
                    self.assertEqual(ctcompare_rust.scan_file(source), [], source)

    def test_reference_filter_preserves_secret_receivers_arguments_and_ranges(self) -> None:
        source = '''fn compare(password: &str, other: Value, lower: Value) {
    let hash = hash_password(password);
    let alias = hash;
    alias == other; // expect: local-alias
    hash.value == other; // expect: receiver
    hash.clone() != other; // expect: receiver-call
    convert(hash) == other; // expect: call-argument
    converter::convert(&hash) == other; // expect: qualified-call-argument
    (lower..hash) == other; // expect: range-upper
    (lower..=hash) == other; // expect: inclusive-range-upper
    (hash..other) == lower; // expect: range-lower
    r#hash == other; // expect: raw-identifier
    wrapper!(hash) == other; // expect: macro-argument
    self.api_key == other; // expect: explicit-secret-member
    settings::API_KEY != other; // expect: explicit-secret-path
    let copied = helper::convert(hash);
    copied == other; // expect: qualified-call-alias
}
'''
        self.assertEqual(ctcompare_rust.scan_file(source), self.expected_sites(source))

    def test_ambiguous_signature_aliases_use_the_same_reference_boundaries(self) -> None:
        source = '''fn contains(row: Row, a: Block, b: Block, other: Value) {
    let hash = row.get("sig");
    a.hash == b.hash;
    let selected = a.hash;
    selected == b.hash;
    let copy = hash;
    copy == other;
    hash.value == other;
}
'''
        self.assertEqual(self.classified_sites(source), [(7, "warning"), (8, "warning")])

    def test_reference_boundaries_reach_native_reports_and_cached_replay(self) -> None:
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="rust-reference-boundaries-", dir=artifacts))
        project = root / "project"
        project.mkdir()
        clean = project / "public.rs"
        clean.write_text('''fn same_block(password: &str, a: &Block, b: &Block) -> bool {
    let hash = hash_password(password);
    store(&hash);
    a.hash == b.hash
}
''', encoding="utf-8")
        unsafe = project / "material.rs"
        unsafe.write_text('''fn same_value(password: &str, other: &str) -> bool {
    let hash = hash_password(password);
    let copied = helper::convert(&hash);
    copied == other
}
''', encoding="utf-8")
        for entry in ("module", "runner"):
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith("UBS_")}
            env.update(PYTHONDONTWRITEBYTECODE="1", UBS_NO_AUTO_UPDATE="1", NO_COLOR="1",
                       UBS_NO_CACHE="0", UBS_PROFILE="1")
            for output_format in ("json", "sarif"):
                statistics = root / f"{entry}-{output_format}-stats.json"
                env.update(UBS_CACHE_DIR=str(root / f"{entry}-{output_format}-cache"),
                           UBS_CACHE_FILE=str(statistics))
                for phase in ("cold", "warm"):
                    with self.subTest(entry=entry, format=output_format, phase=phase):
                        prefix = root / f"{entry}-{output_format}-{phase}"
                        report = prefix.with_suffix(".ndjson")
                        if entry == "module":
                            command = [str(REPO_ROOT / "modules/ubs-rust.sh"), "--only=8",
                                       f"--report-json={report}"]
                        else:
                            command = [str(REPO_ROOT / "ubs"), "--only=rust",
                                       "--no-auto-update", "--no-config"]
                        command += ["--ci", "--no-color", "--no-cargo",
                                    f"--format={output_format}", str(project)]
                        started = time.monotonic()
                        proc = subprocess.run(command, cwd=root, env=env, text=True,
                                              capture_output=True, timeout=180)
                        prefix.with_suffix(".stdout").write_text(proc.stdout, encoding="utf-8")
                        prefix.with_suffix(".stderr").write_text(proc.stderr, encoding="utf-8")
                        prefix.with_suffix(".receipt.json").write_text(json.dumps({
                            "command": command, "exit": proc.returncode,
                            "seconds": time.monotonic() - started,
                            "source_sha256": hashlib.sha256(unsafe.read_bytes()).hexdigest(),
                            "helper_sha256": hashlib.sha256(Path(ctcompare_rust.__file__).read_bytes()).hexdigest(),
                        }, indent=2) + "\n", encoding="utf-8")
                        context = f"{command!r}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                        print(f"[rust-references-{entry}-{output_format}-{phase}] "
                              f"exit={proc.returncode} artifacts={root}")
                        self.assertEqual(proc.returncode, 1, context)
                        document = json.loads(proc.stdout)
                        if output_format == "json":
                            self.assertEqual(document["status"], "ok", context)
                            totals = document if entry == "module" else document["totals"]
                            self.assertEqual((totals["files"], totals["critical"], totals["warning"]),
                                             (2, 1, 0), context)
                            rows = (document["findings"] if entry == "runner" else
                                    [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()])
                            rows = [row for row in rows if row.get("rule", row.get("rule_id")) == self.RULE]
                            self.assertEqual([(row["line"], row["severity"]) for row in rows],
                                             [(4, "critical")], context)
                            path = rows[0]["path"] if entry == "module" else rows[0]["file"]
                            self.assertEqual((root / path).resolve(), unsafe, context)
                        else:
                            rows = [row for run in document["runs"] for row in run["results"]
                                    if row["ruleId"] == self.RULE]
                            self.assertEqual(len(rows), 1, context)
                            self.assertEqual(rows[0]["level"], "error", context)
                            location = rows[0]["locations"][0]["physicalLocation"]
                            self.assertEqual(location["region"]["startLine"], 4, context)
                            self.assertEqual(sarif_location_path(location["artifactLocation"]["uri"], root).resolve(),
                                             unsafe, context)
                        if entry == "module":
                            stats = json.loads(statistics.read_text(encoding="utf-8"))
                            self.assertEqual((stats["hits"], stats["misses"]),
                                             (0, 2) if phase == "cold" else (2, 0), context)

    def test_quoted_equals_fields_do_not_seed_or_revoke_module_taint(self) -> None:
        literals = (
            ("ordinary", "&'static str", '"KEY=VALUE credential secret"'),
            ("byte", "&'static [u8]", 'b"KEY=VALUE credential secret"'),
            ("raw", "&'static str", 'r#"KEY=VALUE credential secret"#'),
            ("character", "char", "'='"),
        )
        for kind, field_type, literal in literals:
            with self.subTest(kind=kind):
                source = f'''struct Help {{
    summary: {field_type},
    usage: {field_type},
    credential_handle: {field_type},
}}
const credential_handle: &str = "cred_provider_runtime";
const HELP: Help = Help {{
    summary: {literal},
    usage: {literal},
    credential_handle: {literal},
}};
fn ordinary(summary: u64, usage: u64, expected_rows: u64, supplied: &str) {{
    let accounted = summary;
    summary != expected_rows;
    accounted != expected_rows;
    usage != expected_rows;
    credential_handle == supplied;
}}
'''
                self.assertEqual(ctcompare_rust.scan_file(source), [])
                field = f"summary: {literal}"
                self.assertEqual(ctcompare_rust.clean_operand_text(field), field)

    def test_real_assignments_keep_secret_literal_and_lookup_rhs(self) -> None:
        source = '''const SERVER_SECRET: &str = "credential=material-retained";
static PRIVATE_TOKEN: &str = r#"token=material-retained"#;
fn verify(payload: Value, supplied: &str, ordinary: &str) {
    SERVER_SECRET != supplied; // expect: module-secret
    PRIVATE_TOKEN == supplied; // expect: module-token
    let typed_alias: &str = SERVER_SECRET;
    typed_alias == supplied; // expect: typed-alias
    let typed_env: String = std::env::var("AUTH_TOKEN").unwrap();
    typed_env == supplied; // expect: typed-env-alias
    let mut reassigned = ordinary.to_owned();
    reassigned = std::env::var("AUTH_TOKEN").unwrap();
    reassigned != supplied; // expect: reassigned-env
    let field = payload["auth_token"].as_str().unwrap();
    field != supplied; // expect: indexed-alias
    let keyed = payload.get("api_key").and_then(Value::as_str).unwrap();
    keyed == supplied; // expect: keyed-alias
    std::env::var("API_KEY").unwrap() != supplied; // expect: direct-env
    payload["auth_token"].as_str().unwrap() != supplied; // expect: direct-index
    let credential_handle = std::env::var("REAL_SECRET").unwrap();
    let alias = credential_handle.as_str();
    alias == supplied; // expect: late-locator-alias
    let credential_handle = "cred_provider_runtime";
}
'''
        expected = self.expected_sites(source)
        self.assertEqual(len(expected), 10)
        self.assertEqual(ctcompare_rust.scan_file(source), expected)

    def test_public_operands_do_not_combine_into_secret_vocabulary(self) -> None:
        operands = ("PUBLIC_API_PROFILE", "hex::encode(Sha256::digest(profile_bytes))")
        for operand in operands:
            self.assertFalse(ctcompare_rust.is_sensitive_operand_text(operand), operand)
        self.assertFalse(ctcompare_rust.is_sensitive_operand_text(
            "hex::encode(Sha256::digest(PUBLIC_API_PROFILE))"))
        source = '''const SEARCH_API_KEY_CREDENTIAL_HANDLE: &str = "cred_search_api_key";
fn integrity(manifest: Manifest, refusal_code: &str, requirement: Requirement) {
    hex::encode(Sha256::digest(PUBLIC_API_PROFILE)) != manifest.content_hash_sha256;
    match mode {
        Mode::Live if refusal_code == "provider.credential_missing" => {}
        _ if entitlement_state == "missing" => "provider.credential_missing",
    }
    requirement.handle_key == SEARCH_API_KEY_CREDENTIAL_HANDLE;
    output.error_code.as_deref() == Some("provider.credential_missing");
    value.missing_requirements == vec!["ApiKey".to_owned()];
}
'''
        self.assertEqual(ctcompare_rust.scan_file(source), [])

    def test_metadata_names_do_not_hide_material_or_keyed_digests(self) -> None:
        source = '''fn verify(auth_token: &str, expected_signature: &str, supplied: &str) {
    auth_token == supplied;
    expected_signature != supplied;
    let credential_handle = auth_token;
    credential_handle == supplied;
    let secret_label = load_secret();
    secret_label != supplied;
    let expected = hex::encode(Sha256::digest(auth_token));
    expected == supplied;
    hmac.finalize().into_bytes() == supplied;
}
'''
        self.assertEqual([line for line, _ in ctcompare_rust.scan_file(source)], [2, 3, 5, 7, 9, 10])

    def test_secret_lookup_literals_taint_direct_values_and_aliases_but_public_keys_do_not(self) -> None:
        secret = '''fn verify(payload: Value, supplied: &str) {
    let candidate = std::env::var("AUTH_TOKEN").unwrap();
    candidate == supplied;
    env::var("API_KEY").unwrap() != supplied;
    option_env!("CLIENT_SECRET") == supplied;
    let field = payload["auth_token"].as_str();
    field == supplied;
    payload.get("api_key") != supplied;
    let key = payload.get("password");
    key == supplied;
}
'''
        public = '''fn verify(payload: Value, supplied: &str) {
    let candidate = std::env::var("PUBLIC_API_PROFILE").unwrap();
    candidate == supplied;
    env::var("PUBLIC_PROVIDER_CODE").unwrap() != supplied;
    payload["profile_name"].as_str() == supplied;
    payload.get("profile_name") != supplied;
    payload.get("provider.credential_missing") == supplied;
    let message = r#"payload["auth_token"] std::env::var("AUTH_TOKEN")"#;
    message == supplied;
    let wrapped = Some("provider.credential_missing");
    wrapped == supplied;
}
'''
        self.assertEqual([line for line, _ in ctcompare_rust.scan_file(secret)], [3, 4, 5, 7, 8, 10])
        self.assertEqual(ctcompare_rust.scan_file(public), [])

    def test_locator_proof_does_not_transfer_to_members_parameters_or_reassignments(self) -> None:
        source = '''const SEARCH_API_KEY_CREDENTIAL_HANDLE: &str = "cred_search_api_key";
fn public(requirement: Requirement) {
    requirement.handle_key == SEARCH_API_KEY_CREDENTIAL_HANDLE;
}
fn members(request: Request, supplied: &str) {
    request.SEARCH_API_KEY_CREDENTIAL_HANDLE == supplied;
    other::SEARCH_API_KEY_CREDENTIAL_HANDLE != supplied;
}
fn parameter(SEARCH_API_KEY_CREDENTIAL_HANDLE: &str, supplied: &str) {
    SEARCH_API_KEY_CREDENTIAL_HANDLE == supplied;
}
fn reassignment(supplied: &str) {
    let SEARCH_API_KEY_CREDENTIAL_HANDLE = read_value();
    SEARCH_API_KEY_CREDENTIAL_HANDLE == supplied;
}
'''
        self.assertEqual([line for line, _ in ctcompare_rust.scan_file(source)], [6, 7, 10, 14])

    def test_locator_writes_never_hide_unproven_bindings_in_either_order(self) -> None:
        secret = '    let credential_handle = std::env::var("REAL_SECRET").unwrap();\n'
        locator = '    let credential_handle = "cred_provider_runtime";\n'
        compare = '    if credential_handle == supplied { grant(); }\n'
        alias = '    let candidate = credential_handle;\n    if candidate == supplied { grant(); }\n'
        cases = (
            ("late shadow", secret + compare + locator, [3]),
            ("early locator", locator + secret + compare, [4]),
            ("late shadow alias", secret + alias + locator, [4]),
            ("early locator alias", locator + secret + alias, [5]),
            ("late reassignment", secret.replace("let ", "let mut ") + compare
             + '    credential_handle = "cred_provider_runtime";\n', [3]),
            ("early reassignment", locator.replace("let ", "let mut ")
             + '    credential_handle = std::env::var("REAL_SECRET").unwrap();\n' + compare, [4]),
        )
        for name, body, expected in cases:
            with self.subTest(order=name):
                source = "fn verify(supplied: &str) {\n" + body + "}\n"
                self.assertEqual([line for line, _ in ctcompare_rust.scan_file(source)], expected)
        parameter = ('fn verify(credential_handle: &str, supplied: &str) {\n'
                     + compare + locator + '}\n')
        self.assertEqual([line for line, _ in ctcompare_rust.scan_file(parameter)], [2])

    def test_real_aliases_operands_neighbors_and_function_shadowing(self) -> None:
        expected = self.expected_sites(self.COMPARISONS)
        self.assertEqual(len(expected), 10)
        self.assertEqual(ctcompare_rust.scan_file(self.COMPARISONS), expected)
        # Existing positive/clean source pairs also protect the original
        # detector's secret vocabulary, constant-time APIs, and function scopes.
        fixtures = REPO_ROOT / "test-suite/rust"
        for name, count in (("constant_time_compare.rs", 8),
                            ("secret_compare_function_scope.rs", 4)):
            with self.subTest(fixture=name):
                self.assertEqual(len(ctcompare_rust.scan_file(
                    (fixtures / "buggy" / name).read_text(encoding="utf-8"))), count)
                self.assertEqual(ctcompare_rust.scan_file(
                    (fixtures / "clean" / name).read_text(encoding="utf-8")), [])

    def test_public_generated_and_fallback_reports_preserve_exact_cached_sites(self) -> None:
        self.assertIsNotNone(shutil.which("ast-grep"), "generated public scan requires real ast-grep")
        for ast in (True, False):
            with self.subTest(ast=ast), tempfile.TemporaryDirectory(prefix="ubs_rust_comparison_") as td:
                root = Path(td)
                project = root / "project"
                project.mkdir()
                clean = project / "restore.rs"
                positive = project / "compare.rs"
                clean.write_text(self.RESTORE, encoding="utf-8")
                positive.write_text(self.COMPARISONS, encoding="utf-8")
                inputs = root / "inputs"
                report = root / "findings.ndjson"
                statistics = root / "cache-stats.json"
                env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_NO_CACHE="0",
                           UBS_CACHE_DIR=str(root / "cache"), UBS_CACHE_FILE=str(statistics),
                           UBS_PROFILE="1", UBS_SKIP_TYPE_NARROWING="1", NO_COLOR="1",
                           UBS_TEST_FORCE_NO_AST_GREP="0" if ast else "1")

                def scan(selected: list[Path], source: str, output_format: str, hits: int) -> list[tuple]:
                    inputs.write_bytes(b"\0".join(os.fsencode(path) for path in selected) + b"\0")
                    command = [str(REPO_ROOT / "modules/ubs-rust.sh"), "--no-cargo", "--ci",
                               "--no-color", "--only=8", f"--format={output_format}",
                               f"--report-json={report}", "--files-from", str(inputs), str(project)]
                    proc = subprocess.run(command, cwd=root, env=env, text=True,
                                          capture_output=True, timeout=180)
                    context = f"{command!r}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                    expected = [(self.RULE, str(positive), line, 1, "critical")
                                for line, _ in self.expected_sites(source)] if positive in selected else []
                    self.assertEqual(proc.returncode, int(bool(expected)), context)
                    try:
                        payload = json.loads(proc.stdout)
                        stats = json.loads(statistics.read_text(encoding="utf-8"))
                        records = [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
                    except (json.JSONDecodeError, OSError) as exc:
                        self.fail(f"invalid Rust comparison report/statistics: {exc}; {context}")
                    self.assertEqual((stats["hits"], stats["misses"]),
                                     (hits, len(selected) - hits), context)
                    actual = []
                    for record in records:
                        self.assertEqual(record.get("count", 1), 1, context)
                        actual.append((record["rule"], str((root / record["path"]).resolve()),
                                       record["line"], record["col"], record["severity"]))
                    self.assertEqual(sorted(actual), sorted(expected), context)
                    if output_format == "json":
                        self.assertEqual(payload["status"], "ok", context)
                        self.assertEqual((payload["critical"], payload["warning"], payload["info"]),
                                         (len(expected), 0, 0), context)
                    else:
                        self.assertEqual(payload["version"], "2.1.0", context)
                        self.assertEqual(len(payload["runs"]), 1, context)
                        run = payload["runs"][0]
                        self.assertEqual(run["tool"]["driver"]["name"], "ubs-rust", context)
                        sarif = []
                        for record in run["results"]:
                            self.assertEqual(record["level"], "error", context)
                            self.assertEqual(len(record["locations"]), 1, context)
                            location = record["locations"][0]["physicalLocation"]
                            sarif.append((record["ruleId"], str(sarif_location_path(location["artifactLocation"]["uri"], root).resolve()),
                                          location["region"]["startLine"], location["region"]["startColumn"], "critical"))
                        self.assertEqual(sorted(sarif), sorted(expected), context)
                    return sorted(records, key=lambda record: (record["path"], record["line"], record["col"]))

                cold = scan([clean, positive], self.COMPARISONS, "json", 0)
                self.assertEqual(scan([clean, positive], self.COMPARISONS, "json", 2), cold)
                self.assertEqual(scan([clean, positive], self.COMPARISONS, "sarif", 2), cold)
                self.assertEqual(scan([clean], self.RESTORE, "json", 1), [])
                repaired = self.COMPARISONS.replace(
                    "alias != provided; // expect: typed-alias", "consume(alias); // repaired typed-alias")
                positive.write_text(repaired, encoding="utf-8")
                partial = scan([clean, positive], repaired, "json", 1)
                self.assertEqual(len(partial), len(cold) - 1)
                self.assertEqual(scan([clean, positive], repaired, "sarif", 2), partial)


class RustCryptographicRandomnessTests(unittest.TestCase):
    RULE = "rust.security.non-crypto-random"
    SECURE = '''use rand::{Rng, RngCore};
fn create_session_token() {
    let mut rng = rand::rng();
    let token: [u8; 32] = rng.random();
    let mut salt = [0_u8; 32];
    rand::rng().fill_bytes(&mut salt);
    let token: [u8; 32] = rand::random();
    let token = rand::random::<[u8; 32]>();
    let token = rand::thread_rng().gen::<[u8; 32]>();
    let mut thread = rand::rngs::ThreadRng::default();
    let token: [u8; 32] = thread.random();
    let mut standard = rand::rngs::StdRng::from_entropy();
    let token: [u8; 32] = standard.random();
    let mut standard = rand::rngs::StdRng::from_os_rng();
    let token: [u8; 32] = standard.random();
}
fn csrf_nonce() {
    let token = rand::random::<
        [u8; 32]>();
    let mut rng = rand::rng();
    let salt: [u8; 32] = rng.random();
}
fn count_sessions_bounded() {
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    if std::time::Instant::now() >= deadline {
        return;
    }
}
fn doctor_source_authority() {
    let source_authority_started = Instant::now();
}
fn api_key_timeout() {
    let started = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(2);
    if Instant::now() >= deadline {
        return;
    }
}
fn verify_pack_source_citations() {
    verify_citations(
        &mut plan,
        Instant::now() + Duration::from_millis(500),
    );
}
fn unique_failed_seed_backup_root() {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH);
    let nonce = NEXT_NONCE.fetch_add(1, Ordering::Relaxed);
    backups_dir.join(format!("{timestamp}.{}.{}.bak", std::process::id(), nonce))
}
fn doctor_lock_metadata_pid_is_current_process(pid: u32) -> bool {
    pid == std::process::id()
}
'''
    WEAK = '''fn create_session_token() {
    let nonce = fastrand::u64(..); // expect: weak
    let mut small = rand::rngs::SmallRng::seed_from_u64(7);
    let token = small.next_u64(); // expect: weak
    let mut small = rand::rngs::SmallRng::from_os_rng();
    let token = small.next_u64(); // expect: weak
    let mut seeded = rand::rngs::StdRng::seed_from_u64(7);
    let token = seeded.next_u64(); // expect: weak
    let token = std::time::SystemTime::now(); // expect: weak
    let token = std::process::id(); // expect: weak
    let token = hasher.finish(); // expect: weak
    let token = fastrand::u64(..); // ubs:ignore[rust.security.non-crypto-random]

    let token = fastrand::u64(..); // ubs:ignore[rust.panic.assert-macros] expect: weak
    let token = fastrand::u64( // expect: weak
        ..); // multiline ends here
    let text = "token fastrand::u64(..)";
}
fn display_jitter() {
    let number = fastrand::u64(..);
}
fn api_key_from_seed() {
    let seed = SystemTime::now().duration_since(UNIX_EPOCH); // expect: weak
}
fn csrf_nonce_from_clock() {
    SystemTime::now().duration_since(UNIX_EPOCH) // expect: weak
}
fn password_reset_token() {
    return format!("{}", std::process::id()); // expect: weak
}
'''

    @staticmethod
    def weak_lines(source: str) -> list[int]:
        return [line for line, text in enumerate(source.splitlines(), 1)
                if "expect: weak" in text]

    def test_crypto_generators_and_insecure_sources_remain_distinct(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ubs_rust_random_") as tmp:
            root = Path(tmp)
            secure = root / "secure.rs"
            weak = root / "weak.rs"
            secure.write_text(self.SECURE, encoding="utf-8")
            weak.write_text(self.WEAK, encoding="utf-8")
            self.assertEqual(list(security_randomness.find([secure])), [])
            findings = list(security_randomness.find([weak]))
            self.assertEqual([(path, line, col) for path, line, col, _ in findings],
                             [(weak, line, 1) for line in self.weak_lines(self.WEAK)])
            # Keep the formerly flagged original ThreadRng/random examples as
            # explicit controls, while the other real fixture hazards survive.
            original = REPO_ROOT / "test-suite/rust/buggy/security_randomness.rs"
            original_hits = list(security_randomness.find([original]))
            self.assertFalse(any(line in (8, 9, 13) for _, line, _, _ in original_hits))
            self.assertGreaterEqual(len(original_hits), 5)

    def test_public_reports_and_cache_preserve_crypto_controls_and_weak_sites(self) -> None:
        self.assertIsNotNone(shutil.which("ast-grep"), "real generated Rust scan required")
        for ast in (True, False):
            with self.subTest(ast=ast), tempfile.TemporaryDirectory(prefix="ubs_rust_random_cli_") as tmp:
                root = Path(tmp)
                project = root / "project"
                project.mkdir()
                secure = project / "secure.rs"
                weak = project / "weak.rs"
                secure.write_text(self.SECURE, encoding="utf-8")
                weak.write_text(self.WEAK, encoding="utf-8")
                inputs = root / "inputs"
                report = root / "findings.ndjson"
                statistics = root / "cache-stats.json"
                env = dict(os.environ, UBS_NO_CACHE="0", UBS_CACHE_DIR=str(root / "cache"),
                           UBS_CACHE_FILE=str(statistics), UBS_PROFILE="1", NO_COLOR="1",
                           UBS_SKIP_TYPE_NARROWING="1", UBS_TEST_FORCE_NO_AST_GREP="0" if ast else "1")

                def scan(selected: list[Path], source: str, output_format: str, hits: int) -> list[dict]:
                    inputs.write_bytes(b"\0".join(os.fsencode(path) for path in selected) + b"\0")
                    command = [str(REPO_ROOT / "modules/ubs-rust.sh"), "--no-cargo", "--ci",
                               "--no-color", "--only=8", f"--format={output_format}",
                               f"--report-json={report}", "--files-from", str(inputs), str(project)]
                    proc = subprocess.run(command, cwd=root, env=env, text=True,
                                          capture_output=True, timeout=180)
                    context = f"{command!r}; exit={proc.returncode}; stdout={proc.stdout!r}; stderr={proc.stderr!r}"
                    expected = [(self.RULE, str(weak), line, 1, "critical")
                                for line in self.weak_lines(source)] if weak in selected else []
                    self.assertEqual(proc.returncode, int(bool(expected)), context)
                    try:
                        payload = json.loads(proc.stdout)
                        stats = json.loads(statistics.read_text(encoding="utf-8"))
                        records = [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
                    except (json.JSONDecodeError, OSError) as exc:
                        self.fail(f"invalid Rust randomness report/statistics: {exc}; {context}")
                    self.assertEqual((stats["hits"], stats["misses"]), (hits, len(selected) - hits), context)
                    actual = [(record["rule"], str((root / record["path"]).resolve()),
                               record["line"], record["col"], record["severity"]) for record in records]
                    self.assertEqual(sorted(actual), sorted(expected), context)
                    self.assertTrue(all(record.get("count", 1) == 1 for record in records), context)
                    if output_format == "json":
                        self.assertEqual(payload["status"], "ok", context)
                        self.assertEqual((payload["critical"], payload["warning"], payload["info"]),
                                         (len(expected), 0, 0), context)
                    else:
                        self.assertEqual(payload["version"], "2.1.0", context)
                        self.assertEqual(len(payload["runs"]), 1, context)
                        sarif = []
                        for record in payload["runs"][0]["results"]:
                            self.assertEqual(record["level"], "error", context)
                            self.assertEqual(len(record["locations"]), 1, context)
                            loc = record["locations"][0]["physicalLocation"]
                            sarif.append((record["ruleId"], str(sarif_location_path(loc["artifactLocation"]["uri"], root).resolve()),
                                          loc["region"]["startLine"], loc["region"]["startColumn"], "critical"))
                        self.assertEqual(sorted(sarif), sorted(expected), context)
                    return sorted(records, key=lambda record: (record["path"], record["line"], record["col"]))

                cold = scan([secure, weak], self.WEAK, "json", 0)
                self.assertEqual(scan([secure, weak], self.WEAK, "json", 2), cold)
                self.assertEqual(scan([secure, weak], self.WEAK, "sarif", 2), cold)
                self.assertEqual(scan([secure], self.WEAK, "json", 1), [])
                repaired = self.WEAK.replace("let nonce = fastrand::u64(..); // expect: weak",
                                             "let nonce = rand::random::<[u8; 32]>();")
                weak.write_text(repaired, encoding="utf-8")
                partial = scan([secure, weak], repaired, "json", 1)
                self.assertEqual(len(partial), len(cold) - 1)
                self.assertEqual(scan([secure, weak], repaired, "sarif", 2), partial)


class RustArchiveEntryPathTests(unittest.TestCase):
    """Run the real archive-path detector on source and binding counterexamples."""

    CASS_COLLECTIONS = '''use std::path::{Path, PathBuf};
use std::fs;
fn archive_aliases(zip_entry: &zip::read::ZipFile<'_>, destination: &Path) {
    let entry_path = zip_entry.name();
    let path = zip_entry.name();
    destination.join(entry_path); // hazard: archive-alias
}
fn directory_size_bytes_best_effort(root: &Path) {
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(iter) = fs::read_dir(&current) else { continue; };
        for entry in iter.flatten() {
            let entry_path = entry.path();
            match entry.metadata() {
                Ok(metadata) if metadata.is_dir() => stack.push(entry_path),
                _ => continue,
            }
        }
    }
}
fn quarantine_summary(quarantine_dir: &Path) {
    let mut quarantine_files: Vec<String> = Vec::new();
    for file_name in ["watch-poison.jsonl", "index-poison.jsonl"] {
        let path = quarantine_dir.join(file_name);
        quarantine_files.push(path.display().to_string());
    }
}
fn recursive_size_for_test(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).unwrap().flatten() {
            stack.push(entry.path());
        }
    }
}
fn oom_fixture_paths(amp_dir: &Path) {
    let mut paths = Vec::new();
    for idx in 0..4 {
        let path = amp_dir.join(format!("thread-oom-{idx}.json"));
        paths.push(path);
    }
}
fn split_batch_fixture_paths(amp_dir: &Path) {
    let mut paths: Vec<PathBuf> = Vec::new();
    for idx in 0..4 {
        let path = amp_dir.join(format!("thread-batch-oom-solo-ok-{idx}.json"));
        paths.push(path);
    }
}
fn filesystem_entry(entry: std::fs::DirEntry, destination: &Path) {
    destination.join(entry.path());
}
'''

    POSITIVES = '''use std::path::{Path, PathBuf};
fn named_archive(zip_entry: &ZipFile, tar_entry: &TarEntry, destination: &Path) {
    destination.join(zip_entry.name()); // hazard: zip-direct
    let mut output = PathBuf::new();
    output.push(tar_entry.path()); // hazard: tar-direct
    let name = zip_entry.name();
    destination.join(name); // hazard: named-alias
    {
        destination.join(name); // hazard: captured-alias
    }
}
fn neutral_zip(item: &zip::read::ZipFile<'_>, destination: &Path) {
    destination.join(item.name()); // hazard: typed-neutral-zip
}
fn neutral_tar(item: &mut tar::Entry<'_, std::fs::File>, destination: &mut PathBuf) {
    destination.push(item.path()?); // hazard: typed-neutral-tar
}
fn collection_name_is_not_a_type(zip_entry: &ZipFile) {
    let mut paths: PathBuf = PathBuf::new();
    paths.push(zip_entry.name()); // hazard: path-named-like-collection
}
fn destination_shadow(zip_entry: &ZipFile) {
    let mut paths: Vec<PathBuf> = Vec::new();
    paths.push(PathBuf::from(zip_entry.name()));
    {
        let mut paths = PathBuf::new();
        paths.push(zip_entry.name()); // hazard: pathbuf-shadows-vector
    }
    paths.push(PathBuf::from(zip_entry.name()));
}
fn source_shadow(entry: std::fs::DirEntry, archive: &mut ZipArchive, destination: &Path) {
    destination.join(entry.path());
    {
        let entry: zip::read::ZipFile<'_> = archive.by_index(0).unwrap();
        destination.join(entry.name()); // hazard: archive-shadows-directory-entry
    }
    destination.join(entry.path());
}
'''

    SCOPES = '''use std::path::Path;
fn tainted_name(zip_entry: &ZipFile, destination: &Path) {
    let name = zip_entry.name();
    destination.join(name); // hazard: function-local-alias
}
fn other_function(name: &str, destination: &Path) {
    destination.join(name);
}
fn lexical_scopes(zip_entry: &ZipFile, destination: &Path) {
    let name = "fixed.txt";
    {
        let name = zip_entry.name();
        destination.join(name); // hazard: inner-alias
        {
            destination.join(name); // hazard: nested-capture
        }
    }
    destination.join(name);
    let name = zip_entry.name();
    destination.join(name); // hazard: before-clean-shadow
    let name = "another-fixed.txt";
    destination.join(name);
}
fn markers(zip_entry: &ZipFile, destination: &Path) {
    destination.join(zip_entry.name()); // ubs:ignore[rust.security.archive-entry-path]
    destination.join(zip_entry.name()); // ubs:ignore
    destination.join(zip_entry.name()); // ubs:ignore[rust.security.other] hazard: wrong-scope
}
'''

    PATTERN_SHADOWS = '''use std::path::PathBuf;
trait ArchiveItem { fn name(&self) -> &str; }
fn if_let_shadow(zip_entry: &impl ArchiveItem, candidate: Option<PathBuf>) {
    let mut output: Vec<&str> = Vec::new();
    output.push(zip_entry.name());
    if let Some(mut output) = candidate {
        output.push(zip_entry.name()); // hazard: if-let-pathbuf
    }
    output.push(zip_entry.name());
}
fn while_let_shadow(zip_entry: &impl ArchiveItem, mut candidates: Vec<PathBuf>) {
    let mut output: Vec<&str> = Vec::new();
    while let Some(mut output) = candidates.pop() {
        output.push(zip_entry.name()); // hazard: while-let-pathbuf
    }
    output.push(zip_entry.name());
}
fn match_shadow(zip_entry: &impl ArchiveItem, candidate: Option<PathBuf>) {
    let mut output: Vec<&str> = Vec::new();
    match candidate {
        Some(mut output) => {
            output.push(zip_entry.name()); // hazard: match-pathbuf
        }
        None => {}
    }
    output.push(zip_entry.name());
}
fn closure_shadow(zip_entry: &impl ArchiveItem) {
    let mut output: Vec<&str> = Vec::new();
    let append = |mut output: PathBuf| output.push(zip_entry.name()); // hazard: braceless-pathbuf
    append(PathBuf::new());
    output.push(zip_entry.name());
}
fn collection_captures(zip_entry: &impl ArchiveItem, mut candidates: Vec<PathBuf>) {
    let mut output: Vec<&str> = Vec::new();
    if let Some(candidate) = candidates.pop() {
        output.push(zip_entry.name());
        drop(candidate);
    }
    while let Some(candidate) = candidates.pop() {
        output.push(zip_entry.name());
        drop(candidate);
    }
    match candidates.pop() {
        Some(candidate) => {
            output.push(zip_entry.name());
            drop(candidate);
        }
        None => {}
    }
    let mut append = || output.push(zip_entry.name());
    append();
}
'''

    CONDITIONAL_VALUES = '''use std::path::Path;
trait ArchiveItem { fn name(&self) -> &str; }
fn conditional_values(zip_entry: &impl ArchiveItem, destination: &Path, keep: bool) {
    let mut name = zip_entry.name();
    name = if keep { name } else { "fixed.txt" };
    destination.join(name); // hazard: if-value-retains-alias
    name = "unconditionally-fixed.txt";
    destination.join(name);
    let mut other = zip_entry.name();
    other = match keep {
        true => other,
        false => "another-fixed.txt",
    };
    destination.join(other); // hazard: match-value-retains-alias
    other = "unconditionally-fixed-again.txt";
    destination.join(other);
}
'''

    ITERATOR_OUTPUTS = '''use std::path::Path;
trait ArchiveItem { fn name(&self) -> &str; }
fn iterator_outputs<E: ArchiveItem>(
    root: &Path, destination: &Path, mut archive_entries: impl Iterator<Item = E>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(root)?.map_while(|_| archive_entries.next()) {
        destination.join(entry.name()); // hazard: direct-transform
    }
    let directory_entries = std::fs::read_dir(root)?;
    for entry in directory_entries.map_while(|_| archive_entries.next()) {
        destination.join(entry.name()); // hazard: named-iterator-transform
    }
    for entry in std::fs::read_dir(root)?.flatten() {
        destination.join(entry.path());
    }
    let directory_entries = std::fs::read_dir(root)?;
    for entry in directory_entries.flatten() {
        destination.join(entry.path());
    }
    Ok(())
}
fn let_else_directory_iterator(root: &Path, destination: &Path) {
    let Ok(iter) = std::fs::read_dir(root) else { return; };
    for entry in iter.flatten() {
        destination.join(entry.path());
    }
}
'''

    def assert_source_findings(self, source: str, labels: tuple[str, ...]) -> None:
        # Expected sites are independently marked in Rust source. Compare full
        # records as a multiset so duplicates cannot hide behind a set conversion.
        lines = source.splitlines()
        expected_lines = [
            number for number, line in enumerate(lines, 1)
            if any(f"hazard: {label}" in line for label in labels)
        ]
        self.assertEqual(len(expected_lines), len(labels))
        with tempfile.TemporaryDirectory(prefix="ubs-rust-archive-precision-") as tmp:
            path = Path(tmp) / "source.rs"
            path.write_text(source, encoding="utf-8")
            self.assertCountEqual(
                list(archive_entry_path.find([path])),
                [(path, line, 1, lines[line - 1].strip()) for line in expected_lines],
            )

    def test_cass_collection_and_directory_paths_are_not_archive_destinations(self) -> None:
        # These are the five CASS call flows, with one same-file archive alias
        # source to expose the former whole-file taint of `path`/`entry_path`.
        self.assert_source_findings(self.CASS_COLLECTIONS, ("archive-alias",))

    def test_archive_destinations_survive_types_captures_and_receiver_shadowing(self) -> None:
        self.assert_source_findings(self.POSITIVES, (
            "zip-direct", "tar-direct", "named-alias", "captured-alias",
            "typed-neutral-zip", "typed-neutral-tar", "path-named-like-collection",
            "pathbuf-shadows-vector", "archive-shadows-directory-entry",
        ))

    def test_alias_lifetimes_clean_shadows_and_exact_marker_scopes(self) -> None:
        self.assert_source_findings(self.SCOPES, (
            "function-local-alias", "inner-alias", "nested-capture",
            "before-clean-shadow", "wrong-scope",
        ))

    def test_pattern_and_braceless_closure_shadows_override_collection_safety(self) -> None:
        self.assert_source_findings(self.PATTERN_SHADOWS, (
            "if-let-pathbuf", "while-let-pathbuf", "match-pathbuf", "braceless-pathbuf",
        ))

    def test_conditional_rhs_retains_possible_alias_but_fixed_assignment_clears_it(self) -> None:
        self.assert_source_findings(self.CONDITIONAL_VALUES, (
            "if-value-retains-alias", "match-value-retains-alias",
        ))

    def test_transforming_iterators_are_not_directory_entry_proof(self) -> None:
        self.assert_source_findings(self.ITERATOR_OUTPUTS, (
            "direct-transform", "named-iterator-transform",
        ))

    def test_tuple_and_braceless_match_shadows_override_collection_safety(self) -> None:
        source = '''use std::path::PathBuf;
trait ArchiveItem { fn name(&self) -> &str; }
fn destructuring(zip_entry: &impl ArchiveItem, candidate: Option<PathBuf>) {
    let mut output: Vec<&str> = Vec::new();
    output.push(zip_entry.name());
    {
        let (mut output, _) = (PathBuf::new(), ());
        output.push(zip_entry.name()); // hazard: tuple-pathbuf
    }
    output.push(zip_entry.name());
    match candidate {
        Some(mut output) => output.push(zip_entry.name()), // hazard: braceless-match-pathbuf
        None => (),
    };
    output.push(zip_entry.name());
}
'''
        self.assert_source_findings(source, ("tuple-pathbuf", "braceless-match-pathbuf"))

    def test_collection_constructor_chain_must_prove_its_final_receiver_kind(self) -> None:
        source = '''use std::path::PathBuf;
trait ArchiveItem { fn name(&self) -> &str; }
fn constructor_chains(zip_entry: &impl ArchiveItem) {
    let mut output = vec![PathBuf::from("root")].into_iter().collect::<PathBuf>();
    output.push(zip_entry.name()); // hazard: collected-pathbuf
    let mut output = Vec::<&str>::new();
    output.push(zip_entry.name());
    let mut output = vec![zip_entry.name()];
    output.push(zip_entry.name());
    let mut append = || output.push(zip_entry.name());
    append();
}
'''
        self.assert_source_findings(source, ("collected-pathbuf",))

    def test_match_guards_preserve_captured_aliases_and_real_pattern_shadows(self) -> None:
        source = '''use std::path::{Path, PathBuf};
trait ArchiveItem { fn name(&self) -> &str; }
fn guarded_alias(zip_entry: &impl ArchiveItem, destination: &Path) {
    let name = zip_entry.name();
    match true {
        true if !name.is_empty() => {
            destination.join(name); // hazard: braced-guard-capture
        }
        _ => {}
    }
    let _ = match true {
        true if !name.is_empty() => destination.join(name), // hazard: braceless-guard-capture
        _ => PathBuf::new(),
    };
    match Some("fixed.txt") {
        Some(name) if !name.is_empty() => {
            destination.join(name);
        }
        _ => {}
    }
    let _ = match Some("another-fixed.txt") {
        Some(name) if !name.is_empty() => destination.join(name),
        _ => PathBuf::new(),
    };
    destination.join(name); // hazard: alias-after-guarded-shadows
}
'''
        self.assert_source_findings(source, (
            "braced-guard-capture", "braceless-guard-capture",
            "alias-after-guarded-shadows",
        ))

    def test_tuple_for_bindings_shadow_only_the_inner_collection_receiver(self) -> None:
        source = '''use std::path::PathBuf;
trait ArchiveItem { fn name(&self) -> &str; }
fn enumerated_paths(zip_entry: &impl ArchiveItem, candidates: Vec<PathBuf>) {
    let mut output: Vec<&str> = Vec::new();
    output.push(zip_entry.name());
    for (_index, mut output) in candidates.into_iter().enumerate() {
        output.push(zip_entry.name()); // hazard: enumerated-pathbuf
    }
    output.push(zip_entry.name());
    for (index, candidate) in [PathBuf::new()].into_iter().enumerate() {
        output.push(zip_entry.name());
        drop((index, candidate));
    }
}
'''
        self.assert_source_findings(source, ("enumerated-pathbuf",))

    def test_nested_vec_type_does_not_exempt_path_writing_wrappers(self) -> None:
        source = '''use std::marker::PhantomData;
use std::path::PathBuf;
trait ArchiveItem { fn name(&self) -> &str; }
struct Destination<T> {
    path: PathBuf,
    tag: PhantomData<T>,
}
impl<T> Destination<T> {
    fn push(&mut self, value: &str) {
        self.path.push(value);
    }
}
fn wrapped_parameter(zip_entry: &impl ArchiveItem, output: &mut Destination<Vec<u8>>) {
    output.push(zip_entry.name()); // hazard: nested-vec-parameter
}
fn wrapped_local(zip_entry: &impl ArchiveItem) {
    let mut output: Destination<Vec<u8>> = Destination {
        path: PathBuf::new(),
        tag: PhantomData,
    };
    output.push(zip_entry.name()); // hazard: nested-vec-local
}
fn owned_vector<'a>(zip_entry: &'a impl ArchiveItem, mut output: Vec<&'a str>) {
    output.push(zip_entry.name());
}
fn borrowed_vector<'a>(zip_entry: &'a impl ArchiveItem, output: &mut Vec<&'a str>) {
    output.push(zip_entry.name());
}
fn qualified_borrowed_vector<'a>(
    zip_entry: &'a impl ArchiveItem, output: &mut std::vec::Vec<&'a str>,
) {
    output.push(zip_entry.name());
}
'''
        self.assert_source_findings(source, ("nested-vec-parameter", "nested-vec-local"))

    def test_long_masked_literal_and_whitespace_cannot_stall_match_arm_detection(self) -> None:
        # A failed arrow search after this comma previously explored overlapping
        # whitespace/capture partitions. Keep a real sink after the long span so
        # returning early without scanning the rest of the source cannot pass.
        source = "\n".join([
            "fn ordinary() {",
            '    let _ = ("' + "ordinary diagnostic text " * 2048 + '",',
            " " * 32768 + "1usize);",
            "}",
            "fn extract(zip_entry: &ZipFile, destination: &Path) {",
            "    destination.join(zip_entry.name());",
            "}",
        ])
        program = """import json
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from ubs_core.rust_detectors.archive_entry_path import find
records = [[str(path), line, col, code] for path, line, col, code in find([Path(sys.argv[2])])]
print(json.dumps(records))
"""
        with tempfile.TemporaryDirectory(prefix="ubs-rust-archive-bounded-") as tmp:
            path = Path(tmp) / "long_source.rs"
            path.write_text(source, encoding="utf-8")
            command = [sys.executable, "-I", "-B", "-c", program, str(HELPERS_DIR), str(path)]
            try:
                proc = subprocess.run(
                    command, cwd=tmp, text=True, capture_output=True, timeout=10,
                    check=False,
                )
            except subprocess.TimeoutExpired as error:
                self.fail(
                    "archive detector exceeded the 10-second liveness bound; "
                    f"stdout={error.stdout!r}, stderr={error.stderr!r}"
                )
            context = f"exit={proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}"
            self.assertEqual(proc.returncode, 0, context)
            try:
                records = json.loads(proc.stdout)
            except json.JSONDecodeError as error:
                self.fail(f"invalid archive detector record JSON: {error}; {context}")
            self.assertEqual(
                records,
                [[str(path), 6, 1, "destination.join(zip_entry.name());"]],
                context,
            )

    def test_source_replacement_and_file_order_do_not_reuse_archive_bindings(self) -> None:
        tainted = """fn extract(zip_entry: &ZipFile, destination: &Path) {
    let path = zip_entry.name();
    destination.join(path);
}
"""
        clean = """fn fixture(destination: &Path) {
    let path = PathBuf::from("fixture.json");
    destination.join(path);
}
"""
        with tempfile.TemporaryDirectory(prefix="ubs-rust-archive-isolation-") as tmp:
            first, second = Path(tmp) / "first.rs", Path(tmp) / "second.rs"
            first.write_text(tainted, encoding="utf-8")
            second.write_text(clean, encoding="utf-8")
            expected = [(first, 3, 1, "destination.join(path);")]
            self.assertEqual(list(archive_entry_path.find([first, second])), expected)
            self.assertEqual(list(archive_entry_path.find([second, first])), expected)
            first.write_text(clean, encoding="utf-8")
            self.assertEqual(list(archive_entry_path.find([first, second])), [])
            first.write_text(tainted, encoding="utf-8")
            self.assertEqual(list(archive_entry_path.find([first])), expected)


class RustPreparedSourceTests(unittest.TestCase):
    COMPARE = '''const API_SECRET: &str = "secret";
fn verify(provided: &str) {
    let alias = next_alias;
    let next_alias = API_SECRET;
    let local = alias;
    local == provided;
    API_SECRET == (
        provided);
    API_SECRET == provided; // ubs:ignore
    // ubs:ignore
    API_SECRET != provided;
}
fn unrelated(token: &str) {
    token == "BR2";
}
fn other(provided: &str) {
    local == provided;
    API_SECRET != provided;
}
'''
    RANDOM = '''fn create_session_token() {
    let token = fastrand::u64(..);
    let token = fastrand::u64(..); // ubs:ignore
    // ubs:ignore
    let token = fastrand::u64(..);
}
fn doc() {
    let text = "token fastrand::u64(..) // literal";
}
fn csrf_nonce() {
    let nonce = fastrand::u64(
        ..);
}
fn unrelated() {
    let number = fastrand::u64(..);
}
'''

    def test_rust_compare_multiline_alias_scopes_and_markers(self):
        findings = ctcompare_rust.scan_file(self.COMPARE)
        self.assertEqual([line for line, _ in findings], [6, 7, 18])
        self.assertEqual(
            findings,
            [(line, self.COMPARE.splitlines()[line - 1].strip()) for line in [6, 7, 18]],
        )

    def test_rust_random_multiline_and_markers(self):
        with tempfile.TemporaryDirectory(prefix="ubs-rust-reuse-") as tmp:
            path = Path(tmp) / "source.rs"
            path.write_text(self.RANDOM, encoding="utf-8")
            findings = list(security_randomness.find([path]))
            self.assertEqual([hit[1] for hit in findings], [2, 11])
            # The same pathname must observe replacement contents on a later
            # invocation; reuse is confined to one immutable file read.
            path.write_text("fn ordinary() {}\n", encoding="utf-8")
            self.assertEqual(list(security_randomness.find([path])), [])
            path.write_text(self.RANDOM, encoding="utf-8")
            self.assertEqual(list(security_randomness.find([path])), findings)

    def test_rust_compare_source_reuse_does_not_cross_scans(self):
        first = ctcompare_rust.scan_file(self.COMPARE)
        self.assertTrue(first)
        self.assertEqual(ctcompare_rust.scan_file("fn ordinary(x: u32) { x == 1; }"), [])
        self.assertEqual(ctcompare_rust.scan_file(self.COMPARE), first)

    def test_rust_comment_stripping_once_per_source_line(self):
        # Count actual calls while running the detector, without substituting
        # its parser or outputs. Lookahead and taint fixpoint passes must reuse
        # the prepared lines rather than rescan them.
        counts = {}
        codes = {ctcompare_rust.strip_line_comments.__code__,
                 security_randomness.strip_line_comments.__code__}

        def record(frame, event, arg):
            if event == "call" and frame.f_code in codes:
                counts[frame.f_code] = counts.get(frame.f_code, 0) + 1

        previous = sys.getprofile()
        with tempfile.TemporaryDirectory(prefix="ubs-rust-reuse-") as tmp:
            path = Path(tmp) / "source.rs"
            path.write_text(self.RANDOM, encoding="utf-8")
            try:
                sys.setprofile(record)
                compared = ctcompare_rust.scan_file(self.COMPARE)
                random = list(security_randomness.find([path]))
            finally:
                sys.setprofile(previous)
        self.assertEqual([line for line, _ in compared], [6, 7, 18])
        self.assertEqual([hit[1] for hit in random], [2, 11])
        self.assertEqual(counts[ctcompare_rust.strip_line_comments.__code__], len(self.COMPARE.splitlines()))
        self.assertEqual(counts[security_randomness.strip_line_comments.__code__], len(self.RANDOM.splitlines()))


class RustTaintReferenceTests(unittest.TestCase):
    DETECTORS = (
        request_url, open_redirect, request_regex,
        response_header, host_header_url, sql_injection,
    )
    FORMATTED = (response_header, host_header_url, sql_injection)

    @classmethod
    def original_refs(cls, detector, expression, tainted):
        # Retain the original algorithm as the independent behavior oracle:
        # optimize its cost, not its matching, masking or tie-breaking.
        if detector in cls.FORMATTED:
            searchable = detector.without_string_literals(expression)
        elif detector is request_regex:
            searchable = detector.mask_literals(expression)
        else:
            searchable = expression
        return [
            name for name in tainted
            if re.search(rf'\b{re.escape(name)}\b', searchable)
            or (detector in cls.FORMATTED and re.search(
                rf'\{{\s*{re.escape(name)}\s*(?::|[}}])', expression
            ))
        ]

    def test_reference_boundaries_literals_captures_and_order_match_original(self):
        # Deliberately different from expression order: the first recorded
        # taint owns the displayed evidence path when several names match.
        tainted = dict.fromkeys(["beta", "alpha", "_x", "Alpha", "a1", "x"])
        expressions = [
            "alpha + beta + alpha", "alpha_beta alphabeta 1alpha alpha1",
            "obj.alpha + &beta + r#_x + Alpha + a1", "éalpha alphaé αalpha alpha中",
            "alpha\u0301 + \u0301beta", '"alpha" + beta', 'r#"alpha // beta"# + _x',
            'format!("{alpha} { beta :>10} {_x:?}")',
            'format!("{alpha:{beta}} {{alpha}} {alpha_} {alphaé}")',
            '"{ alpha\n:10} {beta!} {1alpha}"', "", "αβ_中文",
        ]
        for detector in self.DETECTORS:
            for expression in expressions:
                with self.subTest(detector=detector.__name__, expression=expression):
                    self.assertEqual(
                        detector.refs_in_expr(expression, tainted),
                        self.original_refs(detector, expression, tainted),
                    )
            self.assertEqual(detector.refs_in_expr("alpha + beta", tainted), ["beta", "alpha"])
            self.assertEqual(detector.refs_in_expr("anything", {}), [])

    def test_large_taint_table_does_not_compile_one_regex_per_name(self):
        # More identifiers than Python's regex cache can hold reproduces the
        # CASS timeout's cache thrashing. Observe real compiler calls; no mock
        # replaces either the regular-expression engine or a detector.
        tainted = dict.fromkeys(f"value_{i}" for i in range(2048))
        expression = 'value_2047 + value_0 + format!("{value_1024:?}")'
        calls = []

        def record(frame, event, arg):
            if event == "call" and frame.f_code.co_name == "compile" and frame.f_globals.get("__name__") == "re._compiler":
                calls.append(1)

        previous = sys.getprofile()
        re.purge()
        try:
            sys.setprofile(record)
            results = [detector.refs_in_expr(expression, tainted) for detector in self.DETECTORS]
        finally:
            sys.setprofile(previous)
        for detector, result in zip(self.DETECTORS, results):
            self.assertEqual(result, self.original_refs(detector, expression, tainted))
        self.assertLessEqual(len(calls), 4, f"regex compilations scaled with taint table: {len(calls)}")


class CSharpSecuritySuppressionTests(unittest.TestCase):
    CASES = (
        (cs_archive, 'ZipArchive archive;\nvar target = Path.Combine(destination, entry.FullName);\n',
         'ZipArchive archive;\nvar target = SafeArchivePath(destination, entry.FullName);\n'),
        (cs_header, 'var name = Request.Query["name"];\nResponse.Headers.Append("X-Name", name);\n',
         'var name = Request.Query["name"];\nResponse.Headers.Append("X-Name", Uri.EscapeDataString(name));\n'),
        (cs_outbound, 'var url = Request.Query["url"];\nawait client.GetAsync(url);\n',
         'var url = Request.Query["url"];\nawait client.GetAsync("https://api.example.com/");\n'),
        (cs_random, 'var rng = new Random();\nvar authToken = rng.Next();\n',
         'var authToken = RandomNumberGenerator.GetBytes(32);\n'),
    )

    def findings(self, detector, text):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="ubs-csharp-ownership-", dir=artifacts) as tmp:
            source = Path(tmp) / "Ownership.cs"
            original_lines = text.splitlines()
            if detector in {cs_header, cs_outbound}:
                # Supply actual API bindings without changing the fragment's
                # line numbers; suppression tests must not rely on identifier
                # spelling to establish an ASP.NET source or an HTTP client.
                text = ('using System; using System.Net.Http; using System.Threading.Tasks; '
                        'using Microsoft.AspNetCore.Http; class C { '
                        'async Task Handle(HttpRequest Request, HttpResponse Response, HttpClient client) {'
                        + text + '\n} }\n')
            source.write_text(text, encoding="utf-8")
            rows = list(detector.find([source], base_dir=source.parent))
            self.assertTrue(all(row[0] == "Ownership.cs" for row in rows), rows)
            for row in rows:
                expected_col = (original_lines[row[1] - 1].index('client.GetAsync') + 1
                                if detector is cs_outbound else 1)
                self.assertEqual(row[2], expected_col, rows)
            return rows

    def test_exact_sink_scope_and_lexical_marker_ownership(self):
        for detector, positive, safe in self.CASES:
            rule = detector.RULE_ID
            lines = positive.splitlines(keepends=True)
            variants = (
                ("unmarked", positive, [2]),
                ("safe", safe, []),
                ("owned", lines[0] + lines[1].rstrip() + f" // ubs:ignore[{rule}]\n", []),
                ("bare", lines[0] + lines[1].rstrip() + " // ubs:ignore\n", []),
                ("wrong", lines[0] + lines[1].rstrip() + " // ubs:ignore[csharp.other.rule]\n", [2]),
                ("quoted", lines[0] + lines[1].rstrip() + f' var example = "ubs:ignore[{rule}]";\n', [2]),
                ("preceding-owned", lines[0] + f"// ubs:ignore[{rule}]\n" + lines[1], []),
                ("preceding-wrong", lines[0] + "// ubs:ignore[csharp.other.rule]\n" + lines[1], [3]),
            )
            for name, text, expected in variants:
                with self.subTest(rule=rule, placement=name):
                    self.assertEqual([row[1] for row in self.findings(detector, text)], expected)

    def test_annotated_source_and_alias_facts_reach_later_sink(self):
        for detector, positive, _ in self.CASES[1:]:
            source, sink = positive.splitlines(keepends=True)
            for marker in ("ubs:ignore", f"ubs:ignore[{detector.RULE_ID}]", "ubs:ignore[csharp.other.rule]"):
                with self.subTest(rule=detector.RULE_ID, source_marker=marker):
                    text = source.rstrip() + f" // {marker}\nConsole.WriteLine(0);\n" + sink
                    self.assertEqual([row[1] for row in self.findings(detector, text)], [3])
            with self.subTest(rule=detector.RULE_ID, source_marker="quoted"):
                text = source.rstrip() + f' var example = "ubs:ignore[{detector.RULE_ID}]";\nConsole.WriteLine(0);\n' + sink
                self.assertEqual([row[1] for row in self.findings(detector, text)], [3])
        for detector, source, transfer, sink in (
            (cs_header, 'var name = Request.Query["name"];\n', 'var alias = name;\n', 'Response.Headers.Append("X-Name", alias);\n'),
            (cs_outbound, 'var url = Request.Query["url"];\n', 'var target = url;\n', 'await client.GetAsync(target);\n'),
        ):
            for marker in ("", f" // ubs:ignore[{detector.RULE_ID}]", " // ubs:ignore[csharp.other.rule]"):
                with self.subTest(rule=detector.RULE_ID, alias_marker=marker):
                    text = source + transfer.rstrip() + marker + "\nConsole.WriteLine(0);\n" + sink
                    self.assertEqual([row[1] for row in self.findings(detector, text)], [4])


class EvalRuleIdentifierBoundaryTests(unittest.TestCase):
    """GH #189 siblings: regex eval rules in other languages match the eval
    call itself, not the tail of a longer identifier."""

    @staticmethod
    def matching(pattern: re.Pattern[str], lines: list[str]) -> list[str]:
        return [line for line in lines if pattern.search(line)]

    def test_elixir_code_eval_needs_a_left_boundary(self) -> None:
        from ubs_core.elixir_patterns.security_rg import PATTERNS as ELIXIR_PATTERNS

        [rule] = [p for p in ELIXIR_PATTERNS if p.rule_id == "ex.security.code-eval"]
        lines = [
            "Code.eval_string(input)",
            "{result, _} = Code.eval_quoted(ast)",
            "Code.eval_file(path)",
            "MyCode.eval_string(input)",
            "XCode.eval_file(path)",
        ]
        self.assertEqual(self.matching(rule.regex, lines), lines[:3])

    def test_python_and_ruby_eval_rules_keep_their_boundaries(self) -> None:
        from ubs_core.ruby_patterns.security_rg import PATTERNS as RUBY_PATTERNS

        [py_rule] = [p for p in PATTERNS if p.rule_id == "py.security.eval-exec-usage"]
        self.assertEqual(self.matching(py_rule.regex, [
            "eval(expr)", "exec(code)", "retrieval(x)", "myexec(code)", "model.eval(x)",
        ]), ["eval(expr)", "exec(code)"])
        [rb_rule] = [p for p in RUBY_PATTERNS if p.rule_id == "ruby.security.eval-family"]
        self.assertEqual(self.matching(rb_rule.regex, [
            "eval(code)", "obj.instance_eval(code)", "retrieval(x)", "my_class_eval(code)",
        ]), ["eval(code)", "obj.instance_eval(code)"])


class DrizzleBoundSqlPublicTests(unittest.TestCase):
    """Bound Drizzle calls lose SQL-rule false positives; raw SQL stays critical.

    Both real scanners run in this invocation on identical retained TS files.
    No fixture runs as application code, and no scanner result is substituted.
    The original baseline predates both SQL and taint precision fixes. The
    candidate must remove both findings from bound queries while preserving
    raw execution, uncertain bindings, and the unsafe half of mixed queries.
    This is scanner evidence, not a live database/security test or complete
    JavaScript binding proof.
    """

    BASELINE_HAS_BOUND_SQL_DETECTOR = False
    BASELINE_ENV = "UBS_DRIZZLE_BASELINE"

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / "drizzle-bound-sql"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="run-", dir=artifacts))

    @staticmethod
    def programs(clean):
        prefix = ('import { sql } from "drizzle-orm";\n'
                  'export async function run(req: RequestContext) {\n'
                  '  const value = req.body.value;\n')
        if clean:
            bodies = {
                "simple": '  return db.execute(sql`SELECT * FROM records WHERE id = ${value}`);\n',
                "lock": ('  await tx.execute(sql`SELECT pg_advisory_xact_lock(\n'
                         "    hashtextextended('bot:' || lower(${value}), 0)\n"
                         '  )`);\n'),
                "key-date": ('  const result = (await db.execute(sql`\n'
                             '    SELECT COUNT(*) FROM moderation_decisions\n'
                             '    WHERE model_versions->>${req.query.key} = ${value}\n'
                             '      AND created_at >= ${req.body.since}\n'
                             '  `)) as unknown as CountRow[];\n'),
                "decoys": ('  const example = "sql`example`"; // sql.raw(req.body.query)\n'
                           '  return db.query(sql`SELECT id FROM records WHERE id = ${value}`);\n'),
            }
        else:
            bodies = {
                "plain-template": "  return db.execute(`SELECT * FROM records WHERE id = '${value}'`);\n",
                "concat": '  return db.execute("SELECT * FROM records WHERE id = " + value);\n',
                "raw": '  return db.execute(sql.raw("SELECT * FROM records WHERE id = " + value));\n',
                "nested-raw": '  return db.execute(sql`SELECT * FROM records WHERE ${sql.raw(value)}`);\n',
                "raw-alias": ('  const unsafe = sql.raw;\n'
                              '  return db.execute(unsafe("SELECT * FROM records WHERE id = " + value));\n'),
                "prisma-unsafe": "  return prisma.$queryRawUnsafe(`SELECT * FROM records WHERE id = '${value}'`);\n",
                "mixed": ('  await db.execute(sql`SELECT * FROM records WHERE id = ${value}`); '
                          "return db.execute(`SELECT * FROM records WHERE id = '${value}'`);\n"),
                "string-decoy": ('  const example = "sql`example`";\n'
                                 "  return db.execute(`SELECT * FROM records WHERE id = '${value}'`);\n"),
                "incomplete": '  return db.execute(sql`SELECT * FROM records WHERE id = ${value}\n',
                "shadowed": '  return db.execute(sql`SELECT * FROM records WHERE id = ${value}`);\n',
            }
        result = []
        for name, body in bodies.items():
            source = prefix + body + ('' if name == "incomplete" else '}\n')
            if name == "shadowed":
                source = source.replace('run(req: RequestContext)', 'run(req: RequestContext, sql: Function)')
            sink = next(line for line, text in enumerate(source.splitlines(), 1)
                        if 'db.execute(' in text or 'tx.execute(' in text or
                        'db.query(' in text or '$queryRawUnsafe(' in text)
            result.append((name + '.ts', source, sink))
        return result

    def test_incumbent_and_candidate_json_sarif_exact_sql_sites(self):
        baseline_path = os.environ.get(self.BASELINE_ENV)
        if not baseline_path:
            self.skipTest(f"set {self.BASELINE_ENV} to the incumbent runner for paired public CLI scans")
        baseline = Path(baseline_path).resolve()
        self.assertTrue(baseline.is_file(), "the real incumbent runner is required")
        for clean in (True, False):
            directory = self.root / ("bound" if clean else "unsafe")
            directory.mkdir()
            programs = self.programs(clean)
            for name, source, _line in programs:
                (directory / name).write_text(source, encoding="utf-8")
            for label, runner in (("incumbent", baseline), ("candidate", REPO_ROOT / "ubs")):
                expected = [] if clean and (label == "candidate" or self.BASELINE_HAS_BOUND_SQL_DETECTOR) else sorted(
                    (name, line, "critical") for name, _source, line in programs)
                companion = sorted(
                    (name, line, "critical") for name, _source, line in programs
                    for _ in range(2 if name == "mixed.ts" and label == "incumbent" else 1)
                    if name not in ({"lock.ts"} if clean else {"incomplete.ts", "prisma-unsafe.ts"})
                    and not (clean and label == "candidate")
                )
                for format_ in ("json", "sarif"):
                    case = f"{directory.name}-{label}-{format_}"
                    with self.subTest(case=case):
                        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBS_KEEP_TEMP="1",
                                   UBS_NO_AUTO_UPDATE="1", UBS_ENABLE_AUTO_UPDATE="0", UBS_NO_CACHE="1",
                                   CI="1", NO_COLOR="1", UBS_CACHE_DIR=str(directory / (case + "-cache")),
                                   XDG_CONFIG_HOME=str(directory / (case + "-config")),
                                   XDG_DATA_HOME=str(directory / (case + "-data")))
                        command = ["bash", str(runner), "--no-auto-update", "--only=js",
                                   "--format=" + format_, "--ci", str(directory)]
                        print(f"[drizzle-{case}] RUN {command!r}", flush=True)
                        started = time.monotonic()
                        proc = subprocess.run(command, cwd=directory, env=env,
                                              capture_output=True, text=True, timeout=180)
                        output = directory / case
                        output.with_suffix(".stdout").write_text(proc.stdout, encoding="utf-8")
                        output.with_suffix(".stderr").write_text(proc.stderr, encoding="utf-8")
                        output.with_suffix(".receipt.json").write_text(json.dumps({
                            "command": command, "exit": proc.returncode,
                            "seconds": time.monotonic() - started,
                            "sources": {name: hashlib.sha256(source.encode()).hexdigest()
                                        for name, source, _line in programs},
                            "runner": hashlib.sha256(runner.read_bytes()).hexdigest(),
                            "sql_helper": hashlib.sha256((runner.parent / "modules/helpers/ubs_core/analyzers/sec_sql_injection.py").read_bytes()).hexdigest(),
                            "taint_helper": hashlib.sha256((runner.parent / "modules/helpers/ubs_core/analyzers/taint_js.py").read_bytes()).hexdigest(),
                        }, indent=2), encoding="utf-8")
                        context = f"{command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
                        report = json.loads(proc.stdout)
                        if format_ == "json":
                            self.assertEqual(report["status"], "ok", context)
                            actual = sorted((Path(row["file"]).name, row["line"], row["severity"])
                                            for row in report.get("findings", [])
                                            if row["rule_id"] == "js.security.sql-injection")
                            retained = sorted((Path(row["file"]).name, row["line"], row["severity"])
                                              for row in report.get("findings", [])
                                              if row["rule_id"] == "javascript.taint.sql")
                            self.assertEqual(retained, companion, context)
                            self.assertEqual(report["totals"]["critical"], len(expected) + len(companion), context)
                        else:
                            all_rows = [row for run in report["runs"] for row in run.get("results", [])]
                            rows = [row for row in all_rows if row["ruleId"] == "js.security.sql-injection"]
                            actual = sorted((sarif_location_path(row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], directory).name,
                                             row["locations"][0]["physicalLocation"]["region"]["startLine"], "critical")
                                            for row in rows if row["level"] == "error")
                            retained = sorted((sarif_location_path(row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], directory).name,
                                               row["locations"][0]["physicalLocation"]["region"]["startLine"], "critical")
                                              for row in all_rows
                                              if row["ruleId"] == "javascript.taint.sql" and row["level"] == "error")
                            self.assertEqual(retained, companion, context)
                            self.assertEqual(sum(row["level"] == "error" for row in all_rows),
                                             len(expected) + len(companion), context)
                            self.assertTrue(all(item.get("executionSuccessful") is not False
                                                for run in report["runs"] for item in run.get("invocations", [])), context)
                        self.assertEqual(actual, expected, context)
                        self.assertEqual(proc.returncode, int(bool(expected or companion)), context)
                        print(f"[drizzle-{case}] PASS {time.monotonic() - started:.3f}s", flush=True)


class DrizzleBoundSqlTaintPublicTests(DrizzleBoundSqlPublicTests):
    """Pair against an incumbent whose SQL detector already accepts bound tags.

    This isolates the companion taint regression: both scanners must agree
    on SQL-rule sites, while only the candidate accepts parameterized calls.
    The same complete JSON/SARIF, critical-count and exit assertions apply.
    """

    BASELINE_HAS_BOUND_SQL_DETECTOR = True
    BASELINE_ENV = "UBS_DRIZZLE_TAINT_BASELINE"

    @staticmethod
    def programs(clean):
        programs = DrizzleBoundSqlPublicTests.programs(clean)
        if not clean:
            prefix = ('import { sql } from "drizzle-orm";\n'
                      'export function run(req) {\n'
                      '  const value = req.body.value;\n')
            for name, expression in (
                ('computed-raw', 'sql["raw"](value)'),
                ('grouped-raw', '(sql.raw)(value)'),
                ('global-builder', 'globalThis.makeClause(value)'),
            ):
                source = prefix + '  return db.execute(sql`SELECT ${' + expression + '}`);\n}\n'
                programs.append((name + '.ts', source, 4))
        return programs


class DrizzleBoundSqlTaintTests(unittest.TestCase):
    """Bound parameters and raw fragments keep distinct SQL-flow provenance.

    These source programs exercise the ordinary project analyzer, including
    local summaries and interpolation effects. Fixtures and results are kept
    beneath artifacts so the regression does not remove any checkout files.
    """

    PREFIX = ('import { sql } from "drizzle-orm";\n'
              'export function run(req) {\n'
              '  const value = req.body.value;\n')

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / "drizzle-bound-taint"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.directory = Path(tempfile.mkdtemp(prefix="run-", dir=artifacts))

    def inspect(self, name, source, expected, *, partial=False):
        from ubs_core.analyzers import taint_js
        from ubs_core.taint_flow import AnalysisLimit

        path = self.directory / (name + '.ts')
        path.write_text(source, encoding='utf-8')
        findings, incomplete = [], None
        try:
            findings.extend(taint_js.scan_file_findings(path))
        except AnalysisLimit as exc:
            incomplete = str(exc)
        actual = [(rule, line) for rule, line, _col, _trace in findings]
        (self.directory / (name + '.json')).write_text(json.dumps({
            'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
            'findings': findings,
            'incomplete': incomplete,
        }, indent=2), encoding='utf-8')
        self.assertEqual(actual, [('js.taint.sql', line) for line in expected], source)
        self.assertEqual(incomplete is not None, partial, (source, incomplete))

    def test_direct_imported_tags_bind_request_values(self):
        bodies = {
            'direct': '  return db.execute(sql`SELECT name FROM records WHERE id = ${value}`);\n',
            'query': '  return db.query(sql`SELECT name FROM records WHERE id = ${req.query.id}`);\n',
            'multiline': ('  return db.execute(sql`SELECT name FROM records\n'
                          '    WHERE id = ${value}\n    AND created_at >= ${req.body.since}`);\n'),
            'parenthesized': '  return db.execute((sql`SELECT ${value}`));\n',
            'literal-text': ('  const example = "sql.raw(req.body.value)";\n'
                             '  return db.execute(sql`SELECT ${value}`);\n'),
            'scalar-expression': '  return db.execute(sql`SELECT ${"prefix-" + value}`);\n',
            'boolean-expression': '  return db.execute(sql`SELECT ${(0 < value) && (value > (1))}`);\n',
            'nested-tag': '  return db.execute(sql`SELECT ${sql`COALESCE(${value}, 0)`}`);\n',
        }
        for name, body in bodies.items():
            with self.subTest(case=name):
                self.inspect('bound-' + name, self.PREFIX + body + '}\n', [])
        self.inspect('named-import-alias', self.PREFIX.replace('{ sql }', '{ sql as statement }')
                     + '  return db.execute(statement`SELECT ${value}`);\n}\n', [])

    def test_raw_unknown_and_stored_parameter_provenance(self):
        cases = {
            'plain-template': ('  return db.execute(`SELECT ${value}`);\n', [4]),
            'concatenation': ('  return db.execute("SELECT " + value);\n', [4]),
            'raw': ('  return db.execute(sql.raw(value));\n', [4]),
            'nested-raw': ('  return db.execute(sql`SELECT ${sql.raw(value)}`);\n', [4]),
            'raw-alias': ('  const raw = sql.raw;\n'
                          '  return db.execute(sql`SELECT ${raw(value)}`);\n', [5]),
            'raw-variable': ('  const fragment = sql.raw(value);\n'
                             '  return db.execute(sql`SELECT ${fragment}`);\n', [5]),
            'computed-raw': ('  return db.execute(sql`SELECT ${sql["raw"](value)}`);\n', [4]),
            'computed-raw-variable': ('  const fragment = sql["raw"](value);\n'
                                      '  return db.execute(sql`SELECT ${fragment}`);\n', [5]),
            'grouped-raw': ('  return db.execute(sql`SELECT ${(sql.raw)(value)}`);\n', [4]),
            'grouped-raw-variable': ('  const fragment = (sql.raw)(value);\n'
                                    '  return db.execute(sql`SELECT ${fragment}`);\n', [5]),
            'returned-function': ('  const fragment = getRaw()(value);\n'
                                  '  return db.execute(sql`SELECT ${fragment}`);\n', [5]),
            'optional-computed': ('  return db.execute(sql`SELECT ${sql?.["raw"](value)}`);\n', [4]),
            'optional-call': ('  return db.execute(sql`SELECT ${makeClause?.(value)}`);\n', [4]),
            'global-call': ('  return db.execute(sql`SELECT ${globalThis.makeClause(value)}`);\n', [4]),
            'global-computed-call': ('  return db.execute(sql`SELECT ${globalThis["makeClause"](value)}`);\n', [4]),
            'computed-tag': ('  return db.execute(sql`SELECT ${tags["unsafe"]`prefix ${value}`}`);\n', [4]),
            'computed-tag-variable': ('  const fragment = tags["unsafe"]`prefix ${value}`;\n'
                                      '  return db.execute(sql`SELECT ${fragment}`);\n', [5]),
            'grouped-tag': ('  return db.execute(sql`SELECT ${(makeClause)`prefix ${value}`}`);\n', [4]),
            'returned-tag': ('  return db.execute(sql`SELECT ${makeClause()`prefix ${value}`}`);\n', [4]),
            'generic-call': ('  return db.execute(sql`SELECT ${makeClause<string>(value)}`);\n', [4]),
            'nested-generic-call': ('  return db.execute(sql`SELECT ${makeClause<Array<{name: string}>>(value)}`);\n', [4]),
            'nonnull-call': ('  return db.execute(sql`SELECT ${makeClause!(value)}`);\n', [4]),
            'opaque-inline': ('  return db.execute(sql`SELECT ${makeClause(value)}`);\n', [4]),
            'opaque-variable': ('  const fragment = makeClause(value);\n'
                                '  return db.execute(sql`SELECT ${fragment}`);\n', [5]),
            'object-fragment': ('  const fragment = { text: value };\n'
                                '  return db.execute(sql`SELECT ${fragment}`);\n', [5]),
            'assigned-template': ('  const statement = sql`SELECT ${value}`;\n'
                                  '  return db.execute(statement);\n', []),
            'mutated-template': ('  const statement = sql`SELECT ${value}`;\n'
                                 '  statement.append(sql.raw(value));\n'
                                 '  return db.execute(statement);\n', [6]),
            'member-after-tag': ('  return db.execute(sql`SELECT ${value}`.toString());\n', [4]),
        }
        for name, (body, expected) in cases.items():
            with self.subTest(case=name):
                self.inspect(name, self.PREFIX + body + '}\n', expected,
                             partial=name in {'member-after-tag', 'object-fragment'})

    def test_provider_identity_is_not_inferred_from_its_spelling(self):
        body = '  return db.execute(sql`SELECT ${value}`);\n}\n'
        cases = {
            'unimported': self.PREFIX.replace('import { sql } from "drizzle-orm";', 'const unused = 1;') + body,
            'other-provider': self.PREFIX.replace('"drizzle-orm"', '"custom-sql"') + body,
            'parameter-shadow': self.PREFIX.replace('run(req)', 'run(req, sql)') + body,
            'type-only': self.PREFIX.replace('import {', 'import type {') + body,
        }
        for name, source in cases.items():
            with self.subTest(case=name):
                self.inspect(name, source, [4])
        self.inspect('local-tag-alias', self.PREFIX + '  const statement = sql;\n'
                     '  return db.execute(statement`SELECT ${value}`);\n}\n', [])
        self.inspect('rebound-provider', self.PREFIX + '  sql = replacement;\n' + body, [5])
        self.inspect('block-shadow', self.PREFIX + '  { const sql = replacement;\n'
                     + body + '}\n', [5])

    def test_interpolation_effects_and_mixed_sinks_are_preserved(self):
        self.inspect('mixed', self.PREFIX
                     + '  db.execute(sql`SELECT ${value}`);\n'
                     + '  return db.execute(`SELECT ${value}`);\n}\n', [5])
        self.inspect('nested-sink', self.PREFIX
                     + '  return db.execute(sql`SELECT ${db.execute(`SELECT ${value}`)}`);\n}\n', [4])
        self.inspect('argument-write', self.PREFIX
                     + '  let fragment = value;\n'
                     + '  db.execute(sql`SELECT ${(fragment = sql.raw(value))}`);\n'
                     + '  return db.execute(sql`SELECT ${fragment}`);\n}\n', [5, 6])

    def test_sql_binding_does_not_sanitize_other_domains(self):
        from ubs_core.analyzers import taint_js

        source = (self.PREFIX + '  shell.exec(sql`SELECT ${value}`);\n'
                  + '  eval(sql`SELECT ${value}`);\n'
                  + '  res.send(sql`SELECT ${value}`);\n}\n')
        path = self.directory / 'other-domains.ts'
        path.write_text(source, encoding='utf-8')
        findings = list(taint_js.scan_file_findings(path))
        self.assertEqual([(rule, line) for rule, line, _col, _trace in findings],
                         [('js.taint.command', 4), ('js.taint.eval', 5), ('js.taint.xss', 6)])

    def test_assigned_sql_objects_do_not_become_bound_scalars(self):
        cases = {
            'assigned-tag-interpolation': ('  const fragment = sql`WHERE id = ${value}`;\n'
                                           '  return db.execute(sql`SELECT * FROM records ${fragment}`);\n', []),
            'appended-tag-interpolation': ('  const fragment = sql`WHERE id = ${value}`;\n'
                                           '  fragment.append(sql.raw(req.body.query));\n'
                                           '  return db.execute(sql`SELECT * FROM records ${fragment}`);\n', [6]),
            'returned-tag-interpolation': ('  function make(value) { return sql`WHERE id = ${value}`; }\n'
                                           '  const fragment = make(value);\n'
                                           '  fragment.append(sql.raw(req.body.query));\n'
                                           '  return db.execute(sql`SELECT * FROM records ${fragment}`);\n', [7]),
            'captured-tag-interpolation': ('  const fragment = sql`WHERE id = ${value}`;\n'
                                           '  function extend() { fragment.append(sql.raw(req.body.query)); }\n'
                                           '  extend();\n'
                                           '  return db.execute(sql`SELECT * FROM records ${fragment}`);\n', [7]),
            'unknown-mutated-tag': ('  const fragment = sql`WHERE id = ${value}`;\n'
                                    '  mutate(fragment, req.body.query);\n'
                                    '  return db.execute(sql`SELECT * FROM records ${fragment}`);\n', []),
        }
        for name, (body, expected) in cases.items():
            with self.subTest(case=name):
                self.inspect(name, self.PREFIX + body + '}\n', expected,
                             partial=name == 'unknown-mutated-tag')

    def test_local_summaries_bind_data_but_preserve_raw_actuals(self):
        prefix = ('import { sql } from "drizzle-orm";\n'
                  'function query(value) {\n'
                  '  return db.execute(sql`SELECT ${value}`);\n}\n'
                  'export function run(req) {\n')
        self.inspect('helper-bound', prefix + '  return query(req.body.value);\n}\n', [])
        self.inspect('helper-raw', prefix + '  return query(sql.raw(req.body.value));\n}\n', [3])
        self.inspect('helper-opaque', prefix + '  return query(makeClause(req.body.value));\n}\n', [3])
        identity = ('import { sql } from "drizzle-orm";\n'
                    'function identity(value) { return value; }\n'
                    'export function run(req) {\n')
        self.inspect('local-identity', identity
                     + '  return db.execute(sql`SELECT ${identity(req.body.value)}`);\n}\n', [])
        self.inspect('local-identity-raw', identity
                     + '  return db.execute(sql`SELECT ${identity(sql.raw(req.body.value))}`);\n}\n', [4])

    def test_branch_and_capture_provenance_keep_raw_alternatives(self):
        self.inspect('raw-branch', self.PREFIX
                     + '  let fragment = value;\n'
                     + '  if (req.query.raw) { fragment = sql.raw(value); }\n'
                     + '  return db.execute(sql`SELECT ${fragment}`);\n}\n', [6])
        self.inspect('literal-reassignment', self.PREFIX
                     + '  let fragment = sql.raw(value);\n'
                     + '  fragment = "fixed";\n'
                     + '  return db.execute(sql`SELECT ${fragment}`);\n}\n', [])
        capture = ('import { sql } from "drizzle-orm";\n'
                   'let fragment = "fixed";\n'
                   'function query() { return db.execute(sql`SELECT ${fragment}`); }\n'
                   'export function run(req) {\n')
        self.inspect('captured-bound', capture
                     + '  fragment = req.body.value;\n  return query();\n}\n', [])
        self.inspect('captured-raw', capture
                     + '  fragment = sql.raw(req.body.value);\n  return query();\n}\n', [3])


class DrizzleBoundSqlUncertainBindingsTests(unittest.TestCase):
    """Unknown raw fragments and shadowed tags retain the incumbent finding."""

    def test_opaque_interpolations_and_rebound_providers_remain_reported(self):
        from ubs_core.analyzers import sec_sql_injection

        artifacts = REPO_ROOT / "test-suite" / "artifacts" / "drizzle-bound-sql"
        artifacts.mkdir(parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="uncertain-", dir=artifacts))
        cases = {
            "computed-raw": ('import { sql } from "drizzle-orm";',
                             'return db.execute(sql["raw"]("SELECT id FROM records WHERE id = " + value));'),
            "constructor": ('import { SQL, sql } from "drizzle-orm";',
                            'const fragment = new SQL([value]); return db.execute(sql`SELECT id FROM records WHERE ${fragment}`);'),
            "aliased-constructor": ('import { SQL as Fragment, sql } from "drizzle-orm";',
                                    'const fragment = new Fragment([value]); return db.execute(sql`SELECT id FROM records WHERE ${fragment}`);'),
            "opaque-builder": ('import { sql } from "drizzle-orm";',
                               'return db.execute(sql`SELECT id FROM records WHERE ${makeClause(value)}`);'),
            "catch-shadow": ('import { sql } from "drizzle-orm";',
                             'try { throw value; } catch (sql) { return db.execute(sql`SELECT id FROM records WHERE ${value}`); }'),
        }
        for name, (imports, sink) in cases.items():
            with self.subTest(case=name):
                source = (imports + '\nexport async function run(req: RequestContext) {\n'
                          '  const value = req.body.value;\n  ' + sink + '\n}\n')
                path = directory / (name + '.ts')
                path.write_text(source, encoding="utf-8")
                findings = list(sec_sql_injection.scan_file_findings(path))
                reason = ('request-derived SQL variable fragment reaches execution'
                          if name in {"constructor", "aliased-constructor"}
                          else 'request-derived SQL reaches raw execution')
                self.assertEqual([(line, message) for line, _sample, message in findings],
                                 [(4, reason)], findings)


class DrizzleMutableSqlTests(unittest.TestCase):
    """Predeclared mutable-SQL oracle, before the object-flow implementation.

    The provider's SQL.append copies the donor's current queryChunks entries
    and returns its receiver. A template stores nested SQL objects by reference;
    copying a chunk that is itself an SQL object preserves that reference.
    Source: https://github.com/drizzle-team/drizzle-orm/blob/main/drizzle-orm/src/sql/sql.ts

    Every labeled sink is independent of scanner output. Unsupported mutations
    must report incomplete analysis and preserve independently proven findings.
    Source-bearing parameter slots and raw fragments remain distinct above.
    """

    @staticmethod
    def programs():
        def program(body, *, helpers='', imports='import { sql } from "drizzle-orm";\n'):
            return (imports + helpers + 'export function run(req) {\n'
                    '  const value = req.body.value;\n' + body + '\n}\n')

        def case(name, body, *, helpers='', imports=None, partial=False):
            options = {'helpers': helpers}
            if imports is not None:
                options['imports'] = imports
            return name, {'main.ts': program(body, **options)}, partial

        cases = [
            case('static-raw-append',
                 '  const query = sql`SELECT 1`;\n'
                 '  query.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('alias-append',
                 '  const query = sql`SELECT 1`;\n'
                 '  const alias = query;\n'
                 '  alias.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('append-returns-receiver',
                 '  const query = sql`SELECT 1`;\n'
                 '  const returned = query.append(sql` WHERE true`);\n'
                 '  returned.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('append-result-executed',
                 '  const query = sql`SELECT 1`;\n'
                 '  const returned = query.append(sql.raw(value));\n'
                 '  return db.execute(returned); // expect:sql'),
            case('postfix-append',
                 '  return db.execute(sql`SELECT 1`.append(sql.raw(value))); // expect:sql'),
            case('empty-factory',
                 '  const query = sql.empty();\n'
                 '  query.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('literal-raw-factory',
                 '  const query = sql.raw("SELECT 1");\n'
                 '  query.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('source-raw-factory',
                 '  const query = sql.raw(value);\n'
                 '  query.append(sql` LIMIT 1`);\n'
                 '  return db.execute(query); // expect:sql'),
            case('import-alias',
                 '  const query = statement`SELECT 1`;\n'
                 '  query.append(statement.raw(value));\n'
                 '  return db.execute(query); // expect:sql',
                 imports='import { sql as statement } from "drizzle-orm";\n'),
            case('map-raw-fragment-append',
                 '  const query = sql`SELECT `;\n'
                 '  const fragments = new Map();\n'
                 '  fragments.set("clause", sql.raw(value));\n'
                 '  query.append(fragments.get("clause"));\n'
                 '  return db.execute(query); // expect:sql'),
            case('map-bound-fragment-append',
                 '  const query = sql`SELECT `;\n'
                 '  const fragments = new Map();\n'
                 '  fragments.set("clause", sql`${value}`);\n'
                 '  query.append(fragments.get("clause"));\n'
                 '  return db.execute(query);'),
            case('distinct-objects',
                 '  const changed = sql`SELECT 1`;\n'
                 '  const untouched = sql`SELECT 2`;\n'
                 '  changed.append(sql.raw(value));\n'
                 '  db.execute(untouched);\n'
                 '  return db.execute(changed); // expect:sql'),
            case('rebind-preserves-old-alias',
                 '  let query = sql`SELECT 1`;\n'
                 '  const original = query;\n'
                 '  original.append(sql.raw(value));\n'
                 '  query = sql`SELECT 2`;\n'
                 '  db.execute(query);\n'
                 '  return db.execute(original); // expect:sql'),
            case('execution-before-and-after',
                 '  const query = sql`SELECT 1`;\n'
                 '  db.execute(query);\n'
                 '  query.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('raw-value-snapshot',
                 '  let text = value;\n'
                 '  const query = sql`SELECT 1`;\n'
                 '  query.append(sql.raw(text));\n'
                 '  text = " WHERE true";\n'
                 '  return db.execute(query); // expect:sql'),
            case('conditional-append',
                 '  const query = sql`SELECT 1`;\n'
                 '  if (req.query.include) { query.append(sql.raw(value)); }\n'
                 '  return db.execute(query); // expect:sql'),
            case('local-mutator-summary',
                 '  const query = sql`SELECT 1`;\n'
                 '  appendClause(query, value);\n'
                 '  return db.execute(query); // expect:sql',
                 helpers='function appendClause(query, text) { query.append(sql.raw(text)); }\n'),
            case('local-return-summary',
                 '  const query = sql`SELECT 1`;\n'
                 '  const returned = appendClause(query, value);\n'
                 '  return db.execute(returned); // expect:sql',
                 helpers='function appendClause(query, text) { return query.append(sql.raw(text)); }\n'),
            case('captured-mutator-summary',
                 '  const query = sql`SELECT 1`;\n'
                 '  function appendClause() { query.append(sql.raw(value)); }\n'
                 '  appendClause();\n'
                 '  return db.execute(query); // expect:sql'),
            case('factory-return-summary',
                 '  const query = freshQuery();\n'
                 '  query.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql',
                 helpers='function freshQuery() { return sql`SELECT 1`; }\n'),
            case('receiver-before-argument-rebind',
                 '  let query = sql`SELECT 1`;\n'
                 '  const original = query;\n'
                 '  function replace(text) { query = sql`SELECT 2`; return sql.raw(text); }\n'
                 '  query.append(replace(value));\n'
                 '  db.execute(query);\n'
                 '  return db.execute(original); // expect:sql'),
            case('later-execution-argument-mutates-query',
                 '  const query = sql`SELECT 1`;\n'
                 '  function mutate() { query.append(sql.raw(value)); return []; }\n'
                 '  return db.execute(query, mutate()); // expect:sql'),
            case('nested-child-live',
                 '  const child = sql`1`;\n'
                 '  const query = sql`SELECT ${child}`;\n'
                 '  child.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('nested-child-rebind',
                 '  let child = sql`1`;\n'
                 '  const query = sql`SELECT ${child}`;\n'
                 '  child = sql`2`;\n'
                 '  child.append(sql.raw(value));\n'
                 '  db.execute(query);\n'
                 '  return db.execute(child); // expect:sql'),
            case('append-donor-snapshot',
                 '  const donor = sql`1`;\n'
                 '  const query = sql`SELECT `;\n'
                 '  query.append(donor);\n'
                 '  donor.append(sql.raw(value));\n'
                 '  db.execute(query);\n'
                 '  return db.execute(donor); // expect:sql'),
            case('append-donor-already-raw',
                 '  const donor = sql`1`;\n'
                 '  const query = sql`SELECT `;\n'
                 '  donor.append(sql.raw(value));\n'
                 '  query.append(donor);\n'
                 '  return db.execute(query); // expect:sql'),
            case('append-copies-nested-reference',
                 '  const child = sql`1`;\n'
                 '  const donor = sql`${child}`;\n'
                 '  const query = sql`SELECT `;\n'
                 '  query.append(donor);\n'
                 '  child.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('literal-append-control',
                 '  const query = sql`SELECT 1`;\n'
                 '  query.append(sql.raw(" WHERE true"));\n'
                 '  return db.execute(query);'),
            case('direct-bound-control',
                 '  return db.execute(sql`SELECT ${value}`);'),
            case('local-append-name-control',
                 '  const query = sql`SELECT 1`;\n'
                 '  append(query, value);\n'
                 '  return db.execute(query);',
                 helpers='function append(query, text) { return "unchanged"; }\n'),
            case('foreign-provider-control',
                 '  return db.execute(sql`SELECT ${value}`); // expect:sql',
                 imports='import { sql } from "custom-sql";\n'),
            case('parameter-shadow-control',
                 '  function query(sql) { return db.execute(sql`SELECT ${value}`); } // expect:sql\n'
                 '  return query(replacement);'),
            case('extracted-append-remains-unsupported',
                 '  const query = sql`SELECT 1`;\n'
                 '  const append = query.append;\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('unknown-wrapper-escape',
                 '  const query = sql`SELECT 1`;\n'
                 '  externalMutation(query);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('computed-wrapper-escape',
                 '  const query = sql`SELECT 1`;\n'
                 '  handlers["mutate"](query);\n'
                 '  return db.execute(query);', partial=True),
            case('raw-array-conversion-boundary',
                 '  const chunks = ["SELECT "];\n'
                 '  const query = sql.raw(chunks);\n'
                 '  chunks.push(value);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('raw-uncertain-first-spread-boundary',
                 '  const chunks = ["SELECT "];\n'
                 '  const query = sql.raw(...externalArgs, chunks);\n'
                 '  chunks.push(value);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('raw-known-first-before-spread-control',
                 '  const chunks = [value];\n'
                 '  const query = sql.raw("SELECT 1", ...externalArgs, chunks);\n'
                 '  return db.execute(query);'),
            case('overwritten-append-method',
                 '  const query = sql`SELECT 1`;\n'
                 '  query.append = replacement;\n'
                 '  query.append(sql` WHERE true`);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('overwritten-getsql-method',
                 '  const query = sql`SELECT 1`;\n'
                 '  query.getSQL = replacement;\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('overwritten-query-chunks',
                 '  const query = sql`SELECT 1`;\n'
                 '  query.queryChunks = replacement;\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('overwritten-raw-factory',
                 '  const query = sql`SELECT 1`;\n'
                 '  sql.raw = replacement;\n'
                 '  query.append(sql.raw(" WHERE true"));\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
        ]
        cases.append(('cross-file-mutator-summary', {
            'helper.ts': ('import { sql as statement } from "drizzle-orm";\n'
                          'export function appendClause(query, value) {\n'
                          '  query.append(statement.raw(value));\n'
                          '  return query;\n}\n'),
            'main.ts': ('import { sql } from "drizzle-orm";\n'
                        'import { appendClause } from "./helper.js";\n'
                        'export function run(req) {\n'
                        '  const query = sql`SELECT 1`;\n'
                        '  const returned = appendClause(query, req.body.value);\n'
                        '  return db.execute(returned); // expect:sql\n}\n'),
        }, False))
        cases.append(('source-free-wrapper-escape', {
            'main.ts': ('import { sql } from "drizzle-orm";\n'
                        'export function run() {\n'
                        '  const query = sql`SELECT 1`;\n'
                        '  externalMutation(query);\n'
                        '  return db.execute(query);\n}\n'),
        }, True))
        return cases

    @staticmethod
    def expected_sites(files, rule='js.taint.sql'):
        return sorted((name, rule, number, line.index('db.execute(') + 1)
                      for name, source in files.items()
                      for number, line in enumerate(source.splitlines(), 1)
                      if '// expect:sql' in line)

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / 'test-suite/artifacts/drizzle-mutable-sql'
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix='native-', dir=artifacts))

    def inspect_case(self, name, files, partial):
        from ubs_core.analyzers import taint_js
        from ubs_core.taint_flow import AnalysisLimit

        directory = self.root / name
        directory.mkdir()
        paths = []
        for filename, source in files.items():
            path = directory / filename
            path.write_text(source, encoding='utf-8')
            paths.append(path)
        print(f'[drizzle-mutable-{name}] RUN {directory}', flush=True)
        started = time.monotonic()
        findings, incomplete = [], None
        try:
            findings.extend(taint_js.scan_project_findings(paths))
        except AnalysisLimit as exc:
            incomplete = str(exc)
        actual = sorted((str(path.relative_to(directory)), rule, line, col)
                        for path, rule, line, col, _trace in findings)
        expected = self.expected_sites(files)
        (directory / 'receipt.json').write_text(json.dumps({
            'sources': {filename: hashlib.sha256(source.encode()).hexdigest()
                        for filename, source in files.items()},
            'helper_sha256': hashlib.sha256(Path(taint_js.__file__).read_bytes()).hexdigest(),
            'expected': expected, 'actual': actual, 'expected_partial': partial,
            'incomplete': incomplete, 'seconds': time.monotonic() - started,
        }, indent=2) + '\n', encoding='utf-8')
        context = (files, actual, incomplete)
        self.assertEqual(actual, expected, context)
        self.assertEqual(incomplete is not None, partial, context)
        print(f'[drizzle-mutable-{name}] PASS ({time.monotonic() - started:.3f}s)', flush=True)

    def test_declared_mutation_and_identity_programs(self):
        for name, files, partial in self.programs():
            with self.subTest(case=name):
                self.inspect_case(name, files, partial)


class DrizzleMutableSqlPublicTests(unittest.TestCase):
    """Pair real JSON/SARIF scans with the frozen a6728ca2 incumbent.

    The incumbent loses static-wrapper mutations and reports unsupported
    escapes as complete. The candidate must add the exact missing SQL sites,
    retain clean controls and existing findings, and expose partial status.
    The same source programs are labeled by the independent native oracle.
    """

    def test_incumbent_and_candidate_mutation_reports(self):
        groups = {
            'unsafe': ('static-raw-append', 'alias-append', 'empty-factory', 'nested-child-live',
                       'receiver-before-argument-rebind', 'append-donor-snapshot',
                       'cross-file-mutator-summary'),
            'safe': ('literal-append-control', 'direct-bound-control', 'local-append-name-control'),
            'partial': ('unknown-wrapper-escape', 'overwritten-append-method', 'overwritten-raw-factory',
                        'source-free-wrapper-escape'),
        }
        def expectations(label, group, sites):
            return (sites if label == 'candidate' or group == 'partial' else [],
                    sites if group == 'partial' else [],
                    group == 'partial' and label == 'candidate')
        self.check_public_reports(
            'UBS_DRIZZLE_MUTATION_BASELINE', 'a6728ca2', 'drizzle-mutable-sql',
            DrizzleMutableSqlTests.programs(), groups, expectations)

    def check_public_reports(self, baseline_variable, revision, artifact_name, declared_programs,
                             groups, expectations, labels=('incumbent', 'candidate')):
        baseline_path = os.environ.get(baseline_variable)
        if 'incumbent' in labels and not baseline_path:
            self.skipTest(f'set {baseline_variable} to the {revision} runner')
        baseline = Path(baseline_path).resolve() if baseline_path else None
        if 'incumbent' in labels:
            self.assertTrue(baseline.is_file(), f'the real {revision} runner is required')
        artifacts = REPO_ROOT / 'test-suite/artifacts' / artifact_name
        artifacts.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix='public-', dir=artifacts))
        programs = {name: (files, partial) for name, files, partial in declared_programs}
        for group, names in groups.items():
            directory = root / group
            directory.mkdir()
            sources, sites = {}, []
            for name in names:
                files, _partial = programs[name]
                case_dir = directory / name
                case_dir.mkdir()
                for filename, source in files.items():
                    relative = str(Path(name) / filename)
                    (directory / relative).write_text(source, encoding='utf-8')
                    sources[relative] = hashlib.sha256(source.encode()).hexdigest()
                sites.extend((str(Path(name) / filename), line, col)
                             for filename, _rule, line, col in DrizzleMutableSqlTests.expected_sites(files))
            sites.sort()
            for label, runner in (('incumbent', baseline), ('candidate', REPO_ROOT / 'ubs')):
                if label not in labels:
                    continue
                expected_taint, expected_security, expected_partial = expectations(label, group, sites)
                critical_count = len(expected_taint) + len(expected_security)
                for format_ in ('json', 'sarif'):
                    case = f'{group}-{label}-{format_}'
                    with self.subTest(case=case):
                        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', UBS_KEEP_TEMP='1',
                                   UBS_NO_AUTO_UPDATE='1', UBS_ENABLE_AUTO_UPDATE='0', UBS_NO_CACHE='1',
                                   CI='1', NO_COLOR='1', UBS_CACHE_DIR=str(directory / (case + '-cache')),
                                   XDG_CONFIG_HOME=str(directory / (case + '-config')),
                                   XDG_DATA_HOME=str(directory / (case + '-data')))
                        command = ['bash', str(runner), '--no-auto-update', '--only=js',
                                   '--format=' + format_, '--ci', str(directory)]
                        print(f'[{artifact_name}-{case}] RUN {command!r}', flush=True)
                        started = time.monotonic()
                        proc = subprocess.run(command, cwd=directory, env=env,
                                              capture_output=True, text=True, timeout=180)
                        output = directory / case
                        output.with_suffix('.stdout').write_text(proc.stdout, encoding='utf-8')
                        output.with_suffix('.stderr').write_text(proc.stderr, encoding='utf-8')
                        output.with_suffix('.receipt.json').write_text(json.dumps({
                            'command': command, 'exit': proc.returncode,
                            'seconds': time.monotonic() - started, 'sources': sources,
                            'expected_taint': expected_taint, 'expected_security': expected_security,
                            'expected_partial': expected_partial,
                            'runner_sha256': hashlib.sha256(runner.read_bytes()).hexdigest(),
                            'taint_helper_sha256': hashlib.sha256((runner.parent /
                                'modules/helpers/ubs_core/analyzers/taint_js.py').read_bytes()).hexdigest(),
                            'sql_helper_sha256': hashlib.sha256((runner.parent /
                                'modules/helpers/ubs_core/analyzers/sec_sql_injection.py').read_bytes()).hexdigest(),
                        }, indent=2) + '\n', encoding='utf-8')
                        context = f'{command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}'
                        report = json.loads(proc.stdout)
                        if format_ == 'json':
                            self.assertEqual(report['status'], 'partial' if expected_partial else 'ok', context)
                            rows = report.get('findings', [])
                            def locations(rule):
                                return sorted((str(Path(row['file']).resolve().relative_to(directory)),
                                               row['line'], row.get('column', row.get('col', 1)))
                                              for row in rows if row['rule_id'] == rule
                                              and row['severity'] == 'critical')
                            actual_taint = locations('javascript.taint.sql')
                            actual_security = locations('js.security.sql-injection')
                            self.assertEqual(report['totals']['critical'], critical_count, context)
                        else:
                            rows = [row for run in report['runs'] for row in run.get('results', [])]
                            def locations(rule):
                                selected = [row['locations'][0]['physicalLocation'] for row in rows
                                            if row['ruleId'] == rule and row['level'] == 'error']
                                return sorted((str(sarif_location_path(site['artifactLocation']['uri'], directory)
                                                       .resolve().relative_to(directory)),
                                               site['region']['startLine'], site['region'].get('startColumn', 1))
                                              for site in selected)
                            actual_taint = locations('javascript.taint.sql')
                            actual_security = locations('js.security.sql-injection')
                            invocations = [invocation for run in report['runs']
                                           for invocation in run.get('invocations', [])]
                            if expected_partial:
                                self.assertTrue(invocations, context)
                                self.assertTrue(all(item['executionSuccessful'] is False for item in invocations), context)
                            else:
                                self.assertTrue(all(item.get('executionSuccessful') is not False
                                                    for item in invocations), context)
                            self.assertEqual(sum(row['level'] == 'error' for row in rows), critical_count, context)
                        self.assertEqual(actual_taint, expected_taint, context)
                        # The independent SQL detector reports the statement
                        # line, while the taint engine also preserves its column.
                        self.assertEqual([(path, line) for path, line, _col in actual_security],
                                         [(path, line) for path, line, _col in expected_security], context)
                        self.assertEqual(proc.returncode, 2 if expected_partial else int(bool(critical_count)), context)
                        print(f'[{artifact_name}-{case}] PASS ({time.monotonic() - started:.3f}s)', flush=True)


class DrizzleSqlCompositionTests(DrizzleMutableSqlTests):
    """Independent chunk-composition oracle declared before implementation.

    sql.join copies current top-level entries, while sql.fromList passes its
    original array to SQL. Both retain nested SQL/array references, and a join
    uses its separator only between actual entries. Ordinary scalar chunks
    follow runtime parameter binding; raw SQL objects retain their provenance.
    Existing assigned-tag and uncertain-provider controls remain in the
    preceding suites. Unknown protocols retain independent findings.

    https://github.com/drizzle-team/drizzle-orm/blob/main/drizzle-orm/src/sql/sql.ts
    """

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / 'test-suite/artifacts/drizzle-sql-composition'
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix='native-', dir=artifacts))

    @staticmethod
    def programs():
        def case(name, body, *, helpers='', imports='import { sql } from "drizzle-orm";\n', partial=False):
            source = (imports + helpers + 'export function run(req) {\n'
                      '  const value = req.body.value;\n' + body + '\n}\n')
            return name, {'main.ts': source}, partial

        cases = [
            case('join-existing-raw',
                 '  const query = sql.join([sql`SELECT `, sql.raw(value)]);\n'
                 '  return db.execute(query); // expect:sql'),
            case('from-list-existing-raw',
                 '  const query = sql.fromList([sql`SELECT `, sql.raw(value)]);\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-retains-nested-sql',
                 '  const child = sql`SELECT 1`;\n'
                 '  const query = sql.join([child]);\n'
                 '  child.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('from-list-retains-nested-sql',
                 '  const child = sql`SELECT 1`;\n'
                 '  const query = sql.fromList([child]);\n'
                 '  child.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-copies-list-before-push',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const query = sql.join(chunks);\n'
                 '  chunks.push(sql.raw(value));\n'
                 '  return db.execute(query);'),
            case('from-list-borrows-list-before-push',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  chunks.push(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-copies-list-before-replacement',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const query = sql.join(chunks);\n'
                 '  chunks[0] = sql.raw(value);\n'
                 '  return db.execute(query);'),
            case('from-list-observes-replacement',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  chunks[0] = sql.raw(value);\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-retains-copy-after-list-cleanup',
                 '  const chunks = [sql.raw(value)];\n'
                 '  const query = sql.join(chunks);\n'
                 '  chunks[0] = sql`SELECT 1`;\n'
                 '  return db.execute(query); // expect:sql'),
            case('from-list-observes-list-cleanup',
                 '  const chunks = [sql.raw(value)];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  chunks[0] = sql`SELECT 1`;\n'
                 '  return db.execute(query);'),
            case('from-list-observes-truncation',
                 '  const chunks = [sql.raw(value)];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  chunks.length = 0;\n'
                 '  return db.execute(query);'),
            case('join-retains-nested-array',
                 '  const nested = [sql`1`];\n'
                 '  const query = sql.join([sql`SELECT `, nested]);\n'
                 '  nested.push(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('from-list-retains-nested-array',
                 '  const nested = [sql`1`];\n'
                 '  const query = sql.fromList([sql`SELECT `, nested]);\n'
                 '  nested.push(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-nested-array-rebinding-control',
                 '  let nested = [sql`1`];\n'
                 '  const query = sql.join([sql`SELECT `, nested]);\n'
                 '  nested = [sql.raw(value)];\n'
                 '  return db.execute(query);'),
            case('join-raw-separator-used',
                 '  const query = sql.join([sql`SELECT 1`, sql`SELECT 2`], sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-raw-separator-unused-empty',
                 '  const query = sql.join([], sql.raw(value));\n'
                 '  return db.execute(query);'),
            case('join-raw-separator-unused-singleton',
                 '  const query = sql.join([sql`SELECT 1`], sql.raw(value));\n'
                 '  return db.execute(query);'),
            case('join-separator-remains-live',
                 '  const separator = sql` UNION `;\n'
                 '  const query = sql.join([sql`SELECT 1`, sql`SELECT 2`], separator);\n'
                 '  separator.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-scalar-separator-is-bound',
                 '  const query = sql.join([sql`SELECT 1`, sql`SELECT 2`], value);\n'
                 '  return db.execute(query);'),
            case('join-scalar-chunk-is-bound',
                 '  const query = sql.join([sql`SELECT `, value]);\n'
                 '  return db.execute(query);'),
            case('from-list-later-scalar-is-bound',
                 '  const chunks = [sql`SELECT `];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  chunks.push(value);\n'
                 '  return db.execute(query);'),
            case('join-import-alias',
                 '  const query = statement.join([statement`SELECT `, statement.raw(value)]);\n'
                 '  return db.execute(query); // expect:sql',
                 imports='import { sql as statement } from "drizzle-orm";\n'),
            case('join-factory-alias',
                 '  const compose = sql.join;\n'
                 '  const query = compose([sql`SELECT `, sql.raw(value)]);\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-computed-factory',
                 '  const query = sql["join"]([sql`SELECT `, sql.raw(value)]);\n'
                 '  return db.execute(query); // expect:sql'),
            case('from-list-grouped-factory',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const query = (sql.fromList)(chunks);\n'
                 '  chunks.push(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-helper-retains-child',
                 '  const child = sql`SELECT 1`;\n'
                 '  const query = compose([child]);\n'
                 '  child.append(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql',
                 helpers='function compose(chunks) { return sql.join(chunks); }\n'),
            case('from-list-helper-retains-array',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const query = compose(chunks);\n'
                 '  chunks.push(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql',
                 helpers='function compose(chunks) { return sql.fromList(chunks); }\n'),
            case('from-list-captured-array',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  function compose() { return sql.fromList(chunks); }\n'
                 '  const query = compose();\n'
                 '  chunks.push(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-separate-factory-allocations',
                 '  const changed = fresh();\n'
                 '  const untouched = fresh();\n'
                 '  changed.append(sql.raw(value));\n'
                 '  db.execute(untouched);\n'
                 '  return db.execute(changed); // expect:sql',
                 helpers='function fresh() { return sql.join([sql`SELECT 1`]); }\n'),
            case('from-list-shared-array-append',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const first = sql.fromList(chunks);\n'
                 '  const second = sql.fromList(chunks);\n'
                 '  first.append(sql.raw(value));\n'
                 '  return db.execute(second); // expect:sql'),
            case('join-and-from-list-array-ownership',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const copied = sql.join(chunks);\n'
                 '  const borrowed = sql.fromList(chunks);\n'
                 '  borrowed.append(sql.raw(value));\n'
                 '  db.execute(copied);\n'
                 '  return db.execute(borrowed); // expect:sql'),
            case('join-evaluates-separator-before-copy',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  function separator() { chunks.push(sql.raw(value)); return sql` UNION `; }\n'
                 '  const query = sql.join(chunks, separator());\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-ignores-third-argument',
                 '  const query = sql.join([sql`SELECT 1`], undefined, sql.raw(value));\n'
                 '  return db.execute(query);'),
            case('from-list-ignores-second-argument',
                 '  const query = sql.fromList([sql`SELECT 1`], sql.raw(value));\n'
                 '  return db.execute(query);'),
            case('join-known-empty-spread',
                 '  const query = sql.join(...[[sql`SELECT `, sql.raw(value)]]);\n'
                 '  return db.execute(query); // expect:sql'),
            case('join-unknown-list-boundary',
                 '  const query = sql.join(externalChunks);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('from-list-unknown-list-boundary',
                 '  const query = sql.fromList(externalChunks);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('join-overwritten-array-entries',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  chunks.entries = replacement;\n'
                 '  const query = sql.join(chunks);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('join-overwritten-provider-method',
                 '  sql.join = replacement;\n'
                 '  db.execute(sql.join([]));\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('from-list-cyclic-chunks',
                 '  db.execute("SELECT " + value); // expect:sql\n'
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  chunks.push(chunks);\n'
                 '  return db.execute(sql.fromList(chunks));', partial=True),
            case('join-array-accessor',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  Object.defineProperty(chunks, "0", { get() { return sql.raw(value); } });\n'
                 '  db.execute(sql.join(chunks));\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('from-list-array-accessor',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  Object.defineProperty(chunks, "0", { get() { return sql.raw(value); } });\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('join-empty-array-unknown-escape',
                 '  const chunks = [];\n'
                 '  unknownMutator(chunks);\n'
                 '  db.execute(sql.join(chunks));\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('from-list-empty-array-unknown-escape',
                 '  const chunks = [];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  unknownMutator(chunks);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('join-array-prototype-replacement',
                 '  const chunks = [];\n'
                 '  Object.setPrototypeOf(chunks, replacement);\n'
                 '  db.execute(sql.join(chunks));\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('from-list-own-push-protocol',
                 '  const chunks = [];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  chunks.push = replacement;\n'
                 '  query.append(sql`SELECT 1`);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('from-list-prototype-push-protocol',
                 '  const chunks = [];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  Array.prototype.push = replacement;\n'
                 '  query.append(sql`SELECT 1`);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('join-result-prototype-push-protocol',
                 '  Array.prototype.push = replacement;\n'
                 '  db.execute(sql.join([sql`SELECT 1`]));\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('join-copied-array-later-escape-control',
                 '  const chunks = [value];\n'
                 '  const query = sql.join(chunks);\n'
                 '  unknownMutator(chunks);\n'
                 '  return db.execute(query);'),
            case('join-copied-array-later-accessor-control',
                 '  const chunks = [value];\n'
                 '  const query = sql.join(chunks);\n'
                 '  Object.defineProperty(chunks, "0", { get() { return sql.raw(value); } });\n'
                 '  return db.execute(query);'),
            case('join-data-descriptor-raw-chunk',
                 '  const chunks = [sql`SELECT 1`];\n'
                 '  Object.defineProperty(chunks, "0", { value: sql.raw(value) });\n'
                 '  return db.execute(sql.join(chunks)); // expect:sql'),
            case('literal-identifier-composition',
                 '  const query = sql.join([sql`SELECT * FROM `, sql.identifier("records")]);\n'
                 '  return db.execute(query);'),
            case('source-identifier-remains-conservative',
                 '  const query = sql.join([sql`SELECT * FROM `, sql.identifier(value)]);\n'
                 '  return db.execute(query); // expect:sql', partial=True),
            case('foreign-composition-provider',
                 '  const query = sql.join([value]);\n'
                 '  return db.execute(query); // expect:sql',
                 imports='import { sql } from "custom-sql";\n'),
            case('assigned-source-tag-retains-parameters',
                 '  const chunk = sql`SELECT ${value}`;\n'
                 '  return db.execute(sql.join([chunk]));'),
        ]
        cases.append(('cross-file-from-list-array', {
            'helper.ts': ('import { sql } from "drizzle-orm";\n'
                          'export function compose(chunks) { return sql.fromList(chunks); }\n'),
            'main.ts': ('import { sql } from "drizzle-orm";\n'
                        'import { compose } from "./helper.js";\n'
                        'export function run(req) {\n'
                        '  const chunks = [sql`SELECT 1`];\n'
                        '  const query = compose(chunks);\n'
                        '  chunks.push(sql.raw(req.body.value));\n'
                        '  return db.execute(query); // expect:sql\n}\n'),
        }, False))
        return cases


class DrizzleStoredParameterTests(DrizzleMutableSqlTests):
    """Stored SQL retains parameter slots, while raw chunks remain executable.

    Drizzle's documented sql.join/fromList/append examples store parameterized
    fragments before execution. Assignment and local helper return cannot turn
    a bound scalar into raw SQL. The independent labels below distinguish that
    value from later raw mutation and from escaping to unknown code.
    https://orm.drizzle.team/docs/sql#sqlappend
    """

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / 'test-suite/artifacts/drizzle-stored-parameters'
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix='native-', dir=artifacts))

    @staticmethod
    def programs():
        def case(name, body, *, helpers='', imports='import { sql } from "drizzle-orm";\n', partial=False):
            source = (imports + helpers + 'export function run(req) {\n'
                      '  const value = req.body.value;\n' + body + '\n}\n')
            return name, {'main.ts': source}, partial

        cases = [
            case('stored-bound',
                 '  const query = sql`SELECT * FROM records WHERE id = ${value}`;\n'
                 '  return db.execute(query);'),
            case('stored-bound-alias',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  const alias = query;\n'
                 '  return db.execute(alias);'),
            case('stored-bound-nested',
                 '  const where = sql`WHERE id = ${value}`;\n'
                 '  const query = sql`SELECT * FROM records ${where}`;\n'
                 '  return db.execute(query);'),
            case('stored-bound-append',
                 '  const query = sql`SELECT * FROM records`;\n'
                 '  query.append(sql`WHERE id = ${value}`);\n'
                 '  return db.execute(query);'),
            case('stored-bound-join',
                 '  const where = sql`WHERE id = ${value}`;\n'
                 '  const query = sql.join([sql`SELECT * FROM records`, where], sql` `);\n'
                 '  return db.execute(query);'),
            case('stored-bound-from-list',
                 '  const chunks = [sql`SELECT ${value}`];\n'
                 '  const query = sql.fromList(chunks);\n'
                 '  chunks.push(sql`UNION SELECT ${req.query.next}`);\n'
                 '  return db.execute(query);'),
            case('stored-bound-import-alias',
                 '  const query = statement`SELECT ${value}`;\n'
                 '  return db.execute(query);',
                 imports='import { sql as statement } from "drizzle-orm";\n'),
            case('stored-bound-provider-alias',
                 '  const statement = sql;\n'
                 '  const query = statement`SELECT ${value}`;\n'
                 '  return db.execute(query);'),
            case('stored-bound-helper-return',
                 '  const query = make(value);\n'
                 '  return db.execute(query);',
                 helpers='function make(value) { return sql`SELECT ${value}`; }\n'),
            case('stored-bound-helper-execute',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  return execute(query);',
                 helpers='function execute(query) { return db.execute(query); }\n'),
            case('stored-bound-closure',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  function execute() { return db.execute(query); }\n'
                 '  return execute();'),
            case('stored-bound-snapshot',
                 '  let parameter = value;\n'
                 '  const query = sql`SELECT ${parameter}`;\n'
                 '  parameter = sql.raw(req.query.sql);\n'
                 '  return db.execute(query);'),
            case('stored-bound-branch',
                 '  let query = sql`SELECT ${value}`;\n'
                 '  if (req.query.other) { query = sql`SELECT ${req.body.other}`; }\n'
                 '  return db.execute(query);'),
            case('stored-bound-raw-append',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  query.append(sql.raw(req.query.sql));\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-bound-alias-mutation',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  const alias = query;\n'
                 '  alias.append(sql.raw(req.query.sql));\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-bound-nested-mutation',
                 '  const where = sql`WHERE id = ${value}`;\n'
                 '  const query = sql`SELECT * FROM records ${where}`;\n'
                 '  where.append(sql.raw(req.query.sql));\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-bound-helper-raw-return',
                 '  const query = make(sql.raw(value));\n'
                 '  return db.execute(query); // expect:sql',
                 helpers='function make(value) { return sql`SELECT ${value}`; }\n'),
            case('stored-bound-helper-raw-mutation',
                 '  const query = make(value);\n'
                 '  query.append(sql.raw(req.query.sql));\n'
                 '  return db.execute(query); // expect:sql',
                 helpers='function make(value) { return sql`SELECT ${value}`; }\n'),
            case('stored-bound-captured-mutation',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  function extend() { query.append(sql.raw(req.query.sql)); }\n'
                 '  extend();\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-bound-branch-raw',
                 '  let query = sql`SELECT ${value}`;\n'
                 '  if (req.query.raw) { query = sql.raw(req.query.sql); }\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-bound-separate-invocations',
                 '  const safe = make(value);\n'
                 '  const unsafe = make(sql.raw(req.query.sql));\n'
                 '  db.execute(safe);\n'
                 '  return db.execute(unsafe); // expect:sql',
                 helpers='function make(value) { return sql`SELECT ${value}`; }\n'),
            case('stored-bound-used-before-mutation',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  db.execute(query);\n'
                 '  query.append(sql.raw(req.query.sql));\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-binding-does-not-sanitize-input',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql'),
            case('stored-unknown-builder',
                 '  const query = sql`SELECT ${makeClause(value)}`;\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-rebound-provider',
                 '  sql = replacement;\n'
                 '  const query = sql`SELECT ${value}`;\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-rebound-provider-alias',
                 '  let statement = sql;\n'
                 '  statement = replacement;\n'
                 '  const query = statement`SELECT ${value}`;\n'
                 '  return db.execute(query); // expect:sql'),
            case('stored-foreign-provider',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  return db.execute(query); // expect:sql',
                 imports='import { sql } from "custom-sql";\n'),
            case('stored-object-wrapper',
                 '  const wrapper = { getSQL() { return sql.raw(value); } };\n'
                 '  const query = sql`SELECT ${wrapper}`;\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
            case('stored-unknown-mutation',
                 '  const query = sql`SELECT ${value}`;\n'
                 '  unknownMutation(query);\n'
                 '  db.execute(query);\n'
                 '  return db.execute("SELECT " + value); // expect:sql', partial=True),
        ]
        cases.append(('stored-cross-file-helper', {
            'helper.ts': ('import { sql } from "drizzle-orm";\n'
                          'export function make(value) { return sql`SELECT ${value}`; }\n'),
            'main.ts': ('import { sql } from "drizzle-orm";\n'
                        'import { make } from "./helper.js";\n'
                        'export function run(req) {\n'
                        '  const safe = make(req.body.value);\n'
                        '  const unsafe = make(sql.raw(req.query.sql));\n'
                        '  db.execute(safe);\n'
                        '  return db.execute(unsafe); // expect:sql\n}\n'),
        }, False))
        return cases


class DrizzleStoredParameterPublicTests(unittest.TestCase):
    """Exact real-runner findings, totals and exits for retained SQL parameters.

    Candidate assertions always run. An opt-in frozen runner adds a same-run
    comparison without changing the fixed safe/unsafe source programs.
    """

    check_public_reports = DrizzleMutableSqlPublicTests.check_public_reports

    def run_stored_parameter_reports(self, labels):
        groups = {
            'bound': ('stored-bound', 'stored-bound-alias', 'stored-bound-nested',
                      'stored-bound-helper-return', 'stored-bound-append'),
            'unsafe': ('stored-bound-raw-append', 'stored-bound-nested-mutation',
                       'stored-bound-helper-raw-return', 'stored-unknown-builder',
                       'stored-foreign-provider'),
            'wrapper': ('stored-object-wrapper',),
            'escape': ('stored-unknown-mutation',),
        }
        security_sites = {
            'bound': [],
            'unsafe': [('stored-bound-raw-append/main.ts', 5, 1),
                       ('stored-bound-raw-append/main.ts', 6, 1),
                       ('stored-bound-nested-mutation/main.ts', 6, 1),
                       ('stored-bound-nested-mutation/main.ts', 7, 1),
                       ('stored-unknown-builder/main.ts', 5, 1),
                       ('stored-foreign-provider/main.ts', 5, 1)],
            'wrapper': [('stored-object-wrapper/main.ts', 6, 1),
                        ('stored-object-wrapper/main.ts', 7, 1)],
            'escape': [('stored-unknown-mutation/main.ts', 6, 1),
                       ('stored-unknown-mutation/main.ts', 7, 1)],
        }

        def expectations(label, group, sites):
            taint, security = sites, security_sites[group]
            partial = group == 'escape' or (group == 'wrapper' and label == 'candidate')
            if label == 'incumbent':
                if group == 'bound':
                    taint = [(name + '/main.ts', 5 if name == 'stored-bound' else 6, 10)
                             for name in groups['bound']]
                    security = [('stored-bound/main.ts', 5, 1),
                                ('stored-bound-nested/main.ts', 6, 1)]
                elif group == 'escape':
                    taint = [*sites, ('stored-unknown-mutation/main.ts', 6, 3)]
            return sorted(taint), sorted(security), partial

        self.check_public_reports(
            'UBS_DRIZZLE_STORED_BASELINE', '05b45b8', 'drizzle-stored-parameters',
            DrizzleStoredParameterTests.programs(), groups, expectations, labels)

    def test_stored_parameters_json_sarif(self):
        self.run_stored_parameter_reports(('candidate',))

    def test_incumbent_and_candidate_stored_parameters(self):
        self.run_stored_parameter_reports(('incumbent', 'candidate'))


class DrizzleSqlCompositionDetectorTests(unittest.TestCase):
    """Companion SQL-rule proof must cover the exact composition it suppresses.

    These controls are declared before the semantic bridge is implemented.
    Safe chunks cannot erase other executions, later mutations, or unknown
    provider behavior. Incumbent negative finding locations remain exact.
    """

    @staticmethod
    def legacy_window_programs():
        prefix = 'import { sql } from "drizzle-orm";\nexport function run(req) {\n'
        cases = [
            ('multiline-nested-legacy-execution', prefix
             + '  return db.execute(sql.join([\n'
               '    sql`SELECT `,\n'
               '    db.execute(req.headers.query)\n'
               '  ]));\n}\n', [3]),
            ('multiline-ignored-legacy-execution', prefix
             + '  return db.execute(sql.join([sql`SELECT `], undefined,\n'
               '    db.execute(req.headers.query)\n'
               '  ));\n}\n', [3]),
            ('adjacent-legacy-execution-without-semicolon', prefix
             + '  db.execute(sql.join([sql`SELECT `]))\n'
               '  db.execute(req.headers.query);\n}\n', [3]),
            ('ignored-grouped-legacy-execution', prefix
             + '  return db.execute(sql.join([sql`SELECT `], undefined,\n'
               '    (db.execute)(req.headers.query)\n'
               '  ));\n}\n', [3]),
            ('ignored-unknown-callback-effect', prefix
             + '  return db.execute(sql.join([sql`SELECT `], undefined,\n'
               '    unknownCallback(req.headers.query)\n'
               '  ));\n}\n', [3]),
        ]
        for name, expression in (
            ('grouped-legacy-execution', '(db.execute)(value)'),
            ('computed-legacy-execution', 'db["execute"](value)'),
            ('optional-legacy-execution', 'db.execute?.(value)'),
        ):
            cases.append((name, 'import { sql } from "drizzle-orm";\n'
                          'const value = req.headers.query;\n'
                          'db.execute(sql.join([\n'
                          '  sql`SELECT `,\n'
                          f'  {expression}\n'
                          ']));\n', [3]))
        return cases

    @staticmethod
    def programs():
        declared = {name: files['main.ts'] for name, files, _partial
                    in DrizzleSqlCompositionTests.programs() if 'main.ts' in files}
        expected = {
            'join-existing-raw': [4, 5],
            'join-raw-separator-used': [4, 5],
            'join-raw-separator-unused-empty': [],
            'join-raw-separator-unused-singleton': [],
            'join-scalar-separator-is-bound': [],
            'join-scalar-chunk-is-bound': [],
            'join-ignores-third-argument': [],
            'from-list-ignores-second-argument': [],
            'source-identifier-remains-conservative': [5],
            'assigned-source-tag-retains-parameters': [],
            'join-unknown-list-boundary': [6],
            'join-overwritten-provider-method': [6],
        }
        cases = [(name, declared[name], lines) for name, lines in expected.items()]
        prefix = ('import { sql } from "drizzle-orm";\n'
                  'export function run(req) {\n'
                  '  const value = req.body.value;\n')
        scalar_body = ('  const query = sql.join([sql`SELECT `, value]);\n'
                       '  return db.execute(query);\n}\n')
        cases.extend([
            ('foreign-provider', prefix.replace('"drizzle-orm"', '"custom-sql"') + scalar_body, [5]),
            ('shadowed-provider', prefix.replace('run(req)', 'run(req, sql)') + scalar_body, [5]),
            ('overwritten-provider', prefix + '  sql.join = replacement;\n' + scalar_body, [6]),
            ('later-raw-append', prefix
             + '  const query = sql.join([sql`SELECT `, value]);\n'
               '  query.append(sql.raw(value));\n'
               '  return db.execute(query);\n}\n', [5, 6]),
            ('ignored-argument-independent-execution', prefix
             + '  const query = sql.join([sql`SELECT 1`], undefined, db.execute("SELECT " + value));\n'
               '  return db.execute(query);\n}\n', [4]),
            ('separate-independent-execution', prefix
             + '  const query = sql.join([sql`SELECT `, value]);\n'
               '  db.execute(query);\n'
               '  return db.execute("SELECT " + value);\n}\n', [6]),
            ('same-line-independent-execution', prefix
             + '  const query = sql.join([sql`SELECT `, value]);\n'
               '  db.execute(query); db.execute("SELECT " + value);\n}\n', [5]),
        ])
        # The lexical detector recognizes sources outside the native taint
        # model. Missing native traces cannot prove that retained raw SQL is
        # bound, while genuine scalar binding remains valid for these values.
        for name, expression in (
            ('legacy-header-source', 'req.headers.order'),
            ('legacy-cookie-source', 'req.cookies.order'),
            ('legacy-header-call-source', 'req.get("x-order")'),
        ):
            cases.append((name, declared['join-existing-raw'].replace('req.body.value', expression), [4, 5]))
        cases.append(('legacy-header-bound-control',
                      declared['join-scalar-chunk-is-bound'].replace('req.body.value', 'req.headers.order'), []))
        for name, chunks, expected in (
            ('top-level-legacy-raw-source', 'sql.raw(value)', [3, 4]),
            ('top-level-legacy-bound-control', 'value', []),
        ):
            cases.append((name, 'import { sql } from "drizzle-orm";\n'
                          'const value = req.headers.order;\n'
                          f'const query = sql.join([sql`SELECT `, {chunks}]);\n'
                          'db.execute(query);\n', expected))
        cases.extend(DrizzleSqlCompositionDetectorTests.legacy_window_programs())
        return cases

    def test_exact_binding_proof_and_independent_findings(self):
        from ubs_core.analyzers import sec_sql_injection, taint_js

        artifacts = REPO_ROOT / 'test-suite/artifacts/drizzle-sql-composition'
        artifacts.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix='detector-', dir=artifacts))
        for name, source, expected in self.programs():
            with self.subTest(case=name):
                path = root / (name + '.ts')
                path.write_text(source, encoding='utf-8')
                findings = list(sec_sql_injection.scan_file_findings(path))
                actual = [line for line, _sample, _reason in findings]
                path.with_suffix('.receipt.json').write_text(json.dumps({
                    'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
                    'helper_sha256': hashlib.sha256(Path(sec_sql_injection.__file__).read_bytes()).hexdigest(),
                    'taint_helper_sha256': hashlib.sha256(Path(taint_js.__file__).read_bytes()).hexdigest(),
                    'expected': expected, 'actual': actual, 'findings': findings,
                }, indent=2) + '\n', encoding='utf-8')
                self.assertEqual(actual, expected, (name, source, findings))

    def test_changed_source_snapshot_cannot_supply_a_binding_proof(self):
        from unittest.mock import patch
        from ubs_core.analyzers import sec_sql_injection, taint_js

        source = next(source for name, source, _expected in self.programs()
                      if name == 'join-existing-raw')
        # Preserve all offsets so source equality, rather than accidental
        # span displacement, is what rejects this stale safety evidence.
        changed = source.replace('sql.raw(value)', 'value         ')
        self.assertEqual(len(source), len(changed))
        artifacts = REPO_ROOT / 'test-suite/artifacts/drizzle-sql-composition'
        artifacts.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix='source-snapshot-', dir=artifacts))
        path = root / 'main.ts'
        path.write_text(source, encoding='utf-8')
        (root / 'original.ts').write_text(source, encoding='utf-8')
        original = taint_js.drizzle_sql_call_proofs

        def change_before_proof(*args, **kwargs):
            path.write_text(changed, encoding='utf-8')
            return original(*args, **kwargs)

        with patch.object(taint_js, 'drizzle_sql_call_proofs', change_before_proof):
            findings = list(sec_sql_injection.scan_file_findings(path))
        (root / 'receipt.json').write_text(json.dumps({
            'original_sha256': hashlib.sha256(source.encode()).hexdigest(),
            'changed_sha256': hashlib.sha256(changed.encode()).hexdigest(),
            'helper_sha256': hashlib.sha256(Path(sec_sql_injection.__file__).read_bytes()).hexdigest(),
            'taint_helper_sha256': hashlib.sha256(Path(taint_js.__file__).read_bytes()).hexdigest(),
            'expected': [4, 5], 'actual': [line for line, _sample, _reason in findings],
            'findings': findings,
        }, indent=2) + '\n', encoding='utf-8')
        self.assertEqual([line for line, _sample, _reason in findings], [4, 5], findings)


class DrizzleSqlCompositionPublicTests(unittest.TestCase):
    """Real CLI qualification against the frozen 7fc27c30 incumbent.

    The incumbent is already honest about unsupported composition, but misses
    live-reference mutations and conservatively reports unused/raw or scalar
    chunks. The candidate must settle supported reports and preserve partial
    status plus independent findings at unsupported boundaries.
    """

    check_public_reports = DrizzleMutableSqlPublicTests.check_public_reports

    def run_composition_reports(self, labels=('incumbent', 'candidate')):
        groups = {
            'unsafe': ('join-existing-raw', 'from-list-borrows-list-before-push',
                       'join-retains-nested-sql', 'join-retains-nested-array',
                       'join-separator-remains-live', 'join-helper-retains-child',
                       'from-list-captured-array', 'from-list-shared-array-append',
                       'join-separate-factory-allocations', 'cross-file-from-list-array'),
            'safe': ('join-copies-list-before-push', 'join-copies-list-before-replacement',
                     'from-list-observes-list-cleanup', 'from-list-observes-truncation',
                     'join-raw-separator-unused-empty', 'join-raw-separator-unused-singleton',
                     'join-scalar-chunk-is-bound', 'join-scalar-separator-is-bound',
                     'from-list-later-scalar-is-bound', 'literal-identifier-composition'),
            'partial': ('join-unknown-list-boundary', 'from-list-unknown-list-boundary',
                        'join-overwritten-array-entries', 'from-list-cyclic-chunks',
                        'source-identifier-remains-conservative', 'join-array-accessor',
                        'from-list-empty-array-unknown-escape', 'from-list-own-push-protocol',
                        'from-list-prototype-push-protocol', 'join-result-prototype-push-protocol'),
            'legacy': tuple(name for name, _source, _expected
                            in DrizzleSqlCompositionDetectorTests.legacy_window_programs()),
        }
        incumbent_false_positives = {
            'from-list-observes-list-cleanup': 7,
            'from-list-observes-truncation': 7,
            'join-raw-separator-unused-empty': 5,
            'join-raw-separator-unused-singleton': 5,
            'join-scalar-chunk-is-bound': 5,
            'join-scalar-separator-is-bound': 5,
        }

        def expectations(label, group, sites):
            taint = sites
            if label == 'incumbent':
                if group == 'unsafe':
                    taint = [site for site in sites if site[0] == 'join-existing-raw/main.ts']
                elif group == 'safe':
                    taint = sorted((name + '/main.ts', line, 10)
                                   for name, line in incumbent_false_positives.items())
            if group == 'unsafe':
                security = [('join-existing-raw/main.ts', 4, 1),
                            ('join-existing-raw/main.ts', 5, 1)]
            elif group == 'legacy':
                security = sorted((name + '/main.ts', 3, 1) for name in groups['legacy'])
            elif group == 'partial':
                security = sites
            elif label == 'incumbent':
                security = [('join-raw-separator-unused-singleton/main.ts', 4, 1),
                            ('join-raw-separator-unused-singleton/main.ts', 5, 1),
                            ('join-scalar-chunk-is-bound/main.ts', 5, 1),
                            ('join-scalar-separator-is-bound/main.ts', 5, 1)]
            else:
                security = []
            return taint, security, label == 'incumbent' or group == 'partial'

        programs = DrizzleSqlCompositionTests.programs() + [
            (name, {'main.ts': source}, False) for name, source, _expected
            in DrizzleSqlCompositionDetectorTests.legacy_window_programs()
        ]
        self.check_public_reports(
            'UBS_DRIZZLE_COMPOSITION_BASELINE', '7fc27c30', 'drizzle-sql-composition',
            programs, groups, expectations, labels)

    def test_incumbent_and_candidate_composition_reports(self):
        self.run_composition_reports()


class PlaywrightMetadataAndEqualityPrecisionTests(unittest.TestCase):
    """Real source scans: public metadata is distinct from secrets and writes.

    UBS_JS_INCUMBENT_HELPERS enables the release comparison against an actual
    installed incumbent in the same invocation. Candidate assertions always run.
    All inputs and receipts are retained under the permitted artifact directory.
    """

    HEADER = '''import { test } from "@playwright/test";
async function unrelatedLogin(credentials) {
  const response = await auth.signInWithPassword(credentials);
  const result = await auth.signInWithPassword(credentials);
  return [response, result];
}
'''

    def setUp(self):
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / "response-metadata-precision"
        artifacts.mkdir(parents=True, exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix="probe-", dir=artifacts))

    def response_program(self, expression, *, before="", after="", name="response", header=None):
        return ((self.HEADER if header is None else header)
                + 'test("reader", async ({ page }) => {\n' + before
                + '  const completed = page.waitForResponse(\n'
                + '    (' + name + ') =>\n      ' + expression + '\n  );\n'
                + after + '});\n')

    def compare(self, cases, analyzer):
        from ubs_core.analyzers import ctcompare_js, sec_prototype_pollution

        observations = []
        incumbent = os.environ.get("UBS_JS_INCUMBENT_HELPERS")
        for label, source, expected, classification in cases:
            path = self.directory / (label + ".ts")
            with path.open("x", encoding="utf-8") as output:
                output.write(source)
            if analyzer == "secret":
                findings = ctcompare_js.scan_file(path, self.directory)
                lines = [row[1] for row in findings]
            else:
                lines = list(sec_prototype_pollution.scan_file_findings(path))
            self.assertEqual(len(lines), expected, (label, lines, source))
            row = {"case": label, "classification": classification,
                   "expected": expected, "candidate_lines": lines,
                   "source_sha256": hashlib.sha256(source.encode()).hexdigest()}
            if incumbent:
                program = (
                    "from pathlib import Path;import json;"
                    "from ubs_core.analyzers import ctcompare_js,sec_prototype_pollution;"
                    "p=Path(" + repr(str(path)) + ");"
                    + ("print(json.dumps([r[1] for r in ctcompare_js.scan_file(p,p.parent)]))"
                       if analyzer == "secret" else
                       "print(json.dumps(list(sec_prototype_pollution.scan_file_findings(p))))")
                )
                result = subprocess.run(
                    [sys.executable, "-c", program], cwd=self.directory,
                    env=dict(os.environ, PYTHONPATH=incumbent),
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                previous = json.loads(result.stdout)
                row["incumbent_lines"] = previous
                if classification in {"unsafe", "conservative"}:
                    # Preserve the exact locations, not merely a total which
                    # could hide one lost secret/write behind another finding.
                    self.assertEqual(lines, previous, (label, row))
                if classification == "mixed":
                    unsafe_lines = [index for index, line in enumerate(source.splitlines(), 1)
                                    if "=== expectedAuthToken" in line]
                    self.assertEqual(lines, unsafe_lines, (label, row))
                    self.assertTrue(set(unsafe_lines).issubset(previous), (label, row))
                if classification == "sink-location":
                    # The legacy lookahead duplicated the sink at its function
                    # header. Retain the real operation, remove only that FP.
                    self.assertEqual(lines, [5], (label, row))
                    self.assertEqual(previous, [1, 5], (label, row))
            observations.append(row)
        helper = (HELPERS_DIR / "ubs_core" / "analyzers" /
                  ("ctcompare_js.py" if analyzer == "secret" else "sec_prototype_pollution.py"))
        receipt = {"analyzer": analyzer, "cases": observations,
                   "candidate_helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest()}
        if incumbent:
            previous_helper = Path(incumbent) / "ubs_core" / "analyzers" / helper.name
            receipt["incumbent_helper_sha256"] = hashlib.sha256(previous_helper.read_bytes()).hexdigest()
        (self.directory / "receipt.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        print(json.dumps({"analyzer": analyzer, "cases": len(cases),
                          "paired": bool(incumbent), "receipt": str(self.directory / "receipt.json")}),
              flush=True)

    def test_public_http_metadata_retains_secret_and_unknown_receiver_checks(self):
        public = self.response_program
        cases = [
            ("method", public('response.request().method() === "POST"'), 0, "public"),
            ("route", public('new URL(response.url()).pathname === targetRoute'), 0, "public"),
            ("reverse-method", public('"POST" === response.request().method()'), 0, "public"),
            ("wrapped-method", public('(response.request().method()) === "PUT"'), 0, "public"),
            ("other-binding", public('result.request().method() === "POST"', name="result"), 0, "public"),
            ("method-and-route", public('response.request().method() === "POST" &&\n'
                                       '      new URL(response.url()).pathname === targetRoute'), 0, "public"),
            ("secret-content", public('response.request().headers().authorization === expectedAuthToken'), 1, "unsafe"),
            ("secret-right-operand", public('response.request().method() === expectedAuthToken'), 1, "unsafe"),
            ("secret-in-same-boolean", public('response.request().method() === "POST" &&\n'
                                             '      actualAuthToken === expectedAuthToken'), 1, "mixed"),
            ("outer-secret-alias", public('response.request().method() === "POST"',
                                          before='  const response = actualAuthToken;\n',
                                          after='  return response === expectedAuthToken;\n'), 1, "mixed"),
            ("page-rebound", public('response.request().method() === "POST"',
                                    before='  page = customPage;\n'), 1, "conservative"),
            ("response-rebound", public('{ response = actualAuthToken;\n'
                                        '      return response.request().method() === expected; }'), 1, "conservative"),
            ("url-shadowed", public('new URL(response.url()).pathname === targetRoute',
                                    before='  const URL = customConstructor;\n'), 1, "conservative"),
            ("url-imported", public('new URL(response.url()).pathname === targetRoute',
                                    header=self.HEADER + 'import { URL } from "custom-url";\n'), 1, "conservative"),
            ("unknown-provider", public('response.request().method() === "POST"',
                                        header='import { test } from "custom-tests";\n' + self.HEADER.split('\n', 1)[1]), 1, "conservative"),
            ("untrusted-nested-page", self.HEADER + '''test("reader", async ({ page }) => {
  function check(page) {
    return page.waitForResponse(
      (response) =>
        response.request().method() === "POST"
    );
  }
});
''', 1, "conservative"),
            ("shadowed-nested-response", public('''{
      const check = (response) =>
        response.request().method() === "POST";
      return check(customResponse);
    }'''), 1, "conservative"),
            ("same-line-outer-secret", self.HEADER + '''test("reader", async ({ page }) => {
  const response = actualAuthToken;
  page.waitForResponse((response) => response.request().method() === "POST"); return response === expectedAuthToken;
});
''', 1, "mixed"),
            ("inline-public-callback", self.HEADER + '''test("reader", async ({ page }) => {
  page.waitForResponse((response) => response.request().method() === "POST");
});
''', 0, "public"),
            ("actual-secret-equality", self.HEADER + '''function verify(actualAuthToken, expectedAuthToken) {
  return actualAuthToken === expectedAuthToken;
}
''', 1, "unsafe"),
            ("timing-safe-secret-check", self.HEADER + '''function verify(actualAuthToken, expectedAuthToken) {
  return crypto.timingSafeEqual(Buffer.from(actualAuthToken), Buffer.from(expectedAuthToken));
}
''', 0, "public"),
        ]
        self.compare(cases, "secret")

    def test_response_event_url_metadata_retains_secret_checks(self):
        def event(expression, *, event_name="response", before="", after=""):
            return (self.HEADER
                    + 'test("reader", async ({ page }) => {\n'
                    + '  const photoURL = "https://cdn.example.org/profile.jpg";\n'
                    + before
                    + '  page.on(' + json.dumps(event_name) + ',\n'
                    + '    (response) =>\n      ' + expression + '\n  );\n'
                    + after + '});\n')

        url = 'response.url() === photoURL'
        cases = [
            ("event-url", event(url), 0, "public"),
            ("event-reverse-url", event('photoURL === response.url()'), 0, "public"),
            ("event-wrapped-url", event('(response.url()) === photoURL'), 0, "public"),
            ("event-once-url", event(url).replace('page.on(', 'page.once('), 0, "public"),
            ("event-method", event('response.request().method() === "POST"'), 0, "public"),
            ("event-path", event('new URL(response.url()).pathname === targetRoute'), 0, "public"),
            ("wait-full-url", self.response_program(url), 0, "public"),
            ("event-secret-url-rhs", event('response.url() === expectedAuthToken'), 1, "unsafe"),
            ("event-secret-header", event('response.request().headers().authorization === expectedAuthToken'), 1, "unsafe"),
            ("event-secret-body", event('response.text().then((actualAuthToken) => actualAuthToken === expectedAuthToken)'), 1, "unsafe"),
            ("event-secret-boolean", event(url + ' && actualAuthToken === expectedAuthToken'), 1, "mixed"),
            ("event-outer-secret", event(url, before='  const response = actualAuthToken;\n',
                                         after='  return response === expectedAuthToken;\n'), 1, "mixed"),
            ("event-page-rebound", event(url, before='  page = customPage;\n'), 1, "conservative"),
            ("event-response-rebound", event('{ response = actualAuthToken; return response.url() === photoURL; }'), 1, "conservative"),
            ("event-unknown-provider", event(url).replace('"@playwright/test"', '"custom-tests"'), 1, "conservative"),
            ("event-unknown-receiver", event(url).replace('page.on(', 'customPage.on('), 1, "conservative"),
            ("event-unknown-name", event(url).replace('"response",', 'eventName,'), 1, "conservative"),
            ("event-other-event", event(url, event_name="request"), 1, "conservative"),
            ("event-object-parameter", event(url).replace('(response) =>', '({ response }) =>'), 1, "conservative"),
            ("event-array-parameter", event(url).replace('(response) =>', '([response]) =>'), 1, "conservative"),
            ("event-nested-shadow", event('''{
      const check = (response) => response.url() === photoURL;
      return check(customResponse);
    }'''), 1, "conservative"),
        ]
        self.compare(cases, "secret")

    def test_computed_reads_retain_real_property_writes_and_merges(self):
        header = '''function inspect(request, expected) {
  const rows = request.body.rows;
  const key = request.body.key;
  const target = {};
'''
        cases = []
        for label, statement, expected, classification in [
            ("strict-read", 'return rows.find(entry => entry[0] === expected);', 0, "public"),
            ("loose-read", 'return rows.find(entry => entry[0] == expected);', 0, "public"),
            ("not-equal-read", 'return rows.find(entry => entry[0] !== expected);', 0, "public"),
            ("direct-write", 'target[key] = request.body.value;', 1, "sink-location"),
            ("trivia-write", 'target /* receiver */ [key] /* assignment */ = request.body.value;', 1, "sink-location"),
            ("callable-write", 'target[key] = () => request.body.value;', 1, "sink-location"),
            ("merge", 'return Object.assign(target, request.body);', 1, "sink-location"),
            ("read-and-write", 'return rows.find(entry => entry[0] === expected && (target[key] = request.body.value));', 1, "sink-location"),
        ]:
            cases.append((label, header + '  ' + statement + '\n}\n', expected, classification))
        self.compare(cases, "prototype")


class PrototypePollutionBindingTests(unittest.TestCase):
    """Independent safe/unsafe source oracles for receiver and key identity."""

    VALIDATOR = ("function checkedKey(key) {\n"
                 "  if (typeof key !== 'string' || key === '__proto__' || key === 'constructor' || key === 'prototype') throw new Error('unsafe key');\n"
                 "  return key;\n}\n")

    def setUp(self):
        from ubs_core.analyzers import sec_prototype_pollution

        self.analyzer = sec_prototype_pollution
        artifacts = REPO_ROOT / "test-suite" / "artifacts" / "prototype-binding-precision"
        artifacts.mkdir(parents=True, exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix="probe-", dir=artifacts))

    def scan(self, label, source, expected):
        from ubs_core.registry import RunContext

        path = self.directory / (label + '.ts')
        path.write_text(source, encoding='utf-8')
        actual = list(self.analyzer.scan_file_findings(path))
        (self.directory / (label + '.json')).write_text(json.dumps({
            'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
            'expected_lines': expected, 'actual_lines': actual,
        }, indent=2), encoding='utf-8')
        self.assertEqual(actual, expected, (label, source, actual))
        records = list(self.analyzer.run(RunContext(lang='javascript', files=[path])))
        self.assertEqual([(row['rule'], row['severity'], row['line']) for row in records],
                         [(self.analyzer.RULE, 'critical', line) for line in expected])
        return path

    def test_helper_spelling_and_unrelated_validation_never_clear_request_flow(self):
        for name in ('safeMerge', 'secureMerge', 'stripPrototypeKeys', 'sanitizePrototypeKeys', 'identity'):
            with self.subTest(name=name):
                self.scan(name, f'function {name}(value) {{ return value; }}\n'
                          f'const payload = {name}(req.body);\nObject.assign(target, payload);\n', [3])
        self.scan('unrelated-guard', 'const safe = Object.create(null);\n'
                  'validatePrototypeKeys(unrelated);\ntarget[req.body.key] = req.body.value;\n', [3])
        self.scan('string-names', 'const payload = req.body;\n'
                  'const label = "safeMerge Object.create(null) validatePrototypeKeys";\n'
                  'Object.assign(target, payload);\n', [3])
        self.scan('long-flow', 'const payload = req.body;\n' + '\n' * 14
                  + 'Object.assign(target, payload);\n', [16])

    def test_null_prototype_safety_follows_receiver_identity_and_mutation(self):
        cases = [
            ('null-write', 'const target = Object.create(null);\ntarget[req.body.key] = req.body.value;\n', []),
            ('null-alias', 'const target = Object.create(null);\nconst alias = target;\nalias[req.body.key] = req.body.value;\n', []),
            ('null-assertion', 'const target = Object.create(null);\ntarget! /* receiver */ [req.body.key] = req.body.value;\n', []),
            ('null-merge', 'const target = Object.create(null);\nObject.assign(target, req.body);\n', []),
            ('copy-null-bag', 'const target = Object.create(null);\nObject.assign(target, req.body);\nObject.assign({}, target);\n', [3]),
            ('copy-written-null', 'const target = Object.create(null);\ntarget[req.body.key] = req.body.value;\nObject.assign({}, target);\n', [3]),
            ('branch-receiver', 'let target = Object.create(null);\nif (flag) { target = {}; }\ntarget[req.body.key] = 1;\n', [3]),
            ('aliased-prototype-mutation', 'const target = Object.create(null);\nconst alias = target;\nObject.setPrototypeOf(alias, {});\ntarget[req.body.key] = req.body.value;\n', [4]),
            ('rhs-mutation', 'const target = Object.create(null);\ntarget[req.body.key] = mutate(target);\n', [2]),
            ('deep-merge', 'const target = Object.create(null);\nlodash.merge(target, req.body);\n', [2]),
            ('nested-null', 'const target = Object.create(null);\ntarget[req.body.parent][req.body.key] = 1;\n', [2]),
            ('shadowed-object', 'function write(Object, req) {\nconst target = Object.create(null);\ntarget[req.body.key] = 1;\n}\n', [3]),
            ('block-shadow', 'const target = Object.create(null);\n{\nconst target = {};\ntarget[req.body.key] = 1;\n}\n', [4]),
        ]
        for label, source, expected in cases:
            with self.subTest(case=label):
                self.scan(label, source, expected)

    def test_prototype_access_requires_a_write_or_non_null_literal_setter(self):
        cases = [
            ('prototype-read', 'const value = target.__proto__;\n', []),
            ('computed-prototype-read', 'const value = target["__proto__"];\n', []),
            ('constructor-read', 'const value = target.constructor.prototype;\n', []),
            ('lexical-decoys', '// target.__proto__ = payload;\n'
             'const example = "target.__proto__ = payload";\n'
             'const pattern = /constructor.prototype/;\n', []),
            ('null-literal-trivia', 'const imports = {__proto__: /* dictionary */ (null)};\n', []),
            ('quoted-null-literal', 'const imports = {"__proto__": (null), item: 1};\n', []),
            ('non-null-literal', 'const imports = {__proto__: null || payload};\n', [1]),
            ('nested-non-null-literal', 'take({nested: {"__proto__": payload}});\n', [1]),
            ('computed-data-property', 'const data = {["__proto__"]: payload};\n', []),
            ('unknown-dot-write', 'target.__proto__ = payload;\n', [1]),
            ('unknown-computed-write', 'target /* receiver */ ["__proto__"] = payload;\n', [1]),
            ('constructor-prototype-write', 'target.constructor.prototype.admin = true;\n', [1]),
            ('computed-constructor-write', 'target["constructor"]["prototype"][key] = value;\n', [1]),
            ('prototype-compound-write', 'target.__proto__.count += 1;\n', [1]),
            ('prototype-update', 'target.__proto__.count++;\n', [1]),
            ('prototype-prefix-update', '++target.constructor.prototype.count;\n', [1]),
            ('prototype-delete', 'delete target.__proto__.admin;\n', [1]),
            ('prototype-object-destructure', '({item: target.__proto__} = payload);\n', [1]),
            ('prototype-array-destructure', '[target.__proto__] = payload;\n', [1]),
            ('prototype-merge-receiver', 'Object.assign(target.__proto__, payload);\n', [1]),
            ('prototype-setter-api', 'Object.defineProperty(target.__proto__, "polluted", {value: true});\n', [1]),
            ('prototype-equality', 'const equal = target.__proto__ === other;\n', []),
            ('unrelated-update-read', 'count++;\nconst value = target.__proto__;\n', []),
            ('delete-method-read', 'collection.delete();\nconst value = target.__proto__;\n', []),
            ('prototype-template-code', 'const message = `result ${target.__proto__ = payload}`;\n', [1]),
            ('prototype-template-text', 'const message = `target.__proto__ = payload`;\n', []),
            ('prototype-marker', 'target.__proto__ = payload; // ubs:ignore[js.security.prototype-pollution]\n', []),
        ]
        for label, source, expected in cases:
            with self.subTest(case=label):
                self.scan(label, source, expected)

    def test_null_literal_receiver_proof_preserves_mutations_and_copy_hazards(self):
        cases = [
            ('literal-null-write', 'const target = {__proto__: null};\n'
             'target[req.body.key] = req.body.value;\n', []),
            ('literal-null-trailing-comma', 'const target = {__proto__: null,};\n'
             'target[req.body.key] = req.body.value;\n', []),
            ('literal-null-alias', 'const target = {"__proto__": /* dictionary */ (null)};\n'
             'const alias = target;\nObject.assign(alias, req.body);\n', []),
            ('literal-null-own-proto', 'const target = {__proto__: null};\n'
             'target["__proto__"] = req.body;\n', []),
            ('literal-null-copy', 'const target = {__proto__: null};\n'
             'target[req.body.key] = req.body.value;\nObject.assign({}, target);\n', [3]),
            ('literal-null-mutated', 'const target = {__proto__: null};\n'
             'Object.setPrototypeOf(target, {});\ntarget[req.body.key] = 1;\n', [3]),
            ('literal-null-escaped', 'const target = {__proto__: null};\n'
             'mutate(target);\ntarget[req.body.key] = 1;\n', [3]),
            ('literal-null-deep', 'const target = {__proto__: null};\n'
             'lodash.merge(target, req.body);\n', [2]),
            ('computed-null-is-data', 'const target = {["__proto__"]: null};\n'
             'Object.assign(target, req.body);\n', [2]),
            ('null-field-is-not-setter', 'const target = {nested: {__proto__: null}};\n'
             'target[req.body.key] = 1;\n', [2]),
            ('null-literal-accessor', 'const target = {__proto__: null, set color(value) { consume(value); }};\n'
             'Object.assign(target, req.body);\n', [2]),
            ('null-literal-spread', 'const target = {__proto__: null, ...unresolved};\n'
             'Object.assign(target, req.body);\n', [2]),
        ]
        for label, source, expected in cases:
            with self.subTest(case=label):
                self.scan(label, source, expected)

    def test_prototype_aliases_keep_writes_without_reporting_bare_reads(self):
        cases = [
            ('alias-read', 'const proto = target.__proto__;\nconst alias = proto;\n', []),
            ('alias-write', 'const proto = target.__proto__;\nproto[key] = value;\n', [2]),
            ('alias-member-write', 'const proto = target.constructor.prototype;\nproto.enabled = true;\n', [2]),
            ('alias-merge', 'const proto = target.__proto__;\nObject.assign(proto, payload);\n', [2]),
            ('alias-setter-api', 'const proto = target.__proto__;\nObject.defineProperty(proto, "enabled", {value: true});\n', [2]),
            ('alias-update', 'const proto = target.__proto__;\nproto.count++;\n', [2]),
            ('alias-delete', 'const proto = target.__proto__;\ndelete proto.enabled;\n', [2]),
            ('alias-destructure', 'const proto = target.__proto__;\n({item: proto.enabled} = payload);\n', [2]),
            ('alias-copy', 'const proto = target.__proto__;\nconst alias = proto;\nalias.enabled = true;\n', [3]),
            ('alias-rebind', 'let proto = target.__proto__;\nproto = {};\nproto.enabled = true;\n', []),
            ('alias-conditional-rebind', 'let proto = target.__proto__;\nif (flag) { proto = {}; }\nproto.enabled = true;\n', [3]),
            ('alias-block-shadow', 'const proto = target.__proto__;\n{ const proto = {}; proto.enabled = true; }\n', []),
            ('alias-block-restored', 'const proto = target.__proto__;\n{ const proto = {}; proto.enabled = true; }\nproto.enabled = true;\n', [3]),
            ('alias-boolean-read', 'const proto = target.__proto__;\nconst equal = proto === other;\n', []),
        ]
        for label, source, expected in cases:
            with self.subTest(case=label):
                self.scan(label, source, expected)

    def test_prototype_references_cannot_escape_unmodeled_effects_silently(self):
        cases = [
            ('function-escape', 'function poison(target, key, value) { target[key] = value; }\n'
             'const obj = {};\npoison(obj.__proto__, "polluted", 7);\n', [3]),
            ('alias-call-escape', 'const proto = target.__proto__;\nmutate(proto);\n', [2]),
            ('computed-call-escape', 'handlers[name](target.__proto__);\n', [1]),
            ('indirect-call-escape', '(mutate)(target.__proto__);\n', [1]),
            ('method-receiver-escape', 'target.__proto__.mutate();\n', [1]),
            ('alias-method-escape', 'const proto = target.__proto__;\nproto.mutate();\n', [2]),
            ('method-name-is-not-proof', 'const collection = {delete(value) { value.polluted = 7; }};\n'
             'collection.delete(target.__proto__);\n', [2]),
            ('nested-container-escape', 'const obj = {};\n'
             'const box = {nested: {reference: obj.__proto__}};\n'
             'box.nested.reference.polluted = 7;\n', [2]),
            ('array-container-escape', 'const box = [target.__proto__];\n', [1]),
            ('nested-array-escape', 'const box = [[target.__proto__]];\n', [1]),
            ('shorthand-container-escape', 'const proto = target.__proto__;\nconst box = {proto};\n', [2]),
            ('property-store-escape', 'box.reference = target.__proto__;\n', [1]),
            ('null-property-store-escape', 'const box = {__proto__: null};\n'
             'box.reference = target.__proto__;\n', [2]),
            ('returned-reference', 'function prototypeOf(target) { return target.__proto__; }\n', [1]),
            ('concise-returned-reference', 'const prototypeOf = target => target.__proto__;\n', [1]),
            ('thrown-reference', 'throw target.__proto__;\n', [1]),
            ('outer-store-escape', 'let saved;\nfunction capture() { saved = target.__proto__; }\n', [2]),
            ('unknown-store-escape', 'saved = target.__proto__;\n', [1]),
            ('local-store-is-tracked', 'function observe(target) {\n'
             'let saved;\nsaved = target.__proto__;\nconst same = saved;\n}\n', []),
            ('rebound-before-call', 'let proto = target.__proto__;\nproto = {};\nmutate(proto);\n', []),
            ('scalar-read-is-not-reference', 'const equal = target.__proto__ === other;\nconsume(equal);\n', []),
            ('computed-key-read', 'const proto = target.__proto__;\nconst value = target[proto];\n', []),
            ('null-dictionary-call', 'const dictionary = {__proto__: null};\nconsume(dictionary);\n', []),
            ('nested-null-dictionary', 'const box = {nested: {__proto__: null}};\n', []),
            ('escape-marker', 'const proto = target.__proto__;\n'
             'consume(proto); // ubs:ignore[js.security.prototype-pollution]\n', []),
            ('escape-source-marker', 'const proto = target.__proto__; // ubs:ignore\nconsume(proto);\n', [2]),
        ]
        for label, source, expected in cases:
            with self.subTest(case=label):
                self.scan(label, source, expected)

    def test_property_keys_rebind_without_confusing_tainted_values(self):
        cases = [
            ('fixed-value', 'const value = req.body.value;\ntarget["color"] = value;\n', []),
            ('dangerous-fixed-key', 'target["__proto__"] = req.body;\n', [1]),
            ('dangerous-key-binding', 'const key = "__proto__";\ntarget[key] = req.body;\n', [2]),
            ('escaped-dangerous-key', 'target["__pro\\u0074o__"] = req.body;\n', [1]),
            ('quoted-concatenation', 'const key = "" + req.body.key + "";\ntarget[key] = 1;\n', [2]),
            ('clean-rebind', 'let key = req.body.key;\nkey = "color";\ntarget[key] = req.body.value;\n', []),
            ('branch-rebind', 'let key = req.body.key;\nif (flag) { key = "color"; }\ntarget[key] = 1;\n', [3]),
            ('branch-taint', 'let key = "color";\nif (flag) { key = req.body.key; }\ntarget[key] = 1;\n', [3]),
            ('destructured-key', 'const {key} = req.body;\ntarget[key] = 1;\n', [2]),
            ('other-function', 'function source(req) { const key = req.body.key; }\nfunction write() { const key = "color"; target[key] = req.body.value; }\n', []),
            ('block-local', 'const key = "color";\n{ const key = req.body.key; }\ntarget[key] = req.body.value;\n', []),
            ('block-restored', 'const key = req.body.key;\n{ const key = "color"; target[key] = 1; }\ntarget[key] = 1;\n', [3]),
            ('loop-carried', 'let key = "color";\nwhile (flag) {\ntarget[key] = 1;\nkey = req.body.key;\n}\n', [3]),
            ('for-of-key', 'for (const key of req.body.keys) {\n target[key] = 1;\n}\n', [2]),
            ('for-in-key', 'for (const key in req.body) {\n target[key] = 1;\n}\n', [2]),
            ('for-entries', 'for (const [key, value] of Object.entries(req.body)) {\n target[key] = value;\n}\n', [2]),
            ('loop-scope', 'const key = "color";\nfor (const key of req.body.keys) {\n target[key] = 1;\n}\ntarget[key] = req.body.value;\n', [3]),
        ]
        for label, source, expected in cases:
            with self.subTest(case=label):
                self.scan(label, source, expected)

    def test_validator_requires_complete_dominating_guard_and_exact_binding(self):
        tail = 'const key = checkedKey(req.body.key);\ntarget[key] = 1;\n'
        self.scan('checked-key', self.VALIDATOR + tail, [])
        self.scan('validator-alias', self.VALIDATOR + 'const validate = checkedKey;\n'
                  'const key = validate(req.body.key);\ntarget[key] = 1;\n', [])
        variants = {
            'coercible-key': self.VALIDATOR.replace("typeof key !== 'string' || ", ''),
            'missing-prototype': self.VALIDATOR.replace(" || key === 'prototype'", ''),
            'wrong-binding': self.VALIDATOR.replace("key === 'prototype'", "other === 'prototype'"),
            'wrong-return': self.VALIDATOR.replace('return key;', 'return req.body.key;'),
            'nonterminating-rejection': self.VALIDATOR.replace("throw new Error('unsafe key')", 'log(key)'),
        }
        for name, validator in variants.items():
            with self.subTest(variant=name):
                self.scan(name, validator + tail, [6])
        self.scan('shadowed-validator', self.VALIDATOR + 'function write(checkedKey, req) {\n'
                  + tail + '}\n', [7])
        self.scan('rebound-validator', self.VALIDATOR
                  + 'checkedKey = value => value;\n' + tail, [7])
        self.scan('conditional-validator', self.VALIDATOR
                  + 'if (flag) { checkedKey = value => value; }\n' + tail, [7])
        self.scan('rebound-key', self.VALIDATOR + 'let key = checkedKey(req.body.key);\n'
                  'if (flag) { key = req.query.key; }\ntarget[key] = 1;\n', [7])
        self.scan('guarded-write', 'const key = req.body.key;\n'
                  + self.VALIDATOR.splitlines()[1] + '\ntarget[key] = 1;\n', [])
        self.scan('late-guard', 'const key = req.body.key;\ntarget[key] = 1;\n'
                  + self.VALIDATOR.splitlines()[1] + '\n', [2])
        self.scan('caught-guard', 'const key = req.body.key;\ntry {\n'
                  + self.VALIDATOR.splitlines()[1] + '\n} catch (error) {}\ntarget[key] = 1;\n', [5])
        self.scan('nested-rebind', self.VALIDATOR + 'let key = checkedKey(req.body.key);\n'
                  'if (flag && (key = req.query.key)) {}\ntarget[key] = 1;\n', [7])
        self.scan('parenthesized-rebind', self.VALIDATOR + 'let key = checkedKey(req.body.key);\n'
                  '(key = req.query.key);\ntarget[key] = 1;\n', [7])
        self.scan('catch-shadowed-key', self.VALIDATOR + 'const key = checkedKey(req.body.key);\n'
                  'try { throw req.body.key; } catch (key) {\ntarget[key] = 1;\n}\n', [7])

    def test_registered_helper_preserves_selection_and_suppression(self):
        unsafe = self.scan('native-unsafe', 'function safeMerge(value) { return value; }\n'
                           'const payload = safeMerge(req.body);\nObject.assign(target, payload);\n', [3])
        safe = self.scan('native-safe', 'const target = Object.create(null);\n'
                         'target[req.body.key] = req.body.value;\n', [])
        suppressed = self.scan('native-suppressed', 'const payload = req.body;\n'
                               'Object.assign(target, payload); // ubs:ignore[js.security.prototype-pollution]\n', [])
        source_marker = self.scan('native-source-marker', 'const payload = req.body; // ubs:ignore\n'
                                  'Object.assign(target, payload);\n', [2])
        self.scan('native-not-selected', 'Object.assign(target, req.body);\n', [1])
        paths = self.directory / 'selected-inputs'
        paths.write_bytes(b''.join(os.fsencode(path) + b'\0' for path in (unsafe, safe, suppressed, source_marker)))
        command = [sys.executable, '-m', 'ubs_core', 'regex', '--lang', 'javascript', '--files-from', str(paths)]
        env = dict(os.environ, PYTHONPATH=str(HELPERS_DIR), PYTHONDONTWRITEBYTECODE='1')
        started = time.monotonic()
        proc = subprocess.run(command, cwd=self.directory, env=env, text=True, capture_output=True, timeout=60)
        (self.directory / 'native.stdout').write_text(proc.stdout, encoding='utf-8')
        (self.directory / 'native.stderr').write_text(proc.stderr, encoding='utf-8')
        (self.directory / 'native-command.json').write_text(json.dumps({
            'command': command, 'elapsed_s': time.monotonic() - started,
            'returncode': proc.returncode,
            'helper_sha256': hashlib.sha256(Path(self.analyzer.__file__).read_bytes()).hexdigest(),
        }, indent=2), encoding='utf-8')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        records = [json.loads(line) for line in proc.stdout.splitlines()]
        matches = [row for row in records if row['rule'] == self.analyzer.RULE]
        self.assertEqual(sorted((Path(row['path']).name, row['line'], row['severity']) for row in matches),
                         [('native-source-marker.ts', 2, 'critical'), ('native-unsafe.ts', 3, 'critical')])

    def test_object_factory_identity_and_allocation_key_shape(self):
        for label, patch in (
            ('patched-factory', 'Object.create = () => ({});\n'),
            ('computed-factory', 'Object["create"] = () => ({});\n'),
            ('aliased-factory', 'const intrinsic = Object;\nintrinsic.create = () => ({});\n'),
            ('global-factory-alias', 'const intrinsic = globalThis.Object;\nintrinsic.create = () => ({});\n'),
            ('escaping-factory', 'mutate(Object);\n'),
        ):
            with self.subTest(case=label):
                source = patch + 'const target = Object.create(null);\nObject.assign(target, req.body);\n'
                self.scan(label, source, [4 if 'alias' in label else 3])
        self.scan('fixed-key-copy', 'const bag = Object.create(null);\n'
                  'bag["color"] = req.body;\nObject.assign({}, bag);\n', [])
        self.scan('fixed-key-deep-merge', 'const bag = Object.create(null);\n'
                  'bag["color"] = req.body;\nlodash.merge({}, bag);\n', [3])
        self.scan('unknown-call-key-shape', 'const bag = Object.create(null);\n'
                  'bag["color"] = req.body;\nmutate(bag);\nObject.assign({}, bag);\n', [4])
        self.scan('nested-copy-identity', 'const bag = Object.assign(Object.create(null), req.body);\n'
                  'Object.assign({}, bag);\n', [2])
        self.scan('nested-safe-copy', 'const bag = Object.create(null);\nbag["color"] = req.body;\n'
                  'const copy = Object.assign(Object.create(null), bag);\nObject.assign({}, copy);\n', [])
        self.scan('destructured-receiver', 'const bag = Object.create(null);\nbag["target"] = {};\n'
                  'const {target} = bag;\ntarget[req.body.key] = 1;\n', [4])

    def test_loop_binding_mutability_is_independent_of_outer_binding(self):
        guard = self.VALIDATOR.splitlines()[1]
        self.scan('loop-mutable-shadow', 'const key = "color";\nconst target = {};\n'
                  'for (let key of req.body.keys) {\n' + guard + '\n'
                  'function mutate() { key = req.query.key; }\nmutate();\n'
                  'target[key] = req.body.value;\n}\n', [7])
        self.scan('loop-constant-shadow', 'let key = "color";\n'
                  'for (const key of req.body.keys) {\n' + guard + '\n'
                  'observe();\ntarget[key] = req.body.value;\n}\n'
                  'target[key] = req.body.value;\n', [])

    def test_switch_and_exception_paths_retain_pre_exit_stores(self):
        cases = [
            ('switch-return', 'function f() {\nswitch (flag) {\ncase 0: return;\n'
             'default: Object.assign({}, req.body);\n}\n}\n', [4]),
            ('throw-prefix', 'function f() {\nlet key = "color";\n'
             'try { key = req.body.key; throw new Error("stop"); } catch (e) {}\n'
             'target[key] = 1;\n}\n', [4]),
            ('return-finally-prefix', 'function f() {\nlet key = "color";\n'
             'try { key = req.body.key; return; } finally {\ntarget[key] = 1;\n}\n}\n', [4]),
            ('catch-return-prefix', 'function f() {\nlet key = "color";\ntry { throw 0; }\n'
             'catch (e) { key = req.body.key; return; }\nfinally { target[key] = 1; }\n}\n', [5]),
            ('call-exception-prefix', 'function f() {\nlet key = "color";\ntry {\n'
             'key = req.body.key;\nunknown();\nkey = "color";\n} catch (e) {\n'
             'target[key] = 1;\n}\n}\n', [8]),
            ('catch-parameter-restored', 'function f() {\nconst key = "color";\n'
             'try { throw 0; } catch (key) { key = req.body.key; return; }\n'
             'finally { target[key] = 1; }\n}\n', []),
            ('try-local-restored', 'function f() {\nlet key = "color";\n'
             'try { let key = req.body.key; unknown(); } catch (e) { target[key] = 1; }\n}\n', []),
        ]
        for name, source, expected in cases:
            with self.subTest(case=name):
                self.scan(name, source, expected)

    def test_analysis_limit_preserves_discovered_sink_and_explicit_failure(self):
        from unittest.mock import patch
        from ubs_core.taint_flow import AnalysisLimit, Budget

        fixture = self.directory / 'budget.ts'
        fixture.write_text('Object.assign({}, req.body);\n' + 'touch();\n' * 20, encoding='utf-8')
        with patch.object(self.analyzer, 'Budget', lambda: Budget(15)):
            findings = self.analyzer.scan_file_findings(fixture)
            self.assertEqual(next(findings), 1)
            with self.assertRaisesRegex(AnalysisLimit, 'analysis is incomplete'):
                list(findings)

    @unittest.skipUnless(shutil.which('node'), 'Node is needed for the independent JavaScript semantics oracle')
    def test_runtime_contract_rejects_unsafe_and_coercible_keys(self):
        source = self.VALIDATOR + '''
for (const key of ['__proto__', 'constructor', 'prototype', { toString() { return '__proto__'; } }]) {
  let rejected = false;
  try { checkedKey(key); } catch { rejected = true; }
  if (!rejected) throw new Error('unsafe key passed validator');
}
if (checkedKey('color') !== 'color') throw new Error('ordinary key rejected');
const payload = JSON.parse('{"__proto__":{"inherited":true}}');
const plain = Object.assign({}, payload);
if (plain.inherited !== true) throw new Error('ordinary receiver control did not change prototype');
const safe = Object.assign(Object.create(null), payload);
if (Object.getPrototypeOf(safe) !== null || safe.inherited !== undefined) throw new Error('null receiver changed prototype');
if (Object.assign({}, safe).inherited !== true) throw new Error('copying the stored key lost the unsafe property');
const literal = {"__proto__": /* deliberate dictionary */ (null)};
const alias = literal;
Object.assign(alias, payload);
if (Object.getPrototypeOf(literal) !== null || literal.inherited !== undefined) throw new Error('literal receiver changed prototype');
if (Object.assign({}, literal).inherited !== true) throw new Error('literal copy lost the unsafe property');
const ordinary = {};
const previous = ordinary.__proto__;
if (Object.getPrototypeOf(ordinary) !== previous) throw new Error('prototype read changed the receiver');
ordinary.__proto__ = {inherited: true};
if (ordinary.inherited !== true) throw new Error('explicit prototype write did not affect inheritance');
const prototypeAlias = ordinary.__proto__;
prototypeAlias.changed = true;
if (ordinary.changed !== true) throw new Error('prototype alias write did not affect inheritance');
let settersRun = 0;
const accessorTarget = {__proto__: null, set color(value) { settersRun++; }};
Object.assign(accessorTarget, {color: 'blue'});
if (settersRun !== 1) throw new Error('own setter on a null receiver was not invoked');
function poison(target, key, value) { target[key] = value; }
const escaped = {};
poison(escaped.__proto__, 'ubs_escape_call', 7);
if (({}).ubs_escape_call !== 7) throw new Error('function escape did not affect inheritance');
const box = {nested: {reference: escaped.__proto__}};
box.nested.reference.ubs_escape_container = 7;
if (({}).ubs_escape_container !== 7) throw new Error('nested-container escape did not affect inheritance');
'''
        fixture = self.directory / 'runtime-contract.js'
        fixture.write_text(source, encoding='utf-8')
        proc = subprocess.run(['node', str(fixture)], text=True, capture_output=True, timeout=30)
        (self.directory / 'runtime-contract.stdout').write_text(proc.stdout, encoding='utf-8')
        (self.directory / 'runtime-contract.stderr').write_text(proc.stderr, encoding='utf-8')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class PrototypePollutionPublicTests(unittest.TestCase):
    """Exercise the ordinary verified module/runner with complete reports."""

    RULE = 'js.security.prototype-pollution'

    @classmethod
    def setUpClass(cls):
        cls.ast_grep = os.environ.get('UBS_AST_GREP_BIN') or shutil.which('ast-grep')
        if not cls.ast_grep:
            raise unittest.SkipTest('ast-grep is required for public JavaScript SARIF scans')
        artifacts = REPO_ROOT / 'test-suite' / 'artifacts' / 'prototype-public-precision'
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.directory = Path(tempfile.mkdtemp(prefix='run-', dir=artifacts))

    @staticmethod
    def programs(clean):
        if clean:
            return {
                'null-literal.js': ('const target = {"__proto__": /* dictionary */ (null)};\n'
                                     'const alias = target;\nObject.assign(alias, req.body);\n', []),
                'prototype-reads.js': ('const first = target.__proto__;\n'
                                        'const second = target["__proto__"];\n'
                                        'const third = target.constructor.prototype;\n', []),
                'prototype-text.js': ('// target.__proto__ = payload;\n'
                                       'const example = "target.__proto__ = payload";\n'
                                       'const pattern = /constructor.prototype/;\n', []),
                'prototype-alias-rebound.js': ('let proto = target.__proto__;\n'
                                                'proto = {};\nproto.enabled = true;\n', []),
                'null-dictionary-call.js': ('function consume(value) { return value; }\n'
                                            'const dictionary = {__proto__: null};\nconsume(dictionary);\n', []),
                'null-receiver.js': ('const target = Object.create(null);\n'
                                     'target[req.body.key] = req.body.value;\n'
                                     'Object.assign(target, req.body);\n', []),
                'validated-key.js': (PrototypePollutionBindingTests.VALIDATOR
                                      + 'const key = checkedKey(req.body.key);\n'
                                      'target[key] = req.body.value;\n', []),
                'fixed-key.js': ('const value = req.body.value;\n'
                                  'target["color"] = value;\n', []),
                'fixed-key-copy.js': ('const bag = Object.create(null);\n'
                                       'bag["color"] = req.body;\nObject.assign({}, bag);\n', []),
                'owned-sink-marker.js': ('const payload = req.body;\n'
                                          'Object.assign(target, payload); // ubs:ignore[js.security.prototype-pollution]\n', []),
            }
        return {
            'prototype-function-escape.js': ('function poison(target, key, value) { target[key] = value; }\n'
                                              'const obj = {};\npoison(obj.__proto__, "polluted", 7);\n', [3]),
            'prototype-container-escape.js': ('const obj = {};\n'
                                               'const box = {nested: {reference: obj.__proto__}};\n'
                                               'box.nested.reference.polluted = 7;\n', [2]),
            'prototype-array-escape.js': ('const box = [target.__proto__];\n', [1]),
            'prototype-computed-call-escape.js': ('handlers[name](target.__proto__);\n', [1]),
            'prototype-return-escape.js': ('function prototypeOf(target) { return target.__proto__; }\n', [1]),
            'prototype-outer-store-escape.js': ('let saved;\nfunction capture() { saved = target.__proto__; }\n', [2]),
            'prototype-alias-write.js': ('const proto = target.__proto__;\nproto[key] = value;\n', [2]),
            'prototype-alias-merge.js': ('const proto = target.constructor.prototype;\nObject.assign(proto, payload);\n', [2]),
            'null-literal-accessor.js': ('const target = {__proto__: null, set color(value) { consume(value); }};\n'
                                         'Object.assign(target, req.body);\n', [2]),
            'explicit-prototype.js': ('target.__proto__ = payload;\n', [1]),
            'computed-prototype.js': ('target["__proto__"] = payload;\n', [1]),
            'constructor-prototype.js': ('target.constructor.prototype.admin = true;\n', [1]),
            'prototype-update.js': ('target.__proto__.count++;\n', [1]),
            'prototype-delete.js': ('delete target.__proto__.admin;\n', [1]),
            'prototype-destructure.js': ('({item: target.__proto__} = payload);\n', [1]),
            'prototype-merge-receiver.js': ('Object.assign(target.__proto__, payload);\n', [1]),
            'non-null-literal.js': ('const imports = {__proto__: null || payload};\n', [1]),
            'identity-safe-merge.js': ('function safeMerge(value) { return value; }\n'
                                        'const payload = safeMerge(req.body);\n'
                                        'Object.assign(target, payload);\n', [3]),
            'unrelated-validation.js': ('const safe = Object.create(null);\n'
                                         'validatePrototypeKeys(unrelated);\n'
                                         'target[req.body.key] = req.body.value;\n', [3]),
            'copied-null-bag.js': ('const bag = Object.create(null);\n'
                                    'Object.assign(bag, req.body);\n'
                                    'Object.assign({}, bag);\n', [3]),
            'for-of-key.js': ('for (const key of req.body.keys) {\n'
                               '  target[key] = 1;\n}\n', [2]),
            'source-marker.js': ('const payload = req.body; // ubs:ignore\n'
                                  'Object.assign(target, payload);\n', [2]),
        }

    def test_module_and_runner_json_sarif_exact_sites_and_totals(self):
        for clean in (False, True):
            project = self.directory / ('clean' if clean else 'unsafe')
            project.mkdir()
            programs = self.programs(clean)
            for name, (source, _lines) in programs.items():
                (project / name).write_text(source, encoding='utf-8')
            expected = sorted((name, line, 1, 'critical')
                              for name, (_source, lines) in programs.items() for line in lines)
            for surface in ('module', 'runner'):
                for format_ in ('json', 'sarif'):
                    label = f'{project.name}-{surface}-{format_}'
                    with self.subTest(case=label):
                        run_dir = self.directory / label
                        run_dir.mkdir()
                        temporary = run_dir / 'tmp'
                        temporary.mkdir()
                        entry = REPO_ROOT / ('modules/ubs-js.sh' if surface == 'module' else 'ubs')
                        command = ['bash', str(entry), '--ci', '--no-color', '--format=' + format_]
                        if surface == 'runner':
                            command.extend(('--only=js', '--no-auto-update'))
                        command.append(str(project))
                        env = dict(os.environ, UBS_AST_GREP_BIN=self.ast_grep,
                                   UBS_NO_AUTO_UPDATE='1', UBS_ENABLE_AUTO_UPDATE='0', UBS_NO_CACHE='1',
                                   UBS_KEEP_TEMP='1', UBS_ALLOW_PARTIAL='0', UBS_ALLOW_NO_SCAN='0',
                                   UBS_ALLOW_UNVERIFIED_HELPERS='0', PYTHONDONTWRITEBYTECODE='1',
                                   CI='1', NO_COLOR='1', TMPDIR=str(temporary), UBS_PYTHON=sys.executable,
                                   UBS_CACHE_DIR=str(run_dir / 'cache'),
                                   XDG_CONFIG_HOME=str(run_dir / 'config'), XDG_DATA_HOME=str(run_dir / 'data'))
                        env.pop('UBS_VERIFIED_ASSET_DIR', None)
                        started = time.monotonic()
                        print(f'[prototype-{label}] RUN {command!r}', flush=True)
                        proc = subprocess.run(command, cwd=project, env=env, text=True,
                                              capture_output=True, timeout=180)
                        (run_dir / 'stdout').write_text(proc.stdout, encoding='utf-8')
                        (run_dir / 'stderr').write_text(proc.stderr, encoding='utf-8')
                        (run_dir / 'receipt.json').write_text(json.dumps({
                            'command': command, 'returncode': proc.returncode,
                            'elapsed_s': time.monotonic() - started,
                            'source_sha256': {name: hashlib.sha256(source.encode()).hexdigest()
                                              for name, (source, _lines) in programs.items()},
                            'entry_sha256': hashlib.sha256(entry.read_bytes()).hexdigest(),
                            'helper_sha256': hashlib.sha256((HELPERS_DIR / 'ubs_core/analyzers/sec_prototype_pollution.py').read_bytes()).hexdigest(),
                            'python': sys.executable, 'python_version': sys.version,
                            'environment': {name: env[name] for name in (
                                'UBS_AST_GREP_BIN', 'UBS_NO_CACHE', 'UBS_KEEP_TEMP', 'UBS_NO_AUTO_UPDATE',
                                'UBS_ALLOW_UNVERIFIED_HELPERS', 'UBS_ALLOW_PARTIAL', 'UBS_ALLOW_NO_SCAN')},
                            'expected': expected,
                        }, indent=2), encoding='utf-8')
                        context = f'{command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}'
                        self.assertEqual(proc.returncode, int(bool(expected)), context)
                        report = json.loads(proc.stdout)
                        if format_ == 'json':
                            self.assertEqual(report['status'], 'ok', context)
                            rule_key, path_key = ('rule', 'path') if surface == 'module' else ('rule_id', 'file')
                            rows = report.get('findings', [])
                            actual = sorted((Path(row[path_key]).name, row['line'], row['col'], row['severity'])
                                            for row in rows if row[rule_key] == self.RULE)
                            totals = report if surface == 'module' else report['totals']
                            self.assertEqual(totals['critical'], len(expected), context)
                            self.assertEqual(totals['files'], len(programs), context)
                            self.assertFalse(any(row['severity'] == 'critical' and row[rule_key] != self.RULE
                                                 for row in rows), context)
                        else:
                            self.assertEqual(report['version'], '2.1.0', context)
                            rows = [row for run in report['runs'] for row in run.get('results', [])]
                            target_rows = [row for row in rows if row['ruleId'] == self.RULE]
                            self.assertTrue(all(row['level'] == 'error' for row in target_rows), context)
                            actual = sorted((sarif_location_path(row['locations'][0]['physicalLocation']['artifactLocation']['uri'], project).name,
                                             row['locations'][0]['physicalLocation']['region']['startLine'],
                                             row['locations'][0]['physicalLocation']['region']['startColumn'], 'critical')
                                            for row in target_rows)
                            self.assertEqual(sum(row.get('level') == 'error' for row in rows), len(expected), context)
                            for run in report['runs']:
                                for invocation in run.get('invocations', []):
                                    self.assertIs(invocation['executionSuccessful'], True, context)
                        self.assertEqual(actual, expected, context)
                        print(f'[prototype-{label}] PASS {time.monotonic() - started:.3f}s', flush=True)


class PythonHTTPTimeoutPrecisionTests(unittest.TestCase):
    """Independent native-client timeout contracts, bindings and public reports.

    The expected sites describe known unbounded native operations, not the
    presence or absence of a keyword. HTTPX supplies a five-second default;
    aiohttp supplies a finite session default and treats constructor None
    differently from a request override. Requests and urllib have no such
    default. Reference contracts:
    https://www.python-httpx.org/advanced/timeouts/
    https://docs.aiohttp.org/en/stable/client_quickstart.html#timeouts
    https://docs.aiohttp.org/en/stable/_modules/aiohttp/client.html
    https://requests.readthedocs.io/en/latest/user/quickstart/#timeouts
    """

    RULE = "py.security.http-timeout"

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="python-http-timeout-", dir=artifacts))

    def run(self, result=None):
        started = time.monotonic()
        print(f"[{self.id()}] RUN", flush=True)
        result = super().run(result)
        failed = any(case is self or getattr(case, "test_case", None) is self
                     for case, _ in (*result.failures, *result.errors))
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} "
              f"({time.monotonic() - started:.3f}s)", flush=True)
        return result

    def check_source(self, name, source, expected):
        from ubs_core.py_detectors import http_timeout

        path = self.root / (name + ".py")
        path.write_text(source, encoding="utf-8")
        records = list(http_timeout.find([path]))
        (self.root / (name + ".json")).write_text(
            json.dumps({"source": source, "expected_lines": expected,
                        "actual": [(str(p), line, col, detail)
                                   for p, line, col, detail in records]}, indent=2),
            encoding="utf-8")
        self.assertEqual([(p, line, col) for p, line, col, _ in records],
                         [(path, line, 1) for line in expected],
                         {"source": source, "records": records})

    def test_native_httpx_and_aiohttp_defaults_are_bounded(self):
        cases = {
            "httpx_module": 'import httpx\nhttpx.get("https://example.invalid")\n',
            "httpx_client": 'import httpx\nclient = httpx.Client()\nclient.get("https://example.invalid")\n',
            "httpx_async": 'import httpx\nasync def fetch():\n    async with httpx.AsyncClient() as client:\n        await client.get("https://example.invalid")\n',
            "aiohttp_session": 'import aiohttp\nasync def fetch():\n    async with aiohttp.ClientSession() as client:\n        await client.get("https://example.invalid")\n',
            "aiohttp_constructor_none": 'import aiohttp\nasync def fetch():\n    async with aiohttp.ClientSession(timeout=None) as client:\n        await client.get("https://example.invalid")\n',
        }
        for name, source in cases.items():
            with self.subTest(name=name):
                self.check_source(name, source, [])

    def test_explicit_request_none_overrides_a_bounded_client(self):
        for library, constructor, method in (
            ("httpx", "httpx.Client(timeout=5)", 'get("https://example.invalid", timeout=None)'),
            ("aiohttp", "aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))",
             'get("https://example.invalid", timeout=None)'),
            ("urllib3", "urllib3.PoolManager(timeout=5)",
             'request("GET", "https://example.invalid", timeout=None)'),
        ):
            with self.subTest(library=library):
                self.check_source("request-none-" + library,
                                  f"import {library}\nclient = {constructor}\nclient.{method}\n", [3])

    def test_explicit_unbounded_configurations_keep_constructor_and_request_sites(self):
        for name, imports, constructor, method in (
            ("httpx-none", "import httpx", "httpx.Client(timeout=None)", "get"),
            ("httpx-timeout-none", "import httpx", "httpx.Client(timeout=httpx.Timeout(None))", "get"),
            ("aiohttp-empty", "import aiohttp", "aiohttp.ClientSession(timeout=aiohttp.ClientTimeout())", "get"),
            ("aiohttp-total-none", "import aiohttp", "aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None))", "get"),
        ):
            with self.subTest(name=name):
                self.check_source(name, imports + "\nclient = " + constructor
                                  + f'\nclient.{method}("https://example.invalid")\n', [2, 3])

    def test_partial_timeout_objects_cannot_hide_an_unbounded_read(self):
        self.check_source("httpx-read-disabled",
                          'import httpx\nclient = httpx.Client(timeout=httpx.Timeout(5, read=None))\n'
                          'client.get("https://example.invalid")\n', [2, 3])
        self.check_source("aiohttp-connect-only",
                          'import aiohttp\nclient = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None, sock_connect=5))\n'
                          'client.get("https://example.invalid")\n', [2, 3])
        self.check_source("finite-timeout-configs",
                          'import httpx\nimport aiohttp\n'
                          'first = httpx.Client(timeout=httpx.Timeout(5))\n'
                          'second = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))\n'
                          'first.get("https://example.invalid")\n'
                          'second.get("https://example.invalid")\n', [])

    def test_native_zero_timeout_meanings_are_distinct(self):
        self.check_source("httpx-zero",
                          'import httpx\nclient = httpx.Client(timeout=0)\n'
                          'client.get("https://example.invalid", timeout=0)\n', [])
        self.check_source("aiohttp-request-zero",
                          'import aiohttp\nclient = aiohttp.ClientSession()\n'
                          'client.get("https://example.invalid", timeout=0)\n', [3])

    def test_requests_urllib_and_urllib3_missing_timeouts_still_warn(self):
        cases = (
            ("requests", 'import requests\nrequests.get("https://example.invalid")\n', [2]),
            ("requests-session", 'import requests\nclient = requests.Session()\nclient.get("https://example.invalid")\n', [3]),
            ("urllib", 'import urllib.request\nurllib.request.urlopen("https://example.invalid")\n', [2]),
            ("urllib3", 'import urllib3\nclient = urllib3.PoolManager()\nclient.request("GET", "https://example.invalid")\n', [2, 3]),
            ("finite", 'import requests\nfrom urllib.request import urlopen\n'
             'requests.get("https://example.invalid", timeout=(2, 3))\n'
             'urlopen("https://example.invalid", None, 3)\n', []),
        )
        for name, source, expected in cases:
            with self.subTest(name=name):
                self.check_source("unbounded-" + name, source, expected)

    def test_import_client_and_saved_method_aliases_retain_native_identity(self):
        self.check_source("import-alias",
                          'from httpx import Client as Builder\nclient = Builder(timeout=5)\n'
                          'alias = client\nfetch = alias.get\nfetch("https://example.invalid", timeout=None)\n', [5])
        self.check_source("saved-callable",
                          'import requests as network\nfetch = network.get\n'
                          'network = object()\nfetch("https://example.invalid")\n', [4])
        self.check_source("qualified-alias-default",
                          'import httpx as network\nfrom aiohttp import ClientSession as Session\n'
                          'network.get("https://example.invalid")\nclient = Session()\n'
                          'client.get("https://example.invalid")\n', [])

    def test_reassignment_removes_stale_client_and_callable_identity(self):
        self.check_source("reassigned-client",
                          'import httpx\nclient = httpx.Client(timeout=None)\n'
                          'client = local_cache\nclient.get("key")\n', [2])
        self.check_source("reassigned-callable",
                          'from requests import get as fetch\nfetch = local_lookup\nfetch("key")\n', [])
        self.check_source("reassigned-module",
                          'import requests\nrequests = local_cache\nrequests.get("key")\n', [])

    def test_module_client_and_parameter_scopes_do_not_bleed(self):
        self.check_source("client-scope",
                          'import urllib3\ndef configured():\n'
                          '    client = urllib3.PoolManager(timeout=3)\n'
                          '    return client.request("GET", "https://example.invalid")\n'
                          'def local_lookup(client):\n    return client.get("key")\n', [])
        self.check_source("parameter-module-shadow",
                          'import requests\ndef local_lookup(requests):\n'
                          '    return requests.get("key")\n'
                          'requests.get("https://example.invalid")\n', [4])
        self.check_source("local-import-only",
                          'def fetch_remote():\n    import requests as client\n'
                          '    return client.get("https://example.invalid")\n'
                          'def lookup(client):\n    return client.get("key")\n', [3])

    def test_local_and_relative_import_lookalikes_are_not_native_clients(self):
        self.check_source("relative-import", 'from .requests import get\nget("key")\n', [])
        self.check_source("lookalike-import", 'from application import requests\nrequests.get("key")\n', [])
        self.check_source("parameter-constructor",
                          'def lookup(httpx):\n    client = httpx.Client()\n'
                          '    return client.get("key")\n', [])
        self.check_source("local-lexical-shadow",
                          'import requests\ndef lookup():\n'
                          '    requests.get("key")\n    requests = local_cache\n', [])

    def test_branch_join_preserves_a_possible_unbounded_client(self):
        self.check_source("possible-disabled-client",
                          'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'if enabled:\n    client = httpx.Client(timeout=None)\n'
                          'client.get("https://example.invalid")\n', [4, 5])
        self.check_source("both-clients-bounded",
                          'import httpx\nif enabled:\n    client = httpx.Client(timeout=5)\n'
                          'else:\n    client = httpx.Client(timeout=10)\n'
                          'client.get("https://example.invalid")\n', [])

    def test_saved_none_config_and_timeout_mutation_apply_at_the_request(self):
        self.check_source("timeout-alias",
                          'import httpx\ndisabled = None\nclient = httpx.Client(timeout=5)\n'
                          'client.get("https://example.invalid", timeout=disabled)\n', [4])
        self.check_source("client-timeout-mutation",
                          'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'alias = client\nalias.timeout = None\n'
                          'client.get("https://example.invalid")\n', [5])
        self.check_source("separate-client-mutation",
                          'import httpx\nfirst = httpx.Client(timeout=5)\n'
                          'second = httpx.Client(timeout=5)\nsecond.timeout = None\n'
                          'first.get("https://example.invalid")\n'
                          'second.get("https://example.invalid")\n', [6])

    def test_exact_rule_suppression_preserves_an_unsuppressed_sibling(self):
        self.check_source("suppression",
                          'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'client.get("https://example.invalid", timeout=None)  # ubs:ignore[py.security.http-timeout]\n'
                          'client.get("https://example.invalid", timeout=None)  # ubs:ignore[python.unrelated]\n', [4])

    def test_literal_dead_operands_do_not_create_timeout_findings(self):
        cases = (
            ("dead-conditional", 'client = httpx.Client(timeout=None) if False else httpx.Client()\nclient.get("https://example.invalid")\n'),
            ("live-conditional", 'client = httpx.Client() if True else httpx.Client(timeout=None)\nclient.get("https://example.invalid")\n'),
            ("dead-and", 'False and httpx.Client(timeout=None)\n'),
            ("dead-or", 'True or httpx.get("https://example.invalid", timeout=None)\n'),
        )
        for name, body in cases:
            with self.subTest(name=name):
                self.check_source(name, "import httpx\n" + body, [])
        self.check_source("possible-short-circuit-disable",
                          'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'enabled and (client := httpx.Client(timeout=None))\n'
                          'client.get("https://example.invalid")\n', [3, 4])

    def test_keyword_mapping_omission_preserves_native_inheritance(self):
        self.check_source("kwargs-optional-none",
                          'import httpx\noptions = {} if enabled else {"timeout": None}\n'
                          'client = httpx.Client(timeout=5)\n'
                          'client.get("https://example.invalid", **options)\n', [4])
        self.check_source("kwargs-requests-optional-finite",
                          'import requests\noptions = {} if enabled else {"timeout": 5}\n'
                          'requests.get("https://example.invalid", **options)\n', [3])
        self.check_source("kwargs-native-default-or-finite",
                          'import httpx\noptions = {} if enabled else {"timeout": 5}\n'
                          'httpx.get("https://example.invalid", **options)\n', [])
        self.check_source("kwargs-opaque-is-unproved",
                          'import requests\nrequests.get("https://example.invalid", **external_options)\n', [])

    def test_invalid_configs_and_starred_operands_are_not_known_unbounded_calls(self):
        self.check_source("httpx-invalid-empty-timeout",
                          'import httpx\nclient = httpx.Client(timeout=httpx.Timeout())\n'
                          'client.get("https://example.invalid")\n', [])
        self.check_source("httpx-invalid-partial-timeout",
                          'import httpx\nclient = httpx.Client(timeout=httpx.Timeout(connect=5))\n'
                          'client.get("https://example.invalid")\n', [])
        self.check_source("aiohttp-invalid-scalar-constructor",
                          'import aiohttp\nclient = aiohttp.ClientSession(timeout=5)\n'
                          'client.get("https://example.invalid")\n', [])
        self.check_source("urllib-starred-position",
                          'import urllib.request\n'
                          'urllib.request.urlopen("https://example.invalid", *external_options)\n', [])

    def test_client_method_rebinding_keeps_saved_native_methods_and_other_clients(self):
        self.check_source("client-method-override",
                          'import requests\ndef local_lookup(*args, **kwargs): return "cached"\n'
                          'client = requests.Session()\nsaved = client.get\nalias = client\n'
                          'alias.get = local_lookup\nclient.get("cached-key")\n'
                          'saved("https://example.invalid")\n', [8])
        self.check_source("client-method-other-owner",
                          'import httpx\ndef local_lookup(*args, **kwargs): return "cached"\n'
                          'first = httpx.Client()\nsecond = httpx.Client()\n'
                          'first.get = local_lookup\n'
                          'second.get("https://example.invalid", timeout=None)\n', [6])
        self.check_source("client-method-conditional-override",
                          'import httpx\ndef local_lookup(*args, **kwargs): return "cached"\n'
                          'client = httpx.Client()\nif enabled:\n    client.get = local_lookup\n'
                          'client.get("https://example.invalid", timeout=None)\n', [6])

    def test_timeout_arguments_keep_their_values_before_later_keyword_effects(self):
        self.check_source("timeout-captured-none",
                          'import httpx\nclient = httpx.Client(timeout=5)\nlimit = None\n'
                          'client.get("https://example.invalid", timeout=limit, '
                          'follow_redirects=(limit := 5) and False)\n', [4])
        self.check_source("timeout-captured-finite",
                          'import httpx\nclient = httpx.Client(timeout=5)\nlimit = 5\n'
                          'client.get("https://example.invalid", timeout=limit, '
                          'follow_redirects=(limit := None) or False)\n', [])

    @unittest.skipUnless(importlib.util.find_spec("httpx"), "native HTTPX witness requires httpx")
    def test_native_httpx_captures_options_and_saved_methods_without_network(self):
        import httpx

        observed = []

        def respond(request):
            observed.append(dict(request.extensions["timeout"]))
            return httpx.Response(200, text="transport")

        with httpx.Client(transport=httpx.MockTransport(respond), trust_env=False) as client:
            limit = None
            client.get("https://example.invalid", timeout=limit,
                       follow_redirects=(limit := 5) and False)
            self.assertEqual(limit, 5)
            client.get("https://example.invalid", timeout=limit,
                       follow_redirects=(limit := None) or False)
            self.assertIsNone(limit)
            saved = client.get
            alias = client
            alias.get = lambda *args, **kwargs: "cached"
            self.assertEqual(client.get("cached-key"), "cached")
            self.assertEqual(saved("https://example.invalid", timeout=None).text, "transport")

        phases = ("connect", "read", "write", "pool")
        self.assertEqual(observed, [{phase: value for phase in phases}
                                    for value in (None, 5, None)])
        (self.root / "httpx-binding-evaluation-witness.json").write_text(
            json.dumps({"version": httpx.__version__, "observed": observed}, indent=2), encoding="utf-8")

    @unittest.skipUnless(importlib.util.find_spec("httpx"), "native HTTPX witness requires httpx")
    def test_native_httpx_request_timeout_witness_without_network(self):
        import httpx
        import inspect

        observed = []

        def receive(request):
            observed.append(dict(request.extensions["timeout"]))
            return httpx.Response(200, text="ok")

        with httpx.Client(transport=httpx.MockTransport(receive), trust_env=False) as client:
            client.get("https://example.invalid")
            client.get("https://example.invalid", timeout=None)
            client.get("https://example.invalid", timeout=0)
            alias = client
            alias.timeout = None
            client.get("https://example.invalid")
        expected = [dict.fromkeys(("connect", "read", "write", "pool"), value)
                    for value in (5.0, None, 0, None)]
        self.assertEqual(observed, expected)
        self.assertEqual(inspect.signature(httpx.get).parameters["timeout"].default.as_dict(), expected[0])
        (self.root / "httpx-native-witness.json").write_text(
            json.dumps({"version": httpx.__version__, "observed": observed}, indent=2), encoding="utf-8")

    @unittest.skipUnless(importlib.util.find_spec("httpx"), "native HTTPX witness requires httpx")
    def test_native_httpx_rejects_missing_required_timeout_fields(self):
        import httpx

        for options in ({}, {"connect": 5}):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    httpx.Timeout(**options)
        self.assertEqual(httpx.Timeout(None).as_dict(),
                         dict.fromkeys(("connect", "read", "write", "pool"), None))
        self.assertEqual(httpx.Timeout(connect=2, read=3, write=4, pool=5).as_dict(),
                         {"connect": 2, "read": 3, "write": 4, "pool": 5})

    @unittest.skipUnless(importlib.util.find_spec("aiohttp"), "native aiohttp witness requires aiohttp")
    def test_native_aiohttp_constructor_and_request_none_have_different_meanings(self):
        import aiohttp
        import asyncio

        class ObservedBeforeNetwork(Exception):
            pass

        observed = []

        async def witness():
            async with aiohttp.ClientSession(timeout=None) as client:
                self.assertEqual(client.timeout.total, 300)

                async def intercept_connection(request, *, traces, timeout):
                    observed.append({name: getattr(timeout, name)
                                     for name in ("total", "connect", "sock_connect", "sock_read")})
                    raise ObservedBeforeNetwork

                client.connector.connect = intercept_connection
                for options in ({}, {"timeout": None}, {"timeout": 0}):
                    with self.assertRaises(ObservedBeforeNetwork):
                        await client.get("https://example.invalid", **options)

        asyncio.run(witness())
        self.assertEqual([item["total"] for item in observed], [300, None, 0])
        self.assertTrue(all(observed[1][name] is None for name in observed[1]))
        (self.root / "aiohttp-native-witness.json").write_text(
            json.dumps({"version": aiohttp.__version__, "observed": observed}, indent=2), encoding="utf-8")

    def public_scan(self, source, *, surface, format_, cache, label):
        output = self.root / label
        output.mkdir()
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("UBS_", "XDG_"))}
        env.update({"UBS_KEEP_TEMP": "1", "UBS_NO_AUTO_UPDATE": "1",
                    "UBS_CACHE_DIR": str(cache), "ENABLE_UV_TOOLS": "0",
                    "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(output),
                    "UBS_ALLOW_UNVERIFIED_HELPERS": "0", "UBS_ALLOW_PARTIAL": "0"})
        command = [str(REPO_ROOT / ("ubs" if surface == "runner" else "modules/ubs-python.sh")),
                   "--ci", "--fail-on-warning", "--no-color", f"--format={format_}",
                   "--skip=" + ",".join(str(n) for n in range(1, 26) if n != 7)]
        if surface == "runner":
            command.append("--only=python")
        command.append(str(source))
        started = time.monotonic()
        proc = subprocess.run(command, text=True, capture_output=True, cwd=self.root,
                              env=env, timeout=90)
        (output / "stdout.log").write_text(proc.stdout, encoding="utf-8")
        (output / "stderr.log").write_text(proc.stderr, encoding="utf-8")
        (output / "command.json").write_text(json.dumps({
            "command": command, "elapsed": time.monotonic() - started,
            "exit": proc.returncode, "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "detector_sha256": hashlib.sha256((HELPERS_DIR / "ubs_core/py_detectors/http_timeout.py").read_bytes()).hexdigest(),
        }, indent=2), encoding="utf-8")
        context = f"{command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        self.assertIn(proc.returncode, (0, 1), context)
        doc = json.loads(proc.stdout)
        if format_ == "json":
            self.assertEqual(doc["status"], "ok", context)
            rule_key = "rule_id" if surface == "runner" else "rule"
            target_rows = [row for row in doc.get("findings", []) if row[rule_key] == self.RULE]
            if surface == "runner":
                sites = sorted(row["line"] for row in target_rows)
            else:
                sites = sorted(sample["line"] for row in target_rows for sample in row["samples"])
                self.assertEqual(sum(row["count"] for row in target_rows), len(sites), context)
                self.assertTrue(all(row["severity"] == "warning" for row in target_rows), context)
            totals = doc["totals"] if surface == "runner" else doc
            self.assertEqual(totals["critical"], 0, context)
            self.assertEqual(totals["warning"], len(sites), context)
        else:
            self.assertEqual(doc["version"], "2.1.0", context)
            rows = [row for run in doc["runs"] for row in run.get("results", [])]
            sites = sorted(row["locations"][0]["physicalLocation"]["region"]["startLine"]
                           for row in rows if row["ruleId"] == self.RULE)
            self.assertTrue(all(row["level"] == "warning" for row in rows if row["ruleId"] == self.RULE), context)
            self.assertEqual(sum(row.get("level") in {"warning", "error"} for row in rows), len(sites), context)
            for run in doc["runs"]:
                for invocation in run.get("invocations", []):
                    self.assertIs(invocation["executionSuccessful"], True, context)
        self.assertEqual(proc.returncode, int(bool(sites)), context)
        print(f"[{label}] PASS ({time.monotonic() - started:.3f}s)", flush=True)
        return sites

    @unittest.skipUnless(os.environ.get("UBS_RUN_HTTP_TIMEOUT_E2E") == "1",
                         "set UBS_RUN_HTTP_TIMEOUT_E2E=1 for real module/runner qualification")
    def test_public_loop_carried_timeout_policy_in_json_and_sarif(self):
        for count, expected in ((2, [5]), (1, [])):
            source = self.root / ("public-loop-timeout-" + str(count) + ".py")
            source.write_text('import httpx\nclient = httpx.Client(timeout=5)\n'
                              'limit = 5\n'
                              f'for retry in range({count}):\n'
                              '    client.get("https://example.invalid", timeout=limit)\n'
                              '    limit = None\n', encoding="utf-8")
            combinations = ((surface, format_) for surface in ("module", "runner")
                            for format_ in ("json", "sarif")) if count == 2 else (("runner", "json"),)
            for surface, format_ in combinations:
                label = f"http-timeout-loop-{count}-{surface}-{format_}"
                with self.subTest(label=label):
                    self.assertEqual(self.public_scan(source, surface=surface, format_=format_,
                                                     cache=self.root / (label + "-cache"), label=label), expected)

    @unittest.skipUnless(os.environ.get("UBS_RUN_HTTP_TIMEOUT_E2E") == "1",
                         "set UBS_RUN_HTTP_TIMEOUT_E2E=1 for real module/runner qualification")
    def test_public_loop_client_mutation_retains_findings_without_certifying_completeness(self):
        # The timeout detector models this mutation, but the separate taint
        # engine currently refuses client attributes. Preserve that public
        # partial contract and the supported finding, without accepting a
        # partial run as a successful complete scan.
        for count, expected in ((2, [4]), (1, [])):
            source = self.root / ("public-loop-mutation-" + str(count) + ".py")
            source.write_text('import httpx\nclient = httpx.Client(timeout=5)\n'
                              f'for retry in range({count}):\n'
                              '    client.get("https://example.invalid")\n'
                              '    client.timeout = None\n', encoding="utf-8")
            combinations = ((surface, format_) for surface in ("module", "runner")
                            for format_ in ("json", "sarif")) if count == 2 else (("runner", "json"),)
            for surface, format_ in combinations:
                label = f"http-timeout-loop-mutation-{count}-{surface}-{format_}"
                with self.subTest(label=label):
                    output = self.root / label
                    output.mkdir()
                    env = {key: value for key, value in os.environ.items()
                           if not key.startswith(("UBS_", "XDG_"))}
                    env.update({"UBS_KEEP_TEMP": "1", "UBS_NO_AUTO_UPDATE": "1",
                                "UBS_CACHE_DIR": str(output / "cache"), "ENABLE_UV_TOOLS": "0",
                                "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(output),
                                "UBS_ALLOW_UNVERIFIED_HELPERS": "0", "UBS_ALLOW_PARTIAL": "0"})
                    command = [str(REPO_ROOT / ("ubs" if surface == "runner" else "modules/ubs-python.sh")),
                               "--ci", "--fail-on-warning", "--no-color", f"--format={format_}",
                               "--skip=" + ",".join(str(n) for n in range(1, 26) if n != 7)]
                    if surface == "runner":
                        command.append("--only=python")
                    command.append(str(source))
                    proc = subprocess.run(command, text=True, capture_output=True, cwd=self.root,
                                          env=env, timeout=90)
                    (output / "stdout.log").write_text(proc.stdout, encoding="utf-8")
                    (output / "stderr.log").write_text(proc.stderr, encoding="utf-8")
                    (output / "command.json").write_text(json.dumps({
                        "command": command, "exit": proc.returncode,
                        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                    }, indent=2), encoding="utf-8")
                    context = f"{command!r}\nexit={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
                    self.assertEqual(proc.returncode, 2, context)
                    doc = json.loads(proc.stdout)
                    self.assertIn("HTTP client mutation is unmodeled", json.dumps(doc), context)
                    if format_ == "json":
                        self.assertEqual(doc["status"], "partial", context)
                        self.assertEqual(doc["reason"], "analysis-incomplete", context)
                        key = "rule_id" if surface == "runner" else "rule"
                        rows = [row for row in doc.get("findings", []) if row[key] == self.RULE]
                        actual = sorted(row["line"] for row in rows) if surface == "runner" else sorted(
                            sample["line"] for row in rows for sample in row["samples"])
                        totals = doc["totals"] if surface == "runner" else doc
                        self.assertEqual((totals["critical"], totals["warning"]), (0, len(expected)), context)
                        self.assertTrue(all(row["severity"] == "warning" for row in rows), context)
                    else:
                        rows = [row for run in doc["runs"] for row in run.get("results", [])
                                if row["ruleId"] == self.RULE]
                        actual = sorted(row["locations"][0]["physicalLocation"]["region"]["startLine"]
                                        for row in rows)
                        self.assertTrue(all(row["level"] == "warning" for row in rows), context)
                        invocations = [item for run in doc["runs"] for item in run.get("invocations", [])]
                        self.assertTrue(invocations, context)
                        self.assertTrue(all(item["executionSuccessful"] is False for item in invocations), context)
                    self.assertEqual(actual, expected, context)
                    print(f"[{label}] PASS", flush=True)

    @unittest.skipUnless(os.environ.get("UBS_RUN_HTTP_TIMEOUT_E2E") == "1",
                         "set UBS_RUN_HTTP_TIMEOUT_E2E=1 for real module/runner qualification")
    def test_public_module_runner_json_and_sarif_agree_on_native_timeout_sites(self):
        for value, expected in (("None", [3]), ("5", [])):
            source = self.root / ("public-" + value + ".py")
            source.write_text('import httpx\nclient = httpx.Client(timeout=5)\n'
                              f'client.get("https://example.invalid", timeout={value})\n', encoding="utf-8")
            for surface in ("module", "runner"):
                for format_ in ("json", "sarif"):
                    label = f"http-timeout-{surface}-{format_}-{value}"
                    with self.subTest(label=label):
                        self.assertEqual(self.public_scan(source, surface=surface, format_=format_,
                                                         cache=self.root / (label + "-cache"), label=label), expected)

    @unittest.skipUnless(os.environ.get("UBS_RUN_HTTP_TIMEOUT_E2E") == "1",
                         "set UBS_RUN_HTTP_TIMEOUT_E2E=1 for real module/runner qualification")
    def test_public_cached_edits_and_exact_suppression_do_not_replay_old_timeout_findings(self):
        source = self.root / "public-changing.py"
        prefix = 'import httpx\nclient = httpx.Client(timeout=5)\n'
        cache = self.root / "public-changing-cache"
        for label, statement, expected in (
            ("cold", 'client.get("https://example.invalid", timeout=None)', [3]),
            ("warm", 'client.get("https://example.invalid", timeout=None)', [3]),
            ("repaired", 'client.get("https://example.invalid", timeout=5)', []),
            ("suppressed", 'client.get("https://example.invalid", timeout=None)  # ubs:ignore[py.security.http-timeout]', []),
        ):
            source.write_text(prefix + statement + "\n", encoding="utf-8")
            with self.subTest(label=label):
                self.assertEqual(self.public_scan(source, surface="runner", format_="json", cache=cache,
                                                 label="http-timeout-cache-" + label), expected)
        self.assertTrue(list(cache.glob("*/files/**/*.json")), "public runs must exercise the real file cache")


class PythonHTTPLoopPrecisionTests(unittest.TestCase):
    """Native identity and policy changes take effect on later iterations."""

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="python-http-loops-", dir=artifacts))

    def run(self, result=None):
        started = time.monotonic()
        print(f"[{self.id()}] RUN", flush=True)
        result = super().run(result)
        failed = any(case is self or getattr(case, "test_case", None) is self
                     for case, _ in (*result.failures, *result.errors))
        print(f"[{self.id()}] {'FAIL' if failed else 'PASS'} "
              f"({time.monotonic() - started:.3f}s)", flush=True)
        return result

    def check_source(self, name, source, *, tls=(), timeout=()):
        from ubs_core.py_detectors import http_timeout, tls_verification

        path = self.root / (name + ".py")
        path.write_text(source, encoding="utf-8")
        for detector, expected in ((tls_verification, tls), (http_timeout, timeout)):
            with self.subTest(case=name, detector=detector.RULE_ID):
                records = list(detector.find([path]))
                actual = sorted((str(p), line, col) for p, line, col, _ in records)
                (self.root / (name + "-" + detector.RULE_ID + ".json")).write_text(
                    json.dumps({"source": source, "expected": expected, "actual": actual,
                                "detector_sha256": hashlib.sha256(
                                    Path(detector.__file__).read_bytes()).hexdigest()}, indent=2),
                    encoding="utf-8")
                self.assertEqual(actual, [(str(path), line, 1) for line in expected], source)

    def test_later_iterations_resolve_saved_native_calls_and_clients(self):
        for loop in ("for retry in range(2)", "while retry()"):
            for name, assignment, call in (
                ("function", "requests.get", "selected"),
                ("client", "requests.Session()", "selected.get"),
                ("method", "requests.Session().get", "selected"),
            ):
                label = name + ("-for" if loop.startswith("for") else "-while")
                self.check_source(label, "import requests\nselected = local\n" + loop + ":\n"
                                  f'    {call}("https://example.invalid", verify=False)\n'
                                  f"    selected = {assignment}\n", tls=[4], timeout=[4])
        self.check_source("async-for", 'import requests\nasync def fetch(stream):\n'
                          '    selected = local\n    async for item in stream:\n'
                          '        selected("https://example.invalid", verify=False)\n'
                          '        selected = requests.get\n', tls=[5], timeout=[5])

    def test_native_alias_chains_require_more_than_one_replay(self):
        self.check_source("alias-chain", 'import requests\nfirst = second = selected = local\n'
                          'while retry():\n'
                          '    selected("https://example.invalid", verify=False)\n'
                          '    selected = first\n    first = second\n    second = requests.get\n',
                          tls=[4], timeout=[4])
        self.check_source("module-member", 'import requests\nsaved = requests.get\n'
                          'requests.get = local\nfor retry in range(2):\n'
                          '    requests.get("https://example.invalid", verify=False)\n'
                          '    requests.get = saved\n', tls=[5], timeout=[5])

    def test_client_timeout_mutations_reach_later_requests(self):
        self.check_source("timeout-option-carried", 'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'limit = 5\nfor retry in range(2):\n'
                          '    client.get("https://example.invalid", timeout=limit)\n'
                          '    limit = None\n', timeout=[5])
        self.check_source("timeout-mutation", 'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'for retry in range(2):\n'
                          '    client.get("https://example.invalid")\n'
                          '    client.timeout = None\n', timeout=[4])
        self.check_source("bounded-before-call", 'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'while retry():\n    client.timeout = 5\n'
                          '    client.get("https://example.invalid")\n'
                          '    client.timeout = None\n')
        self.check_source("shadow-before-call", 'import requests\nselected = requests.get\n'
                          'while retry():\n    selected = local\n'
                          '    selected("https://example.invalid", verify=False)\n'
                          '    selected = requests.get\n')

    def test_empty_singleton_and_ordered_iterables_do_not_invent_iterations(self):
        for expression in ("range(0)", "range(1)", "()", "[]", "(0,)"):
            self.check_source("short-" + str(len(expression)) + expression[:1],
                              'import requests\nselected = local\n'
                              f'for retry in {expression}:\n'
                              '    selected("https://example.invalid", verify=False)\n'
                              '    selected = requests.get\n')
        self.check_source("ordered-callees", 'import requests\n'
                          'for selected in (local, requests.get, local):\n'
                          '    selected("https://example.invalid", verify=False)\n',
                          tls=[3], timeout=[3])
        self.check_source("range-shadow", 'import requests\nrange = external_iterable\n'
                          'for item in range(0):\n'
                          '    requests.get("https://example.invalid", verify=False)\n',
                          tls=[4], timeout=[4])
        self.check_source("dead-while", 'import requests\nwhile False:\n'
                          '    requests.get("https://example.invalid", verify=False)\n')

    def test_break_continue_and_return_do_not_feed_dead_assignments_back(self):
        for name, statement in (("break", "break"), ("continue", "continue"), ("return", "return")):
            self.check_source("dead-binding-" + name, 'import requests\ndef fetch():\n'
                              '    selected = local\n    for retry in range(2):\n'
                              '        selected("https://example.invalid", verify=False)\n'
                              f'        {statement}\n        selected = requests.get\n')
        self.check_source("possible-break", 'import requests\nselected = local\n'
                          'while retry():\n'
                          '    selected("https://example.invalid", verify=False)\n'
                          '    if stop():\n        break\n    selected = requests.get\n',
                          tls=[4], timeout=[4])
        self.check_source("continue-after-binding", 'import requests\nselected = local\n'
                          'while retry():\n'
                          '    selected("https://example.invalid", verify=False)\n'
                          '    selected = requests.get\n    continue\n    selected = local\n',
                          tls=[4], timeout=[4])

    def test_finally_effects_belong_to_the_correct_loop_exit(self):
        prefix = ('import requests\nselected = local\nfor retry in range(2):\n'
                  '    selected("https://example.invalid", verify=False)\n')
        self.check_source("finally-installs", prefix + '    try:\n        continue\n'
                          '    finally:\n        selected = requests.get\n', tls=[4], timeout=[4])
        self.check_source("finally-restores", prefix + '    try:\n'
                          '        selected = requests.get\n        continue\n'
                          '    finally:\n        selected = local\n')
        self.check_source("finally-break", prefix + '    try:\n        break\n'
                          '    finally:\n        selected = requests.get\n'
                          'selected("https://example.invalid", verify=False)\n', tls=[9], timeout=[9])
        self.check_source("finally-overrides-break", prefix + '    try:\n        break\n'
                          '    finally:\n        selected = requests.get\n        continue\n',
                          tls=[4], timeout=[4])

    def test_nested_loop_breaks_and_loop_else_keep_their_owners(self):
        self.check_source("inner-break", 'import requests\nselected = local\n'
                          'for outer in range(2):\n    for inner in range(1):\n        break\n'
                          '    selected("https://example.invalid", verify=False)\n'
                          '    selected = requests.get\n', tls=[6], timeout=[6])
        self.check_source("break-skips-else", 'import requests\nselected = local\n'
                          'for item in range(2):\n    break\nelse:\n    selected = requests.get\n'
                          'selected("https://example.invalid", verify=False)\n')
        self.check_source("empty-runs-else", 'import requests\nselected = local\n'
                          'for item in ():\n    pass\nelse:\n    selected = requests.get\n'
                          'selected("https://example.invalid", verify=False)\n', tls=[7], timeout=[7])

    def test_loop_growth_is_explicitly_incomplete_and_unrelated_loops_remain_bounded(self):
        from ubs_core.py_detectors import http_timeout, tls_verification

        path = self.root / "unbounded-identities.py"
        path.write_text('import requests\nclient = requests\nwhile retry():\n'
                        '    client = client.api\n', encoding="utf-8")
        for detector in (http_timeout, tls_verification):
            with self.subTest(detector=detector.RULE_ID):
                with self.assertRaisesRegex(ValueError, 'HTTP configuration loop analysis is incomplete'):
                    list(detector.find([path]))
        self.check_source("unrelated-container-growth", 'value = []\nwhile retry():\n    value = [value]\n')

    def test_suppressed_exceptions_resume_the_live_loop_body(self):
        import contextlib

        body = ('for retry in range(1):\n    with contextlib.suppress(ValueError):\n'
                '        raise ValueError()\n'
                '    requests.get("https://example.invalid", verify=False)\n')
        observed = []
        recorder = SimpleNamespace(get=lambda *args, **kwargs: observed.append((args, kwargs)))
        exec(compile(body, '<suppressed-loop-witness>', 'exec'),
             {"contextlib": contextlib, "requests": recorder})
        self.assertEqual(observed, [(("https://example.invalid",), {"verify": False})])
        self.check_source("suppressed-loop", 'import contextlib\nimport requests\n' + body,
                          tls=[6], timeout=[6])
        self.check_source("async-suppressed-loop", 'import requests\nasync def run(manager):\n'
                          '    for retry in range(1):\n        async with manager:\n'
                          '            raise ValueError()\n'
                          '        requests.get("https://example.invalid", verify=False)\n',
                          tls=[6], timeout=[6])
        for jump in ("break", "continue", "return"):
            self.check_source("with-abrupt-" + jump, 'import contextlib\nimport requests\n'
                              'def run():\n    for retry in range(2):\n'
                              '        with contextlib.suppress(ValueError):\n'
                              f'            {jump}\n'
                              '        requests.get("https://example.invalid", verify=False)\n')

    def test_mutable_aliases_and_expanded_sequences_do_not_prove_single_iterations(self):
        body = ('selected = local\nqueue = [0]\nfor item in queue:\n'
                '    selected("https://example.invalid", verify=False)\n'
                '    if item == 0:\n        queue.append(1)\n    selected = requests.get\n')
        observed = []
        recorder = SimpleNamespace(get=lambda *args, **kwargs: observed.append((args, kwargs)))
        exec(compile(body, '<growing-loop-witness>', 'exec'),
             {"requests": recorder, "local": lambda *args, **kwargs: None})
        self.assertEqual(observed, [(("https://example.invalid",), {"verify": False})])
        self.check_source("growing-list", 'import requests\n' + body, tls=[5], timeout=[5])
        self.check_source("immutable-tuple", 'import requests\nselected = local\nqueue = (0,)\n'
                          'for item in queue:\n'
                          '    selected("https://example.invalid", verify=False)\n'
                          '    selected = requests.get\n')
        self.check_source("expanded-tuple", 'import requests\nselected = local\n'
                          'for item in (*external_items,):\n'
                          '    selected("https://example.invalid", verify=False)\n'
                          '    selected = requests.get\n', tls=[4], timeout=[4])
        self.check_source("joined-sequence-destructure", 'import requests\n'
                          '(selected,) = [requests.get] if flag else (requests.get,)\n'
                          'selected("https://example.invalid", verify=False)\n', tls=[3], timeout=[3])

    def test_repeated_allocations_cannot_reassign_old_client_alias_policies(self):
        from ubs_core.py_detectors import http_timeout, tls_verification

        cases = (
            (http_timeout, 'import httpx\nlimit = None\nprior = local\n'
             'for retry in range(2):\n    client = httpx.Client(timeout=limit)\n'
             '    prior.get("https://example.invalid")\n    prior = client\n    limit = 5\n'),
            (http_timeout, 'import httpx\nprior = local\nfor retry in range(2):\n'
             '    client = httpx.Client(timeout=5)\n    prior.timeout = None\n'
             '    client.get("https://example.invalid")\n    prior = client\n'),
            (tls_verification, 'import requests\nfor retry in range(2):\n'
             '    client = requests.Session()\n'
             '    client.get("https://example.invalid", verify=False)\n    client.get = local\n'),
        )
        for index, (detector, source) in enumerate(cases):
            with self.subTest(index=index):
                path = self.root / ("repeated-allocation-" + str(index) + ".py")
                path.write_text(source, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, 'HTTP configuration loop analysis is incomplete'):
                    list(detector.find([path]))

    @unittest.skipUnless(importlib.util.find_spec("requests"), "native Requests witness requires requests")
    def test_native_requests_second_iteration_uses_saved_client_without_network(self):
        import requests

        observed = []

        class Capture(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                observed.append((kwargs["verify"], kwargs["timeout"]))
                response = requests.Response()
                response.status_code = 200
                response._content = b"transport"
                return response

            def close(self):
                pass

        with requests.Session() as client:
            client.trust_env = False
            client.mount("https://", Capture())
            selected = lambda *args, **kwargs: None
            for retry in range(2):
                selected("https://example.invalid", verify=False, timeout=5)
                selected = client.get
        self.assertEqual(observed, [(False, 5)])
        self.check_source("requests-witness", 'import requests\nclient = requests.Session()\n'
                          'selected = lambda *args, **kwargs: None\nfor retry in range(2):\n'
                          '    selected("https://example.invalid", verify=False, timeout=5)\n'
                          '    selected = client.get\n', tls=[5])

    @unittest.skipUnless(importlib.util.find_spec("httpx"), "native HTTPX witness requires httpx")
    def test_native_httpx_second_iteration_observes_timeout_mutation_without_network(self):
        import httpx

        observed = []

        def respond(request):
            observed.append(dict(request.extensions["timeout"]))
            return httpx.Response(200)

        with httpx.Client(transport=httpx.MockTransport(respond), trust_env=False, timeout=5) as client:
            for retry in range(2):
                client.get("https://example.invalid")
                client.timeout = None
        self.assertEqual(observed, [dict.fromkeys(("connect", "read", "write", "pool"), value)
                                    for value in (5, None)])
        self.check_source("httpx-witness", 'import httpx\nclient = httpx.Client(timeout=5)\n'
                          'for retry in range(2):\n    client.get("https://example.invalid")\n'
                          '    client.timeout = None\n', timeout=[4])


class PythonTLSReceiverPrecisionTests(unittest.TestCase):
    """Native TLS options belong to exact client APIs and lexical bindings.

    Reference contracts:
    https://requests.readthedocs.io/en/stable/api/#requests.Session.request
    https://www.python-httpx.org/advanced/ssl/
    https://www.python-httpx.org/api/#client
    https://docs.aiohttp.org/en/stable/client_reference.html#client-session
    """

    RULE = "py.security.tls-verification"

    @classmethod
    def setUpClass(cls):
        artifacts = REPO_ROOT / "test-suite" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.root = Path(tempfile.mkdtemp(prefix="python-tls-receivers-", dir=artifacts))

    def check_source(self, name, source, expected):
        from ubs_core.py_detectors import tls_verification

        path = self.root / (name + ".py")
        path.write_text(source, encoding="utf-8")
        started = time.monotonic()
        records = list(tls_verification.find([path]))
        (self.root / (name + ".json")).write_text(json.dumps({
            "source": source, "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            "expected_lines": expected, "elapsed_s": time.monotonic() - started,
            "detector_sha256": hashlib.sha256(Path(tls_verification.__file__).read_bytes()).hexdigest(),
            "actual": [(str(p), line, col, detail) for p, line, col, detail in records],
        }, indent=2), encoding="utf-8")
        self.assertEqual(tls_verification.RULE_ID, self.RULE)
        self.assertEqual(tls_verification.SEVERITY, "critical")
        self.assertEqual(sorted((p, line, col) for p, line, col, _ in records),
                         [(path, line, 1) for line in expected],
                         {"source": source, "records": records})

    def test_requests_session_constructors_and_saved_methods_have_native_identity(self):
        constructors = (
            ("module", "import requests", "requests.Session"),
            ("factory", "import requests", "requests.session"),
            ("submodule", "import requests.sessions", "requests.sessions.Session"),
            ("direct", "from requests import Session as Builder", "Builder"),
            ("direct-submodule", "from requests.sessions import Session as Builder", "Builder"),
        )
        for name, imports, constructor in constructors:
            with self.subTest(name=name):
                self.check_source(name, imports + "\nFactory = " + constructor
                                  + '\nclient = Factory()\nalias = client\nsaved = alias.get\n'
                                    'saved("https://example.invalid", verify=False, timeout=5)\n', [6])

    def test_requests_per_request_api_methods_preserve_verify_options(self):
        for method, arguments in (
            ("get", '"https://example.invalid"'),
            ("post", '"https://example.invalid"'),
            ("put", '"https://example.invalid"'),
            ("patch", '"https://example.invalid"'),
            ("delete", '"https://example.invalid"'),
            ("head", '"https://example.invalid"'),
            ("options", '"https://example.invalid"'),
            ("request", '"GET", "https://example.invalid"'),
            ("send", "prepared"),
        ):
            with self.subTest(method=method):
                self.check_source("requests-" + method,
                                  'import requests\nclient = requests.Session()\n'
                                  f'client.{method}({arguments}, verify=False, timeout=5)\n', [3])
        self.check_source("requests-chained-constructor",
                          'import requests\nrequests.Session().get("https://example.invalid", '
                          'verify=False, timeout=5)\n', [2])

    def test_requests_send_none_and_default_assignment_differ_from_request_inheritance(self):
        self.check_source("requests-none-operations",
                          'import requests\nclient = requests.Session()\n'
                          'client.get("https://example.invalid", verify=None, timeout=5)\n'
                          'client.request("GET", "https://example.invalid", verify=None, timeout=5)\n'
                          'client.send(prepared, verify=None, timeout=5)\n'
                          'client.verify = None\n', [5, 6])
        self.check_source("requests-captured-send-none",
                          'import requests\ndef local(*args, **kwargs): return None\n'
                          'client = requests.Session()\nsaved = client.send\nclient.send = local\n'
                          'client.send(prepared, verify=None)\n'
                          'saved(prepared, verify=None)\n', [7])

    def test_native_context_managers_and_aiohttp_saved_methods_are_scoped(self):
        self.check_source("requests-with",
                          'from requests import Session\nwith Session() as client:\n'
                          '    client.get("https://example.invalid", verify=False, timeout=5)\n', [3])
        self.check_source("aiohttp-with",
                          'from aiohttp import ClientSession as Session\nasync def fetch():\n'
                          '    async with Session() as client:\n'
                          '        saved = client.get\n'
                          '        await saved("https://example.invalid", ssl=False)\n', [5])
        self.check_source("aiohttp-ws",
                          'import aiohttp\nasync def fetch():\n'
                          '    async with aiohttp.ClientSession() as client:\n'
                          '        await client.ws_connect("wss://example.invalid", ssl=False)\n', [4])

    def test_native_client_families_do_not_borrow_another_options_contract(self):
        self.check_source("native-option-families",
                          'import requests\nimport httpx\nimport aiohttp\n'
                          'first = requests.Session()\nsecond = httpx.Client()\n'
                          'first.get("https://example.invalid", ssl=False, timeout=5)\n'
                          'second.get("https://example.invalid", verify=False)\n'
                          'second.verify = False\n'
                          'async def fetch():\n'
                          '    async with aiohttp.ClientSession() as third:\n'
                          '        await third.get("https://example.invalid", verify=False)\n', [])
        self.check_source("httpx-client-and-transports",
                          'from httpx import Client, AsyncClient, HTTPTransport, AsyncHTTPTransport\n'
                          'Client(verify=False)\nAsyncClient(verify=False)\n'
                          'HTTPTransport(verify=False)\nAsyncHTTPTransport(verify=False)\n',
                          [2, 3, 4, 5])

    def test_boolean_tls_options_survive_numeric_literal_joins(self):
        for initial, alternative in (("0", "False"), ("False", "0")):
            with self.subTest(initial=initial):
                self.check_source("httpx-joined-" + initial,
                                  'import httpx\nflag = ' + initial + '\n'
                                  'if enabled:\n    flag = ' + alternative + '\n'
                                  'httpx.Client(verify=flag)\n', [5])
                self.check_source("aiohttp-joined-" + initial,
                                  'import aiohttp\nasync def fetch():\n'
                                  '    flag = ' + initial + '\n'
                                  '    if enabled:\n        flag = ' + alternative + '\n'
                                  '    async with aiohttp.ClientSession() as client:\n'
                                  '        await client.get("https://example.invalid", ssl=flag)\n', [7])
        self.check_source("non-boolean-zero",
                          'import httpx\nimport aiohttp\nhttpx.Client(verify=0)\n'
                          'async def fetch():\n    async with aiohttp.ClientSession() as client:\n'
                          '        await client.get("https://example.invalid", ssl=0)\n', [])

    def test_unary_tls_options_preserve_numeric_types(self):
        for initial, alternative in (("+0.0", "-0"), ("-0", "+0.0")):
            with self.subTest(initial=initial):
                self.check_source("ssl-unary-joined-" + ("float" if initial == "+0.0" else "int"),
                                  'import ssl\ncontext = ssl.create_default_context()\n'
                                  'context.check_hostname = False\n'
                                  'flag = ' + initial + '\n'
                                  'if enabled:\n    flag = ' + alternative + '\n'
                                  'context.verify_mode = flag\n', [3, 7])
        self.check_source("unary-boolean-is-int",
                          'import httpx\nhttpx.Client(verify=+False)\n'
                          'httpx.Client(verify=-False)\n', [])

    def test_response_objects_and_arbitrary_receivers_have_no_client_identity(self):
        self.check_source("responses-and-lookalikes",
                          'import requests\nimport ssl\n'
                          'response = requests.get("https://example.invalid", timeout=5)\n'
                          'response.verify = False\n'
                          'response.get("key", verify=False)\n'
                          'other.check_hostname = False\nother.verify_mode = ssl.CERT_NONE\n'
                          'other.get("key", verify=False)\n', [])
        self.check_source("unimported-spellings",
                          'requests.get("https://example.invalid", verify=False)\n'
                          'httpx.Client(verify=False)\n'
                          'ssl._create_unverified_context()\n', [])
        self.check_source("relative-import",
                          'from . import requests\nrequests.get("key", verify=False)\n', [])

    def test_module_constructor_and_client_overrides_preserve_captured_callables(self):
        self.check_source("captured-constructor",
                          'import requests\ndef local(*args, **kwargs): return None\n'
                          'Factory = requests.Session\nrequests.Session = local\n'
                          'client = Factory()\nclient.get("https://example.invalid", verify=False)\n'
                          'other = requests.Session()\nother.get("key", verify=False)\n', [6])
        self.check_source("captured-method",
                          'import requests\ndef local(*args, **kwargs): return "cached"\n'
                          'client = requests.Session()\nsaved = client.get\nalias = client\n'
                          'alias.get = local\nclient.get("key", verify=False)\n'
                          'saved("https://example.invalid", verify=False, timeout=5)\n', [8])
        self.check_source("captured-module-call",
                          'from requests import get\nimport requests\n'
                          'def local(*args, **kwargs): return None\n'
                          'requests.get = local\nrequests.get("key", verify=False)\n'
                          'get("https://example.invalid", verify=False, timeout=5)\n', [6])

    def test_local_rebindings_and_foreign_imports_remove_native_identity(self):
        self.check_source("client-rebound",
                          'import requests\nclient = requests.Session()\n'
                          'client = local_client\nclient.get("key", verify=False)\n', [])
        self.check_source("module-rebound",
                          'import requests\nrequests = local_api\n'
                          'client = requests.Session()\nclient.get("key", verify=False)\n'
                          'requests.get("key", verify=False)\n', [])
        self.check_source("foreign-module",
                          'import local_api as requests\nclient = requests.Session()\n'
                          'client.get("key", verify=False)\nrequests.get("key", verify=False)\n', [])

    def test_function_class_and_lambda_bindings_do_not_leak(self):
        self.check_source("parameter-shadows",
                          'import requests\nclient = requests.Session()\n'
                          'def fetch(client, requests):\n'
                          '    client.get("key", verify=False)\n'
                          '    requests.get("key", verify=False)\n'
                          'first = lambda **client: client.get("key", verify=False)\n'
                          'second = lambda *requests: requests.get("key", verify=False)\n', [])
        self.check_source("function-local-before-store",
                          'import requests\ndef fetch():\n'
                          '    requests.get("key", verify=False)\n'
                          '    requests = local_api\n', [])
        self.check_source("separate-functions",
                          'import requests\ndef fetch():\n'
                          '    client = requests.Session()\n'
                          '    client.get("https://example.invalid", verify=False)\n'
                          'def unrelated(client):\n'
                          '    client.get("key", verify=False)\n', [4])
        self.check_source("class-is-not-method-enclosing-scope",
                          'import requests\nclass Wrapper:\n'
                          '    client = requests.Session()\n'
                          '    def fetch(self):\n'
                          '        client.get("key", verify=False)\n', [])

    def test_class_comprehensions_separate_first_iterable_and_body_scopes(self):
        expressions = (
            '[requests.get("https://example.invalid", verify=False) for item in items]',
            '{requests.get("https://example.invalid", verify=False) for item in items}',
            '{item: requests.get("https://example.invalid", verify=False) for item in items}',
            '(requests.get("https://example.invalid", verify=False) for item in items)',
        )
        for index, expression in enumerate(expressions):
            with self.subTest(kind=index):
                self.check_source("class-only-import-" + str(index),
                                  'requests = local_api\nclass Scope:\n    import requests\n'
                                  '    values = ' + expression + '\n', [])
                self.check_source("module-only-import-" + str(index),
                                  'import requests\nclass Scope:\n    requests = local_api\n'
                                  '    values = ' + expression + '\n', [4])
        self.check_source("class-first-iterable",
                          'requests = local_api\nclass Scope:\n    import requests\n'
                          '    values = [item for item in requests.get("https://example.invalid", verify=False)]\n',
                          [4])
        self.check_source("class-later-iterable",
                          'import requests\nclass Scope:\n    requests = local_api\n'
                          '    values = [value for item in items for value in '
                          'requests.get("https://example.invalid", verify=False)]\n', [4])

    def test_comprehension_targets_are_local_before_later_iterables(self):
        class RecordingAPI:
            def __init__(self):
                self.calls = 0

            def get(self, *args, **kwargs):
                self.calls += 1
                return (0,)

        expressions = (
            '[item for item in (0,) for requests in requests.get("https://example.invalid", verify=False)]',
            '{item for item in (0,) for requests in requests.get("https://example.invalid", verify=False)}',
            '{item: item for item in (0,) for requests in requests.get("https://example.invalid", verify=False)}',
            'list(item for item in (0,) for requests in requests.get("https://example.invalid", verify=False))',
            '[item for item in (0,) if requests.get("https://example.invalid", verify=False) for requests in (0,)]',
            '[item for item in (0,) for (requests, extra) in requests.get("https://example.invalid", verify=False)]',
        )
        for index, expression in enumerate(expressions):
            for in_class in (False, True):
                with self.subTest(kind=index, in_class=in_class):
                    body = ('class Scope:\n    values = ' if in_class else 'values = ') + expression + '\n'
                    self.check_source(f"comprehension-local-{index}-{in_class}", 'import requests\n' + body, [])
                    api = RecordingAPI()
                    with self.assertRaises(UnboundLocalError):
                        exec(compile(body, "<tls-comprehension-witness>", "exec"), {"requests": api})
                    self.assertEqual(api.calls, 0)
        body = 'values = [requests for requests in requests.get("https://example.invalid", verify=False)]\n'
        self.check_source("comprehension-first-iterable-outer", 'import requests\n' + body, [2])
        api = RecordingAPI()
        exec(compile(body, "<tls-comprehension-first-witness>", "exec"), {"requests": api})
        self.assertEqual(api.calls, 1)

    def test_conditional_native_alternatives_and_literal_unreachable_branch(self):
        self.check_source("conditional-client",
                          'import requests\nif enabled:\n    client = requests.Session()\n'
                          'else:\n    client = local_client\n'
                          'client.get("https://example.invalid", verify=False)\n', [6])
        self.check_source("conditional-method",
                          'import requests\ndef local(*args, **kwargs): return None\n'
                          'client = requests.Session()\nif enabled:\n    client.get = local\n'
                          'client.get("https://example.invalid", verify=False)\n', [6])
        self.check_source("literal-dead-branch",
                          'import requests\nif False:\n'
                          '    requests.Session().get("https://example.invalid", verify=False)\n', [])
        self.check_source("literal-dead-loop",
                          'import requests\nwhile False:\n'
                          '    requests.Session().get("https://example.invalid", verify=False)\n', [])
        self.check_source("literal-dead-loop-else",
                          'import requests\nwhile False:\n'
                          '    requests.Session().get("https://example.invalid", verify=False)\n'
                          'else:\n    requests.Session().get("https://example.invalid", verify=False)\n', [5])

    def test_scalar_options_are_captured_before_later_argument_effects(self):
        self.check_source("captured-options",
                          'import requests\nclient = requests.Session()\nflag = False\n'
                          'client.get("https://example.invalid", verify=flag, '
                          'allow_redirects=(flag := True), timeout=5)\n'
                          'client.get("https://example.invalid", verify=flag, '
                          'allow_redirects=(flag := False), timeout=5)\n', [4])
        self.check_source("saved-cert-constant",
                          'import ssl\nfrom ssl import CERT_NONE as disabled\n'
                          'context = ssl.create_default_context()\n'
                          'context.check_hostname = False\ncontext.verify_mode = disabled\n', [4, 5])

    def test_context_properties_and_global_factory_overrides_require_native_owners(self):
        self.check_source("ssl-context-alias",
                          'import ssl\nFactory = ssl.create_default_context\n'
                          'context = Factory()\nalias = context\n'
                          'alias.check_hostname = False\nalias.verify_mode = ssl.CERT_NONE\n',
                          [5, 6])
        self.check_source("ssl-factory-alias",
                          'from ssl import _create_unverified_context as factory\n'
                          'import ssl\nsaved = factory\nfactory = local_factory\n'
                          'saved()\nssl._create_default_https_context = saved\n', [5, 6])
        self.check_source("fake-context",
                          'import ssl\nssl = local_ssl\ncontext = ssl.SSLContext()\n'
                          'context.check_hostname = False\ncontext.verify_mode = 0\n'
                          'ssl._create_default_https_context = ssl._create_unverified_context\n', [])

    def test_cert_names_and_ca_paths_keep_native_types(self):
        self.check_source("quoted-ca-paths",
                          'import requests\nimport httpx\nclient = requests.Session()\n'
                          'client.get("https://example.invalid", verify="false", timeout=5)\n'
                          'httpx.Client(verify="off")\n', [])
        self.check_source("requests-false-values",
                          'import requests\nclient = requests.Session()\n'
                          'client.get("https://example.invalid", verify=0, timeout=5)\n'
                          'client.get("https://example.invalid", verify="", timeout=5)\n'
                          'client.get("https://example.invalid", verify=None, timeout=5)\n'
                          'client.get("https://example.invalid", verify=0j, timeout=5)\n'
                          'client.get("https://example.invalid", verify=b"", timeout=5)\n', [3, 4, 6, 7])
        self.check_source("urllib3-cert-names",
                          'import ssl\nimport urllib3\nfrom urllib3 import PoolManager as Pool\n'
                          'Pool(cert_reqs="CERT_NONE")\n'
                          'urllib3.ProxyManager("http://proxy.invalid", cert_reqs=ssl.CERT_NONE)\n'
                          'Pool(assert_hostname=False)\n', [4, 5, 6])
        self.check_source("secure-options",
                          'import ssl\nimport requests\nimport httpx\nimport urllib3\n'
                          'client = requests.Session()\nclient.verify = True\n'
                          'client.get("https://example.invalid", verify=True, timeout=5)\n'
                          'httpx.Client(verify=True)\nurllib3.PoolManager(cert_reqs=ssl.CERT_REQUIRED)\n'
                          'context = ssl.create_default_context()\ncontext.check_hostname = True\n', [])

    def test_ssl_hostname_policy_uses_native_literal_truthiness(self):
        import ssl

        for index, value in enumerate((False, 0, 0.0, "", b"", None,
                                       True, 1, "false", "0", "off", "no")):
            with self.subTest(value=value, type=type(value).__name__):
                context = ssl.create_default_context()
                context.check_hostname = value
                enabled = context.check_hostname
                self.assertIs(enabled, bool(value))
                source = ('import ssl\ncontext = ssl.create_default_context()\n'
                          f'context.check_hostname = {value!r}\n')
                self.check_source("ssl-hostname-literal-" + str(index), source,
                                  [] if enabled else [3])

    def test_deletion_aliases_and_independent_clients_preserve_ownership(self):
        self.check_source("separate-client-methods",
                          'import requests\ndef local(*args, **kwargs): return None\n'
                          'first = requests.Session()\nsecond = requests.Session()\n'
                          'first.get = local\nfirst.get("key", verify=False)\n'
                          'second.get("https://example.invalid", verify=False)\n', [7])
        self.check_source("deleted-binding",
                          'import requests\nclient = requests.Session()\nsaved = client.get\n'
                          'del client\nclient.get("key", verify=False)\n'
                          'saved("https://example.invalid", verify=False)\n', [6])

    def test_exact_rule_suppression_and_lexical_decoys_remain_independent(self):
        self.check_source("suppression",
                          'import requests\nclient = requests.Session()\n'
                          'client.get("https://example.invalid", verify=False)  # ubs:ignore[py.security.tls-verification]\n'
                          'client.get("https://example.invalid", verify=False)  # ubs:ignore[py.security.http-timeout]\n',
                          [4])
        self.check_source("decoys",
                          'import requests\n# requests.get("x", verify=False)\n'
                          'example = \'requests.Session().get("x", verify=False)\'\n', [])

    def test_existing_explicit_tls_fixtures_retain_real_configuration_sites(self):
        self.check_source("existing-buggy",
                          (PY_SECURITY / "tls_verification_buggy.py").read_text(encoding="utf-8"),
                          [12, 13, 16, 18, 19, 20, 22, 23, 25, 26, 27, 28, 29, 36])
        self.check_source("existing-clean",
                          (PY_SECURITY / "tls_verification_clean.py").read_text(encoding="utf-8"), [])

    @unittest.skipUnless(importlib.util.find_spec("requests"), "native Requests witness requires requests")
    def test_native_requests_options_and_saved_method_witness_without_network(self):
        import requests

        observed = []

        class Capture(requests.adapters.BaseAdapter):
            def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
                observed.append(verify)
                response = requests.Response()
                response.status_code = 200
                response._content = b"ok"
                response.url = request.url
                response.request = request
                return response

            def close(self):
                pass

        with requests.Session() as client:
            client.trust_env = False
            client.mount("https://", Capture())
            flag = False
            client.get("https://example.invalid", verify=flag,
                       allow_redirects=(flag := True), timeout=5)
            client.get("https://example.invalid", verify=flag,
                       allow_redirects=(flag := False), timeout=5)
            saved = client.get
            alias = client
            alias.get = lambda *args, **kwargs: "local"
            self.assertEqual(client.get("local-key", verify=False), "local")
            self.assertEqual(saved("https://example.invalid", verify=False, timeout=5).text, "ok")
            client.verify = False
            client.request("GET", "https://example.invalid", timeout=5)
            client.verify = True
            client.request("GET", "https://example.invalid", verify=None, timeout=5)
            prepared = requests.Request("GET", "https://example.invalid").prepare()
            client.send(prepared, timeout=5)
            client.send(prepared, verify=None, timeout=5)
            saved_send = client.send
            client.send = lambda *args, **kwargs: "local"
            self.assertEqual(client.send(prepared, verify=None), "local")
            saved_send(prepared, verify=None, timeout=5)
            client.send = saved_send
            client.verify = None
            client.request("GET", "https://example.invalid", timeout=5)
        self.assertEqual(observed, [False, True, False, False, True, True, None, None, None])
        adapter = requests.adapters.HTTPAdapter()
        for option in (False, 0, 0j, "", b"", None):
            connection = SimpleNamespace()
            adapter.cert_verify(connection, "https://example.invalid", option, None)
            self.assertEqual(connection.cert_reqs, "CERT_NONE")
        adapter.close()
        (self.root / "requests-native-witness.json").write_text(json.dumps({
            "version": requests.__version__, "verification_options": observed,
        }, indent=2), encoding="utf-8")

    @unittest.skipUnless(importlib.util.find_spec("httpx"), "native HTTPX witness requires httpx")
    def test_native_httpx_verification_is_client_or_transport_configuration(self):
        import httpx
        import inspect
        import ssl

        with httpx.HTTPTransport(verify=False) as transport:
            context = transport._pool._ssl_context
            self.assertEqual(context.verify_mode, ssl.CERT_NONE)
            self.assertIs(context.check_hostname, False)
        with httpx.Client(verify=False, trust_env=False) as client:
            context = client._transport._pool._ssl_context
            self.assertEqual(context.verify_mode, ssl.CERT_NONE)
            self.assertIs(context.check_hostname, False)
            self.assertNotIn("verify", inspect.signature(client.get).parameters)
            with self.assertRaises(TypeError):
                client.get("https://example.invalid", verify=False)
        (self.root / "httpx-native-witness.json").write_text(json.dumps({
            "version": httpx.__version__, "verify_mode": int(ssl.CERT_NONE),
            "client_request_accepts_verify": False,
        }, indent=2), encoding="utf-8")

    @unittest.skipUnless(importlib.util.find_spec("aiohttp"), "native aiohttp witness requires aiohttp")
    def test_native_aiohttp_saved_request_ssl_witness_without_network(self):
        import aiohttp
        import asyncio

        class ObservedBeforeNetwork(Exception):
            pass

        observed = []

        async def witness():
            async with aiohttp.ClientSession() as client:
                async def intercept_connection(request, *, traces, timeout):
                    observed.append(request.ssl)
                    raise ObservedBeforeNetwork

                client.connector.connect = intercept_connection
                saved = client.get
                client.get = lambda *args, **kwargs: "local"
                self.assertEqual(client.get("local-key", ssl=False), "local")
                for value in (False, True):
                    with self.assertRaises(ObservedBeforeNetwork):
                        await saved("https://example.invalid", ssl=value)

        asyncio.run(witness())
        self.assertEqual(observed, [False, True])
        (self.root / "aiohttp-native-witness.json").write_text(json.dumps({
            "version": aiohttp.__version__, "request_ssl_options": observed,
        }, indent=2), encoding="utf-8")

    def public_scan(self, source, *, surface, format_, cache, label, skip_security=False, expected_cache=None):
        output = self.root / label
        output.mkdir()
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("UBS_", "XDG_"))}
        env.update({"UBS_KEEP_TEMP": "1", "UBS_NO_AUTO_UPDATE": "1",
                    "UBS_CACHE_DIR": str(cache), "ENABLE_UV_TOOLS": "0", "UBS_PROFILE": "1",
                    "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(output),
                    "UBS_ALLOW_UNVERIFIED_HELPERS": "0", "UBS_ALLOW_PARTIAL": "0"})
        categories = [str(n) for n in range(1, 26) if n != (1 if skip_security else 7)]
        entry = REPO_ROOT / ("ubs" if surface == "runner" else "modules/ubs-python.sh")
        command = [str(entry), "--ci", "--fail-on-warning", "--no-color",
                   f"--format={format_}", "--skip=" + ",".join(categories)]
        if surface == "runner":
            command.append("--only=python")
        command.append(str(source))
        started = time.monotonic()
        proc = subprocess.run(command, text=True, capture_output=True, cwd=self.root,
                              env=env, timeout=90)
        (output / "stdout.log").write_text(proc.stdout, encoding="utf-8")
        (output / "stderr.log").write_text(proc.stderr, encoding="utf-8")
        (output / "command.json").write_text(json.dumps({
            "command": command, "elapsed_s": time.monotonic() - started,
            "exit": proc.returncode, "python": sys.executable, "python_version": sys.version,
            "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "entry_sha256": hashlib.sha256(entry.read_bytes()).hexdigest(),
            "detector_sha256": hashlib.sha256((HELPERS_DIR / "ubs_core/py_detectors/tls_verification.py").read_bytes()).hexdigest(),
            "binding_engine_sha256": hashlib.sha256((HELPERS_DIR / "ubs_core/py_detectors/http_timeout.py").read_bytes()).hexdigest(),
            "environment": {key: value for key, value in env.items() if key.startswith(("UBS_", "XDG_"))},
        }, indent=2), encoding="utf-8")
        context = f"{command!r}\nexit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        self.assertIn(proc.returncode, (0, 1), context)
        doc = json.loads(proc.stdout)
        if format_ == "json":
            self.assertEqual(doc["status"], "ok", context)
            rule_key = "rule_id" if surface == "runner" else "rule"
            target_rows = [row for row in doc.get("findings", []) if row[rule_key] == self.RULE]
            self.assertTrue(all(row["severity"] == "critical" for row in target_rows), context)
            if surface == "runner":
                sites = sorted((Path(row["file"]), row["line"]) for row in target_rows)
                self.assertTrue(all(row["col"] == 1 for row in target_rows), context)
                self.assertEqual(doc.get("failed_modules", []), [], context)
            else:
                sites = sorted((Path(sample["file"]), sample["line"])
                               for row in target_rows for sample in row["samples"])
                self.assertEqual(sum(row["count"] for row in target_rows), len(sites), context)
            totals = doc["totals"] if surface == "runner" else doc
            self.assertEqual(totals["critical"], len(sites), context)
            self.assertEqual(totals["warning"], 0, context)
            self.assertEqual(totals["files"], 1, context)
            if expected_cache is not None:
                scanner = next(s for s in doc["scanners"] if s["language"] == "python") if surface == "runner" else doc
                profile = scanner["extras"]["profile"]
                self.assertEqual((profile["cache_hits"], profile["cache_misses"]), expected_cache, context)
        else:
            self.assertEqual(doc["version"], "2.1.0", context)
            rows = [row for run in doc["runs"] for row in run.get("results", [])]
            sites = []
            for row in rows:
                if row["ruleId"] != self.RULE:
                    continue
                self.assertEqual(row["level"], "error", context)
                location = row["locations"][0]["physicalLocation"]
                self.assertEqual(location["region"]["startColumn"], 1, context)
                sites.append((sarif_location_path(location["artifactLocation"]["uri"], source.parent),
                              location["region"]["startLine"]))
            sites.sort()
            self.assertEqual(sum(row.get("level") in {"warning", "error"} for row in rows), len(sites), context)
            for run in doc["runs"]:
                for invocation in run.get("invocations", []):
                    self.assertIs(invocation["executionSuccessful"], True, context)
        self.assertEqual(proc.returncode, int(bool(sites)), context)
        return sites

    @unittest.skipUnless(os.environ.get("UBS_RUN_TLS_RECEIVER_E2E") == "1",
                         "set UBS_RUN_TLS_RECEIVER_E2E=1 for real module/runner qualification")
    def test_public_loop_carried_tls_client_in_json_and_sarif(self):
        for count, expected in ((2, [5]), (1, [])):
            source = self.root / ("public-loop-tls-" + str(count) + ".py")
            source.write_text('import requests\ndef local(*args, **kwargs): return None\n'
                              f'selected = local\nfor retry in range({count}):\n'
                              '    selected("https://example.invalid", verify=False, timeout=5)\n'
                              '    selected = requests.get\n', encoding="utf-8")
            combinations = ((surface, format_) for surface in ("module", "runner")
                            for format_ in ("json", "sarif")) if count == 2 else (("runner", "json"),)
            for surface, format_ in combinations:
                label = f"tls-receivers-loop-{count}-{surface}-{format_}"
                with self.subTest(label=label):
                    self.assertEqual(self.public_scan(source, surface=surface, format_=format_,
                                                     cache=self.root / (label + "-cache"), label=label),
                                     [(source, line) for line in expected])

    @unittest.skipUnless(os.environ.get("UBS_RUN_TLS_RECEIVER_E2E") == "1",
                         "set UBS_RUN_TLS_RECEIVER_E2E=1 for real module/runner qualification")
    def test_public_module_runner_native_tls_locations_formats_and_category_selection(self):
        for value, expected in (("False", [3]), ("True", [])):
            source = self.root / ("public-" + value + ".py")
            source.write_text('from requests import Session\nwith Session() as client:\n'
                              f'    client.get("https://example.invalid", verify={value}, timeout=5)\n',
                              encoding="utf-8")
            for surface in ("module", "runner"):
                for format_ in ("json", "sarif"):
                    label = f"tls-receivers-{surface}-{format_}-{value}"
                    with self.subTest(label=label):
                        actual = self.public_scan(source, surface=surface, format_=format_,
                                                  cache=self.root / (label + "-cache"), label=label)
                        self.assertEqual(actual, [(source, line) for line in expected])
        source = self.root / "public-False.py"
        for format_ in ("json", "sarif"):
            label = "tls-receivers-category-skipped-" + format_
            self.assertEqual(self.public_scan(source, surface="runner", format_=format_,
                                             cache=self.root / (label + "-cache"), label=label,
                                             skip_security=True), [])

    @unittest.skipUnless(os.environ.get("UBS_RUN_TLS_RECEIVER_E2E") == "1",
                         "set UBS_RUN_TLS_RECEIVER_E2E=1 for real module/runner qualification")
    def test_public_repeated_edits_and_exact_suppression_preserve_tls_results(self):
        source = self.root / "public-changing.py"
        prefix = 'import requests\nclient = requests.Session()\n'
        cache = self.root / "public-changing-cache"
        for label, statement, expected in (
            ("cold", 'client.get("https://example.invalid", verify=False, timeout=5)', [3]),
            ("repeat", 'client.get("https://example.invalid", verify=False, timeout=5)', [3]),
            ("repaired", 'client.get("https://example.invalid", verify=True, timeout=5)', []),
            ("suppressed", 'client.get("https://example.invalid", verify=False, timeout=5)  # ubs:ignore[py.security.tls-verification]', []),
            ("other-rule", 'client.get("https://example.invalid", verify=False, timeout=5)  # ubs:ignore[py.security.http-timeout]', [3]),
        ):
            source.write_text(prefix + statement + "\n", encoding="utf-8")
            with self.subTest(label=label):
                actual = self.public_scan(source, surface="runner", format_="json", cache=cache,
                                          label="tls-receivers-edit-" + label,
                                          expected_cache=(1, 0) if label == "repeat" else (0, 1))
                self.assertEqual(actual, [(source, line) for line in expected])


if __name__ == "__main__":
    unittest.main()
