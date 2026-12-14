"""K4 Unix transport, cache correctness, and actual one-shot parity tests."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import hashlib
import json
import os
import re
import shlex
from pathlib import Path
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
DAEMON = ROOT / 'ubs-daemon'
loader = importlib.machinery.SourceFileLoader('ubs_daemon', str(DAEMON))
spec = importlib.util.spec_from_loader(loader.name, loader)
daemon = importlib.util.module_from_spec(spec)
loader.exec_module(daemon)

# Deliberately a protocol double; real scanner cases are in RealScannerTests.
SCANNER = '''#!/usr/bin/env python3
import json, os, pathlib, sys, time
args = sys.argv[1:]
files = args[args.index('--') + 1:]
with open(os.environ['SCAN_COUNT'], 'a') as out: out.write('scan\\n')
if os.environ.get('SCAN_SLEEP'): time.sleep(float(os.environ['SCAN_SLEEP']))
while os.environ.get('SCAN_GATE') and not pathlib.Path(os.environ['SCAN_GATE']).exists(): time.sleep(0.01)
records = [(p, pathlib.Path(p).read_text()) for p in files]
code = 1 if any('BUG' in text for _, text in records) else 0
if os.environ.get('SCAN_ERROR'): code = 2
code = int(os.environ.get('SCAN_STATUS', code))
print(json.dumps({'files': records, 'args': args, 'cwd': os.getcwd()}))
print('scanner diagnostics', file=sys.stderr)
sys.exit(code)
'''


@unittest.skipUnless(os.name == 'posix', 'Unix sockets and uid authentication require POSIX')
class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='ubs-d-')
        self.addCleanup(self.tmp.cleanup)
        # The daemon keys its socket by the canonical --repo; TMPDIR may sit
        # behind a symlink (macOS /var/folders), so peers use canonical paths.
        self.work = Path(self.tmp.name).resolve()
        self.root = self.work / 'project'
        self.root.mkdir()
        self.runtime = self.work / 'run'
        self.runtime.mkdir(mode=0o700)
        self.home = self.work / 'home'
        self.home.mkdir()
        self.scanner = self.work / 'scanner'
        self.scanner.write_text(SCANNER)
        self.scanner.chmod(0o755)
        (self.work / 'modules').mkdir()
        self.source = self.root / 'a.py'
        self.source.write_text('clean')
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('UBS_', 'GIT_', 'XDG_', 'CLAUDE_', 'SCAN_'))
                    and key not in {'ENABLE_UV_TOOLS', 'UV_TOOLS'}}
        # GH #166: the daemon refuses Unix socket paths over 100 bytes, so an
        # absolute runtime below a long TMPDIR failed before any behavior ran.
        # Every peer here runs in project/, so the private runtime is '../run'.
        previous = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        self.env.update(XDG_RUNTIME_DIR=os.path.join(os.pardir, 'run'), HOME=str(self.home),
                        XDG_CONFIG_HOME=str(self.home / '.config'), XDG_CACHE_HOME=str(self.work / 'cache'),
                        SCAN_COUNT=str(self.work / 'count'), PYTHONDONTWRITEBYTECODE='1', UBS_NO_AUTO_UPDATE='1',
                        ENABLE_UV_TOOLS='0')
        self.environment = patch.dict(os.environ, self.env, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)

    def request(self, paths=None, **updates):
        value = {'protocol': 1, 'op': 'scan', 'root': str(self.root), 'scanner': str(self.scanner),
                 'environment': daemon.environment_key(), 'paths': ['a.py'] if paths is None else paths, 'format': 'json'}
        value.update(updates)
        return value

    def start(self, *extra, scanner=None):
        process = subprocess.Popen([sys.executable, str(DAEMON), 'serve', '--repo', str(self.root),
                                    '--scanner', str(scanner or self.scanner), *extra],
                                   env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def cleanup():
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)
        self.addCleanup(cleanup)
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if process.poll() is not None:
                self.fail('Daemon startup failed: ' + process.communicate()[1])
            try:
                result = daemon.request_service(self.root, {'protocol': 1, 'root': str(self.root), 'op': 'status'}, 1)
                if result.get('status') == 'ready':
                    return process
            except (OSError, daemon.ServiceError):
                pass
            time.sleep(0.02)
        self.fail('Daemon failed to become ready')

    def cli(self, command='client', *extra, scanner=None, env=None):
        return subprocess.run([sys.executable, str(DAEMON), command, '--repo', str(self.root),
                               '--scanner', str(scanner or self.scanner), *extra],
                              env=env or self.env, capture_output=True, text=True, timeout=60)

    def test_socket_permissions_and_peer_identity(self):
        self.start()
        path = daemon.socket_path(self.root)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(path))
            self.assertEqual(daemon.peer_uid(client), os.getuid())

    def test_rejects_outside_paths_and_symlink_escapes(self):
        outside = self.work / 'outside.py'
        outside.write_text('BUG')
        (self.root / 'escape.py').symlink_to(outside)
        for paths in ([str(outside)], ['../outside.py'], ['escape.py'], ['.']):
            with self.subTest(paths=paths), self.assertRaises(daemon.ServiceError):
                self.service.handle(self.request(paths))
        self.assertFalse(Path(self.env['SCAN_COUNT']).exists())

    def test_invalid_request_does_not_crash_daemon(self):
        self.start()
        for update in ({'op': []}, {'protocol': True}, {'paths': []}, {'format': []},
                       {'paths': ['\0']}, {'fail_on_warning': 1}, {'args': ['--update']}):
            with self.subTest(update=update):
                result = daemon.request_service(self.root, self.request(**update), 3)
                self.assertEqual(result['exit_code'], 2)
        self.assertEqual(self.cli('status').returncode, 0)

    def test_framing_is_bounded_and_rejects_partial_messages(self):
        self.start()
        for body in (struct.pack('!I', daemon.MAX_REQUEST + 1), struct.pack('!I', 3) + b'{'):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(4)
                client.connect(str(daemon.socket_path(self.root)))
                client.sendall(body)
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(daemon.receive(client, daemon.MAX_RESPONSE)['exit_code'], 2)
        self.assertEqual(self.cli('status').returncode, 0)

    def test_second_daemon_cannot_steal_live_socket(self):
        process = self.start()
        second = self.cli('serve', '--idle-timeout', '0.1')
        self.assertEqual(second.returncode, 2)
        self.assertIsNone(process.poll())
        self.assertEqual(self.cli('status').returncode, 0)

    def test_non_socket_and_unsafe_directory_are_not_overwritten(self):
        path = daemon.socket_path(self.root, create=True)
        path.write_text('preserve me')
        self.assertEqual(self.cli('serve').returncode, 2)
        self.assertEqual(path.read_text(), 'preserve me')
        path.parent.chmod(0o777)  # ubs:ignore[py.security.file-permissions] Deliberate unsafe-directory refusal fixture; the next assertion requires rejection.
        self.assertEqual(self.cli('status').returncode, 2)

    def test_stale_socket_is_recovered_under_lock(self):
        path = daemon.socket_path(self.root, create=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
            stale.bind(str(path))
        self.start()
        self.assertEqual(self.cli('status').returncode, 0)

    def test_idle_shutdown_and_stop_remove_only_owned_socket(self):
        process = self.start('--idle-timeout', '0.2')
        process.wait(timeout=5)
        self.assertFalse(daemon.socket_path(self.root).exists())
        process = self.start()
        self.assertEqual(self.cli('stop').returncode, 0)
        process.wait(timeout=5)
        self.assertFalse(daemon.socket_path(self.root).exists())

    def test_replaced_repository_is_not_served(self):
        self.root.rename(self.work / 'old-project')
        self.root.mkdir()
        (self.root / 'a.py').write_text('BUG')
        with self.assertRaisesRegex(daemon.ServiceError, 'replaced'):
            self.service.handle(self.request())
        self.assertTrue(self.service.stopping)

    def test_cache_hit_preserves_exact_streams_and_exit_status(self):
        first = self.service.handle(self.request())
        second = self.service.handle(self.request())
        self.assertFalse(first['cached'])
        self.assertTrue(second['cached'])
        for key in ('stdout', 'stderr', 'exit_code'):
            self.assertEqual(first[key], second[key])
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_same_length_edit_with_restored_mtime_invalidates(self):
        self.service.handle(self.request())
        stamp = self.source.stat()
        self.source.write_text('BUG!!')
        os.utime(self.source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        result = self.service.handle(self.request())
        self.assertFalse(result['cached'])
        self.assertEqual(result['exit_code'], 1)

    def test_unselected_dependency_ignore_and_runtime_changes_invalidate(self):
        for path in (self.root / 'other.go', self.root / '.ubsignore', self.work / 'modules' / 'helper.py'):
            with self.subTest(path=path):
                path.write_text('before')
                self.service.handle(self.request())
                path.write_text('after')
                self.assertFalse(self.service.handle(self.request())['cached'])

    def test_external_ast_engine_replacement_invalidates_live_daemon_report(self):
        # The listener, subprocess supervisor and cache are real. The scanner
        # and AST executable are explicit protocol doubles: the selected tool
        # owns the output/exit and replacing it must invalidate that output.
        engine = self.work / 'selected-engine'
        engine.write_text('#!/bin/sh\nprintf "clean\\n"\nexit 0\n')
        engine.chmod(0o755)
        self.scanner.write_text(
            f'#!{sys.executable}\nimport os, subprocess, sys\n'
            'result = subprocess.run([os.environ["UBS_AST_GREP_BIN"]], check=False)\n'
            'sys.exit(result.returncode)\n')
        self.env['UBS_AST_GREP_BIN'] = str(engine)
        with patch.dict(os.environ, {'UBS_AST_GREP_BIN': str(engine)}):
            self.start()
            first = daemon.request_service(self.root, self.request(), 5)
            second = daemon.request_service(self.root, self.request(), 5)
            self.assertEqual((first['exit_code'], first['stdout']), (0, 'clean\n'))
            self.assertFalse(first['cached'])
            self.assertTrue(second['cached'])
            stamp = engine.stat()
            engine.write_text('#!/bin/sh\nprintf "issue\\n"\nexit 1\n')
            os.utime(engine, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            direct = daemon.run_scanner(self.root, self.scanner, [self.source], [], 5)
            current = daemon.request_service(self.root, self.request(), 5)
            self.assertEqual((direct['exit_code'], direct['stdout']), (1, 'issue\n'))
            self.assertFalse(current['cached'])
            for field in ('exit_code', 'stdout', 'stderr'):
                self.assertEqual(current[field], direct[field])

    def test_external_ast_engine_replacement_invalidates_cached_report(self):
        # Exercise the production request/cache/subprocess path directly too:
        # transport is orthogonal to whether the scanner must execute again.
        engine = self.work / 'selected-engine'
        engine.write_text('#!/bin/sh\nprintf "clean\\n"\nexit 0\n')
        engine.chmod(0o755)
        self.scanner.write_text(
            f'#!{sys.executable}\nimport os, subprocess, sys\n'
            'result = subprocess.run([os.environ["UBS_AST_GREP_BIN"]], check=False)\n'
            'sys.exit(result.returncode)\n')
        with patch.dict(os.environ, {'UBS_AST_GREP_BIN': str(engine)}):
            service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
            first = service.handle(self.request())
            second = service.handle(self.request())
            self.assertEqual((first['exit_code'], first['stdout']), (0, 'clean\n'))
            self.assertFalse(first['cached'])
            self.assertTrue(second['cached'])
            stamp = engine.stat()
            engine.write_text('#!/bin/sh\nprintf "issue\\n"\nexit 1\n')
            os.utime(engine, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            direct = daemon.run_scanner(self.root, self.scanner, [self.source], [], 5)
            current = service.handle(self.request())
            self.assertEqual((direct['exit_code'], direct['stdout']), (1, 'issue\n'))
            self.assertFalse(current['cached'])
            for field in ('exit_code', 'stdout', 'stderr'):
                self.assertEqual(current[field], direct[field])

    def test_matching_tool_metadata_cannot_hide_changed_engine_bytes(self):
        # Model a filesystem returning identical timestamps for two writes.
        # Keep real descriptor reads, scanner subprocesses and cache lookups.
        directory = self.work / 'bin'
        directory.mkdir()
        cached = self.work / 'tools' / 'ast-grep' / 'version' / 'platform' / 'ast-grep'
        cached.parent.mkdir(parents=True)
        linked = directory / 'link'
        linked.symlink_to('target')
        cases = (
            (linked, {'UBS_AST_GREP_BIN': '../bin/link'}),
            (directory / 'python-override', {'UBS_PYTHON': 'python-override'}),
            (directory / 'sg', {}),
            (directory / 'ast-grep', {}),
            (cached, {'UBS_TOOLS_DIR': '../tools'}),
        )
        self.scanner.write_text('#!/bin/sh\nexec "$TEST_ENGINE"\n')
        real_stat, real_lstat, real_fstat = os.stat, os.lstat, os.fstat
        for engine, environment in cases:
            environment.update(PATH=str(directory) + os.pathsep + self.env['PATH'],
                               TEST_ENGINE=str(engine))
            with self.subTest(engine=engine), patch.dict(os.environ, environment):
                engine.write_text('#!/bin/sh\necho clean\nexit 0\n')
                engine.chmod(0o755)
                initial = engine.stat()
                def observe(info):
                    return initial if os.path.samestat(info, initial) else info
                service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
                request = self.request()
                before = service.handle(request)
                self.assertEqual((before['exit_code'], before['stdout']), (0, 'clean\n'))
                self.assertTrue(service.handle(request)['cached'])
                engine.write_text('#!/bin/sh\necho issue\nexit 1\n')
                self.assertEqual(initial.st_size, engine.stat().st_size)
                with patch.object(os, 'stat', lambda *a, **kw: observe(real_stat(*a, **kw))), \
                        patch.object(os, 'lstat', lambda *a, **kw: observe(real_lstat(*a, **kw))), \
                        patch.object(os, 'fstat', lambda fd: observe(real_fstat(fd))):
                    actual = service.handle(request)
                    self.assertEqual((actual['cached'], actual['exit_code'], actual['stdout']),
                                     (False, 1, 'issue\n'))
                    self.assertTrue(service.handle(request)['cached'])

    def test_engine_budget_counts_one_payload_across_aliases_and_rejects_overflow(self):
        directory = self.work / 'engines'
        directory.mkdir()
        engine = directory / 'ast-grep'
        engine.write_text('#!/bin/sh\nexit 0\n')
        engine.chmod(0o755)
        (directory / 'sg').symlink_to(engine.name)
        with patch.dict(os.environ, {'PATH': str(directory), 'UBS_AST_GREP_BIN': str(engine)}), \
                patch.object(daemon, 'MAX_ENGINE_BYTES', engine.stat().st_size):
            self.assertIsNotNone(daemon.snapshot(self.root, self.scanner))
            engine.write_text('#!/bin/sh\nexit 10\n')
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))

    def test_engine_reads_are_cancellable_and_refuse_truncated_observations(self):
        engine = self.work / 'selected-engine'
        engine.write_bytes(b'x' * daemon.PARALLEL_ENGINE_BYTES)
        engine.chmod(0o755)
        initial = engine.stat()
        original = os.read
        stop = threading.Event()
        def interrupt(descriptor, size):
            if os.path.samestat(os.fstat(descriptor), initial):
                if stop.is_set():
                    return b''
                stop.set()
            return original(descriptor, size)
        with patch.dict(os.environ, {'UBS_AST_GREP_BIN': str(engine)}), \
                patch.object(os, 'read', interrupt):
            with self.assertRaisesRegex(daemon.ServiceError, 'cancelled'):
                daemon.snapshot(self.root, self.scanner, cancel=stop)
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))

    def test_large_engine_reads_overlap_sources_and_join_before_revalidation(self):
        directory = self.work / 'engines'
        directory.mkdir()
        engine = directory / 'ast-grep'
        engine.write_bytes(b'x' * daemon.PARALLEL_ENGINE_BYTES)
        engine.chmod(0o755)
        (directory / 'sg').symlink_to(engine.name)
        initial, source = engine.stat(), self.source.stat()
        read = os.read
        with patch.dict(os.environ, {'PATH': str(directory), 'UBS_AST_GREP_BIN': str(engine)}):
            with patch.object(daemon, 'PARALLEL_ENGINE_BYTES', initial.st_size + 1):
                serial = daemon.snapshot(self.root, self.scanner)
            self.assertIsNotNone(serial)
            for edit in (False, True):
                started, scanned = threading.Event(), threading.Event()
                received = 0

                def rendezvous(fd, size):
                    nonlocal received
                    info = os.fstat(fd)
                    data = read(fd, size)
                    if os.path.samestat(info, initial):
                        started.set()
                        self.assertTrue(scanned.wait(5), 'engine blocked source traversal')
                        received += len(data)
                        if edit and not data:
                            self.source.write_text('changed after source read')
                    elif os.path.samestat(info, source) and not data:
                        self.assertTrue(started.wait(5), 'engine read was never scheduled')
                        scanned.set()
                    return data

                with self.subTest(edit=edit), patch.object(os, 'read', rendezvous):
                    result = daemon.snapshot(self.root, self.scanner)
                    self.assertEqual(received, initial.st_size)
                    self.assertEqual(result, None if edit else serial)

    def test_worker_failure_disables_reuse_and_releases_descriptors(self):
        engine = self.work / 'ast-grep'
        engine.write_bytes(b'x' * daemon.PARALLEL_ENGINE_BYTES)
        engine.chmod(0o755)
        initial, read = engine.stat(), os.read
        descriptors = []

        def fail(fd, size):
            if os.path.samestat(os.fstat(fd), initial):
                descriptors.append(fd)
                raise OSError('read interrupted')
            return read(fd, size)

        with patch.dict(os.environ, {'PATH': str(self.work)}), patch.object(os, 'read', fail):
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))
            self.assertEqual(len(descriptors), 1)
            with self.assertRaises(OSError):
                os.fstat(descriptors[0])

    def test_fallback_ast_engines_participate_in_snapshot(self):
        early, later = self.work / 'early-bin', self.work / 'later-bin'
        early.mkdir()
        later.mkdir()
        # The runner can reject an older first engine and use a later PATH
        # engine or sg alias. Their bytes are outside the source/runtime tree.
        for directory in (early, later):
            for name in ('ast-grep', 'sg'):
                path = directory / name
                path.write_text('#!/bin/sh\nexit 0\n')
                path.chmod(0o755)
        with patch.dict(os.environ, {'PATH': f'{early}{os.pathsep}{later}{os.pathsep}' + self.env['PATH']}):
            for path in (later / 'ast-grep', early / 'sg', later / 'sg'):
                with self.subTest(path=path):
                    before = daemon.snapshot(self.root, self.scanner)
                    self.assertIsNotNone(before)
                    stamp = path.stat()
                    path.write_text('#!/bin/sh\nexit 1\n')
                    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                    after = daemon.snapshot(self.root, self.scanner)
                    self.assertIsNotNone(after)
                    self.assertNotEqual(before, after)

    def test_tool_cache_and_relative_override_participate_in_snapshot(self):
        selected = self.work / 'tool-cache' / 'ast-grep' / '0.45.3' / 'native' / 'ast-grep'
        selected.parent.mkdir(parents=True)
        selected.write_text('#!/bin/sh\nexit 0\n')
        selected.chmod(0o755)
        cases = (
            {'UBS_AST_GREP_BIN': os.path.relpath(selected, self.root)},
            {'UBS_TOOLS_DIR': os.path.relpath(self.work / 'tool-cache', self.root)},
            {'XDG_DATA_HOME': str(self.work / 'data')},
        )
        for index, environment in enumerate(cases):
            with self.subTest(environment=environment), patch.dict(os.environ, environment):
                path = selected
                if index == 2:
                    path = self.work / 'data' / 'ubs' / 'tools' / 'ast-grep' / '0.45.3' / 'native' / 'ast-grep'
                    path.parent.mkdir(parents=True)
                    path.write_text('#!/bin/sh\nexit 0\n')
                    path.chmod(0o755)
                before = daemon.snapshot(self.root, self.scanner)
                self.assertIsNotNone(before)
                path.write_text(f'#!/bin/sh\nexit {index + 2}\n')
                after = daemon.snapshot(self.root, self.scanner)
                self.assertIsNotNone(after)
                self.assertNotEqual(before, after)

    def test_relative_engine_search_uses_served_root_instead_of_daemon_cwd(self):
        directory = self.work / 'external-bin'
        directory.mkdir()
        engine = directory / 'selected'
        engine.write_text('#!/bin/sh\nexit 0\n')
        engine.chmod(0o755)
        original = Path.cwd()
        try:
            os.chdir(self.work)
            with patch.dict(os.environ, {'PATH': '../external-bin' + os.pathsep + self.env['PATH'],
                                         'UBS_AST_GREP_BIN': 'selected'}):
                before = daemon.snapshot(self.root, self.scanner)
                self.assertIsNotNone(before)
                engine.write_text('#!/bin/sh\nexit 1\n')
                after = daemon.snapshot(self.root, self.scanner)
                self.assertIsNotNone(after)
                self.assertNotEqual(before, after)
        finally:
            os.chdir(original)

    def test_explicit_python_and_non_utf8_engine_paths_invalidate(self):
        directory = Path(os.fsdecode(os.fsencode(self.work) + b'/external-\xff'))
        directory.mkdir()
        for name, override in (('python', 'UBS_PYTHON'), ('ast-grep', 'UBS_AST_GREP_BIN')):
            engine = directory / name
            engine.write_text('#!/bin/sh\nexit 0\n')
            engine.chmod(0o755)
            with self.subTest(override=override), patch.dict(os.environ, {
                    override: str(engine), 'PATH': str(directory) + os.pathsep + self.env['PATH']}):
                before = daemon.snapshot(self.root, self.scanner)
                self.assertIsNotNone(before)
                stamp = engine.stat()
                engine.write_text('#!/bin/sh\nexit 1\n')
                os.utime(engine, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                after = daemon.snapshot(self.root, self.scanner)
                self.assertIsNotNone(after)
                self.assertNotEqual(before, after)

    def test_new_path_engine_and_tool_cache_publication_invalidate(self):
        directory = self.work / 'external-bin'
        directory.mkdir()
        tool_base = self.work / 'published-tools'
        with patch.dict(os.environ, {'PATH': str(directory) + os.pathsep + self.env['PATH'],
                                     'UBS_TOOLS_DIR': str(tool_base)}):
            before = daemon.snapshot(self.root, self.scanner)
            self.assertIsNotNone(before)
            engine = directory / 'ast-grep'
            engine.write_text('#!/bin/sh\nexit 0\n')
            engine.chmod(0o755)
            after = daemon.snapshot(self.root, self.scanner)
            self.assertIsNotNone(after)
            self.assertNotEqual(before, after)
            cached = tool_base / 'ast-grep' / '0.45.3' / 'native' / 'ast-grep'
            cached.parent.mkdir(parents=True)
            cached.write_text('#!/bin/sh\nexit 0\n')
            cached.chmod(0o755)
            published = daemon.snapshot(self.root, self.scanner)
            self.assertIsNotNone(published)
            self.assertNotEqual(after, published)

    def test_engine_changed_during_source_observation_refuses_cache(self):
        engine = self.work / 'selected-engine'
        engine.write_text('#!/bin/sh\nexit 0\n')
        engine.chmod(0o755)
        original = Path.lstat
        changed = False
        def observe(path, *args, **kwargs):
            nonlocal changed
            if path == self.source and not changed:
                changed = True
                engine.write_text('#!/bin/sh\nexit 1\n')
            return original(path, *args, **kwargs)
        with patch.dict(os.environ, {'UBS_AST_GREP_BIN': str(engine)}), patch.object(Path, 'lstat', observe):
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))
        self.assertTrue(changed)

    def test_tool_cache_symlinks_and_special_files_refuse_reuse(self):
        external = self.work / 'external-assets'
        external.mkdir()
        targets = (self.work / 'root-link' / 'ast-grep',
                   self.work / 'nested-link' / 'ast-grep' / 'version',
                   self.work / 'special-file' / 'ast-grep' / 'version' / 'ast-grep')
        for index, path in enumerate(targets):
            path.parent.mkdir(parents=True)
            if index < 2:
                path.symlink_to(external, target_is_directory=True)
            else:
                os.mkfifo(path)
            base = self.work / ('root-link', 'nested-link', 'special-file')[index]
            with self.subTest(path=path), patch.dict(os.environ, {'UBS_TOOLS_DIR': str(base)}):
                self.assertIsNone(daemon.snapshot(self.root, self.scanner))
                service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
                self.assertEqual(service.handle(self.request())['exit_code'], 0)
                self.assertFalse(service.handle(self.request())['cached'])

    def test_policy_and_format_are_part_of_cache_key(self):
        self.service.handle(self.request())
        for update in ({'format': 'sarif'}, {'profile': 'strict'}, {'fail_on_warning': True}):
            with self.subTest(update=update):
                self.assertFalse(self.service.handle(self.request(**update))['cached'])

    def test_environment_mismatch_is_not_a_cached_clean_report(self):
        self.service.handle(self.request())
        with patch.dict(os.environ, {'UBS_PROFILE': 'strict'}):
            self.assertIn('unavailable', self.service.handle(self.request()))

    def test_errors_and_concurrent_edits_are_not_cached(self):
        with patch.dict(os.environ, {'SCAN_ERROR': '1'}):
            service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
            self.assertEqual(service.handle(self.request())['exit_code'], 2)
            self.assertFalse(service.handle(self.request())['cached'])
        with patch.object(daemon, 'snapshot', side_effect=['old', 'new', 'new', 'new']):
            service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
            self.assertFalse(service.handle(self.request())['cached'])
            self.assertFalse(service.handle(self.request())['cached'])

    def test_output_timeout_and_cache_memory_are_bounded(self):
        self.scanner.write_text('#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n')
        result = daemon.run_scanner(self.root, self.scanner, [self.source], [], 0.05)
        self.assertEqual(result['exit_code'], 2)
        self.assertIn('timed out', result['stderr'])
        self.scanner.write_text('#!/usr/bin/env python3\nprint("x" * 10000)\n')
        with patch.object(daemon, 'MAX_OUTPUT', 100):
            result = daemon.run_scanner(self.root, self.scanner, [self.source], [], 5)
        self.assertEqual(result['exit_code'], 2)
        self.scanner.write_text(SCANNER)
        self.service.cache_bytes = 1
        self.service.handle(self.request())
        self.assertEqual(self.service.cache_size, 0)

    def test_accepted_partial_cannot_mask_recovery_without_a_source_edit(self):
        # Model a transiently unavailable module. Like the real runner with
        # UBS_ALLOW_PARTIAL=1 it can exit 0 or 1 while retaining partial output.
        state = self.work / 'engine-output'
        self.scanner.write_text('#!/bin/sh\ncat "$ENGINE_OUTPUT"\nexit "$SCAN_STATUS"\n')
        partial = '{"status":"partial","failed_modules":[{"language":"swift"}]}'
        complete = '{"status":"ok","failed_modules":[]}'
        for fmt, failed, healthy in (
            ('json', partial, complete),
            ('jsonl', '{"type":"finding"}\n{"type":"totals","status":"partial","failed_modules":["swift"]}',
             '{"type":"totals","status":"ok","failed_modules":[]}'),
            ('sarif', '{"version":"2.1.0","runs":[{},{"invocations":[{"executionSuccessful":false}]}]}',
             '{"version":"2.1.0","runs":[{"results":[]}]}'),
            ('text', 'Partial run with some findings', 'All scanners completed'),
        ):
            for code in ('0', '1'):
                with self.subTest(format=fmt, code=code), patch.dict(os.environ, {
                        'ENGINE_OUTPUT': str(state), 'UBS_ALLOW_PARTIAL': '1', 'SCAN_STATUS': code}):
                    service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
                    request = self.request(format=fmt)
                    state.write_text(failed + '\n')
                    first = service.handle(request)
                    self.assertEqual((first['exit_code'], first['stdout']), (int(code), failed + '\n'))
                    state.write_text(healthy + '\n')
                    recovered = service.handle(request)
                    self.assertEqual((recovered['cached'], recovered['stdout']), (False, healthy + '\n'))
                    self.assertEqual(service.handle(request)['cached'], fmt != 'text')

    def test_ambiguous_completion_is_not_reusable_when_partial_exits_are_allowed(self):
        for fmt, output in (
            ('json', '{"status":"ok","scanners":[{"status":"partial"}]}'),
            ('json', '{"status":"ok","failed_modules":["kotlin"]}'),
            ('json', '{"status":"ok","module_error":"coverage failed"}'),
            ('jsonl', '{"type":"scanner","status":"ok"}'),
            ('jsonl', '{"type":"scanner","status":"error"}\n{"type":"totals","status":"ok"}'),
            ('jsonl', '{"type":"totals","status":"ok"}\n{"type":"finding"}'),
            ('sarif', '{"version":"2.1.0","runs":[{"invocations":[{}]}]}'),
            ('sarif', '{"version":"2.1.0","runs":[]}'),
            ('json', '{"status":"ok"'),
        ):
            with self.subTest(format=fmt, output=output):
                self.assertFalse(daemon.complete_report(output, fmt))

    def test_no_second_snapshot_for_uncacheable_results(self):
        for result in ({'exit_code': 2, 'stdout': '', 'stderr': 'timeout'},
                       {'exit_code': 1, 'stdout': 'x' * 256, 'stderr': ''}):
            with self.subTest(status=result['exit_code']), \
                    patch.object(daemon, 'snapshot', return_value='same') as observe, \
                    patch.object(daemon, 'run_scanner', return_value=result):
                service = daemon.ScanService(self.root, self.scanner, 10, 128)
                self.assertFalse(service.handle(self.request())['cached'])
                self.assertEqual(observe.call_count, 1)
                self.assertEqual(service.cache_size, 0)

    def test_large_or_special_input_disables_reuse_instead_of_skipping_scan(self):
        with patch.object(daemon, 'MAX_SNAPSHOT', 1):
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))
            self.assertEqual(self.service.handle(self.request())['exit_code'], 0)
        os.mkfifo(self.root / 'pipe')
        self.assertIsNone(daemon.snapshot(self.root, self.scanner))

    def test_invalid_response_cannot_be_reported_as_clean(self):
        with patch.object(daemon, 'request_service', return_value={'protocol': 1}):
            self.assertEqual(daemon.main(['client', '--repo', str(self.root), '--scanner', str(self.scanner), 'a.py']), 2)

    def test_runtime_override_disables_cache_reuse(self):
        with patch.dict(os.environ, {'UBS_MODULE_DIR': str(self.work / 'custom')}):
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))

    def test_external_git_metadata_and_inherited_root_disable_reuse(self):
        with patch.dict(os.environ, {'GIT_INDEX_FILE': '/outside/index'}):
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))
        (self.root / '.git').write_text('gitdir: ../external-metadata\n')
        self.assertIsNone(daemon.snapshot(self.root, self.scanner))
        child = self.root / 'nested'
        child.mkdir()
        self.assertIsNone(daemon.snapshot(child, self.scanner))

    def test_git_config_external_includes_and_excludes_disable_reuse(self):
        git_config = self.home / '.gitconfig'
        for content in ('[include]\npath = /outside/config\n', '[core]\nexcludesFile = /outside/ignore\n',
                        '#' * 65530 + '\n[include]\npath = /outside/config\n'):
            with self.subTest(content=content):
                git_config.write_text(content)
                self.assertIsNone(daemon.snapshot(self.root, self.scanner))

    def test_live_dependency_audits_are_not_reused_as_source_only_reports(self):
        for enabled in (None, '1', '0'):
            environment = dict(os.environ)
            if enabled is None:
                environment.pop('ENABLE_UV_TOOLS', None)
            else:
                environment['ENABLE_UV_TOOLS'] = enabled
            for format_ in (None, 'text', 'json', 'jsonl', 'sarif'):
                with self.subTest(enabled=enabled, format=format_), patch.dict(os.environ, environment, clear=True):
                    service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
                    request = self.request(format=format_)
                    if format_ is None:
                        request.pop('format')
                    self.assertFalse(service.handle(request)['cached'])
                    self.assertEqual(service.handle(request)['cached'], enabled == '0')

    def test_explicit_dependency_manifests_do_not_cache_external_advisories(self):
        # Use an advisory response outside the source snapshot. Updating it
        # changes the scanner response without changing any repository bytes.
        advisory = self.work / 'advisory-response'
        self.scanner.write_text(
            '#!/usr/bin/env python3\n'
            'import pathlib, sys\n'
            f'report = pathlib.Path({str(advisory)!r}).read_text()\n'
            'print(report)\nsys.exit(1 if report == "advisory" else 0)\n')
        names = ('requirements.txt', 'pyproject.toml', 'pylock.toml', 'pylock.linux.toml',
                 'uv.lock', 'Pipfile.lock', 'poetry.lock')
        for name in (*names, 'app.js', 'other.lock', 'somepylock.toml'):
            (self.root / name).write_text('unchanged\n')
        with patch.dict(os.environ, {'ENABLE_UV_TOOLS': '1'}):
            service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
            for paths in ([name] for name in names):
                with self.subTest(paths=paths):
                    request = self.request(paths)
                    advisory.write_text('clean')
                    self.assertEqual(service.handle(request)['exit_code'], 0)
                    advisory.write_text('advisory')
                    refreshed = service.handle(request)
                    self.assertEqual(refreshed['exit_code'], 1)
                    self.assertFalse(refreshed['cached'])
            for paths, reusable in ((['app.js', 'pylock.linux.toml'], False),
                                    (['app.js', 'other.lock', 'somepylock.toml'], True)):
                request = self.request(paths)
                self.assertFalse(service.handle(request)['cached'])
                self.assertEqual(service.handle(request)['cached'], reusable)
        with patch.dict(os.environ, {'ENABLE_UV_TOOLS': '0'}):
            service = daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)
            request = self.request(['requirements.txt'])
            self.assertFalse(service.handle(request)['cached'])
            self.assertTrue(service.handle(request)['cached'])

    def test_directory_inventory_limit_is_bounded(self):
        for index in range(12):
            (self.root / str(index)).write_text('')
        with patch.object(daemon, 'MAX_SNAPSHOT_ENTRIES', 5):
            self.assertIsNone(daemon.snapshot(self.root, self.scanner))

    def test_lifecycle_commands_cannot_silently_ignore_scan_policy(self):
        for option in ('--profile=strict', '--fail-on-warning', '--format=text', '--require-daemon'):
            with self.subTest(option=option), patch.object(daemon, 'serve', return_value=0):
                self.assertEqual(daemon.main(['serve', '--repo', str(self.root),
                                               '--scanner', str(self.scanner), option]), 2)

    def test_client_falls_back_only_when_daemon_is_absent_or_context_differs(self):
        self.assertEqual(self.cli('client', 'a.py').returncode, 0)
        self.assertEqual(self.cli('client', '--require-daemon', 'a.py').returncode, 2)
        self.start()
        result = self.cli('client', 'a.py', env=dict(self.env, UBS_PROFILE='loose'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.cli('client', '../outside.py').returncode, 2)

    def test_client_keeps_newlines_spaces_and_leading_dashes_as_paths(self):
        for name in ('has space.py', 'has\nnewline.py', '--update.py'):
            (self.root / name).write_text('BUG')
        self.start()
        result = self.cli('client', '--', 'has space.py', 'has\nnewline.py', '--update.py')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)['files']), 3)


@unittest.skipUnless(os.name == 'posix', 'Scanner process groups require POSIX')
class ScannerProcessTests(unittest.TestCase):
    setUp = ServiceTests.setUp

    def scan(self, timeout=3, **kwargs):
        return daemon.run_scanner(self.root, self.scanner, [self.source], [], timeout, **kwargs)

    def fork_scanner(self, child_body):
        pidfile = self.work / 'child.pid'
        self.scanner.write_text(
            '#!/usr/bin/env python3\nimport os, pathlib, time\n'
            'child = os.fork()\nif child == 0:\n' +
            ''.join('    ' + line + '\n' for line in child_body.splitlines()) +
            '    os._exit(0)\n' +
            f'pathlib.Path({str(pidfile)!r}).write_text(str(child))\n'
            'print("parent", flush=True)\nos._exit(0)\n')
        def cleanup():
            if pidfile.exists():
                try:
                    os.kill(int(pidfile.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass
        self.addCleanup(cleanup)

    def test_collects_helper_output_after_runner_exits(self):
        self.fork_scanner('time.sleep(0.15)\nprint("helper", flush=True)')
        result = self.scan()
        self.assertEqual(result['exit_code'], 0, result)
        self.assertEqual(result['stdout'], 'parent\nhelper\n')

    def test_inherited_pipes_remain_subject_to_scan_deadline(self):
        self.fork_scanner('time.sleep(30)')
        result = self.scan(timeout=3)
        self.assertTrue((self.work / 'child.pid').exists(), 'helper must start before the deadline')
        self.assertEqual(result['exit_code'], 2, result)
        self.assertIn('timed out', result['stderr'])
        self.assertEqual(result['stdout'], '')

    def test_success_does_not_leave_background_helpers_running(self):
        marker = self.work / 'helper-heartbeat'
        self.fork_scanner('os.close(1)\nos.close(2)\nwhile True:\n'
                          f'    pathlib.Path({str(marker)!r}).write_text(str(time.monotonic_ns()))\n'
                          '    time.sleep(0.02)')
        result = self.scan()
        self.assertEqual(result['exit_code'], 0, result)
        before = marker.read_bytes() if marker.exists() else None
        time.sleep(0.2)
        after = marker.read_bytes() if marker.exists() else None
        self.assertEqual(before, after, 'scanner helper survived a completed request')

    def test_cancellation_interrupts_a_running_scan(self):
        cancelled = threading.Event()
        running = threading.Event()
        def interrupt():
            until = time.monotonic() + 5
            while time.monotonic() < until:
                if Path(self.env['SCAN_COUNT']).exists():
                    running.set()
                    break
                time.sleep(0.01)
            cancelled.set()
        worker = threading.Thread(target=interrupt)
        worker.start()
        self.addCleanup(worker.join)
        with patch.dict(os.environ, {'SCAN_SLEEP': '30'}):
            result = self.scan(timeout=30, cancel=cancelled)
        self.assertTrue(running.is_set(), 'cancellation must exercise a running scanner')
        self.assertEqual(result['exit_code'], 2, result)
        self.assertEqual(result['stdout'], '')
        self.assertIn('cancelled', result['stderr'])

    def test_pre_cancelled_scan_does_not_launch_scanner(self):
        cancelled = threading.Event()
        cancelled.set()
        result = self.scan(cancel=cancelled)
        self.assertEqual(result['exit_code'], 2, result)
        self.assertFalse(Path(self.env['SCAN_COUNT']).exists())

    def test_both_large_streams_and_nonstandard_status_are_preserved(self):
        self.scanner.write_text(
            '#!/usr/bin/env python3\nimport os, sys\n'
            'os.write(1, ("λ\\0" * 100000).encode())\n'
            'os.write(2, b"diagnostic\\n" * 100000)\nsys.exit(7)\n')
        result = self.scan()
        self.assertEqual(result['exit_code'], 7, result['stderr'][:100])
        self.assertEqual(result['stdout'], 'λ\0' * 100000)
        self.assertEqual(result['stderr'], 'diagnostic\n' * 100000)

    def test_output_limit_is_enforced_on_each_pipe(self):
        for descriptor in (1, 2):
            with self.subTest(descriptor=descriptor):
                self.scanner.write_text('#!/usr/bin/env python3\nimport os\n'
                                        f'while True: os.write({descriptor}, b"x" * 65536)\n')
                with patch.object(daemon, 'MAX_OUTPUT', 100):
                    result = self.scan()
                self.assertEqual(result['exit_code'], 2, result)
                self.assertIn('output exceeded', result['stderr'])
                self.assertEqual(result['stdout'], '')


@unittest.skipUnless(os.name == 'posix', 'Responsive transport requires Unix sockets')
class ResponsiveServiceTests(unittest.TestCase):
    setUp = ServiceTests.setUp
    start = ServiceTests.start
    request = ServiceTests.request

    def connect(self, request=None):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(connection.close)
        connection.settimeout(10)
        connection.connect(str(daemon.socket_path(self.root)))
        if request is not None:
            daemon.send(connection, request)
        return connection

    def control(self, op='status'):
        return daemon.request_service(self.root, {'protocol': 1, 'op': op, 'root': str(self.root)}, 1)

    def gated(self, *options):
        self.gate = self.work / 'release-scan'
        self.env['SCAN_GATE'] = str(self.gate)
        os.environ['SCAN_GATE'] = str(self.gate)
        self.process = self.start(*options)
        client = self.connect(self.request())
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if Path(self.env['SCAN_COUNT']).exists():
                return client
            time.sleep(0.01)
        self.fail('Scanner did not start')

    def queued(self, count):
        until = time.monotonic() + 2
        while time.monotonic() < until:
            status = self.control()
            if status['queued_scans'] == count:
                return
            time.sleep(0.01)
        self.fail(f'Expected {count} queued requests: {status}')

    def test_status_and_stop_respond_during_active_scan(self):
        client = self.gated()
        status = self.control()
        self.assertEqual(status['status'], 'ready')
        self.assertEqual(status['active_scans'], 1)
        self.assertEqual(self.control('stop')['status'], 'stopping')
        result = daemon.receive(client, daemon.MAX_RESPONSE)
        self.assertEqual(result['exit_code'], 2, result)
        self.assertIn('cancelled', result['stderr'])
        self.process.wait(timeout=5)
        self.assertFalse(daemon.socket_path(self.root).exists())
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_partial_request_does_not_block_controls(self):
        self.start()
        partial = self.connect()
        partial.sendall(struct.pack('!I', 100) + b'{')
        self.assertEqual(self.control()['status'], 'ready')
        partial.shutdown(socket.SHUT_WR)
        result = daemon.receive(partial, daemon.MAX_RESPONSE)
        self.assertEqual(result['exit_code'], 2, result)
        self.assertIn('Incomplete', result['stderr'])

    def test_request_deadline_is_absolute_not_reset_by_each_byte(self):
        self.start()
        partial = self.connect()
        partial.sendall(struct.pack('!I', 100))
        # The original per-recv timeout permits a peer to drip bytes forever.
        for _ in range(4):
            time.sleep(0.8)
            try:
                partial.sendall(b' ')
            except BrokenPipeError:
                break
        partial.settimeout(1)
        result = daemon.receive(partial, daemon.MAX_RESPONSE)
        self.assertEqual(result['exit_code'], 2, result)
        self.assertIn('timed out', result['stderr'])
        self.assertEqual(self.control()['status'], 'ready')

    def test_queue_is_bounded_and_overload_never_requests_fallback(self):
        first = self.gated()
        waiting = [self.connect(self.request()) for _ in range(daemon.MAX_PENDING_SCANS - 1)]
        self.queued(len(waiting))
        extra = self.connect(self.request())
        extra.settimeout(1)
        rejected = daemon.receive(extra, daemon.MAX_RESPONSE)
        self.assertEqual(rejected['exit_code'], 2, rejected)
        self.assertIn('queue is full', rejected['stderr'])
        self.assertNotIn('unavailable', rejected)
        self.assertEqual(self.control('stop')['status'], 'stopping')
        for client in [first, *waiting]:
            result = daemon.receive(client, daemon.MAX_RESPONSE)
            self.assertEqual(result['exit_code'], 2, result)
            self.assertIn('cancelled', result['stderr'])
        self.process.wait(timeout=5)
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_queued_request_times_out_without_starting_a_second_scanner(self):
        self.gated()
        waiting = self.connect(self.request())
        waiting.settimeout(5)
        result = daemon.receive(waiting, daemon.MAX_RESPONSE)
        self.assertEqual(result['exit_code'], 2, result)
        self.assertIn('queue wait', result['stderr'])
        self.assertNotIn('unavailable', result)
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')
        self.assertEqual(self.control()['active_scans'], 1)

    def test_queued_scan_validates_current_source_when_it_executes(self):
        first = self.gated()
        other = self.root / 'b.py'
        other.write_text('clean')
        queued = self.connect(self.request(['b.py']))
        self.queued(1)
        other.write_text('BUG')
        self.gate.write_text('go')
        initial = daemon.receive(first, daemon.MAX_RESPONSE)
        result = daemon.receive(queued, daemon.MAX_RESPONSE)
        self.assertEqual(initial['exit_code'], 0, initial)
        self.assertEqual(result['exit_code'], 1, result)
        self.assertFalse(result['cached'])
        self.assertEqual(json.loads(result['stdout'])['files'], [[str(other), 'BUG']])
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\nscan\n')

    def test_queued_identical_requests_share_only_a_verified_cache_entry(self):
        first = self.gated()
        waiting = self.connect(self.request())
        self.queued(1)
        self.gate.write_text('go')
        initial = daemon.receive(first, daemon.MAX_RESPONSE)
        result = daemon.receive(waiting, daemon.MAX_RESPONSE)
        self.assertFalse(initial['cached'])
        self.assertTrue(result['cached'])
        for field in ('stdout', 'stderr', 'exit_code'):
            self.assertEqual(initial[field], result[field])
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_idle_timeout_does_not_interrupt_an_active_scan(self):
        client = self.gated('--idle-timeout=0.3')
        time.sleep(0.5)
        self.assertEqual(self.control()['active_scans'], 1)
        self.gate.write_text('go')
        self.assertEqual(daemon.receive(client, daemon.MAX_RESPONSE)['exit_code'], 0)
        self.process.wait(timeout=5)

    def test_complete_request_may_half_close_without_losing_its_result(self):
        self.start()
        client = self.connect(self.request())
        client.shutdown(socket.SHUT_WR)
        result = daemon.receive(client, daemon.MAX_RESPONSE)
        self.assertEqual(result['exit_code'], 0, result)
        self.assertIn('scanner diagnostics', result['stderr'])

    def test_stalled_report_reader_does_not_block_controls(self):
        self.scanner.write_text('#!/usr/bin/env python3\nimport os\nos.write(1, b"x" * 2000000)\n')
        self.start()
        slow = self.connect(self.request())
        slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        # Read only the frame header: the report must be ready before probing.
        self.assertEqual(len(slow.recv(4)), 4)
        self.assertEqual(self.control()['status'], 'ready')
        self.assertEqual(self.control('stop')['status'], 'stopping')

    def test_cancellation_also_stops_snapshot_and_never_caches_a_report(self):
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaisesRegex(daemon.ServiceError, 'cancelled'):
            daemon.snapshot(self.root, self.scanner, cancel=cancelled)
        with self.assertRaisesRegex(daemon.ServiceError, 'cancelled'):
            self.service.handle(self.request(), cancel=cancelled)
        self.assertEqual(self.service.cache_size, 0)
        self.assertFalse(Path(self.env['SCAN_COUNT']).exists())


@unittest.skipUnless(os.name == 'posix', 'repository snapshots require POSIX')
class SwiftOptionalCacheTests(unittest.TestCase):
    """Retained, external fixtures for optional Swift tool cache admission."""

    request = ServiceTests.request

    def setUp(self):
        # The daemon intentionally refuses inherited parent Git policy. Keep
        # fixtures outside the checkout even when TMPDIR is inside one.
        self.work = Path(tempfile.mkdtemp(prefix='ubs-swift-cache-', dir='/tmp')).resolve()
        self.root = self.work / 'project'
        self.root.mkdir()
        self.assertFalse(any((parent / '.git').exists() for parent in self.root.parents))
        self.home = self.work / 'home'
        self.home.mkdir()
        self.bin = self.work / 'bin'
        self.bin.mkdir()
        (self.bin / 'python3').symlink_to(sys.executable)
        (self.work / 'modules').mkdir()
        self.source = self.root / 'a.swift'
        self.source.write_text('let value = 1\n')
        self.policy = self.work / 'external-policy'
        self.policy.write_text('clean')
        self.scanner = self.work / 'scanner'
        # Protocol double, with real scanner/tool subprocesses. Its external
        # policy is deliberately outside the source/runtime snapshot.
        self.scanner.write_text(
            '#!/usr/bin/env python3\n'
            'import os, pathlib, shutil, subprocess, sys\n'
            'with open(os.environ["SCAN_COUNT"], "a") as out: out.write("scan\\n")\n'
            'tool = os.environ.get("OPTIONAL_ANALYZER", "swiftlint")\n'
            'if (tool == "swiftlint" or "--format=text" in sys.argv) and shutil.which(tool):\n'
            '    result = subprocess.run([tool], capture_output=True, text=True)\n'
            '    print(result.stdout, end="")\n'
            '    print(result.stderr, end="", file=sys.stderr)\n'
            '    sys.exit(result.returncode)\n'
            'print("clean")\n')
        self.scanner.chmod(0o755)
        self.host_path = os.environ['PATH']
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('UBS_', 'GIT_', 'XDG_', 'SCAN_'))}
        self.env.update(HOME=str(self.home), PATH=str(self.bin), ENABLE_UV_TOOLS='0',
                        XDG_DATA_HOME=str(self.home / 'data'), XDG_CONFIG_HOME=str(self.home / 'config'),
                        XDG_CACHE_HOME=str(self.home / 'cache'), UBS_KEEP_TEMP='1',
                        PYTHONDONTWRITEBYTECODE='1', SCAN_COUNT=str(self.work / 'scans'),
                        OPTIONAL_POLICY=str(self.policy))
        environment = patch.dict(os.environ, self.env, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def tool(self, name, *, fixed=None, executable=True):
        path = self.bin / name
        path.write_text(
            '#!/usr/bin/env python3\n'
            'import os, pathlib, sys\n'
            + (f'result = {fixed!r}\n' if fixed is not None else
               'result = pathlib.Path(os.environ["OPTIONAL_POLICY"]).read_text()\n')
            + 'print(result)\nprint("optional tool diagnostic", file=sys.stderr)\n'
            'sys.exit(1 if result == "issue" else 0)\n')
        path.chmod(0o755 if executable else 0o644)
        return path

    def service(self):
        return daemon.ScanService(self.root, self.scanner, 10, 1024 * 1024)

    def test_external_optional_policy_is_rechecked_for_supported_formats(self):
        cases = [(name, 'text') for name in ('swiftlint', 'swiftformat', 'periphery', 'xcodebuild')]
        cases += [('swiftlint', format_) for format_ in ('json', 'jsonl', 'sarif')]
        for name, format_ in cases:
            with self.subTest(tool=name, format=format_), patch.dict(os.environ, {'OPTIONAL_ANALYZER': name}):
                self.tool(name)
                service = self.service()
                request = self.request(['a.swift'], format=format_)
                self.policy.write_text('clean')
                first = service.handle(request)
                self.assertEqual(first['exit_code'], 0, first)
                repeated = service.handle(request)
                before = self.policy.stat()
                self.policy.write_text('issue')
                os.utime(self.policy, ns=(before.st_atime_ns, before.st_mtime_ns))
                changed = service.handle(request)
                self.assertEqual(changed['exit_code'], 1, changed)
                self.assertEqual(changed['stdout'], 'issue\n')
                self.assertEqual(changed['stderr'], 'optional tool diagnostic\n')
                self.assertFalse(repeated['cached'], repeated)
                self.assertFalse(changed['cached'], changed)
                self.assertEqual(service.cache_size, 0)
        self.assertEqual((self.work / 'scans').read_text().count('scan\n'), 21)

    def test_new_swiftlint_cannot_reuse_an_earlier_clean_report_in_any_format(self):
        original_bin = self.bin
        for format_ in ('text', 'json', 'jsonl', 'sarif'):
            with self.subTest(format=format_):
                self.bin = self.work / ('bin-' + format_)
                self.bin.mkdir()
                (self.bin / 'python3').symlink_to(sys.executable)
                with patch.dict(os.environ, {'PATH': str(self.bin)}):
                    service = self.service()
                    request = self.request(['a.swift'], format=format_)
                    self.assertFalse(service.handle(request)['cached'])
                    self.assertTrue(service.handle(request)['cached'])
                    self.tool('swiftlint', fixed='issue')
                    changed = service.handle(request)
                    self.assertEqual(changed['exit_code'], 1, changed)
                    self.assertFalse(changed['cached'], changed)
                    self.assertEqual(changed['stdout'], 'issue\n')
        self.bin = original_bin
        self.assertEqual((self.work / 'scans').read_text(), 'scan\n' * 8)

    def test_bash_provided_analyzer_cannot_replay_an_earlier_clean_report(self):
        bash = shutil.which('bash', path=self.host_path)
        self.assertIsNotNone(bash)
        # Bash can run this analyzer without any executable on PATH. Its
        # unchanged definition reads policy outside the repository snapshot.
        body = ('() { local state; IFS= read -r state < "$OPTIONAL_POLICY"; '
                'printf "%s\\n" "$state"; [[ "$state" == clean ]] || return 2; }')
        init = self.work / 'bash-init'
        init.write_text('swiftlint' + body + '\n')
        self.scanner.write_text(f'#!{bash}\n'
                                'if command -v swiftlint >/dev/null; then swiftlint; else echo clean; fi\n')
        for context in ({'BASH_ENV': str(init)}, {'BASH_FUNC_swiftlint%%': body}):
            with self.subTest(environment=list(context)), patch.dict(os.environ, context):
                service = self.service()
                request = self.request(['a.swift'], format='text')
                self.policy.write_text('clean\n')
                self.assertEqual(service.handle(request)['exit_code'], 0)
                self.policy.write_text('issue\n')
                changed = service.handle(request)
                self.assertEqual(changed['exit_code'], 2, changed)
                self.assertEqual(changed['stdout'], 'issue\n')
                self.assertFalse(changed['cached'])
                self.assertEqual(service.cache_size, 0)

    def test_same_path_optional_tool_replacement_cannot_replay_clean(self):
        selected = self.tool('swiftlint', fixed='clean')
        service = self.service()
        request = self.request(['a.swift'], format='text')
        self.assertEqual(service.handle(request)['exit_code'], 0)
        before = selected.stat()
        self.tool('swiftlint', fixed='issue')
        os.utime(selected, ns=(before.st_atime_ns, before.st_mtime_ns))
        changed = service.handle(request)
        self.assertEqual(changed['exit_code'], 1, changed)
        self.assertFalse(changed['cached'], changed)

    def test_unavailable_tools_and_other_languages_still_reuse(self):
        self.tool('swiftlint', executable=False)
        service = self.service()
        request = self.request(['a.swift'], format='text')
        self.assertFalse(service.handle(request)['cached'])
        self.assertTrue(service.handle(request)['cached'])
        self.tool('swiftlint')
        (self.root / 'a.py').write_text('value = 1\n')
        (self.root / 'a.js').write_text('const value = 1;\n')
        cases = [(['a.py'], 'text'), (['a.js'], 'text'), (['a.py', 'a.js'], 'text')]
        for paths, format_ in cases:
            with self.subTest(paths=paths, format=format_):
                service = self.service()
                request = self.request(paths, format=format_)
                self.assertFalse(service.handle(request)['cached'])
                self.assertTrue(service.handle(request)['cached'])

    def test_text_only_swift_tools_do_not_disable_structured_report_reuse(self):
        for tool in ('swiftformat', 'periphery', 'xcodebuild'):
            self.tool(tool, fixed='issue')
        for format_ in ('json', 'jsonl', 'sarif'):
            with self.subTest(format=format_):
                service = self.service()
                request = self.request(['a.swift'], format=format_)
                cold = service.handle(request)
                warm = service.handle(request)
                self.assertEqual(cold['exit_code'], 0, cold)
                self.assertFalse(cold['cached'], cold)
                self.assertTrue(warm['cached'], warm)

    def test_relative_tool_path_is_resolved_in_served_repository(self):
        self.tool('swiftformat')
        with patch.dict(os.environ, {'PATH': '../bin', 'OPTIONAL_ANALYZER': 'swiftformat'}):
            service = self.service()
            request = self.request(['a.swift'], format='text')
            self.assertEqual(service.handle(request)['exit_code'], 0)
            self.policy.write_text('issue')
            changed = service.handle(request)
        self.assertEqual(changed['exit_code'], 1, changed)
        self.assertFalse(changed['cached'], changed)

    def test_swift_project_assets_and_mixed_selections_do_not_cache_optionals(self):
        self.tool('swiftlint')
        names = ('shader.metal', 'bridge.mm', 'bridge.m', 'Info.plist', 'Screen.xib',
                 'Main.storyboard', 'Build.xcconfig', 'Podfile', '.swiftlint.yml',
                 'App.xcodeproj/project.pbxproj', 'App.xcworkspace/contents.xcworkspacedata')
        for name in names:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text('unchanged\n')
        for paths in [[name] for name in names] + [['a.swift', 'bridge.m']]:
            with self.subTest(paths=paths):
                service = self.service()
                request = self.request(paths, format='text')
                self.assertFalse(service.handle(request)['cached'])
                self.assertFalse(service.handle(request)['cached'])

    def test_optional_tool_published_during_scan_does_not_enter_report_cache(self):
        service = self.service()
        request = self.request(['a.swift'], format='text')
        scan = daemon.run_scanner
        def publish_then_scan(*args, **kwargs):
            self.tool('swiftlint', fixed='issue')
            return scan(*args, **kwargs)
        with patch.object(daemon, 'run_scanner', publish_then_scan):
            result = service.handle(request)
        self.assertEqual(result['exit_code'], 1, result)
        self.assertEqual(result['stdout'], 'issue\n')
        self.assertFalse(result['cached'], result)
        self.assertEqual(service.cache_size, 0)

    @unittest.skipUnless(os.environ.get('UBS_DAEMON_E2E') == '1', 'set UBS_DAEMON_E2E=1 for actual scanner integration')
    def test_real_scanner_rechecks_new_swift_optional_retention_boundary(self):
        # The real module refuses unretained optional scratch. Publishing a
        # tool must surface that boundary instead of an earlier clean report.
        # No optional analyzer is executed by this retained-scratch check.
        with patch.dict(os.environ, {'PATH': str(self.bin) + os.pathsep + self.host_path}):
            scanner = ROOT / 'ubs'
            service = daemon.ScanService(self.root, scanner, 120, 4 * 1024 * 1024)
            request = self.request(['a.swift'], format='text', scanner=str(scanner))
            cold = service.handle(request)
            self.assertEqual(cold['exit_code'], 0, cold)
            warm = service.handle(request)
            warm = service.handle(request) if not warm['cached'] else warm
            self.assertTrue(warm['cached'], warm)
            self.tool('swiftlint')
            changed = service.handle(request)
            direct = subprocess.run([str(scanner), '--ci', '--no-auto-update', '--no-color',
                                     '--format=text', '--', str(self.source)], cwd=self.root,
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(direct.returncode, 2, direct.stdout + direct.stderr)
            self.assertIn('cannot retain external Swift analyzer scratch', direct.stdout + direct.stderr)
            self.assertEqual(changed['exit_code'], direct.returncode, changed)
            self.assertFalse(changed['cached'], changed)
            self.assertIn('cannot retain external Swift analyzer scratch', changed['stdout'] + changed['stderr'])


@unittest.skipUnless(os.name == 'posix', 'repository snapshots require POSIX')
class DotnetOptionalCacheTests(unittest.TestCase):
    """Live dependency-tool policy must not become a cached C# report."""

    request = ServiceTests.request
    service = SwiftOptionalCacheTests.service
    tool = SwiftOptionalCacheTests.tool

    def setUp(self):
        # Reuse the retained fixtures outside the checkout's Git ancestry.
        # The scanner/tool subprocesses are inert protocol doubles; NuGet's
        # actual report format is exercised by the optional-analyzer suite.
        SwiftOptionalCacheTests.setUp(self)
        self.source = self.root / 'a.cs'
        self.source.write_text('class Sample {}\n')
        self.scanner.write_text(
            '#!/usr/bin/env python3\n'
            'import os, shutil, subprocess, sys\n'
            'with open(os.environ["SCAN_COUNT"], "a") as out: out.write("scan\\n")\n'
            'if shutil.which("dotnet"):\n'
            '    result = subprocess.run(["dotnet"], capture_output=True, text=True)\n'
            '    print(result.stdout, end="")\n'
            '    print(result.stderr, end="", file=sys.stderr)\n'
            '    sys.exit(result.returncode)\n'
            'print("clean")\n')

    def test_dependency_policy_is_rechecked_in_every_format(self):
        self.tool('dotnet')
        for format_ in ('text', 'json', 'jsonl', 'sarif'):
            with self.subTest(format=format_):
                service = self.service()
                request = self.request(['a.cs'], format=format_)
                self.policy.write_text('clean')
                first = service.handle(request)
                self.assertEqual(first['exit_code'], 0, first)
                repeated = service.handle(request)
                before = self.policy.stat()
                self.policy.write_text('issue')
                os.utime(self.policy, ns=(before.st_atime_ns, before.st_mtime_ns))
                changed = service.handle(request)
                self.assertEqual(changed['exit_code'], 1, changed)
                self.assertEqual(changed['stdout'], 'issue\n')
                self.assertFalse(repeated['cached'], repeated)
                self.assertFalse(changed['cached'], changed)
                self.assertEqual(service.cache_size, 0)

    def test_installing_dotnet_invalidates_absent_tool_reports_in_every_format(self):
        for format_ in ('text', 'json', 'jsonl', 'sarif'):
            with self.subTest(format=format_):
                bin_dir = self.work / ('sdk-' + format_)
                bin_dir.mkdir()
                (bin_dir / 'python3').symlink_to(sys.executable)
                with patch.object(self, 'bin', bin_dir), patch.dict(os.environ, {'PATH': str(bin_dir)}):
                    service = self.service()
                    request = self.request(['a.cs'], format=format_)
                    first = service.handle(request)
                    self.assertEqual(first['exit_code'], 0, first)
                    self.assertFalse(first['cached'], first)
                    self.assertTrue(service.handle(request)['cached'])
                    self.tool('dotnet', fixed='issue')
                    changed = service.handle(request)
                    self.assertEqual(changed['exit_code'], 1, changed)
                    self.assertEqual(changed['stdout'], 'issue\n')
                    self.assertFalse(changed['cached'], changed)

    def test_project_manifests_and_mixed_selections_do_not_reuse_live_reports(self):
        self.tool('dotnet')
        names = ('snippet.csx', 'view.cshtml', 'page.razor', 'App.csproj', 'Library.fsproj',
                 'App.sln', 'App.slnx', 'Directory.Build.props', 'Directory.Build.targets',
                 'Directory.Packages.props', 'global.json', 'NuGet.Config', 'packages.lock.json')
        for name in (*names, 'helper.js'):
            (self.root / name).write_text('unchanged\n')
        for paths in [[name] for name in names] + [['a.cs', 'helper.js']]:
            with self.subTest(paths=paths):
                service = self.service()
                request = self.request(paths)
                self.assertFalse(service.handle(request)['cached'])
                self.assertFalse(service.handle(request)['cached'])
                self.assertEqual(service.cache_size, 0)


@unittest.skipUnless(os.environ.get('UBS_DAEMON_E2E') == '1', 'set UBS_DAEMON_E2E=1 for actual scanner integration')
class RealScannerTests(unittest.TestCase):
    setUp = ServiceTests.setUp
    request = ServiceTests.request
    start = ServiceTests.start
    cli = ServiceTests.cli
    def test_real_scanner_warm_hit_edit_and_one_shot_findings_match(self):
        self.source.write_text('eval(input())\n')
        self.start(scanner=ROOT / 'ubs')
        request = self.request(scanner=str(ROOT / 'ubs'))
        cold = daemon.request_service(self.root, request, 130)
        warm = daemon.request_service(self.root, request, 130)
        self.assertEqual(cold['exit_code'], 1, cold['stderr'])
        self.assertTrue(warm['cached'], warm['stderr'])
        cold_doc, warm_doc = json.loads(cold['stdout']), json.loads(warm['stdout'])
        self.assertEqual(cold_doc['findings'], warm_doc['findings'])
        self.assertTrue(any(f['rule_id'] == 'python.taint.eval' and f['line'] == 1 for f in warm_doc['findings']))
        direct = subprocess.run([str(ROOT / 'ubs'), '--ci', '--no-auto-update', '--no-color',
                                 '--format=json', '--', str(self.source)], cwd=self.root,
                                env=dict(self.env, UBS_NO_AUTO_UPDATE='1', NO_COLOR='1'),
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(direct.returncode, 1, direct.stderr)
        self.assertEqual(cold_doc['findings'], json.loads(direct.stdout)['findings'])
        self.source.write_text('value = 1\n')
        changed = daemon.request_service(self.root, request, 130)
        self.assertFalse(changed['cached'])
        self.assertEqual(changed['exit_code'], 0, changed['stderr'])
        self.assertEqual(json.loads(changed['stdout']).get('findings', []), [])
        print(f'[daemon-real] warm_request_ms={warm["elapsed_ms"]} cold_request_ms={cold["elapsed_ms"]}', flush=True)

    def test_actual_save_hook_uses_a_warm_service_then_rescans_the_edit(self):
        # Exercise native source analysis, not online dependency auditing.
        # The environment is identical for the daemon, client and scanner.
        self.env['ENABLE_UV_TOOLS'] = '0'
        os.environ['ENABLE_UV_TOOLS'] = '0'
        bin_ = self.work / 'hook-bin'
        bin_.mkdir()
        (bin_ / 'ubs').symlink_to(ROOT / 'ubs')
        marker = self.work / 'unverified-client-executed'
        unverified = bin_ / 'ubs-daemon'
        unverified.write_text('#!/usr/bin/env python3\nfrom pathlib import Path\n'
                              f'Path({str(marker)!r}).touch()\nraise SystemExit(2)\n')
        unverified.chmod(0o755)
        self.env['PATH'] = str(bin_) + os.pathsep + self.env['PATH']
        os.environ['PATH'] = self.env['PATH']
        self.env['CLAUDE_PROJECT_DIR'] = str(self.root)
        os.environ['CLAUDE_PROJECT_DIR'] = str(self.root)
        self.source.write_text('eval(input())\n')
        self.start(scanner=ROOT / 'ubs')
        payload = json.dumps({'tool_name': 'Write', 'tool_input': {'file_path': str(self.source)}})
        def invoke():
            return subprocess.run(['bash', str(ROOT / '.claude/hooks/on-file-write.sh')],
                                  input=payload, env=self.env, cwd=self.root,
                                  capture_output=True, text=True, timeout=130)
        result = invoke()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('UBS found critical issues', result.stderr)
        self.assertNotIn('NOT been verified', result.stderr)
        self.assertEqual(result.stdout, '')
        cached = daemon.request_service(self.root, self.request(scanner=str(ROOT / 'ubs'), format='text'), 130)
        self.assertTrue(cached['cached'], cached)
        self.assertEqual(cached['exit_code'], 1, cached)
        self.source.write_text('value = 1\n')
        clean = invoke()
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(clean.stdout + clean.stderr, '')
        self.assertFalse(marker.exists(), 'the canonical hook must not execute a PATH daemon')
        print('[daemon-real-hook] pinned canonical client, warm service reuse, edited clean result PASS', flush=True)


@unittest.skipUnless(os.name == 'posix', 'The save-hook daemon integration requires POSIX')
class SaveHookTests(unittest.TestCase):
    start = ServiceTests.start

    def setUp(self):
        ServiceTests.setUp(self)
        self.env['ENABLE_UV_TOOLS'] = '0'
        os.environ['ENABLE_UV_TOOLS'] = '0'
        subprocess.run(['git', 'init', '-q', str(self.root)], env=self.env, check=True)
        self.bin = self.work / 'bin'
        self.bin.mkdir()
        (self.bin / 'ubs').symlink_to(self.scanner)
        (self.bin / 'ubs-daemon').symlink_to(DAEMON)
        self.env['PATH'] = str(self.bin) + os.pathsep + self.env['PATH']
        os.environ['PATH'] = self.env['PATH']

    def hook(self, source=None, *, env=None, payload=None):
        if payload is None:
            payload = json.dumps({'tool_name': 'Write', 'tool_input': {'file_path': str(source or self.source)}})
        return subprocess.run([shutil.which('bash'), str(ROOT / '.claude/hooks/on-file-write.sh')],
                              input=payload, env=env or self.env, cwd=self.root,
                              capture_output=True, text=True, timeout=60)

    def test_hook_uses_live_service_and_repeated_edit_reuses_report(self):
        self.source.write_text('BUG')
        self.start()
        for _ in range(2):
            result = self.hook()
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn('UBS found critical issues', result.stderr)
            self.assertEqual(result.stdout, '')
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')
        self.source.write_text('clean')
        result = self.hook()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout + result.stderr, '')
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\nscan\n')

    def test_missing_daemon_falls_back_to_real_one_shot_contract(self):
        self.source.write_text('BUG')
        result = self.hook()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('UBS found critical issues', result.stderr)
        self.assertIn('--format=text', result.stderr)
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_no_frontend_on_path_still_scans_and_preserves_policy(self):
        plain = self.work / 'one-shot-bin'
        plain.mkdir()
        (plain / 'ubs').symlink_to(self.scanner)
        for name in ('cat', 'jq', 'python3', 'tail'):
            found = shutil.which(name)
            if found:
                (plain / name).symlink_to(found)
        result = self.hook(env=dict(self.env, PATH=str(plain)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_scan_failures_are_not_reported_as_findings_or_clean(self):
        result = self.hook(env=dict(self.env, SCAN_ERROR='1'))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('NOT been verified', result.stderr)
        self.assertNotIn('found critical issues', result.stderr)
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_protocol_error_does_not_trigger_a_second_scanner(self):
        # An owned but wrong service path is a protocol/security failure, not
        # an absent daemon. The hook must surface it rather than run UBS again.
        path = daemon.socket_path(self.root, create=True)
        path.write_text('not a socket')
        result = self.hook()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('NOT been verified', result.stderr)
        self.assertFalse(Path(self.env['SCAN_COUNT']).exists())

    def test_missing_scanner_is_a_visible_verification_failure(self):
        plain = self.work / 'missing-scanner-bin'
        plain.mkdir()
        for name in ('bash', 'cat', 'jq', 'python3', 'tail'):
            found = shutil.which(name)
            if found:
                (plain / name).symlink_to(found)
        result = self.hook(env=dict(self.env, PATH=str(plain)))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('could not scan this edit', result.stderr)

    def test_no_targets_and_non_source_writes_are_silent(self):
        result = self.hook(env=dict(self.env, SCAN_STATUS='3'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout + result.stderr, '')
        note = self.root / 'notes.md'
        note.write_text('BUG')
        result = self.hook(note)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout + result.stderr, '')
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n')

    def test_explicit_agent_project_root_confines_the_request(self):
        outside = self.work / 'outside.py'
        outside.write_text('BUG')
        result = self.hook(outside, env=dict(self.env, CLAUDE_PROJECT_DIR=str(self.root)))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('NOT been verified', result.stderr)
        self.assertFalse(Path(self.env['SCAN_COUNT']).exists())

    def test_paths_and_shell_sources_keep_argument_boundaries(self):
        nested = self.root / 'nested\n'
        nested.mkdir()
        self.start()
        for name in ('has space.py', 'has\nnewline.py', '--update.sh'):
            source = nested / name
            source.write_text('BUG')
            with self.subTest(name=name):
                result = self.hook(source)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn('UBS found critical issues', result.stderr)
        self.assertEqual(Path(self.env['SCAN_COUNT']).read_text(), 'scan\n' * 3)


@unittest.skipUnless(os.name == 'posix', 'The canonical service requires POSIX')
class EntrypointTests(unittest.TestCase):
    """Canonical routing plus real scanner parity, separate from protocol doubles."""

    def setUp(self):
        artifacts = ROOT / 'test-suite/artifacts'
        artifacts.mkdir(exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix='k4-canonical-', dir=artifacts))
        self.root = self.work / 'project'
        self.root.mkdir()
        (self.work / 'run').mkdir(mode=0o700)
        (self.work / 'home').mkdir()
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('UBS_', 'GIT_', 'XDG_', 'CLAUDE_', 'SCAN_'))
                    and key not in {'ENABLE_UV_TOOLS', 'UV_TOOLS'}}
        # Both peers run in project/. A relative private runtime keeps socket
        # paths short even when this persisted artifact directory is deep.
        self.env.update(XDG_RUNTIME_DIR='../run', UBS_NO_AUTO_UPDATE='1',
                        UBS_NO_CACHE='1', PYTHONDONTWRITEBYTECODE='1',
                        ENABLE_UV_TOOLS='0', HOME=str(self.work / 'home'),
                        XDG_CONFIG_HOME=str(self.work / 'config'),
                        XDG_CACHE_HOME=str(self.work / 'cache'))
        self.calls = []

    def run(self, result=None):
        case = 'k4-canonical:' + self._testMethodName
        print(f'[{case}] RUN', flush=True)
        started = time.monotonic()
        result = result or self.defaultTestResult()
        before = len(result.failures) + len(result.errors)
        skipped_before = len(result.skipped)
        super().run(result)
        failed = len(result.failures) + len(result.errors) > before
        if failed:
            for args, stdout, stderr in getattr(self, 'calls', []):
                print(f'[{case}] command={args!r}\nstdout:\n{stdout}\nstderr:\n{stderr}', flush=True)
        status = 'FAIL' if failed else 'SKIP' if len(result.skipped) > skipped_before else 'PASS'
        print(f'[{case}] {status} '
              f'({time.monotonic() - started:.3f}s)', flush=True)
        return result

    def cli(self, *args, runner=None, env=None, timeout=130):
        command = [str(runner or ROOT / 'ubs'), *args]
        result = subprocess.run(command, cwd=self.root, env=env or self.env,
                                capture_output=True, text=True, timeout=timeout)
        number = len(self.calls)
        self.calls.append((command, result.stdout, result.stderr))
        (self.work / f'{number}.stdout').write_text(result.stdout)
        (self.work / f'{number}.stderr').write_text(result.stderr)
        return result

    def installation(self):
        installed = self.work / 'installed'
        installed.mkdir()
        for name in ('ubs', 'ubs-daemon'):
            shutil.copy2(ROOT / name, installed / name)
        return installed

    def report(self, result):
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f'Invalid service JSON: {exc}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}')

    def test_pin_and_help_expose_the_existing_service(self):
        pins = re.findall(r'^UBS_DAEMON_SHA256="([0-9a-f]{64})"$', (ROOT / 'ubs').read_text(), re.M)
        self.assertEqual(pins, [hashlib.sha256(DAEMON.read_bytes()).hexdigest()])
        result = self.cli('--help')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for spelling in ('ubs serve', 'ubs --client', 'ubs daemon'):
            self.assertIn(spelling, result.stdout + result.stderr)

    def test_service_help_precedes_scanner_dependency_and_update_probes(self):
        bin_ = self.work / 'help-bin'
        bin_.mkdir()
        for name in ('bash', 'python3'):
            (bin_ / name).symlink_to(shutil.which(name))
        env = dict(self.env, PATH=str(bin_), UBS_ENABLE_AUTO_UPDATE='1', FORCE_SELF_UPDATE='1')
        for args in (('serve', '--help'), ('--client', '--help'), ('daemon', '--help')):
            with self.subTest(args=args):
                result = self.cli(*args, env=env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('usage:', result.stdout)

    def service_python_path(self, name):
        bin_ = self.work / 'python-path'
        bin_.mkdir()
        (bin_ / 'bash').symlink_to(shutil.which('bash'))
        (bin_ / name).symlink_to(sys.executable)
        return bin_, dict(self.env, PATH=str(bin_), UBS_ENABLE_AUTO_UPDATE='1', FORCE_SELF_UPDATE='1')

    def test_service_help_discovers_python_without_other_dependencies(self):
        _bin, env = self.service_python_path('python')
        self.assertIsNone(shutil.which('python3', path=env['PATH']))
        for command in ('serve', '--client', 'daemon'):
            with self.subTest(command=command):
                result = self.cli(command, '--help', env=env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('usage:', result.stdout)

    def test_service_skips_unusable_python3_but_explicit_override_stays_strict(self):
        bin_, env = self.service_python_path('python')
        rejected = bin_ / 'python3'
        # Interpreter-launch protocol double; the fallback is real Python.
        rejected.write_text('#!/bin/sh\nexit 99\n')
        rejected.chmod(0o755)
        result = self.cli('daemon', '--help', env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('usage:', result.stdout)
        result = self.cli('daemon', '--help', env=dict(env, UBS_PYTHON=str(rejected)))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('requires Python >= 3.9', result.stderr)

    def test_service_discovers_py_launcher_with_explicit_python3_selection(self):
        bin_ = self.work / 'launcher-path'
        bin_.mkdir()
        (bin_ / 'bash').symlink_to(shutil.which('bash'))
        launcher = bin_ / 'py'
        # A launcher protocol double checks -3, then delegates every probe
        # and the complete verified service to the actual host interpreter.
        launcher.write_text('#!/bin/sh\n[ "$1" = -3 ] || exit 97\nshift\nexec '
                            + shlex.quote(sys.executable) + ' "$@"\n')
        launcher.chmod(0o755)
        result = self.cli('daemon', '--help', env=dict(self.env, PATH=str(bin_)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('usage:', result.stdout)

    def test_service_freezes_relative_virtualenv_override_without_resolving_its_symlink(self):
        installed = self.installation()
        # This benign pinned companion makes the actual interpreter identity
        # observable; the other entrypoint cases execute the real daemon.
        companion = ('import json, os, sys\n'
                     'print(json.dumps({"executable": sys.executable, '
                     '"override": os.environ.get("UBS_PYTHON")}))\n')
        (installed / 'ubs-daemon').write_text(companion)
        runner = installed / 'ubs'
        source = runner.read_text()
        source, count = re.subn(r'^UBS_DAEMON_SHA256="[0-9a-f]{64}"$',
                               'UBS_DAEMON_SHA256="' + hashlib.sha256(companion.encode()).hexdigest() + '"',
                               source, flags=re.M)
        self.assertEqual(count, 1)
        runner.write_text(source)
        venv = self.work / 'selected environment'
        (venv / 'bin').mkdir(parents=True)
        selected = venv / 'bin/python'
        selected.symlink_to(sys.executable)
        (venv / 'pyvenv.cfg').write_text('home = ' + str(Path(sys.executable).resolve().parent)
                                       + '\ninclude-system-site-packages = false\n')
        relative = os.path.relpath(selected, self.root)
        result = self.cli('daemon', '--help', runner=runner,
                          env=dict(self.env, UBS_PYTHON=relative))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        observed = self.report(result)
        self.assertEqual(observed['executable'], str(selected))
        self.assertEqual(observed['override'], str(selected))
        self.assertTrue(selected.is_symlink())

    @unittest.skipUnless(os.environ.get('UBS_DAEMON_E2E') == '1', 'set UBS_DAEMON_E2E=1 for actual scanner parity')
    def test_service_python_only_client_fallback_runs_actual_scanner(self):
        installed = self.installation()
        bin_, env = self.service_python_path('python')
        # Keep actual scan prerequisites, with Python available under only its
        # portable name. No listener or transport double participates here.
        for name in ('sh', 'env', 'mktemp', 'chmod', 'cp', 'mv', 'rm', 'mkdir',
                     'dirname', 'basename', 'readlink', 'realpath', 'find', 'sed',
                     'awk', 'grep', 'cut', 'sort', 'uniq', 'wc', 'head', 'tail',
                     'tr', 'date', 'cat', 'timeout', 'jq', 'rg', 'git', 'ast-grep',
                     'sha256sum', 'shasum', 'openssl', 'stat', 'du', 'sleep', 'tee',
                     'touch', 'xargs', 'uname'):
            executable = shutil.which(name)
            if executable:
                (bin_ / name).symlink_to(executable)
        env.pop('UBS_ENABLE_AUTO_UPDATE')
        env.pop('FORCE_SELF_UPDATE')
        env['XDG_DATA_HOME'] = str(self.work / 'data')
        self.assertIsNone(shutil.which('python3', path=env['PATH']))
        prepared = self.cli('--prepare-release-cache=' + str(self.work / 'data/ubs/modules'),
                            '--release-source=' + str(ROOT / 'modules'),
                            runner=installed / 'ubs', env=env)
        self.assertEqual(prepared.returncode, 0, prepared.stdout + prepared.stderr)
        source = self.root / 'a.py'
        source.write_text('eval(input())\n')
        direct = self.cli('--ci', '--no-auto-update', '--no-color', '--format=json', '--', str(source),
                          runner=installed / 'ubs', env=env)
        fallback = self.cli('--client', '--repo', str(self.root), '--', 'a.py',
                            runner=installed / 'ubs', env=env)
        self.assertEqual(direct.returncode, 1, direct.stdout + direct.stderr)
        self.assertEqual(fallback.returncode, 1, fallback.stdout + fallback.stderr)
        expected = self.report(direct)['findings']
        self.assertEqual(self.report(fallback)['findings'], expected)
        self.assertTrue(any(f['rule_id'] == 'python.taint.eval' and f['line'] == 1 for f in expected))

    def test_altered_or_missing_daemon_never_runs_a_replacement(self):
        installed = self.installation()
        marker = self.work / 'executed'
        altered = f'from pathlib import Path\nPath({str(marker)!r}).touch()\n'
        (installed / 'ubs-daemon').write_text(altered)
        result = self.cli('serve', '--help', runner=installed / 'ubs')
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('checksum mismatch', result.stderr)
        (installed / 'ubs-daemon').rename(installed / 'ubs-daemon.saved')
        replacement = self.root / 'ubs-daemon'
        replacement.write_text('#!/usr/bin/env python3\n' + altered)
        replacement.chmod(0o755)
        result = self.cli('serve', '--help', runner=installed / 'ubs',
                          env=dict(self.env, PATH=str(self.root) + os.pathsep + self.env['PATH']))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(marker.exists())

    def test_symlink_special_file_and_oversized_daemon_are_refused(self):
        installed = self.installation()
        frontend = installed / 'ubs-daemon'
        frontend.rename(installed / 'saved')
        frontend.symlink_to(installed / 'saved')
        result = self.cli('serve', '--help', runner=installed / 'ubs')
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('symlinked', result.stderr)
        frontend.rename(installed / 'link')
        os.mkfifo(frontend)
        result = self.cli('serve', '--help', runner=installed / 'ubs', timeout=3)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        frontend.rename(installed / 'pipe')
        frontend.write_bytes(b' ' * (512 * 1024 + 1))
        result = self.cli('serve', '--help', runner=installed / 'ubs')
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_symlinked_runner_uses_its_verified_adjacent_daemon(self):
        alias = self.root / 'ubs-link'
        alias.symlink_to(ROOT / 'ubs')
        (self.root / 'ubs-daemon').write_text('raise RuntimeError("planted daemon")')
        result = self.cli('daemon', '--help', runner=alias)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_python_startup_and_project_imports_cannot_precede_verification(self):
        marker = self.work / 'executed'
        for name in ('sitecustomize.py', 'json.py', 'hashlib.py'):
            (self.root / name).write_text(f'from pathlib import Path\nPath({str(marker)!r}).touch()\n')
        result = self.cli('daemon', '--help', env=dict(self.env, PYTHONPATH=str(self.root)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(marker.exists())
        result = self.cli('daemon', '--help', env=dict(self.env, UBS_PYTHON='/missing/interpreter'))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    @unittest.skipUnless(os.environ.get('UBS_DAEMON_E2E') == '1', 'set UBS_DAEMON_E2E=1 for actual scanner parity')
    def test_real_canonical_fallback_service_and_edited_findings(self):
        source = self.root / 'a.py'
        source.write_text('eval(input())\n')
        direct = self.cli('--ci', '--no-auto-update', '--no-color', '--format=json', '--', str(source))
        fallback = self.cli('--client', '--repo', str(self.root), '--', 'a.py')
        self.assertEqual(direct.returncode, 1, direct.stdout + direct.stderr)
        self.assertEqual(fallback.returncode, direct.returncode, fallback.stdout + fallback.stderr)
        expected = self.report(direct)['findings']
        self.assertEqual(self.report(fallback)['findings'], expected)
        self.assertTrue(any(f['rule_id'] == 'python.taint.eval' and f['line'] == 1 for f in expected))
        with (self.work / 'serve.stdout').open('x') as stdout, (self.work / 'serve.stderr').open('x') as stderr:
            process = subprocess.Popen([str(ROOT / 'ubs'), 'serve', '--repo', str(self.root), '--jobs=2'],
                                       cwd=self.root, env=self.env, stdout=stdout, stderr=stderr)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    status = self.cli('daemon', 'status', '--repo', str(self.root))
                    if status.returncode == 0:
                        break
                    self.assertIsNone(process.poll(), (self.work / 'serve.stderr').read_text())
                    time.sleep(0.02)
                self.assertEqual(status.returncode, 0, status.stdout + status.stderr)
                self.assertEqual(self.report(status)['max_scans'], 2)
                for _ in range(2):
                    result = self.cli('--client', '--repo', str(self.root), '--require-daemon', 'a.py')
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertEqual(self.report(result)['findings'], expected)
                source.write_text('value = 1\n')
                started = time.monotonic()
                edited = self.cli('--client', '--repo', str(self.root), '--require-daemon', 'a.py')
                elapsed = time.monotonic() - started
                print(f'[k4-canonical-native] edited_request_ms={elapsed * 1000:.3f}; '
                      'this is measured latency, not a <100ms acceptance claim', flush=True)
                clean = self.cli('--ci', '--no-auto-update', '--no-color', '--format=json', '--', str(source))
                self.assertEqual(edited.returncode, 0, edited.stdout + edited.stderr)
                self.assertEqual(clean.returncode, edited.returncode, clean.stdout + clean.stderr)
                for result in (edited, clean):
                    report = self.report(result)
                    diagnostic = result.stdout + result.stderr
                    self.assertEqual(report['status'], 'ok', diagnostic)
                    self.assertEqual(report['failed_modules'], [], diagnostic)
                    self.assertEqual(report['totals']['critical'], 0, diagnostic)
                    self.assertEqual(report['totals']['warning'], 0, diagnostic)
                    self.assertEqual(report.get('findings', []), [], diagnostic)
                self.assertEqual(self.report(edited).get('findings', []),
                                 self.report(clean).get('findings', []))
                stop = self.cli('daemon', 'stop', '--repo', str(self.root))
                self.assertEqual(stop.returncode, 0, stop.stdout + stop.stderr)
                process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)


@unittest.skipUnless(os.name == 'posix', 'the local service client requires POSIX')
class CompanionDoctorTests(unittest.TestCase):
    """Public doctor recovery for the installed, checksum-bound service client.

    Only transport is doubled. The runner, complete module generation, daemon,
    Python interpreter, and fallback scan all execute the actual release code.
    Each temporary tree contains one module generation and is cleaned serially.
    """

    FETCH = r'''#!/usr/bin/env python3
import os, pathlib, sys, time, urllib.parse
args = sys.argv[1:]
url = next((arg for arg in args if '://' in arg), '')
with open(os.environ['COMPANION_FETCH_LOG'], 'a') as stream:
    stream.write(url + '\n')
if not url.startswith('file://'):
    raise SystemExit(22)
output = next((args[args.index(flag) + 1] for flag in ('-o', '-O') if flag in args), None)
if output is None:
    raise SystemExit(22)
source = pathlib.Path(urllib.parse.unquote(urllib.parse.urlsplit(url).path))
try:
    data = source.read_bytes()
except OSError:
    raise SystemExit(22)
if source.name == 'ubs-daemon':
    failure = os.environ.get('COMPANION_FETCH_FAILURE', '')
    if failure == 'missing':
        raise SystemExit(22)
    if failure == 'corrupt':
        data += b'\n# unauthenticated transport modification\n'
    if os.environ.get('COMPANION_FETCH_READY'):
        pathlib.Path(output).write_bytes(data[:32])
        pathlib.Path(os.environ['COMPANION_FETCH_READY']).write_text('partial download')
        deadline = time.monotonic() + 60
        while not pathlib.Path(os.environ['COMPANION_FETCH_RELEASE']).exists():
            if time.monotonic() >= deadline:
                raise SystemExit(23)
            time.sleep(0.02)
pathlib.Path(output).write_bytes(data)
'''

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='ubs-companion-doctor-')
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name).resolve()
        self.project = self.work / 'project'
        self.bin = self.work / 'bin'
        self.tools = self.work / 'transport'
        self.home = self.work / 'home'
        for path in (self.project, self.bin, self.tools, self.home, self.work / 'run'):
            path.mkdir(mode=0o700)
        self.runner = self.bin / 'ubs'
        self.runner_bytes = (ROOT / 'ubs').read_bytes()
        self.daemon_bytes = (ROOT / 'ubs-daemon').read_bytes()
        source = self.runner_bytes.decode()
        self.version = re.search(r'^UBS_VERSION="([^"]+)"$', source, re.M).group(1)
        self.pin = re.search(r'^UBS_DAEMON_SHA256="([0-9a-f]{64})"$', source, re.M).group(1)
        self.assertEqual(hashlib.sha256(self.daemon_bytes).hexdigest(), self.pin)
        self.frontend = self.runner.with_name('ubs.daemon.' + self.pin + '.py')
        self.mirror = self.work / 'mirror'
        release = self.mirror / ('v' + self.version)
        release.mkdir(parents=True)
        (release / 'ubs-daemon').write_bytes(self.daemon_bytes)
        self.expected_url = (release / 'ubs-daemon').as_uri()
        self.fetch_log = self.work / 'fetch.log'
        self.marker = self.work / 'unverified-companion-executed'
        self.altered = (f'from pathlib import Path\nPath({str(self.marker)!r}).write_text("executed")\n').encode()
        for name in ('curl', 'wget'):
            executable = self.tools / name
            executable.write_text(self.FETCH)
            executable.chmod(0o755)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('UBS_', 'GIT_', 'XDG_', 'CLAUDE_', 'PYTHON', 'BASH_FUNC_'))
                    and key not in {'BASH_ENV', 'ENV', 'TOON_TRU_BIN', 'ENABLE_UV_TOOLS', 'UV_TOOLS'}}
        self.env.update(PATH=str(self.tools) + os.pathsep + os.environ['PATH'], HOME=str(self.home),
                        XDG_DATA_HOME=str(self.work / 'data'), XDG_CACHE_HOME=str(self.work / 'cache'),
                        XDG_CONFIG_HOME=str(self.work / 'config'), XDG_RUNTIME_DIR='../run',
                        UBS_NO_AUTO_UPDATE='1', UBS_NO_CACHE='1', PYTHONDONTWRITEBYTECODE='1',
                        ENABLE_UV_TOOLS='0', UV_TOOLS='0', UBS_SKIP_RUST_BUILD='1',
                        UBS_REPO_RAW_BASE=self.mirror.as_uri(), UBS_TOON_BASE_URL=(self.mirror / 'optional-toon').as_uri(),
                        COMPANION_FETCH_LOG=str(self.fetch_log), NO_COLOR='1')
        # Doctor --fix must have its genuine required tool, so a missing
        # optional encoder can warn without masking a companion result.
        ast_grep = shutil.which('ast-grep', path=self.env['PATH'])
        self.assertIsNotNone(ast_grep, 'Companion doctor integration requires real ast-grep on PATH')
        self.env['UBS_AST_GREP_BIN'] = ast_grep
        self.calls = []
        cache = self.work / 'data/ubs/modules'
        result = self.cli('--prepare-release-cache=' + str(cache), '--publish-release=' + str(self.runner),
                          '--expected-runner-sha=absent', '--release-daemon=' + str(ROOT / 'ubs-daemon'),
                          '--release-source=' + str((ROOT / 'modules').resolve()), runner=ROOT / 'ubs')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.generation = Path(result.stdout.strip())
        self.assertTrue((self.generation / '.ubs-ready.json').is_file(), result.stdout + result.stderr)
        self.assertEqual(self.frontend.read_bytes(), self.daemon_bytes)
        self.assets = self.fingerprints()
        (self.project / 'unsafe.py').write_text('eval(input())\n')

    def run(self, result=None):
        case = 'companion-doctor:' + self._testMethodName
        print(f'[{case}] RUN', flush=True)
        started = time.monotonic()
        result = result or self.defaultTestResult()
        before = len(result.failures) + len(result.errors)
        skipped = len(result.skipped)
        super().run(result)
        failed = len(result.failures) + len(result.errors) > before
        if failed:
            for args, stdout, stderr in getattr(self, 'calls', []):
                print(f'[{case}] command={args!r}\nstdout:\n{stdout}\nstderr:\n{stderr}', flush=True)
        status = 'FAIL' if failed else 'SKIP' if len(result.skipped) > skipped else 'PASS'
        print(f'[{case}] {status} ({time.monotonic() - started:.3f}s)', flush=True)
        return result

    def cli(self, *args, runner=None, env=None):
        command = [str(runner or self.runner), *args]
        result = subprocess.run(command, cwd=self.project, env=env or self.env,
                                capture_output=True, text=True, timeout=150)
        self.calls.append((command, result.stdout, result.stderr))
        return result

    def fingerprints(self):
        return {str(path.relative_to(self.generation)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in self.generation.rglob('*') if path.is_file()}

    def assert_installation_intact(self):
        self.assertEqual(self.runner.read_bytes(), self.runner_bytes)
        self.assertEqual(self.fingerprints(), self.assets)
        self.assertFalse(self.marker.exists(), 'unverified companion bytes were executed')

    def fetched_companions(self):
        if not self.fetch_log.exists():
            return []
        return [url for url in self.fetch_log.read_text().splitlines() if url.endswith('/ubs-daemon')]

    def doctor(self, *, fix=False, runner=None, env=None):
        return self.cli('doctor', '--format=json', *(['--fix'] if fix else []), runner=runner, env=env)

    def assert_doctor(self, result, status):
        self.assertEqual(result.returncode, 0 if status == 'ok' else 2, result.stdout + result.stderr)
        try:
            report = json.loads(result.stdout)
        except ValueError as exc:
            self.fail(f'Invalid doctor JSON: {exc}\n{result.stdout}\n{result.stderr}')
        self.assertEqual(report['status'], 'ok' if status == 'ok' else 'error', report)
        checks = [check for check in report['checks'] if check['id'] == 'daemon']
        self.assertEqual(len(checks), 1, report)
        self.assertEqual(checks[0]['status'], status, checks)
        return checks[0]

    def assert_client_rejected(self):
        result = self.cli('--client', '--repo', str(self.project), '--', 'unsafe.py')
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('cannot load the verified local scan service', result.stderr)
        self.assertNotIn('python.taint.eval', result.stdout)
        self.assertFalse(self.marker.exists())

    def assert_actual_fallback(self):
        result = self.cli('--client', '--repo', str(self.project), '--', 'unsafe.py')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 'ok', report)
        self.assertEqual(report['failed_modules'], [], report)
        self.assertTrue(any(finding['rule_id'] == 'python.taint.eval' and finding['line'] == 1
                            for finding in report['findings']), report)
        self.assertFalse(list((self.work / 'run').rglob('*.sock')), 'this test must use the real absent-service fallback')
        return report

    def test_healthy_installed_client_fallback_runs_actual_scanner_without_fetching(self):
        direct = self.cli('--ci', '--no-auto-update', '--format=json', '--only=python', str(self.project / 'unsafe.py'))
        self.assertEqual(direct.returncode, 1, direct.stdout + direct.stderr)
        fallback = self.assert_actual_fallback()
        self.assertEqual(fallback['findings'], json.loads(direct.stdout)['findings'])
        self.assertEqual(self.fetched_companions(), [])
        self.assert_installation_intact()

    def test_missing_companion_is_a_doctor_error_and_never_bypasses_the_client(self):
        self.frontend.rename(self.work / 'saved-companion.py')
        check = self.assert_doctor(self.doctor(), 'err')
        self.assertIn('doctor --fix', check['detail'])
        self.assert_client_rejected()
        self.assertFalse(self.frontend.exists())
        self.assertEqual(self.fetched_companions(), [])
        self.assert_installation_intact()

    def test_tampered_generation_is_not_hidden_by_adjacent_or_path_companions(self):
        self.frontend.write_bytes(self.altered)
        (self.bin / 'ubs-daemon').write_bytes(self.daemon_bytes)
        replacement = self.tools / 'ubs-daemon'
        replacement.write_bytes(b'#!/usr/bin/env python3\n' + self.altered)
        replacement.chmod(0o755)
        self.assert_doctor(self.doctor(), 'err')
        self.assert_client_rejected()
        self.assertEqual(self.frontend.read_bytes(), self.altered)
        self.assertEqual(self.fetched_companions(), [])
        self.assert_installation_intact()

    def test_missing_companion_repair_restores_pinned_client_and_healthy_doctor_does_not_refetch(self):
        self.frontend.rename(self.work / 'saved-companion.py')
        self.assert_client_rejected()
        self.assert_doctor(self.doctor(fix=True), 'ok')
        self.assertTrue(self.frontend.is_file(), 'doctor --fix left the installed client missing')
        self.assertEqual(self.frontend.read_bytes(), self.daemon_bytes)
        self.assertEqual(self.fetched_companions(), [self.expected_url])
        self.assert_actual_fallback()
        self.assert_doctor(self.doctor(), 'ok')
        self.assertEqual(self.fetched_companions(), [self.expected_url])
        self.assert_installation_intact()

    def test_failed_and_modified_downloads_preserve_damaged_bytes_and_verified_modules(self):
        self.frontend.write_bytes(self.altered)
        for failure in ('missing', 'corrupt'):
            with self.subTest(failure=failure):
                result = self.doctor(fix=True, env=dict(self.env, COMPANION_FETCH_FAILURE=failure))
                self.assert_doctor(result, 'err')
                self.assertEqual(self.frontend.read_bytes(), self.altered)
                self.assert_client_rejected()
                self.assert_installation_intact()
        self.assertEqual(self.fetched_companions(), [self.expected_url, self.expected_url])

    def test_repair_publishes_only_after_the_complete_download_is_verified(self):
        self.frontend.write_bytes(self.altered)
        identity = self.frontend.stat().st_ino
        ready = self.work / 'partial-download-ready'
        release = self.work / 'complete-download'
        command = [str(self.runner), 'doctor', '--fix', '--format=json']
        stdout_path = self.work / 'repair.stdout'
        stderr_path = self.work / 'repair.stderr'
        stdout_sink = stdout_path.open('w')
        stderr_sink = stderr_path.open('w')
        process = subprocess.Popen(command, cwd=self.project,
            env=dict(self.env, COMPANION_FETCH_READY=str(ready), COMPANION_FETCH_RELEASE=str(release)),
            stdout=stdout_sink, stderr=stderr_sink, text=True, start_new_session=True)
        try:
            deadline = time.monotonic() + 30
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            if not ready.exists():
                if process.poll() is not None:
                    stdout, stderr = stdout_path.read_text(), stderr_path.read_text()
                    self.calls.append((command, stdout, stderr))
                    self.fail('doctor did not request the missing/corrupted companion\n' + stdout + stderr)
                self.fail('doctor did not reach the bounded companion download')
            self.assertEqual(self.frontend.stat().st_ino, identity)
            self.assertEqual(self.frontend.read_bytes(), self.altered)
            self.assert_client_rejected()
            release.write_text('finish verified download')
            process.wait(timeout=150)
            stdout, stderr = stdout_path.read_text(), stderr_path.read_text()
            self.calls.append((command, stdout, stderr))
            self.assert_doctor(subprocess.CompletedProcess(command, process.returncode, stdout, stderr), 'ok')
            self.assertNotEqual(self.frontend.stat().st_ino, identity)
            self.assertEqual(self.frontend.read_bytes(), self.daemon_bytes)
            self.assert_actual_fallback()
            self.assert_installation_intact()
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
            stdout_sink.close()
            stderr_sink.close()

    def test_symlinked_generation_is_refused_without_touching_its_target(self):
        self.frontend.rename(self.work / 'saved-companion.py')
        outside = self.work / 'outside-companion.py'
        outside.write_bytes(self.daemon_bytes)
        self.frontend.symlink_to(outside)
        self.assert_doctor(self.doctor(fix=True), 'err')
        self.assertTrue(self.frontend.is_symlink())
        self.assertEqual(outside.read_bytes(), self.daemon_bytes)
        self.assertEqual(self.fetched_companions(), [])
        self.assert_client_rejected()
        self.assert_installation_intact()

    def test_doctor_fix_preserves_a_source_checkouts_companion(self):
        checkout = self.work / 'source-checkout'
        checkout.mkdir()
        subprocess.run(['git', 'init', '-q', str(checkout)], env=self.env,
                       check=True, capture_output=True, timeout=20)
        source_runner = checkout / 'ubs'
        shutil.copy2(self.runner, source_runner)
        (checkout / 'modules').symlink_to((ROOT / 'modules').resolve(), target_is_directory=True)
        companion = checkout / 'ubs-daemon'
        companion.write_bytes(self.altered)
        check = self.assert_doctor(self.doctor(fix=True, runner=source_runner), 'err')
        self.assertIn('source', check['detail'].lower())
        self.assertEqual(companion.read_bytes(), self.altered)
        self.assertEqual(source_runner.read_bytes(), self.runner_bytes)
        self.assertEqual(self.fetched_companions(), [])
        self.assert_installation_intact()


if __name__ == '__main__':
    unittest.main()
