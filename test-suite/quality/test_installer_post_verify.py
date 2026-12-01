"""A verified install checks the binary it installed, not whatever PATH finds.

install.sh's post-install verification ran `ubs --help` and a smoke scan with
the first `ubs` on PATH. With --no-path-modify (or a stale copy earlier on
PATH) that is a different, unauthenticated scanner: the checks vouched for
the wrong binary, and an older ubs fetched its modules from mutable main in
the middle of a signed install.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import test_verified_release as verified_release

STALE_UBS = r'''#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STALE_UBS_LOG"
exit 0
'''


class InstallerWorkdirTests(unittest.TestCase):
    """Exercise startup and EXIT cleanup without network or installation."""

    installer = Path(__file__).resolve().parents[2] / "install.sh"

    def invoke(self, cwd, work, **env):
        return subprocess.run(
            ["bash", str(self.installer), "--info"], cwd=cwd,
            env={**os.environ, "HOME": str(cwd), "UBS_INSTALLER_WORKDIR": work, **env},
            capture_output=True, text=True, timeout=15,
        )

    def test_rejected_paths_survive_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            occupied = root / "occupied"
            occupied.mkdir()
            marker = occupied / "keep"
            marker.write_text("existing contents")
            (root / "dangling").symlink_to(root / "missing")
            for path in (occupied, marker, root / "dangling"):
                with self.subTest(path=path):
                    result = self.invoke(root, str(path.relative_to(root)))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("path already exists", result.stderr)
                    self.assertEqual(marker.read_text(), "existing contents")
                    self.assertTrue((root / "dangling").is_symlink())

    def test_only_exclusive_creator_can_clean_workdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "nested" / "private work"
            tools = root / "bin"
            tools.mkdir()
            # Interleave a competing creator after the existence check and
            # immediately before the real mkdir for the requested leaf.
            mkdir = tools / "mkdir"
            mkdir.write_text(
                '#!/usr/bin/env bash\n'
                'if [[ "${!#}" == "$UBS_INSTALLER_WORKDIR" ]]; then\n'
                '  command -p mkdir -- "$UBS_INSTALLER_WORKDIR" || exit 1\n'
                '  echo owner > "$UBS_INSTALLER_WORKDIR/marker"\n'
                'fi\n'
                'command -p mkdir "$@"\n'
            )
            mkdir.chmod(0o755)
            result = self.invoke(root, str(work), PATH=str(tools) + os.pathsep + os.environ["PATH"])
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((work / "marker").read_text(), "owner\n")
            fresh = Path("other parent") / "private work"
            result = self.invoke(root, str(fresh))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / fresh.parent).is_dir())
            self.assertFalse((root / fresh).exists())


class UninstallPreviewTests(unittest.TestCase):
    def test_uninstall_preview_preserves_installed_and_absent_state(self):
        for flags, populated, config, python in (
            (['--uninstall', '--dry-run'], True, 'dry_run=0\n', sys.executable),
            (['--dry-run', '--uninstall'], False, '', '/nonexistent/ubs-test-python'),
            (['--uninstall'], True, 'dry_run=yes\n', '/nonexistent/ubs-test-python'),
        ):
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home, project = root / 'home', root / 'project'
                home.mkdir()
                project.mkdir()
                binary_dir = root / 'bin'
                work = root / 'work' / 'child'
                # Running a broken implementation must never uninstall a real
                # system runner, touch its installer lock or modify the crontab.
                name = 'ubs-preview-' + root.name
                source = InstallerWorkdirTests.installer.read_text()
                self.assertIn('INSTALL_NAME="ubs"', source)
                self.assertIn('LOCK_FILE="/tmp/ubs-install.lock"', source)
                source = source.replace('INSTALL_NAME="ubs"', f'INSTALL_NAME="{name}"')
                source = source.replace('LOCK_FILE="/tmp/ubs-install.lock"', 'LOCK_FILE="$HOME/installer.lock"')
                installer = root / 'install.sh'
                installer.write_text(source)
                # Functions take precedence over external tools even when the
                # temporary filesystem is mounted noexec.
                shell_env = root / 'shell-env'
                shell_env.write_text(''.join(
                    f'{tool}() {{ echo {tool} >> "$HOME/tool-calls"; return 1; }}\n'
                    for tool in ('crontab', 'curl', 'sudo')))
                if populated:
                    for path, contents in {
                        binary_dir / name: '#!/bin/sh\n# UBS Meta-Runner\n',
                        binary_dir / (name + '.update.lock'): '',
                        home / '.bashrc': '# Ultimate Bug Scanner alias\nalias ubs="ubs"\n',
                        home / '.config/ubs/install.conf': config,
                        home / '.cache/ubs/result': 'persist cached results\n',
                        project / '.claude/hooks/on-file-write.sh': 'project hook\n',
                        project / 'AGENTS.md': '# Project instructions\n',
                    }.items():
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(contents)
                if flags == ['--uninstall']:
                    work.mkdir(parents=True)
                    (work / 'owner').write_text('occupied workdir\n')

                def snapshot():
                    return {p.relative_to(root): (p.read_bytes() if p.is_file() else None)
                            for p in root.rglob('*')}

                env = dict(HOME=str(home), SHELL='/bin/bash', CI='true', PATH=os.defpath,
                           BASH_ENV=str(shell_env), GIT_CEILING_DIRECTORIES=str(root),
                           XDG_DATA_HOME=str(home / '.local/share'),
                           XDG_CONFIG_HOME=str(home / '.config'), XDG_CACHE_HOME=str(home / '.cache'),
                           UBS_INSTALLER_WORKDIR=str(work), UBS_PYTHON=python)
                before = snapshot()
                run = subprocess.run([shutil.which('bash'), str(installer), *flags,
                                      '--install-dir', str(binary_dir), '--non-interactive'],
                                     cwd=project, env=env, capture_output=True, text=True,
                                     timeout=15)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn('[dry-run]', run.stdout)
                self.assertIn(str(binary_dir), run.stdout)
                self.assertEqual(snapshot(), before)


class InstallerPostVerifyTests(unittest.TestCase):
    # Reuse the release fixture without collecting its tests a second time.
    _base = verified_release.VerifiedReleaseTests
    setUp = _base.setUp
    sign = _base.sign
    run_verify = _base.run_verify
    fetches = _base.fetches
    prepare_unsigned_update = _base.prepare_unsigned_update
    del _base

    def install_flags(self, destination, *, doctor=False, hooks=False):
        flags = ['--non-interactive', '--skip-ast-grep', '--skip-ripgrep', '--skip-jq',
                 '--skip-bun', '--skip-type-narrowing', '--skip-typos', '--skip-toon',
                 '--no-path-modify', '--skip-version-check', '--install-dir', str(destination)]
        if not doctor:
            flags.append('--skip-doctor')
        if not hooks:
            flags.append('--skip-hooks')
        return flags

    def prepare_installer(self, response='', *, smoke_exit=1, smoke_delay=0):
        self.prepare_unsigned_update()
        runner_path = self.bundle / 'ubs'
        runner = runner_path.read_text()
        # Keep the real signed candidate, complete pins, and hidden publisher.
        # These tests double only post-publication status responses; a marker
        # on a fake runner must not stand in for preparing the actual runtime.
        transaction_end = '''if [[ -n "$RELEASE_LOCAL_SOURCE$RELEASE_PUBLISH_TARGET$RELEASE_EXPECTED_SHA" || "$RELEASE_DAEMON_SOURCE" != "-" ]]; then
  say_err 'ERROR: release transaction options require --prepare-release-cache'
  exit 2
fi
'''
        self.assertEqual(runner.count(transaction_end), 1,
                         'Cannot locate the end of the real release transaction')
        smoke_response = r'''
# Fixture response for only install.sh's known smoke request. Other scans
# retain the real scanner, and hidden release preparation exits above here.
if [[ ${#UBS_ORIGINAL_ARGS[@]} -eq 4 \
      && "${UBS_ORIGINAL_ARGS[0]:-}" == "--fail-on-warning" \
      && "${UBS_ORIGINAL_ARGS[1]:-}" == "--ci" \
      && "${UBS_ORIGINAL_ARGS[2]:-}" == "--only=js" \
      && "${UBS_ORIGINAL_ARGS[3]:-}" == */ubs-smoke.* ]]; then
  [[ "$UBS_ALLOW_PARTIAL" == 0 && "$UBS_ALLOW_NO_SCAN" == 0 ]] || exit 2
  sleep %d
  exit %d
fi
''' % (smoke_delay, smoke_exit)
        runner_path.write_text(runner.replace(
            transaction_end, transaction_end + smoke_response + response + '\n', 1))
        self.env['UBS_INSTALLER_WORKDIR'] = str(self.root / 'work')
        self.sign()

    def enable_smoke(self):
        ast_grep = self.bin / 'ast-grep'
        ast_grep.write_text('#!/usr/bin/env bash\necho "ast-grep 0.45.3"\n')
        ast_grep.chmod(0o755)

    def test_clean_smoke_result_cannot_verify_known_bug(self):
        self.prepare_installer(smoke_exit=0)
        self.enable_smoke()
        result = self.run_verify('--artifact-dir', str(self.bundle), '--',
                                 *self.install_flags(self.home / 'installed'), expected=1)
        self.assertIn('scanner did not flag known bugs (exit 0)', result.stderr)
        self.assertNotIn('INSTALLATION COMPLETE', result.stdout)

    def test_slow_cold_start_can_verify_detection(self):
        self.env.update(UBS_ALLOW_PARTIAL="1", UBS_ALLOW_NO_SCAN="1")
        self.prepare_installer(smoke_exit=1, smoke_delay=11)
        self.enable_smoke()
        result = self.run_verify('--artifact-dir', str(self.bundle), '--',
                                 *self.install_flags(self.home / 'installed'))
        self.assertIn('Smoke test PASSED', result.stdout)

    def test_missing_installed_binary_cannot_fall_back_to_path(self):
        stale = self.bin / 'ubs'
        stale.write_text(STALE_UBS)
        stale.chmod(0o755)
        log = self.root / 'stale.log'
        env = {**self.env, 'STALE_UBS_LOG': str(log)}
        # Isolate the verification step that runs after publication. The
        # destination can disappear independently before the installer checks it.
        installer = (verified_release.ROOT / 'install.sh').read_text()
        start = installer.index('verify_installation() {\n')
        end = installer.index('\nrun_self_tests_if_requested() {', start)
        driver = installer[start:end] + """
RUN_VERIFICATION=1
INSTALL_NAME=ubs
dry_run_enabled(){ return 1; }
determine_install_dir(){ printf '%s\\n' "$HOME/installed"; }
log_section(){ :; }
log(){ :; }
success(){ :; }
error(){ echo "$*" >&2; }
verify_installation
"""
        result = subprocess.run(['bash', '-eu', '-c', driver], cwd=self.project, env=env,
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('Installed scanner missing or not executable', result.stderr)
        self.assertFalse(log.exists())

    def test_failed_smoke_scan_is_not_reported_as_detection_success(self):
        self.prepare_installer(smoke_exit=2)
        # Only the smoke response is doubled in this status-handling test;
        # keep ast-grep available so the installer must actually run the smoke.
        self.enable_smoke()
        result = self.run_verify('--artifact-dir', str(self.bundle), '--',
                                 *self.install_flags(self.home / 'installed'), expected=1)
        self.assertIn('Smoke test could not verify the installation (exit 2)', result.stderr)
        self.assertNotIn('Smoke test PASSED', result.stdout)
        self.assertNotIn('INSTALLATION COMPLETE', result.stdout)

    def test_failed_cache_repair_cannot_print_installation_complete(self):
        self.prepare_installer('''
if [[ "$MODE" == doctor ]]; then
  printf '%s\\n' '{"status":"error","checks":[{"id":"helper:contract.json","status":"err","detail":"checksum mismatch"}]}'
  exit 2
fi
''')
        result = self.run_verify('--artifact-dir', str(self.bundle), '--',
                                 *self.install_flags(self.home / 'installed', doctor=True), expected=1)
        self.assertIn('Post-install health verification failed', result.stderr)
        self.assertNotIn('INSTALLATION COMPLETE', result.stdout)

    def test_explicitly_skipped_optional_dependency_remains_a_warning(self):
        self.prepare_installer('''
if [[ "$MODE" == doctor ]]; then
  printf '%s\\n' '{"status":"error","checks":[{"id":"ast-grep","status":"err","detail":"not installed"}]}'
  exit 2
fi
''')
        result = self.run_verify('--artifact-dir', str(self.bundle), '--',
                                 *self.install_flags(self.home / 'installed', doctor=True))
        self.assertIn('explicitly skipped ast-grep dependency', result.stdout)
        self.assertIn('INSTALLATION COMPLETE', result.stdout)

    def test_cron_executes_with_trust_and_cache_configuration_and_replaces_legacy_job(self):
        log = self.root / 'cron-executed.json'
        response = '''
if [[ "${UBS_ORIGINAL_ARGS[0]:-}" == --update ]]; then
  python3 -I -S - "$BASH" "${UBS_ORIGINAL_ARGS[@]}" <<'PY'
import json, os, pathlib, sys
pathlib.Path(''' + repr(str(log)) + ''').write_text(json.dumps({
    'args': sys.argv[2:], 'bash': sys.argv[1],
    'key': os.environ.get('UBS_MINISIGN_PUBKEY'),
    'data': os.environ.get('XDG_DATA_HOME'),
    'cache': os.environ.get('XDG_CACHE_HOME'),
    'source': os.environ.get('UBS_RELEASE_BASE')}))
PY
  exit 0
fi
'''
        self.prepare_installer(response)
        destination = self.home / "bin'quoted%dir"
        data = self.home / 'data with spaces'
        data.mkdir()
        key = "custom'key%literal;$(touch should-not-exist)"
        self.env.update(UBS_MINISIGN_PUBKEY=key, XDG_DATA_HOME=str(data),
                        XDG_CACHE_HOME=str(self.home / 'cache with spaces'),
                        UBS_RELEASE_BASE='https://updates.example.invalid/custom')
        config = self.home / '.config/ubs'
        config.mkdir(parents=True)
        (config / 'install.conf').write_text('auto_update=1\n')
        crontab = self.root / 'crontab'
        self.env['CRONTAB_SHIM_FILE'] = str(crontab)
        shim = self.bin / 'crontab'
        shim.write_text('''#!/usr/bin/env bash
case "${1:-}" in
  -l) [[ ! -f "$CRONTAB_SHIM_FILE" ]] || cat "$CRONTAB_SHIM_FILE" ;;
  -) cat > "$CRONTAB_SHIM_FILE" ;;
  *) exit 1 ;;
esac
''')
        shim.chmod(0o755)
        unrelated = '15 * * * * /usr/bin/true # another program\n'
        other_install = '0 0 * * * /other/ubs --update # Ultimate Bug Scanner Auto-Update\n'
        legacy = (f'0 0 * * * {destination}/ubs --update --quiet --non-interactive '
                  '>/dev/null 2>&1 # Ultimate Bug Scanner Auto-Update\n')
        crontab.write_text(unrelated + other_install + legacy)
        flags = self.install_flags(destination, hooks=True)
        self.run_verify('--artifact-dir', str(self.bundle), '--', *flags)
        first = crontab.read_text()
        self.assertIn(unrelated, first)
        self.assertIn(other_install, first)
        self.assertNotIn(legacy, first)
        self.run_verify('--artifact-dir', str(self.bundle), '--', *flags)
        self.assertEqual(crontab.read_text(), first)
        jobs = [line for line in first.splitlines()
                if '# Ultimate Bug Scanner Auto-Update' in line and '/other/ubs ' not in line]
        self.assertEqual(len(jobs), 1, first)
        command = jobs[0].split(None, 5)[5]
        self.assertIsNone(re.search(r'(?<!\\)%', command), command)
        # cron removes the escape before passing a literal percent to /bin/sh.
        command = command.replace(r'\%', '%')
        result = subprocess.run(['/bin/sh', '-c', command], cwd=self.project,
                                env={'HOME': str(self.home), 'PATH': '/usr/bin:/bin'},
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        event = json.loads(log.read_text())
        self.assertEqual(event['args'], ['--update', '--quiet', '--non-interactive'])
        self.assertTrue(Path(event['bash']).is_absolute())
        self.assertEqual(event['key'], key)
        self.assertEqual(event['data'], str(data.resolve()))
        self.assertEqual(event['cache'], self.env['XDG_CACHE_HOME'])
        self.assertEqual(event['source'], self.env['UBS_RELEASE_BASE'])
        self.assertFalse((self.project / 'should-not-exist').exists())

    def test_post_install_checks_run_the_installed_binary(self):
        self.prepare_installer()
        stale_dir = self.root / 'stale-bin'
        stale_dir.mkdir()
        stale = stale_dir / 'ubs'
        stale.write_text(STALE_UBS)
        stale.chmod(0o755)
        log = self.root / 'stale-ubs.log'
        destination = self.home / 'installed'
        self.env.update(PATH=str(stale_dir) + ':' + self.env['PATH'], STALE_UBS_LOG=str(log),
                        UBS_INSTALLER_WORKDIR=str(self.root / 'work'))
        flags = ['--easy-mode', '--skip-ast-grep', '--skip-ripgrep', '--skip-jq',
                 '--skip-bun', '--skip-type-narrowing', '--skip-typos', '--skip-toon',
                 '--skip-doctor', '--skip-hooks', '--no-path-modify',
                 '--install-dir', str(destination)]
        result = self.run_verify('--artifact-dir', str(self.bundle), '--', *flags)
        self.assertEqual((destination / 'ubs').read_bytes(), (self.bundle / 'ubs').read_bytes())
        self.assertFalse(log.exists(), 'post-install verification executed the PATH ubs: '
                         + (log.read_text() if log.exists() else ''))
        self.assertIn('ubs executes successfully', result.stdout + result.stderr)
        self.assertFalse([item for item in self.fetches()
                          if 'raw.githubusercontent.com' in item['url']], json.dumps(self.fetches()))


if __name__ == '__main__':
    unittest.main()
