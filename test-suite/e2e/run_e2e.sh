#!/usr/bin/env bash
# End-to-end user-journey scenario runner for Ultimate Bug Scanner (bead H8).
#
# Exercises real user journeys against the real ./ubs runner and ./install.sh
# with step-level timestamped logging, per-scenario stdout/stderr artifacts
# under test-suite/artifacts/e2e/<scenario>/, and a final PASS/FAIL table.
#
# Set UBS_E2E_BREAK=1 to verify that a deliberately broken step is reported
# with its exact failing step highlighted in the summary table.

# Auto-reexec under Homebrew bash 4+ on macOS if launched via /bin/bash 3.2.
if ((BASH_VERSINFO[0] < 4)); then
  for _cand in /opt/homebrew/bin/bash /usr/local/bin/bash; do
    if [[ -x "$_cand" ]] && "$_cand" -c '((BASH_VERSINFO[0] >= 4))' 2>/dev/null; then
      exec "$_cand" "$0" "$@"
    fi
  done
  echo "error: test-suite/e2e/run_e2e.sh requires Bash 4.0+ (found $BASH_VERSION)" >&2
  exit 2
fi

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd -P)"
UBS_BIN="$REPO_ROOT/ubs"
INSTALLER="$REPO_ROOT/install.sh"
ARTIFACTS_BASE="$REPO_ROOT/test-suite/artifacts/e2e"
VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION")"

if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "error: python3 is required for test-suite/e2e/run_e2e.sh" >&2
  exit 2
fi

mkdir -p "$ARTIFACTS_BASE"

# Tracking arrays for the final PASS/FAIL summary table.
SCENARIO_NAMES=()
SCENARIO_STATUS=()
SCENARIO_ELAPSED=()
SCENARIO_FAIL_STEP=()
SCENARIO_DETAIL=()

CURRENT_SCENARIO=""
CURRENT_STEP_NUM=0
CURRENT_STEP_DESC=""
CURRENT_ART_DIR=""
LAST_RC=0
LAST_STDOUT=""
LAST_STDERR=""

BG_PIDS=()

register_bg_pid() {
  BG_PIDS+=("$1")
}

stop_bg_pid() {
  local pid="$1"
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}

cleanup_all_bg() {
  local pid
  for pid in "${BG_PIDS[@]:-}"; do
    stop_bg_pid "$pid"
  done
}
trap cleanup_all_bg EXIT

utc_now() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

mktemp_dir() {
  local prefix="$1"
  local base="${TMPDIR:-/tmp}"
  local raw
  raw="$(mktemp -d "${base%/}/${prefix}.XXXXXX")"
  (cd -- "$raw" && pwd -P)
}

compute_sha256() {
  "$PYTHON_BIN" - "$1" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
}

HTTP_PORT=""
HTTP_PID=""

start_http_server() {
  local docroot="$1"
  local log_file="$2"
  HTTP_PORT="$("$PYTHON_BIN" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  (cd "$docroot" && exec "$PYTHON_BIN" -m http.server "$HTTP_PORT" --bind 127.0.0.1 </dev/null >"$log_file" 2>&1) &
  HTTP_PID=$!
  register_bg_pid "$HTTP_PID"
  # Wait briefly until the local HTTP port accepts connections.
  "$PYTHON_BIN" - "$HTTP_PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.monotonic() + 10.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            sys.exit(0)
    except OSError:
        time.sleep(0.05)
raise SystemExit(f"local HTTP fixture did not start on 127.0.0.1:{port}")
PY
}

step_log() {
  local step_num="$1"
  local desc="$2"
  CURRENT_STEP_NUM="$step_num"
  CURRENT_STEP_DESC="$desc"
  printf '[e2e:%s] %s STEP %d %s\n' "$CURRENT_SCENARIO" "$(utc_now)" "$step_num" "$desc"
}

# Run a command, capture stdout/stderr under CURRENT_ART_DIR, and record LAST_RC.
# Usage: run_step_cmd <step_num> <slug> <description> -- <cmd...>
run_step_cmd() {
  local step_num="$1"
  local slug="$2"
  local desc="$3"
  shift 3
  if [[ "${1:-}" == "--" ]]; then
    shift
  fi
  step_log "$step_num" "$desc"
  LAST_STDOUT="$CURRENT_ART_DIR/step-${step_num}-${slug}.stdout.log"
  LAST_STDERR="$CURRENT_ART_DIR/step-${step_num}-${slug}.stderr.log"
  set +e
  "$@" >"$LAST_STDOUT" 2>"$LAST_STDERR"
  LAST_RC=$?
  set -e
  return 0
}

fail_step() {
  local msg="$1"
  printf '[e2e:%s] %s FAIL STEP %d (%s): %s\n' \
    "$CURRENT_SCENARIO" "$(utc_now)" "$CURRENT_STEP_NUM" "$CURRENT_STEP_DESC" "$msg" >&2
  if [[ -n "$LAST_STDOUT" && -s "$LAST_STDOUT" ]]; then
    echo "--- stdout ($LAST_STDOUT) tail ---" >&2
    tail -n 30 "$LAST_STDOUT" >&2 || true
  fi
  if [[ -n "$LAST_STDERR" && -s "$LAST_STDERR" ]]; then
    echo "--- stderr ($LAST_STDERR) tail ---" >&2
    tail -n 30 "$LAST_STDERR" >&2 || true
  fi
  printf '%s\t%s\n' "STEP ${CURRENT_STEP_NUM}: ${CURRENT_STEP_DESC}" "$msg" >"$CURRENT_ART_DIR/.failure"
  return 1
}

snapshot_tree() {
  local dir="$1"
  "$PYTHON_BIN" - "$dir" <<'PY'
import os, pathlib, sys
root = pathlib.Path(sys.argv[1])
entries = []
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    filenames.sort()
    rel_dir = os.path.relpath(dirpath, root)
    if rel_dir != ".":
        entries.append(f"D {rel_dir}")
    for name in filenames:
        rel = os.path.normpath(os.path.join(rel_dir, name))
        entries.append(f"F {rel}")
print("\n".join(entries))
PY
}

# ---------------------------------------------------------------------------
# Scenario 1: Fresh install -> doctor -> JSON + SARIF scan -> baseline/new-only -> uninstall
# ---------------------------------------------------------------------------
scenario_install_scan_baseline_uninstall() {
  local work
  work="$(mktemp_dir ubs-e2e-s1)"
  local home="$work/home"
  local staging="$work/release-src"
  local www="$work/www"
  local fixture="$work/fixture"
  local baseline="$work/baseline.json"
  local bin_dir="$home/.local/bin"
  mkdir -p "$home/.local/bin" "$home/.local/share" "$home/.config" "$work/uninstall-cwd" "$staging" "$www/v${VERSION}/modules" "$www/main/modules" "$fixture"

  # Stage local release fixture and HTTP module mirror.
  cp "$UBS_BIN" "$staging/ubs"
  cp "$REPO_ROOT/ubs-daemon" "$staging/ubs-daemon"
  cp "$INSTALLER" "$staging/install.sh"
  cp -R "$REPO_ROOT/modules" "$staging/modules"
  cp -R "$REPO_ROOT/modules/." "$www/v${VERSION}/modules/"
  cp -R "$REPO_ROOT/modules/." "$www/main/modules/"
  chmod +x "$staging/ubs" "$staging/install.sh"

  local http_port http_pid
  start_http_server "$www" "$CURRENT_ART_DIR/http-mirror.log"
  http_port="$HTTP_PORT"
  http_pid="$HTTP_PID"

  step_log 1 "Snapshot clean HOME before fresh installation"
  snapshot_tree "$home" >"$CURRENT_ART_DIR/home-before.txt"

  run_step_cmd 2 "install" "Fresh install into empty HOME using local release fixture and HTTP module mirror" -- \
    env -u UBS_MODULE_DIR \
      HOME="$home" \
      XDG_DATA_HOME="$home/.local/share" \
      XDG_CACHE_HOME="$home/.cache" \
      XDG_CONFIG_HOME="$home/.config" \
      TMPDIR="$work" \
      UBS_NO_AUTO_UPDATE=1 \
      UBS_ENABLE_AUTO_UPDATE=0 \
      UBS_REPO_RAW_BASE="http://127.0.0.1:${http_port}" \
      UBS_INSTALLER_WORKDIR="$work/inst-work" \
      PATH="$bin_dir:$PATH" \
      SHELL=/bin/bash \
      bash -c 'cd "$1" && bash ./install.sh --local --non-interactive --skip-ast-grep --skip-ripgrep --skip-jq --skip-typos --skip-toon --skip-doctor --skip-hooks --skip-version-check --no-path-modify --install-dir "$2"' _ "$staging" "$bin_dir"
  if [[ "$LAST_RC" -ne 0 || ! -x "$bin_dir/ubs" ]]; then
    stop_bg_pid "$http_pid"
    fail_step "fresh install failed (rc=$LAST_RC)"
    return 1
  fi

  local installed_ubs="$bin_dir/ubs"

  run_step_cmd 3 "doctor-json" "Run installed ubs doctor --format=json" -- \
    env HOME="$home" XDG_DATA_HOME="$home/.local/share" XDG_CACHE_HOME="$home/.cache" XDG_CONFIG_HOME="$home/.config" \
      NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 \
      UBS_REPO_RAW_BASE="http://127.0.0.1:${http_port}" \
      "$installed_ubs" doctor --format=json
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/doctor.json"
  if ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert isinstance(doc, dict), "doctor output is not a JSON object"
checks = {c["id"]: c["status"] for c in doc.get("checks", [])}
assert checks.get("module:bash") == "ok", f"module:bash not ok: {checks.get('module:bash')}"
assert checks.get("module:python") == "ok", f"module:python not ok: {checks.get('module:python')}"
assert doc.get("fails", 1) == 0, f"doctor reported fails={doc.get('fails')}: {doc}"
PY
  then
    stop_bg_pid "$http_pid"
    fail_step "installed ubs doctor --format=json validation failed (rc=$LAST_RC)"
    return 1
  fi

  # Populate real fixture tree with one known Bash critical bug.
  cat >"$fixture/existing.sh" <<'EOF'
#!/usr/bin/env bash
eval "$1"
EOF
  cat >"$fixture/clean.py" <<'EOF'
def add(a: int, b: int) -> int:
    return a + b
EOF

  run_step_cmd 4 "scan-json" "Scan fixture tree with --ci --format=json" -- \
    env HOME="$home" XDG_DATA_HOME="$home/.local/share" XDG_CACHE_HOME="$home/.cache" XDG_CONFIG_HOME="$home/.config" \
      NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 ENABLE_UV_TOOLS=0 \
      "$installed_ubs" --only=bash,python --ci --format=json "$fixture"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/result.json"
  if [[ "$LAST_RC" -ne 1 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("status") == "ok", f"unexpected status: {doc.get('status')}"
assert doc.get("totals", {}).get("critical", 0) >= 1, f"expected >=1 critical: {doc.get('totals')}"
rules = {f.get("rule_id") for f in doc.get("findings", [])}
assert "bash.security.eval-variable" in rules, f"missing bash.security.eval-variable in {rules}"
PY
  then
    stop_bg_pid "$http_pid"
    fail_step "JSON scan did not report expected bash.security.eval-variable finding (rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 5 "scan-sarif" "Scan fixture tree with --ci --format=sarif" -- \
    env HOME="$home" XDG_DATA_HOME="$home/.local/share" XDG_CACHE_HOME="$home/.cache" XDG_CONFIG_HOME="$home/.config" \
      NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 ENABLE_UV_TOOLS=0 \
      "$installed_ubs" --only=bash,python --ci --format=sarif "$fixture"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/sarif.json"
  if [[ "$LAST_RC" -ne 1 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("version") == "2.1.0", f"unexpected SARIF version: {doc.get('version')}"
runs = doc.get("runs") or []
assert runs, "SARIF has no runs"
results = [r for run in runs for r in (run.get("results") or [])]
assert results, "SARIF has no results"
PY
  then
    stop_bg_pid "$http_pid"
    fail_step "SARIF scan validation failed (rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 6 "save-baseline" "Save baseline with --save-baseline" -- \
    env HOME="$home" XDG_DATA_HOME="$home/.local/share" XDG_CACHE_HOME="$home/.cache" XDG_CONFIG_HOME="$home/.config" \
      NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 ENABLE_UV_TOOLS=0 \
      "$installed_ubs" --only=bash,python --ci --format=json --save-baseline="$baseline" "$fixture"
  if [[ ! -s "$baseline" ]]; then
    stop_bg_pid "$http_pid"
    fail_step "baseline file was not created at $baseline (rc=$LAST_RC)"
    return 1
  fi

  # Introduce one new Bash critical bug after baseline capture so --new-only
  # emits exactly one new finding while suppressing existing.sh.
  cat >"$fixture/new_bug.sh" <<'EOF'
#!/usr/bin/env bash
eval "$2"
EOF

  run_step_cmd 7 "new-only" "Scan after introducing a new bug with --baseline --new-only" -- \
    env HOME="$home" XDG_DATA_HOME="$home/.local/share" XDG_CACHE_HOME="$home/.cache" XDG_CONFIG_HOME="$home/.config" \
      NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 ENABLE_UV_TOOLS=0 \
      "$installed_ubs" --only=bash,python --ci --format=json --baseline="$baseline" --new-only "$fixture"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/new-only.json"
  if [[ "$LAST_RC" -ne 1 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("status") == "ok", f"unexpected status: {doc.get('status')}"
findings = doc.get("findings") or []
assert len(findings) == 1, f"expected exactly 1 new finding, got {len(findings)}: {findings}"
f = findings[0]
assert f.get("rule_id") == "bash.security.eval-variable", f"unexpected rule_id: {f}"
assert str(f.get("file", "")).endswith("new_bug.sh"), f"unexpected file: {f}"
PY
  then
    stop_bg_pid "$http_pid"
    fail_step "--new-only did not report exactly one new finding (bash.security.eval-variable in new_bug.sh, rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 8 "uninstall" "Uninstall cleanly with --uninstall --non-interactive and verify HOME restored" -- \
    bash -c 'cd "$1" && env HOME="$2" XDG_DATA_HOME="$2/.local/share" XDG_CACHE_HOME="$2/.cache" XDG_CONFIG_HOME="$2/.config" TMPDIR="$3" UBS_INSTALLER_WORKDIR="$3/uninst-work" PATH="$4:$PATH" SHELL=/bin/bash bash "$5/install.sh" --uninstall --non-interactive --skip-version-check --install-dir "$4"' _ "$work/uninstall-cwd" "$home" "$work" "$bin_dir" "$staging"
  stop_bg_pid "$http_pid"
  if [[ "$LAST_RC" -ne 0 || -e "$bin_dir/ubs" ]]; then
    fail_step "uninstall failed or left $bin_dir/ubs behind (rc=$LAST_RC)"
    return 1
  fi

  snapshot_tree "$home" >"$CURRENT_ART_DIR/home-after.txt"
  if ! diff -u "$CURRENT_ART_DIR/home-before.txt" "$CURRENT_ART_DIR/home-after.txt" >"$CURRENT_ART_DIR/home-diff.txt"; then
    fail_step "HOME tree after --uninstall differs from pre-install snapshot (see $CURRENT_ART_DIR/home-diff.txt)"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Scenario 2: Polyglot git repo with --staged and --diff
# ---------------------------------------------------------------------------
scenario_polyglot_git_staged_and_diff() {
  local work
  work="$(mktemp_dir ubs-e2e-s2)"
  local repo="$work/polyglot"
  mkdir -p "$repo"

  step_log 1 "Initialize polyglot git repository with clean baseline commit"
  (
    cd "$repo" || exit 1
    git init -q
    git config user.email "e2e@example.invalid"
    git config user.name "UBS E2E"
    cat >app.sh <<'EOF'
#!/usr/bin/env bash
echo "clean"
EOF
    cat >app.py <<'EOF'
def greet(name: str) -> str:
    return f"hello {name}"
EOF
    cat >app.js <<'EOF'
export function ok(x) { return x + 1; }
EOF
    git add app.sh app.py app.js
    git commit -q -m "initial clean polyglot repo"
  )

  step_log 2 "Stage a Bash bug and leave a Python bug unstaged"
  cat >"$repo/app.sh" <<'EOF'
#!/usr/bin/env bash
eval "$1"
EOF
  git -C "$repo" add app.sh

  cat >"$repo/app.py" <<'EOF'
def broken(user_expr):
    return eval(user_expr)
EOF

  if [[ "${UBS_E2E_BREAK:-0}" == "1" ]]; then
    step_log 3 "Deliberate failure injection via UBS_E2E_BREAK=1"
    fail_step "deliberate failure triggered by UBS_E2E_BREAK=1"
    return 1
  fi

  run_step_cmd 3 "scan-staged" "Run ./ubs --staged --ci --format=json on polyglot repo" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 ENABLE_UV_TOOLS=0 \
      "$UBS_BIN" --staged --only=bash,python --ci --format=json "$repo"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/staged.json"
  if [[ "$LAST_RC" -ne 1 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("status") == "ok", f"staged status not ok: {doc.get('status')}"
findings = doc.get("findings") or []
rules = {f.get("rule_id") for f in findings}
files = {f.get("file", "") for f in findings}
assert "bash.security.eval-variable" in rules, f"staged scan missed bash.security.eval-variable: {rules}"
assert not any(str(p).endswith("app.py") for p in files), f"staged scan leaked unstaged app.py: {files}"
PY
  then
    fail_step "--staged scan failed contract check (rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 4 "scan-diff" "Run ./ubs --diff --ci --format=json on polyglot repo" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 ENABLE_UV_TOOLS=0 \
      "$UBS_BIN" --diff --only=bash,python --ci --format=json "$repo"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/diff.json"
  if [[ "$LAST_RC" -ne 1 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("status") == "ok", f"diff status not ok: {doc.get('status')}"
findings = doc.get("findings") or []
rules = {f.get("rule_id") for f in findings}
assert "py.eval-exec" in rules, f"diff scan missed unstaged py.eval-exec: {rules}"
PY
  then
    fail_step "--diff scan did not report unstaged py.eval-exec finding (rc=$LAST_RC)"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Scenario 3: Module timeout and environment-error envelopes
# ---------------------------------------------------------------------------
scenario_timeout_and_env_errors() {
  local work
  work="$(mktemp_dir ubs-e2e-s3)"
  local target="$work/proj"
  local stub_bin="$work/bin"
  mkdir -p "$target" "$stub_bin"

  step_log 1 "Create fixture project and slow ubs-python stub"
  cat >"$target/clean.py" <<'EOF'
value = 1
EOF
  cat >"$target/bad.sh" <<'EOF'
#!/usr/bin/env bash
eval "$1"
EOF
  cat >"$stub_bin/ubs-python" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--help" ]]; then
  echo "contract: v2"
  exit 0
fi
sleep 30
EOF
  chmod +x "$stub_bin/ubs-python"

  run_step_cmd 2 "module-timeout" "Run ./ubs with UBS_MODULE_TIMEOUT=5 and assert partial envelope keeps healthy findings" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 \
      UBS_MODULE_TIMEOUT=5 UBS_MODULE_TIMEOUT_GRACE=1 \
      PATH="$stub_bin:$PATH" \
      "$UBS_BIN" --only=python,bash --format=json "$target"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/timeout-result.json"
  if [[ "$LAST_RC" -ne 2 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("status") == "partial", f"expected partial status, got {doc.get('status')}"
failed = doc.get("failed_modules") or []
assert any(m.get("language") == "python" for m in failed), f"python missing from failed_modules: {failed}"
assert int(doc.get("totals", {}).get("critical", 0)) >= 1, f"healthy bash critical lost: {doc.get('totals')}"
PY
  then
    fail_step "module-timeout envelope check failed (rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 3 "env-error-envelope" "Invoke ./ubs with conflicting config options and assert structured exit-2 JSON error envelope" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 \
      "$UBS_BIN" --format=json --config="$target/.ubs.json" --no-config "$target"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/env-error.json"
  if [[ "$LAST_RC" -ne 2 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("status") in ("error", "refused"), f"expected error/refused status, got {doc}"
assert doc.get("exit_code") == 2, f"expected exit_code=2, got {doc}"
assert doc.get("reason") == "invalid-config", f"expected reason=invalid-config, got {doc}"
PY
  then
    fail_step "environment-error JSON envelope check failed (rc=$LAST_RC)"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Scenario 4: Tampered helper/module refusal and doctor --fix recovery
# ---------------------------------------------------------------------------
scenario_tampered_helper_and_doctor_fix() {
  local work
  work="$(mktemp_dir ubs-e2e-s4)"
  local www="$work/www"
  local sandbox_modules="$work/sandbox_modules"
  local proj="$work/proj"
  mkdir -p "$www/v${VERSION}/modules" "$www/main/modules" "$sandbox_modules" "$proj"
  cp -R "$REPO_ROOT/modules/." "$www/v${VERSION}/modules/"
  cp -R "$REPO_ROOT/modules/." "$www/main/modules/"
  printf 'x = 1\n' >"$proj/ok.py"

  local http_port http_pid
  start_http_server "$www" "$CURRENT_ART_DIR/http-mirror.log"
  http_port="$HTTP_PORT"
  http_pid="$HTTP_PID"

  run_step_cmd 1 "seed-sandbox" "Populate sandbox module-dir via ubs doctor --fix against local HTTP mirror" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 \
      UBS_REPO_RAW_BASE="http://127.0.0.1:${http_port}" \
      "$UBS_BIN" doctor --fix --module-dir="$sandbox_modules"
  if [[ "$LAST_RC" -ne 0 ]]; then
    stop_bg_pid "$http_pid"
    fail_step "initial doctor --fix seeding failed (rc=$LAST_RC)"
    return 1
  fi

  local mod_file="$sandbox_modules/ubs-python.sh"
  local helper_file="$sandbox_modules/helpers/resource_lifecycle_py.py"
  local orig_mod_sha orig_helper_sha
  orig_mod_sha="$(compute_sha256 "$mod_file")"
  orig_helper_sha="$(compute_sha256 "$helper_file")"

  step_log 2 "Tamper with cached module ubs-python.sh and helper resource_lifecycle_py.py"
  printf '#!/usr/bin/env bash\n# tampered\nexit 99\n' >"$mod_file"
  printf '# tampered helper\n' >"$helper_file"

  run_step_cmd 3 "doctor-detects-tamper" "Run ubs doctor --format=json without --fix and verify exit 2 + error checks" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 \
      UBS_REPO_RAW_BASE="http://127.0.0.1:${http_port}" \
      "$UBS_BIN" doctor --format=json --module-dir="$sandbox_modules"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/doctor-tampered.json"
  if [[ "$LAST_RC" -ne 2 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
checks = {c["id"]: c["status"] for c in doc.get("checks", [])}
assert doc.get("status") == "error", f"expected status=error, got {doc.get('status')}"
assert checks.get("module:python") == "err", f"expected module:python=err, got {checks.get('module:python')}"
assert checks.get("helper:helpers/resource_lifecycle_py.py") == "err", (
    f"expected helper=err, got {checks.get('helper:helpers/resource_lifecycle_py.py')}"
)
PY
  then
    stop_bg_pid "$http_pid"
    fail_step "doctor did not flag tampered module and helper (rc=$LAST_RC)"
    return 1
  fi

  local standalone_bin="$work/standalone/ubs"
  local offline_mirror="$work/offline-empty"
  mkdir -p "$work/standalone" "$offline_mirror"
  cp "$UBS_BIN" "$standalone_bin"
  chmod +x "$standalone_bin"

  run_step_cmd 4 "scan-refuses-tampered" "Run standalone ubs offline against tampered module-dir and verify exit-2 refusal" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 UBS_NO_CACHE=1 \
      UBS_MODULE_DIR="$sandbox_modules" \
      UBS_REPO_RAW_BASE="file://${offline_mirror}" \
      "$standalone_bin" --only=python --module-dir="$sandbox_modules" --ci --format=json "$proj"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/tampered-scan.json"
  if [[ "$LAST_RC" -ne 2 ]]; then
    stop_bg_pid "$http_pid"
    fail_step "scan with tampered module did not refuse with exit 2 (got rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 5 "doctor-fix-restores" "Recover tampered assets with ubs doctor --format=json --fix and verify SHA-256 restoration" -- \
    env NO_COLOR=1 CI=1 UBS_NO_AUTO_UPDATE=1 UBS_ENABLE_AUTO_UPDATE=0 \
      UBS_REPO_RAW_BASE="http://127.0.0.1:${http_port}" \
      "$UBS_BIN" doctor --format=json --fix --module-dir="$sandbox_modules"
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/doctor-fixed.json"
  stop_bg_pid "$http_pid"
  if [[ "$LAST_RC" -ne 0 ]] || ! "$PYTHON_BIN" - "$LAST_STDOUT" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
checks = {c["id"]: c["status"] for c in doc.get("checks", [])}
assert doc.get("status") == "ok" and doc.get("fails") == 0, f"doctor --fix not ok: {doc}"
assert checks.get("module:python") == "ok"
assert checks.get("helper:helpers/resource_lifecycle_py.py") == "ok"
PY
  then
    fail_step "doctor --fix recovery check failed (rc=$LAST_RC)"
    return 1
  fi

  local fixed_mod_sha fixed_helper_sha
  fixed_mod_sha="$(compute_sha256 "$mod_file")"
  fixed_helper_sha="$(compute_sha256 "$helper_file")"
  if [[ "$fixed_mod_sha" != "$orig_mod_sha" || "$fixed_helper_sha" != "$orig_helper_sha" ]]; then
    fail_step "restored SHA-256 did not match original bytes"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Scenario 5: Daemon warm path (serve -> cold miss -> warm cache hit -> stop)
# ---------------------------------------------------------------------------
scenario_daemon_warm_path() {
  local work
  work="$(mktemp_dir ubs-e2e-s5)"
  local repo="$work/repo"
  local rt_dir="$work/run"
  local cache_dir="$work/cache"
  local home_dir="$work/home"
  mkdir -p "$repo" "$rt_dir" "$cache_dir" "$home_dir"
  chmod 700 "$rt_dir"

  cat >"$repo/bad.sh" <<'EOF'
#!/usr/bin/env bash
eval "$1"
EOF

  mkdir -p "$home_dir/.local/share" "$home_dir/.config"

  local -a daemon_env=(
    env -i
    "PATH=$PATH"
    "HOME=$home_dir"
    "XDG_DATA_HOME=$home_dir/.local/share"
    "XDG_CONFIG_HOME=$home_dir/.config"
    "XDG_CACHE_HOME=$cache_dir"
    "XDG_RUNTIME_DIR=../run"
    "PYTHONDONTWRITEBYTECODE=1"
    "NO_COLOR=1"
    "CI=1"
    "UBS_KEEP_TEMP=0"
    "UBS_NO_AUTO_UPDATE=1"
    "UBS_ENABLE_AUTO_UPDATE=0"
    "ENABLE_UV_TOOLS=0"
  )

  step_log 1 "Start ubs serve daemon for temporary repository"
  # Use relative XDG_RUNTIME_DIR from repo so Unix socket path stays <= 100 bytes (GH #166).
  (
    cd "$repo" || exit 1
    "${daemon_env[@]}" "$UBS_BIN" serve --repo "$repo" --idle-timeout 60 >"$CURRENT_ART_DIR/daemon.stdout.log" 2>"$CURRENT_ART_DIR/daemon.stderr.log"
  ) &
  local daemon_pid=$!
  register_bg_pid "$daemon_pid"

  # Wait up to 10s for daemon status to become ready.
  local ready=0
  local _attempt
  for ((_attempt = 1; _attempt <= 40; _attempt++)); do
    if (cd "$repo" && "${daemon_env[@]}" "$UBS_BIN" daemon status --repo "$repo" >"$CURRENT_ART_DIR/status-ready.json" 2>"$CURRENT_ART_DIR/status-ready.stderr.log"); then
      ready=1
      break
    fi
    sleep 0.25
  done
  if [[ "$ready" -ne 1 ]]; then
    stop_bg_pid "$daemon_pid"
    fail_step "ubs serve daemon did not become ready within 10s (see $CURRENT_ART_DIR/daemon.stderr.log)"
    return 1
  fi

  run_step_cmd 2 "daemon-cold-scan" "Run first daemon client scan via CLI (cold cache miss)" -- \
    bash -c 'cd "$1" && shift && "$@"' _ "$repo" "${daemon_env[@]}" "$UBS_BIN" --client --repo "$repo" --format=json --require-daemon bad.sh
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/daemon-cold.json"
  if [[ "$LAST_RC" -ne 1 ]]; then
    stop_bg_pid "$daemon_pid"
    fail_step "cold daemon scan did not report expected exit 1 (got rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 3 "daemon-warm-and-invalidate" "Verify warm cache hit (cached=true) and edit invalidation (cached=false) against live daemon" -- \
    bash -c 'cd "$1" && shift && "$@"' _ "$repo" "${daemon_env[@]}" "$PYTHON_BIN" - "$REPO_ROOT/ubs-daemon" "$repo" "$UBS_BIN" "$CURRENT_ART_DIR/daemon-cold.json" <<'PY'
import importlib.machinery, importlib.util, json, os, pathlib, sys

daemon_path, repo_str, scanner_str, cold_path = sys.argv[1:5]
repo = pathlib.Path(repo_str).resolve()
os.chdir(repo)

loader = importlib.machinery.SourceFileLoader("ubs_daemon_e2e", daemon_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
daemon = importlib.util.module_from_spec(spec)
loader.exec_module(daemon)

req = {
    "protocol": 1,
    "op": "scan",
    "root": str(repo),
    "scanner": scanner_str,
    "environment": daemon.environment_key(),
    "paths": ["bad.sh"],
    "format": "json",
}
warm = daemon.request_service(repo, req, 60)
assert warm.get("exit_code") == 1, f"warm exit_code != 1: {warm}"
assert warm.get("cached") is True, f"expected cached=True on warm scan, got: {warm}"
cold_doc = json.load(open(cold_path, encoding="utf-8"))
warm_doc = json.loads(warm["stdout"])
assert cold_doc.get("status") == "ok" and warm_doc.get("status") == "ok"
assert cold_doc.get("totals") == warm_doc.get("totals"), (cold_doc.get("totals"), warm_doc.get("totals"))

# Edit bad.sh to clean and prove the daemon invalidates the cache.
(repo / "bad.sh").write_text("#!/usr/bin/env bash\necho clean\n", encoding="utf-8")
changed = daemon.request_service(repo, req, 60)
assert changed.get("cached") is False, f"expected cached=False after edit, got: {changed}"
assert changed.get("exit_code") == 0, f"expected exit_code=0 after clean edit: {changed}"
print(json.dumps({"warm_cached": warm["cached"], "warm_ms": warm.get("elapsed_ms"), "after_edit_cached": changed["cached"], "after_edit_exit": changed["exit_code"]}))
PY
  if [[ "$LAST_RC" -ne 0 ]]; then
    stop_bg_pid "$daemon_pid"
    fail_step "daemon warm-hit and edit-invalidation verification failed (rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 4 "daemon-cli-post-edit" "Confirm CLI --client --require-daemon returns exit 0 after edit" -- \
    bash -c 'cd "$1" && shift && "$@"' _ "$repo" "${daemon_env[@]}" "$UBS_BIN" --client --repo "$repo" --format=json --require-daemon bad.sh
  cp "$LAST_STDOUT" "$CURRENT_ART_DIR/daemon-clean.json"
  if [[ "$LAST_RC" -ne 0 ]]; then
    stop_bg_pid "$daemon_pid"
    fail_step "post-edit daemon CLI scan did not return exit 0 (got rc=$LAST_RC)"
    return 1
  fi

  run_step_cmd 5 "daemon-stop" "Stop repository daemon cleanly" -- \
    bash -c 'cd "$1" && shift && "$@"' _ "$repo" "${daemon_env[@]}" "$UBS_BIN" daemon stop --repo "$repo"
  wait "$daemon_pid" 2>/dev/null || true
  if [[ "$LAST_RC" -ne 0 ]]; then
    fail_step "ubs daemon stop failed (rc=$LAST_RC)"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Scenario runner & summary table
# ---------------------------------------------------------------------------
run_scenario() {
  local name="$1"
  local fn="$2"
  local started=$SECONDS

  CURRENT_SCENARIO="$name"
  CURRENT_STEP_NUM=0
  CURRENT_STEP_DESC="init"
  CURRENT_ART_DIR="$ARTIFACTS_BASE/$name"
  LAST_RC=0
  LAST_STDOUT=""
  LAST_STDERR=""

  mkdir -p "$CURRENT_ART_DIR"
  : >"$CURRENT_ART_DIR/.failure"

  printf '[e2e:%s] %s START\n' "$name" "$(utc_now)"
  local rc=0
  if "$fn"; then
    rc=0
  else
    rc=$?
  fi
  local elapsed=$((SECONDS - started))

  SCENARIO_NAMES+=("$name")
  SCENARIO_ELAPSED+=("${elapsed}s")
  if [[ "$rc" -eq 0 ]]; then
    SCENARIO_STATUS+=("PASS")
    SCENARIO_FAIL_STEP+=("-")
    SCENARIO_DETAIL+=("artifacts: test-suite/artifacts/e2e/$name")
    printf '[e2e:%s] %s PASS (%ss)\n' "$name" "$(utc_now)" "$elapsed"
  else
    SCENARIO_STATUS+=("FAIL")
    local fail_step detail
    if [[ -s "$CURRENT_ART_DIR/.failure" ]]; then
      IFS=$'\t' read -r fail_step detail <"$CURRENT_ART_DIR/.failure"
    else
      fail_step="STEP ${CURRENT_STEP_NUM}: ${CURRENT_STEP_DESC}"
      detail="exited with status $rc"
    fi
    SCENARIO_FAIL_STEP+=("$fail_step")
    SCENARIO_DETAIL+=("$detail")
    printf '[e2e:%s] %s FAIL (%ss) at %s\n' "$name" "$(utc_now)" "$elapsed" "$fail_step"
  fi
  echo ""
}

run_scenario "install_scan_baseline_uninstall" scenario_install_scan_baseline_uninstall
run_scenario "polyglot_git_staged_and_diff" scenario_polyglot_git_staged_and_diff
run_scenario "timeout_and_env_errors" scenario_timeout_and_env_errors
run_scenario "tampered_helper_and_doctor_fix" scenario_tampered_helper_and_doctor_fix
run_scenario "daemon_warm_path" scenario_daemon_warm_path

echo "================================================================================"
echo "UBS E2E SCENARIO SUMMARY"
echo "================================================================================"
printf '%-36s %-6s %-8s %s\n' "SCENARIO" "STATUS" "TIME" "FAILING STEP / ARTIFACTS"
printf '%-36s %-6s %-8s %s\n' "------------------------------------" "------" "--------" "----------------------------------------"

failed_count=0
for idx in "${!SCENARIO_NAMES[@]}"; do
  status="${SCENARIO_STATUS[$idx]}"
  if [[ "$status" == "FAIL" ]]; then
    failed_count=$((failed_count + 1))
    printf '%-36s %-6s %-8s >>> %s (%s)\n' \
      "${SCENARIO_NAMES[$idx]}" "$status" "${SCENARIO_ELAPSED[$idx]}" \
      "${SCENARIO_FAIL_STEP[$idx]}" "${SCENARIO_DETAIL[$idx]}"
  else
    printf '%-36s %-6s %-8s %s\n' \
      "${SCENARIO_NAMES[$idx]}" "$status" "${SCENARIO_ELAPSED[$idx]}" \
      "${SCENARIO_DETAIL[$idx]}"
  fi
done
echo "================================================================================"

if [[ "$failed_count" -gt 0 ]]; then
  echo "❌ E2E suite failed ($failed_count/${#SCENARIO_NAMES[@]} scenarios failed)."
  exit 1
fi
echo "✅ All ${#SCENARIO_NAMES[@]} E2E scenarios passed."
