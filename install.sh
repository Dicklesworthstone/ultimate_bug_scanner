#!/usr/bin/env bash
set -euo pipefail
umask 022
shopt -s lastpipe 2>/dev/null || true

# Ultimate Bug Scanner - Installation Script
# https://github.com/Dicklesworthstone/ultimate_bug_scanner

# VERSION selects which release's artifacts get installed. From a repo
# checkout it comes from the VERSION file (pinned tag); when the script is
# piped from curl it stays "main", which maps to the latest release below.
VERSION_DEFAULT="main"

# Handle case when script is piped (BASH_SOURCE[0] not set)
if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
  VERSION_FILE="$(cd -- "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)/VERSION"
  VERSION="$(cat "$VERSION_FILE" 2>/dev/null || echo "$VERSION_DEFAULT")"
else
  VERSION="$VERSION_DEFAULT"
fi
SCRIPT_NAME="ubs"
INSTALL_NAME="ubs"
REPO_URL="https://raw.githubusercontent.com/Dicklesworthstone/ultimate_bug_scanner/main"
# Release artifacts are the trust anchor for downloads (issue #87). When the
# installer runs from a repo checkout, pin to the checkout's VERSION tag;
# when piped from curl (VERSION="main"), use GitHub's latest-release alias.
if [[ "$VERSION" == "main" ]]; then
  ARTIFACT_BASE_DEFAULT="https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/latest/download"
else
  ARTIFACT_BASE_DEFAULT="https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/download/v${VERSION}"
fi
ARTIFACT_BASE="${UBS_ARTIFACT_BASE:-$ARTIFACT_BASE_DEFAULT}"

# Validate bash version (requires 4.0+). This block must stay above the first
# associative array (`declare -A`) and any other bash-4 syntax: bash 3.2 (the
# stock macOS shell) dies on those with an unrelated error before it could
# print the guidance below (test-suite/install/run_tests.sh checks the order).
if ((BASH_VERSINFO[0] < 4)); then
  # A preview (including config-driven uninstall) must not install Bash or
  # edit shell profiles. Reuse an installed modern Bash for a local script.
  for arg in "$@"; do
    case "$arg" in
      --dry-run|--uninstall)
        if [[ -f "${BASH_SOURCE[0]:-}" ]] && command -v brew >/dev/null 2>&1; then
          modern_bash="$(brew --prefix)/bin/bash"
          if [[ -x "$modern_bash" ]] && "$modern_bash" -c '((BASH_VERSINFO[0] >= 4))'; then
            exec "$modern_bash" "${BASH_SOURCE[0]}" "$@"
          fi
        fi
        echo "Run this installer with Bash 4.0 or later (you have $BASH_VERSION)." >&2
        exit 2 ;;
    esac
  done
  # Attempt macOS auto-remediation via Homebrew
  if [[ "$(uname -s)" == "Darwin" ]] && command -v brew >/dev/null 2>&1; then
    BREW_PREFIX="$(brew --prefix)"
    POTENTIAL_BASH="${BREW_PREFIX}/bin/bash"
    FOUND_VALID_BASH=0

    if [[ -x "$POTENTIAL_BASH" ]]; then
      # Inspect the child interpreter's version, not the current Bash 3.2.
      # shellcheck disable=SC2016
      POTENTIAL_VER="$("$POTENTIAL_BASH" -c 'echo "${BASH_VERSINFO[0]}"' 2>/dev/null)"
      if [[ "$POTENTIAL_VER" =~ ^[0-9]+$ ]] && (( POTENTIAL_VER >= 4 )); then
        FOUND_VALID_BASH=1
      fi
    fi

    SHOULD_UPGRADE=0
    NEEDS_INSTALL=1

    if [[ "$FOUND_VALID_BASH" -eq 1 ]]; then
      SHOULD_UPGRADE=1
      NEEDS_INSTALL=0
    else
      # Check for easy mode in args (before parsing)
      IS_EASY=0
      for arg in "$@"; do [[ "$arg" == "--easy-mode" ]] && IS_EASY=1; done

      if [[ "$IS_EASY" -eq 1 ]]; then
        SHOULD_UPGRADE=1
      else
        # Prompt user using /dev/tty to handle piped execution
        if [ -c /dev/tty ]; then
          echo "Error: macOS ships with Bash 3.2, but UBS requires 4.0+."
          echo -ne "Install modern Bash via Homebrew? (y/N): " > /dev/tty
          read -r REPLY < /dev/tty
          if [[ "$REPLY" =~ ^[Yy]$ ]]; then SHOULD_UPGRADE=1; fi
        fi
      fi
    fi

    if [[ "$SHOULD_UPGRADE" -eq 1 ]]; then
      if [[ "$NEEDS_INSTALL" -eq 1 ]]; then
        echo "Upgrading Bash via Homebrew..."
        brew install bash
      fi

      NEW_BASH="$(brew --prefix)/bin/bash"
      if [[ -x "$NEW_BASH" ]]; then
        # Configure zsh alias if using zsh
        if [[ "${SHELL:-}" == *"zsh"* ]]; then
           RC_FILE="${HOME}/.zshrc"
           if [ -f "$RC_FILE" ] && ! grep -q "alias bash=" "$RC_FILE"; then
             {
               echo ""
               echo "# Added by Ultimate Bug Scanner Installer"
               echo "alias bash='$NEW_BASH'"
             } >> "$RC_FILE"
             echo "Added bash alias to $RC_FILE"
           fi
        fi

        echo "Re-launching installer with modern Bash..."
        if [[ -f "$0" ]]; then
           exec "$NEW_BASH" "$0" "$@"
        else
           # Piped execution - fetch, run, and clean up
           TEMP_SCRIPT=$(mktemp "${TMPDIR:-/tmp}/ubs-install.XXXXXX")
           curl -fsSL "${REPO_URL}/install.sh" -o "$TEMP_SCRIPT"
           "$NEW_BASH" "$TEMP_SCRIPT" "$@"
           EXIT_CODE=$?
           rm -f "$TEMP_SCRIPT"
           exit $EXIT_CODE
        fi
      else
        echo "Error: Failed to locate Homebrew bash at $NEW_BASH" >&2
      fi
    fi
  fi

  echo "Error: This installer requires Bash 4.0 or later (you have $BASH_VERSION)." >&2
  echo "macOS: brew install bash, then re-run with: \$(brew --prefix)/bin/bash install.sh" >&2
  echo "Linux: install the bash package for your distribution." >&2
  exit 2
fi

# Dependency binaries (ast-grep, ripgrep, jq, typos) are fetched from GitHub
# releases. UBS_INSTALLER_BINARY_BASE redirects those fetches (tests serve a
# local mirror); the digests below are checked regardless of the base.
DEP_BINARY_BASE="${UBS_INSTALLER_BINARY_BASE:-https://github.com}"
if [ -n "${UBS_INSTALLER_BINARY_BASE:-}" ]; then
  echo "WARNING: UBS_INSTALLER_BINARY_BASE=${UBS_INSTALLER_BINARY_BASE} overrides where dependency binaries are downloaded from" >&2
fi

# SHA-256 of every dependency release asset the installer can download.
# ast-grep 0.45.3 (same table as AST_GREP_ASSET_SHA256 in ubs), jq 1.8.2 (from
# the release's sha256sum.txt), typos 1.50.1 (computed from the release
# archives) and toon_rust 0.2.4 (from the release's checksums.txt) are pinned
# here; ripgrep 15.2.0 publishes a .sha256 sidecar next
# to each asset, which is fetched and checked instead. A download whose digest
# is unknown or does not match is never installed.
declare -A DEP_ASSET_SHA256=(
  [app-aarch64-apple-darwin.zip]='6d2279dea5bea2ad79c66ea93f5fe54ba926e398a8a26de76c56db68fe59eac6'
  [app-x86_64-apple-darwin.zip]='b2ffd26f42810340326a9e8a084bdc3647a8795c1a3f21fc06bd7bef3c7c5b2c'
  [app-aarch64-unknown-linux-gnu.zip]='b39cfbc58da4b869a88b8a4bc57bd5deb0d24541e704cf7c257da7b53ec81c8f'
  [app-x86_64-unknown-linux-gnu.zip]='f8ac830881339d1edee6b2652f54798c0f4da5a827f2db38a08ee31117783ce8'
  [app-x86_64-pc-windows-msvc.zip]='3751b7d6be7fd39a80df1180ffe7e053903dcf92d3190e5a8336ff1746af9059'
  [jq-linux-amd64]='b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f'
  [jq-linux-arm64]='8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309'
  [jq-macos-amd64]='e94b266e3c26690550006abe63152b782280f4e14374accdf04cbde844f00bc0'
  [jq-macos-arm64]='2d75340ba57a4b4b4c8708a21c2dc8e958a48aaa8bba13b27f77f6e4c0eca07e'
  [jq-win64.exe]='a6fc67fedaf9128a3309a1e2ebb8b986aeccf70122ee46d2cb4849e423f0c627'
  [typos-v1.50.1-x86_64-unknown-linux-musl.tar.gz]='edf0545109aee6a22751d04ddecb97c45be47d3aa0409564fb895eeeace91b1e'
  [typos-v1.50.1-aarch64-unknown-linux-musl.tar.gz]='a48feb58c517977ca953e634507c72819d64df8717c33ced3e43868d174fd39e'
  [typos-v1.50.1-x86_64-apple-darwin.tar.gz]='b31ccf2f21154b2bc8d2a84f395f746106edda0feec4817fbecdb12216df53bd'
  [typos-v1.50.1-aarch64-apple-darwin.tar.gz]='2c940734b44b6e199e165278b662b7e17c68f068471a2a8a5e491ce635414ae6'
  [toon-linux-amd64.tar.xz]='af6e21187c5afb6ec993b9e668d13d3b785f55571b67ced1c1e24bb53f0b1b62'
  [toon-linux-arm64.tar.xz]='3ebc625a27ccf565eb649565aefef505ab40cddb63648a6bc0c8c54ae5bf9f57'
  [toon-darwin-amd64.tar.xz]='e1af1cca9ea99df2eb85420fe5289c6d4adddad001b778a4c285e249acc57df8'
  [toon-darwin-arm64.tar.xz]='fe163da70b7f504ad489aeea1e8887971df6b526b6bcdd0f37add9cdab7c2fce'
  [toon-windows-amd64.zip]='3cfdb169a4f1a28e2fb14bffa6c775d1824f45793b9e602ce6a30be550872de8'
  [typos-v1.50.1-x86_64-pc-windows-msvc.zip]='8740867a0d9e44a62f0803e37a669ec3c6cd17ab63cd49d00e14a96d3e03ccc3'
)
# Published release key (docs/security.md, key id 97732BB3E99E8CBE). A manifest
# fetched next to its payload is not an authentication boundary on its own.
MINISIGN_PUBKEY="${UBS_MINISIGN_PUBKEY:-RWS+jJ7psytzl3v4znpraY9VWBQrICXBFmT3VwvxpTzbuV2Q/CBTDmVJ}"

# Global copy of original args (needed in update re-exec; must not be local)
ORIGINAL_ARGS=()
# Flag to signal installer re-run after checksum auto-fix
RERUN_AFTER_FIX=0

# TTY-aware color initialization
COLOR_ENABLED=1
init_colors() {
  if [ -n "${NO_COLOR:-}" ] || [ ! -t 1 ] || [ "${TERM:-dumb}" = "dumb" ]; then COLOR_ENABLED=0; fi
  if [ "$COLOR_ENABLED" -eq 1 ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; BOLD='\033[1m'; RESET='\033[0m'
  else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; BOLD=''; RESET=''
  fi
}
init_colors

# Symbols
CHECK="${GREEN}✓${RESET}"
CROSS="${RED}✗${RESET}"
ARROW="${BLUE}→${RESET}"
WARN="${YELLOW}⚠${RESET}"

# Flags
# Auto-detect CI/non-interactive environments
if [ "${CI:-}" = "true" ] || [ "${NONINTERACTIVE:-}" = "1" ] || [ ! -t 0 ]; then
  NON_INTERACTIVE=1
else
  NON_INTERACTIVE=0
fi
EASY_MODE=0
QUIET=0
SYSTEM_WIDE=0
NO_PATH_MODIFY=0
SKIP_AST_GREP=0
SKIP_RIPGREP=0
SKIP_JQ=0
SKIP_TYPOS=0
SKIP_TOON=0       # --skip-toon: leave toon_rust's encoder (--format=toon) alone
LOCAL_INSTALL=0   # --local: install ./ubs from the current directory
SKIP_BUN=0
SKIP_TYPE_NARROWING=0
SKIP_HOOKS=0
AUTO_UPDATE=0
INSTALL_DIR=""
FORCE_REINSTALL=0
SKIP_VERSION_CHECK=0
# Set by resolve_release_tag when VERSION was pinned to the newest published
# release rather than read from a checkout (issue #124).
RESOLVED_FROM_LATEST_RELEASE=0
RUN_VERIFICATION=1
DRY_RUN=0
RUN_SELF_TEST=0
RUN_DOCTOR=1
INSECURE=0
CHECKSUM_FILE=""
SESSION_AGENT_SUMMARY=""
SESSION_SUMMARY_FILE=""
declare -a SESSION_FACT_KEYS=()
declare -A SESSION_FACTS=()

# Assign only after this process exclusively creates its working directory.
WORKDIR=""
# Lock file for concurrent execution prevention (MUST be fixed name, not $$)
LOCK_FILE="/tmp/ubs-install.lock"
# Track if we own the lock (only remove it if we created it)
LOCK_OWNED=0

dry_run_enabled() { [ "$DRY_RUN" -eq 1 ]; }

log_dry_run() {
  local message="$1"
  log "[dry-run] $message"
}

log_section() {
  local title="$1"
  echo ""
  echo -e "${BOLD}${BLUE}╔═════════════════════════════════════════════════════╗${RESET}"
  printf "${BOLD}${BLUE}║ %-51s ║${RESET}\n" "$title"
  echo -e "${BOLD}${BLUE}╚═════════════════════════════════════════════════════╝${RESET}"
}

record_session_fact() {
  local key="$1"
  local value="$2"
  [ -z "$key" ] && return 0
  local exists=0
  for existing in "${SESSION_FACT_KEYS[@]}"; do
    if [ "$existing" = "$key" ]; then
      exists=1
      break
    fi
  done
  if [ "$exists" -eq 0 ]; then
    SESSION_FACT_KEYS+=("$key")
  fi
  SESSION_FACTS["$key"]="$value"
}

record_tool_status() {
  local label="$1"
  local skip_flag="$2"
  local check_fn="$3"
  local skip_reason="$4"
  if [ "$skip_flag" -eq 1 ]; then
    record_session_fact "$label" "skipped (${skip_reason})"
  elif "$check_fn" >/dev/null 2>&1; then
    record_session_fact "$label" "installed"
  else
    record_session_fact "$label" "missing"
  fi
}

print_help_option() {
  local flag="$1"
  local description="$2"
  printf "  %-24s %s\n" "$flag" "$description"
}

show_help() {
  cat <<'HELP'
Usage: install.sh [OPTIONS]

HELP
  echo "Core workflow:"
  print_help_option "--easy-mode" "Accept all prompts, install deps, and wire integrations"
  print_help_option "--non-interactive" "Skip all prompts (use defaults)"
  print_help_option "--update" "Force reinstall to latest version"
  print_help_option "--install-dir DIR" "Custom installation directory"
  print_help_option "--local" "Install ./ubs from the current directory instead of the verified release (a repo checkout installs its own ubs automatically)"
  print_help_option "--system" "Install to /usr/local/bin (uses sudo if needed)"
  print_help_option "--no-path-modify" "Skip shell RC edits and alias creation"
  echo ""
  echo "Safety & diagnostics:"
  print_help_option "--dry-run" "Log every action without modifying the system"
  print_help_option "--self-test" "Run installer smoke tests after install"
  print_help_option "--skip-version-check" "Do not check GitHub for newer releases"
  print_help_option "--skip-verification" "Skip checksum/signature verification (NOT recommended)"
  print_help_option "--insecure" "Bypass all integrity checks (NOT recommended)"
  print_help_option "--info" "Print installer release + key metadata and exit"
  print_help_option "--diagnose" "Print environment + dependency diagnostics"
  print_help_option "--generate-config" "Create ~/.config/ubs/install.conf"
  echo ""
  echo "Dependency controls:"
  print_help_option "--skip-ast-grep" "Skip ast-grep installation (JS/TS accuracy reduced)"
  print_help_option "--skip-ripgrep" "Skip ripgrep installation"
  print_help_option "--skip-jq" "Skip jq installation"
  print_help_option "--skip-typos" "Skip typos installation"
  print_help_option "--skip-toon" "Skip toon_rust encoder installation (--format=toon needs it)"
  print_help_option "--skip-bun" "Skip bun installation (used for TypeScript)"
  print_help_option "--skip-type-narrowing" "Skip Node/TypeScript readiness probe"
  print_help_option "--skip-doctor" "Skip running 'ubs doctor' after install"
  echo ""
  echo "Integrations:"
  print_help_option "--skip-hooks" "Skip hook/setup prompts"
  print_help_option "--setup-git-hook" "Only (re)install git hook"
  print_help_option "--setup-claude-hook" "Only install Claude on-save hook"
  echo ""
  echo "Output & UX:"
  print_help_option "--quiet" "Reduce installer output"
  print_help_option "--no-color" "Disable ANSI colors"
  print_help_option "--uninstall" "Remove UBS and integrations"
  print_help_option "--help" "Show this help"
  echo ""
}

report_type_narrowing_status() {
    if [ "$SKIP_TYPE_NARROWING" -eq 1 ]; then
    log "[skip] Type narrowing readiness check disabled via --skip-type-narrowing"
    return 0
  fi
  if dry_run_enabled; then
    log_dry_run "Would check Node.js + TypeScript readiness for type narrowing."
    return 0
  fi
  if ! check_node; then
    warn "   Node.js not found – TypeScript-based narrowing will fall back to heuristic mode"
    return 0
  fi
  if check_typescript_pkg; then
    success "   TypeScript compiler detected (type narrowing ready)"
  else
    warn "   TypeScript package not found – run 'npm install -g typescript' or add it to your project devDependencies"
  fi
  return 0
}

count_swift_files() {
  local dir="$1"
  local count=0
  if command -v rg >/dev/null 2>&1; then
    count=$(rg --files "$dir" -g '*.swift' 2>/dev/null | wc -l | awk 'END{print $1+0}')
  else
    count=$(find "$dir" -type f -name '*.swift' 2>/dev/null | wc -l | awk 'END{print $1+0}')
  fi
  echo "$count"
}

INSTALLER_PYTHON=()
INSTALLER_HOOK_PYTHON=""
INSTALLER_HOOK_PYTHON_ARG=""

installer_python_executable_path() {
  local located directory
  located="$(type -P -- "$1" 2>/dev/null)" || return 1
  [[ -n "$located" && -x "$located" ]] || return 1
  if [[ "$located" == /* ]]; then
    printf '%s\n' "$located"
  else
    directory="$(CDPATH='' cd -P -- "$(dirname -- "$located")" && pwd -P)" || return 1
    # Keep the final symlink: resolving a virtualenv's python to its base
    # interpreter changes the environment selected by the user.
    printf '%s/%s\n' "$directory" "${located##*/}"
  fi
}

resolve_installer_python() {
  local executable name
  INSTALLER_PYTHON=()
  INSTALLER_HOOK_PYTHON=""
  INSTALLER_HOOK_PYTHON_ARG=""
  if [[ -n "${UBS_PYTHON:-}" ]]; then
    if executable="$(installer_python_executable_path "$UBS_PYTHON")" \
      && "$executable" -I -S -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      INSTALLER_PYTHON=("$executable")
      INSTALLER_HOOK_PYTHON="$executable"
      # The installer may persist this choice in cron or pass it to a child
      # runner. Never leave it relative to this invocation's working directory.
      export UBS_PYTHON="$executable"
      return 0
    fi
    error "UBS_PYTHON=$UBS_PYTHON is not a usable Python >= 3.9 interpreter"
    return 1
  fi
  for name in python3 python py; do
    executable="$(installer_python_executable_path "$name")" || continue
    INSTALLER_PYTHON=("$executable")
    [[ "$name" != py ]] || INSTALLER_PYTHON+=("-3")
    if "${INSTALLER_PYTHON[@]}" -I -S -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      if [[ "$name" != python3 ]]; then
        INSTALLER_HOOK_PYTHON="$executable"
        [[ "$name" != py ]] || INSTALLER_HOOK_PYTHON_ARG="-3"
      fi
      return 0
    fi
  done
  INSTALLER_PYTHON=()
  return 1
}

installer_python_available() { [[ -n "${INSTALLER_PYTHON[0]:-}" ]]; }

installer_python() {
  installer_python_available || return 127
  # These installer helpers use only the standard library. The invoking
  # project, PYTHONPATH and user site hooks must not run during installation.
  "${INSTALLER_PYTHON[@]}" -I -S "$@"
}

report_swift_guard_readiness() {
  echo -e "${BOLD}Swift guard readiness:${RESET}"
  if [ "$SKIP_TYPE_NARROWING" -eq 1 ]; then
    log "  [skip] Swift guard helper disabled via --skip-type-narrowing"
    record_session_fact "swift guard helper" "skipped (--skip-type-narrowing)"
    echo ""
    return 0
  fi
  if ! installer_python_available; then
    warn "  Python >= 3.9 not found – Swift guard helper requires Python"
    record_session_fact "swift guard helper" "Python >= 3.9 missing"
    echo ""
    return 0
  fi
  local scan_root="$PWD"
  if [ -n "${PROJECT_DIR:-}" ] && [ -d "$PROJECT_DIR" ]; then
    scan_root="$PROJECT_DIR"
  fi
  local swift_count
  swift_count=$(count_swift_files "$scan_root")
  if [ "$swift_count" -gt 0 ]; then
    success "  Swift files detected under $scan_root: $swift_count (guard helper active)"
    record_session_fact "swift guard helper" "$swift_count Swift files detected (helper ready)"
  else
    log "  No Swift files detected under $scan_root (helper idle until Swift code appears)"
    record_session_fact "swift guard helper" "no Swift files detected (idle)"
  fi
  echo ""
  return 0
}

mktemp_in_workdir() {
  local template="${1:-ubs.XXXXXX}"
  mktemp -p "$WORKDIR" "$template" 2>/dev/null || mktemp "${WORKDIR}/${template}"
}

mktemp_dir_in_workdir() {
  local template="${1:-ubs.XXXXXX}"
  mktemp -d -p "$WORKDIR" "$template" 2>/dev/null || mktemp -d "${WORKDIR}/${template}"
}

cleanup_on_exit() {
  if [ -n "$WORKDIR" ]; then
    local owned_workdir="$WORKDIR"
    WORKDIR=""
    rm -rf -- "$owned_workdir" 2>/dev/null || true
  fi
  release_lock
}

release_lock() {
  if [ "$LOCK_OWNED" -eq 1 ]; then
    rm -f "$LOCK_FILE/pid" 2>/dev/null || true
    rmdir "$LOCK_FILE" 2>/dev/null || true
    LOCK_OWNED=0
  fi
}

# A lock is stale when the PID recorded in it is gone, or (no PID recorded,
# e.g. an older installer) when the directory is older than LOCK_STALE_SECS.
LOCK_STALE_SECS=3600
lock_is_stale() {
  local pid_file="$LOCK_FILE/pid" pid=""
  [ -f "$pid_file" ] && pid="$(tr -cd '0-9' < "$pid_file" 2>/dev/null)"
  if [ -n "$pid" ]; then
    if kill -0 "$pid" 2>/dev/null; then
      return 1
    fi
    return 0
  fi
  local now mtime
  now="$(date +%s)"
  mtime="$(stat -c %Y "$LOCK_FILE" 2>/dev/null || stat -f %m "$LOCK_FILE" 2>/dev/null || echo "$now")"
  [ $((now - mtime)) -gt "$LOCK_STALE_SECS" ]
}

acquire_lock() {
  # Use a directory lock for safety. File-based locks in /tmp can follow symlinks
  # and truncate arbitrary files if the installer is run with elevated privileges.
  local attempt
  for attempt in 1 2; do
    if mkdir "$LOCK_FILE" 2>/dev/null; then
      LOCK_OWNED=1
      printf '%s\n' "$$" > "$LOCK_FILE/pid" 2>/dev/null || true
      return 0
    fi
    if [ "$attempt" -eq 1 ] && lock_is_stale; then
      warn "Removing stale installer lock $LOCK_FILE (its owner is no longer running)"
      rm -rf "$LOCK_FILE" 2>/dev/null || true
      continue
    fi
    error "Another installation is already in progress (lock: $LOCK_FILE, pid: $(cat "$LOCK_FILE/pid" 2>/dev/null || echo unknown))."
    error "If no installer is running, delete $LOCK_FILE and retry."
    exit 1
  done
}


print_header() {
  [ "$QUIET" -eq 1 ] && return 0
  echo -e "${BOLD}${BLUE}"
  cat << 'HEADER'
    ╔══════════════════════════════════════════════════════════════════╗
    ║                                                                  ║
    ║     ██╗   ██╗██████╗ ███████╗    ██╗███╗   ██╗███████╗████████╗  ║
    ║     ██║   ██║██╔══██╗██╔════╝    ██║████╗  ██║██╔════╝╚══██╔══╝  ║
    ║     ██║   ██║██████╔╝███████╗    ██║██╔██╗ ██║███████╗   ██║     ║
    ║     ██║   ██║██╔══██╗╚════██║    ██║██║╚██╗██║╚════██║   ██║     ║
    ║     ╚██████╔╝██████╔╝███████║    ██║██║ ╚████║███████║   ██║     ║
    ║      ╚═════╝ ╚═════╝ ╚══════╝    ╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝     ║
    ║                                                                  ║
HEADER
  echo -e "    ║         ${GREEN}🔬 ULTIMATE BUG SCANNER INSTALLER v${VERSION} 🔬${BLUE}              ║"
  cat << 'HEADER'
    ║                                                                  ║
    ║   Industrial-Grade Static Analysis for Polyglot AI Codebases     ║
    ║              Catch 1000+ Bug Patterns Before Production          ║
    ║                                                                  ║
    ╚══════════════════════════════════════════════════════════════════╝
HEADER
  echo -e "${RESET}"
}

print_with_icon() {
  local icon="$1"
  shift || true
  local message="$*"
  if [ -z "$message" ]; then
    printf "%b\n" "$icon"
    return 0
  fi

  local prefix="$icon"
  local indent="   "
  while IFS= read -r line || [ -n "$line" ]; do
    printf "%b %s%s\n" "$prefix" "$indent" "$line"
    prefix=" "
  done <<<"$message"
}

log() { print_with_icon "${ARROW}" "$*"; }
success() { print_with_icon "${CHECK}" "$*"; }
error() { print_with_icon "${CROSS}" "$*" >&2; }
warn() { print_with_icon "${WARN}" "$*"; }

# Secure download helpers
secure_fetch() {
  local url="$1" out="$2" err_file="$3"
  if command -v curl >/dev/null 2>&1; then
    curl --fail --location --proto '=https' --tlsv1.2 --retry 3 --retry-delay 1 --compressed -o "$out" "$url" 2>"$err_file"
  else
    wget --https-only --secure-protocol=TLSv1_2 --tries=3 --waitretry=1 --timeout=20 -O "$out" "$url" 2>"$err_file"
  fi
}

# Compute SHA256 digest in a portable way (Linux + macOS).
compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print $NF}'
  else
    return 1
  fi
}

fetch_checksum_bundle() {
  if [ "$RUN_VERIFICATION" -eq 0 ] || [ "$INSECURE" -eq 1 ]; then
    return 0
  fi

  local sums="$WORKDIR/SHA256SUMS"
  local sig="$WORKDIR/SHA256SUMS.minisig"
  local err
  err=$(mktemp_in_workdir "checksums.err.XXXXXX")

  log "Fetching release checksums from ${ARTIFACT_BASE}..."
  if ! secure_fetch "${ARTIFACT_BASE}/SHA256SUMS" "$sums" "$err"; then
    log_network_failure "Failed to download SHA256SUMS from ${ARTIFACT_BASE}" "$err"
    error "Checksum download failed. Use --insecure to bypass (not recommended)."
    exit 1
  fi

  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1 && ! command -v openssl >/dev/null 2>&1; then
    error "No SHA256 tool found (need sha256sum, shasum, or openssl)."
    exit 1
  fi

  if ! command -v minisign >/dev/null 2>&1; then
    error "minisign is required for signature verification (install via your package manager)."
    exit 1
  fi
  if ! secure_fetch "${ARTIFACT_BASE}/SHA256SUMS.minisig" "$sig" "$err"; then
    log_network_failure "Failed to download SHA256SUMS.minisig from ${ARTIFACT_BASE}" "$err"
    error "Checksum signature download failed. Use --insecure to bypass (not recommended)."
    exit 1
  fi
  if minisign -Vm "$sums" -P "$MINISIGN_PUBKEY" -x "$sig" >/dev/null 2>&1; then
    success "Checksum signature verified"
  else
    error "Signature verification failed for SHA256SUMS"
    exit 1
  fi

  CHECKSUM_FILE="$sums"
}

verify_download_checksum() {
  local file_path="$1" expected_name="$2"
  if [ "$RUN_VERIFICATION" -eq 0 ] || [ "$INSECURE" -eq 1 ]; then
    return 0
  fi
  if [ -z "$CHECKSUM_FILE" ] || [ ! -f "$CHECKSUM_FILE" ]; then
    error "Checksum file not available; cannot verify ${expected_name}."
    exit 1
  fi
  local expected_sum actual_sum
  expected_sum="$(LC_ALL=C awk -v name="$expected_name" '
    { sub(/\r$/, "") }
    $2 == name || $2 == "*" name || $2 == "./" name || $2 == "*./" name {
      count++
      if (NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/) bad = 1
      digest = tolower($1)
    }
    END { if (count != 1 || bad) exit 1; print digest }
  ' "$CHECKSUM_FILE")" || {
    error "Missing, malformed or duplicate checksum entry for ${expected_name} in SHA256SUMS"
    exit 1
  }
  if ! actual_sum="$(compute_sha256 "$file_path")"; then
    error "No SHA256 tool found (need sha256sum, shasum, or openssl) to verify ${expected_name}."
    exit 1
  fi
  if [[ "$expected_sum" != "$actual_sum" ]]; then
    error "Checksum verification failed for ${expected_name}"
    error "Expected: ${expected_sum}"
    error "Got:      ${actual_sum}"
    exit 1
  fi
  success "Checksum verified for ${expected_name}"
}

# Set up cleanup traps
trap 'exit 130' INT   # EXIT performs cleanup for signals too.
trap 'exit 143' TERM
trap cleanup_on_exit EXIT

log_network_failure() {
  local context="$1"
  local err_file="$2"
  warn "$context"
  if [ -n "$err_file" ] && [ -s "$err_file" ]; then
    warn "  Last error: $(tail -n 1 "$err_file")"
  fi
}

# Distinguish a destination-permission failure (EACCES writing the temp file,
# e.g. a root-owned install dir — issue #95, curl exit 23) from a genuine
# network failure, so the user is pointed at the actual fix instead of the
# network.
# Returns 0 when a destination-permission problem was diagnosed, 1 for a
# genuine network failure (so callers can skip network-flavored advice).
diagnose_download_failure() {
  local url="$1" err_file="$2" dest_dir="$3" dest_tmp="$4"
  if [ ! -w "$dest_dir" ] || grep -qiE "permission denied|errno 13|failed writing|failed to open" "$err_file" 2>/dev/null; then
    error "Download failed writing ${dest_tmp}: install dir not writable by you — owned by root?"
    error "  Directory: $(ls -ld "$dest_dir" 2>/dev/null || echo "$dest_dir (missing)")"
    error "  Fix: sudo chown -R \"\$(id -un)\" \"${dest_dir}\" and re-run,"
    error "       or pass --install-dir pointing at a directory you own."
    return 0
  fi
  error "Download failed from ${url}. Check ${err_file}"
  return 1
}

warn_path_shadow() {
  local expected="$1"
  local actual="$2"
  warn "PATH resolves 'ubs' to $actual, but installer just wrote $expected."
  warn "Update PATH or remove old binaries so the new version is used."
}

ask() {
  local prompt="$1"
  if [ "$EASY_MODE" -eq 1 ]; then
    log "Easy mode: auto-accepting prompt -> ${prompt}"
    return 0
  fi
  if [ "$NON_INTERACTIVE" -eq 1 ]; then
    return 1  # Default to "no" in non-interactive mode
  fi
  local response

  # Method 1: Try /dev/tty if available (best for curl | bash)
  if [ -c /dev/tty ]; then
    # Explicitly write to tty. If this fails (e.g. no write perms), we fall through.
    if echo -ne "${YELLOW}?${RESET} ${prompt} (y/N): " > /dev/tty 2>/dev/null; then
      if read -r response < /dev/tty; then
        [[ "$response" =~ ^[Yy]$ ]]
        return $?
      fi
    fi
  fi

  # Method 2: Try stdin if it's a TTY
  if [ -t 0 ]; then
    # Stdin is a terminal, so we can prompt and read normally
    if read -r -p "$(echo -e "${YELLOW}?${RESET} ${prompt} (y/N): ")" response; then
      [[ "$response" =~ ^[Yy]$ ]]
      return $?
    fi
  fi

  # Method 3: No interactive channel available
  # This happens if running non-interactively (e.g. cron, non-tty pipe)
  # and we failed to access /dev/tty.
  warn "Cannot prompt for input (stdin is not a TTY and /dev/tty unavailable)."
  warn "Run with --non-interactive to accept defaults, or --easy-mode."
  return 1
}

with_backoff() {
  # with_backoff <max_attempts> <cmd...>
  local max="${1:-3}"; shift || true
  local n=1 delay=1
  while true; do
    if "$@"; then return 0; fi
    if (( n >= max )); then return 1; fi
    sleep "$delay"
    n=$((n+1)); delay=$((delay*2))
  done
}

# Walk up to the nearest existing ancestor of a (possibly not-yet-created)
# path so writability checks reflect what 'mkdir -p' would actually need.
nearest_existing_dir() {
  local path="$1"
  while [ ! -e "$path" ] && [ "$path" != "/" ]; do
    path="$(dirname "$path")"
  done
  echo "$path"
}

maybe_sudo() {
  # Elevate only when the path — or, if it does not exist yet, its nearest
  # existing ancestor — is genuinely unwritable (issue #95). Probing the
  # missing path directly always failed '-w' and took the sudo branch, which
  # left a root-owned install dir under $HOME and broke the unprivileged
  # download that followed.
  local path="$1" probe
  probe="$(nearest_existing_dir "$path")"
  if [ -w "$probe" ]; then echo ""; elif can_use_sudo; then echo "sudo"; else echo ""; fi
}

can_use_sudo() {
  # Check if sudo is available and can be used without password prompt
  if ! command -v sudo >/dev/null 2>&1; then
    return 1
  fi
  # Check if we can run sudo -n (non-interactive)
  if sudo -n true 2>/dev/null; then
    return 0
  fi
  # If interactive mode, we can potentially use sudo with password
  if [ "$NON_INTERACTIVE" -eq 0 ]; then
    return 0
  fi
  return 1
}

is_windows_admin() {
  # Best-effort check: net session succeeds only when elevated
  if command -v net.exe >/dev/null 2>&1; then
    if net.exe session >/dev/null 2>&1; then
      return 0
    fi
  fi
  return 1
}

safe_timeout() {
  # Cross-platform timeout wrapper
  # Usage: safe_timeout <seconds> <command> [args...]
  # Returns: command exit code, or 124 if timeout occurred
  local timeout_duration="$1"
  shift

  # Try GNU timeout first (Linux, some BSD with coreutils)
  if command -v timeout >/dev/null 2>&1; then
    timeout "$timeout_duration" "$@"
    return $?
  fi

  # Try gtimeout (macOS with coreutils via brew)
  if command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$timeout_duration" "$@"
    return $?
  fi

  # Fallback: bash-based timeout implementation for macOS/BSD
  "$@" &
  local pid=$!

  # Wait for process with timeout
  local count=0
  while kill -0 $pid 2>/dev/null; do
    if [ $count -ge "$timeout_duration" ]; then
      # Kill the process group in case the tool spawned children
      kill -TERM -$pid 2>/dev/null || kill -TERM $pid 2>/dev/null
      sleep 1
      kill -KILL -$pid 2>/dev/null || kill -KILL $pid 2>/dev/null
      wait $pid 2>/dev/null
      return 124  # Standard timeout exit code
    fi
    sleep 1
    count=$((count + 1))
  done

  # Get actual exit status
  wait $pid
  return $?
}

detect_platform() {
  local os
  os="$(uname -s)"

  # WSL detection (uname shows Linux, but /proc/version mentions Microsoft)
  if [[ "$os" == "Linux" ]] && grep -qi microsoft /proc/version 2>/dev/null; then
    echo "wsl"
    return 0
  fi

  case "$os" in
    Linux*)   echo "linux" ;;
    Darwin*)  echo "macos" ;;
    FreeBSD*) echo "freebsd" ;;
    OpenBSD*) echo "openbsd" ;;
    NetBSD*)  echo "netbsd" ;;
    CYGWIN*|MINGW*|MSYS*) echo "windows" ;;
    *)        echo "unknown" ;;
  esac
}

detect_shell() {
  if [ -n "${BASH_VERSION:-}" ]; then
    echo "bash"
  elif [ -n "${ZSH_VERSION:-}" ]; then
    echo "zsh"
  elif [[ "${SHELL:-}" == *"fish"* ]]; then
    echo "fish"
  else
    # Check default shell
    basename "$SHELL"
  fi
}

get_rc_file() {
  local shell_type
  shell_type="$(detect_shell)"
  case "$shell_type" in
    bash)
      if [ -f "$HOME/.bashrc" ]; then
        echo "$HOME/.bashrc"
      else
        echo "$HOME/.bash_profile"
      fi
      ;;
    fish)
      echo "$HOME/.config/fish/config.fish"
      ;;
    zsh)
      echo "$HOME/.zshrc"
      ;;
    *)
      echo "$HOME/.profile"
      ;;
  esac
}

# ast-grep's release archives also ship `sg`, which recent releases turned into
# a small deprecation launcher: it prints a banner and runs `ast-grep` from
# PATH. Installed under the name `ast-grep` it finds itself and runs itself
# recursively until the machine runs out of processes or memory. Recognise it
# from its bytes, without ever executing it (the real binary is tens of MB).
is_ast_grep_launcher() {
  local bin="$1" size
  [ -f "$bin" ] || return 1
  size="$(wc -c < "$bin" 2>/dev/null | tr -d ' ')"
  [ -n "$size" ] && [ "$size" -lt 8388608 ] || return 1
  # The backticks are literal bytes of the launcher's banner, not a substitution.
  # shellcheck disable=SC2016
  LC_ALL=C grep -q -a -F 'is deprecated. Use `ast-grep` instead' "$bin" 2>/dev/null
}

# Keep the standalone installer and runner on the same stable version floor.
AST_GREP_MIN_VERSION="0.45.3"
ast_grep_version_supported(){
  local version="$1" minimum="${AST_GREP_MIN_VERSION:-0.45.3}"
  local major minor patch minimum_major minimum_minor minimum_patch
  local version_pattern='^ast-grep[[:space:]]+([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(\+[0-9A-Za-z.-]+)?[[:space:]]*$'
  [[ "$version" =~ $version_pattern ]] || return 1
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  patch="${BASH_REMATCH[3]}"
  IFS=. read -r minimum_major minimum_minor minimum_patch <<< "$minimum"
  (( 10#$major > 10#$minimum_major ||
     (10#$major == 10#$minimum_major && 10#$minor > 10#$minimum_minor) ||
     (10#$major == 10#$minimum_major && 10#$minor == 10#$minimum_minor &&
      10#$patch >= 10#$minimum_patch) ))
}

AST_GREP_LAUNCHER_WARNED=0
INSTALL_AST_GREP_BIN=""
check_ast_grep() {
  local candidate version
  INSTALL_AST_GREP_BIN=""
  # The runner can select a later PATH entry when an old version shadows it.
  while IFS= read -r candidate; do
    if is_ast_grep_launcher "$candidate"; then
      if [ "${AST_GREP_LAUNCHER_WARNED:-0}" -eq 0 ]; then
        warn "Ignoring ast-grep's deprecated sg launcher at $candidate (it would run itself recursively)"
        AST_GREP_LAUNCHER_WARNED=1
      fi
      continue
    fi
    version="$("$candidate" --version </dev/null 2>&1)" || continue
    ast_grep_version_supported "$version" || continue
    INSTALL_AST_GREP_BIN="$candidate"
    return 0
  done < <(type -aP ast-grep sg 2>/dev/null)
  return 1
}

# The real ast-grep executable in an extracted release archive: only the member
# named ast-grep (ast-grep.exe on Windows), never the `sg` launcher.
select_ast_grep_member() {
  local extract_dir="$1" candidate
  candidate="$(find "$extract_dir" \( -name "ast-grep" -o -name "ast-grep.exe" \) -type f 2>/dev/null | head -1)"
  [ -n "$candidate" ] && [ -f "$candidate" ] && ! is_ast_grep_launcher "$candidate" || return 1
  printf '%s\n' "$candidate"
}

install_ast_grep() {
  local platform
  platform="$(detect_platform)"

  log "Installing ast-grep..."

  if dry_run_enabled; then
    log_dry_run "Would install ast-grep (platform $platform)."
    return 0
  fi

  local log_file
  log_file="$(mktemp_in_workdir "ast-grep-install.log.XXXXXX")"

  case "$platform" in
    macos)
      if command -v brew >/dev/null 2>&1; then
        log "Attempting installation via Homebrew..."
        if brew install ast-grep 2>&1 | tee "$log_file" && check_ast_grep; then
          success "ast-grep installed via Homebrew"
          return 0
        fi
        warn "Homebrew installation failed (see $log_file). Trying binary download..."
      else
        warn "Homebrew not found. Trying binary download..."
      fi

      if download_binary_release "ast-grep" "$platform"; then
        return 0
      fi

      error "All installation methods failed on macOS"
      log "Install manually from: https://ast-grep.github.io/guide/quick-start.html"
      return 1
      ;;
    wsl|linux)
      if [ "$platform" = "wsl" ]; then
        log "Detected WSL environment - using Linux package managers"
      fi
      if command -v cargo >/dev/null 2>&1; then
        log "Attempting installation via cargo..."
        if cargo install ast-grep 2>&1 | tee "$log_file" && check_ast_grep; then
          success "ast-grep installed via cargo"
          return 0
        else
          warn "Cargo installation failed, trying npm..."
        fi
      fi

      if command -v npm >/dev/null 2>&1; then
        log "Attempting installation via npm..."
        if npm install -g @ast-grep/cli 2>&1 | tee "$log_file" && check_ast_grep; then
          success "ast-grep installed via npm"
          return 0
        else
          warn "npm installation failed"
        fi
      fi

      warn "Package managers failed. Trying binary download..."
      if download_binary_release "ast-grep" "$platform"; then
        return 0
      fi

      error "All installation methods failed"
      log "Download manually from: https://github.com/ast-grep/ast-grep/releases"
      return 1
      ;;
    freebsd|openbsd|netbsd)
      log "BSD platform detected: $platform"
      if command -v cargo >/dev/null 2>&1; then
        log "Attempting installation via cargo..."
        if cargo install ast-grep 2>&1 | tee "$log_file" && check_ast_grep; then
          success "ast-grep installed via cargo"
          return 0
        fi
      fi

      if command -v npm >/dev/null 2>&1; then
        log "Attempting installation via npm..."
        if npm install -g @ast-grep/cli 2>&1 | tee "$log_file" && check_ast_grep; then
          success "ast-grep installed via npm"
          return 0
        fi
      fi

      warn "Package managers failed. Trying binary download..."
      if download_binary_release "ast-grep" "$platform"; then
        return 0
      fi

      error "All installation methods failed for BSD"
      log "Download manually from: https://github.com/ast-grep/ast-grep/releases"
      return 1
      ;;
    windows)
      if command -v cargo >/dev/null 2>&1; then
        if cargo install ast-grep 2>&1 | tee "$log_file" && check_ast_grep; then
          success "ast-grep installed via cargo"
          return 0
        else
          warn "Cargo installation failed, trying binary download..."
        fi
      fi

      if download_binary_release "ast-grep" "$platform"; then
        return 0
      fi

      warn "Install Rust/Cargo or download from: https://ast-grep.github.io/"
      return 1
      ;;
    *)
      error "Unknown platform. Install manually from: https://ast-grep.github.io/"
      return 1
      ;;
  esac

}

check_ripgrep() { command -v rg >/dev/null 2>&1; }
check_jq() { command -v jq >/dev/null 2>&1; }
check_typos() { command -v typos >/dev/null 2>&1; }

# toon_rust's encoder is installed as `toon` (0.2+) or `tru` (older); it is
# identified by content because the Node.js `toon` CLI is a different program.
toon_encoder_path() {
  local bin banner
  for bin in toon tru; do
    command -v "$bin" >/dev/null 2>&1 || continue
    # `|| true`: head closing the pipe early must not trip pipefail.
    banner="$("$bin" --help 2>&1 | head -n 5 || true)"
    if [[ "$banner" == *"TOON reference implementation in Rust"* ]]; then
      command -v "$bin"
      return 0
    fi
  done
  return 1
}
check_toon() { toon_encoder_path >/dev/null 2>&1; }

# ==============================================================================
# TIER 1 ENHANCEMENTS: Version Checking, Binary Fallbacks, Verification
# ==============================================================================

version_compare() {
  # Compare two version strings using semantic versioning
  # Returns: 0 if $1 > $2, 1 if $1 <= $2
  local ver1="${1#v}"
  local ver2="${2#v}"
  if [ "$ver1" = "$ver2" ]; then return 1; fi

  if echo -e "2.0\n1.0" | sort -V >/dev/null 2>&1; then
    local first
    first=$(printf '%s\n' "$ver1" "$ver2" | sort -V | head -n1)
    if [ "$first" = "$ver2" ] && [ "$ver1" != "$ver2" ]; then return 0; else return 1; fi
  fi

  # Fallback numeric-only compare: strip non-digits from components
  local clean1="${ver1//[^0-9.]/.}"
  local clean2="${ver2//[^0-9.]/.}"
  IFS='.' read -r -a v1 <<< "$clean1"
  IFS='.' read -r -a v2 <<< "$clean2"
  local n=${#v1[@]}
  local len2=${#v2[@]}
  if [ "$len2" -gt "$n" ]; then
    n="$len2"
  fi
  for ((i=0;i<n;i++)); do
    local a="${v1[i]:-0}" b="${v2[i]:-0}"
    a=$((10#$a)); b=$((10#$b))
    if ((a>b)); then return 0; elif ((a<b)); then return 1; fi
  done
  return 1
}

# Resolve the mutable latest alias once, then fetch every authenticated asset
# from that exact tag. Updating only the displayed VERSION would let a release
# promotion change the selected payload between downloads. On failure leave
# the selection unresolved; a verified remote installation refuses that case.
# An explicitly selected artifact mirror retains its caller-supplied endpoint.
resolve_release_tag() {
  [ "$VERSION" = "main" ] || return 0
  [ -n "${UBS_ARTIFACT_BASE:-}" ] && return 0
  local effective tag latest_url attempt
  latest_url="https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    # Read the 302's Location; never follow it. Following (-L) also downloads
    # the release page's HTML, and a cold GitHub page took longer than the
    # whole 5 s budget on 3 of 4 hosts (2026-12-15), which left VERSION at
    # "main" and made the secure path refuse the update. One retry covers a
    # transient failure.
    effective=""
    for attempt in 1 2; do
      effective="$(curl -fsS --max-time 10 -o /dev/null -w '%{redirect_url}' "$latest_url" 2>/dev/null)" || effective=""
      [ -n "$effective" ] && break
    done
    [ -n "$effective" ] || return 0
  elif command -v wget >/dev/null 2>&1; then
    # GNU Wget exposes redirect headers with --server-response. Accept a
    # single redirect and a successful terminal response before pinning it.
    effective="$(LC_ALL=C wget --spider --server-response --tries=1 --timeout=5 \
      --max-redirect=1 --https-only --secure-protocol=TLSv1_2 -- "$latest_url" 2>&1 | awk '
      /^  HTTP\// { status = $2; if (status ~ /^3/) redirects++ }
      /^  / && status ~ /^3/ && tolower($1) == "location:" { locations++; url = $2 }
      END { if (redirects != 1 || locations != 1 || status !~ /^2[0-9][0-9]$/) exit 1; print url }
    ')" || return 0
  else
    return 0
  fi
  tag="${effective##*/}"
  if [[ "$effective" == "https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/$tag" \
        && "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    VERSION="${tag#v}"
    ARTIFACT_BASE="https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/download/$tag"
    # This installer is now pinned to the newest published release, which is
    # a different version line from main's unreleased VERSION. Record that so
    # check_for_updates does not compare the two (issue #124).
    RESOLVED_FROM_LATEST_RELEASE=1
  fi
  return 0
}

check_for_updates() {
  [ "$SKIP_VERSION_CHECK" -eq 1 ] && return 0

  # Issue #124: a streamed installer resolves its VERSION from
  # releases/latest, so it is by construction already running the newest
  # published release. The check below compares against main's VERSION, which
  # is the *unreleased* development version and is routinely ahead of the
  # newest tag. Comparing the two lines reported a phantom update, and with
  # --easy-mode auto-accepting the prompt the installer re-exec'd another copy
  # of main/install.sh, which resolved to the same release and did it again —
  # forever, with no output and no progress.
  if [ "$RESOLVED_FROM_LATEST_RELEASE" -eq 1 ]; then
    success "You have the latest release ($VERSION)"
    return 0
  fi

  # Second line of defence, independent of the reasoning above: a self-update
  # replaces this process with `exec`, so a faulty comparison cannot be
  # escaped by a depth counter in the script. Carry the sentinel in the
  # environment instead and allow at most one self-update per chain.
  if [ -n "${UBS_INSTALLER_SELF_UPDATED:-}" ]; then
    log "Already re-executed once for a self-update; skipping the version check"
    return 0
  fi

  # A newer VERSION on mutable main does not authenticate another installer.
  # Keep the selected installer unless the caller explicitly opted out of
  # integrity. Runner upgrades use the authenticated release protocol below.
  if [[ "$INSECURE" -ne 1 ]]; then
    log "Skipping unsigned installer self-update; continuing with the selected installer"
    return 0
  fi

  local current_version="$VERSION"
  local latest_url="$REPO_URL/VERSION"
  local err_log latest_file
  err_log="$(mktemp_in_workdir "update.err.XXXXXX")"
  latest_file="$(mktemp_in_workdir "version.latest.XXXXXX")"

  log "Checking for updates..."
  local latest_version
  if with_backoff 3 curl -fsSL --max-time 5 "$latest_url" -o "$latest_file" 2>"$err_log"; then
    latest_version=$(tr -d '[:space:]' < "$latest_file")
    if version_compare "$latest_version" "$current_version"; then
      warn "New version available: $latest_version (you have $current_version)"
      if ask "Update to latest version now?"; then
        log "Re-running installer with latest version..."
        # exec skips EXIT traps. Release the workdir before the replacement
        # installer attempts to claim the same configured path.
        cleanup_on_exit
        export UBS_INSTALLER_SELF_UPDATED=1
        if [ "${#ORIGINAL_ARGS[@]}" -gt 0 ]; then
          exec bash <(curl -fsSL "$REPO_URL/install.sh") "${ORIGINAL_ARGS[@]}"
        else
          exec bash <(curl -fsSL "$REPO_URL/install.sh")
        fi
        error "Failed to download or execute updated installer"
        exit 1
      fi
    else
      success "You have the latest version ($current_version)"
    fi
  else
    log_network_failure "Could not check for updates (network issue or rate limit)" "$err_log"
  fi
}

# Verify a downloaded dependency asset. $1 file, $2 asset name (key into
# DEP_ASSET_SHA256), $3 optional URL of a published .sha256 sidecar used when
# no digest is pinned. --skip-verification / --insecure skip it LOUDLY.
verify_dependency_asset() {
  local file="$1" asset="$2" sidecar_url="${3:-}"
  if [ "$RUN_VERIFICATION" -eq 0 ] || [ "$INSECURE" -eq 1 ]; then
    warn "Skipping checksum verification for ${asset} (--skip-verification/--insecure): installing an unverified binary"
    return 0
  fi
  local expected="${DEP_ASSET_SHA256[$asset]:-}"
  if [ -z "$expected" ] && [ -n "$sidecar_url" ]; then
    local sidecar
    sidecar="$(mktemp_in_workdir "${asset}.sha256.XXXXXX")"
    if with_backoff 3 curl -fsSL "$sidecar_url" -o "$sidecar" 2>/dev/null; then
      expected="$(awk '{print $1}' "$sidecar" | head -n 1 | tr -d '\r')"
    else
      warn "Could not fetch the published checksum for ${asset} (${sidecar_url})"
    fi
  fi
  if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
    error "No SHA-256 known for ${asset}; refusing to install an unverified binary (use --skip-verification to override)"
    return 1
  fi
  local actual
  if ! actual="$(compute_sha256 "$file")"; then
    error "No SHA256 tool found (need sha256sum, shasum, or openssl) to verify ${asset}"
    return 1
  fi
  if [[ "${expected,,}" != "${actual,,}" ]]; then
    error "Checksum mismatch for ${asset}; refusing to install it"
    error "Expected: ${expected}"
    error "Got:      ${actual}"
    return 1
  fi
  success "Checksum verified for ${asset}"
}

download_binary_release() {
  local tool="$1"  # ast-grep, ripgrep, jq, typos, or toon
  local platform="$2"
  local arch

  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch="x86_64" ;;
    aarch64|arm64) arch="aarch64" ;;
    armv7*) arch="armv7" ;;
    *) error "Unsupported architecture: $arch"; return 1 ;;
  esac

  local install_dir="$HOME/.local/bin"
  mkdir -p "$install_dir" 2>/dev/null || { error "Cannot create $install_dir"; return 1; }

  if dry_run_enabled; then
    log_dry_run "Would download binary for $tool ($platform-$arch)."
    return 0
  fi

  log "Attempting binary download for $tool ($platform-$arch)..."
  local err_log temp_dir
  err_log="$(mktemp_in_workdir "${tool}.download.err.XXXXXX")"
  temp_dir="$(mktemp_dir_in_workdir "${tool}.download.XXXXXX")"

  case "$tool" in
    ripgrep)
      local version="15.2.0"
      local asset type="tar"
      case "$platform" in
        linux|wsl)
          asset="ripgrep-${version}-${arch}-unknown-linux-musl.tar.gz"
          ;;
        macos)
          asset="ripgrep-${version}-${arch}-apple-darwin.tar.gz"
          ;;
        freebsd)
          warn "ripgrep publishes no FreeBSD binary release; install it with: pkg install ripgrep"
          return 1
          ;;
        windows)
          case "$arch" in
            x86_64) asset="ripgrep-${version}-x86_64-pc-windows-gnu.zip"; type="zip" ;;
            aarch64) asset="ripgrep-${version}-aarch64-pc-windows-msvc.zip"; type="zip" ;;
            *) warn "No ripgrep binary for $platform-$arch"; return 1 ;;
          esac
          ;;
        *) warn "No binary release for $platform"; return 1 ;;
      esac

      local url="${DEP_BINARY_BASE}/BurntSushi/ripgrep/releases/download/${version}/${asset}"
      local archive_path="$temp_dir/${asset}"

      if with_backoff 3 curl -fsSL "$url" -o "$archive_path" 2>"$err_log"; then
        verify_dependency_asset "$archive_path" "$asset" "${url}.sha256" || return 1
        case "$type" in
          tar)
            tar -xzf "$archive_path" -C "$temp_dir" >/dev/null 2>&1 || true
            ;;
          zip)
            if command -v unzip >/dev/null 2>&1; then
              unzip -q "$archive_path" -d "$temp_dir" 2>/dev/null || true
            else
              tar -xf "$archive_path" -C "$temp_dir" >/dev/null 2>&1 || true
            fi
            ;;
        esac

        local rg_binary
        rg_binary=$(find "$temp_dir" -type f \( -name "rg" -o -name "rg.exe" \) 2>/dev/null | head -1)
        if [ -n "$rg_binary" ] && [ -f "$rg_binary" ]; then
          chmod +x "$rg_binary" 2>/dev/null
          local target="$install_dir/rg"
          [[ "$rg_binary" == *.exe ]] && target="$install_dir/rg.exe"
          mv "$rg_binary" "$target"
          success "ripgrep binary installed to $target"
          export PATH="$install_dir:$PATH"
          return 0
        else
          warn "Could not locate rg binary in extracted archive"
        fi
      fi
      ;;

    ast-grep)
      local version="0.45.3"
      local os target asset
      case "$platform" in
        linux|wsl) os="unknown-linux-gnu" ;;
        macos) os="apple-darwin" ;;
        windows)
          os="pc-windows-msvc"
          if [[ "$arch" == "aarch64" ]]; then
            warn "No ast-grep binary fallback available for windows-aarch64"
            return 1
          fi
          ;;
        *) warn "No binary release for $platform"; return 1 ;;
      esac
      target="${arch}-${os}"
      asset="app-${target}.zip"

      local url="${DEP_BINARY_BASE}/ast-grep/ast-grep/releases/download/${version}/${asset}"
      local zip_path="$temp_dir/${asset}"
      local extract_dir="$temp_dir/ast-grep"
      mkdir -p "$extract_dir" 2>/dev/null || true

      if with_backoff 3 curl -fsSL "$url" -o "$zip_path" 2>"$err_log"; then
        verify_dependency_asset "$zip_path" "$asset" || return 1
        if command -v unzip >/dev/null 2>&1; then
          unzip -q "$zip_path" -d "$extract_dir" 2>/dev/null || true
        elif installer_python_available; then
          installer_python - "$zip_path" "$extract_dir" <<'PY' 2>/dev/null || true
import sys, zipfile
zip_path, out_dir = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(zip_path) as z:
    z.extractall(out_dir)
PY
        else
          warn "Need unzip or Python >= 3.9 to extract ast-grep archive"
          return 1
        fi

        local sg_binary
        sg_binary="$(select_ast_grep_member "$extract_dir")" || sg_binary=""
        if [ -n "$sg_binary" ] && [ -f "$sg_binary" ]; then
          chmod +x "$sg_binary" 2>/dev/null
          local target_bin="$install_dir/ast-grep"
          [[ "$sg_binary" == *.exe ]] && target_bin="$install_dir/ast-grep.exe"
          mv "$sg_binary" "$target_bin"
          success "ast-grep binary installed to $target_bin"
          export PATH="$install_dir:$PATH"
          return 0
        else
          warn "Could not find ast-grep binary in extracted archive"
        fi
      fi
      ;;

    jq)
      local version="1.8.2"
      local asset
      case "$platform-$arch" in
        linux-x86_64|wsl-x86_64) asset="jq-linux-amd64" ;;
        linux-aarch64|wsl-aarch64) asset="jq-linux-arm64" ;;
        macos-x86_64) asset="jq-macos-amd64" ;;
        macos-aarch64) asset="jq-macos-arm64" ;;
        windows-x86_64) asset="jq-win64.exe" ;;
        windows-aarch64) asset="jq-win64.exe" ;; # jq project lacks arm64 build; use win64 as best effort
        *) warn "No binary release for $platform-$arch"; return 1 ;;
      esac

      local url="${DEP_BINARY_BASE}/jqlang/jq/releases/download/jq-${version}/${asset}"

      local target="$install_dir/jq"
      [[ "$asset" == *.exe ]] && target="$install_dir/jq.exe"

      if with_backoff 3 curl -fsSL "$url" -o "$target" 2>"$err_log"; then
        if ! verify_dependency_asset "$target" "$asset"; then
          rm -f "$target"
          return 1
        fi
        chmod +x "$target"
        success "jq binary installed to $target"
        export PATH="$install_dir:$PATH"
        return 0
      fi
      ;;

    toon)
      # toon_rust (Dicklesworthstone/toon_rust) publishes toon-<os>-<arch>.tar.xz
      # (a zip on Windows) holding the `toon` binary; the digests come from the
      # release's checksums.txt and are pinned in DEP_ASSET_SHA256 above.
      local version="0.2.4"
      local asset type="tar" toon_arch
      case "$arch" in
        x86_64) toon_arch="amd64" ;;
        aarch64) toon_arch="arm64" ;;
        *) warn "No toon_rust binary release available for $platform-$arch (cargo install tru)"; return 1 ;;
      esac
      case "$platform" in
        linux|wsl) asset="toon-linux-${toon_arch}.tar.xz" ;;
        macos) asset="toon-darwin-${toon_arch}.tar.xz" ;;
        windows)
          if [ "$toon_arch" != "amd64" ]; then
            warn "No toon_rust binary release available for windows-${toon_arch} (cargo install tru)"
            return 1
          fi
          asset="toon-windows-amd64.zip"
          type="zip"
          ;;
        *) warn "No toon_rust binary release available for $platform-$arch (cargo install tru)"; return 1 ;;
      esac

      local url="${DEP_BINARY_BASE}/Dicklesworthstone/toon_rust/releases/download/v${version}/${asset}"
      local archive="$temp_dir/${asset}"

      if with_backoff 3 curl -fsSL "$url" -o "$archive" 2>"$err_log"; then
        verify_dependency_asset "$archive" "$asset" || return 1
        case "$type" in
          tar) tar -xf "$archive" -C "$temp_dir" >/dev/null 2>&1 || true ;;
          zip)
            if command -v unzip >/dev/null 2>&1; then
              unzip -q "$archive" -d "$temp_dir" 2>/dev/null || true
            else
              tar -xf "$archive" -C "$temp_dir" >/dev/null 2>&1 || true
            fi
            ;;
        esac
        local toon_bin
        toon_bin=$(find "$temp_dir" -type f \( -name toon -o -name toon.exe \) 2>/dev/null | head -1)
        if [ -n "$toon_bin" ] && [ -f "$toon_bin" ]; then
          chmod +x "$toon_bin" 2>/dev/null
          local target="$install_dir/toon"
          [[ "$toon_bin" == *.exe ]] && target="$install_dir/toon.exe"
          mv "$toon_bin" "$target"
          success "toon encoder installed to $target"
          export PATH="$install_dir:$PATH"
          return 0
        else
          warn "Could not locate the toon binary in the extracted archive"
        fi
      else
        warn "Download of ${asset} failed (${url})"
      fi
      ;;

    typos)
      local version="1.50.1"
      local asset type="tar"
      case "$platform-$arch" in
        linux-x86_64|wsl-x86_64)
          asset="typos-v${version}-x86_64-unknown-linux-musl.tar.gz"
          ;;
        linux-aarch64|wsl-aarch64)
          asset="typos-v${version}-aarch64-unknown-linux-musl.tar.gz"
          ;;
        macos-x86_64)
          asset="typos-v${version}-x86_64-apple-darwin.tar.gz"
          ;;
        macos-aarch64)
          asset="typos-v${version}-aarch64-apple-darwin.tar.gz"
          ;;
        windows-x86_64)
          asset="typos-v${version}-x86_64-pc-windows-msvc.zip"
          type="zip"
          ;;
        windows-aarch64)
          # typos v1.50.1 publishes no aarch64 Windows archive.
          warn "No typos binary release available for windows-aarch64 (cargo install typos-cli)"
          return 1
          ;;
        *)
          warn "No typos binary release available for $platform-$arch"
          return 1
          ;;
      esac

      local url="${DEP_BINARY_BASE}/crate-ci/typos/releases/download/v${version}/${asset}"
      local archive="$temp_dir/${asset}"

      if with_backoff 3 curl -fsSL "$url" -o "$archive" 2>"$err_log"; then
        verify_dependency_asset "$archive" "$asset" || return 1
        case "$type" in
          tar)
            if tar -xzf "$archive" -C "$temp_dir" >/dev/null 2>&1; then
              local typos_bin
              typos_bin=$(find "$temp_dir" -name typos -type f 2>/dev/null | head -1)
              if [ -n "$typos_bin" ]; then
                chmod +x "$typos_bin" 2>/dev/null
                local target="$install_dir/typos"
                [[ "$typos_bin" == *.exe ]] && target="$install_dir/typos.exe"
                mv "$typos_bin" "$target"
                success "typos binary installed to $target"
                export PATH="$install_dir:$PATH"
                return 0
              fi
            fi
            ;;
          zip)
            if command -v unzip >/dev/null 2>&1; then
              if unzip -q "$archive" -d "$temp_dir/typos" 2>/dev/null; then
                local exe
                exe=$(find "$temp_dir/typos" -name 'typos*' -type f 2>/dev/null | head -1)
                if [ -n "$exe" ]; then
                  chmod +x "$exe" 2>/dev/null || true
                  local target="$install_dir/typos"
                  [[ "$exe" == *.exe ]] && target="$install_dir/typos.exe"
                  mv "$exe" "$target"
                  success "typos binary installed to $target"
                  export PATH="$install_dir:$PATH"
                  return 0
                fi
              fi
            else
              warn "unzip not available, cannot extract typos archive"
            fi
            ;;
        esac
      fi
      ;;
  esac

  log_network_failure "Binary download failed for $tool" "$err_log"
  return 1
}


verify_installation() {
  [ "$RUN_VERIFICATION" -eq 0 ] && return 0
  if dry_run_enabled; then
    log_dry_run "Skipping post-install verification checks."
    return 0
  fi

  log_section "POST-INSTALL VERIFICATION"
  log "Running post-install verification..."
  local errors=0
  local ubs_cmd=""
  local installed_bin
  installed_bin="$(determine_install_dir)/$INSTALL_NAME"

  # Test 1: Command available. Not being on PATH yet is the normal state of a
  # clean first install (the completion banner tells the user to reload their
  # shell), so it is a warning, not a failure; only a missing binary is fatal.
  # Tests 2 and 4 exercise the binary this run installed. PATH can resolve
  # `ubs` to an older copy elsewhere (warn_if_stale_binary reports that); running
  # it would vouch for the wrong scanner and, after an authenticated install,
  # execute code the release verifier never checked.
  if [[ ! -f "$installed_bin" || ! -x "$installed_bin" ]]; then
    error "Installed scanner missing or not executable at $installed_bin"
    return 1
  fi
  ubs_cmd="$installed_bin"
  if command -v ubs >/dev/null 2>&1; then
    success "ubs command available in PATH"
    log "   Location: $(command -v ubs)"
  else
    warn "ubs command not found in PATH yet (installed at $installed_bin; reload your shell or add its directory to PATH)"
  fi

  # Test 2: Exercise the installed binary even if PATH resolves elsewhere.
  if "$ubs_cmd" --help >/dev/null 2>&1 || "$ubs_cmd" -h >/dev/null 2>&1; then
    success "ubs executes successfully"
  else
    error "ubs command fails to run"
    errors=$((errors + 1))
  fi

  # Test 3: Dependencies
  echo ""
  log "Dependency check:"
  if check_ast_grep; then
    success "   ast-grep: $INSTALL_AST_GREP_BIN"
  elif [ "$SKIP_AST_GREP" -eq 1 ]; then
    warn "   ast-grep: skipped via --skip-ast-grep (JS/TS accuracy reduced)"
  else
    warn "   ast-grep: not available (JS/TS scanning may be degraded)"
  fi

  if check_ripgrep; then
    success "   ripgrep: $(command -v rg)"
  else
    warn "   ripgrep: not available (will fallback to grep)"
  fi

  if check_jq; then
    success "   jq: $(command -v jq)"
  else
    warn "   jq: not available (JSON/SARIF merging disabled)"
  fi

  if check_typos; then
    success "   typos: $(command -v typos)"
  elif [ "$SKIP_TYPOS" -eq 1 ]; then
    log "   typos: skipped via --skip-typos"
  else
    warn "   typos: not available (spellcheck automation disabled)"
  fi

  if check_toon; then
    success "   toon encoder: $(toon_encoder_path)"
  elif [ "$SKIP_TOON" -eq 1 ]; then
    log "   toon encoder: skipped via --skip-toon"
  else
    warn "   toon encoder: not available (--format=toon exits 2 until toon_rust is installed)"
  fi

  if [ "$SKIP_TYPE_NARROWING" -eq 1 ]; then
    log "   Type narrowing: skipped via --skip-type-narrowing"
  elif ! check_node; then
    warn "   Type narrowing: Node.js missing (install Node.js from https://nodejs.org for tsserver checks)"
  elif check_typescript_pkg; then
    success "   Type narrowing: TypeScript package detected"
  else
    warn "   Type narrowing: TypeScript package missing (run 'npm install -g typescript' or add devDependency)"
  fi

  # Test 4: Quick smoke test (must fail with detected bugs)
  echo ""
  log "Running smoke test..."
  local test_dir test_file
  test_dir="$(mktemp -d -p "$WORKDIR" "ubs-smoke.XXXXXX" 2>/dev/null || mktemp -d "${WORKDIR}/ubs-smoke.XXXXXX")"
  test_file="$test_dir/smoke.js"
  cat > "$test_file" << 'SMOKE'
// Intentional bugs for smoke test
const value = getUserValue();
if (value === NaN) {
  console.log('bad math check');
}
SMOKE

  if [[ "$SKIP_AST_GREP" -eq 1 ]] && ! check_ast_grep; then
    warn "JS smoke test skipped: ast-grep was explicitly skipped and is unavailable"
  else
    local smoke_status=0
    # Include cold verified-generation startup in the one-file scan budget.
    UBS_NO_CACHE=1 UBS_ALLOW_PARTIAL=0 UBS_ALLOW_NO_SCAN=0 \
      safe_timeout 60 "$ubs_cmd" --fail-on-warning --ci --only=js "$test_dir" >/dev/null 2>&1 || smoke_status=$?
    case "$smoke_status" in
      0)
        error "Smoke test FAILED - scanner did not flag known bugs (exit 0)"
        errors=$((errors + 1))
        ;;
      1) success "Smoke test PASSED - scanner detects bugs (exit 1)" ;;
      *)
        error "Smoke test could not verify the installation (exit $smoke_status)"
        errors=$((errors + 1))
        ;;
    esac
  fi

  # Test 5: Module cache directory
  echo ""
  local module_dir="${XDG_DATA_HOME:-$HOME/.local/share}/ubs/modules"
  if mkdir -p "$module_dir" 2>/dev/null && [ -w "$module_dir" ]; then
    success "Module cache directory writable: $module_dir"
  else
    warn "Module cache directory not writable - modules cannot be cached"
  fi

  # Test 6: Hooks
  echo ""
  log "Integration hooks:"
  if [ -f ".git/hooks/pre-commit" ] && grep -q "ubs" ".git/hooks/pre-commit" 2>/dev/null; then
    success "   Git pre-commit hook installed"
  else
    log "   Git hook: not installed"
  fi

  if [ -f ".claude/hooks/on-file-write.sh" ]; then
    success "   Claude Code hook installed"
  else
    log "   Claude hook: not installed"
  fi

  if [ $errors -eq 0 ]; then
    success "All verification checks passed."
    return 0
  else
    error "$errors critical verification checks failed"
    warn "Installation may be incomplete. Review errors above."
    return 1
  fi
}

run_self_tests_if_requested() {
  [ "$RUN_SELF_TEST" -eq 1 ] || return 0

  if dry_run_enabled; then
    log_dry_run "Would run installer self-test harness (--self-test)."
    return 0
  fi

  local script_dir test_script
  local -a candidates=()
  if script_dir="$(cd -- "$(dirname "${BASH_SOURCE[0]:-${0}}")" 2>/dev/null && pwd)"; then
    :
  else
    script_dir="$PWD"
  fi
  candidates+=("$script_dir/test-suite/install/run_tests.sh")
  candidates+=("$PWD/test-suite/install/run_tests.sh")

  for candidate in "${candidates[@]}"; do
    if [ -f "$candidate" ]; then
      test_script="$candidate"
      break
    fi
  done

  if [ -z "${test_script:-}" ]; then
    error "--self-test requested but test-suite/install/run_tests.sh not found next to installer."
    error "Run installer from repository root or provide the test suite."
    return 1
  fi

  log_section "Installer Self-Test"
  release_lock
  if UBS_INSTALLER_SELF_TEST=1 bash "$test_script"; then
    success "Installer self-test suite passed"
    echo ""
    return 0
  else
    error "Installer self-test suite failed"
    return 1
  fi
}

warn_if_stale_binary() {
  if dry_run_enabled; then
    log_dry_run "Would compare PATH-resolved ubs with freshly installed binary."
    return 0
  fi

  local install_dir expected actual
  install_dir="$(determine_install_dir)"
  expected="$install_dir/$INSTALL_NAME"
  actual="$(command -v ubs 2>/dev/null || true)"

  if [ -n "$actual" ] && [ "$actual" != "$expected" ]; then
    warn_path_shadow "$expected" "$actual"
  fi
}

write_session_summary() {
  local status="$1"
  local log_path="$2"
  local install_dir="$3"
  local note="$4"
  local config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/ubs"
  if dry_run_enabled; then
    log_dry_run "Would write the session summary to $config_dir/session.md."
    return 0
  fi
  mkdir -p "$config_dir" 2>/dev/null || true
  local summary="$config_dir/session.md"
  SESSION_SUMMARY_FILE="$summary"
  {
    printf "## Install Session – %s\n\n" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    printf -- "- Installer version: %s\n" "$VERSION"
    printf -- "- Install directory: %s\n" "$install_dir"
    if [ "${#ORIGINAL_ARGS[@]}" -gt 0 ]; then
      printf -- "- Session args: %s\n" "${ORIGINAL_ARGS[*]}"
    fi
    if [ -n "$SESSION_AGENT_SUMMARY" ]; then
      printf -- "- Detected agents: %s\n" "$SESSION_AGENT_SUMMARY"
    fi
    printf -- "- Auto doctor: %s" "$status"
    [ -n "$note" ] && printf " (%s)" "$note"
    printf "\n"
    if [ "${#SESSION_FACT_KEYS[@]}" -gt 0 ]; then
      printf -- "- Tool readiness:\n"
      for key in "${SESSION_FACT_KEYS[@]}"; do
        printf "  - %s: %s\n" "$key" "${SESSION_FACTS[$key]}"
      done
    fi
    if [ -n "$log_path" ] && [ -f "$log_path" ]; then
      printf "\nDoctor output (tail):\n\`\`\`\n"
      tail -n 40 "$log_path"
      printf "\`\`\`\n"
    fi
    printf "\n---\n\n"
  } >> "$summary" 2>/dev/null || true
}

run_post_install_doctor() {
  local installed_bin="$1"
  local install_dir="$2"
  local note=""
  local status="PASS"
  if [ "$RUN_DOCTOR" -ne 1 ]; then
    write_session_summary "SKIPPED" "" "$install_dir" "disabled via flag"
    return 0
  fi
  if dry_run_enabled; then
    log_dry_run "Would run 'ubs doctor' and capture summary."
    write_session_summary "SKIPPED" "" "$install_dir" "dry-run mode"
    return 0
  fi
  if [ ! -x "$installed_bin" ]; then
    warn "'ubs doctor' skipped because $installed_bin is not executable"
    write_session_summary "FAILED" "" "$install_dir" "installer binary missing"
    return 1
  fi
  log "Running 'ubs doctor --format=json --fix' (post-install health check + pre-cache modules)..."
  local doctor_log doctor_json
  doctor_log="$(mktemp_in_workdir "doctor.log.XXXXXX")"
  doctor_json="$(mktemp_in_workdir "doctor.json.XXXXXX")"
  note="All checks passed"
  # Use --fix to pre-download language modules during install (avoids "not cached" warnings)
  local doctor_rc=0
  if NO_COLOR=1 "$installed_bin" doctor --format=json --fix >"$doctor_json" 2>"$doctor_log"; then
    doctor_rc=0
  else
    doctor_rc=$?
  fi
  if [ "$doctor_rc" -eq 0 ]; then
    success "'ubs doctor' completed without issues"
  else
    warn "'ubs doctor' reported issues"
    status="FAIL"
    note="Review output above or run 'ubs doctor --fix'. View latest log via 'ubs sessions --entries 1'."
    local has_checksum=0
    if check_jq && [ -s "$doctor_json" ]; then
      local err_count
      err_count="$(jq -r '[.checks[]? | select(.status == "err") | select(.id | startswith("module:") or startswith("helper:"))] | length' "$doctor_json" 2>/dev/null || echo 0)"
      [ "${err_count:-0}" -gt 0 ] && has_checksum=1
    elif [ -s "$doctor_json" ]; then
      if grep -qE '"id":"(module|helper):' "$doctor_json" 2>/dev/null; then
        has_checksum=1
      fi
    fi
    if [ "$has_checksum" -eq 0 ] && grep -qi "checksum" "$doctor_log"; then
      has_checksum=1
    fi
    if [ "$has_checksum" -eq 1 ]; then
      log "Checksum issues detected; running 'ubs doctor --format=json --fix' automatically..."
      {
        echo ""
        echo "---- auto doctor --fix ----"
      } >>"$doctor_log"
      if NO_COLOR=1 "$installed_bin" doctor --format=json --fix >"$doctor_json" 2>>"$doctor_log"; then
        success "'ubs doctor --fix' resolved checksum issues"
        status="PASS"
        note="Checksum issues auto-fixed by installer"
        RERUN_AFTER_FIX=1
      else
        warn "'ubs doctor --fix' did not resolve issues"
        note="Auto-fix attempted; review log or rerun manually"
      fi
    fi
  fi
  if [ -s "$doctor_json" ]; then
    {
      echo ""
      echo "---- doctor json summary ----"
      cat "$doctor_json"
    } >>"$doctor_log"
  fi
  write_session_summary "$status" "$doctor_log" "$install_dir" "$note"
  if [[ "$status" != "PASS" ]]; then
    # Optional tooling may have been deliberately omitted. A failed asset
    # check, malformed response, or missing runner must never lead to the
    # INSTALLATION COMPLETE banner. The generation was verified before
    # publication; this also protects explicitly selected older releases.
    if [[ "$SKIP_AST_GREP" -eq 1 ]] && check_jq && jq -e '
      type == "object" and (.checks | type == "array") and
      (.checks | length > 0) and
      all(.checks[]; .status != "err" or .id == "ast-grep")
    ' "$doctor_json" >/dev/null 2>&1; then
      warn "Post-install doctor still reports the explicitly skipped ast-grep dependency"
    else
      error "Post-install health verification failed; installation is incomplete"
      return 1
    fi
  fi
}

# ==============================================================================
# TIER 2 ENHANCEMENTS: Configuration, Diagnostics, Uninstall, More AI Tools
# ==============================================================================

normalize_bool() {
  local val="$1"
  val=$(echo "$val" | tr '[:upper:]' '[:lower:]')
  case "$val" in
    1|yes|true|on|enabled|enable) echo "1" ;;
    0|no|false|off|disabled|disable|"") echo "0" ;;
    *)
      warn "Invalid boolean value '$1' in config file, treating as 0 (false)"
      echo "0"
      ;;
  esac
}

read_config_file() {
  local config_file="${XDG_CONFIG_HOME:-$HOME/.config}/ubs/install.conf"

  if [ ! -f "$config_file" ]; then
    return 0
  fi

  log "Reading configuration from $config_file..."

  while IFS='=' read -r key value; do
    [[ "$key" =~ ^[[:space:]]*# ]] && continue
    [[ -z "$key" ]] && continue

    key=$(echo "$key" | tr -d '[:space:]')
    value=$(echo "$value" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')

    case "$key" in
      install_dir)
        INSTALL_DIR="$value"
        ;;
      skip_ast_grep)
        SKIP_AST_GREP="$(normalize_bool "$value")"
        ;;
      skip_ripgrep)
        SKIP_RIPGREP="$(normalize_bool "$value")"
        ;;
      skip_jq)
        SKIP_JQ="$(normalize_bool "$value")"
        ;;
      skip_type_narrowing)
        SKIP_TYPE_NARROWING="$(normalize_bool "$value")"
        ;;
      skip_typos)
        SKIP_TYPOS="$(normalize_bool "$value")"
        ;;
      skip_toon)
        SKIP_TOON="$(normalize_bool "$value")"
        ;;
      skip_bun)
        SKIP_BUN="$(normalize_bool "$value")"
        ;;
      skip_doctor)
        RUN_DOCTOR=$((1 - $(normalize_bool "$value")))
        ;;
      skip_hooks)
        SKIP_HOOKS="$(normalize_bool "$value")"
        ;;
      auto_update)
        AUTO_UPDATE="$(normalize_bool "$value")"
        ;;
      skip_version_check)
        SKIP_VERSION_CHECK="$(normalize_bool "$value")"
        ;;
      dry_run)
        DRY_RUN="$(normalize_bool "$value")"
        ;;
      self_test)
        RUN_SELF_TEST="$(normalize_bool "$value")"
        ;;
      easy_mode)
        local normalized
        normalized="$(normalize_bool "$value")"
        EASY_MODE="$normalized"
        NON_INTERACTIVE="$normalized"
        ;;
      non_interactive)
        NON_INTERACTIVE="$(normalize_bool "$value")"
        ;;
      *)
        warn "Unknown config key '$key' in $config_file (ignored)"
        ;;
    esac
  done < "$config_file"

  success "Loaded configuration from $config_file"
}

generate_config() {
  local config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/ubs"
  local config_file="$config_dir/install.conf"

  mkdir -p "$config_dir" 2>/dev/null || {
    error "Cannot create config directory: $config_dir"
    return 1
  }

  if [ -f "$config_file" ]; then
    warn "Config file already exists: $config_file"
    if ! ask "Overwrite existing configuration?"; then
      log "Keeping existing configuration"
      return 0
    fi
    cp "$config_file" "${config_file}.backup"
    log "Backed up existing config to ${config_file}.backup"
  fi

  cat > "$config_file" << 'CONFIG'
# Ultimate Bug Scanner Installation Configuration
# This file controls default behavior of install.sh
# Values: 0 = false/no, 1 = true/yes

# Installation directory (default: auto-detect ~/.local/bin or /usr/local/bin)
# Uncomment and set to customize:
# install_dir=/usr/local/bin

# Skip dependency installations (1=skip, 0=install if missing)
skip_ast_grep=0
skip_ripgrep=0
skip_jq=0
skip_typos=0
skip_toon=0
skip_type_narrowing=0
skip_doctor=0

# Skip version checking on install
skip_version_check=0

# Dry-run mode (1 = log actions only, 0 = perform actions)
dry_run=0

# Run extended self-test after install
self_test=0

# Skip hook/integration setup (1=skip, 0=prompt or install in easy mode)
skip_hooks=0

# Enable daily auto-updates (1=yes, 0=no)
auto_update=0

# Easy mode: auto-accept all prompts and install everything (1=yes, 0=no)
easy_mode=0

# Non-interactive mode: skip all prompts, use defaults (1=yes, 0=no)
non_interactive=0
CONFIG

  success "Created configuration file: $config_file"
  log "Edit this file to customize future installations"
  log "Settings in this file will be used as defaults"

  if ask "Open config file in editor now?"; then
    local editor="${EDITOR:-${VISUAL:-nano}}"
    if command -v "$editor" >/dev/null 2>&1; then
      "$editor" "$config_file"
    else
      log "Set \$EDITOR environment variable to use your preferred editor"
      log "File location: $config_file"
    fi
  fi

  return 0
}

diagnostic_check() {
  log_section "ULTIMATE BUG SCANNER DIAGNOSTIC REPORT"

  # System info
  echo -e "${BOLD}System Information:${RESET}"
  command -v lsb_release >/dev/null 2>&1 && echo "  Distro: $(lsb_release -ds 2>/dev/null || true)"
  echo "  OS: $(uname -s) $(uname -r)"
  echo "  Platform: $(detect_platform)"
  echo "  Architecture: $(uname -m)"
  echo "  Shell: $(detect_shell) ($SHELL)"
  echo "  Bash Version: $BASH_VERSION"
  echo ""

  # UBS installation
  echo -e "${BOLD}UBS Installation:${RESET}"
  if command -v ubs >/dev/null 2>&1; then
    success "  ubs command available"
    echo "  Location: $(command -v ubs)"

    local ubs_version
    if ubs_version=$(ubs --version 2>/dev/null | head -n1); then
      echo "  Version: $ubs_version"
    elif ubs --help 2>&1 | head -n5 | grep -i version >/dev/null; then
      echo "  Version: $(ubs --help 2>&1 | grep -i version | head -n1)"
    else
      echo "  Version: unknown"
    fi

    if safe_timeout 5 ubs --help >/dev/null 2>&1; then
      success "  ubs runs successfully"
    else
      error "  ubs fails to execute"
    fi
  else
    error "  ubs command not found"
  fi
  echo ""

  # Dependencies
  echo -e "${BOLD}Dependencies:${RESET}"
  for dep in ast-grep sg rg jq; do
    if command -v "$dep" >/dev/null 2>&1; then
      success "  $dep: $(command -v $dep)"
    else
      warn "  $dep: not found"
    fi
  done
  echo ""

  # PATH analysis
  echo -e "${BOLD}PATH Entries (relevant):${RESET}"
  local IFS=':'
  for p in $PATH; do
    if [[ "$p" == *".local/bin"* ]] || [[ "$p" == *"/usr/local/bin"* ]] || [[ "$p" == *"ubs"* ]]; then
      if [ -d "$p" ]; then
        echo "  ✓ $p"
      else
        warn "  ✗ $p (directory doesn't exist)"
      fi
    fi
  done
  echo ""

  # Integration Hooks
  echo -e "${BOLD}Integration Hooks:${RESET}"
  if [ -f ".git/hooks/pre-commit" ] && grep -q "ubs" ".git/hooks/pre-commit" 2>/dev/null; then
    success "  Git pre-commit hook installed"
  else
    log "  Git hook: not installed"
  fi

  if [ -f ".claude/hooks/on-file-write.sh" ]; then
    success "  Claude Code hook installed"
  else
    log "  Claude hook: not installed"
  fi

  if [ -f ".cursor/rules" ] && grep -q "Ultimate Bug Scanner" ".cursor/rules" 2>/dev/null; then
    success "  Cursor rules configured"
  else
    log "  Cursor: not configured"
  fi

  # Codex CLI may use .codex/rules as a file OR as a directory with files inside
  if { [ -f ".codex/rules" ] && grep -q "Ultimate Bug Scanner" ".codex/rules" 2>/dev/null; } || \
     { [ -d ".codex/rules" ] && grep -rq "Ultimate Bug Scanner" ".codex/rules" 2>/dev/null; }; then
    success "  Codex CLI rules configured"
  else
    log "  Codex: not configured"
  fi

  if [ -f ".gemini/rules" ] && grep -q "Ultimate Bug Scanner" ".gemini/rules" 2>/dev/null; then
    success "  Gemini rules configured"
  else
    log "  Gemini: not configured"
  fi

  echo ""

  # Module cache
  local module_dir="${XDG_DATA_HOME:-$HOME/.local/share}/ubs/modules"
  echo -e "${BOLD}Module Cache:${RESET}"
  if [ -d "$module_dir" ]; then
    echo "  Location: $module_dir"
    local module_entries=()
    while IFS= read -r entry; do
      module_entries+=("$entry")
    done < <(find "$module_dir" -mindepth 1 -maxdepth 1 -exec basename {} \; 2>/dev/null | LC_ALL=C sort)

    if [ ${#module_entries[@]} -gt 0 ]; then
      echo "  Cached modules:"
      for entry in "${module_entries[@]}"; do
        printf "    - %s\n" "$entry"
      done
    else
      log "  (No modules cached yet)"
    fi
  else
    log "  Module directory not created yet"
    if mkdir -p "$module_dir" 2>/dev/null; then
      success "  Created module directory: $module_dir"
    else
      warn "  Cannot create module directory"
    fi
  fi
  echo ""

  # Test network connectivity
  echo -e "${BOLD}Network Connectivity:${RESET}"
  if safe_timeout 5 curl -fsSL --max-time 5 "https://api.github.com" >/dev/null 2>&1; then
    success "  Can reach GitHub API"
  else
    warn "  Cannot reach GitHub (check network/firewall)"
  fi
  echo ""

  # Permissions
  echo -e "${BOLD}Permissions:${RESET}"
  local install_dir
  install_dir="$(determine_install_dir)"
  if [ -w "$install_dir" ]; then
    success "  Install directory writable: $install_dir"
  else
    warn "  Install directory not writable: $install_dir"
  fi

  local rc_file
  rc_file="$(get_rc_file)"
  if [ -w "$rc_file" ]; then
    success "  RC file writable: $rc_file"
  else
    warn "  RC file not writable: $rc_file"
  fi
  echo ""

  # Configuration
  local config_file="${XDG_CONFIG_HOME:-$HOME/.config}/ubs/install.conf"
  echo -e "${BOLD}Configuration:${RESET}"
  if [ -f "$config_file" ]; then
    success "  Config file exists: $config_file"
  else
    log "  No config file (run with --generate-config to create)"
  fi
  echo ""

  echo -e "${BOLD}Type narrowing readiness:${RESET}"
  report_type_narrowing_status
  echo ""

  report_swift_guard_readiness

  echo ""
  echo -e "${BOLD}💡 To share this diagnostic report:${RESET}"
  echo "   Run: curl -fsSL ... | bash -s -- --diagnose > ubs-diagnostic.txt"
  echo "   Then attach ubs-diagnostic.txt to your issue report"
  echo ""
}

uninstall_scanner_daemon() {
  # Only the selected runner's literal pin establishes ownership. Preserve
  # other generations, lookalike files and symlinks rather than globbing.
  local runner="$1" sudo_cmd="$2" declaration expected target actual
  declaration="$(awk '/^UBS_DAEMON_SHA256=/ { count++; value=$0 }
    END { if (count > 1) exit 1; print value }' "$runner")" || {
    warn "Leaving service companions: ambiguous runner checksum"; return 0;
  }
  [[ -n "$declaration" ]] || return 0
  if [[ ! "$declaration" =~ ^UBS_DAEMON_SHA256=\"([0-9a-f]{64})\"$ ]]; then
    warn "Leaving service companions: invalid runner checksum"; return 0
  fi
  expected="${BASH_REMATCH[1]}"
  target="${runner}.daemon.${expected}.py"
  if [[ -L "$target" || ! -f "$target" ]]; then
    if [[ -e "$target" || -L "$target" ]]; then
      warn "Leaving unsafe service companion: $target"
    fi
    return 0
  fi
  actual="$(compute_sha256 "$target")" || {
    warn "Could not verify service companion: $target"; return 0;
  }
  if [[ "$actual" != "$expected" || $(wc -c < "$target") -gt 524288 ]]; then
    warn "Leaving unverified service companion: $target"; return 0
  fi
  if $sudo_cmd rm -f -- "$target" 2>/dev/null; then
    success "Removed verified service companion: $target"
  else
    warn "Could not remove service companion: $target"
  fi
}

with_uninstall_update_locks() {
  # Keep publisher locks alive through the complete existing uninstall. The
  # child validates inherited descriptors, so an environment variable alone
  # cannot bypass locking. Retire paths only after the last cache mutation;
  # queued publishers reject their now-stale inode after acquiring the lock.
  local mode="$1" interpreter="${UBS_PYTHON:-python3}"
  if ! command -v "$interpreter" >/dev/null 2>&1; then
    error "Python 3 is required for a concurrency-safe uninstall"
    return 1
  fi
  if [[ "$mode" == acquire ]]; then
    # The locked child runs normal argument/config handling and owns the
    # installer's existing process lock. A competing installer makes it fail
    # before deletion; publishers remain excluded by the descriptors below.
    release_lock
  fi
  "$interpreter" -I -S - "$mode" "$BASH" "${BASH_SOURCE[0]}" "$INSTALL_NAME" \
    "$(determine_install_dir)" "$HOME/.local/bin" /usr/local/bin "${ORIGINAL_ARGS[@]}" <<'PYUNINSTALLLOCK'
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys

try:
    if os.name != "posix":
        raise ValueError("safe update-lock handoff for uninstall requires POSIX; no files were removed")
    import fcntl

    _, mode, shell, installer, name, first, second, third, *arguments = sys.argv
    candidates = {Path(directory).absolute() / name for directory in (first, second, third)}
    expected = set()
    for runner in candidates:
        lock = runner.with_name(runner.name + ".update.lock")
        if lock.exists() or lock.is_symlink():
            expected.add(lock)
        elif runner.is_file():
            with runner.open("rb") as stream:
                header = stream.read(65536)
            if b"UBS Meta-Runner" in header or b"Ultimate Bug Scanner" in header:
                expected.add(lock)

    def checked_lock(path, descriptor):
        opened = os.fstat(descriptor)
        current = path.lstat()
        if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(current.st_mode)
                or opened.st_size != 0
                or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)):
            raise ValueError(f"unsafe or replaced update lock: {path}")

    if mode == "verify":
        inherited = json.loads(os.environ.get("UBS_UNINSTALL_LOCKS", "null"))
        if not isinstance(inherited, list) or len(inherited) != len(expected):
            raise ValueError("missing uninstall update-lock descriptors")
        seen = set()
        for entry in inherited:
            path = Path(entry[0])
            descriptor = entry[1]
            if path not in expected or path in seen or not isinstance(descriptor, int) or descriptor < 3:
                raise ValueError("invalid uninstall update-lock descriptor")
            checked_lock(path, descriptor)
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            seen.add(path)
    elif mode == "acquire":
        if not Path(installer).is_file():
            raise ValueError("save the installer to a local file before uninstalling")
        descriptors = []
        inherited = []
        process = None
        try:
            for path in sorted(expected):
                descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                descriptors.append(descriptor)
                checked_lock(path, descriptor)
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                checked_lock(path, descriptor)
                inherited.append([str(path), descriptor])
            env = dict(os.environ, UBS_UNINSTALL_LOCKS=json.dumps(inherited))
            # The parent owns its workdir; re-entry must allocate a fresh one.
            env.pop("UBS_INSTALLER_WORKDIR", None)
            process = subprocess.Popen([shell, installer, *arguments], env=env, pass_fds=descriptors)

            def interrupted(signum, frame):
                raise KeyboardInterrupt

            signal.signal(signal.SIGTERM, interrupted)
            try:
                result = process.wait()
            except BaseException:
                process.terminate()
                process.wait()
                raise
            if result == 0:
                for path, descriptor in inherited:
                    checked_lock(Path(path), descriptor)
                for path, _ in inherited:
                    Path(path).unlink()
            raise SystemExit(result)
        finally:
            for descriptor in descriptors:
                os.close(descriptor)
    else:
        raise ValueError("invalid uninstall lock mode")
except (OSError, ValueError, TypeError, KeyError) as exc:
    print(f"ubs: cannot safely uninstall while updates may be active: {exc}", file=sys.stderr)
    raise SystemExit(1)
PYUNINSTALLLOCK
}

show_uninstall_preview() {
  local directory
  directory="$(determine_install_dir)" || return 1
  log_dry_run "Would check $directory, $HOME/.local/bin and /usr/local/bin for the UBS runner and its verified companion."
  log_dry_run "Would remove UBS shell, project and cron integrations, cached modules, scan cache and installer configuration where present."
}

uninstall_ubs() {
  if dry_run_enabled; then
    show_uninstall_preview
    return $?
  fi
  if [[ -z "${UBS_UNINSTALL_LOCKS:-}" ]]; then
    with_uninstall_update_locks acquire
    return $?
  fi
  with_uninstall_update_locks verify || return 1
  log_section "Uninstall Ultimate Bug Scanner"

  warn "This will remove Ultimate Bug Scanner and all integrations"
  if [ "$NON_INTERACTIVE" -eq 1 ]; then
    log "Auto-confirming uninstall"
  else
    if ! ask "Continue with uninstall?"; then
      log "Uninstall cancelled"
      return 0
    fi
  fi

  log "Uninstalling Ultimate Bug Scanner..."
  echo ""

  # 1. The binary, from every directory this installer could have used.
  local removed_binary=0 candidate seen=""
  for candidate in "$(determine_install_dir)" "$HOME/.local/bin" "/usr/local/bin"; do
    case ",$seen," in *",$candidate,"*) continue ;; esac
    seen="${seen:+$seen,}$candidate"
    local bin="$candidate/$INSTALL_NAME"
    [ -f "$bin" ] || continue
    if ! grep -q -E "UBS Meta-Runner|Ultimate Bug Scanner" "$bin" 2>/dev/null; then
      warn "Leaving $bin alone: it does not look like a UBS binary"
      continue
    fi
    local sudo_cmd
    sudo_cmd="$(maybe_sudo "$candidate")"
    uninstall_scanner_daemon "$bin" "$sudo_cmd"
    if $sudo_cmd rm -f "$bin" 2>/dev/null; then
      success "Removed binary: $bin"
      removed_binary=1
    else
      warn "Could not remove $bin"
    fi
  done
  [ "$removed_binary" -eq 1 ] || log "No ubs binary found in ${seen//,/ }"

  # 2. Shell rc file: the PATH block (comment + export) and the alias
  #    (bash/zsh: comment + alias; fish: comment + 3-line function).
  local rc_file
  rc_file="$(get_rc_file)"
  if [ -f "$rc_file" ] && grep -q "Ultimate Bug Scanner" "$rc_file" 2>/dev/null; then
    cp "$rc_file" "${rc_file}.pre-uninstall-backup"
    log "Backed up $rc_file to ${rc_file}.pre-uninstall-backup"
    if sed -i.bak '/# Ultimate Bug Scanner.*added/,+1d' "$rc_file" 2>/dev/null; then
      rm -f "${rc_file}.bak" 2>/dev/null || true
    fi
    if grep -q '^function ubs' "$rc_file" 2>/dev/null; then
      sed -i.bak '/# Ultimate Bug Scanner alias/,+3d' "$rc_file" 2>/dev/null && rm -f "${rc_file}.bak"
    else
      sed -i.bak '/# Ultimate Bug Scanner alias/,+1d' "$rc_file" 2>/dev/null && rm -f "${rc_file}.bak"
    fi
    strip_trailing_blank_lines "$rc_file"
    success "Removed from $rc_file"
  fi

  # 3. Git pre-commit hook, wherever git actually runs hooks from.
  echo ""
  if [ "$NON_INTERACTIVE" -eq 1 ] || ask "Remove git hooks?"; then
    local hooks_dir=""
    if command -v git >/dev/null 2>&1; then
      hooks_dir="$(git rev-parse --git-path hooks 2>/dev/null)" || hooks_dir=""
    fi
    [ -n "$hooks_dir" ] || hooks_dir=".git/hooks"
    local hook_file="$hooks_dir/pre-commit"
    if [ -f "$hook_file" ] && grep -q "Ultimate Bug Scanner" "$hook_file" 2>/dev/null; then
      if [ -f "${hook_file}.backup" ]; then
        mv "${hook_file}.backup" "$hook_file"
        success "Restored backup git hook"
      else
        rm -f "$hook_file"
        success "Removed git hook: $hook_file"
      fi
    fi
  fi

  # 4. Claude Code: hook scripts and their settings.json registrations.
  if [ "$NON_INTERACTIVE" -eq 1 ] || ask "Remove Claude Code hook?"; then
    uninstall_claude_project_hooks
  fi

  # 5. Agent guardrail blocks and integration files.
  if [ "$NON_INTERACTIVE" -eq 1 ] || ask "Remove AI agent guardrails (.cursor/rules, etc.)?"; then
    local dir
    for dir in .cursor .gemini .windsurf .cline .opencode; do
      remove_quick_reference_block "$dir/rules" && rmdir "$dir" 2>/dev/null || true
    done
    if [ -d ".codex/rules" ]; then
      remove_quick_reference_block ".codex/rules/ubs.md" && rmdir ".codex/rules" ".codex" 2>/dev/null || true
    elif [ -f ".codex/rules" ]; then
      remove_quick_reference_block ".codex/rules" && rmdir ".codex" 2>/dev/null || true
    fi
    remove_quick_reference_block "AGENTS.md" || true
    if [ -f ".github/copilot-instructions.md" ] && grep -q "Run Ultimate Bug Scanner" ".github/copilot-instructions.md" 2>/dev/null; then
      rm -f ".github/copilot-instructions.md"
      success "Removed .github/copilot-instructions.md"
      rmdir ".github" 2>/dev/null || true
    fi
    remove_continue_commands ".continue/config.json"
    remove_aider_integration "${HOME}/.aider.conf.yml"
  fi

  # 6. Cron job from setup_auto_update.
  if check_cron; then
    local current_crontab
    current_crontab="$(crontab -l 2>/dev/null || true)"
    if printf '%s\n' "$current_crontab" | grep -q "Ultimate Bug Scanner Auto-Update"; then
      local remaining
      # An empty result is expected when UBS owned the only job. grep -v
      # returns 1 in that case, which aborts uninstall under pipefail.
      remaining="$(printf '%s\n' "$current_crontab" | sed '/Ultimate Bug Scanner Auto-Update/d; /^[[:space:]]*$/d')"
      if [ -n "$remaining" ]; then
        printf '%s\n' "$remaining" | crontab - 2>/dev/null || warn "Could not rewrite the crontab"
      else
        crontab -r 2>/dev/null || printf '' | crontab - 2>/dev/null || true
      fi
      success "Removed the daily auto-update cron job"
    fi
  fi

  # 7. Module cache, scan cache, config and session log.
  echo ""
  if [ "$NON_INTERACTIVE" -eq 1 ] || ask "Remove cached modules?"; then
    local module_dir="${XDG_DATA_HOME:-$HOME/.local/share}/ubs"
    if [ -d "$module_dir" ]; then
      if [[ -n "$module_dir" && "$module_dir" != "/" ]]; then
        rm -rf -- "$module_dir"
        success "Removed module cache: $module_dir"
      else
        warn "Refusing to remove module cache path: $module_dir"
      fi
    fi
    local scan_cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/ubs"
    if [ -d "$scan_cache_dir" ]; then
      if [[ -n "$scan_cache_dir" && "$scan_cache_dir" != "/" ]]; then
        rm -rf -- "$scan_cache_dir"
        success "Removed scan cache: $scan_cache_dir"
      else
        warn "Refusing to remove scan cache path: $scan_cache_dir"
      fi
    fi
  fi

  if [ "$NON_INTERACTIVE" -eq 1 ] || ask "Remove configuration file?"; then
    local config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/ubs"
    local cfg
    for cfg in "$config_dir/install.conf" "$config_dir/session.md"; do
      if [ -f "$cfg" ]; then
        rm -f "$cfg"
        success "Removed $cfg"
      fi
    done
    rmdir "$config_dir" 2>/dev/null || true
  fi

  echo ""
  echo -e "${BOLD}${GREEN}═══════════════════════════════════════════════════${RESET}"
  echo -e "${BOLD}${GREEN}   UNINSTALL COMPLETE${RESET}"
  echo -e "${BOLD}${GREEN}═══════════════════════════════════════════════════${RESET}"
  echo ""
  success "Ultimate Bug Scanner has been uninstalled"
  log "To reinstall: curl -fsSL https://raw.githubusercontent.com/.../install.sh | bash"
  echo ""
}

# Drop blank lines at the end of a file (the installer appends a blank line
# before every block it writes).
strip_trailing_blank_lines() {
  local file="$1"
  [ -f "$file" ] || return 0
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$file" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8", errors="surrogateescape").read()
stripped = text.rstrip("\n")
open(path, "w", encoding="utf-8", errors="surrogateescape").write(stripped + "\n" if stripped else "")
PY
  else
    sed -i.bak -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$file" 2>/dev/null && rm -f "${file}.bak"
  fi
}

# Remove the UBS quick-reference block from a rules/AGENTS file. Handles the
# marked form (<!-- >>> ... --> / <!-- <<< End ... -->) and the legacy form
# (the ````markdown fence directly followed by the "## UBS Quick Reference"
# heading, up to the closing ```` fence). Deletes the file when nothing else
# is left. Returns 0 when the file was removed entirely, 1 otherwise.
remove_quick_reference_block() {
  local file="$1"
  [ -f "$file" ] || return 1
  grep -q "UBS Quick Reference for AI Agents" "$file" 2>/dev/null || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$file" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path, encoding="utf-8", errors="surrogateescape").read()
marked = re.compile(r"\n?<!-- >>> Ultimate Bug Scanner quick reference.*?<!-- <<< End Ultimate Bug Scanner quick reference -->\n?", re.S)
legacy = re.compile(r"\n?````markdown\n## UBS Quick Reference for AI Agents\n.*?\n````\n?", re.S)
new = marked.sub("\n", text)
new = legacy.sub("\n", new)
new = new.rstrip("\n") + ("\n" if new.strip() else "")
open(path, "w", encoding="utf-8", errors="surrogateescape").write(new)
PY
  else
    sed -i.bak '/<!-- >>> Ultimate Bug Scanner quick reference/,/<!-- <<< End Ultimate Bug Scanner quick reference -->/d' "$file" 2>/dev/null && rm -f "${file}.bak"
  fi
  if [ ! -s "$file" ] || ! grep -q '[^[:space:]]' "$file" 2>/dev/null; then
    rm -f "$file"
    success "Removed $file (only contained the UBS quick reference)"
    return 0
  fi
  success "Removed UBS quick reference from $file"
  return 1
}

# Remove the UBS commands from a Continue config.json; delete the file when the
# installer created it and nothing else is in it.
remove_continue_commands() {
  local config="$1"
  [ -f "$config" ] || return 0
  grep -q "ubs" "$config" 2>/dev/null || return 0
  command -v python3 >/dev/null 2>&1 || { warn "python3 not available; remove the UBS commands from $config manually"; return 0; }
  local result
  result="$(python3 - "$config" <<'PY'
import json, os, sys
path = sys.argv[1]
try:
    data = json.load(open(path, encoding="utf-8"))
except Exception:
    print("invalid"); sys.exit(0)
if not isinstance(data, dict):
    print("invalid"); sys.exit(0)
def keep(entry):
    text = json.dumps(entry)
    return not (isinstance(entry, dict) and "ubs" in text and entry.get("name") in ("scan-bugs", "quality"))
for key in ("customCommands", "slashCommands"):
    if isinstance(data.get(key), list):
        data[key] = [e for e in data[key] if keep(e)]
        if not data[key]:
            del data[key]
if data:
    json.dump(data, open(path, "w", encoding="utf-8"), indent=2)
    open(path, "a", encoding="utf-8").write("\n")
    print("stripped")
else:
    os.remove(path)
    print("removed")
PY
)"
  case "$result" in
    removed) success "Removed $config (only contained the UBS commands)"; rmdir "$(dirname "$config")" 2>/dev/null || true ;;
    stripped) success "Removed UBS commands from $config" ;;
    *) warn "Could not parse $config; remove the UBS commands manually" ;;
  esac
}

# Remove the lint-cmd/auto-lint lines the installer added to an Aider config;
# delete the file when the installer created it.
remove_aider_integration() {
  local conf="$1"
  [ -f "$conf" ] || return 0
  if head -n 1 "$conf" | grep -q "^# Aider configuration with UBS integration"; then
    rm -f "$conf"
    success "Removed $conf (created by the installer)"
    return 0
  fi
  if grep -q "# Ultimate Bug Scanner integration" "$conf" 2>/dev/null; then
    sed -i.bak '/# Ultimate Bug Scanner integration/,+2d' "$conf" 2>/dev/null && rm -f "${conf}.bak"
    strip_trailing_blank_lines "$conf"
    success "Removed UBS integration from $conf"
  fi
}

install_jq() {
  local platform log_file
  platform="$(detect_platform)"
  log "Installing jq..."

  if dry_run_enabled; then
    log_dry_run "Would install jq (platform $platform)."
    return 0
  fi

  log_file="$(mktemp_in_workdir "jq-install.log.XXXXXX")"

  case "$platform" in
    macos)
      if command -v brew >/dev/null 2>&1; then
        if brew install jq 2>&1 | tee "$log_file"; then
          success "jq installed via Homebrew"; return 0
        else
          error "Homebrew installation failed. See $log_file"; return 1
        fi
      else
        error "Homebrew not found. Install jq manually."; return 1
      fi
      ;;
    wsl|linux)
      if [ "$platform" = "wsl" ]; then
        log "Detected WSL environment - using Linux package managers"
      fi
      if command -v apt-get >/dev/null 2>&1 && can_use_sudo; then
        if safe_timeout 300 sudo apt-get update -qq && ( safe_timeout 300 sudo apt-get install -y jq ) 2>&1 | tee "$log_file"; then
          success "jq installed via apt-get"; return 0
        fi
      fi
      if command -v dnf >/dev/null 2>&1 && can_use_sudo; then
        if safe_timeout 300 sudo dnf install -y jq 2>&1 | tee "$log_file"; then
          success "jq installed via dnf"; return 0
        fi
      fi
      if command -v pacman >/dev/null 2>&1 && can_use_sudo; then
        if safe_timeout 300 sudo pacman -S --noconfirm jq 2>&1 | tee "$log_file"; then
          success "jq installed via pacman"; return 0
        fi
      fi
      if command -v snap >/dev/null 2>&1 && can_use_sudo; then
        if safe_timeout 300 sudo snap install jq 2>&1 | tee "$log_file"; then
          success "jq installed via snap"; return 0
        fi
      fi
      warn "Package managers failed. Trying binary download..."
      if download_binary_release "jq" "$platform"; then
        return 0
      fi
      error "All installation methods failed"
      log "Download manually from: https://stedolan.github.io/jq/"
      return 1
      ;;
    freebsd|openbsd|netbsd)
      log "BSD platform detected: $platform"
      if command -v pkg >/dev/null 2>&1 && can_use_sudo; then
        if safe_timeout 300 sudo pkg install -y jq 2>&1 | tee "$log_file"; then
          success "jq installed via pkg"; return 0
        fi
      fi
      if command -v pkg_add >/dev/null 2>&1 && can_use_sudo; then
        if safe_timeout 300 sudo pkg_add jq 2>&1 | tee "$log_file"; then
          success "jq installed via pkg_add"; return 0
        fi
      fi
      warn "Package managers failed. Trying binary download..."
      if download_binary_release "jq" "$platform"; then
        return 0
      fi
      error "All installation methods failed for BSD"
      log "Download manually from: https://stedolan.github.io/jq/"
      return 1
      ;;
    windows)
      warn "Install jq with scoop/choco or your preferred package manager"
      if download_binary_release "jq" "$platform"; then
        return 0
      fi
      return 1
      ;;
    *)
      error "Unknown platform for jq install"; return 1
      ;;
  esac
}

install_ripgrep() {
  local platform log_file
  platform="$(detect_platform)"

  log "Installing ripgrep..."

  if dry_run_enabled; then
    log_dry_run "Would install ripgrep (platform $platform)."
    return 0
  fi

  log_file="$(mktemp_in_workdir "ripgrep-install.log.XXXXXX")"

  case "$platform" in
    macos)
      if command -v brew >/dev/null 2>&1; then
        if brew install ripgrep 2>&1 | tee "$log_file"; then
          success "ripgrep installed via Homebrew"
          return 0
        else
          error "Homebrew installation failed. Check $log_file"
          return 1
        fi
      else
        error "Homebrew not found. Please install from: https://github.com/BurntSushi/ripgrep#installation"
        return 1
      fi
      ;;
    wsl|linux)
      if [ "$platform" = "wsl" ]; then
        log "Detected WSL environment - using Linux package managers"
      fi
      if command -v cargo >/dev/null 2>&1; then
        log "Attempting installation via cargo..."
        if cargo install ripgrep 2>&1 | tee "$log_file"; then
          success "ripgrep installed via cargo"
          return 0
        else
          warn "Cargo installation failed, trying system package managers..."
        fi
      fi

      if command -v apt-get >/dev/null 2>&1; then
        if can_use_sudo; then
          log "Attempting installation via apt-get..."
          if safe_timeout 300 sudo apt-get update -qq && safe_timeout 300 sudo apt-get install -y ripgrep 2>&1 | tee "$log_file"; then
            success "ripgrep installed via apt-get"
            return 0
          else
            warn "apt-get installation failed, trying next method..."
          fi
        else
          warn "sudo not available or not configured, skipping apt-get..."
        fi
      fi

      if command -v dnf >/dev/null 2>&1; then
        if can_use_sudo; then
          log "Attempting installation via dnf..."
          if safe_timeout 300 sudo dnf install -y ripgrep 2>&1 | tee "$log_file"; then
            success "ripgrep installed via dnf"
            return 0
          else
            warn "dnf installation failed, trying next method..."
          fi
        else
          warn "sudo not available, skipping dnf..."
        fi
      fi

      if command -v pacman >/dev/null 2>&1; then
        if can_use_sudo; then
          log "Attempting installation via pacman..."
          if safe_timeout 300 sudo pacman -S --noconfirm ripgrep 2>&1 | tee "$log_file"; then
            success "ripgrep installed via pacman"
            return 0
          else
            warn "pacman installation failed, trying next method..."
          fi
        else
          warn "sudo not available, skipping pacman..."
        fi
      fi

      if command -v snap >/dev/null 2>&1; then
        if can_use_sudo; then
          log "Attempting installation via snap..."
          if safe_timeout 300 sudo snap install ripgrep --classic 2>&1 | tee "$log_file"; then
            success "ripgrep installed via snap"
            return 0
          else
            warn "snap installation failed"
          fi
        else
          warn "sudo not available, skipping snap..."
        fi
      fi

      warn "All package managers failed. Trying binary download..."
      if download_binary_release "ripgrep" "$platform"; then
        return 0
      fi

      error "All installation methods failed"
      log "Download manually from: https://github.com/BurntSushi/ripgrep/releases"
      return 1
      ;;
    freebsd|openbsd|netbsd)
      log "BSD platform detected: $platform"
      if command -v pkg >/dev/null 2>&1; then
        if can_use_sudo; then
          log "Attempting installation via pkg..."
          if safe_timeout 300 sudo pkg install -y ripgrep 2>&1 | tee "$log_file"; then
            success "ripgrep installed via pkg"
            return 0
          fi
        fi
      fi

      if command -v pkg_add >/dev/null 2>&1; then
        if can_use_sudo; then
          log "Attempting installation via pkg_add..."
          if safe_timeout 300 sudo pkg_add ripgrep 2>&1 | tee "$log_file"; then
            success "ripgrep installed via pkg_add"
            return 0
          fi
        fi
      fi

      warn "Package managers failed. Trying binary download..."
      if download_binary_release "ripgrep" "$platform"; then
        return 0
      fi
      error "All installation methods failed for BSD"
      log "Download manually from: https://github.com/BurntSushi/ripgrep/releases"
      return 1
      ;;
    windows)
      if command -v cargo >/dev/null 2>&1; then
        log "Attempting installation via cargo..."
        if cargo install ripgrep 2>&1 | tee "$log_file"; then
          success "ripgrep installed via cargo"
          return 0
        else
          warn "Cargo installation failed, trying Windows package managers..."
        fi
      fi

      if command -v scoop >/dev/null 2>&1; then
        log "Attempting installation via scoop..."
        if scoop install ripgrep 2>&1 | tee "$log_file"; then
          success "ripgrep installed via scoop"
          return 0
        else
          warn "scoop installation failed, trying choco..."
        fi
      fi

      if download_binary_release "ripgrep" "$platform"; then
        return 0
      fi

      if command -v choco >/dev/null 2>&1; then
        if is_windows_admin; then
          log "Attempting installation via chocolatey (non-interactive)..."
          if choco install ripgrep -y --no-progress 2>&1 | tee "$log_file"; then
            success "ripgrep installed via chocolatey"
            return 0
          else
            warn "chocolatey installation failed"
          fi
        else
          warn "Chocolatey detected but shell is not elevated; skipping choco (needs admin)."
        fi
      fi

      warn "Install Rust/Cargo, Scoop, or Chocolatey"
      log "Download from: https://github.com/BurntSushi/ripgrep/releases"
      return 1
      ;;
    *)
      error "Unknown platform. Install manually from: https://github.com/BurntSushi/ripgrep#installation"
      return 1
      ;;
  esac

}

check_node() {
  # First check if node is already in PATH
  if command -v node >/dev/null 2>&1; then
    return 0
  fi
  # Try sourcing nvm if available (common install method)
  if [[ -s "$HOME/.nvm/nvm.sh" ]]; then
    export NVM_DIR="$HOME/.nvm"
    # shellcheck source=/dev/null
    source "$NVM_DIR/nvm.sh" 2>/dev/null
    command -v node >/dev/null 2>&1 && return 0
  fi
  # Try common nvm install locations
  for dir in "$HOME/.local/share/nvm" "/usr/local/nvm" "/opt/nvm"; do
    if [[ -s "$dir/nvm.sh" ]]; then
      export NVM_DIR="$dir"
      # shellcheck source=/dev/null
      source "$NVM_DIR/nvm.sh" 2>/dev/null
      command -v node >/dev/null 2>&1 && return 0
    fi
  done
  return 1
}

check_typescript_pkg() {
  ensure_bun_path
  if command -v tsserver >/dev/null 2>&1 || command -v tsc >/dev/null 2>&1; then
    return 0
  fi
  if check_node && node -e "require('typescript')" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

install_typescript() {
  if dry_run_enabled; then
    log_dry_run "Would install TypeScript globally via bun (preferred) or npm."
    return 0
  fi
  ensure_bun_path
  if check_bun; then
    log "Installing TypeScript (bun install --global typescript)..."
    if bun install --global typescript 2>&1 | tee "$(mktemp_in_workdir "ts-install.log.XXXXXX")"; then
      ensure_bun_path
      success "TypeScript installed globally via bun"
      return 0
    fi
    warn "TypeScript installation via bun failed"
  fi
  if ! check_node; then
    error "Node.js not detected; install Node.js first."
    return 1
  fi
  if ! command -v npm >/dev/null 2>&1; then
    error "npm not found; install Node.js/npm (or bun) to add TypeScript."
    return 1
  fi
  local npm_prefix="${NPM_INSTALL_PREFIX:-$HOME/.local}"
  mkdir -p "$npm_prefix/bin" "$npm_prefix/lib" 2>/dev/null || true
  log "Installing TypeScript (npm install -g typescript --prefix $npm_prefix)..."
  if NPM_CONFIG_PREFIX="$npm_prefix" npm install -g typescript 2>&1 | tee "$(mktemp_in_workdir "ts-install.log.XXXXXX")"; then
    ensure_local_bin_path
    success "TypeScript installed via npm into $npm_prefix"
    if [[ ":$PATH:" != *":$npm_prefix/bin:"* ]]; then
      warn "Add $npm_prefix/bin to PATH so tsserver is available in new shells."
    fi
    return 0
  fi
  error "TypeScript installation via npm failed"
  return 1
}

ensure_bun_path() {
  local bun_dir="${BUN_INSTALL:-$HOME/.bun}/bin"
  if [ -d "$bun_dir" ] && [[ ":$PATH:" != *":$bun_dir:"* ]]; then
    PATH="$bun_dir:$PATH"
    export PATH
  fi
}

ensure_local_bin_path() {
  local local_bin="${LOCAL_BIN_DIR:-$HOME/.local/bin}"
  if [ -d "$local_bin" ] && [[ ":$PATH:" != *":$local_bin:"* ]]; then
    PATH="$local_bin:$PATH"
    export PATH
  fi
}

check_bun() {
  ensure_bun_path
  command -v bun >/dev/null 2>&1
}

install_bun() {
  log "Installing bun (JavaScript runtime + package manager)..."
  if dry_run_enabled; then
    log_dry_run "Would install bun via official installer."
    return 0
  fi
  local installer_script log_file fetch_ok=0
  installer_script="$(mktemp_in_workdir "bun-installer.sh.XXXXXX")"
  log_file="$(mktemp_in_workdir "bun-install.log.XXXXXX")"
  if command -v curl >/dev/null 2>&1; then
    if curl -fsSL https://bun.sh/install -o "$installer_script"; then
      fetch_ok=1
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget -qO "$installer_script" https://bun.sh/install; then
      fetch_ok=1
    fi
  fi
  if [ "$fetch_ok" -ne 1 ]; then
    error "Failed to download bun installer (requires curl or wget)."
    return 1
  fi
  chmod +x "$installer_script"
  if BUN_INSTALL="${BUN_INSTALL:-$HOME/.bun}" bash "$installer_script" 2>&1 | tee "$log_file"; then
    ensure_bun_path
    if check_bun; then
      success "bun installed"
      if [ -d "${BUN_INSTALL:-$HOME/.bun}/bin" ]; then
        log "Add ${BUN_INSTALL:-$HOME/.bun}/bin to PATH to use bun in future shells."
      fi
      return 0
    fi
  fi
  error "bun installation failed"
  return 1
}

install_typos() {
  local platform log_file
  platform="$(detect_platform)"

  log "Installing typos (code-aware spellchecker)..."

  if dry_run_enabled; then
    log_dry_run "Would install typos (platform $platform)."
    return 0
  fi

  log_file="$(mktemp_in_workdir "typos-install.log.XXXXXX")"

  case "$platform" in
    macos)
      if command -v brew >/dev/null 2>&1; then
        if brew install typos-cli 2>&1 | tee "$log_file"; then
          success "typos installed via Homebrew"
          return 0
        else
          warn "Homebrew installation failed"
        fi
      fi
      ;;
    wsl|linux)
      if [ "$platform" = "wsl" ]; then
        log "Detected WSL environment - treating as Linux"
      fi
      ;;
    windows)
      ;;
  esac

  if command -v cargo >/dev/null 2>&1; then
    log "Attempting installation via cargo..."
    if cargo install typos-cli 2>&1 | tee "$log_file"; then
      success "typos installed via cargo"
      return 0
    else
      warn "cargo installation failed"
    fi
  fi

  if download_binary_release "typos" "$platform"; then
    return 0
  fi

  error "All typos installation methods failed"
  warn "Install manually from https://github.com/crate-ci/typos or your package manager"
  return 1
}

install_toon() {
  local platform log_file
  platform="$(detect_platform)"

  log "Installing toon_rust's encoder (needed for --format=toon)..."

  if dry_run_enabled; then
    log_dry_run "Would install toon_rust's encoder (platform $platform)."
    return 0
  fi

  # The digest-pinned release binary is the fast path; cargo builds the same
  # crate (`tru`, which installs the binary as `toon`) when no asset fits.
  if download_binary_release "toon" "$platform"; then
    return 0
  fi

  if command -v cargo >/dev/null 2>&1; then
    log_file="$(mktemp_in_workdir "toon-install.log.XXXXXX")"
    log "Attempting installation via cargo (cargo install tru)..."
    if cargo install tru 2>&1 | tee "$log_file"; then
      success "toon encoder installed via cargo"
      return 0
    else
      warn "cargo installation failed"
    fi
  fi

  error "All toon encoder installation methods failed"
  warn "Install it from https://github.com/Dicklesworthstone/toon_rust (or set TOON_TRU_BIN); --format=toon exits 2 until then"
  return 1
}

validate_install_dir() {
  local dir="$1"
  case "$dir" in
    /|/bin|/sbin|/usr/bin|/usr/sbin|/boot|/dev|/proc|/sys)
      error "Refusing to install to system directory: $dir"
      return 1
      ;;
    /*/../*|*/..|../*|*/../*)
      error "Invalid path (contains ..): $dir"
      return 1
      ;;
    ""|" "*|*" "*)
      error "Invalid path (empty or contains spaces): $dir"
      return 1
      ;;
  esac
  if [[ "$dir" != /* ]]; then
    error "Installation directory must be an absolute path: $dir"
    return 1
  fi
  return 0
}

determine_install_dir() {
  if [ -n "$INSTALL_DIR" ]; then
    if ! validate_install_dir "$INSTALL_DIR"; then
      error "Invalid installation directory: $INSTALL_DIR"
      exit 1
    fi
    echo "$INSTALL_DIR"
    return
  fi

  if [ "$SYSTEM_WIDE" -eq 1 ]; then
    echo "/usr/local/bin"; return
  fi

  if dry_run_enabled; then
    echo "$HOME/.local/bin"; return
  fi

  if [ -d "$HOME/.local/bin" ] || mkdir -p "$HOME/.local/bin" 2>/dev/null; then
    echo "$HOME/.local/bin"
  elif [ -w "/usr/local/bin" ]; then
    echo "/usr/local/bin"
  else
    echo "$HOME/.local/bin"
  fi
}

stage_scanner_daemon() {
  # The selected runner supplies the literal companion digest. Do not execute
  # either payload to inspect its release metadata.
  local runner="$1" local_source="$2" source_base="$3"
  SCANNER_DAEMON_STAGED=""
  local declaration expected actual source staged
  declaration="$(awk '/^UBS_DAEMON_SHA256=/ { count++; value=$0 }
    END { if (count > 1) exit 1; print value }' "$runner")" || {
    error "Ambiguous daemon checksum in selected runner"; return 1;
  }
  [[ -n "$declaration" ]] || return 0
  if [[ ! "$declaration" =~ ^UBS_DAEMON_SHA256=\"([0-9a-f]{64})\"$ ]]; then
    error "Invalid daemon checksum in selected runner"; return 1
  fi
  expected="${BASH_REMATCH[1]}"
  staged="$(mktemp_in_workdir 'ubs-daemon.download.XXXXXX')" || return 1
  if [[ -n "$local_source" ]]; then
    # Match the loader: an existing generation takes precedence, including
    # an invalid generation that must be rejected without another fallback.
    source="${local_source}.daemon.${expected}.py"
    if [[ ! -e "$source" && ! -L "$source" ]]; then
      source="$(dirname "$local_source")/ubs-daemon"
    fi
    if [[ ! -f "$source" || -L "$source" ]]; then
      error "Local runner requires its matching regular ubs-daemon; no network fallback"; return 1
    fi
    cp -- "$source" "$staged" || return 1
  else
    if ! download_to_file "${source_base}/ubs-daemon" "$staged"; then
      error "Could not fetch the matching release daemon"; return 1
    fi
    # Secure downloads must satisfy the selected manifest as well as the
    # runner pin. Explicit insecure mode skips only manifest authentication.
    verify_download_checksum "$staged" "ubs-daemon"
  fi
  actual="$(compute_sha256 "$staged")" || return 1
  if [[ "$actual" != "$expected" || $(wc -c < "$staged") -gt 524288 ]]; then
    error "Daemon checksum or size mismatch; installed runner remains unchanged"; return 1
  fi
  SCANNER_DAEMON_STAGED="$staged"
}

install_scanner() {
  local install_dir
  install_dir="$(determine_install_dir)"
  local use_sudo=""
  use_sudo="$(maybe_sudo "$install_dir")"

  log "Installing Ultimate Bug Scanner to $install_dir..."

  if dry_run_enabled; then
    log_dry_run "Would create $install_dir, download $SCRIPT_NAME, and install as $install_dir/$INSTALL_NAME."
    return 0
  fi

  # Create directory if needed
  if [ -n "$use_sudo" ]; then
    local pre_mkdir_base
    pre_mkdir_base="$(nearest_existing_dir "$install_dir")"
    $use_sudo mkdir -p "$install_dir" 2>/dev/null || true
    # If elevation created directories for a target under the invoking user's
    # HOME, hand ownership back so the unprivileged download below can write
    # there (issue #95: root-owned dir under $HOME broke ubs.tmp with EACCES).
    if [ -d "$install_dir" ] && [[ "$install_dir" == "$HOME"/* ]] && [ "$pre_mkdir_base" != "$install_dir" ]; then
      local created_root="$install_dir"
      while [ "$(dirname "$created_root")" != "$pre_mkdir_base" ] && [ "$(dirname "$created_root")" != "$created_root" ]; do
        created_root="$(dirname "$created_root")"
      done
      $use_sudo chown -R "$(id -u):$(id -g)" "$created_root" 2>/dev/null || true
    fi
  else
    mkdir -p "$install_dir" 2>/dev/null || true
  fi
  [ -d "$install_dir" ] || {
    error "Cannot create directory: $install_dir"
    return 1
  }
  # Re-evaluate elevation now that the directory exists: after a chown-back
  # (or if it was writable all along) the rest of the install runs unprivileged.
  use_sudo="$(maybe_sudo "$install_dir")"

  # Download or copy the runner into WORKDIR first (cleaned up on every exit
  # path, and never subject to the install dir's permissions), then move it.
  local script_path="$install_dir/$INSTALL_NAME"
  if [[ -L "$script_path" || ( -e "$script_path" && ! -f "$script_path" ) ]]; then
    error "Refusing an unsafe runner installation path: $script_path"
    return 1
  fi
  local expected_runner_sha="absent"
  if [[ -f "$script_path" ]]; then
    expected_runner_sha="$(compute_sha256 "$script_path")" || {
      error "Cannot authenticate the current installation before replacing it"
      return 1
    }
  fi
  local temp_path
  temp_path="$(mktemp_in_workdir "${INSTALL_NAME}.download.XXXXXX")"

  local download_err
  download_err="$(mktemp_in_workdir "download-error.log.XXXXXX")"

  download_to_file() {
    local url="$1" out="$2"
    secure_fetch "$url" "$out" "$download_err"
  }

  # Local install sources (bead E4). A ./ubs in the CURRENT directory is never
  # installed implicitly: `curl | bash` run from a directory that happens to
  # contain a stale or planted ubs must still install the verified release.
  # Two deliberate cases install a local file: --local (./ubs, else the copy
  # next to this script), and running install.sh from a repository checkout
  # (ubs and VERSION next to the installer).
  local local_source="" installer_dir="" daemon_source_base="$ARTIFACT_BASE"
  if [ -f "${BASH_SOURCE[0]:-}" ]; then
    installer_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
  fi
  if [ "$LOCAL_INSTALL" -eq 1 ]; then
    if [ -f "./$SCRIPT_NAME" ]; then
      local_source="./$SCRIPT_NAME"
    elif [ -n "$installer_dir" ] && [ -f "$installer_dir/$SCRIPT_NAME" ]; then
      local_source="$installer_dir/$SCRIPT_NAME"
    else
      error "--local given but no $SCRIPT_NAME in $(pwd) or next to the installer"
      return 1
    fi
  elif [ -n "$installer_dir" ] && [ -f "$installer_dir/$SCRIPT_NAME" ] && [ -f "$installer_dir/VERSION" ]; then
    local_source="$installer_dir/$SCRIPT_NAME"
  elif [ -f "./$SCRIPT_NAME" ]; then
    warn "Ignoring ./$SCRIPT_NAME in $(pwd): local files are only installed with --local; installing the verified release instead"
  fi

  if [ -n "$local_source" ]; then
    log "Installing from local file $local_source (no release verification: you chose this file)..."
    if cp "$local_source" "$temp_path" 2>/dev/null; then
      if head -n 1 "$temp_path" | grep -q '^#!/.*bash'; then
        :
      else
        error "Local file doesn't appear to be a bash script"
        rm -f "$temp_path"
        return 1
      fi
    else
      error "Failed to copy local file"
      return 1
    fi
  elif [ "$RUN_VERIFICATION" -eq 1 ] && [ "$INSECURE" -eq 0 ]; then
      # Secure path (issue #87): install the release-pinned artifact and
      # verify it against the minisign-authenticated release SHA256SUMS.
      # Any fetch or verification
      # failure aborts — no silent fallback to unverified sources.
      if [[ "$VERSION" == "main" && -z "${UBS_ARTIFACT_BASE:-}" ]]; then
        error "Could not resolve latest release to an exact version; refusing mutable release downloads"
        return 1
      fi
      log "Downloading release artifact from ${ARTIFACT_BASE}..."

      fetch_checksum_bundle

      if download_to_file "${ARTIFACT_BASE}/${SCRIPT_NAME}" "$temp_path"; then
        log "Downloaded successfully"
      else
        if ! diagnose_download_failure "${ARTIFACT_BASE}/${SCRIPT_NAME}" "$download_err" "$install_dir" "$temp_path"; then
          error "Refusing to fall back to unverified sources. Use --insecure to bypass (not recommended)."
        fi
        rm -f "$temp_path"
        return 1
      fi

      verify_download_checksum "$temp_path" "$SCRIPT_NAME"
    else
      # Explicit opt-out (--insecure / --skip-verification): legacy behavior,
      # unpinned and unverified main.
      warn "Checksum verification skipped (--insecure set)"
      warn "Downloading unverified ${SCRIPT_NAME} from GitHub main..."
      daemon_source_base="$REPO_URL"

      # Append cache-buster so users never get stale CDN copies
      local cache_buster
      cache_buster="$(date +%s)"
      local download_url="${REPO_URL}/${SCRIPT_NAME}?cache=${cache_buster}"

      if download_to_file "$download_url" "$temp_path"; then
        log "Downloaded successfully"
      else
        diagnose_download_failure "$download_url" "$download_err" "$install_dir" "$temp_path" || true
        rm -f "$temp_path"
        return 1
      fi
    fi

  if [ ! -s "$temp_path" ]; then
    error "Downloaded file is empty"
    rm -f "$temp_path"
    return 1
  fi

  local file_size
  file_size=$(wc -c < "$temp_path" 2>/dev/null || echo "0")
  if [ "$file_size" -lt 2048 ]; then
    warn "Downloaded file unusually small ($file_size bytes) - continuing cautiously"
  fi

  local first_line
  first_line=$(head -n 1 "$temp_path" | sed 's/^\o357\o273\o277//' | tr -d '\r\n\t ' | head -c 50)
  if [[ ! "$first_line" =~ ^#!.*bash ]]; then
    error "Downloaded file doesn't appear to be a bash script"
    log "First line: $(head -n 1 "$temp_path" | cat -v)"
    rm -f "$temp_path"
    return 1
  fi

  if ! grep -E -q "UBS Meta-Runner|Ultimate Bug Scanner" "$temp_path"; then
    warn "Downloaded file does not contain expected marker; continuing (marker may have changed)"
  fi

  local generation_declaration
  generation_declaration="$(awk '/^UBS_RELEASE_GENERATIONS=/ { count++; value=$0 }
    END { if (count != 1) exit 1; print value }' "$temp_path")" || {
    error "Target runner does not support verified cache publication; select a transaction-capable release or the current source checkout"
    return 1
  }
  if [[ "$generation_declaration" != "UBS_RELEASE_GENERATIONS=1" ]]; then
    error "Target runner does not support verified cache publication; select a supported release generation protocol"
    return 1
  fi
  if [[ -z "$local_source" && "$RUN_VERIFICATION" -eq 1 && "$INSECURE" -eq 0 \
        && "$VERSION" != "main" ]]; then
    # Minisign authenticates bytes, not the URL they were served from. Bind
    # those signed bytes to the selected release before executing the runner
    # or publishing any companion or cache. Never source metadata as code.
    local runner_version_declaration
    runner_version_declaration="$(awk '/^UBS_VERSION=/ { count++; value=$0 }
      END { if (count != 1) exit 1; print value }' "$temp_path")" || {
      error "Missing or ambiguous version in authenticated runner"
      return 1
    }
    if [[ ! "$runner_version_declaration" =~ ^UBS_VERSION=\"[0-9]+\.[0-9]+\.[0-9]+\"$ \
          || "$runner_version_declaration" != "UBS_VERSION=\"$VERSION\"" ]]; then
      error "Authenticated runner version does not match selected release $VERSION"
      return 1
    fi
  fi
  # Every target must prepare its complete pinned runtime. A fresh executable
  # path can still share an older cache; neither --local, --insecure nor
  # --skip-doctor makes a runner-only installation safe. The shared publisher
  # serializes self-updates and checks the captured runner lease before commit.
  stage_scanner_daemon "$temp_path" "$local_source" "$daemon_source_base" || return 1
  local module_root="${XDG_DATA_HOME:-$HOME/.local/share}/ubs/modules"
  local -a release_args=("--prepare-release-cache=$module_root"
    "--publish-release=$script_path" "--expected-runner-sha=$expected_runner_sha")
  if [[ -n "$SCANNER_DAEMON_STAGED" ]]; then
    release_args+=("--release-daemon=$SCANNER_DAEMON_STAGED")
  fi
  if [[ -n "$local_source" && -d "$(dirname "$local_source")/modules" ]]; then
    release_args+=("--release-source=$(dirname "$local_source")/modules")
  fi
  log "Preparing and verifying the complete module cache before publication..."
  if ! $use_sudo env UBS_NO_AUTO_UPDATE=1 "$BASH" "$temp_path" "${release_args[@]}"; then
    error "Release preparation failed; previous runner and module cache remain available"
    return 1
  fi

  if [ -n "$use_sudo" ]; then
    $use_sudo chmod +x "$script_path" 2>/dev/null || true
  else
    chmod +x "$script_path" 2>/dev/null || true
  fi
  if [ ! -x "$script_path" ]; then
    error "Failed to make script executable"
    return 1
  fi

  if [ -x "$script_path" ] && [ -s "$script_path" ]; then
    success "Installed to: $script_path"
    if "$script_path" --help >/dev/null 2>&1 || "$script_path" -h >/dev/null 2>&1; then
      success "Installation verified - script is functional"
      return 0
    else
      warn "Script installed but may not be fully functional"
      return 0
    fi
  else
    error "Installation failed - file not executable or empty"
    return 1
  fi
}

is_in_path() {
  local dir="$1"
  local normalized_dir
  if command -v realpath >/dev/null 2>&1; then
    normalized_dir=$(realpath -s "$dir" 2>/dev/null || echo "$dir")
  else
    normalized_dir="${dir%/}"
  fi
  local IFS=':'
  for path_entry in $PATH; do
    local normalized_entry
    if command -v realpath >/dev/null 2>&1; then
      normalized_entry=$(realpath -s "$path_entry" 2>/dev/null || echo "$path_entry")
    else
      normalized_entry="${path_entry%/}"
    fi
    if [ "$normalized_dir" = "$normalized_entry" ]; then
      return 0
    fi
  done
  return 1
}

add_to_path() {
  local install_dir
  install_dir="$(determine_install_dir)"
  [ "$NO_PATH_MODIFY" -eq 1 ] && { log "Skipping PATH modification (per flag)"; return 0; }

  local rc_file
  rc_file="$(get_rc_file)"
  local shell_type
  shell_type="$(detect_shell)"

  if dry_run_enabled; then
    log_dry_run "Would update PATH in $rc_file for $install_dir."
    return 0
  fi

  if is_in_path "$install_dir"; then
    log "Directory already in PATH"
    return 0
  fi

  if [ ! -w "$rc_file" ] && [ ! -w "$(dirname "$rc_file")" ]; then
    error "Cannot write to $rc_file - check permissions"
    return 1
  fi

  log "Adding $install_dir to PATH in $rc_file..."

  if [ "$shell_type" = "fish" ]; then
    if ! grep -qF "set -gx PATH \$PATH $install_dir" "$rc_file" 2>/dev/null; then
      {
        echo ""
        echo "# Ultimate Bug Scanner (added $(date +%Y-%m-%d))"
        echo "set -gx PATH \$PATH $install_dir"
      } >> "$rc_file"
      success "Added to PATH in $rc_file (fish)"
    else
      log "PATH entry already exists in $rc_file (fish)"
    fi
  else
    if grep -qF "PATH=\"\$PATH:$install_dir\"" "$rc_file" 2>/dev/null || \
       grep -qF "PATH=\$PATH:$install_dir" "$rc_file" 2>/dev/null || \
       grep -qF "PATH=\"$install_dir:\$PATH\"" "$rc_file" 2>/dev/null || \
       grep -qF "PATH=$install_dir:\$PATH" "$rc_file" 2>/dev/null; then
      log "PATH entry already exists in $rc_file"
    else
      {
        echo ""
        echo "# Ultimate Bug Scanner (added $(date +%Y-%m-%d))"
        echo "export PATH=\"\$PATH:$install_dir\""
      } >> "$rc_file"
      success "Added to PATH in $rc_file"
    fi
  fi

  warn "⚠ IMPORTANT: Restart your shell or run: source $rc_file"
  return 0
}

create_alias() {
  local install_dir
  install_dir="$(determine_install_dir)"
  local script_path="$install_dir/$INSTALL_NAME"
  local shell_type
  shell_type="$(detect_shell)"

  local rc_file
  rc_file="$(get_rc_file)"

  log "Configuring 'ubs' command..."

  if dry_run_enabled; then
    log_dry_run "Would add alias/function for 'ubs' in $rc_file pointing to $script_path."
    return 0
  fi

  if command -v ubs >/dev/null 2>&1; then
    success "'ubs' command is already available"
    return 0
  fi

  if [ "$shell_type" = "fish" ]; then
    if ! grep -qF "function ubs" "$rc_file" 2>/dev/null; then
      {
        echo ""
        echo "# Ultimate Bug Scanner alias"
        echo "function ubs"
        echo "  $script_path \$argv"
        echo "end"
      } >> "$rc_file"
      success "Created 'ubs' function (fish) pointing to: $script_path"
    else
      log "Fish function 'ubs' already defined"
    fi
  else
    if grep -qF "alias ubs=" "$rc_file" 2>/dev/null; then
      log "Alias already exists, verifying..."
      if grep -qF "alias ubs='$script_path'" "$rc_file" 2>/dev/null || \
         grep -qF "alias ubs=\"$script_path\"" "$rc_file" 2>/dev/null; then
        log "Existing alias is correct"
        return 0
      else
        warn "Existing alias points to different location, updating..."
        if sed -i.bak "/alias ubs=/d" "$rc_file" 2>/dev/null; then
          rm -f "${rc_file}.bak"
        else
          warn "Could not update existing alias - you may need to manually remove it"
        fi
      fi
    fi

    {
      echo ""
      echo "# Ultimate Bug Scanner alias"
      echo "alias ubs='$script_path'"
    } >> "$rc_file"
    success "Created 'ubs' alias pointing to: $script_path"
  fi

  log "Restart your shell or run: source $rc_file"
}

claude_dcg_hook_registered() {
  installer_python_available || return 2
  installer_python - "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json" \
    "$1/.claude/settings.json" "$1/.claude/settings.local.json" <<'PY'
import json, os, re, shlex, sys

def is_dcg(command):
    if not isinstance(command, str):
        return False
    try:
        words = shlex.split(command)
    except ValueError:
        return False
    # Common shell forms: NAME=value dcg, exec /path/dcg, env NAME=value dcg.
    while words and (words[0] in ("exec", "env", "--") or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0])):
        words.pop(0)
    return bool(words) and os.path.basename(words[0]) in ("dcg", "dcg.exe", "destructive_command_guard")

try:
    for path in sys.argv[1:]:
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            text = fh.read().strip()
            data = json.loads(text) if text else {}
        if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
            raise ValueError(f"invalid settings object: {path}")
        entries = data.get("hooks", {}).get("PreToolUse", [])
        if not isinstance(entries, list):
            raise ValueError(f"invalid PreToolUse list: {path}")
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("hooks", []), list):
                raise ValueError(f"invalid hook entry: {path}")
            matcher = entry.get("matcher", "")
            if not isinstance(matcher, str):
                raise ValueError(f"invalid matcher: {path}")
            if matcher not in ("", "*") and re.search(matcher, "Bash") is None:
                continue
            for hook in entry.get("hooks", []):
                if isinstance(hook, dict) and hook.get("type") == "command" and not hook.get("if") and is_dcg(hook.get("command")):
                    sys.exit(0)
except (OSError, ValueError, re.error) as exc:
    print(f"Cannot inspect Claude hooks: {exc}", file=sys.stderr)
    sys.exit(2)
sys.exit(1)
PY
}

# Remove UBS hook entries that name $CLAUDE_PROJECT_DIR from the USER-scope
# settings file. At user scope that variable expands to whichever project is
# open, so the command points at a .claude/hooks/ that UBS never wrote to —
# it cannot resolve anywhere, which is what made every session error (#131).
# Earlier installers wrote exactly this, and idempotency means they would never
# replace it, so the repair has to be explicit or affected machines stay broken.
repair_user_scope_claude_hooks() {
  local settings="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json"
  [ -f "$settings" ] || return 0
  if [[ -L "$settings" ]]; then
    warn "Skipping user-scope Claude hook repair through symlink: $settings"
    return 0
  fi
  installer_python_available || return 0
  if dry_run_enabled; then
    log_dry_run "Would remove any \$CLAUDE_PROJECT_DIR UBS hook entries from $settings."
    return 0
  fi
  local result
  result="$(remove_generated_claude_hooks "$settings" user on-file-write.sh ubs-on-file-write.sh git_safety_guard.py)" || { warn "Could not repair user-scope Claude hooks in $settings"; return 1; }
  if [ -n "$result" ]; then
    success "Removed unresolvable \$CLAUDE_PROJECT_DIR hook entries from $settings ($result)"
    log "They were registered at user scope by an installer before #131 and failed in every project."
  fi
}

# Parse only commands the installer emitted. A matching basename in a wrapper
# or another event can belong to an unrelated integration.
remove_generated_claude_hooks() {
  local settings="$1" scope="$2"
  shift 2
  local -a python=(installer_python)
  if [[ "$scope" == project ]]; then
    # Uninstall has already validated this interpreter for its lock handoff.
    python=("${UBS_PYTHON:-python3}" -I -S)
  fi
  "${python[@]}" - "$settings" "$scope" "$@" <<'PY'
import json, os, shlex, shutil, stat, sys, tempfile

path, scope, *names = sys.argv[1:]
try:
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
except OSError:
    sys.exit(0 if scope == "user" else 1)
if not text:
    sys.exit(0)
try:
    data = json.loads(text)
except json.JSONDecodeError:
    sys.exit(0 if scope == "user" else 1)
if not isinstance(data, dict):
    sys.exit(0 if scope == "user" else 1)

def broken_hook(hook, event, name):
    if not isinstance(hook, dict) or hook.get("type") != "command":
        return False
    command = hook.get("command")
    if not isinstance(command, str):
        return False
    legacy = "$CLAUDE_PROJECT_DIR/.claude/hooks/" + name
    quoted = '"' + legacy + '"'
    if command in (legacy, quoted):
        return True
    # Recent installers may prefix the guard with the absolute selected Python
    # executable and (-3) -I -S. Match exactly what the registrar serializes.
    if event != "PreToolUse" or not command.endswith(" " + quoted):
        return False
    prefix = command[:-(len(quoted) + 1)]
    try:
        words = shlex.split(prefix)
    except ValueError:
        return False
    return (bool(words) and os.path.isabs(words[0])
            and words[1:] in (["-I", "-S"], ["-3", "-I", "-S"])
            and prefix == " ".join(shlex.quote(word) for word in words))


removed = []
hooks = data.get("hooks")
if isinstance(hooks, dict):
    for event, name in (("PostToolUse", "on-file-write.sh"), ("PostToolUse", "ubs-on-file-write.sh"),
                        ("PreToolUse", "git_safety_guard.py")):
        if name not in names:
            continue
        entries = hooks.get(event)
        if not isinstance(entries, list):
            continue
        kept_entries = []
        for entry in entries:
            inner = entry.get("hooks") if isinstance(entry, dict) else None
            if not isinstance(inner, list):
                kept_entries.append(entry)
                continue
            kept = [hook for hook in inner if not broken_hook(hook, event, name)]
            if len(kept) == len(inner):
                kept_entries.append(entry)
                continue
            removed.append(name)
            if kept:
                entry["hooks"] = kept
                kept_entries.append(entry)
        if kept_entries:
            hooks[event] = kept_entries
        elif entries:
            del hooks[event]

if not removed:
    sys.exit(0)
directory = os.path.dirname(path) or "."
mode = stat.S_IMODE(os.stat(path).st_mode)
if scope == "user":
    backup_fd, backup = tempfile.mkstemp(prefix="settings.json.bak-ubs-", dir=directory)
    os.close(backup_fd)
    shutil.copy2(path, backup)
elif not hooks:
    del data["hooks"]
    if not data:
        os.unlink(path)
        print(",".join(sorted(set(removed))))
        sys.exit(0)
fd, temporary = tempfile.mkstemp(prefix=".ubs-settings-", dir=directory)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.chmod(temporary, mode)
        json.dump(data, fh, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
print(",".join(sorted(set(removed))))
PY
}

# Resolve the directory Claude Code will expand $CLAUDE_PROJECT_DIR to, which is
# the project root rather than the installer's cwd. Echoes nothing when there is
# no project, which is the "skip gracefully" case.
claude_project_root() {
  local root=""
  if command -v git >/dev/null 2>&1; then
    root="$(git rev-parse --show-toplevel 2>/dev/null)" || root=""
  fi
  if [ -n "$root" ] && [ -d "$root" ]; then
    printf '%s' "$root"
  fi
  # Always succeed: "no project" is an ordinary answer, and callers assign this
  # with `root="$(claude_project_root)"`, where a non-zero status would abort
  # the installer under `set -e` before it reached the skip path.
  return 0
}

claude_project_hook_scope_safe() {
  local root="$1" config_dir="$1/.claude"
  if [[ "$root" -ef "$HOME" || "$config_dir" == "${CLAUDE_CONFIG_DIR:-$HOME/.claude}" \
     || "$config_dir" -ef "${CLAUDE_CONFIG_DIR:-$HOME/.claude}" ]]; then
    warn "Skipping Claude Code project hooks: refusing to modify user-level Claude settings."
    return 1
  fi
  local entry
  for entry in "$config_dir" "$config_dir/hooks" "$config_dir/settings.json" \
    "$config_dir/hooks/on-file-write.sh" "$config_dir/hooks/ubs-on-file-write.sh" "$config_dir/hooks/git_safety_guard.py"; do
    if [[ -L "$entry" ]]; then
      warn "Skipping Claude Code project hooks through symlink: $entry"
      return 1
    fi
  done
  return 0
}

# Older owners also used on-file-write.sh. A user-edited copy can keep the
# installer banner, so recognize only payloads known to have shipped.
claude_save_hook_owned() {
  local script="$1" sum
  [[ -f "$script" && ! -L "$script" ]] || return 1
  sum="$(compute_sha256 "$script")" || return 1
  case "$sum" in
    0faa56c2de9f3fe700b685556d49236b736f7587eb51ebc556ac1cf46ee68d26|\
    95b02d1bf743abfacd73c1e910162d6c69e8070739f26e8a26aaa320ab5e23ad|\
    824c9bd9b56d8b0e0652d5ee25b1ab046b07ddc9d834b0e8b7d31dfc6adff3d1) return 0 ;;
    *) return 1 ;;
  esac
}

uninstall_claude_project_hooks() {
  local root config_dir script name result
  root="$(claude_project_root)"
  [[ -n "$root" ]] || return 0
  root="$(cd -- "$root" && pwd -P)" || return 1
  config_dir="$root/.claude"
  claude_project_hook_scope_safe "$root" || return 0
  [[ -d "$config_dir" ]] || return 0

  local -a names=()
  for name in on-file-write.sh ubs-on-file-write.sh git_safety_guard.py; do
    script="$config_dir/hooks/$name"
    if [[ -e "$script" ]]; then
      if [[ "$name" == git_safety_guard.py ]]; then
        if [[ -f "$script" ]] && head -n 12 "$script" | grep -Fxq 'Git/filesystem safety guard for Claude Code.'; then
          names+=("$name")
          continue
        fi
      elif claude_save_hook_owned "$script"; then
        names+=("$name")
        continue
      fi
      warn "Keeping custom Claude Code hook: $script"
      continue
    fi
    names+=("$name")
  done
  [[ ${#names[@]} -gt 0 ]] || return 0
  if [[ -f "$config_dir/settings.json" ]]; then
    result="$(remove_generated_claude_hooks "$config_dir/settings.json" project "${names[@]}")" || {
      warn "Could not read $config_dir/settings.json; keeping the Claude Code hooks for manual cleanup."
      return 0
    }
    [[ -z "$result" ]] || success "Removed UBS project hook registrations: $result"
  fi
  for name in "${names[@]}"; do
    script="$config_dir/hooks/$name"
    if [[ -f "$script" ]]; then
      rm -f -- "$script"
      success "Removed $script"
    fi
  done
  rmdir "$config_dir/hooks" "$config_dir" 2>/dev/null || true
}

setup_claude_code_hook() {
  # The hook files are written under a project's .claude/hooks/, and the
  # commands registered for them are written as $CLAUDE_PROJECT_DIR/... — so
  # both halves have to agree on which directory that is. They did not: the
  # files went to the cwd while the command assumed the cwd *was* the project.
  #
  # Run from $HOME (which is what --easy-mode does under a nightly runner) the
  # cwd-relative settings file IS ~/.claude/settings.json, so every project
  # inherited a hook command pointing at its own .claude/hooks/, where nothing
  # had been installed — and every Bash and Edit call in every project failed
  # with "hook ... not found" (#131). Run from a subdirectory of a repo, the
  # files landed in that subdirectory while the command pointed at the root,
  # which breaks the same way.
  #
  # Anchoring both to the repository root makes the two agree wherever the
  # installer is invoked from, and no project means no correct target at all —
  # so skip and say how to add it later, exactly as the pre-commit hook does
  # outside a repo (#58).
  local root
  root="$(claude_project_root)"
  if [ -z "$root" ]; then
    log "Not in a project (no git repository here) — skipping Claude Code hook setup."
    log "Claude Code resolves these hooks through \$CLAUDE_PROJECT_DIR, which only has a value inside a project."
    log "Re-run the installer with --setup-claude-hook from inside a repo to add them later."
    repair_user_scope_claude_hooks
    return 0
  fi

  root="$(cd -- "$root" && pwd -P)" || return 1
  local config_dir="$root/.claude"
  claude_project_hook_scope_safe "$root" || return 0
  if dry_run_enabled; then
    log_dry_run "Would configure project hooks in $config_dir (legacy safety guard only when no DCG hook is registered)."
    return 0
  fi
  log "Setting up Claude Code hooks for $root..."

  local hook_dir="$config_dir/hooks"
  local scan_name=on-file-write.sh target hook_file

  mkdir -p "$hook_dir"
  hook_file="$(mktemp "$hook_dir/.ubs-save-hook.XXXXXX")" || return 1

  # Keep this in sync with .claude/hooks/on-file-write.sh in the repository.
  cat > "$hook_file" << 'HOOK_EOF'
#!/usr/bin/env bash
# Ultimate Bug Scanner - Claude Code PostToolUse hook for Edit|Write|MultiEdit.
#
# Claude Code passes the tool call as JSON on stdin ({"tool_name": ..., "tool_input":
# {"file_path": ...}}). The hook scans just the file that was written and, when UBS
# reports critical findings, exits 2 so the scanner output is shown to Claude as
# feedback on the edit it just made. Clean files exit 0 silently. This checkout
# hook prefers the checksum-pinned canonical client shipped in the runner.
set -u

payload="$(cat 2>/dev/null || true)"
file=""
if [[ -n "$payload" ]]; then
  if command -v jq >/dev/null 2>&1; then
    file="$(printf '%s' "$payload" | jq -r '.tool_input.file_path // .tool_input.path // empty' 2>/dev/null || true)"
  elif command -v python3 >/dev/null 2>&1; then
    file="$(printf '%s' "$payload" | python3 -c '
import json, sys
try:
    tool_input = json.load(sys.stdin).get("tool_input") or {}
    print(tool_input.get("file_path") or tool_input.get("path") or "")
except Exception:
    print("")
' 2>/dev/null || true)"
  fi
fi
# Legacy contract: earlier versions of this hook read $FILE_PATH from the environment.
[[ -z "$file" ]] && file="${FILE_PATH:-}"
[[ -z "$file" || ! -f "$file" ]] && exit 0

case "$file" in
  *.js|*.jsx|*.mjs|*.cjs|*.ts|*.tsx|*.py|*.pyw|*.pyi|*.c|*.cc|*.cpp|*.cxx|*.h|*.hh|*.hpp|*.hxx|*.rs|*.go|*.java|*.kt|*.kts|*.rb|*.swift|*.cs|*.csx|*.ex|*.exs|*.sh|*.bash) ;;
  *) exit 0 ;;
esac

scanner="$(type -P ubs || true)"
if [[ -z "$scanner" ]]; then
  echo 'UBS could not scan this edit: ubs is not available on PATH.' >&2
  exit 2
fi

# Canonicalize the directory without losing embedded or trailing newlines.
# A trailing slash protects command-substitution output from newline stripping.
directory=.
[[ "$file" == */* ]] && directory="${file%/*}"
[[ -n "$directory" ]] || directory=/
if ! directory="$(cd -P -- "$directory" && printf '%s/' "$PWD")"; then
  echo 'UBS could not resolve the edited file directory.' >&2
  exit 2
fi
file="$directory${file##*/}"
command=("$scanner" --ci --no-auto-update --no-color --format=text -- "$file")
client="$(type -P ubs-daemon || true)"
canonical=0
if grep -q '^UBS_DAEMON_SHA256="[0-9a-f]\{64\}"$' "$scanner" 2>/dev/null; then
  canonical=1
fi
# Windows shell environments use the ordinary scanner: the service requires
# POSIX peer credentials and process groups. WSL reports Linux and uses it.
case "$(uname -s 2>/dev/null)" in
  CYGWIN*|MINGW*|MSYS*) canonical=0; client='' ;;
esac
if [[ "$canonical" -eq 1 || -n "$client" ]]; then
  root=''
  if [[ -n "${CLAUDE_PROJECT_DIR:-}" ]]; then
    root="$(cd -P -- "$CLAUDE_PROJECT_DIR" && printf '%s/' "$PWD")" || exit 2
    root="${root%/}"
    [[ -n "$root" ]] || root=/
  elif root="$(git -C "$directory" rev-parse --show-toplevel 2>/dev/null && printf '.')"; then
    root="${root%.}"
    root="${root%$'\n'}"
  else
    root="${directory%/}"
    [[ -n "$root" ]] || root=/
  fi
  # The client alone decides whether absence/context mismatch warrants a
  # one-shot fallback. Never hide a protocol, authentication or scanner error.
  if [[ "$canonical" -eq 1 ]]; then
    command=("$scanner" --client --repo "$root" --format=text -- "$file")
  else
    command=("$client" client --repo "$root" --scanner "$scanner" --format=text -- "$file")
  fi
fi

status=0
report="$("${command[@]}" 2>&1)" || status=$?
case "$status" in
  0|3) exit 0 ;;
  1) message="UBS found critical issues in $file — fix them before moving on:" ;;
  *) message="UBS could not complete the scan of $file (exit $status); this edit has NOT been verified:" ;;
esac
{
  printf '%s\n' "$message"
  printf '%s\n' "$report" | tail -n 60
} >&2
exit 2
HOOK_EOF

  target="$hook_dir/$scan_name"
  if [[ ! -e "$target" ]] && claude_save_hook_owned "$hook_dir/ubs-on-file-write.sh"; then
    # Keep the already registered UBS path after a custom hook is moved away.
    scan_name=ubs-on-file-write.sh
    target="$hook_dir/$scan_name"
  elif [[ -e "$target" ]] && { [[ ! -f "$target" ]] || ! cmp -s -- "$hook_file" "$target"; } && ! claude_save_hook_owned "$target"; then
    warn "Preserving customized Claude Code hook: $target"
    scan_name=ubs-on-file-write.sh
    target="$hook_dir/$scan_name"
  fi
  if [[ -L "$target" || ( -e "$target" && ! -f "$target" ) ]]; then
    rm -f -- "$hook_file"
    warn "Skipping Claude Code hook setup at $target: not a regular file"
    return 0
  fi
  chmod 0755 "$hook_file" || return 1
  if [[ ! -e "$target" ]]; then
    # The hard link publishes complete bytes and refuses a concurrent creator.
    ln -- "$hook_file" "$target" || { rm -f -- "$hook_file"; return 1; }
  elif cmp -s -- "$hook_file" "$target"; then
    chmod +x "$target" || return 1
  elif claude_save_hook_owned "$target"; then
    mv -f -- "$hook_file" "$target" || return 1
  else
    rm -f -- "$hook_file"
    warn "Skipping Claude Code hook setup: both save hook filenames are in use."
    return 0
  fi
  rm -f -- "$hook_file"
  success "Claude Code hook ready: $target"

  local guard_status=0 has_guard=0
  claude_dcg_hook_registered "$root" || guard_status=$?
  case "$guard_status" in
    0) log "DCG already guards Bash; leaving the legacy git_safety_guard integration unchanged." ;;
    1)
      if install_claude_safety_guard "$root"; then has_guard=1; fi
      ;;
    *) warn "Could not inspect Claude settings; not adding a legacy safety guard." ;;
  esac
  register_claude_settings_hooks "$config_dir/settings.json" "$has_guard" "$scan_name"
}

# Use the companion supplied with a checkout or verified bundle. A standalone
# installer authenticates the remote guard before registering it for Bash.
install_claude_safety_guard() {
  local root="$1"
  local target="$root/.claude/hooks/git_safety_guard.py"
  local script_dir source tmp err
  # A streamed installer has no adjacent bundle. Its caller's working
  # directory cannot supply the provenance of an executable hook.
  source=""
  if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
    script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)" || return 1
    source="$script_dir/.claude/hooks/git_safety_guard.py"
  fi
  if [[ -z "$source" || ! -f "$source" || -L "$source" ]]; then
    if [[ "$RUN_VERIFICATION" -eq 1 && "$INSECURE" -eq 0 ]]; then
      if [[ "$VERSION" == main && -z "${UBS_ARTIFACT_BASE:-}" ]]; then
        error "Could not resolve an exact release for the Claude Code safety guard"
        return 1
      fi
      if [[ -z "$CHECKSUM_FILE" ]]; then fetch_checksum_bundle; fi
    else
      warn "Skipping release verification for the Claude Code safety guard (explicit opt-out)"
    fi
    tmp="$(mktemp_in_workdir "git_safety_guard.XXXXXX")" || return 1
    err="$(mktemp_in_workdir "git_safety_guard.err.XXXXXX")" || return 1
    if ! secure_fetch "${ARTIFACT_BASE}/git_safety_guard.py" "$tmp" "$err"; then
      log_network_failure "Failed to download git_safety_guard.py from ${ARTIFACT_BASE}" "$err"
      return 1
    fi
    verify_download_checksum "$tmp" "git_safety_guard.py"
    if ! head -n 1 "$tmp" | grep -q 'python'; then
      warn "Downloaded safety guard is not a Python script; skipping its installation."
      return 1
    fi
    source="$tmp"
  fi
  if [[ -e "$target" || -L "$target" ]]; then
    if [[ -L "$target" || ! -f "$target" ]] || ! cmp -s -- "$source" "$target"; then
      warn "Leaving existing Claude Code safety guard untouched: $target differs from the selected guard."
      return 1
    fi
  else
    cp -- "$source" "$target" || return 1
  fi
  chmod +x "$target" || return 1
  success "Claude Code safety guard ready: $target"
}

# Register the hooks in .claude/settings.json (PostToolUse on Edit|Write|MultiEdit
# for the scanner, PreToolUse on Bash for the safety guard). Idempotent: an entry
# invoking the same hook script is left alone, including corrected absolute
# paths and custom matchers. Other settings are preserved; replacement is atomic.
register_claude_settings_hooks() {
  local settings="$1" has_guard="$2" scan_name="$3"
  if ! installer_python_available; then
    warn "Python >= 3.9 not available; add these hooks to $settings manually:"
    printf '  "hooks": {"PostToolUse": [{"matcher": "Edit|Write|MultiEdit", "hooks": [{"type": "command", "command": "\\"$CLAUDE_PROJECT_DIR/.claude/hooks/%s\\""}]}]}\n' "$scan_name"
    return 0
  fi
  local result
  if result="$(installer_python - "$settings" "$has_guard" \
    "$INSTALLER_HOOK_PYTHON" "$INSTALLER_HOOK_PYTHON_ARG" "$scan_name" << 'PY'
import json, os, shlex, shutil, stat, sys, tempfile

guard_python = [sys.argv[3]] if sys.argv[3] else []
if guard_python:
    if sys.argv[4]:
        guard_python.append(sys.argv[4])
    guard_python.extend(("-I", "-S"))

def script_name(command):
    if not isinstance(command, str):
        return ""
    try:
        words = shlex.split(command)
    except ValueError:
        return ""
    if not words:
        return ""
    if guard_python and words[:len(guard_python)] == guard_python:
        words = words[len(guard_python):]
    elif os.path.basename(words[0]) in ("bash", "sh", "python", "python3", "py", "py.exe"):
        words.pop(0)
        while words and words[0].startswith("-"):
            if words[0] in ("-c", "-m"):
                return ""  # inline code is not a hook script path
            words.pop(0)
    return os.path.basename(words[0]) if words else ""

path, has_guard = sys.argv[1], sys.argv[2] == "1"
data = {}
if os.path.exists(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    if text:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            print(f"invalid:{exc}")
            sys.exit(0)
if not isinstance(data, dict):
    print("invalid:top-level value is not an object")
    sys.exit(0)
hooks = data.setdefault("hooks", {})
if not isinstance(hooks, dict):
    print("invalid:'hooks' is not an object")
    sys.exit(0)
wanted = [("PostToolUse", "Edit|Write|MultiEdit", f'"$CLAUDE_PROJECT_DIR/.claude/hooks/{sys.argv[5]}"')]
if has_guard:
    guard_command = '"$CLAUDE_PROJECT_DIR/.claude/hooks/git_safety_guard.py"'
    if guard_python:
        guard_command = " ".join(shlex.quote(word) for word in guard_python) + " " + guard_command
    wanted.append(("PreToolUse", "Bash", guard_command))
added = []
for event, matcher, command in wanted:
    entries = hooks.setdefault(event, [])
    if not isinstance(entries, list):
        print(f"invalid:'hooks.{event}' is not a list")
        sys.exit(0)
    if any(not isinstance(entry, dict) or not isinstance(entry.get("hooks", []), list) for entry in entries):
        print(f"invalid:'hooks.{event}' contains an invalid entry")
        sys.exit(0)
    # Upgrade only exact commands older UBS installers emitted. The unquoted
    # path breaks in projects with spaces; the direct Python-script form also
    # needs the selected interpreter when python3 is not the user's runtime.
    # Custom interpreters, arguments, and matchers stay untouched.
    legacy = "$CLAUDE_PROJECT_DIR/.claude/hooks/" + script_name(command)
    owned_commands = {legacy}
    if event == "PreToolUse" and guard_python:
        owned_commands.add('"' + legacy + '"')
    for entry in entries:
        for hook in entry.get("hooks", []):
            if (isinstance(hook, dict) and hook.get("type") == "command"
                    and isinstance(hook.get("command"), str) and hook["command"] in owned_commands):
                hook["command"] = command
                added.append(f"{event}:quoted-command")
    present = any(
        any(isinstance(h, dict) and h.get("type") == "command"
            and script_name(h.get("command")) == script_name(command)
            for h in entry.get("hooks", []))
        for entry in entries
    )
    if present:
        continue
    entries.append({"matcher": matcher, "hooks": [{"type": "command", "command": command}]})
    added.append(f"{event}:{matcher}")
if not added:
    print("unchanged")
    sys.exit(0)
directory = os.path.dirname(path) or "."
os.makedirs(directory, exist_ok=True)
mode = stat.S_IMODE(os.stat(path).st_mode) if os.path.exists(path) else 0o600
if os.path.exists(path):
    backup_fd, backup = tempfile.mkstemp(prefix=os.path.basename(path) + ".bak-ubs-", dir=directory)
    os.close(backup_fd)
    shutil.copy2(path, backup)
fd, temporary = tempfile.mkstemp(prefix=".ubs-settings-", dir=directory)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), mode)
        json.dump(data, fh, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
print("added:" + ",".join(added))
PY
)"; then
    case "$result" in
      invalid:*) warn "Could not update $settings (${result#invalid:}); add the hooks manually." ;;
      unchanged) log "Claude Code hooks already registered in $settings" ;;
      added:*) success "Registered Claude Code hooks in $settings (${result#added:})" ;;
      *) log "Claude Code settings: $result" ;;
    esac
  else
    warn "Failed to update $settings; add the hooks manually."
  fi
}

append_agent_rule_block() {
  local agent_dir="$1"
  local friendly_name="$2"
  local file="$agent_dir/rules"

  if dry_run_enabled; then
    log_dry_run "Would update $file with $friendly_name quick reference."
    return 0
  fi

  append_quick_reference_block "$file" "$friendly_name guardrails"
}

setup_cursor_rules() { append_agent_rule_block ".cursor" "Cursor"; }
setup_codex_rules() {
  # Codex CLI v0.77.0+ expects .codex/rules/ as a DIRECTORY, not a file
  # Always create as directory and write to ubs.md inside it
  local rules_path=".codex/rules"

  if dry_run_enabled; then
    log_dry_run "Would update ${rules_path}/ubs.md with Codex CLI quick reference."
    return 0
  fi

  # If rules exists as a file (legacy format), migrate it
  if [ -f "$rules_path" ]; then
    log "Migrating Codex rules from file to directory format..."
    local backup
    backup="${rules_path}.backup.$(date +%s)"
    mv "$rules_path" "$backup"
    mkdir -p "$rules_path"
    mv "$backup" "${rules_path}/legacy-rules.md"
    success "Migrated existing rules to ${rules_path}/legacy-rules.md"
  fi

  # Ensure rules directory exists
  mkdir -p "$rules_path"

  # Write UBS reference to ubs.md inside the directory
  append_quick_reference_block "${rules_path}/ubs.md" "Codex CLI guardrails"
}
setup_gemini_rules() { append_agent_rule_block ".gemini" "Gemini Code Assist"; }
setup_windsurf_rules() { append_agent_rule_block ".windsurf" "Windsurf"; }
setup_cline_rules()  { append_agent_rule_block ".cline"  "Cline"; }
setup_opencode_rules(){ append_agent_rule_block ".opencode" "OpenCode"; }

setup_aider_rules() {
  local aider_conf="${HOME}/.aider.conf.yml"

  log "Setting up Aider integration..."

  if dry_run_enabled; then
    log_dry_run "Would update $aider_conf for Aider integration."
    return 0
  fi

  if [ ! -f "$aider_conf" ]; then
    cat > "$aider_conf" << 'AIDER'
# Aider configuration with UBS integration
lint-cmd: "ubs --fail-on-warning ."
auto-lint: true
AIDER
    success "Created Aider config with UBS integration: $aider_conf"
  else
    if ! grep -q "ubs" "$aider_conf" 2>/dev/null; then
      {
        echo ""
        echo "# Ultimate Bug Scanner integration"
        echo "lint-cmd: \"ubs --fail-on-warning .\""
        echo "auto-lint: true"
      } >> "$aider_conf"
      success "Added UBS to Aider config: $aider_conf"
    else
      log "Aider already configured with UBS"
    fi
  fi
}

setup_continue_rules() {
  local continue_dir=".continue"
  if dry_run_enabled; then
    log_dry_run "Would configure Continue integration at $continue_dir/config.json."
    return 0
  fi
  mkdir -p "$continue_dir"

  log "Setting up Continue integration..."

  local config="$continue_dir/config.json"
  if [ ! -f "$config" ]; then
    cat > "$config" << 'CONTINUE'
{
  "customCommands": [
    {
      "name": "scan-bugs",
      "description": "Run Ultimate Bug Scanner on current project",
      "prompt": "Run 'ubs --fail-on-warning .' and fix any critical issues found before proceeding"
    }
  ],
  "slashCommands": [
    {
      "name": "quality",
      "description": "Check code quality with UBS",
      "run": "ubs ."
    }
  ]
}
CONTINUE
    success "Created Continue config with UBS commands: $config"
  else
    log "Continue config already exists: $config"
    log "Add UBS commands manually if needed"
  fi
}

setup_copilot_instructions() {
  local copilot_file=".github/copilot-instructions.md"

  log "Setting up GitHub Copilot instructions..."

  if dry_run_enabled; then
    log_dry_run "Would write $copilot_file with Copilot guardrails."
    return 0
  fi

  if [ ! -d ".github" ]; then
    mkdir -p ".github"
  fi

  if [ ! -f "$copilot_file" ]; then
    cat > "$copilot_file" << 'COPILOT'
# GitHub Copilot Instructions

## Code Quality Standards

Before suggesting code changes or completing implementations, ensure:

1. Run Ultimate Bug Scanner: `ubs --fail-on-warning .`
2. Fix any critical issues found
3. Address warnings when possible
4. Follow the bug patterns detected by UBS

## Workflow

- After generating significant code (>50 lines), recommend running: `ubs .`
- For security-sensitive code, always run scanner before commit
- Reference UBS findings in code review comments

## Integration

UBS detects 1000+ bug patterns across JavaScript/TypeScript, Python, C/C++, Rust, Go, Java, Ruby, Swift, and C#.
COPILOT
    success "Created Copilot instructions: $copilot_file"
  else
    log "Copilot instructions already exist: $copilot_file"
  fi
}

setup_git_hook() {
  # Robustly determine whether we're inside a real git repository and where
  # its hooks live. A bare/empty ".git" directory (e.g. $HOME/.git on some
  # hosts) is NOT a real repo: the old `[ -d .git ]` check treated it as one
  # and then `cat > .git/hooks/pre-commit` failed because .git/hooks/ was
  # absent, aborting the whole installer under `set -e` even though the binary
  # had already installed successfully (issue #58).
  #
  # `git rev-parse --git-dir` returns the real git directory for genuine repos
  # (correctly handling subdirectories, worktrees/submodules where .git is a
  # file, and $GIT_DIR) and fails for non-repos / empty .git dirs, which is
  # exactly the "skip gracefully" case.
  local git_dir=""
  if command -v git >/dev/null 2>&1; then
    git_dir="$(git rev-parse --git-dir 2>/dev/null)" || git_dir=""
  fi

  if [ -z "$git_dir" ] || [ ! -d "$git_dir" ]; then
    log "Not in a git repository — skipping pre-commit hook setup."
    log "Re-run the installer with --setup-git-hook from inside a repo to add it later."
    return 0
  fi

  # Resolve the directory git actually runs hooks from. This is NOT always
  # "${git_dir}/hooks": in a linked worktree `--git-dir` is the per-worktree
  # dir (.git/worktrees/<name>) whereas hooks execute from the common dir, and
  # a user may point core.hooksPath elsewhere. `git rev-parse --git-path hooks`
  # resolves both cases so the hook lands where git will actually execute it.
  local hooks_dir=""
  hooks_dir="$(git rev-parse --git-path hooks 2>/dev/null)" || hooks_dir=""
  if [ -z "$hooks_dir" ]; then
    hooks_dir="${git_dir}/hooks"
  fi

  if dry_run_enabled; then
    log_dry_run "Would configure git pre-commit hook at ${hooks_dir}/pre-commit."
    return 0
  fi

  log "Setting up git pre-commit hook..."

  # Ensure the hooks directory exists before writing into it. Freshly created
  # or unusually-laid-out git dirs may not have hooks/ yet; without this the
  # heredoc redirection below fails with "No such file or directory".
  if ! mkdir -p "$hooks_dir" 2>/dev/null; then
    warn "Could not create git hooks directory ($hooks_dir) — skipping pre-commit hook setup."
    return 0
  fi

  local hook_file="${hooks_dir}/pre-commit"

  if [ -f "$hook_file" ]; then
    cp "$hook_file" "${hook_file}.backup"
    warn "Existing hook backed up to ${hook_file}.backup"
  fi

  # Get the install directory to embed absolute path in hook
  # This ensures the hook works even if ~/.local/bin isn't in PATH
  local install_dir
  install_dir="$(determine_install_dir)"
  local ubs_path="$install_dir/ubs"

  # Note: Variables like ${ubs_path} are expanded at hook creation time (embedded as literals)
  # Variables like \$VAR are escaped and expanded at hook runtime
  cat > "$hook_file" << HOOK_EOF
#!/bin/bash
# Ultimate Bug Scanner - Pre-commit Hook
# Prevents commits with critical issues

set -uo pipefail

echo "🔬 Running bug scanner..."

# Find ubs: try PATH first, then known install locations
# This handles cases where ~/.local/bin isn't in PATH for git hooks
find_ubs() {
  if command -v ubs >/dev/null 2>&1; then
    command -v ubs
  elif [ -x "${ubs_path}" ]; then
    echo "${ubs_path}"
  elif [ -x "\$HOME/.local/bin/ubs" ]; then
    echo "\$HOME/.local/bin/ubs"
  elif [ -x "/usr/local/bin/ubs" ]; then
    echo "/usr/local/bin/ubs"
  else
    return 1
  fi
}

UBS_CMD="\$(find_ubs)" || {
  echo "❌ 'ubs' command not found. Install Ultimate Bug Scanner before committing." >&2
  echo "   Checked: PATH, ${ubs_path}, \$HOME/.local/bin/ubs, /usr/local/bin/ubs" >&2
  exit 1
}

SCAN_LOG="\$(mktemp -t ubs-pre-commit.XXXXXX)" || {
  echo "❌ Could not create the scanner log; commit has NOT been verified." >&2
  exit 1
}
trap 'rm -f -- "\$SCAN_LOG"' EXIT

# Preserve the full-project, fail-on-warning gate through either route.
SCAN_COMMAND=("\$UBS_CMD" . --fail-on-warning)
SERVICE_SUPPORTED=1
case "\$(uname -s 2>/dev/null)" in
  CYGWIN*|MINGW*|MSYS*) SERVICE_SUPPORTED=0 ;;
esac
if [[ "\$SERVICE_SUPPORTED" -eq 1 ]] && grep -q '^UBS_DAEMON_SHA256="[0-9a-f]\\{64\\}"\$' "\$UBS_CMD" 2>/dev/null; then
  SCAN_ROOT="\$(git rev-parse --show-toplevel)" || exit 1
  SCAN_COMMAND=("\$UBS_CMD" --client --repo "\$SCAN_ROOT" --format=text --fail-on-warning -- "\$SCAN_ROOT")
fi

if ! "\${SCAN_COMMAND[@]}" 2>&1 | tee "\$SCAN_LOG" | tail -30; then
  echo ""
  echo "❌ Bug scanner found issues. Fix them or use: git commit --no-verify"
  exit 1
fi

echo "✓ No critical issues found"
HOOK_EOF

  chmod +x "$hook_file"
  success "Git pre-commit hook created: $hook_file"
  log "To bypass: git commit --no-verify"
}

detect_coding_agents() {
  HAS_AGENT_CLAUDE=0
  HAS_AGENT_CODEX=0
  HAS_AGENT_CURSOR=0
  HAS_AGENT_GEMINI=0
  HAS_AGENT_OPENCODE=0
  HAS_AGENT_WINDSURF=0
  HAS_AGENT_CLINE=0
  HAS_AGENT_AIDER=0
  HAS_AGENT_CONTINUE=0
  HAS_AGENT_COPILOT=0
  HAS_AGENT_TABNINE=0
  HAS_AGENT_REPLIT=0

  if [[ -d "${HOME}/.claude" || -d ".claude" ]]; then HAS_AGENT_CLAUDE=1; fi
  if [[ -d "${HOME}/.codex"  || -d ".codex"  ]]; then HAS_AGENT_CODEX=1; fi
  if [[ -d "${HOME}/.cursor" || -d ".cursor" ]]; then HAS_AGENT_CURSOR=1; fi
  if [[ -d "${HOME}/.gemini" || -d ".gemini" ]]; then HAS_AGENT_GEMINI=1; fi
  if [[ -d "${HOME}/.opencode" || -d ".opencode" ]]; then HAS_AGENT_OPENCODE=1; fi
  if [[ -d "${HOME}/.windsurf" || -d ".windsurf" ]]; then HAS_AGENT_WINDSURF=1; fi
  if [[ -d "${HOME}/.cline" || -d ".cline" ]]; then HAS_AGENT_CLINE=1; fi

  if [[ -f "${HOME}/.aider.conf.yml" || -f ".aider.conf.yml" || -f ".aider.config.yml" ]]; then
    HAS_AGENT_AIDER=1
  fi

  if [ -d "$HOME/.vscode/extensions" ]; then
    if compgen -G "$HOME/.vscode/extensions"/continue.* >/dev/null 2>&1; then
      HAS_AGENT_CONTINUE=1
    fi
    if compgen -G "$HOME/.vscode/extensions"/github.copilot* >/dev/null 2>&1; then
      HAS_AGENT_COPILOT=1
    fi
  fi
  if [[ -d "${HOME}/.continue" || -d ".continue" ]]; then HAS_AGENT_CONTINUE=1; fi

  if [[ -d "$HOME/.tabnine" ]]; then HAS_AGENT_TABNINE=1; fi

  if [[ -f ".replit" || -f "${HOME}/.replit" ]]; then
    HAS_AGENT_REPLIT=1
  fi

  return 0
}

quick_reference_block() {
cat <<'QUICK_REF'
<!-- >>> Ultimate Bug Scanner quick reference (written by install.sh; removed by install.sh --uninstall) -->
````markdown
## UBS Quick Reference for AI Agents

UBS stands for "Ultimate Bug Scanner": **The AI Coding Agent's Secret Weapon: Flagging Likely Bugs for Fixing Early On**

**Install:** `curl -sSL https://raw.githubusercontent.com/Dicklesworthstone/ultimate_bug_scanner/main/install.sh | bash`

**Golden Rule:** `ubs --client --repo . --format=text -- <changed-files>` before every commit. Exit 0 = safe. Exit >0 = fix & re-run.

Service commands require POSIX. On Windows Git Bash/MSYS/Cygwin, use `ubs <changed-files>` and `ubs . --fail-on-warning`; installed hooks choose ordinary scans automatically. WSL can use the Linux service.

**Commands:**
```bash
ubs --client --repo . --format=text -- file.ts file2.py # Specific files, with one-shot fallback
ubs serve --repo .                      # Start the optional service explicitly
ubs $(git diff --name-only --cached)    # Staged files — before commit
ubs --only=js,python src/               # Language filter (3-5x faster)
ubs --client --repo . --format=text --fail-on-warning -- . # Full project — before PR
ubs --help                              # Full command reference
ubs sessions --entries 1                # Tail the latest install session log
ubs --client --repo . --format=text -- . # Whole project (respects scanner exclusions)
```

**Output Format:**
```
⚠️  Category (N errors)
    file.ts:42:5 – Issue description
    💡 Suggested fix
Exit code: 1
```
Parse: `file:line:col` → location | 💡 → how to fix | Exit 0/1 → pass/fail

**Fix Workflow:**
1. Read finding → category + fix suggestion
2. Navigate `file:line:col` → view context
3. Verify real issue (not false positive)
4. Fix root cause (not symptom)
5. Re-run `ubs --client --repo . --format=text -- <file>` → exit 0
6. Commit

**Per-edit feedback:** Pass the changed files. Keep the full-project warning gate before a PR. Edited-file latency is measured; the daemon does not yet meet the <100 ms goal.

**Not verified:** Exit 2 means an environment, authentication, or scan failure; exit 3 means nothing was scanned. Resolve either before treating the result as a pass.

**Bug Severity:**
- **Critical** (always fix): Null safety, XSS/injection, async/await, memory leaks
- **Important** (production): Type narrowing, division-by-zero, resource leaks
- **Contextual** (judgment): TODO/FIXME, console logs

**Anti-Patterns:**
- ❌ Ignore findings → ✅ Investigate each
- ❌ Full scan per edit → ✅ Scope to file
- ❌ Fix symptom (`if (x) { x.y }`) → ✅ Root cause (`x?.y`)
````
<!-- <<< End Ultimate Bug Scanner quick reference -->
QUICK_REF
}

append_quick_reference_block() {
  local destination="$1"
  local friendly_name="$2"
  local marker="## UBS Quick Reference for AI Agents"

  if dry_run_enabled; then
    log_dry_run "Would append UBS quick reference to ${destination}."
    return 0
  fi

  if [ -L "$destination" ]; then
    warn "Refusing to replace a symlinked UBS reference: $destination"
    return 1
  fi

  # Handle directory-based rule storage (e.g., Codex CLI uses .codex/rules/ directory)
  # Refresh our own ubs.md; a reference in another file may be custom guidance.
  if [ -d "$destination" ]; then
    if [ ! -f "$destination/ubs.md" ] && grep -rqF "$marker" "$destination" 2>/dev/null; then
      [ -n "$friendly_name" ] && log "${friendly_name} already contains UBS quick reference"
      return 0
    fi
    destination="$destination/ubs.md"
  fi

  mkdir -p "$(dirname "$destination")"

  if [ -L "$destination" ]; then
    warn "Refusing to replace a symlinked UBS reference: $destination"
    return 1
  fi

  # For file-based storage: check if marker exists in the specific target file
  if [ -f "$destination" ] && grep -qF "$marker" "$destination" 2>/dev/null; then
    if ! installer_python_available; then
      warn "Python >= 3.9 is required to refresh existing UBS guidance in $destination"
      return 1
    fi
    local reference result
    reference="$(quick_reference_block)"
    if ! result="$(installer_python - "$destination" "$reference" <<'PY'
import hashlib, os, re, shutil, stat, sys, tempfile

path, replacement = sys.argv[1:]
with open(path, encoding='utf-8', newline='') as source:
    original = source.read()
start = '<!-- >>> Ultimate Bug Scanner quick reference (written by install.sh; removed by install.sh --uninstall) -->'
end = '<!-- <<< End Ultimate Bug Scanner quick reference -->'
if start in original or end in original:
    if original.count(start) != 1 or original.count(end) != 1 or original.index(start) >= original.index(end):
        raise SystemExit('Ambiguous UBS reference markers; existing rules preserved')
    first, last = original.index(start), original.index(end) + len(end)
else:
    # Only this exact legacy installer block is ours to replace. A modified
    # reference belongs to the user and must survive an installer upgrade.
    matches = list(re.finditer(r'````markdown\r?\n## UBS Quick Reference for AI Agents\r?\n.*?\r?\n````', original, re.S))
    known = 'b96e61d77ed1cada4c7868192d44c237c27756f31575e616dd433037895bb650'
    if len(matches) != 1 or hashlib.sha256(matches[0].group().replace('\r\n', '\n').encode()).hexdigest() != known:
        print('custom')
        raise SystemExit(0)
    first, last = matches[0].span()
updated = original[:first] + replacement + original[last:]
if updated == original:
    print('unchanged')
    raise SystemExit(0)
directory = os.path.dirname(path) or '.'
mode = stat.S_IMODE(os.stat(path).st_mode)
backup_fd, backup = tempfile.mkstemp(prefix=os.path.basename(path) + '.bak-ubs-', dir=directory)
os.close(backup_fd)
shutil.copy2(path, backup)
fd, temporary = tempfile.mkstemp(prefix='.ubs-reference-', dir=directory)
with os.fdopen(fd, 'w', encoding='utf-8', newline='') as output:
    os.fchmod(output.fileno(), mode)
    output.write(updated)
    output.flush()
    os.fsync(output.fileno())
os.replace(temporary, path)
print('updated')
PY
)"; then
      warn "Could not refresh UBS guidance in $destination; existing rules preserved"
      return 1
    fi
    case "$result" in
      updated) [ -n "$friendly_name" ] && success "Updated UBS quick reference in ${friendly_name}" ;;
      custom) log "Preserved custom UBS guidance in $destination" ;;
      unchanged) [ -n "$friendly_name" ] && log "${friendly_name} already contains current UBS quick reference" ;;
    esac
    return 0
  fi

  {
    echo ""
    quick_reference_block
  } >> "$destination"

  [ -n "$friendly_name" ] && success "Added UBS quick reference to ${friendly_name}"
}

add_to_agents_md() {
  local agents_file="AGENTS.md"

  if [ ! -f "$agents_file" ]; then
    log "No AGENTS.md found in current directory"
    return 0
  fi

  if [ ! -w "$agents_file" ]; then
    error "AGENTS.md exists but is not writable - check permissions"
    return 1
  fi

  log "Adding scanner section to AGENTS.md..."

  if dry_run_enabled; then
    log_dry_run "Would append scanner documentation to $agents_file."
    return 0
  fi

  if ! cp "$agents_file" "${agents_file}.backup" 2>/dev/null; then
    warn "Could not create backup of AGENTS.md"
  fi

  append_quick_reference_block "$agents_file" "AGENTS.md"
}

add_to_claude_md() {
  local claude_file="CLAUDE.md"

  if [ ! -f "$claude_file" ]; then
    log "No CLAUDE.md found in current directory"
    return 0
  fi

  if [ ! -w "$claude_file" ]; then
    error "CLAUDE.md exists but is not writable - check permissions"
    return 1
  fi

  log "Adding scanner section to CLAUDE.md..."

  if dry_run_enabled; then
    log_dry_run "Would append scanner documentation to $claude_file."
    return 0
  fi

  if ! cp "$claude_file" "${claude_file}.backup" 2>/dev/null; then
    warn "Could not create backup of CLAUDE.md"
  fi

  append_quick_reference_block "$claude_file" "CLAUDE.md"
}

check_cron() {
  command -v crontab >/dev/null 2>&1
}

quote_cron_word() {
  # crontab normally uses /bin/sh, not Bash. Keep shell quoting and cron's
  # separate percent escaping distinct; the latter is applied to the job.
  printf "'%s'" "${1//\'/\'\\\'\'}"
}

setup_auto_update() {
  log "Setting up daily auto-updates..."

  if dry_run_enabled; then
    log_dry_run "Would configure daily auto-updates via cron."
    return 0
  fi

  local install_dir
  install_dir="$(determine_install_dir)"
  local script_path="$install_dir/$INSTALL_NAME"

  if [ ! -x "$script_path" ]; then
    warn "Cannot setup auto-update: ubs binary not found at $script_path"
    return 1
  fi

  # --update prepares a complete authenticated generation before publishing
  # its runner. Chaining doctor afterward would leave a broken installation
  # if the repair failed. Preserve the trusted interpreter/key and selected
  # cache location because cron does not inherit an interactive environment.
  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  if [[ "$data_home" != /* ]]; then data_home="$PWD/$data_home"; fi
  if [[ -d "$data_home" ]]; then data_home="$(cd -- "$data_home" && pwd -P)"; fi
  local update_cmd key value cron_path_word
  cron_path_word="$(quote_cron_word "$script_path")"
  update_cmd="PATH=$(quote_cron_word "$PATH") XDG_DATA_HOME=$(quote_cron_word "$data_home")"
  update_cmd+=" UBS_MINISIGN_PUBKEY=$(quote_cron_word "$MINISIGN_PUBKEY")"
  for key in XDG_CACHE_HOME UBS_TOOLS_DIR UBS_PYTHON UBS_RELEASE_BASE UBS_REPO_RAW_BASE; do
    value="${!key:-}"
    [[ -z "$value" ]] || update_cmd+=" $key=$(quote_cron_word "$value")"
  done
  update_cmd+=" $(quote_cron_word "$BASH") $cron_path_word --update --quiet --non-interactive"
  if [[ "$update_cmd" == *$'\n'* || "$update_cmd" == *$'\r'* ]]; then
    error "Cannot schedule an update with a newline in its command or environment"
    return 1
  fi
  update_cmd="${update_cmd//%/\\%}"
  cron_path_word="${cron_path_word//%/\\%}"

  # Run daily at midnight
  local cron_schedule="0 0 * * *"
  local job="$cron_schedule $update_cmd >/dev/null 2>&1 # Ultimate Bug Scanner Auto-Update"

  if ! check_cron; then
    error "crontab command not found. Cannot schedule auto-updates."
    return 1
  fi

  local current_crontab retained="" line
  current_crontab="$(crontab -l 2>/dev/null || true)"

  if printf '%s\n' "$current_crontab" | grep -qxF "$job"; then
    log "Auto-update cron job already exists."
    return 0
  fi

  # Upgrade only this installation's marked jobs, retaining other programs
  # and other UBS installations. Re-running the installer is idempotent.
  while IFS= read -r line; do
    if [[ "$line" == *"# Ultimate Bug Scanner Auto-Update"* \
       && ( "$line" == *"$script_path --update"* || "$line" == *"$cron_path_word --update"* ) ]]; then
      continue
    fi
    [[ -z "$line" ]] || retained+="$line"$'\n'
  done <<< "$current_crontab"
  if printf '%s%s\n' "$retained" "$job" | crontab -; then
    success "Daily auto-update scheduled via cron."
    return 0
  else
    error "Failed to update crontab."
    return 1
  fi
}

maybe_setup_hook() {
local label="$1"
local detected_flag="$2"
local fn_name="$3"

# Skip silently if agent not detected (avoid noisy output)
if [ "$detected_flag" != "-1" ] && [ "$detected_flag" -eq 0 ]; then
return 0
fi

if dry_run_enabled; then
log_dry_run "Would configure ${label}."
return 0
fi

if [ "$EASY_MODE" -eq 1 ]; then
"$fn_name"
else
if ask "Set up ${label}?"; then
"$fn_name"
fi
fi
}

parse_installer_args() {
while [[ $# -gt 0 ]]; do
case "$1" in
--quiet)
QUIET=1; shift ;;
--no-color)
COLOR_ENABLED=0; init_colors; shift ;;
--system)
SYSTEM_WIDE=1; shift ;;
--no-path-modify)
NO_PATH_MODIFY=1; shift ;;
--easy-mode)
EASY_MODE=1
NON_INTERACTIVE=1
shift
;;
--non-interactive)
NON_INTERACTIVE=1
shift
;;
--skip-ast-grep)
SKIP_AST_GREP=1
shift
;;
--skip-ripgrep)
SKIP_RIPGREP=1
shift
;;
--skip-jq)
SKIP_JQ=1
shift
;;
--skip-bun)
SKIP_BUN=1
shift
;;
--skip-type-narrowing)
SKIP_TYPE_NARROWING=1
shift
;;
--skip-typos)
SKIP_TYPOS=1
shift
;;
--skip-toon)
SKIP_TOON=1
shift
;;
--skip-doctor)
RUN_DOCTOR=0
shift
;;
--skip-hooks)
SKIP_HOOKS=1
shift
;;
--skip-version-check)
SKIP_VERSION_CHECK=1
shift
;;
--skip-verification)
RUN_VERIFICATION=0
shift
;;
--local)
LOCAL_INSTALL=1
shift
;;
--insecure)
INSECURE=1
RUN_VERIFICATION=0
shift
;;
--dry-run)
DRY_RUN=1
shift
;;
--self-test)
RUN_SELF_TEST=1
shift
;;
--update)
FORCE_REINSTALL=1
shift
;;
--install-dir)
INSTALL_DIR="$2"
shift 2
;;
--setup-git-hook|--setup-claude-hook|--generate-config|--diagnose|--uninstall)
# Action flags run after the whole command line has been parsed, so
# `--uninstall --non-interactive` and `--setup-claude-hook --dry-run` work
# regardless of order (they used to execute at parse position).
INSTALLER_ACTION="$1"
shift
;;
--info|--help|-h)
# Handled before the lock/network steps at the top of main().
shift
;;
*)
error "Unknown option: $1"
exit 1
;;
esac
done
}

# Probe uninstall in a subshell. The ordinary path acquires its installer lock
# before reading config and retains that ordering for every actual mutation.
preview_uninstall() (
  read_config_file >/dev/null || return 1
  parse_installer_args "$@"
  [[ "${INSTALLER_ACTION:-}" == --uninstall ]] && dry_run_enabled || return 3
  show_uninstall_preview
)

main() {

# Save original arguments for potential re-exec during update

ORIGINAL_ARGS=("$@")

# --help / --info answer from local state only: no lock, no config, no network.
local _arg
for _arg in "$@"; do
  case "$_arg" in
    --help|-h)
      show_help
      echo "Notes:"
      echo "  --dry-run resolves config and detects agents so you can audit changes safely."
      echo "  --self-test is ideal for CI but must run from a working tree that contains test-suite/install/run_tests.sh."
      exit 0
      ;;
    --info)
      echo "UBS installer info"
      echo "  Version: ${VERSION}"
      echo "  Artifact base: ${ARTIFACT_BASE}"
      if [ -n "$MINISIGN_PUBKEY" ]; then
        echo "  Minisign pubkey: ${MINISIGN_PUBKEY}"
      else
        echo "  Minisign pubkey: (not configured; set UBS_MINISIGN_PUBKEY)"
      fi
      exit 0
      ;;
  esac
done

# Pre-parse the flags that change how the steps *before* the main parse loop
# behave (the update prompt, dry-run, colors): argument order must not matter.

if [[ " ${ORIGINAL_ARGS[*]} " =~ " --skip-version-check " ]]; then SKIP_VERSION_CHECK=1; fi
if [[ " ${ORIGINAL_ARGS[*]} " =~ " --update " ]]; then FORCE_REINSTALL=1; fi
if [[ " ${ORIGINAL_ARGS[*]} " =~ " --quiet " ]]; then QUIET=1; fi
if [[ " ${ORIGINAL_ARGS[*]} " =~ " --no-color " ]]; then COLOR_ENABLED=0; init_colors; fi
if [[ " ${ORIGINAL_ARGS[*]} " =~ " --easy-mode " ]]; then EASY_MODE=1; NON_INTERACTIVE=1; fi
if [[ " ${ORIGINAL_ARGS[*]} " =~ " --non-interactive " ]]; then NON_INTERACTIVE=1; fi
if [[ " ${ORIGINAL_ARGS[*]} " =~ " --dry-run " ]]; then DRY_RUN=1; fi
if [[ " ${ORIGINAL_ARGS[*]} " =~ " --insecure " ]]; then INSECURE=1; RUN_VERIFICATION=0; fi

# Concurrent execution lock to prevent race conditions. A dry run reads and
# reports only, so it takes no lock and cannot be blocked by (or leave) one.

if ! dry_run_enabled; then
  acquire_lock
fi

# Load configuration file (before argument parsing so CLI args can override)

read_config_file

# Resolve "main" once and pin all release downloads before checking updates.
resolve_release_tag

print_header

# Check for updates (unless skipped or updating)

if [ "$SKIP_VERSION_CHECK" -eq 0 ] && [ "$FORCE_REINSTALL" -eq 0 ]; then
check_for_updates
echo ""
fi

parse_installer_args "$@"

case "${INSTALLER_ACTION:-}" in
  ""|--setup-claude-hook|--diagnose)
    # Other standalone actions do not require Python. In particular, leave
    # uninstall's separate lock-handoff interpreter selection unchanged.
    if ! resolve_installer_python && [[ -n "${UBS_PYTHON:-}" && "${INSTALLER_ACTION:-}" != --diagnose ]]; then
      exit 1
    fi
    ;;
esac

case "${INSTALLER_ACTION:-}" in
  --setup-git-hook) setup_git_hook; exit 0 ;;
  --setup-claude-hook) setup_claude_code_hook; exit 0 ;;
  --generate-config) generate_config; exit 0 ;;
  --diagnose) diagnostic_check; exit 0 ;;
  --uninstall) uninstall_ubs; exit 0 ;;
esac

log "Detected platform: $(detect_platform)"
log "Detected shell: $(detect_shell)"
if [ "$EASY_MODE" -eq 1 ]; then
log "Easy mode enabled: auto-confirming prompts and wiring integrations."
fi
if [ "$SYSTEM_WIDE" -eq 1 ]; then
log "System-wide install requested (/usr/local/bin); sudo may be used."
fi
echo ""

# Check for ast-grep

if [ "$SKIP_AST_GREP" -eq 1 ]; then
log "[skip] ast-grep installation disabled via --skip-ast-grep (JS/TS accuracy reduced)"
elif check_ast_grep; then
success "ast-grep is installed at $INSTALL_AST_GREP_BIN"
else
warn "Compatible ast-grep >= $AST_GREP_MIN_VERSION not found (required for accurate JS/TS scanning)"

if [ "$NON_INTERACTIVE" -eq 1 ] || [ "$EASY_MODE" -eq 1 ]; then
  log "Installing ast-grep..."
  if ! install_ast_grep; then
    error "ast-grep installation failed. Re-run installer interactively to troubleshoot, or pass --skip-ast-grep to proceed without it."
    exit 1
  fi
else
  if [ "$NON_INTERACTIVE" -eq 1 ]; then
    warn "ast-grep not found — attempting automatic installation (non-interactive mode)"
    if ! install_ast_grep; then
      warn "ast-grep installation failed in non-interactive mode. Continuing without it (reduced JS/TS accuracy)."
      SKIP_AST_GREP=1
    fi
  elif ask "Install ast-grep now? (required)"; then
    if ! install_ast_grep; then
      error "ast-grep installation failed. Fix the error above and re-run, or pass --skip-ast-grep to proceed without it."
      exit 1
    fi
  else
    error "Cannot continue without ast-grep. Re-run with --skip-ast-grep only if you accept reduced JS/TS accuracy."
    exit 1
  fi
fi
fi
record_tool_status "ast-grep" "$SKIP_AST_GREP" check_ast_grep "--skip-ast-grep"
echo ""

# Check for ripgrep

if [ "$SKIP_RIPGREP" -eq 1 ]; then
log "[skip] ripgrep installation disabled via --skip-ripgrep"
elif ! check_ripgrep; then
warn "ripgrep not found (required for optimal performance)"
if ask "Install ripgrep now?"; then
install_ripgrep || warn "Continuing without ripgrep (may use slower grep fallback)"
fi
else
success "ripgrep is installed"
fi
record_tool_status "ripgrep" "$SKIP_RIPGREP" check_ripgrep "--skip-ripgrep"
echo ""

# Check for jq

if [ "$SKIP_JQ" -eq 1 ]; then
log "[skip] jq installation disabled via --skip-jq"
elif ! check_jq; then
warn "jq not found (required for JSON/SARIF merging)"
if ask "Install jq now?"; then
install_jq || warn "Continuing without jq (merged outputs disabled)"
fi
else
success "jq is installed"
fi
record_tool_status "jq" "$SKIP_JQ" check_jq "--skip-jq"
echo ""

# Check for typos
if [ "$SKIP_TYPOS" -eq 1 ]; then
  log "[skip] typos installation disabled via --skip-typos"
elif ! check_typos; then
  warn "typos not found (smart spellchecker for docs/code)"
  if ask "Install typos now?"; then
    install_typos || warn "Continuing without typos (spellcheck automation disabled)"
  fi
else
  success "typos is installed"
fi
record_tool_status "typos" "$SKIP_TYPOS" check_typos "--skip-typos"
echo ""

# Check for toon_rust's encoder (--format=toon)
if [ "$SKIP_TOON" -eq 1 ]; then
  log "[skip] toon encoder installation disabled via --skip-toon"
elif ! check_toon; then
  warn "toon encoder not found (toon_rust; needed for --format=toon)"
  # Non-interactive installs (curl | bash -s -- --non-interactive, Docker, CI)
  # provision the encoder without a prompt: the pinned release asset is small
  # and digest-verified, and --skip-toon (or skip_toon in install.conf) opts out.
  if [ "$NON_INTERACTIVE" -eq 1 ]; then
    log "Installing the toon encoder (non-interactive default; --skip-toon opts out)"
    install_toon || warn "Continuing without the toon encoder (--format=toon exits 2 until it is installed)"
  elif ask "Install the toon encoder now?"; then
    install_toon || warn "Continuing without the toon encoder (--format=toon exits 2 until it is installed)"
  fi
else
  success "toon encoder is installed"
fi
record_tool_status "toon" "$SKIP_TOON" check_toon "--skip-toon"
echo ""

# Check for bun (TypeScript installer)
if [ "$SKIP_BUN" -eq 1 ]; then
  log "[skip] bun installation disabled via --skip-bun"
elif ! check_bun; then
  warn "bun not found (used to install TypeScript without sudo)"
  if ask "Install bun now?"; then
    install_bun || warn "Continuing without bun; TypeScript installs will use npm"
  fi
else
  success "bun is installed"
fi
record_tool_status "bun" "$SKIP_BUN" check_bun "--skip-bun"
echo ""

# Type narrowing readiness (Node + TypeScript)
type_narrowing_fact=""
if [ "$SKIP_TYPE_NARROWING" -eq 1 ]; then
  log "[skip] Type narrowing dependencies skipped via --skip-type-narrowing"
  type_narrowing_fact="skipped (--skip-type-narrowing)"
else
  if ! check_node; then
    warn "Node.js not found – type narrowing uses text heuristics only. Install Node.js from https://nodejs.org or your package manager (npm included) for richer analysis."
    type_narrowing_fact="Node.js missing (heuristic mode)"
  else
    if check_typescript_pkg; then
      success "TypeScript package detected (type narrowing ready)"
      type_narrowing_fact="ready (TypeScript present)"
    else
      warn "TypeScript package not found – run 'bun install --global typescript' (preferred) or 'npm install -g typescript'."
      type_narrowing_fact="TypeScript missing (install via bun/npm for rich mode)"
      if (check_bun || command -v npm >/dev/null 2>&1); then
        if ask "Install TypeScript now?"; then
          if install_typescript && check_typescript_pkg; then
            type_narrowing_fact="installed TypeScript via installer"
          else
            warn "Continuing without TypeScript (type narrowing fallback mode only)"
          fi
        fi
      fi
    fi
  fi
fi
if [ -z "$type_narrowing_fact" ]; then
  if check_node && check_typescript_pkg; then
    type_narrowing_fact="ready (TypeScript present)"
  elif check_node; then
    type_narrowing_fact="TypeScript missing (install via bun/npm for rich mode)"
  else
    type_narrowing_fact="Node.js missing (heuristic mode)"
  fi
fi
record_session_fact "type narrowing" "$type_narrowing_fact"
echo ""

# Install the scanner

if ! install_scanner; then
error "Installation failed"
exit 1
fi
echo ""

# Add to PATH

add_to_path
echo ""

# Create alias/function
if [ "$NO_PATH_MODIFY" -eq 1 ]; then
  log "Skipping alias creation (per --no-path-modify)"
else
  create_alias
fi
echo ""

detect_coding_agents
log "Detected coding agents:"
log "  Core: claude=${HAS_AGENT_CLAUDE} codex=${HAS_AGENT_CODEX} cursor=${HAS_AGENT_CURSOR}"
log "  Extended: gemini=${HAS_AGENT_GEMINI} windsurf=${HAS_AGENT_WINDSURF} cline=${HAS_AGENT_CLINE} opencode=${HAS_AGENT_OPENCODE}"
log "  Additional: aider=${HAS_AGENT_AIDER} continue=${HAS_AGENT_CONTINUE} copilot=${HAS_AGENT_COPILOT} tabnine=${HAS_AGENT_TABNINE} replit=${HAS_AGENT_REPLIT}"
SESSION_AGENT_SUMMARY="core(claude=${HAS_AGENT_CLAUDE}, codex=${HAS_AGENT_CODEX}, cursor=${HAS_AGENT_CURSOR}); extended(gemini=${HAS_AGENT_GEMINI}, windsurf=${HAS_AGENT_WINDSURF}, cline=${HAS_AGENT_CLINE}, opencode=${HAS_AGENT_OPENCODE}); additional(aider=${HAS_AGENT_AIDER}, continue=${HAS_AGENT_CONTINUE}, copilot=${HAS_AGENT_COPILOT}, tabnine=${HAS_AGENT_TABNINE}, replit=${HAS_AGENT_REPLIT})"

if [ "$SKIP_HOOKS" -eq 0 ]; then
maybe_setup_hook "Git pre-commit hook" -1 setup_git_hook
maybe_setup_hook "Claude Code on-save hook (.claude/hooks/on-file-write.sh)" "$HAS_AGENT_CLAUDE" setup_claude_code_hook
maybe_setup_hook "Cursor guardrails (.cursor/rules)" "$HAS_AGENT_CURSOR" setup_cursor_rules
maybe_setup_hook "Codex CLI guardrails (.codex/rules)" "$HAS_AGENT_CODEX" setup_codex_rules
maybe_setup_hook "Gemini Code Assist guardrails (.gemini/rules)" "$HAS_AGENT_GEMINI" setup_gemini_rules
maybe_setup_hook "Windsurf guardrails (.windsurf/rules)" "$HAS_AGENT_WINDSURF" setup_windsurf_rules
maybe_setup_hook "Cline guardrails (.cline/rules)" "$HAS_AGENT_CLINE" setup_cline_rules
maybe_setup_hook "OpenCode MCP guardrails (.opencode/rules)" "$HAS_AGENT_OPENCODE" setup_opencode_rules
maybe_setup_hook "Aider integration (.aider.conf.yml)" "$HAS_AGENT_AIDER" setup_aider_rules
maybe_setup_hook "Continue integration (.continue/config.json)" "$HAS_AGENT_CONTINUE" setup_continue_rules
maybe_setup_hook "GitHub Copilot instructions (.github/copilot-instructions.md)" "$HAS_AGENT_COPILOT" setup_copilot_instructions

if [ "$AUTO_UPDATE" -eq 1 ]; then
  setup_auto_update
else
  maybe_setup_hook "Daily auto-updates" "$(check_cron && echo 1 || echo 0)" setup_auto_update
fi
echo ""
fi

if [ -f "AGENTS.md" ]; then
if ask "Add scanner documentation to AGENTS.md?"; then
add_to_agents_md
fi
echo ""
fi

if [ -f "CLAUDE.md" ]; then
if ask "Add scanner documentation to CLAUDE.md?"; then
add_to_claude_md
fi
echo ""
fi

verify_installation

if ! run_self_tests_if_requested; then
  error "Self-test suite failed"
  exit 1
fi

warn_if_stale_binary

local install_dir
install_dir="$(determine_install_dir)"

run_post_install_doctor "$install_dir/$INSTALL_NAME" "$install_dir"

# If checksum issues were auto-fixed, verify doctor now passes (no full installer re-run needed)
if [ "$RERUN_AFTER_FIX" -eq 1 ]; then
  log "Verifying doctor passes after checksum fix..."
  if NO_COLOR=1 "$install_dir/$INSTALL_NAME" doctor --format=json >/dev/null 2>&1; then
    success "Doctor verification passed after auto-fix"
  else
    error "Doctor still reports issues after auto-fix; installation is incomplete."
    return 1
  fi
fi

if [ -n "${SESSION_SUMMARY_FILE:-}" ]; then
  log "Installer session saved to $SESSION_SUMMARY_FILE (view with 'ubs sessions --entries 1')."
fi

echo ""
echo -e "${BOLD}${GREEN}"
cat << 'SUCCESS'
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║     ✨  INSTALLATION COMPLETE! ✨                                ║
║                                                                  ║
║         Your code quality just leveled up! 🚀                   ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
SUCCESS
echo -e "${RESET}"
echo ""

local cmd_available=0
if command -v ubs >/dev/null 2>&1; then
cmd_available=1
fi

if [ "$cmd_available" -eq 1 ]; then
echo -e "${BOLD}${GREEN}┌─ Ready to Use! ✓${RESET}"
echo -e "${GREEN}│${RESET}"
echo -e "${GREEN}└──${RESET} The ${BOLD}ubs${RESET} command is available now!"
echo ""
echo -e "${BOLD}${BLUE}┌─ Quick Start${RESET}"
echo -e "${BLUE}│${RESET}"
echo -e "${BLUE}├──${RESET} ${BOLD}Run scanner:${RESET}    ${GREEN}ubs .${RESET}"
echo -e "${BLUE}├──${RESET} ${BOLD}Get help:${RESET}       ${GREEN}ubs --help${RESET}"
echo -e "${BLUE}├──${RESET} ${BOLD}View session log:${RESET} ${GREEN}ubs sessions --entries 1${RESET}"
echo -e "${BLUE}└──${RESET} ${BOLD}Verbose mode:${RESET}   ${GREEN}ubs -v .${RESET}"
echo ""
echo -e "${BOLD}${BLUE}Tip: For automatic updates, install via Homebrew:${RESET}"
echo -e "  ${GREEN}brew install dicklesworthstone/tap/ubs${RESET}"
echo ""
[ "$NO_PATH_MODIFY" -eq 1 ] && warn "PATH was not modified per --no-path-modify; ensure $install_dir is on PATH."
else
echo -e "${BOLD}${YELLOW}┌─ Almost Done! (Reload Required)${RESET}"
echo -e "${YELLOW}│${RESET}"
echo -e "${YELLOW}└──${RESET} Run: ${BOLD}${GREEN}source $(get_rc_file)${RESET}"
echo ""
echo -e "${BOLD}${BLUE}┌─ Then Try${RESET}"
echo -e "${BLUE}│${RESET}"
echo -e "${BLUE}├──${RESET} ${BOLD}Run scanner:${RESET}    ${GREEN}ubs .${RESET}"
echo -e "${BLUE}├──${RESET} ${BOLD}Get help:${RESET}       ${GREEN}ubs --help${RESET}"
echo -e "${BLUE}├──${RESET} ${BOLD}View session log:${RESET} ${GREEN}ubs sessions --entries 1${RESET}"
echo -e "${BLUE}└──${RESET} ${BOLD}Verbose mode:${RESET}   ${GREEN}ubs -v .${RESET}"
fi

echo -e "${BOLD}${BLUE}📚 Documentation:${RESET} ${BLUE}[https://github.com/Dicklesworthstone/ultimate_bug_scanner${RESET}](https://github.com/Dicklesworthstone/ultimate_bug_scanner${RESET})"
echo ""
echo -e "${GREEN}${BOLD}Happy bug hunting! 🐛🔫${RESET}"
echo ""
}

# Uninstall previews must reach option/config validation before setup can create
# a workdir, acquire a lock or check for updates. Other actions keep their
# existing startup path. --help and --info retain precedence over actions.
check_uninstall_preview=0
for arg in "$@"; do
  case "$arg" in
    --help|-h|--info) check_uninstall_preview=0; break ;;
    --uninstall) check_uninstall_preview=1 ;;
  esac
done
if [[ "$check_uninstall_preview" == 1 ]]; then
  preview_status=0
  preview_uninstall "$@" || preview_status=$?
  # Status 3 requests normal locked startup. Any actual error is terminal.
  [[ "$preview_status" == 3 ]] || exit "$preview_status"
fi

if [ -n "${UBS_INSTALLER_WORKDIR:-}" ]; then
  if [[ "${UBS_INSTALLER_WORKDIR}" = /* ]]; then
    requested_workdir="${UBS_INSTALLER_WORKDIR}"
  else
    requested_workdir="$PWD/${UBS_INSTALLER_WORKDIR}"
  fi
  if [[ -e "$requested_workdir" || -L "$requested_workdir" ]]; then
    error "UBS_INSTALLER_WORKDIR path already exists: $requested_workdir"
    error "Provide a non-existent directory so the installer can manage its lifecycle safely."
    exit 1
  fi
  # Preserve missing-parent support. Only an exclusive mkdir of the leaf
  # establishes ownership if two installers request the same directory.
  if ! mkdir -p -- "$(dirname -- "$requested_workdir")" ||
      ! mkdir -m 700 -- "$requested_workdir"; then
    error "Unable to create installer work directory: $requested_workdir"
    exit 1
  fi
  WORKDIR="$requested_workdir"
else
  # GNU mktemp requires X placeholders when using -t; macOS adds them automatically.
  # Provide explicit template so both implementations succeed.
  WORKDIR="$(mktemp -d 2>/dev/null || mktemp -d -t ubs-install.XXXXXX)"
fi

main "$@"
