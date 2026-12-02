"""ubs_core.cache — Merkle-keyed incremental scan cache (bead C4).

Provides:
- Cache root: $XDG_CACHE_HOME/ubs/<H(engine‖module checksum‖rulepack hash)>/
- Per-file entries keyed by source path and BLAKE2b(file bytes).
- Per-directory Merkle nodes keyed by hash of child names+hashes
  (from `git ls-files -s` blob ids in clean git tree, else stat+content hash).
- Whole-subtree skip when directory Merkle nodes match.
- Cross-file dependency tracking (inputs set).
- Lock-free reads, atomic writes (temp + os.replace).
- User controls: UBS_CACHE_DIR, UBS_NO_CACHE, --no-cache, --prune-cache.
- Doctor diagnostics and prune support.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Iterable, Sequence

from ubs_core.io import keep_temp_enabled

# Environment variables
ENV_CACHE_DIR = "UBS_CACHE_DIR"
ENV_NO_CACHE = "UBS_NO_CACHE"
ENV_CACHE_FILE = "UBS_CACHE_FILE"


def get_cache_base_dir() -> Path:
    """Return the base directory for UBS caches."""
    override = os.environ.get(ENV_CACHE_DIR)
    if override:
        return Path(override).expanduser().resolve()
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return Path(xdg).expanduser().resolve() / "ubs"
    return Path.home() / ".cache" / "ubs"


def is_cache_disabled() -> bool:
    """Check if cache reading/writing is disabled."""
    val = os.environ.get(ENV_NO_CACHE, "").strip().lower()
    return val in ("1", "true", "yes", "on")


CACHE_SCHEMA_VERSION = "3"
MAX_EXECUTION_TOOL_BYTES = 128 * 1024 * 1024


def _tool_stamp(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _tool_target(path: str) -> tuple[Path, tuple]:
    """Resolve executable links while retaining their identities and spelling.

    Canonicalizing argv[0] alone loses wrapper/alias behavior. Resolving each
    link also observes a link replaced and restored during a scan, including
    links in an executable's parent directories.
    """
    selected = Path(path) if os.path.isabs(path) else Path.cwd() / path
    pending = list(reversed(selected.parts[1:]))
    current = Path(selected.anchor)
    links = []
    while pending:
        part = pending.pop()
        if part == '.':
            continue
        if part == '..':
            current = current.parent
            continue
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode):
            if len(links) >= 40:
                raise OSError('analysis executable has too many symbolic links')
            target = os.readlink(current)
            links.append((str(current), target, _tool_stamp(info)))
            replacement = Path(target)
            if replacement.is_absolute():
                current = Path(replacement.anchor)
                pending.extend(reversed(replacement.parts[1:]))
            else:
                current = current.parent
                pending.extend(reversed(replacement.parts))
        elif pending and not stat.S_ISDIR(info.st_mode):
            raise OSError(f'analysis executable parent is not a directory: {current}')
    return current, tuple(links)


def _execution_tool_snapshot(commands: dict[str, str], *, contents: bool = False) -> tuple:
    """Observe exact selected commands without executing version probes.

    Keys name optional environment overrides; values are the actual adapter's
    fallback command. PATH resolution matches subprocess execution, while an
    explicit unusable override never falls through to another tool. Binary
    bytes are bounded and hashed once; subsequent barriers recheck selection,
    links and inode/ctime metadata without rereading large executables.
    """
    identities, digests = [], []
    remaining = MAX_EXECUTION_TOOL_BYTES
    for variable, default in sorted(commands.items()):
        command = os.environ.get(variable) or default
        selected = shutil.which(command)
        if selected is None:
            raise OSError(f'analysis executable is unavailable: {command}')
        target, links = _tool_target(selected)
        before = target.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > remaining:
            raise OSError(f'analysis executable is nonregular or exceeds the cache byte limit: {target}')
        remaining -= before.st_size
        flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
        descriptor = os.open(target, flags)
        digest = hashlib.sha256() if contents else None
        try:
            if _tool_stamp(os.fstat(descriptor)) != _tool_stamp(before):
                raise OSError(f'analysis executable changed while opening: {target}')
            if digest is not None:
                count = 0
                while chunk := os.read(descriptor, min(65536, before.st_size - count + 1)):
                    count += len(chunk)
                    if count > before.st_size:
                        raise OSError(f'analysis executable grew while reading: {target}')
                    digest.update(chunk)
                if count != before.st_size:
                    raise OSError(f'analysis executable shrank while reading: {target}')
                digests.append(digest.hexdigest())
            else:
                # Metadata is not permission to reuse an unreadable binary.
                os.read(descriptor, 1)
            if (_tool_stamp(os.fstat(descriptor)) != _tool_stamp(before)
                    or _tool_stamp(target.lstat()) != _tool_stamp(before)):
                raise OSError(f'analysis executable changed while reading: {target}')
        finally:
            os.close(descriptor)
        identities.append((variable, command, selected, str(target), links, _tool_stamp(before)))
    return tuple(identities), tuple(digests)


def compute_cache_key(
    lang: str,
    engine_version: str = "",
    module_checksum: str = "",
    rulepack_hash: str = "",
    extra: str = "",
) -> str:
    """Compute the cache directory key H(engine‖module checksum‖rulepack hash)."""
    if not engine_version:
        engine_version = "5.3.13"
    h = hashlib.blake2b(digest_size=16)
    payload = f"v{CACHE_SCHEMA_VERSION}‖{lang}‖{engine_version}‖{module_checksum}‖{rulepack_hash}‖{extra}".encode("utf-8")
    h.update(payload)
    policy = os.environ.get("UBS_SCAN_CONFIG_POLICY")
    if policy:
        h.update(b"\0scan-policy\0")
        h.update(policy.encode("utf-8"))
    return h.hexdigest()


def atomic_write_json(target_path: Path, data: Any) -> None:
    """Write data as JSON to target_path atomically using tempfile + os.replace."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = target_path.parent / f".tmp.{os.getpid()}.{uuid.uuid4().hex}"
    try:
        temp_path.write_text(json.dumps(data, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temp_path, target_path)
    except OSError:
        pass
    finally:
        if not keep_temp_enabled() and temp_path.is_file():
            try:
                temp_path.unlink()
            except OSError:
                pass


def lock_free_read_json(target_path: Path) -> Any | None:
    """Read data as JSON lock-free, handling missing or partial files gracefully."""
    try:
        with open(target_path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def get_clean_git_blobs(project_dir: Path) -> dict[str, str] | None:
    """Return clean tracked blobs only where Git preserves worktree bytes.

    A clean Git status proves equality after check-in conversion, not equality
    of the source bytes the scanner reads. Filters, encoding, keyword and EOL
    conversion therefore use the ordinary content-hash path instead.
    """
    try:
        cur = project_dir.resolve()
        is_git = False
        for _ in range(10):
            if (cur / ".git").exists():
                is_git = True
                break
            if cur.parent == cur:
                break
            cur = cur.parent
        if not is_git:
            return None

        # List the requested subtree first. An ignored/untracked scratch
        # project has no reusable blobs and must not pay for the containing
        # repository's status walk just to fall back to reading its own files.
        ls_res = subprocess.run(
            ["git", "-C", str(project_dir), "ls-files", "-v", "-s", "-z", "--", "."],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        if ls_res.returncode != 0 or not ls_res.stdout:
            return None

        blobs: dict[str, str] = {}
        for entry in ls_res.stdout.split(b"\0"):
            if not entry:
                continue
            metadata, separator, path_bytes = entry.partition(b"\t")
            parts = metadata.split()
            # Lowercase tags mean assume-unchanged; S means skip-worktree.
            # Git status cannot validate their actual contents. Symlinks and
            # unmerged entries likewise use the ordinary file-content path.
            if (
                separator
                and len(parts) == 4
                and parts[0] == b"H"
                and parts[1] in (b"100644", b"100755")
                and parts[3] == b"0"
            ):
                blobs[os.fsdecode(path_bytes)] = parts[2].decode("ascii")
        if not blobs:
            return None

        # Ask Git for effective attributes, including inherited directories,
        # info/attributes, global attributes and macros. Query --all: a named
        # filter can literally be called "unset" or "unspecified", so those
        # values from a named-attribute query cannot prove absence. Explicit
        # negative attributes conservatively take the content-hash path too.
        attributes = {b"filter", b"text", b"eol", b"ident", b"working-tree-encoding", b"crlf"}
        attrs_res = subprocess.run(
            ["git", "-C", str(project_dir), "check-attr", "--all", "-z", "--stdin"],
            input=b"".join(os.fsencode(path) + b"\0" for path in blobs),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        if attrs_res.returncode or attrs_res.stdout and not attrs_res.stdout.endswith(b"\0"):
            return None
        fields = attrs_res.stdout.split(b"\0")[:-1] if attrs_res.stdout else []
        if len(fields) % 3:
            return None
        converted = set()
        for offset in range(0, len(fields), 3):
            path = os.fsdecode(fields[offset])
            if path not in blobs:
                return None
            if fields[offset + 1] in attributes:
                converted.add(path)

        # With no per-path text attribute, core.autocrlf still normalizes
        # worktree contents, including its input-only mode. Content hashing
        # preserves cache reuse without trusting that normalized equivalence.
        autocrlf_res = subprocess.run(
            ["git", "-C", str(project_dir), "config", "--get", "core.autocrlf"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=3,
        )
        if autocrlf_res.returncode not in (0, 1):
            return None
        if autocrlf_res.returncode == 0 and autocrlf_res.stdout.strip().lower() not in (
                b"false", b"no", b"off", b"0"):
            return None
        blobs = {path: blob for path, blob in blobs.items() if path not in converted}
        if not blobs:
            return None

        status_res = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(project_dir), "status",
             "--porcelain=v1", "--untracked-files=no", "--", "."],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=3,
        )
        if status_res.returncode != 0 or status_res.stdout.strip():
            return None
        return blobs
    except (OSError, subprocess.SubprocessError):
        return None


LANG_PREFIX_MAP = {
    "python": "py", "py": "py",
    "golang": "go", "go": "go",
    "javascript": "js", "typescript": "js", "js": "js", "ts": "js",
    "csharp": "csharp", "cs": "csharp",
    "cpp": "cpp", "c": "cpp",
    "rust": "rust", "rs": "rust",
    "java": "java",
    "kotlin": "kotlin", "kt": "kotlin",
    "ruby": "ruby", "rb": "ruby",
    "swift": "swift",
    "elixir": "elixir", "ex": "elixir",
    "bash": "bash", "sh": "bash",
}


def hash_rules_dir(rules_dir: Path | str) -> str:
    """Hash the contents of an ast-grep rules directory."""
    p = Path(rules_dir)
    if not p.is_dir():
        return ""
    h = hashlib.blake2b(digest_size=16)
    # Both suffixes are accepted by the rule generators. Ignoring .yaml lets
    # a changed project policy replay yesterday's clean result (GH #138).
    for rf in sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")]):
        try:
            h.update(rf.name.encode("utf-8"))
            h.update(rf.read_bytes())
        except OSError:
            pass
    for mf in sorted(p.rglob("*.json")):
        try:
            h.update(mf.name.encode("utf-8"))
            h.update(mf.read_bytes())
        except OSError:
            pass
    return h.hexdigest()


class CapturingSink:
    """Wraps an underlying file sink to capture findings emitted per file."""

    def __init__(self, target_sink: Any = None) -> None:
        self._sink = target_sink
        self.by_file: dict[str, list[dict]] = {}
        # Project findings have no source identity. Keep them available to
        # reporting, but never assign them to an arbitrary per-file cache key.
        self.unscoped: list[dict] = []

    def write(self, s: str) -> int:
        n = self._sink.write(s) if self._sink is not None else len(s)
        line = s.strip()
        if line:
            try:
                rec = json.loads(line)
                if isinstance(rec, dict) and "rule" in rec:
                    p = str(rec.get("path") or "")
                    if p:
                        self.by_file.setdefault(str(Path(p).resolve()), []).append(rec)
                    else:
                        self.unscoped.append(rec)
            except ValueError:
                pass
        return n

    def get_for_file(self, f: Path | str) -> list[dict]:
        """Associate records by source identity, preserving their display paths.

        Producers emit absolute paths or paths relative to the scan's working
        directory. A basename or a second project-relative interpretation is
        never evidence that a record belongs to another source file.
        """
        return list(self.by_file.get(str(Path(f).resolve()), ()))

    def flush(self) -> None:
        if self._sink is not None and hasattr(self._sink, "flush"):
            self._sink.flush()


class ScanCache:
    """Merkle-keyed incremental scan cache for language scanner runs."""

    def __init__(
        self,
        lang: str,
        project_dir: str | Path = ".",
        skip: str = "",
        custom_rules: str = "",
        rulepack_hash: str = "",
        engine_version: str = "",
        module_checksum: str = "",
        extra: str = "",
        execution_tools: dict[str, str] | None = None,
    ) -> None:
        self.lang = lang
        self.project_dir = Path(project_dir).resolve()
        self.skip = skip
        self.custom_rules = custom_rules
        self.enabled = not is_cache_disabled()
        self.execution_tools = dict(execution_tools or {})
        self._tool_identity: tuple = ()

        # Derive hashes if not provided
        if not rulepack_hash:
            rulepack_hash = self._derive_rulepack_hash()
        if not module_checksum:
            module_checksum = self._derive_module_checksum()

        rules_hash = hash_rules_dir(custom_rules) if custom_rules else ""
        extra_parts = [f"skip={skip}", f"rules_hash={rules_hash}"]
        # Detectors can use the source location and emit paths relative to
        # either the project or the working directory. Reusing their records
        # in another context cannot be made correct by rewriting one field.
        extra_parts.append("source_context=" + json.dumps(
            [str(self.project_dir), str(Path.cwd())],
            separators=(",", ":"),
        ))
        if extra:
            extra_parts.append(extra)
        if self.enabled and self.execution_tools:
            try:
                self._tool_identity, tool_digests = _execution_tool_snapshot(
                    self.execution_tools, contents=True)
                if not self._tools_unchanged():
                    raise OSError('analysis executable changed during cache initialization')
                extra_parts.append('execution_tools=' + json.dumps(
                    (self._tool_identity, tool_digests), separators=(',', ':')))
            except (OSError, ValueError) as exc:
                self.enabled = False
                sys.stderr.write(f'ubs: cache disabled: cannot fingerprint analysis executable: {exc}\n')
        if self.enabled:
            try:
                extra_parts.append(f"helper_sources={self._derive_helper_source_hash()}")
            except OSError as exc:
                self.enabled = False
                sys.stderr.write(
                    f"ubs: cache disabled: cannot fingerprint helper sources: {exc}\n"
                )
        self.cache_key = compute_cache_key(
            lang=self.lang,
            engine_version=engine_version,
            module_checksum=module_checksum,
            rulepack_hash=rulepack_hash,
            extra=";".join(extra_parts),
        )
        self.cache_root = get_cache_base_dir() / self.cache_key
        self.files_dir = self.cache_root / "files"
        self.dirs_dir = self.cache_root / "dirs"
        self.stat_cache: dict[str, tuple[int, int, str]] = {}  # path -> (mtime_ns, size, hash)
        # A paired partition/store operation may only admit findings under
        # the source versions selected for that scan, never a later edit.
        # None retains the standalone store API for externally produced data.
        self._partition_hashes: dict[str, str | None] | None = None
        # Optional per-file analysis context (resolved path -> digest). A file
        # whose findings depend on which other files are selected (a linked
        # module component) is cached under its content hash plus that
        # context, so other selections neither reuse nor evict its entry.
        self.file_contexts: dict[str, str] = {}

        self.stats = {
            "hits": 0,
            "misses": 0,
            "total": 0,
            "hit_rate": 0.0,
            "merkle_dir_hits": 0,
            "file_hits": 0,
        }

    def _tools_unchanged(self) -> bool:
        if not self.execution_tools:
            return True
        try:
            current, _ = _execution_tool_snapshot(self.execution_tools)
        except (OSError, ValueError):
            current = None
        if current != self._tool_identity:
            self.enabled = False
            return False
        return True

    def _derive_helper_source_hash(self) -> str:
        """Fingerprint the installed helper sources, including shared imports.

        Bytecode is excluded so normal imports do not invalidate a warm cache.
        Source contents are read on every construction; timestamps cannot prove
        that a helper-only detection fix has already been applied to findings.
        """
        helpers_dir = Path(__file__).resolve().parent.parent
        h = hashlib.blake2b(digest_size=16)

        def report_walk_error(exc: OSError) -> None:
            raise exc

        for root, directories, names in os.walk(helpers_dir, onerror=report_walk_error):
            directories[:] = sorted(name for name in directories if name != "__pycache__")
            relative_root = Path(root).relative_to(helpers_dir).as_posix()
            relative_prefix = "" if relative_root == "." else relative_root + "/"
            for name in directories:
                directory = os.path.join(root, name)
                if stat.S_ISLNK(os.lstat(directory).st_mode):
                    raise OSError(f"refusing symlink helper directory: {directory}")
            for name in sorted(names):
                suffix_start = name.rfind(".")
                # pathlib's leading-dot semantics vary by Python version.
                # Preserve them while avoiding Path allocation for normal files.
                suffix = (Path(name).suffix if name.startswith(".")
                          else name[suffix_start:] if suffix_start > 0 else "")
                if suffix not in (".py", ".go", ".js"):
                    continue
                source = os.path.join(root, name)
                if not stat.S_ISREG(os.stat(source).st_mode):
                    raise OSError(f"helper source is not a regular file: {source}")
                relative = (relative_prefix + name).encode("utf-8", "surrogateescape")
                with open(source, "rb") as source_file:
                    content = source_file.read()
                h.update(len(relative).to_bytes(8, "big"))
                h.update(relative)
                h.update(len(content).to_bytes(8, "big"))
                h.update(content)
        return h.hexdigest()

    def _derive_rulepack_hash(self) -> str:
        """Derive rulepack hash from language rules, patterns, and detectors."""
        prefix = LANG_PREFIX_MAP.get(self.lang, self.lang)
        core_dir = Path(__file__).resolve().parent
        h = hashlib.blake2b(digest_size=16)

        rules_file = core_dir / f"{prefix}_rules.py"
        if rules_file.is_file():
            try:
                h.update(rules_file.read_bytes())
            except OSError:
                pass

        patterns_dir = core_dir / f"{prefix}_patterns"
        if patterns_dir.is_dir():
            for f in sorted(patterns_dir.glob("*.py")):
                try:
                    h.update(f.name.encode("utf-8"))
                    h.update(f.read_bytes())
                except OSError:
                    pass

        detectors_dir = core_dir / f"{prefix}_detectors"
        if detectors_dir.is_dir():
            for f in sorted(detectors_dir.glob("*.py")):
                try:
                    h.update(f.name.encode("utf-8"))
                    h.update(f.read_bytes())
                except OSError:
                    pass

        ast_file = core_dir / f"{prefix}_ast.py"
        if ast_file.is_file():
            try:
                h.update(ast_file.read_bytes())
            except OSError:
                pass

        analyzers_dir = core_dir / "analyzers"
        if analyzers_dir.is_dir():
            for f in sorted(analyzers_dir.glob("*.py")):
                try:
                    h.update(f.name.encode("utf-8"))
                    h.update(f.read_bytes())
                except OSError:
                    pass

        return h.hexdigest()

    def _derive_module_checksum(self) -> str:
        """Derive module checksum from the language scan module."""
        prefix = LANG_PREFIX_MAP.get(self.lang, self.lang)
        core_dir = Path(__file__).resolve().parent
        scan_file = core_dir / f"{prefix}_scan.py"
        if scan_file.is_file():
            try:
                return hashlib.blake2b(scan_file.read_bytes(), digest_size=16).hexdigest()
            except OSError:
                pass
        return "default"

    def _get_file_hash(self, path: Path, git_blobs: dict[str, str] | None) -> str | None:
        """Compute content hash for path, using git blobs if clean git, else stat+blake2b."""
        if git_blobs is not None:
            try:
                rel = path.resolve().relative_to(self.project_dir).as_posix()
                if rel in git_blobs:
                    return git_blobs[rel]
            except Exception:
                pass

        try:
            st = path.stat()
            key = str(path)
            cached = self.stat_cache.get(key)
            if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                return cached[2]
            data = path.read_bytes()
            h = hashlib.blake2b(data, digest_size=16).hexdigest()
            self.stat_cache[key] = (st.st_mtime_ns, st.st_size, h)
            return h
        except OSError:
            return None

    def _entry_hash(self, path: Path, git_blobs: dict[str, str] | None) -> str | None:
        """Content hash of a scanned file, qualified by its analysis context."""
        content_hash = self._get_file_hash(path, git_blobs)
        if content_hash and self.file_contexts:
            context = self.file_contexts.get(str(path.resolve()))
            if context:
                return f"{content_hash}+{context}"
        return content_hash

    def _inputs_valid(self, inputs: Any, git_blobs: dict[str, str] | None) -> bool:
        """Require every recorded external input to retain its content hash."""
        if not isinstance(inputs, dict):
            return False
        for input_path, input_hash in inputs.items():
            if not isinstance(input_path, str) or not isinstance(input_hash, str):
                return False
            if self._get_file_hash(Path(input_path), git_blobs) != input_hash:
                return False
        return True

    def _file_cache_path(self, source: Path, content_hash: str) -> Path:
        identity = json.dumps(
            [str(source), content_hash], separators=(",", ":"),
        ).encode("utf-8")
        key = hashlib.blake2b(identity, digest_size=16).hexdigest()
        return self.files_dir / key[:2] / f"{key}.json"

    def partition_files(
        self, files: Sequence[Path]
    ) -> tuple[dict[Path, list[dict]], list[Path]]:
        """Partition target files into cached hits and misses needing scanning.

        Returns (cached_findings_map, files_to_scan).
        """
        # The memo is local to one operation. Equal size and mtime do not
        # prove unchanged bytes when this cache object is reused for a scan.
        self.stat_cache.clear()
        self._partition_hashes = {}
        total = len(files)
        self.stats["total"] = total
        if not self.enabled or total == 0 or not self._tools_unchanged():
            self.stats["misses"] = total
            return {}, list(files)

        git_blobs = get_clean_git_blobs(self.project_dir)

        # 1. Compute file hashes for all target files
        file_hashes: dict[Path, str] = {}
        for f in files:
            fh = self._entry_hash(f, git_blobs)
            if fh:
                file_hashes[f] = fh
        self._partition_hashes = {
            str(f.resolve()): file_hashes.get(f) for f in files
        }

        # 2. Group files by parent directory to evaluate directory Merkle nodes
        by_dir: dict[Path, list[Path]] = {}
        for f in files:
            by_dir.setdefault(f.parent, []).append(f)

        cached_findings: dict[Path, list[dict]] = {}
        files_to_scan: list[Path] = []

        # 3. For each directory, compute Merkle node
        for d, dir_files in by_dir.items():
            # Children hashes: (file_name, file_hash)
            children: list[tuple[str, str, str]] = []
            dir_file_hashes: dict[str, str] = {}
            for f in dir_files:
                fh = file_hashes.get(f)
                if fh:
                    children.append(("file", f.name, fh))
                    dir_file_hashes[f.name] = fh

            # Calculate directory Merkle hash
            merkle_content = json.dumps(
                [str(d), sorted(children)], separators=(",", ":"),
            ).encode("utf-8")
            dir_merkle = hashlib.blake2b(merkle_content, digest_size=16).hexdigest()
            dir_cache_file = self.dirs_dir / dir_merkle[:2] / f"{dir_merkle}.json"

            dir_hit = False
            dir_data = lock_free_read_json(dir_cache_file)
            if isinstance(dir_data, dict) and dir_data.get("merkle") == dir_merkle:  # ubs:ignore
                saved_findings = dir_data.get("findings", {})
                directory_inputs = dir_data.get("inputs", {})
                if (
                    all(f in file_hashes for f in dir_files)
                    and isinstance(saved_findings, dict)
                    and isinstance(directory_inputs, dict)
                    and all(
                        self._inputs_valid(inputs, git_blobs)
                        for inputs in directory_inputs.values()
                    )
                ):
                    # A matching source subtree cannot bypass changed inputs.
                    dir_hit = True
                    self.stats["merkle_dir_hits"] += 1
                    for f in dir_files:
                        recs = saved_findings.get(f.name, [])
                        # Source and report context are part of the identity;
                        # preserve the exact path spelling emitted when cold.
                        cached_findings[f] = [dict(record) for record in recs]

            if not dir_hit:
                # Fall back to per-file cache
                for f in dir_files:
                    fh = file_hashes.get(f)
                    if not fh:
                        files_to_scan.append(f)
                        continue
                    file_cache_file = self._file_cache_path(f, fh)
                    file_data = lock_free_read_json(file_cache_file)
                    if isinstance(file_data, dict) and file_data.get("hash") == fh:
                        if self._inputs_valid(file_data.get("inputs", {}), git_blobs):
                            recs = file_data.get("findings", [])
                            cached_findings[f] = [dict(record) for record in recs]
                            self.stats["file_hits"] += 1
                            continue
                    files_to_scan.append(f)

        # A PATH publication or executable replacement during lookup cannot
        # certify cached clean records from the earlier engine generation.
        if not self._tools_unchanged():
            cached_findings, files_to_scan = {}, list(files)
            self.stats["merkle_dir_hits"] = self.stats["file_hits"] = 0
        hits = len(cached_findings)
        misses = len(files_to_scan)
        self.stats["hits"] = hits
        self.stats["misses"] = misses
        self.stats["hit_rate"] = round(hits / total, 4) if total > 0 else 0.0

        return cached_findings, files_to_scan

    def store_scanned_files(
        self,
        files: Sequence[Path],
        findings_by_file: dict[str, list[dict]],
        inputs_by_file: dict[str, dict[str, str]] | None = None,
    ) -> None:
        """Store newly scanned files into per-file cache and update directory Merkle nodes."""
        if not self.enabled or not files or not self._tools_unchanged():
            return

        # Each producer's path has one origin: the scan's working directory.
        # Canonicalize once, never attribute a finding by basename or by trying
        # a second base where an unrelated file might also exist.
        findings_by_source: dict[str, list[dict]] = {}
        seen_by_source: dict[str, set[int]] = {}
        for path, records in findings_by_file.items():
            if not path:
                continue
            key = str(Path(path).resolve())
            grouped = findings_by_source.setdefault(key, [])
            seen = seen_by_source.setdefault(key, set())
            for record in records:
                if id(record) not in seen:
                    seen.add(id(record))
                    grouped.append(record)

        # Revalidate independently of partition's stat memo: a producer may
        # have run long enough for an editor to replace or rewrite the source.
        self.stat_cache.clear()
        git_blobs = get_clean_git_blobs(self.project_dir)
        file_hashes: dict[Path, str] = {}
        for f in files:
            expected = (self._partition_hashes.get(str(f.resolve()))
                        if self._partition_hashes is not None else None)
            if self._partition_hashes is not None and expected is None:
                continue  # unselected or unreadable when the scan began
            fh = self._entry_hash(f, git_blobs)
            if fh and (self._partition_hashes is None or fh == expected):
                file_hashes[f] = fh
        if not file_hashes or not self._tools_unchanged():
            return

        # 1. Write per-file entries
        for f in files:
            fh = file_hashes.get(f)
            if not fh:
                continue
            recs = findings_by_source.get(str(f.resolve()), [])
            if len(files) > 1:
                recs = [
                    r for r in recs
                    if r.get("rule") not in (
                        "rust.code-quality.tech-debt",
                        "rust.async.spawn-handle-heuristic",
                        "rust.tests.test-todo",
                    )
                ]
            inputs = inputs_by_file.get(str(f), {}) if inputs_by_file else {}
            target_path = self._file_cache_path(f, fh)
            atomic_write_json(target_path, {
                "hash": fh,
                "findings": recs,
                "inputs": inputs,
                "stored_at": time.time(),
            })

        # 2. Update directory Merkle nodes
        by_dir: dict[Path, list[Path]] = {}
        for f in files:
            by_dir.setdefault(f.parent, []).append(f)

        for d, dir_files in by_dir.items():
            children: list[tuple[str, str, str]] = []
            dir_findings: dict[str, list[dict]] = {}
            dir_inputs: dict[str, dict[str, str]] = {}
            for f in dir_files:
                fh = file_hashes.get(f)
                if fh:
                    children.append(("file", f.name, fh))
                    recs = findings_by_source.get(str(f.resolve()), [])
                    dir_findings[f.name] = recs
                    dir_inputs[f.name] = inputs_by_file.get(str(f), {}) if inputs_by_file else {}

            merkle_content = json.dumps(
                [str(d), sorted(children)], separators=(",", ":"),
            ).encode("utf-8")
            dir_merkle = hashlib.blake2b(merkle_content, digest_size=16).hexdigest()
            dir_cache_file = self.dirs_dir / dir_merkle[:2] / f"{dir_merkle}.json"
            atomic_write_json(dir_cache_file, {
                "merkle": dir_merkle,
                "findings": dir_findings,
                "inputs": dir_inputs,
                "stored_at": time.time(),
            })

    def write_stats(self, target_file: str | Path | None = None) -> None:
        """Write scan cache statistics to target_file or ENV_CACHE_FILE."""
        dest = target_file or os.environ.get(ENV_CACHE_FILE)
        if not dest:
            return
        p = Path(dest)
        atomic_write_json(p, self.stats)


def doctor_stats(base_dir: Path | None = None) -> dict[str, Any]:
    """Gather diagnostic stats about the scan cache on disk."""
    root = base_dir or get_cache_base_dir()
    if not root.is_dir():
        return {
            "status": "empty",
            "cache_dir": str(root),
            "size_bytes": 0,
            "entries_count": 0,
            "keys_count": 0,
            "oldest_age_days": 0.0,
        }

    total_size = 0
    total_entries = 0
    keys = set()
    oldest_time = time.time()

    for p in root.rglob("*.json"):
        if p.name.startswith(".tmp"):
            continue
        try:
            st = p.stat()
            total_size += st.st_size
            total_entries += 1
            if st.st_mtime < oldest_time:
                oldest_time = st.st_mtime
            # Key is the immediate child of root
            try:
                rel = p.relative_to(root)
                keys.add(rel.parts[0])
            except Exception:
                pass
        except OSError:
            pass

    age_days = max(0.0, round((time.time() - oldest_time) / 86400.0, 1)) if total_entries > 0 else 0.0
    return {
        "status": "ok" if total_entries > 0 else "empty",
        "cache_dir": str(root),
        "size_bytes": total_size,
        "entries_count": total_entries,
        "keys_count": len(keys),
        "oldest_age_days": age_days,
    }


def prune_cache(
    base_dir: Path | None = None,
    max_age_days: float = 7.0,
    prune_all: bool = False,
) -> tuple[int, int]:
    """Prune entries older than max_age_days (or all entries if prune_all).

    Returns (freed_bytes, removed_count). Retention mode leaves all entries
    and directories intact, including an explicitly requested full prune.
    """
    if keep_temp_enabled():
        sys.stderr.write("[ubs_core] UBS_KEEP_TEMP=1: cache pruning skipped; entries retained\n")
        return 0, 0
    root = base_dir or get_cache_base_dir()
    if not root.is_dir():
        return 0, 0

    freed_bytes = 0
    removed_count = 0
    now = time.time()
    cutoff = now - (max_age_days * 86400.0)

    for p in list(root.rglob("*.json")):
        try:
            st = p.stat()
            if prune_all or st.st_mtime < cutoff:
                freed_bytes += st.st_size
                removed_count += 1
                p.unlink()
        except OSError:
            pass

    # Clean up empty directories
    for d in sorted(root.rglob("*"), reverse=True):
        if d.is_dir():
            try:
                d.rmdir()
            except OSError:
                pass

    return freed_bytes, removed_count


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for doctor and cache management."""
    parser = argparse.ArgumentParser(prog="python3 -m ubs_core.cache")
    sub = parser.add_subparsers(dest="command")

    doc_p = sub.add_parser("doctor", help="Inspect or prune the scan cache")
    doc_p.add_argument("--prune-cache", action="store_true", help="Prune the cache")
    doc_p.add_argument("--all", action="store_true", help="Prune all entries")
    doc_p.add_argument("--max-age-days", type=float, default=7.0, help="Max age in days for pruning")
    doc_p.add_argument("--cache-dir", default="", help="Override cache root")
    doc_p.add_argument("--format", choices=["text", "json"], default="json")

    args = parser.parse_args(argv)
    cache_dir = Path(args.cache_dir).expanduser().resolve() if getattr(args, "cache_dir", "") else None

    if args.command == "doctor":
        if args.prune_cache:
            freed, count = prune_cache(
                base_dir=cache_dir,
                max_age_days=args.max_age_days,
                prune_all=args.all,
            )
            res = {
                "action": "prune",
                "pruned_bytes": freed,
                "pruned_entries": count,
                "cache_dir": str(cache_dir or get_cache_base_dir()),
            }
        else:
            res = doctor_stats(base_dir=cache_dir)
            res["action"] = "stats"

        if args.format == "json":
            sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        else:
            if res.get("action") == "prune":
                mb = round(res["pruned_bytes"] / (1024 * 1024), 2)
                sys.stdout.write(f"Pruned scan cache: removed {mb} MB ({res['pruned_entries']} entries)\n")
            else:
                mb = round(res["size_bytes"] / (1024 * 1024), 2)
                sys.stdout.write(
                    f"Scan cache: {mb} MB ({res['entries_count']} entries across {res['keys_count']} keys, "
                    f"oldest {res['oldest_age_days']} days) [dir: {res['cache_dir']}]\n"
                )
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
