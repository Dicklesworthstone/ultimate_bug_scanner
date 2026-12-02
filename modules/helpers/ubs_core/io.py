"""ubs_core.io — Line/column, location formatting, delimiter navigation, NDJSON.

Stdlib-only implementation reconciling line_col, format_location, find_block_end,
and statement extraction across UBS language helpers, plus the shared reader for
the NDJSON finding sinks.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
from functools import lru_cache
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import IO, Iterable, Iterator, Sequence


def keep_temp_enabled() -> bool:
    """Whether this process must retain its scratch files and directories."""
    return os.environ.get("UBS_KEEP_TEMP") == "1"


def retained_temp_root() -> str:
    """Choose existing scratch storage without tempfile's create/unlink probe.

    The first existing candidate is authoritative: if creating scratch there
    fails, propagate that error rather than testing writability by deleting a
    probe file or silently selecting a different filesystem.
    """
    for key in ("TMPDIR", "TEMP", "TMP"):
        candidate = os.environ.get(key)
        if candidate:
            if not Path(candidate).is_dir():
                raise NotADirectoryError(f"{key} is not an existing scratch directory: {candidate}")
            return candidate
    candidates = []
    if os.name == "nt":
        candidates.extend((os.path.expanduser(r"~\AppData\Local\Temp"),
                           os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "Temp"),
                           r"C:\TEMP", r"C:\TMP", r"\TEMP", r"\TMP"))
    else:
        candidates.extend(("/tmp", "/var/tmp", "/usr/tmp"))
    for candidate in candidates:
        if Path(candidate).is_dir():
            return candidate
    candidate = os.getcwd()
    if Path(candidate).is_dir():
        return candidate
    raise FileNotFoundError("no existing scratch directory; set TMPDIR for UBS_KEEP_TEMP=1")


@contextmanager
def temporary_directory(*, prefix: str = "ubs-", dir: Path | str | None = None) -> Iterator[str]:
    """Create private scratch, retaining it on success and failure when requested.

    Use mkdtemp in retention mode so no TemporaryDirectory finalizer can
    remove the directory after its context has unwound.
    """
    if keep_temp_enabled():
        yield tempfile.mkdtemp(prefix=prefix, dir=dir if dir is not None else retained_temp_root())
    else:
        with tempfile.TemporaryDirectory(prefix=prefix, dir=dir) as scratch:
            yield scratch


def temporary_file(*, mode: str = "w+b", encoding: str | None = None,
                   prefix: str = "ubs-", suffix: str = "",
                   dir: Path | str | None = None, named: bool = False) -> IO:
    """Return a closable scratch stream whose backing file can be retained.

    Anonymous TemporaryFile streams disappear even without an explicit
    unlink. Named files with delete=False keep the same seek/read/write
    lifecycle while leaving captured evidence available after close. The
    caller owns the returned stream and must close it, usually with `with`.
    """
    if keep_temp_enabled():
        return tempfile.NamedTemporaryFile(mode=mode, encoding=encoding, prefix=prefix,  # ubs:ignore[python.lifecycle.file_handle] - transfers retained stream ownership; caller closes it.
                                           suffix=suffix, dir=dir if dir is not None else retained_temp_root(),
                                           delete=False)
    if named:
        return tempfile.NamedTemporaryFile(mode=mode, encoding=encoding, prefix=prefix,  # ubs:ignore[python.lifecycle.file_handle] - transfers named stream ownership; caller closes it.
                                           suffix=suffix, dir=dir)
    return tempfile.TemporaryFile(mode=mode, encoding=encoding, prefix=prefix,  # ubs:ignore[python.lifecycle.file_handle] - transfers anonymous stream ownership; caller closes it.
                                  suffix=suffix, dir=dir)


@lru_cache(maxsize=1)
def _python_source_lines(source: str) -> tuple[bytes, ...]:
    # AST columns count UTF-8 bytes. Only CR/LF split Python source lines;
    # str.splitlines also splits form feeds and Unicode separators.
    return tuple(match[0].encode("utf-8")
                 for match in re.finditer(r".*?(?:\r\n|\n|\r|$)", source))


def python_source_segment(source: str, node: ast.AST) -> str | None:
    """Return the unpadded AST segment, retaining at most one source index.

    Match ast.get_source_segment's UTF-8 coordinates and missing-location
    behavior without splitting the entire source for each expression.
    """
    try:
        if node.end_lineno is None or node.end_col_offset is None:
            return None
        start, end = node.lineno - 1, node.end_lineno - 1
        first, last = node.col_offset, node.end_col_offset
    except AttributeError:
        return None
    lines = _python_source_lines(source)
    if start == end:
        return lines[start][first:last].decode("utf-8")
    return b"".join((lines[start][first:], *lines[start + 1:end],
                     lines[end][:last])).decode("utf-8")


def iter_match_lines(matches: Iterable[re.Match[str]], source: str, *,
                     numbered_text: str | None = None) -> Iterator[tuple[int, int, int, str, str]]:
    """Yield line number, bounds, raw text and preview for ordered regex matches.

    finditer yields nondecreasing offsets, including zero-width matches.
    Count newlines only between consecutive offsets and extract each matched
    physical line once. A match at a newline belongs to the preceding line.
    """
    if numbered_text is None:
        numbered_text = source
    previous_pos = 0
    line_number = 1
    line_start, line_end = 0, -1
    line_text = preview = ""
    for match in matches:
        pos = match.start()
        line_number += numbered_text.count("\n", previous_pos, pos)
        previous_pos = pos
        if pos > line_end and line_end != len(source):
            line_start = source.rfind("\n", max(0, line_end), pos) + 1
            line_end = source.find("\n", pos)
            if line_end == -1:
                line_end = len(source)
            line_text = source[line_start:line_end]
            preview = line_text.strip()[:240]
        yield line_number, line_start, line_end, line_text, preview


def line_col(text: str, pos: int) -> tuple[int, int]:
    """Return 1-indexed (line, column) for character offset `pos` in `text`."""
    if pos < 0:
        pos = 0
    if pos > len(text):
        pos = len(text)
    line = text.count("\n", 0, pos) + 1
    last_newline = text.rfind("\n", 0, pos)
    col = pos + 1 if last_newline == -1 else pos - last_newline
    return line, col


def source_line(lines: Sequence[str], line: int) -> str:
    """Return a one-based source line, rejecting invalid diagnostic anchors.

    In particular, zero must not wrap to the last line as Python's negative
    indexing would. A bad generated coordinate means analysis is incomplete,
    rather than a finding whose evidence silently points at another line.
    """
    if type(line) is not int or not 0 < line <= len(lines):
        raise ValueError(f"Invalid source line {line!r} for {len(lines)} lines; analysis is incomplete")
    return lines[line - 1]


def format_location(base: Path | str, path: Path | str, pos: int, text: str) -> str:
    """Format path:line:col relative to `base` directory."""
    base_path = Path(base)
    file_path = Path(path)
    line, col = line_col(text, pos)
    try:
        rel = file_path.relative_to(base_path)
    except ValueError:
        rel = file_path
    return f"{rel}:{line}:{col}"


def find_block_end(
    text: str,
    brace_start: int,
    open_char: str = "{",
    close_char: str = "}",
) -> int:
    """Find the index of the matching close delimiter for a balanced block starting at or after `brace_start`.

    If delimiters are unbalanced or not closed, returns `len(text) - 1`.
    """
    n = len(text)
    if brace_start < 0 or brace_start >= n:
        return max(0, n - 1)

    idx = brace_start
    # If brace_start does not point directly to open_char, advance to first open_char
    if text[idx] != open_char:
        next_open = text.find(open_char, idx)
        if next_open == -1:
            return n - 1
        idx = next_open

    depth = 0
    while idx < n:
        ch = text[idx]
        if ch == open_char:
            depth += 1
        elif ch == close_char:
            depth -= 1
            if depth == 0:
                return idx
        idx += 1
    return n - 1


def skip_ws(text: str, idx: int) -> int:
    """Advance `idx` past whitespace characters in `text`."""
    n = len(text)
    while idx < n and text[idx].isspace():
        idx += 1
    return idx


def extract_statement_region(
    text: str,
    start_idx: int,
    *,
    newline_terminates: bool = True,
) -> tuple[str, int]:
    """Extract next statement or brace-delimited block region starting at `start_idx`.

    Returns `(region_text, next_index)`.
    """
    idx = skip_ws(text, start_idx)
    n = len(text)
    if idx >= n:
        return "", n

    if text[idx] == "{":
        end = find_block_end(text, idx)
        return text[idx : end + 1], end + 1

    semi = text.find(";", idx)
    newline = text.find("\n", idx) if newline_terminates else -1

    if semi == -1 and newline == -1:
        return text[idx:], n
    if semi == -1:
        end = newline
    elif newline == -1:
        end = semi + 1
    else:
        end = min(semi + 1, newline)
    return text[idx:end], end


def iter_ndjson_lines(lines: Iterable[str], source: str = "") -> Iterator[dict]:
    """Parse NDJSON records, skipping blank and malformed lines.

    The NDJSON sinks are written by this process and by helper subprocesses,
    so a truncated final line (disk full, an interrupted run, a helper killed
    mid-write) or a byte replaced during a lossy decode makes one line
    unparseable. `json.loads` in a list comprehension turned that into an
    unhandled JSONDecodeError traceback with no report at all, even though the
    severity counters — which decide the exit code — are tallied during the
    scan and never come from this re-read.

    A skipped line is announced on stderr with its source and line number so
    the loss is visible rather than silent; everything else is returned.
    """
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as exc:
            where = f"{source}:{line_no}" if source else f"line {line_no}"
            sys.stderr.write(
                f"[ubs_core] skipping unparseable NDJSON record at {where}: {exc}\n"
            )
            continue
        if isinstance(record, dict):
            yield record


def parse_ndjson_lines(lines: Iterable[str], source: str = "") -> list[dict]:
    """Collect parsed records when a caller needs an in-memory result."""
    return list(iter_ndjson_lines(lines, source))


def iter_ndjson(
    path: Path | str, *, encoding: str = "utf-8", errors: str = "strict"
) -> Iterator[dict]:
    """Read an NDJSON sink one physical line at a time.

    A missing or unreadable sink yields no records rather than raising: an
    empty sink and an absent sink both mean "nothing was written".
    """
    file_path = Path(path)
    try:
        with file_path.open(encoding=encoding, errors=errors) as stream:
            yield from iter_ndjson_lines(stream, str(file_path))
    except OSError as exc:
        sys.stderr.write(f"[ubs_core] cannot read NDJSON sink {file_path}: {exc}\n")
        return
    except UnicodeDecodeError as exc:
        sys.stderr.write(f"[ubs_core] cannot decode NDJSON sink {file_path}: {exc}\n")
        return


def read_ndjson(
    path: Path | str, *, encoding: str = "utf-8", errors: str = "strict"
) -> list[dict]:
    """Collect sink records without retaining its serialized text as well."""
    return list(iter_ndjson(path, encoding=encoding, errors=errors))
