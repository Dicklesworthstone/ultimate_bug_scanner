"""ubs_core.py_ast — consolidated ast-grep rule-pack scanning (bead 0xjg.5).

Runs the single sgconfig produced by `ubs_core.py_rules.generate` (one
`ast-grep scan -c <config> --json=stream` invocation per path batch), parses
the stream once, and appends normalized records to the same NDJSON findings
sink the pattern/detector layers use. Replaces the legacy 51-per-rule `scan
-r` loops (text + sarif + summary histogram ≈ 156 spawns).

Suppression: invocation-local source indexes apply the shared lexical and
statement-interval policy to the exact diagnostic rule before counting.
`py.assert-used` stays suppressed in test/conftest files.

Counting: legacy counts EVERY rule bucket in totals (the pack ran outside the
category loop, CURRENT_CATEGORY=0); only `py.async.task-no-await` is
category-gated (it ran inside category 5 via run_async_error_checks) — that
mapping comes in through ``category_map``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

from ubs_core.external_tools import ast_rule_configs, scan_ast_config
from ubs_core.suppression import SourceSuppressions

_ASTGREP_BIN = "ast-grep"
_BATCH = 400  # paths per scan invocation (argv length safety)


def scan_config(
    config: Path,
    paths: Sequence[Path],
    sink,
    severity_overrides: dict[str, str] | None = None,
    ast_grep_bin: str = _ASTGREP_BIN,
    count_only: set[str] | None = None,
    category_map: dict[str, int] | None = None,
    skip: set[int] | None = None,
    errors: list[str] | None = None,
    custom_policy: bool = False,
) -> dict[str, int]:
    """Run one sgconfig over the path list; write sink records; return counters.

    Records already parsed from a failed batch are kept — a partial result is
    still evidence — but the failure itself is appended to ``errors`` so the
    caller can report the scan as incomplete. Issue #103: this layer used to
    swallow launch failures, timeouts and non-zero exits with `continue`, so a
    rule pack that never ran was indistinguishable from one that found nothing.
    """
    counters = {"critical": 0, "warning": 0, "info": 0}
    path_list = [Path(p) for p in paths]
    suppressions = SourceSuppressions("python")
    for match in scan_ast_config(config, path_list, errors, ast_grep_bin=ast_grep_bin,
                                 batch_size=_BATCH):
        rule_id, file_str = match["ruleId"], match["file"]
        if match["severity"] == "off" or (count_only is not None and rule_id not in count_only):
            continue
        if skip and category_map:
            category = category_map.get(rule_id)
            if category is not None and category in skip:
                continue
        rng = match["range"]["start"]
        path = Path(file_str)
        line_no = rng["line"] + 1
        raw_severity = match["severity"]
        if raw_severity in ("critical", "error", "fatal"):
            default_severity = "critical"
        elif raw_severity in ("warning", "warn"):
            default_severity = "warning"
        else:
            default_severity = "info"
        severity = (severity_overrides or {}).get(rule_id) or default_severity
        if severity not in counters:
            severity = "warning"
        if rule_id == "py.assert-used" and not custom_policy:
            name = path.name.lower()
            parts = [part.lower() for part in path.parts[:-1]]
            if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py" or any(part in {"tests", "test"} for part in parts):
                continue
        if suppressions.is_suppressed(path, line_no, rule_id):
            continue
        counters[severity] += 1
        message = match.get("message", "").strip() or rule_id
        sink.write(json.dumps({
            "rule": rule_id,
            "category_id": rule_id.rsplit(".", 1)[0] if "." in rule_id else rule_id,
            "path": file_str,
            "line": line_no,
            "col": rng["column"] + 1,
            "severity": severity,
            "message": f"{rule_id}: {message}"[:300],
            "suppressed": False,
        }, ensure_ascii=False) + "\n")
    return counters


def scan_all(
    rule_dir: Path,
    paths: Sequence[Path],
    sink,
    severity_overrides: dict[str, str] | None = None,
    ast_grep_bin: str = _ASTGREP_BIN,
    count_only: set[str] | None = None,
    skip_categories: set[int] | None = None,
    category_map: dict[str, int] | None = None,
    skip: set[int] | None = None,
    errors: list[str] | None = None,
) -> dict[str, int]:
    """Run every sgconfig-*.yml in rule_dir; aggregate counters and failures."""
    total = {"critical": 0, "warning": 0, "info": 0}
    for config in ast_rule_configs(rule_dir, paths, errors):
        custom_policy = config.name == "sgconfig-custom.yml"
        counters = scan_config(
            config, paths, sink, None if custom_policy else severity_overrides, ast_grep_bin,
            count_only, None if custom_policy else category_map,
            None if custom_policy else skip, errors, custom_policy=custom_policy,
        )
        for key, value in counters.items():
            total[key] = total.get(key, 0) + value
    return total
