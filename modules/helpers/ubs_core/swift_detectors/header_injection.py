"""Swift response-header values on the bounded shared dataflow frontend.

Selected bindings, local helper summaries and dominating String checks carry
CR/LF proofs to the actual header value. Unsupported dispatch produces a local
conservative-analysis diagnostic, and Location values retain the separate
redirect policy.
"""
from __future__ import annotations

from pathlib import Path

from ubs_core.swift_detectors._common import SKIP_DIRS, should_skip, source_line

RULE_ID = "swift.taint.header-injection"
CATEGORY = 6
TITLE = "Request-controlled value reaches HTTP response header"
SEVERITY = "critical"


def scan(ctx):
    from ubs_core.analyzers.taint_swift_traversal import selected_flow_findings

    project = ctx.project_dir
    root = project.resolve()
    base = root if root.is_dir() else root.parent
    paths = (Path(candidate).resolve() for candidate in ctx.files)
    selected = (path for path in paths if path == root or not should_skip(path, base, SKIP_DIRS))
    for path, lines, finding in selected_flow_findings(selected, 'header', decoding='ignore'):
        line_no = finding['line']
        vulnerability = finding['rule'] == RULE_ID
        yield {
            **finding,
            "category": CATEGORY,
            "count": 1,
            "title": TITLE if vulnerability else finding.get('title', finding['message']),
            "description": (
                "Reject both CR and LF, strip both characters, or percent-encode with a proven safe character set before writing response headers."
                if vulnerability else finding.get('description', finding['message'])
            ),
            "samples": [{"path": str(path), "line": line_no, "code": source_line(lines, line_no)}],
        }
