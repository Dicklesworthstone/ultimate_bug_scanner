# Native dataflow recovery checkpoint — 2026-12-02

## Activation update

The JavaScript correction is active on `main` in `fb3e9df`, and the Python correction in `7dd5b7b`. The checkpoint state and required continuation below are historical records from the earlier environment loss, not the current activation status.

Development version 5.5.227 also implements the Swift daemon cache correction described below. A retained external-fixture baseline reproduced stale clean reports; all eight regression methods then passed through genuine DSR with an unchanged source snapshot and no skips. The passing log SHA-256 is `90a41697dc38a995a8891e84279add5be270a361321101cdd143765705757ace`. Optional analyzer policy checks use subprocess protocol doubles; the real UBS regression confirms that a newly discoverable tool surfaces the ordinary scanner's scratch-retention failure instead of a cached clean report. These are scoped checks, not full-suite release qualification.

## Historical recovery state

This checkpoint preserves two implemented local corrections and their regression tests after the execution environment became unavailable. The patch files are **not applied to the runtime source**. They do not establish release readiness.

The work started from `c7922fe90e6e632c99473c1ab303f6c8740920bb` (development version 5.5.220) after reviewing AGENTS.md, the agent-feedback plan, the active TODO and the Beads graph. It addresses the detector accuracy/dataflow work under Epic D.

The patches were reconstructed from the exact manual edit transcript after host loss. Their recovered text could not be compared again with the inaccessible local files. Apply them to a compatible checkout, review the resulting diff and complete the outstanding checks before activating the changes.

## JavaScript: failed native array mutations

Patch: `test-suite/patches/javascript-mutator-contracts-2026-12-02.apply-patch`

Runtime target: `modules/helpers/ubs_core/analyzers/taint_js.py`.

The original analyzer could treat a failed `pop`, `shift` or `reverse` as successful cleanup and lose request-derived values. Frozen arrays throw before changing their elements; sealed arrays and readonly indexed properties can throw after partial writes. The correction uses the existing ordinary-property contract for the legacy `push`, `unshift`, `pop`, `shift` and `reverse` transfers. Unsupported contracts retain original and possible modified elements, including exceptional state observed inside catch blocks, and report incomplete analysis.

Ordinary mutable arrays retain precise transfers. Numeric return values stay clean. Empty and singleton reverse calls preserve their no-write behavior. The conservative readonly-length push case in the tests is explicitly a partial overapproximation, not a demonstrated native vulnerability.

Observed checks, run through genuine DSR:

- Original implementation: 17 failing assertions in the initial four regression methods.
- Initial candidate and unchanged neighboring controls: 21 methods passed.
- Final candidate after explicit exceptional-state snapshot relocation: six methods passed, covering 31 scanner cases and 30 actual Node witnesses.
- The first two aggregate receipts were invalidated by concurrent source movement. The final check reported success, but aggregate completion was not collected before host loss.
- The two public integration methods, covering 18 planned module/runner JSON/SARIF and cache/edit/suppression invocations, were authored but not executed.

Retained log SHA-256 identifiers:

- Baseline: `63a55fa091d147e1209f339c7c8b345cc894a1cb291cb8595aa796bd004c1ed9`
- Initial candidate: `91f49b74fbdd9f975382fb70dec6f2a30058704d5c2d0915a4a5ce0744305c89`

## Python: native itertools.compress

Patch: `test-suite/patches/python-compress-2026-12-02.apply-patch`

Runtime target: `modules/helpers/ubs_core/analyzers/taint_py.py`.

The original analyzer reported complete-clean outcomes for stdin passed through native compress into sensitive sinks. The correction preserves selected data through SQL, command, eval, XSS and SSRF analysis, along with native aliases, keywords, selected helpers, shared cursors, lazy evaluation and discarded-input callback effects. Selector taint does not become yielded-data taint.

A finite input bounds selection. CPython pulls data before selectors and retries inputs after StopIteration; compress does not have chain's permanently exhausted state. The correction preserves finite child cursor behavior and reports unsupported raw-stream retries, opaque truth protocols and mutations as incomplete. Exact native takewhile/dropwhile calls also become explicitly incomplete instead of silently losing provenance.

Observed checks, run through genuine DSR:

- Unchanged baseline: 13 methods produced 41 failing subcase assertions and three errors; the independent native CPython witness passed.
- Initial candidate: all 13 methods passed, including that native witness.
- The candidate's aggregate receipt was invalidated by concurrent repository changes. This is a scoped test result, not stable-tree qualification.
- Three additional source methods and two public methods were authored after the passing candidate check but not executed. The public methods cover 22 planned module/runner JSON/SARIF, selection, cache/edit/suppression and partial-nonreuse calls.
- The recovered unexecuted lookalike tests use list(...)[0] because their local functions return lists. The last inaccessible disk edit used next(list); the correction is native-valid but remains unexecuted.
- Independent static review found no additional blocker. Callback StopIteration/ValueError recovery and nested adapter oracle cases remain unexecuted.

Retained log SHA-256 identifiers:

- Baseline: `1ed87915726b2d5fa370a578a0d1f648990eff4a38ed20af6bb33dd52c00b27f`
- Candidate: `382efac87c3290dd9cbef1b05ddcbf54c4871d16bd3365b6591d2a665e0477e5`

## Required continuation

1. Apply one recovery patch at a time with the repository's manual patch tooling and inspect its exact diff.
2. Run its source/native tests, adjacent unchanged suites and authored public integration methods through DSR on a stable source tree. The relevant classes are HeapTaintTests in test_taint_js_heap.py and CompressedIteratorTests / RunnerIntegrationTests in test_taint_python_dataflow.py.
3. Regenerate canonical module/helper pins and SHA256SUMS using the existing scripts, and verify both integrity gates. The disconnected checkout's generated metadata is deliberately not included.
4. Run the prescribed lint, broader suite and changed-file UBS checks. Record real failures, partial analysis and skipped tests explicitly.
5. Commit each qualified runtime change directly to main. Follow the existing release policy separately; this recovery checkpoint creates no version or tag.

A third audit identified a possible stale Swift text-report cache path involving swiftlint, swiftformat, periphery and xcodebuild. Only test code and a design were prepared locally. The corrected external-fixture baseline was interrupted, and no daemon implementation was made. It remains unverified follow-up work.

The outage began with a full shared /workspace filesystem. The checkout was copied to available /tmp storage without removing the originals; the execution host then became unavailable. GitHub read requests were rate-limited, but its write tools remained available, permitting this inert recovery checkpoint.

## Recovery Git objects

The complete reconstructed patch text is also preserved as repository Git blobs: JavaScript `aa116d496c231705afe6d4046ddd0a4783a72d36`; Python `6169526b69fc7f3652c77b3faeae94d9780490a4`. These are blob identifiers, not commits. The corresponding patch paths above require a successful separate recovery-file publication.
