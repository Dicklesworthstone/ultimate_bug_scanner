# Native dataflow recovery checkpoint — November 22, 2026

## November 25 activation: three production correctness repairs

The JavaScript mixed-receiver repair is committed in
`35ec82cd254097deb291622d83bb66218ca3b8d8` (development version 5.5.153).
The Go native-copy repair is committed in
`e6c88dc076af7a00fb2722a39edc5eb9d055a49e` (5.5.154).
The Python TLS repair ships with this update (5.5.155).
These entries supersede the earlier statements that the three November 24
candidates remain inactive. Their original Beads and broader D6/release goals
remain open where their full acceptance is not yet satisfied.

### Delivered behavior

- **JavaScript:** object/scalar alternatives cannot justify destructive strong
  updates. `delete` and literal array-length writes retain real source flows
  through original objects, aliases, projections and selected helpers.
  Definite deletion/truncation still produces clean controls. Uncertain later
  projections retain explicit incomplete analysis.
- **Go:** native `copy` writes reach supported byte-slice backing storage and
  selected helper chains; copied-byte counts stay clean. Partial writes,
  overlap and reslices retain possible contents. Slice-length proof reads
  original rune text rather than lexer masks. Unsupported mutable alias
  histories cannot gain trusted buffer metadata through string conversions.
- **Python:** native TLS client/captured-callable identities distinguish
  Requests, HTTPX, aiohttp, urllib3 and SSL contracts from response objects,
  lookalikes and lexical shadows. Native scalar coercion and comprehension
  scope controls are preserved. The shared HTTP timeout donor is unchanged.

### Observed DSR evidence

| Area | Baseline and focused results | Public CLI results |
| --- | --- | --- |
| JavaScript | Baseline: 20 failed assertions in six methods. Fixed: 24 scanner cases and 40 actual Node witnesses pass; 89 adjacent heap tests and 40 recursive/budget controls pass. | All 23 module/runner JSON/SARIF, selection, suppression, cache/edit and partial non-reuse calls pass. |
| Go | Baseline: 19 failures and four errors across 14 methods. Final focused/cache cohort: 58 passed, three opt-in skips. Broader cohort: 462 passed, 30 skips, two native failures caused by a different executable named `go`; both failed native methods and the new compiled copy witness then pass with the actual Go SDK. Five independently authored probes pass. | 30/32 calls pass. One content runner JSON and one partial runner SARIF call exceed unchanged 45-second deadlines. |
| Python TLS | Baseline: 38 failed assertions across 19 source methods. Final TLS/unchanged-timeout/suppression cohort: 48 passed, four public opt-in skips. All three installed no-network Requests/HTTPX/aiohttp witnesses execute; 12 adjacent security/suppression methods also pass. | All 15 module/runner JSON/SARIF, category, cache/edit and exact suppression calls pass; no public skips. |

The Go timeout evidence does not establish a report-format bug. The first
timed-out case had correct completed module JSON, a recorded module duration
of 60,747 ms and no merged report yet. The corresponding SARIF module took
2,997 ms; later JSON modules took roughly 2–3 seconds. The second timeout
affected SARIF during another execution-service stall. A retry could not
obtain a process after transport disconnection. Keep both checks unresolved.

Source files were frozen and uploaded as GitHub blobs before the final outage:

| File | Git blob | SHA-256 |
| --- | --- | --- |
| JS analyzer | `2753625141a7b3b2a735f7dcdba46607910464b5` | `c13195fbb21593cda69f3288bfc6466b97ff1fa73872c74002ce183edacfcfe7` |
| Go analyzer | `94bb6393e734f8dd1c566b6955f9b51884d8c570` | `a78c608d87d3289eb129df92def746d4cbd2a34c199a6cb91ee1941dfc26d7cd` |
| Go tests | `89d819b807927d14a01d2ee4e3d4bdbdbedf2fd4` | `702c3e563017f15916010b7052d41f62cff2c56a1635ae5c85ceabbf28c6a9f6` |
| TLS detector | `0cae39f49070d8cac975dd74f5c053497b938d3f` | `9053b3fdbac7dca38d0fabaa983bc878c162ece3c5eff94c9a5cd520812e9115` |
| TLS tests | `2ed0775a8bbe93ff6cd9fcd4113e295de5300cc8` | `c1dfd29813c2fb9d9a0832a7c2592ed838b47699d88d31e351270617162082e6` |

Terminal public log SHA-256 receipts:
JS `4a18921dff5712dc8ff9288453858a7e19b3f0a6379adc0eca9e336515496971`;
Go `5b6fb3a7d000f8e259dde758788c40f015c156353b5983f282a1518e9509b56d`;
TLS `c79be81c87454b856dc54dcde0c7e53b01b4049e838a6a806a81e56e1f96e370`.
These identify observed logs; temporary-filesystem logs were lost when the
execution environment restarted and are not included in this document.

### Qualification limits and next concrete checks

The exact prescribed aggregate ShellCheck invocation was killed with exit
137. Serial ShellCheck of every module and script passed; the runner remains
an unmet lint gate. The strict JS changed-source self-scan returned partial
coverage with zero critical findings and 11 warnings, including unsupported
Python generator/LDAP/SQL analysis. Later Go self-scan and full-suite
invocations produced no completed result before ENOSPC/transport loss.
No passing full-suite, strict self-scan or release qualification is claimed.

Canonical pins were generated for the isolated public test trees. After
executor loss, their propagation was reconstructed from the unchanged
`scripts/update_checksums.py` algorithm and known frozen source hashes. The
reconstruction exactly matches the captured TLS runner, Python-module and
SHA256SUMS hashes, and all 15 original module hashes and the runner were
checked against their existing pins. Final pins include both
Go and TLS production changes. A fresh combined-tree execution remains
necessary; checksum reproduction is not a claim that the runtime gates ran.

Next work is to repeat the two original Go public methods under their
unchanged deadlines, run the canonical checksum validators and the full
DSR suite on the committed combined tree, and resolve the existing self-scan
coverage limits. Do not close the original Beads or D6 on this bounded
activation. No analysis budget, test expectation, deadline, incomplete-result
policy or release gate was weakened; no Actions workflow or release tag was
created.


## Status and scope

The execution environment became unavailable while implementing three high-value
dataflow repairs against `d6c529ee94ae565ed6b66724d558b2de98d400d2`.
GitHub remained accessible. This checkpoint preserves manually authored changes
and independently written probes; it does **not** activate an unfinished analyzer
or claim a completed repository/release qualification.

Production analyzer files, registered tests, version and checksum pins remain
unchanged. The candidate patches must be reviewed, applied and validated in a
working execution environment before activation. No GitHub Actions were used.

Read `docs/planning/PLAN_TO_REFLECT_AGENT_FEEDBACK.md`, the active checklist and
the authoritative Beads before continuing. Several open source-coverage beads
already have substantial implementations; these three gaps were reproduced on
the current implementation rather than inferred from stale task status.

## JavaScript: native Array.from mapper and copy semantics

Bead: `ultimate_bug_scanner-1b9j.6.16`.

On the unchanged analyzer, mapper-return and captured-state sources can disappear:

```javascript
const out = Array.from([1], value => req.query.html);
res.send(out[0]);
```

The inverse also misbehaves: a mapper returning a fixed safe string can retain the
input's taint. The candidate reuses the shared callback/heap engine for native
array iteration, live length changes, dense holes, two mapper arguments,
`thisArg`, optional mapping, saved native aliases, helper contexts, exceptions,
fresh outer arrays and borrowed element identity. Unsupported array-like,
custom-iterator and constructor protocols remain explicit incomplete boundaries.

### Preserved material

- `test-suite/patches/javascript-array-from-candidate.patch`: production and
  14 maintained regression methods. Base source blob:
  `d70808fb7607166eddc7a97891acd461ed27307d`; base test blob:
  `e058dc04b1740625f1b10aeb350238f38a346c4d`.
- `test-suite/patches/javascript-array-from-independent.py`: unchanged
  18-case exploratory corpus, with all native Node outcomes checked on baseline.
  Its exception records require inspection; exit zero alone is not an accuracy
  or completeness gate.

### Executed evidence before the outage

- Maintained baseline: 14 methods, 41 failing subcase assertions.
  DSR log SHA-256:
  `3611d9f557c07003b2399c8f99cc3a2dbb2cf639e0919a19e9a14908e2d0ff28`.
- Corrected maintained candidate: all 14 methods pass, no skips.
  DSR log SHA-256:
  `055dc3d4ba70988e5075b514aab232f7e330331865a4b743701875b158ea2d4e`.
- Independent baseline: 5 exact results, 13 incorrect complete results and zero
  partial results across 18 cases. These include both missed sources and false
  alarms. All 18 Node behaviors match their predeclared labels.
  DSR log SHA-256:
  `1943b731f809af321812a7aa39ead3f4b0b3c173e46341ad2df685798a96e278`.
- Full prescribed ShellCheck on the unchanged starting tree passed in 38.316 s.
  DSR log SHA-256:
  `7b7e51ecf6f6b1db4368353a2a6707e8f1030c4470e700b6cdd4a273213bde96`.

The runtime logs were in the disconnected workspace. Their recorded receipts
survived in tool output; the complete logs have not been recovered. Exact patch
forward/reverse replay against the fetched base was verified in tool memory;
this checks reconstruction and is not a rerun of Python or Node.

### Activation blockers

1. Review and fix mixed mapper alternatives, such as a selected function joined
   with `undefined`. A possible identity-copy path must not acquire the mapper's
   definite cleanup. This was identified after the focused pass and is not fixed
   in the archived tested bytes.
2. Replay the unchanged independent corpus. A candidate run was started but no
   completed result was recovered; no candidate accuracy total is claimed.
3. Run adjacent JS heap, callback, module and work-budget tests through DSR.
4. Exercise real module and runner JSON/SARIF, exact locations/severity,
   selection, suppression, cache invalidation and retained findings on partial
   scans. These checks were not completed.
5. Refresh canonical nested checksum pins and development version only after
   the candidate is complete. Run the prescribed integrity, self-scan and suite
   gates; retain existing failures without weakening budgets or expectations.

The parent D6 and release self-scan beads remain open.

## Python: lazy filter(None, stdin) contents

Bead: `ultimate_bug_scanner-1b9j.6.17`.

The unchanged analyzer certifies the following source flow complete with no
finding:

```python
import sys
eval(next(filter(None, sys.stdin)))
```

The candidate reuses native iterator ownership and consumption tracking for
text, buffered and raw stdin. It preserves clean lazy handles separately from
consumed content, native callable aliases, supported helper factories, loops,
comprehensions, next and list/tuple consumers. Unknown predicates/protocols and
uncertain resumption remain explicit boundaries.

Preserved material:

- `test-suite/patches/python-stdin-filter.patch`: exact tested source and ten
  maintained regression methods, including the outstanding failed assertion.
- `test-suite/patches/python-stdin-filter-receipts.json`: original recorded DSR
  receipt fields, source blob identities and recovery limits.
- `test-suite/patches/python-stdin-filter-independent.py`: unchanged 17-case
  independently authored exploratory corpus with native Python witnesses.

Executed evidence:

- Maintained baseline: ten methods, 54 failing assertions.
  Log SHA-256:
  `fd61157adf49aebb846141d8db9693f179260a55f151bc49e6499fd3cc54edc3`.
- Candidate: ten methods, one diagnostic-label assertion failure; aggregate
  result remains failed. The uncalled symbolic-predicate helper correctly
  reports incomplete analysis, but its message names a native zip helper rather
  than filter. The other behavior, source, clean-control, retained-finding and
  native text/buffer/raw witness assertions pass.
  Log SHA-256:
  `0e5c02995662370b8f2795db3ac53a5c9d8d9079022fe4e3667ba1555fcb2610`.
- Independent baseline: 5 exact results and 12 incorrect complete results
  across 17 cases; all native outcomes match the predeclared labels.
  Log SHA-256:
  `e58c45fcc159226d75daa449ba02ac19d5d2207331c4d54bed4037367acbfe92`.
  No candidate replay is claimed.

Before activation, fix the filter diagnostic, implement native text/bytes join
consumption (currently explicitly incomplete), replay the unchanged independent
corpus and run the public/report/cache, adjacent and prescribed gates. Preserve
the original assertion; do not widen it merely to turn this receipt green.
Canonical pins and version have not been regenerated for this inactive patch.
The stdin-provenance, D6 and release-self-scan umbrella goals remain open.

Reconstruction was checked by exact forward/reverse application in tool memory.
Original full runtime logs were not recovered; the saved receipt fields are not
a replacement for them or for rerunning the final tree.

## Go: io.ReadFull and io.ReadAtLeast destination writes

Bead: `ultimate_bug_scanner-1b9j.6.18`.

The unchanged analyzer can report no findings and complete analysis for:

```go
buffer := make([]byte, 128)
io.ReadFull(r.Body, buffer)
db.Query(string(buffer))
```

The intended shared model must carry Reader contents into byte-slice backing
storage, preserve aliases and partial writes, and separate payloads from counts
and errors. Proven zero-length and invalid-minimum no-read operations must keep
their actual behavior.

Preserved material:

- `test-suite/patches/go-read-into-candidate.patch`: exact partial edits.
- `test-suite/patches/go-read-into-checkpoint.md`: detailed reconstruction,
  observed evidence and implementation instructions.
- `test-suite/patches/go-read-into-independent.py`: unchanged 18-case independent
  source probe.

The maintained baseline ran nine methods: 12 failed assertions and one error.
DSR log SHA-256:
`f23d9d734eb3212892f8ce96b821bb2caa21ab64a83dab30b5846717ae9778f6`.
The separate independent baseline produced 10 exact, one partial and seven
incorrect complete results; log SHA-256:
`7ac1fd7e2c99abc572bb1d720455498b3667651a683afae5dc82665553af1fb6`.

This candidate is **unfinished implementation**, not just pending qualification.
The native read-into transfer, destination backing-cell writes and helper-summary
integration still need implementation. The added scaffold has two identified
issues (nil recognition order and masked rune-literal lengths) recorded in the
detailed checkpoint. No candidate syntax or runtime test completed. The opt-in
real Go witness was written but not executed.

Finish those contracts, replay unchanged source and native witnesses, then run
real reports and existing affected suites through DSR. Refresh pins/version only
after functional completion and run prescribed gates. Keep the broader Go input,
D6 and release goals open. All 25 recorded manual hunks were checked against the
immutable base and the recovery patch replayed both ways in tool memory; this
does not establish that the unfinished candidate executes correctly.

## November 23 continuation — candidates remain unactivated

The starting revision was `b27c0dcc126a4181ca0766a69ed91cffb9ed305e`.
The workspace filesystem ran out of space, so the session copied its checkout
and DSR into a separate temporary filesystem without deleting the originals.
The execution service subsequently disconnected again. Interrupted launches and
missing receipts are not test passes. These commits preserve implementations
and regression tests for qualification in a working executor; the production
analyzers and integrity pins are not changed by the checkpoint commits.

### JavaScript Array.from

The updated `javascript-array-from-candidate.patch` applies to the starting
revision above. It includes the native mapper/copy implementation, 20 maintained
and opt-in public methods, evaluated-mapper identity checks, explicit incomplete
handling for mixed mapper alternatives, and native-member deletion tracking.
Saved native aliases remain distinct from later property deletion. The public
methods specify 16 format/selection calls and seven cache/edit/suppression/partial
calls; they have not run.

Static review also found that native Array.from probing must follow existing
SQL receiver dispatch. The final candidate preserves that dispatch order and
adds a bound/raw Drizzle regression. These review follow-ups were reconstructed
in tool memory after the disconnect, not applied or executed in the lost workspace.

Recovery objects: exact last authored snapshot patch
`6685704650bbc56dfd8029ed64f1693c9d9fa522`; reviewed final patch
`393101150245677e54b00a818438a3c90d7151fa`. Both target the immutable
base source/test blobs documented in the patch. Root independently replayed the
final patch forward and backward against those base files with exact equality.
That establishes patch reconstruction only. The candidate DSR run and unchanged
18-case independent replay produced no recovered completion; no new JavaScript
runtime pass, accuracy result, activation or release qualification is claimed.

Before activation, run the maintained and independent cases, the new public
methods and affected heap/callback/SQL cohorts, then regenerate canonical pins
and complete the original Bead's DSR gates. Keep `1b9j.6.16` in progress.

### Python native filter and join consumption

The updated `python-stdin-filter.patch` now targets `b27c0dcc` and includes
native text/bytes join consumption, typed scalar iterator contents and distinct
filter-helper obligations. The exact original diagnostic assertion is preserved
and now passes. The candidate's bound bytes-join receiver proof was corrected
after seven initial errors in the newly added binary-join cases.

A genuine DSR check of the authored candidate completed successfully: all 12
maintained/native methods passed (the original ten plus two join methods).
Receipt `py-filter-candidate-joins.Wr7iQYmK` recorded exit 0, 2,963 ms and
log SHA-256 `066770cf77c8666ae4d49617f2093164584fb2cac785c55384d6a84a14738d8d`.
The fresh unchanged-source baseline's raw unittest output recorded 66 failed
subcase assertions and two errors across those 12 methods; executor loss
interrupted its receipt serialization. The earlier failed candidate receipt
is preserved in `python-stdin-filter-receipts.json` alongside the passing fields.

The final combined patch additionally contains two unexecuted public methods
specifying 20 module/runner JSON/SARIF calls and seven cache/edit/suppression/
partial-nonreuse calls. Those additions are not covered by the 12-method pass.
The unchanged 17-case independent corpus and adjacent suites have not completed.
Static independent review found no concrete false-clean blocker in the native
filter/join paths; it supplied mixed text/binary helper-context and cursor-reuse
witnesses for the still-pending runtime qualification. Nested filters, arbitrary
predicates, opaque join receivers and uncertain resumption remain explicit
incomplete-analysis boundaries.

Recovery patch: `6dc3814e689dc61aef86ceb874b3888c9f3ce5e0`.
Source associated with the observed pass: `407278c2ad00577666272667e13b82da27c6666f`.
Maintained-only test snapshot: `103e986d6dcd3e2f0706fe7963bf3c752c802a64`;
complete test draft: `0534ea179a042417cc824c95f491e6817ef0e113`.
Root independently replayed the patch forward/backward against immutable base
files and matched the reconstructed source/test blobs exactly. Comparison to the
lost local files remains unavailable; this is recovery evidence, not an additional
runtime pass. Keep `1b9j.6.17` in progress until its original independent,
public, adjacent and canonical integrity/DSR gates are complete.

### Go native destination buffers

The updated `go-read-into-candidate.patch` targets `b27c0dcc`. It adds native
`io.ReadFull`/`io.ReadAtLeast` and selected `Read` transfer paths, backing-cell
identity, reslice/alias handling, no-read bounds, clean metadata, helper write
contracts and escape/closure boundaries. Ten original regression methods are
preserved and nine source/cache/public methods are added. This final combination
is unexecuted and unvalidated; it is not ready for production activation.

The fresh DSR baseline discovered ten original methods: nine executed, with 12
failed assertions and one error; the optional native witness skipped. Log SHA-256
`37a2e3a74821a882d8b84ccbd05c1112e572d3ed7c56740c69e507962aae0149`.
No candidate/native/independent/public test completion was observed.

Final combined patch: `636a11e95ac737b93cdf5c13d5090708bd5d215e`.
The prior successful-edit reconstruction is preserved by
`4bb8637c6f57bfc07fd4abb749148ab08671c3f1`; the later, originally unapplied
summary integration is preserved by `d4a93003da5f79b3dbd36a1897b2d1c0783e6d7f`.
Root independently checked exact forward/reverse replay of the final 45 hunks
against immutable source/test blobs. This does not establish Python syntax,
native Go semantics, final disk-byte identity or a passing DSR gate.

Before activation, resolve literal byte-length proof risks (Go hex/octal escapes,
raw-string CR handling and comments after trailing commas) and ordinary captured
buffer-index writes. Run the unchanged native/independent corpus and added
methods, affected Go suites, public reports and canonical integrity checks.
Returned helper-local buffers and captured buffer-header replacement remain
intentional incomplete-analysis boundaries. The detailed current checkpoint is
`test-suite/patches/go-read-into-checkpoint.md`; keep `1b9j.6.18` in progress.

## November 24 source review — mixed JavaScript heap updates

Bead: `ultimate_bug_scanner-js-mixed-heap-updates`.

The reviewed baseline is `34fcffa6744c4d15b0fc939b753ff29b31d9e599`.
Read the feedback plan, active checklist, reality-check bridge plan and current
Beads before selecting this work. Several older open beads already contain
substantial implementations; this candidate addresses a separate current
destructive-update defect.

The shared `write_property` path refuses strong updates when the receiver has
a scalar alternative. Property deletion and the literal array-length fast path
omit that same proof. For example, `const target=flag?box:0; delete target.html;`
can erase `box.html` in analysis even though the scalar branch leaves the
original object unchanged. Likewise, `target.length=0` can discard the original
array's tainted elements when the target might be a scalar. These are
source-traced predicted false-clean cases, not executed baseline results.

Preserved candidate:

- `test-suite/patches/javascript-mixed-heap-updates.patch`, Git blob
  `00a68981a6961c13d81ec39799ffa114fba46111`.
- Base analyzer: `modules/helpers/ubs_core/analyzers/taint_js.py`,
  blob `70f5bd3b0649718653829a61f25cc345fb48a704`.
- Base tests: `test-suite/quality/test_taint_js_heap.py`,
  blob `a849087682a0be68b9de139f0bee6bbf9db57432`.
- Two production guards reuse the existing scalar-alternative proof. Six
  maintained methods specify 24 scanner subcases and 40 optional Node witness
  calls: unsafe original/aliased/helper cases, projection aliases, honest
  incomplete projections after weak updates, and exact-target clean controls.
  Primitive length-write witnesses intentionally use ordinary non-strict scripts.

Root independently inspected the two update paths and checked every patch hunk
against the immutable source, including exact forward/reverse reconstruction.
That is text reconstruction only. No Python/Node execution, scanner baseline,
syntax check, DSR gate, ShellCheck, public CLI, cache or full-suite result was
obtained: this session exposes neither an attached computer nor an attachment
or DSR execution tool. GitHub Actions are forbidden by repository policy and
were not used. The production analyzer, version and canonical pins are unchanged.

Before activation, run the new methods on the unchanged and candidate sources
through DSR with Node available, retain the original recursive-clone controls,
and run the affected heap/scan-cost and real module/runner report, selection,
suppression, partial-result and cache checks. Refresh canonical integrity pins
and the development version only for the qualified production edit, then run
the prescribed checks without weakening existing limits or expectations.

This does not implement `Object.keys` shape refinement or close
`ultimate_bug_scanner-1b9j.6.22`, D6, or release qualification.

## November 24 source review — native Go copy and rune bounds

Bead: `ultimate_bug_scanner-go-native-copy`.

This candidate targets the unchanged production files at
`34fcffa6744c4d15b0fc939b753ff29b31d9e599`. The existing native read-into work is
already active there; this is a separate current destination-write gap, not a
replacement for that earlier implementation.

Builtin `copy` lacks a native backing-write transfer. A fresh clean buffer can
remain clean after copying native input into it, and the integer count can
inherit argument taint. Independently, `buffer_expression` reads slice bounds
from masked source, which rewrites rune literals as zero. Consequently a
nonempty reslice such as `buffer[:'\x01']` can be treated as an empty buffer and
hide real writes. These are source-traced predicted defects, not observed
scanner or native baseline results.

Preserved candidate:

- `test-suite/patches/go-native-copy-candidate.patch`, Git blob
  `d440b98692385963dc66a8021212529e954d6584`.
- Base analyzer: `modules/helpers/ubs_core/analyzers/taint_go.py`,
  blob `4a3d8bc9b9ec535d751c6a91716eeb82643b29df`.
- Base tests: `test-suite/quality/test_taint_go_decoding.py`,
  blob `812ab65bc8db5580375d66b5626d353828e13bcc`.
- Fourteen new maintained source methods and two public methods specify
  32 module/runner JSON/SARIF calls. The public methods use the existing
  `UBS_TAINT_E2E=1` gate. All are unexecuted.

The native transfer uses weak backing-cell writes, preserves aliases,
overlap and untouched suffixes, keeps the integer return clean, recognizes
builtin shadowing, and retains selected `[]byte` helper write summaries.
Proven empty operands do not write. Supported source proof is intentionally
bounded to established owned byte buffers, string literals, exact imported
`os.Getenv`, and supported native sanitizers/string conversions over proved
inputs. An arbitrary string parameter or a direct `r.FormValue` string is not
promoted to complete native support by this patch.

Independent review found and corrected several unsafe assumptions. Effectful
destination expressions remain incomplete because Go does not completely
order ordinary reads against calls. Missing buffer metadata is not proof of
an immutable string: untracked `io.ReadAll` byte slices and direct
`string(source)` conversions are refused. Existing captured slice-header
replacement remains incomplete, with findings reached earlier retained.
Escaped or borrowed targets and deferred/asynchronous copies also remain
explicitly incomplete. No existing test expectation was weakened.

The rune-bound repair uses masked text only to find delimiters and the original
source spans to prove integer values. Unsupported rune bounds therefore yield
unknown length instead of fabricated zero. Saved destination/source aliases
retain weak flows, and existing `io.ReadFull` receives a regression for the same
shared defect. Direct rune-bound copy destinations are still unsupported;
the candidate does not implement a general rune decoder or exact range model.

An inherited provenance gap remains outside this change: aliases of an
untracked `io.ReadAll` slice can lose contents before
`[]byte(string(source))` creates fresh owned metadata. The new copy handling
must not be described as proving the full ancestry of every owned buffer.
Keep that witness and D6 open for independent reproduction and repair.

Root reconstructed all five source and three test hunks forward and backward
against the immutable blobs, with exact equality, and independently reviewed
the implementation and regression expectations. That establishes patch
integrity only. No Python/Go execution, native witness, syntax check, scanner
baseline, public CLI, cache check or DSR result was obtained in this session.
The production analyzer, development version and canonical pins are unchanged.

Before activation, reproduce the defects, execute the new methods and native
witnesses through DSR, run the real report/selection/suppression/partial-result
matrix and affected Go cohorts, then refresh canonical pins/version and run
the prescribed lint, full-suite and self-scan gates. Keep D6 and release
qualification open; text reconstruction is not a substitute for these gates.

## November 24 source review — Python TLS native client identities

Bead: `ultimate_bug_scanner-python-tls-clients`.

The production baseline is `34fcffa6744c4d15b0fc939b753ff29b31d9e599`.
Its TLS detector misses a native Requests session call such as
`client = requests.Session(); client.get(url, verify=False)`. Existing
unscoped module/client sets also conflate response objects, unrelated receivers
and the different libraries' option contracts. These are source-traced predicted
accuracy defects; no executed baseline is claimed.

Preserved candidate:

- `test-suite/patches/python-tls-client-identities-candidate.patch`, Git blob
  `3d3c7433f05c2177c8fa0c095bfa4922075caecb`.
- Base detector: `modules/helpers/ubs_core/py_detectors/tls_verification.py`,
  blob `d55b6466d72c9ae5602e52f0cbba5ea0572fdc5d`.
- Base tests: `test-suite/quality/test_security_precision.py`,
  blob `d35e0b8a9acc9ec07edbfb2c91c4457fbf6970ce`.
- Exact reconstructed candidate source:
  `009234f11d8a0c39efb107d917fbb9536757866b`; full tests:
  `0dc8168c93759fac6dfa349bb5f424cd2c835002`.
- Twenty-four new methods: 19 source regressions, three optional native-library
  witnesses that stop before network activity, and two public methods specifying
  15 real CLI calls. The public methods use `UBS_RUN_TLS_RECEIVER_E2E=1`.
  No method or witness has run.

The implementation reuses the established `HttpTimeoutAnalyzer` native-binding
visitor and supplies separate TLS policies; the donor source is unchanged.
Native constructors create client identities, response values do not, and saved
bound methods retain their original identity after rebinding. The policy covers
Requests session calls/defaults, aiohttp request options, HTTPX client/transport
configuration, urllib3 certificate options, and native SSL contexts/factories.
Foreign imports, lexical shadows and arbitrary lookalikes do not gain a native
library's TLS contract.

Independent review corrected Python literal equality collapsing Boolean False
with numeric zero, including unary operations and both branch orders. Requests
`send(..., verify=None)` and `session.verify = None` preserve a disabling None
value, while ordinary `get/request(..., verify=None)` inherits the session
default. Those operation-specific paths have source and no-network adapter
controls. The Requests Session and HTTPAdapter implementations were inspected
to check this distinction. Class comprehensions now separate their first
iterable's class namespace from the body/later iterables; lambda varargs/kwargs
mask outer identities; literal-false while bodies are excluded while else
suites are retained.

The public tests assert actual module/runner JSON/SARIF sites and severity,
exit/status, category selection, file totals, cold/warm/edit cache counters and
exact rule suppression. Existing tests and fixtures are unchanged; new fixture
assertions require only real native configuration sites, excluding a previously
borrowed global receiver inside an unrelated function parameter.

Remaining bounds are explicit. Opaque `**kwargs`, arbitrary helpers/subclasses
and external TLS policy are unproved. Loop analysis is one pass, so native client
identity carried into a later iteration may be missed. Deferred/generator
consumption is not fully modeled. Later comprehension target names are not all
prebound before iterable analysis; for example, a later
`for requests in requests.get(..., verify=False)` can borrow the outer import
even though Python treats the target as a local and raises UnboundLocalError.
These issues remain open; the candidate is not whole-program TLS verification.

Root independently inspected the final source and tests, reconstructed both
patch hunks forward and backward against the immutable originals, and matched
the exact candidate blobs. Independent peers reviewed callable/argument capture,
library semantics, scope corrections and the public harness. This verifies
review and text reconstruction only. No Python syntax check, native witness,
scanner/public CLI, cache test, DSR gate, lint or full-suite execution completed.

Before activation, reproduce the misses and controls, run all new source/native
and public methods through DSR with dependencies available, and run the affected
TLS/timeout/security suites and prescribed full checks. Optional dependency
skips must not be counted as native evidence. Refresh canonical helper pins and
the development version for the qualified production edit. Until then the
production detector, timeout engine, version and integrity pins remain unchanged,
and the detector-quality and release umbrellas remain open.

## 2026-11-29: Mixed JavaScript array receivers (inactive implementation)

Bead: `ultimate_bug_scanner-js-mixed-heap-updates`. Immutable investigation
base: `d3c1d479d38d37d40a1d1e69598fdb024df5a624` (5.5.178).

The earlier delete/length repair is active, but native method dispatch still
has a separate false-clean path. Before executor loss, the ordinary JavaScript
helper completed with an empty finding list for:

```javascript
const a = [req.query.html];
try { (flag ? a : 0).fill("safe"); } catch (e) {}
res.send(a[0]);
```

The probe used `list(taint_js.run(RunContext(lang="javascript", files=[path])))`
on the unchanged source. When the scalar branch is selected, the call throws
and the original array still contains request input. This is a reproduced
helper-level miss; no module or meta-runner result was obtained for it.

The complete, unapplied implementation and regressions are preserved at
`test-suite/patches/javascript-mixed-array-receivers-candidate.patch`
(Git blob `474b238641596008aa05a8833a5155d908c520a3`).
Its base analyzer blob is `60717c2ffa9de19ff05ae91ec9c616cf9e631a62`;
its base test blob is `906022145856ef19a1ee2ae863d37d4f2a3a4f71`.
The patch was reconstructed from these intact GitHub files, not the partially
written local test file.

The candidate runs the known-array transfer on a separate state, joins its
writes with the unchanged scalar/absent branch, and reports uncertain native
dispatch as incomplete. It retains both prior taint and new writes/callback
effects. An exceptional state before argument evaluation preserves the path on
which nullish member lookup prevents a cleanup argument from running. The
abstract scalar flag does not distinguish every primitive from nullish values,
so that path is deliberately conservative and explicitly partial. Exact array
calls keep their existing transfers and limits. Both postfix recognizers also
admit `splice` and `copyWithin`, preserving their established return aliases.

The patch adds 11 methods to the existing `HeapTaintTests`: 80 helper subcases,
143 native JavaScript witness calls, and 16 real module/runner JSON/SARIF calls.
They cover scalar alternatives, absent fields, aliases, selected helpers,
callback effects, pre-argument throws, clean replacements, sink-specific
sanitizers, returned aliases, selected files, exact finding sites/totals and
partial status. Public catch blocks use `void error;` to avoid an unrelated
empty-catch warning; no suppression or existing assertion was changed.

Completed verification is limited and explicit:

- The original helper miss above executed before the host failed.
- Root independently ran all 143 corresponding native branch/control outcomes
  in the functions JavaScript/V8 isolate; all matched their expected results.
  This was not Node and did not execute the Python analyzer. A peer also
  checked the eight final postfix/alias controls independently.
- Root applied and reversed all six unified hunks in memory against the
  immutable source, recovering both original files byte for byte.
- Source review checked conditional updates and exception ordering and caught
  the initially missing postfix dispatch before this checkpoint.

The shared disk filled during test editing, and the execution host then
disconnected. A later execution retry reported no usable environment.
Candidate Python syntax, helper regression, Node, public CLI, DSR, lint,
self-scan and full-suite gates have not run. No passing candidate scan, release,
tag, or active behavior change is claimed. Production files, version and all
integrity pins are unchanged by this checkpoint; the bead and D6 stay open.

Before activation, run the new mixed-array and exact-array methods against both
the base and candidate through DSR with Node and ast-grep available; execute
the authored public method without skips. Run the adjacent heap, callback,
recursive-summary and cost cohorts, plus cache/edit/selection/suppression
checks and the prescribed wider gates. Preserve failed/incomplete results and
all original budgets. Refresh canonical pins and the development version only
for the qualified production change.

## 2026-11-29: Ruby captured arguments (inactive implementation)

Bead: `ultimate_bug_scanner-ruby-captured-mutations`. Investigation and patch
base: `d3c1d479d38d37d40a1d1e69598fdb024df5a624`.
Native Hash#store is already implemented on this base. The unimplemented
earlier-argument half of the captured-mutation bead has independently
reproduced unsafe and clean failures.

The direct `flow_findings_from_text(path, source, "path")` helper completed
with no findings when a later argument changed an earlier filename before
`File.read(path, replace_path(path))`, and when a selected helper received
`inspect_path(path, path.replace(params[:path]))`. The expected path sites
were line 6 and helper line 2 respectively. Conversely, starting with a
request-derived path and replacing it with `"fixed.txt"` in the later argument
still produced a finding at helper line 2. These are direct helper results;
no native Ruby, module or meta-runner observation is claimed.

The complete candidate is preserved, unapplied, in
`test-suite/patches/ruby-captured-arguments-candidate.patch`
(Git blob `a7fdf58df763d354f39633ca53e14c3e01a06b86`).
Its immutable source blobs are analyzer
`404f6e43a435f895c5853c625da57e8121a3406c` and tests
`e8b3059745bd1d7fbe4f3c391a5c46a2126c0a35`.
Applying it in memory reproduces candidate analyzer blob
`719e08dd42ddc5354d510e484b15ac83bb98330f` and test blob
`b4df20588765eeb61dcb52c1a0aaac02c1b5c6fe` exactly.
Root independently applied and reversed all 22 hunks and compared both full
candidate files to their GitHub blob readbacks.

Each earlier argument is retained under a private alias until later operands
finish. Mutable content follows that reference, while rebinding does not
substitute a different object. Keyword labels are kept outside mutable facts
and restored afterward. Literal splats preserve position and lifetime;
index-method calls use the same argument handling.

A small internal argument collection retains initial snapshots alongside final
values, including slices used by send/public_send forwarding and resolved
argument reconstruction. Ordinary calls use final values. Native process
classification keeps its original ordered snapshots but compares each operand
with its own final reference and includes both in incomplete-analysis evidence.
Review rejected using originals alone (a source can survive only in the
captured argument) and comparing every later argument to every earlier one
(unrelated joined values are not proof of mutation).

The source regression for the last-reference case is:

```ruby
slots = {command: 'printf'}
system(slots[:command], slots.delete(:command).replace(params[:command]))
```

The Hash entry disappears before replacement, but the first argument still
refers to that String. Companion cases cover forwarded calls, literal splats,
interpreter operands and keyword stdin. These cases retain the existing
explicit process-mutation boundary; the patch does not declare arbitrary
process layouts understood.

Prepared coverage adds 16 ordinary argument-flow cases, five process-boundary
cases with native Ruby witnesses, and one clean joined-argument process
control. Existing native and public test methods gain the relevant unsafe and
clean cases. Native witness stubs replace only terminal file/network/process
boundaries; they leave Ruby's operand evaluation and mutation intact. Existing
expectations and expected-failure allowances are unchanged.

Root and a second independent reviewer inspected the exact candidate, including
keyword preservation, nested splats, forwarding, per-position process evidence
and the five replaced test lines. No concrete source blocker remained. This is
static review, not candidate execution. Disk exhaustion and executor loss
prevented Python syntax, helper/native/public tests and DSR qualification.
The existing cross-helper clean-overwrite follow-up remains open.

Before activation, run the new and existing argument/process cases against
unchanged and candidate source through DSR, with real Ruby installed. Execute
the expanded native witnesses and module/runner JSON/SARIF tests without
counting skips as proof, including selected-file and retained-finding behavior.
Then run the affected Ruby/security cohorts, self-scan and prescribed full
gates, and refresh canonical pins/version for the qualified production change.
This checkpoint changes no active analyzer, active test, version or checksum;
the original bead acceptance and release blockers remain open.

### Python iterator provenance: reproduced, implementation still pending

The same unchanged base also loses native stdin contents through two
`itertools` adapters:

```python
import itertools, sys
eval(next(itertools.chain(sys.stdin)))
```

```python
import itertools, sys
eval(next(itertools.islice(sys.stdin, 1)))
```

Both completed the direct `taint_py._Analysis(ast.parse(source)).analyze()`
probe with no findings and no incomplete-analysis exception before the
executor failed. This is helper evidence, not an aggregate UBS CLI verdict.
The earlier environment/stdin/map work is already active; these are distinct
remaining adapters under `ultimate_bug_scanner-stdin-provenance`.

No Python implementation patch was written. The attempted regression insertion
failed before reading its target file after the executor disconnected. A
future implementation should reuse verified native imports, iterator ownership
and shared cursors, preserve laziness, and distinguish source contents from
inert stream/iterator handles. CPython exploration confirmed that `chain` and
`islice` stay exhausted after EOF even if the underlying StringIO is rewound;
the existing zip cursor cannot be reused without that distinction.

Keep these independent clean controls: `islice(sys.stdin, 0)` consumes nothing;
a bound SQL parameter is not an interpolated query; and
`list(chain.from_iterable([["fixed"], sys.stdin]))[0]` is definitely the literal
prefix, not request input. The unsafe first-element counterpart puts stdin
before the literal suffix. Finite prefixes, stream segments and suffixes need
separate cursor progress; a single optional-row flag must not let a consumer
skip guaranteed prefix values. Unknown bounds, replaced native identities,
custom iterators and callback-bearing adapters need explicit incomplete
analysis until their effects are modeled. The original umbrella acceptance
and release blockers remain open.


## 2026-11-29 continuation: JavaScript mixed array calls active

The reviewed mixed-array implementation and its 11 regression methods are now
applied to the production analyzer and maintained test file, on parent
`f63ec504acc27852b3427b62b2df733730312417`, with development version 5.5.179.
This supersedes the inactive status of the earlier November 29 JavaScript
checkpoint; the archived patch remains as provenance. Its six hunks applied
and reversed exactly against the unchanged base files. Final independent
review checked tuple construction, branch/exception snapshots, postfix
dispatch, returned aliases and public test helper contracts without finding
an additional source blocker.

The execution host briefly returned, allowing isolated checkouts and test-only
application, then disconnected again before DSR setup or candidate execution.
A subsequent execution attempt again reported no usable environment. The
earlier reproduced baseline miss and 143 matching JavaScript/V8 witness
outcomes remain the available runtime evidence; they are not candidate
analyzer, Node, public CLI or DSR passes. Python syntax, helper regressions,
public JSON/SARIF, adjacent suites, lint, strict self-scan and full prescribed
gates are still unrun for this change. The bead and umbrella work stay open.

The canonical checksum dependency graph was reconstructed in memory: edited
helper, common library, all 15 language-module library pins and module hashes,
module scaffold, runner tables and release manifest. UTF-8 SHA-256 calculation
matched known vectors, the three existing release-manifest entries, all 15
existing module pins and the existing common/JS/Ruby helper pins. The 371
common helper pins match the runner's corresponding entries; its only extra
helper is the common library itself. The tracked core inventory is unchanged.
All changed downstream digests were recomputed and the reconstructed graph
is idempotent. This is a structural/digest check, not execution of the
canonical verifier scripts or a full refresh of unchanged helper evidence.
No release tag or assets were published; the signed-release installation and
strict self-scan blockers remain open.


## 2026-11-29 continuation: Ruby captured arguments active

Development version 5.5.181 activates the exact previously archived argument
capture implementation and regressions. Earlier operands retain live object
references during later argument evaluation, including keyword labels, literal
splats, index calls, Hash storage, selected helpers and returned aliases. Native
process checks pair the original grammar snapshot with each operand's final
reference, retaining mutation evidence after its last public alias disappears.
A clean sibling join is not mistaken for a write to the captured operand.

DSR baseline tests reproduced 13 failures among 16 ordinary capture cases and
five additional false-complete process boundaries. All 16 capture cases and
both process suites pass with the candidate. The broader Ruby source cohort
completed 480 tests: 476 passes, three missing-native-Ruby skips and one unchanged
expected failure for cross-helper clean-overwrite precision. The actual
module/runner JSON and SARIF matrix passed all 56 invocations, preserving exact
findings, locations, totals, exits and selected-file isolation. Both canonical
checksum verifiers, runner syntax and whitespace checks passed on the integrated
50033f36 parent. No test deadline, assertion or analysis budget was weakened.

Observed log SHA-256 receipts:
- Source cohort: 70503e9b8955c2f391833b3dbe0e6fff1e3a6caec7bd4b6fb5036b4ab783beea.
- Public matrix: 3537f6284cdf604550488b2e906b871de3120596c0b9d64e867d8035846b4269.
- Integrity: 9b43acc7cf03d59c1ef676b1249aab2df02c47fde3ebfa5b393a51cf8c1fdc61.

Recovered production/test Git blobs are 719e08dd42ddc5354d510e484b15ac83bb98330f
and b4df20588765eeb61dcb52c1a0aaac02c1b5c6fe. Their SHA-256 values exactly match
the executed files, b54fa90cabcb53f127b3051d9a13d308eb0de3386cc12e9f61ccf29226ac7e2c
and 60ab7f81b9b4cf3d59eac175b168e07291b9b4a3611484fe3ebf54774e17cead.

A subsequent native Ruby 3.3.13 replay passed all four witness methods and
71 runtime observations with zero skips or errors. This resolves the three
native-runtime skips above: 26 argument-mutation observations, 28 constant
receiver controls and 12 literal-constant controls passed, as did five new
captured-process observations. Source, assertions and per-process deadlines
were unchanged. DSR log SHA-256:
78f0b07fc68a7d8006cfee785f867c6ecf732c2bacc566443890b9f759e04af0.

The prescribed aggregate ShellCheck invocation was killed with exit 137
(log SHA-256 5605a26d9ee725fd230c8e0f4b834fe8ef84de1e2adfdb84f4faa577bddf78cf).
The changed-source UBS scan did not produce a completed receipt before the
execution host disconnected. The unchanged expected failure, whole-suite
and strict self-scan qualification remain open. This
bounded activation does not close its bead or the release blockers; no release
tag or signed assets are published.

The incoming JavaScript mixed-receiver change 50033f36 was independently replayed
during this session without modifying its production helper. All 42 focused and
neighboring methods passed, including 80 scanner cases, 143 native Node outcomes,
16 public module/runner JSON/SARIF invocations and existing selection/cache/
suppression checks. Identical native witnesses were batched into nine Node
processes; sources, expectations and per-case deadlines were unchanged. DSR
log SHA-256 values are f9db1ec14f3d33f6788caedbd27e74c26b8992390cf33b4657adc3b16ba3e665
and 02d39a13f2fbea9ce602794de18176c2d62ea0c739c15a4b9c365b0454ae8b29.
This supersedes the earlier missing focused-runtime evidence, without asserting
whole-suite or release qualification.


## 2026-11-30: Python immutable-outer chain flattening active

Development version 5.5.184 adds native `itertools.chain.from_iterable` over
a proven immutable outer tuple. Supported native inputs retain text/binary
stdin provenance through aliases, selected helpers, loops and materialization.
Finite clean prefixes stay distinct from later input. Repeated sequence values
receive independent cursors; repeated iterator objects retain shared progress.
Captured constructor aliases retain native authority. Inner mutation, escaped
ownership, mutable/opaque outer producers and unsupported tuple transport
continue to report incomplete analysis instead of a complete-clean result.

The exact production helper is Git blob
`45527005ffd695374f9553bb6cb262dcf8342626`
(SHA256 `e5f4bfecec6d5c29dc22784a168cdfe0040b586832f99aa42fb1db267fdb245d`);
the final regression file is blob `c4991550f894c305ca9a7747bcac70caf886656d`.
The initial frozen 13-method cohort produced 28 unsupported-analysis errors
against the unchanged helper, then passed after implementation. The final
15 focused methods pass, including ten additional boundary cases. The complete
Python dataflow file passes 263 tests with 19 opt-in skips. The two new public
methods were separately enabled and passed all 19 module/runner invocations,
covering JSON/SARIF, exact sinks/counts/exits, selected-file isolation,
suppression, cache edits and partial-result nonreuse.

Independent review found no blocker. All 17 independent native observations
match Python; the corrected analyzer matrix matches 16 of 17 exact assertions.
The remaining idle-map callback case is explicitly incomplete under an existing
callable-lifetime boundary, with no invented sink; it is not a complete pass.
The original failed probes and their corrections remain in evidence blob
`63c75a6570e7eaca48d44adce5b63959d634e7c0`.

All checks ran through the genuine DSR quality-check function. Observed log
SHA256 values:
- Final 263-test cohort: `d1e858c3f05ee422abe41a21b97a6c2551a503e00e5f9e0f231af6cc1e6c01e0`
  (compressed full log/receipt blob `e4c847a0d2983b184e4ea680a1a2e83927ef9de2`).
- Focused 15 methods: `83899850ac758255e79ec314213a5bbbb3358d800f2189b9a1ac82d3dff5874f`.
- Public matrix: `8e30f0d3912c0d62ba716e2706d8d6edba3e51c8d8ab0d0b087040130523a102`.
- Canonical pin generation, both checksum verifiers and diff check:
  `75424d87a56a74623cdefbf1417e7f31ce27d99d06bcfb89b252c05c568278ae`.

The broader gates are not green. Aggregate ShellCheck exits 1 with SC2317
diagnostics on unchanged runner code (log `92ea6545f93cd255c097ab929a28ca12ccc9d21e5c2e1ac305605225ab9740ac`).
The prescribed full suite, run with the existing no-deletion guard, reports
missing Swift buggy/clean fixture pairs and later reaches the 120-second
external DSR deadline during unrelated Bash tests (log
`ad311a16def7c16cb08a166b81259aec3b032f4157cd427a5c367ba64c58f3ef`).
The changed-file UBS scan exits 2 with incomplete analysis, zero critical,
88 warnings and 1880 information findings; this is not a clean self-scan
(log `5a5266a8523968e75a0bfd3febb953c877164c746fb1c880ced1887ff890c731`).
No assertion, analysis budget or gate was weakened. The stdin umbrella,
strict self-scan and release blockers remain open; no release/tag is claimed.
