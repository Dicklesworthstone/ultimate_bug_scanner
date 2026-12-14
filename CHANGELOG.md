# Changelog

All notable changes to **Ultimate Bug Scanner (UBS)** are documented in this file, organized by capability rather than raw diff order.

Versions marked **[Release]** have a corresponding [GitHub Release](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases) with downloadable artifacts (installer, checksums, SBOM, Homebrew formula). Versions marked **[Tag]** are git-only tags without published release assets.

Repository: <https://github.com/Dicklesworthstone/ultimate_bug_scanner>

---

## [Unreleased]

- Complete Kotlin analysis for local resource helpers with omitted default
  arguments and assigned `if`/`else` expressions (#247). Evaluate explicit
  arguments in caller order and omitted defaults in declaration order within
  the callee's parameter scope, including named arguments and trailing lambdas.
  Preserve resource ownership, side effects, and exceptional exits through
  defaults and forwarding helpers. Keep nested and multiline conditional
  branches together without swallowing an enclosing `else`, and preserve
  branch-local null facts and operator precedence. Invalid helper arguments
  remain explicitly incomplete.

- Follow proven native Python `argparse` command-line text through parser
  aliases, captured methods and selected configuration or factory helpers.
  Preserve separate Namespace fields, chosen defaults and constants, boolean
  controls, explicit trusted argument lists and `parse_known_args` leftovers.
  Literal parse failures stop the normal path. Unsupported grammar, custom
  conversions, mutable values and ownership escapes remain explicitly partial
  while retaining earlier findings.

- Track native JavaScript `Map` entries through typed primitive keys, shallow
  aliases, selected helpers, saved methods and ordered mutations. Keep clean
  overwrites, deleted entries, counts and ordinary object properties separate
  from stored input. Preserve argument effects and native receiver errors;
  unsupported iterators, ownership escapes and custom serialization report
  incomplete analysis instead of certifying unproved clean results.

- Track proven native Python `itertools.batched` identities through captured
  aliases and selected helper defaults. Preserve bounded lazy batches, shared
  child cursors, clean tuple positions, short and strict batches, and caught
  callback exceptions. Exact tuple-unpacking errors retain completed outer
  stores while stopping later stores. Keep opaque sizes, unsupported storage,
  changed backing, native overrides and raw-stdin retry behavior explicitly
  partial, retaining earlier findings.

- Follow native JavaScript `Object.assign` through saved and helper-returned
  callables, `.call()`, `.apply()` and `Reflect.apply()`. Preserve shallow aliases,
  ordered source writes, evaluated argument effects and nullish-target throws.
  Keep unsupported accessor, descriptor and adapter behavior explicitly partial
  instead of reporting an unproved clean result.

- Complete synchronous module-level Python `any()` / `all()` predicates over
  proven native text and current primitive loop values, including Path readers
  and captured string methods. Preserve short-circuit effects, retained opaque
  collections, and alias invalidation; native prefix/suffix predicates require
  proven receiver and argument producers. Keep saved generators and consumer
  replacement across loop iterations explicitly incomplete.

- Track native JavaScript `Object.groupBy()` callbacks, live array iteration,
  and shallow element aliases through grouped results. Keep clean groups,
  order, and lengths precise; preserve captured native calls and known
  `.call()` / `.apply()` / `Reflect.apply()` arguments. Unknown iterators,
  key coercions, and abrupt iterator closing remain explicitly incomplete,
  retaining earlier findings and tainted grouping keys.

- Preserve per-element Python taint through finite identity comprehensions over
  native `itertools.takewhile()` and `dropwhile()`, keeping clean siblings and
  collection lengths clean. Execute guaranteed finite input prefixes before
  widening `dropwhile()` callback effects over an unbounded stream, so definite
  cleanup is preserved without losing dirty-prefix or possibly empty input paths.

- Preserve JavaScript taint when native `Object.assign()` writes can fail on
  frozen, sealed, nonextensible, or readonly targets. Retain aliases, argument
  effects, and partial copies observed by catch blocks, and mark unsupported
  property contracts incomplete. Ordinary writable copies, readonly donors,
  and no-write calls retain precise behavior.

- Track JavaScript `Object.fromEntries()` through finite native entry arrays,
  preserving shallow object aliases, clean sibling properties, duplicate-key
  replacement, and `Object.entries()` round trips. Use current heap keys and
  invalidate their proofs after grouped or call-result mutations; unsupported
  iterators, coercions, and property protocols remain explicitly incomplete.

- Recheck Swift text reports when SwiftLint, SwiftFormat, Periphery, or
  xcodebuild is available, so external policy and build changes cannot replay
  a stale clean report. Snapshot optional-tool identities to reject reports
  spanning tool installation or replacement. Structured formats and scans
  without live Swift optional tools retain eligible daemon cache reuse.

- Model verified native `pathlib.Path.read_text()` results as strings in Python
  dataflow, including captured readers, `splitlines()`, and generator predicates.
  Preserve operand taint across sink domains and reject primitive-result proofs
  after reader, class, decoder, hook, namespace, or receiver mutation and escape.

- Preserve native Python iterator callback context in LDAP and response-header
  analysis. Consuming `map`, `filter`, or `itertools.starmap` no longer raises an
  internal argument error; sink-specific escaping and unsupported callback
  lifetime checks remain enforced, with earlier findings retained on failure.

- Preserve JavaScript array element identities through native `for...of` loops,
  including live element and length changes, destructuring, selected helpers,
  and abrupt exits. Retain tainted alternatives at unsupported iterator,
  property-contract and lexical-binding boundaries so apparent cleanup cannot
  hide a reachable vulnerability. Preserve explicit empty statement bodies so a
  semicolon loop or conditional cannot swallow the following statement's sink.

- Trace Python `itertools.starmap` arguments and callback effects when native
  iterators are consumed. Preserve lazy execution, shared cursors, argument
  positions, selected helper factories and sink-specific sanitizers; keep
  unsupported row mutations and custom iterator protocols explicitly partial.

- Invalidate daemon reports when an explicitly selected Python or ast-grep
  executable, a fallback PATH engine, or an installed tool-cache entry changes.
  Resolve relative tool paths from the served repository and refuse cache reuse
  for unobservable inputs while retaining the existing snapshot limits.

- Make uninstall previews read-only for either flag order and for
  `dry_run` in installer configuration. Show the planned removal before
  creating a work directory, taking update locks or touching installed files.

- Parse top-level C++ response-header concatenations in one pass. The SQL
  analyzer can now complete on this detector’s source at the default budget.

- Uninstall Claude hooks from the same Git project root used by setup.
  Preserve custom scripts and registrations, user-level settings, and
  symlinked hook directories when uninstalling from a subdirectory.

- Reuse the original Swift tokens when evaluating stored or inline closure
  bodies. This avoids repeated lexing during dataflow analysis and preserves
  source locations in nested strings and interpolations.

- Follow short-circuit and conditional evaluation in TypeScript null checks.
  A guarded dereference is reported at the first reachable use, including
  the right-hand side of a reassignment.

- Publish a combined report only after its findings and completion status are
  assembled. A report writer failure now produces an error and preserves an
  existing report and baseline.

- Preserve archive extraction checks when Ruby calls receive composed hashes.

- Trace environment variables expanded by Python `os.path.expandvars`,
  `posixpath.expandvars` and `ntpath.expandvars`, including byte strings and
  imported aliases. Respect each platform’s placeholder and escape rules.

- Track per-key values and aliases through native Ruby `Hash#merge`,
  `merge!`, `update` and `replace`. Report incomplete analysis when a branch
  can supply a custom conversion or a non-Hash operand.

- Trace Python’s original interpreter arguments and environment-derived
  executable search paths. An explicit mapping supplied to `os.get_exec_path`
  contributes its own values independently of the process environment.

- Follow Swift short-circuit evaluation in mixed `&&` and `||` conditions
  when checking request-derived paths, redirects, headers and outbound URLs.

- Use the staged copy of the default `.ubsignore` in `ubs --staged` so local
  edits to ignore rules cannot hide findings from a pre-commit scan. An
  explicit `--ignore-file` continues to select the caller’s policy.

- Preserve source locations in JSON, NDJSON and SARIF reports when workspace
  or source paths contain quotes, backslashes or escaped Unicode.

- Report Swift forced unwraps when a conditional nil check can fall through
  or its body only references an exit function.

- Reduce Python project analysis memory by sharing each import component’s peer
  table and releasing completed flow states after attribute-source lookup.

- Follow native Python `itertools.chain.from_iterable` over proven immutable
  outer tuples, preserving input provenance, clean prefixes, shared inner
  cursors and independent sequence iterations. Keep mutable outer iterables,
  escaped ownership and unsupported iterator storage explicitly incomplete.

- Trace native Python `itertools.chain` and `itertools.islice` through shared
  cursors, selected helpers, loops and list/tuple consumers. Preserve stdin
  text and byte provenance without contaminating definite clean prefixes,
  respect lazy slicing and permanent adapter exhaustion, and keep opaque
  producer effects and uncertain read recovery explicitly incomplete.

- Evaluate Ruby indexed-assignment receivers and keys before the right-hand
  side, preserving captured objects through aliases, selected helpers, blocks
  and parallel assignments. Keep writes made before exceptions while preventing
  stores after a helper cannot return normally. This restores missed path and
  header findings and removes stale-target false positives.

- Preserve mutable Ruby argument contents while later arguments execute, including
  keywords, literal splats, Hash-held values and selected helpers. Detect paths
  and URLs after those writes, keep genuine clean replacements precise, and
  refuse unresolved native process-operand mutations instead of certifying a
  stale executable, interpreter argument or stdin snapshot.

- Swift scans keep findings reached before a dataflow limit and continue with
  other selected files. The scan still reports incomplete coverage.

- Preserve JavaScript array taint when a receiver may instead be a scalar or
  absent value. Keep conditional native writes, callback effects and exceptional
  pre-argument state, and dispatch postfix `splice`/`copyWithin` through the
  existing array models. Exact array operations retain their established
  transfers. Uncertain native dispatch remains explicitly incomplete.

- Keep native Python text stdin and environment getter results typed through
  line splitting, generator checks, aliases and selected helpers, preserving
  downstream SQL, command and eval findings. Exact zero-size reads and bound
  SQL values remain clean. Custom decoding callbacks, arbitrary defaults and
  modified source namespaces retain explicit incomplete-analysis results.

- Audit exact PyPI versions from Poetry lockfiles, including disjoint versions and development groups. Unverified package origins leave coverage partial while public pins still contribute advisories.

- Use expanded argument positions for native JavaScript array bounds, including borrowed fill calls. Preserve findings on written elements and keep untouched elements distinct.

- Keep Swift forced unwrap findings when a nil check exits only a nested closure, loop, local function, or one conditional branch.

- Preserve native Python string elements through `split`, `rsplit`,
  `splitlines`, saved methods, selected helpers, indexing, slices and simple
  eager comprehensions. Supported generator consumers retain source findings
  and clean controls without an opaque-iterator failure. Shared list `+=`
  updates preserve alias provenance; mutation and aggregate storage revoke
  stale element proofs. Unknown protocols and unsupported iterator histories
  remain incomplete rather than gaining native execution authority.

- Add eight static Python LDAP regression cases for captured cells, tracing,
  suspended execution and traceback exposure, preserving incomplete analysis.

- Resolve native Python TLS client and saved-callable identities across scoped
  imports, rebinding, aliases and comprehensions. Requests, HTTPX, aiohttp,
  urllib3 and SSL retain their own verification-option semantics, catching
  unsafe native Session calls without attributing them to response objects or
  unrelated receivers. Preserve native literal coercion, rule suppression and
  report/cache behavior; the shared HTTP timeout implementation is unchanged.

- Track native Go `copy` writes through byte-buffer aliases, literal reslices
  and selected helper chains while keeping copied-byte counts clean. Preserve
  source flows across partial and overlapping writes, and stop masked rune
  bounds from falsely proving that a destination is empty. Unsupported mutable
  buffer histories remain explicitly incomplete through string conversions.

- Preserve JavaScript source flows when a `delete` or array-length write may
  target either an object or a scalar. Uncertain receivers no longer erase
  properties or elements reachable through aliases and helper calls; definite
  object deletion and array truncation retain their clean results. Public
  JSON/SARIF reports, suppressions and cache invalidation share the correction.

- Resolve native Go `os/exec.Command` and `CommandContext` through file-local
  imports, aliases, captured constructors and selected helper summaries.
  Executable and interpreter-program operands retain command provenance;
  ordinary arguments, context values and same-spelled custom methods stay
  separate. Unresolved callable alternatives, aggregate storage and computed
  invocations retain explicit incomplete analysis with reached findings.

- Trace native Python `urllib3.request` and `PoolManager` destinations through
  saved methods, constructors, helpers and selected cross-file calls. Distinguish
  URL operands from method/body/header metadata and preserve eager request
  behavior when response preloading is disabled. Unproved proxies, custom
  pools, mutable registries, option protocols and receiver mutations retain
  explicit incomplete coverage.

- Trace native JavaScript `Array.slice` through the shared array model.
  Selected ranges preserve sparse holes, copied outer slots and shared object
  identities across aliases and helpers. Safe excluded elements and array
  length stay clean; unproved bounds, species and property protocols retain
  explicit incomplete coverage. Public JSON/SARIF, cache invalidation and
  inline suppression use the same findings.

- Analyze Python LDAP injection with the shared flow engine. Proven
  python-ldap and ldap3 receivers select each API's actual filter and DN
  operands, including saved methods and paged-search extensions. Filter
  escaping and DN escaping remain separate proofs across helpers and joins;
  proven builtin set operations stay clean, while unknown receivers, changed native
  methods and analysis limits retain conservative or explicit partial results.

- Trace selected native and local Rust callbacks through helper summaries.
  Command constructors and input readers keep their callable identity across
  recursive/transitive forwarding and local wrappers while ordinary values
  remain separate for each caller. Unknown callback targets report partial
  analysis with any concrete findings preserved.

- Follow native JavaScript `Array.flat` through the shared array heap model.
  Depth conversion, sparse-hole compaction, repeated arrays, fresh outer
  results and shallow object aliases preserve exact supported output slots.
  Array/scalar alternatives, including logical assignments, keep uncertain
  positions explicit; unproved coercions, species, traversal and value
  shapes report incomplete analysis without dropping reached findings.

- Trace native Python `enumerate` over text and binary stdin using the shared
  iterator cursor and positional-row model. Payloads reach SQL, command,
  evaluation, HTML and URL sinks while generated indices remain clean.
  Aliases, saved next methods, loops, comprehensions and supported pure
  factories preserve provenance. Ordinary generic enumeration stays on its
  existing transfer path. Unproved EOF resumption, custom index protocols and
  unsupported iterator transport remain explicitly incomplete; finite zip
  companions still bound callable readers whose sentinel differs from EOF.

- Track saved native Rust command constructors and environment/argument readers
  through aliases, finite joins and supported helper returns. Function handles
  and integer address metadata remain separate from data read on invocation.
  Unsupported callable storage, indirect calls and escapes report incomplete
  analysis while retaining concrete findings reached before the boundary and
  continuing independent selected files.

- Follow native JavaScript `findLast` and `findLastIndex` callbacks through the
  shared array flow engine. Reverse traversal preserves captured writes,
  thrown values, live lower-index mutations, sparse holes and early stops;
  value searches retain the original selected element while index results
  remain clean. Unsupported callbacks and excessive sparse walks report
  incomplete analysis, preserving findings already reached.

- Fix JS/TS and Bash precision defects (#225, #226, #227) and harden read-only
  temporary cleanup (#228):
  - Enable `code_only=True` on `js.debug.debugger` so `"debugger"` inside
    JS/TS strings, template text, comments, and regex literals no longer reports
    as a critical finding while executable `debugger;` statements still report
    (#225).
  - Mask JavaScript/TypeScript regex literal spans in `ctcompare_js` via
    `javascript_lexical_views(..., mask_regex_in_source=True)` so regex literals
    such as `/authToken === expectedToken/` no longer trigger
    `javascript.ctcompare.unsafe_secret_compare` (#226).
  - Restrict the `bash.security.eval-variable` AST rule to `eval` commands with
    an actual variable or command expansion, and exempt single-variable
    `eval "$saved"` lines in both native and ast-grep Bash checks when the
    variable's sole reaching assignment in scope is a literal
    `$(trap -p <SIGNAL>)` capture (#227).
  - Make `ubs_remove_temp()` restore owner write permission on scanner-owned
    read-only temp paths before retrying removal, complementing `0ff4dc32`'s
    `#228` read-only workspace fix with an end-to-end read-only CLI regression
    test (#228).

- Resolve selected Python helpers that return native `any`/`all` predicates
  when their iterator and comparison inputs have proved builtin identities.
  Preserve exact primitive equality during native consumption and predicate
  boolean results through helper calls and ordinary `if` branches. Unproved
  producer lifetimes retain conservative branches; unobserved inputs, callable
  escapes and revoked native consumers
  remain explicitly incomplete, retaining independently established findings.

- Audit exact PyPI package versions from supported `uv.lock` files without
  resolving dependencies or building project packages. Check every locked
  version, including development dependencies and alternative resolution
  branches, and reconcile the auditor's report with the selected inventory.
  Keep unsupported origins, workspace escapes, unresolved manifest roots,
  missing pins and malformed reports explicitly partial while retaining valid advisories.
  Lockfile freshness is reported as unchecked.

- Pin default verified installations to the exact tag resolved from GitHub's
  latest release, and bind the authenticated runner's literal version to that
  selection before execution or publication. Reject unresolved latest aliases,
  signed payloads for another release, and ambiguous version declarations while
  preserving an existing installation.

- Keep release self-scans independent of developer scan settings. Disable
  automatic project policy, force the strict profile, and prevent ambient
  category skips, helper overrides, and file-size omissions from hiding source
  findings. Real native-scanner regressions preserve clean eligibility and
  reject each previously accepted omission.

- Preserve native Go JSON/XML decoder methods saved in variables or passed
  through selected helpers. Keep captured receiver identity, output-pointer
  writes, token payloads, buffered contents and error/metadata result slots
  distinct, including XML start-element attributes. Receiver-variable rebinding
  remains supported; receiver-object mutation, uncertain callable writes and
  delayed captures are explicitly incomplete. Source and actual JSON/SARIF checks
  cover exact findings, clean controls, retained prior findings, selection and
  suppression.

- Track Python callable/sentinel stdin iterators such as
  `iter(sys.stdin.readline, "")` through native reader aliases, selected helpers
  and lazy or eager consumers. Keep iterator handles and metadata distinct from
  yielded input, and require matching text/bytes EOF semantics before proving
  exhaustion. Unsupported producers, equality callbacks and unproved exhaustion
  remain explicitly incomplete while earlier concrete findings are retained.
  Source/native and actual JSON/SARIF regressions cover unsafe, clean and partial
  outcomes.

- Follow native JavaScript `Array.filter` callbacks through selected helper
  summaries. Preserve captured writes, throws, element snapshots and shallow
  aliases; compact sparse selections into fresh arrays and retain finite
  possible output indices for unknown predicates. Unsupported callback,
  species and property protocols report incomplete coverage.

- Gate release cutting on the complete generation-capable candidate and the
  exact staged Git tree. Refuse mismatched or absent runtime files before
  committing, and refuse tagging if a commit hook changes the validated tree.
  Candidate assembly can now read immutable Git refs or validate without
  writing files. Qualify default latest-release installs with real signatures,
  empty caches, offline scans, and immutable v5.5.26 refusal/upgrade controls;
  missing cryptographic or historical prerequisites fail strict qualification.
  The retained DSR release recipe also requires repository lint and test gates
  before signing and assembles artifacts from the release tag's exact tree.

- Preserve already established Go SQL-injection, XSS and command-injection
  findings when a later operation cannot be analyzed. Continue independent
  sink domains and selected packages, retain concrete initializer and closure
  effects, and keep the report explicitly partial with exit code 2. Incomplete
  helper summaries are never reused and partial scans never become cache hits.

- Track Python `urllib.request` destinations through native `urlopen`,
  `urlretrieve`, `Request` aliases/readers and default opener methods. Preserve
  URL provenance through helpers and closures while keeping request handles,
  bodies and metadata distinct. Custom URL conversion, subclasses, handlers,
  mutation and unmodeled callbacks report incomplete coverage. Source and real
  JSON/SARIF regressions cover unsafe, clean, suppressed and partial outcomes.

- Preserve native Go callback results through immediate and parenthesized
  function-literal calls, named returns and tuple arguments. Keep environment
  getters, payload/error slots, HTML-specific sanitizers, decoder identities and
  enclosing pointer writes distinct. Escaped closure-local pointers remain
  explicitly incomplete. Go scans now support retained scratch; unavailable
  compiled lifecycle and optional compiler phases report incomplete coverage.

- Track native JavaScript `Array.sort()` mutations through receiver aliases,
  returned arrays and selected helpers. Preserve sparse extents, optional slots,
  named properties and sanitizer domains. Custom comparator, object-coercion and
  unproved indexed-property effects report incomplete coverage. Source/native
  regressions and actual JSON/SARIF, selection, suppression and cache checks
  cover the formerly complete-clean misses.

- Model finite synchronous JavaScript `flatMap` callbacks on ordinary arrays,
  preserving callback inputs, sparse holes, one-level flattening, live element
  writes, object aliases, selected helpers and `thisArg`. Keep clean results
  clean; unresolved callback escapes, return shapes and property/species
  protocols remain explicitly incomplete.

- Track native Go `os.Getenv` and `os.LookupEnv` through import aliases, saved
  callables, selected helper arguments and results, and bounded scalar pointer
  or immediate-closure writes. Keep presence flags, inert function values,
  local lookalikes and sink-specific safe forms clean. Unmodeled callable
  container storage and argument-time replacement remain explicitly incomplete.

- Detect attacker-controlled request destinations through native Python
  `requests.Session` and HTTPX pooled clients, saved methods and selected helper
  returns. Resolve relative requests against `base_url` while keeping fixed
  absolute destinations and request metadata clean. Execute async requests only
  when awaited or scheduled and streams only on context entry. Custom transports,
  prepared requests, client mutation and unmodeled escapes remain explicitly
  incomplete instead of silently certifying a clean scan.

- Preserve Go taint through ordinary pointer assignments, explicit struct-field
  writes and selected helper output parameters. Track bounded field paths and
  actual pointer cells so value copies, rebinding, clean sibling fields and
  exact local resets retain their meaning. Unknown pointer alternatives cannot
  establish a strong reset, and field projections retain enclosing aggregate
  provenance. Native decoder writes remain weak; general heap/container aliases
  and promoted-field resolution remain outside this bounded model.

- Follow standard-input contents through native Python `csv.reader` and
  `csv.DictReader` rows, selected helpers and iterator consumers. Keep reader
  construction lazy, distinguish input-derived headers from fixed field names,
  and leave metadata and fixed input clean. Preserve valid parser alternatives
  when another option branch fails. Unresolved argument expansions, dialect
  hooks, reader mutation/escape and producer lifetime effects remain explicitly
  incomplete, including effects before an unused reader is returned.

- Track PHP environment values from native `getenv` and `$_ENV` through all
  seven existing security domains. Support named arguments, nullable/all-value
  getter forms and selected helper returns; `local_only` does not sanitize
  contents. Preserve possible map elements across scalar/array joins and simple
  early returns, while keeping metadata, literal replacements and domain-specific
  escaping clean. Invalid native calls and unresolved object, reference or
  exception completion paths remain explicitly incomplete.

- Preserve Python generator laziness when a proven local helper does not read or
  escape the generator argument. Evaluate the outer iterable and ordinary helper
  effects while leaving the unconsumed element, filters and inner iterables
  deferred. Resolve selected closed wrappers in their actual captured-cell
  context. Unproved iterators, object finalizers, callable mutation and escapes
  retain explicit incomplete coverage.

- Enable a qualified Go nil-pointer rule in ordinary scans. Report actual
  pointer dereferences reached from zero initialization, explicit nil values or
  nil-proven branches, with lexical scope, returning guards, pointer repairs and
  short-circuit conditions respected. Keep nil-safe receiver methods, map reads
  and unevaluated native expressions clean. Publish exact locations under
  `go.narrowing.nil_dereference`, including suppression, category selection,
  warning policy, cache invalidation and JSON/SARIF reports; broader legacy
  deep-chain and error-guard heuristics remain opt-in.

- Detect request-controlled PHP `Location` destinations with the native
  `php.security.open-redirect` rule and `php.redirect` category. Preserve header
  alternatives across branches and helpers, resolve native callable identity and
  named arguments, and distinguish fixed URL authorities and encoded relative
  components from attacker-controlled hosts. Unsupported header names and status
  controls remain incomplete. PHP scans also retain their actual workspaces when
  `UBS_KEEP_TEMP=1` is requested.

- Preserve native Go reader, JSON/XML decoder and HTML escaper behavior through
  selected package helper parameters and return values. Keep decoded destination
  writes and payload/error result positions distinct, carry decoder input across
  helper boundaries, and isolate HTML sanitization from SQL and command checks.
  Bound identity specialization independently of source traces; report exhausted
  specialization as incomplete. Retain unknown callbacks, captured sources and
  possible function-cell mutations, including mutations during return evaluation.

- Preserve Python SQL hashing effects through selected closure helpers and
  returned `set.update` methods. Read helper cells at invocation time, discard
  stale capabilities after definitive safe replacement, and report unresolved
  global/default bindings as incomplete. Mixed set/list alternatives cannot
  establish the ownership needed to hide a later query mutation.

- Analyze Ruby token randomness with lexical and binding information. Detect
  weak randomness even in variables named `safe_token` or `secure_token`, keep
  inert text and genuine cryptographic generators clean, and preserve random
  generator aliases across branches and method invocation timing.

- Support `UBS_KEEP_TEMP=1` for Ruby module and runner scans, including text,
  JSON, SARIF and generated rule files. Optional Ruby analyzers that cannot
  retain their scratch report incomplete coverage before they are launched.

- Prevent stored, deferred and goroutine Go closures from treating a captured
  local function variable as a permanently native sanitizer or reader. Preserve
  immediate calls, aliases declared inside the closure, stable package bindings
  and arguments evaluated when a deferred or goroutine call is scheduled.

- Report incomplete Python SQL analysis when a nonlocal helper with unresolved
  hashing/equality effects cannot be modeled, including captured callable
  defaults. A rejected helper model no longer silently discards a possible
  later `set.update()` mutation; successfully modeled constant defaults remain
  supported.

- Preserve taint carried by uncertain Go function values even when their call
  arguments are clean. Keep captured sources in reader results, decoder state,
  unmarshal and decoder destination writes, and unknown escaper results, while
  retaining definite native clean-result contracts and independent saved copies.

- Preserve Drizzle parameter binding when SQL templates are stored, aliased,
  composed, or returned by selected helpers. Keep raw SQL mutations and live
  nested references visible without sanitizing the original request value.
  Report custom SQLWrapper/getSQL protocols as incomplete instead of granting
  an unsupported complete result. Add exact unsafe/clean regressions and
  public JSON/SARIF coverage for retained queries.

- Preserve Java request-source flows through selected bodyless local getters
  across path traversal, redirects, response headers and outbound requests.
  Respect String versus numeric overloads, lexical type ownership and proven
  concrete literal implementations; invalidate receiver proofs across loop
  writes without discarding allocations recreated on each iteration. Add native
  Java dispatch witnesses and runner/module JSON/SARIF regression coverage.

- Model synchronous Python `any()` and `all()` generator consumption with exact
  short-circuit order, global/nonlocal writes, filters, nested clauses and
  exceptional completion. Preserve captured builtin identities and Boolean
  results without certifying replaced consumers, opaque truth protocols or
  finalizers. Add native runtime witnesses, unsafe/clean controls and public
  module/runner JSON/SARIF regressions.

- Distinguish Swift callable properties from unrelated member calls, including
  closure, named-function and native-function fields. Revisit only dependent
  function and capture summaries during taint analysis, while preserving
  invalidation for global writes and newly discovered callbacks. Keep all four
  policies, operation budgets and incomplete-analysis reporting intact; add
  nested-callback stress and stored-callable regressions. The large production
  SwiftUI timeout remains unresolved.

- Resolve Python `str.join()` from the evaluated builtin string receiver in
  SQL analysis, including aliases and selected generator consumers. Preserve
  receiver capture, generator writes and SQL provenance across later rebinding;
  detect injected separator text only when at least two joined elements are
  possible. Keep custom receivers and unresolved protocols incomplete. Add
  paired source cases, live SQLite witnesses and module/runner report checks.

- Trace selected Swift memberwise and explicit initializers through stored
  properties, nested values, reference aliases, and local decoding bodies.
  Model ordered switch cases, pattern bindings, fallthrough, switch results,
  and repeat-loop control flow in taint analysis, including mutation and defer
  effects. Run only the deferred cleanups reached before an early exit.
  Bound callback and call-context work while preserving unsafe alternatives,
  selected callable bodies, and writes to previously empty captured bindings.
  Keep unresolved initialization, pattern matching, and callable effects
  explicitly incomplete. Add paired security, adversarial, and work-bound
  regressions for issue #204.

- Report recovered Swift taint and resource-analysis limitations as partial
  scans with exit 2, retaining independently established findings. Diagnostic
  suppression and warning thresholds cannot turn a coverage failure into a
  successful receipt, and incomplete results do not populate the scan cache.
  Verify the unmodified franken_ocr snapshot and public JSON/SARIF/text outcomes
  without treating a conservative analysis limitation as completed coverage.

- Complete the Python dependency-audit correction for issue #207. Reject empty
  audited inventories even when pip-audit exits successfully; prefer PEP 751
  lockfiles over fresh project resolution and explicitly refuse unsupported
  locked inventories instead of auditing different versions. Preserve optional
  skips, partial-scan exit status, and retained security findings across reports.
  Add module/runner regressions and include optional-analyzer tests in the local
  test gate.

- Follow Drizzle `sql.join()` and `sql.fromList()` through copied outer chunks,
  borrowed mutable arrays, nested SQL references and selected helpers/modules.
  Preserve scalar binding, live separators, cleanup and argument evaluation
  order; support literal identifiers while keeping unknown dialect-dependent
  names, accessors, cycles and escaped arrays explicitly incomplete. Share
  opt-in exact call/value proofs with the lexical SQL detector so safe
  compositions lose false positives without hiding nested or independent raw
  execution. Add paired native, companion-detector and public JSON/SARIF cases.

- Analyze attribute-style ingress lists on ordinary and default AWS security
  groups in native HCL and generated Terraform JSON. Resolve selected local
  rule objects using the provider's required-field, null and primitive-conversion
  semantics; share classification with inline rules and preserve exact consumer
  locations. Retain proven exposure alongside unresolved rows, reject conflicting
  declarations, and bound module-wide rule and collection work with memoized
  conversions. Add independent paired cases and public JSON/SARIF coverage.

- Bind selected Kotlin SQL extension receivers through the existing JDBC
  function summaries. Preserve implicit and explicit receiver calls, local
  getter overload arguments, declared-type dispatch and API-member precedence.
  Keep captured prepared SQL separate from bound values, with paired source,
  shadowing and alias controls. Report unsupported nullable, generic and
  dual-receiver extension shapes explicitly instead of silently scanning clean.

- Complete Kotlin resource analysis for supported resource-free custom and
  cancellation catch handlers. Retain caught and uncaught control paths
  without inventing exception ancestry; carry unresolved hierarchy state
  through local helpers and callbacks, and refuse later ownership-sensitive
  operations. Preserve borrowed and closed-handle boundaries and findings in
  independent resource-owning functions, with native and public report tests.

- Preserve Swift reference aliases and receiver/helper mutations through
  constructors, casts, getters, and stored callbacks. Join every concrete
  getter alternative and carry actual captured/inout writes through selected
  helpers without replaying stale snapshots. Keep unresolved heap effects,
  polymorphic dispatch, and unsupported property accessors locally conservative.
  Preserve resource obligations when conditional callbacks lose an optional
  cleanup receiver, and respect ternary/Boolean/nil-coalescing execution.
  Add paired analyzer and public JSON/SARIF regressions while retaining the
  complete pinned franken_ocr production scan for issue #204.

- Analyze generated Terraform `.tf.json` configuration with the existing AWS
  ingress, S3 ACL, IAM policy-document and provider TLS checks. Discover compound
  suffixes in ordinary, direct and staged scans; share selected same-directory
  locals and resource identities across native and JSON files. Preserve ordered
  structural properties, typed interpolation, literal settings and exact JSON
  locations; reject duplicate expression keys and unsupported configuration.
  Bound composed expression depth, retain findings on exhaustion, and prevent
  numeric rounding or reference-shaped literal bucket names from inventing
  security proofs. Add independent native and real JSON/SARIF regressions.

- Tie JavaScript prototype-pollution safety to the actual receiver and key
  binding. Stop trusting sanitizer names or unrelated nearby validation;
  follow reassignment, destructuring and loop-carried request values to exact
  sink lines. Recognize bounded complete string-key guards and null-prototype
  receiver aliases, retaining dangerous stored keys through later copies.
  Keep shadowing, mutation, deep merges and unresolved calls conservative;
  retain findings on exceptional paths and before an analysis work limit.
  Bound receiver lookup to the current token instead of rescanning file prefixes.
  Add independent safe/unsafe source cases, Node witnesses and ordinary
  module/runner JSON and SARIF regression checks.

- Track mutable Drizzle SQL objects through aliases, selected helper calls,
  closures, and module boundaries. Preserve `append()` chunk-copy semantics,
  live nested SQL references, independent allocations, and argument evaluation
  order so later raw fragments cannot disappear before execution. Keep unknown
  wrappers, provider/property mutation, escaped objects, and non-scalar raw
  conversion explicitly incomplete without dropping independently proven sinks.
  Add paired safe/unsafe controls and real JSON/SARIF regression coverage.

- Analyze bounded Python comparison chains inside effectful `any()`/`all()`
  generators. Evaluate each operand once, preserve short-circuit mutation
  alternatives and SQL effects, and keep exception prefixes and nonreturning
  operands separate from normal continuation. Proven builtin comparisons can
  complete; unresolved overloaded comparisons and membership callbacks remain
  explicitly incomplete. Add paired detection controls and SQLite witnesses.

- Follow selected Elixir `Task.async`/`Task.await` and `spawn` callbacks through
  immutable captures, selected helpers and exact result aliases. Report SQL,
  path and redirect sinks inside workers and after awaiting their results;
  keep worker-only validation and failure separate from caller continuation.
  Preserve task ownership, single-reply consumption, lifecycle/File-result
  policies and explicit incomplete results for unsupported process dispatch.

- Resolve delayed Python reads in their actual lexical scopes, including
  nested comprehension targets, unpacked locals and stable literal bindings.
  Keep namespace authority local to connected modules and require proven
  consumer identity, capture retention and primitive truth testing before
  bounding a generator expression's lifetime. Reject unknown callbacks,
  mutable-member cleanup, metadata changes and stale alias provenance.
  Use explicit first-match loops for suppression marker and header searches.

- Require candidate qualification/signing and the Nix gate to succeed before
  the retained DSR/local recipe can push OCI images or move registry tags.
  Preserve the GitHub Release dependencies and default failure propagation;
  test publication ordering without executing GitHub Actions.

- Track bounded, read-only Python generator continuations: read supported
  globals on resume, retain argument/default snapshots, and share cursor
  exhaustion through aliases and returned methods. Preserve yielded heap
  aliases in direct loops only while an independent module root retains them.
  Reject unresolved delayed reads, frame/namespace mutation and capture
  lifetimes explicitly, retaining earlier findings and existing analysis limits.

- Resolve the supported C# string-conversion contract before propagating
  Dapper SQL values. Argument-taking and generic `ToString` extensions on
  commands, their properties or local aliases no longer inherit built-in
  conversion safety. Keep proven numeric formatting and BCL provider overloads
  complete; report custom or unresolved dispatch explicitly, with independent
  unsafe and clean regressions through ordinary JSON/SARIF scans.

- Verify both existing console advisories in the C# Dapper public acceptance
  tests when ast-grep is installed. Retain exact rule, location, severity,
  category and count assertions for the real module and runner output.

- Preserve Python hash-object identity through selected list, tuple and
  dictionary entries, nested aliases, copies, slices and captured methods.
  Track slot replacement, deletion, lookup defaults and in-place collection
  updates without contaminating unrelated public hashes. Keep branch, loop,
  exception and comprehension effects; report repeated-allocation ambiguity as
  incomplete while retaining independently established findings. Add independent
  unsafe/clean, real-hashlib and ordinary JSON/SARIF regressions.

- Analyze selected C# Dapper `CommandDefinition` execution with captured SQL,
  separate bound parameters, scoped API identities, local factories and value
  copies. Cover synchronous and asynchronous eager overloads, named arguments,
  and known buffering flags. Project `CommandText` and `Parameters` separately;
  preserve explicit incomplete results for deferred queries, unknown command
  policies, mutable fields, container projections and unmodeled argument writes.
  Add independent unsafe, clean, boundary and native JSON/SARIF regressions.

- Keep SQL reducer keys in their lexical scope and evaluate `sorted` keys
  after the generator has drained. Detect unsupported callback effects instead
  of certifying a shadowed generator local as a safe key. Support keyed
  `min`, `max`, and `sorted` over fresh lists of immutable values while
  preserving the original records' SQL provenance and exception prefixes.

- Follow saved Python SQL execution methods through local alias chains and
  straight-line reassignments. Bind SQL keyword slots and literal `**` mappings
  in evaluation order while keeping bound parameters separate from query text.
  Preserve captured application-method receivers, and report escaped or
  ambiguous SQL capabilities as incomplete without dropping known findings.
  Permit unrelated opaque reducers only when the complete SQL inventory proves
  literal statements; keep their results and cursor exhaustion unproven. Add
  paired sink, capability-escape, real SQLite, and public-report regressions.

- Preserve Python global, captured-variable and callable state on every
  reachable exception prefix. A later cleanup no longer erases earlier
  request-derived values from exception handlers. Keep scalar-state join
  optimizations and unsupported generator-analysis refusals unchanged; add
  exact-sink regressions with paired clean controls.

- Track Python secret comparisons through list, set, dictionary, and generator
  comprehensions, including nested iteration, filters, unpacking, and captured
  values. Keep comprehension targets and lambda bindings local while preserving
  outer walrus writes and mutations of captured hash objects. Respect operand
  evaluation order and loop backedges, and retain public checksum and structural
  comparison controls with paired regressions.

- Preserve C# redirect analysis when comments surround host allowlist literals
  or `Location` header keys. Ignore only lexical trivia, keep computed or
  dynamic host entries untrusted, and retain request-derived redirect findings
  at commented header writes.

- Distinguish C# comparisons from response-header assignments before trimming
  expression boundaries. URI guards no longer become fictitious heap writes,
  and real header writes remain detectable when their assigned value contains
  a comparison. Preserve taint and unsupported heap-write failures, with
  paired unsafe and clean regressions.

- Qualify release candidates before signing: check version declarations, the
  generation protocol, runner/service and runtime digests, and transitive
  dependency pins; stage a complete unsigned bundle without changing source or
  creating a tag. Add candidate and transaction regression gates to the retained
  release recipe, verify its Minisign signature with the published key, and
  include `verify.sh` and `minisign.pub` in its publication list. Document the
  required DSR execution path, production signing prerequisites, and explicit
  approval before tag or release publication. Reject unsupported prerelease
  version suffixes before the release cutter can scan or change any files.

- Reconcile the Swift corpus golden with scoped outbound-client analysis: the
  local `HTTPClient.get` fixture that only constructs `Data` is not an HTTP
  sink. Remove that one obsolete expected result (196 to 195); keep all emitted
  rule IDs and the five actual request-derived outbound findings covered by
  the existing paired fixture regression.

- Preserve secret provenance when Python `for` and `async for` loops bind
  iteration targets. Track literal tuple positions and starred iterable values,
  capture unpacking inputs before target writes, and keep public dictionary keys
  separate from secret values. Preserve public roles for same-name values without
  restoring hash proofs lost through mutation; retain the empty-iteration path
  after the loop and add regression controls.

- Preserve SQL execution reached through stable local helpers inside Python
  `any()` and `all()` generator predicates. Transfer actual query arguments
  into the helper body, retain the real execution location, and preserve
  short-circuit, empty-iterator and parameterized-query behavior. Keep
  unsupported callback effects incomplete and retain findings discovered
  before those effects; add independent SQLite injection and safe controls.

- Resolve C# header sanitizer receivers through declared fields and inherited
  members. Application values named `WebUtility`, `Uri` or `UrlEncoder` no
  longer impersonate framework encoders and hide request-controlled header
  writes; globally qualified framework APIs retain their safety proofs.
  Apply the same binding checks to string constants, comparisons and header
  extension calls, with independent unsafe/clean and public-report controls.

- Analyze C# response-header values with scoped request/response identities,
  aliases, branch-sensitive value flow and local helper/ref/out summaries.
  Require both CR and LF safety on the actual value; model CLR replacements,
  terminating guards and URL encoding without trusting helper names or fake
  framework types. Follow bound action parameters, typed headers and compound
  writes, detect controls reintroduced by interpolation, and report unsupported
  request-derived heap effects as incomplete while preserving known findings.
  Parse named binding-attribute arguments separately from parameter defaults;
  keep unrelated files out of request-flow parsing and classify unsupported
  source syntax as incomplete analysis. Cover source selection, suppression,
  JSON/SARIF/text and repeated cached scans.

- Analyze C# outbound destinations with scoped request/client identities and
  local helper summaries. Follow aliases, inherited HTTP clients, framework
  request accessors and bound action parameters; distinguish request bodies
  from destinations and require validation of the actual URI and allowed host.
  Keep unresolved dispatch and request-derived heap effects explicitly
  incomplete, preserve other findings, and prevent partial results from being
  cached as clean. Retain public rule IDs, source-owned suppression and exact
  sink locations, with native and public-report regression coverage.

- Prevent false-clean Python SQL analysis when generator reducers can invoke
  state-changing user callbacks. Check yielded value and lambda-key shapes,
  live captured cells, and reducer arguments; report unresolved comparison,
  arithmetic, property, indexing and truth-testing effects as incomplete.
  Preserve primitive and empty-generator behavior, follow selected builtin
  aliases/imports, and support SQL effects with positional or keyword sum
  starts. Add real SQLite callback witnesses and clean/unsafe controls.

- Stream Rust guard-analysis records in bounded batches of the selected files.
  Retain guard evidence beyond the former 16 MiB output limit and preserve
  selected-file fallback findings after malformed records or failed producers.
  Validate guard captures and byte ranges, keep excluded files out of fallback
  scans, and honor an explicitly configured ast-grep executable.

- Bind selected Kotlin Ktor call/request member properties to their actual API
  types across redirect, filesystem traversal, response-header and outbound-URL
  analysis. Follow request objects and extracted collections through aliases and
  supported local helpers; keep ordinary maps, local lookalikes, same-named
  methods and extension-only APIs distinct. Preserve input taint through unknown
  calls, report unmodeled request field initialization as incomplete, and retain
  existing rule identities and the separate JDBC analysis. Add independent
  source/policy regressions and native JSON/SARIF, selection, suppression and
  cache acceptance checks.

- Extend Terraform AWS scanning with unrestricted IAM identity-policy grants
  and explicitly disabled provider TLS verification. Decode literal JSON and
  bounded `jsonencode` values through shared locals; reject duplicate keys and
  keep conditional/deny policy interactions incomplete. Respect actual provider
  identity, aliases, primitive boolean conversion and secure optional defaults.
  Add IAM/TLS categories, scoped suppression, report/cache checks and bounded
  local/JSON expansion without executing Terraform or claiming deployed access.

- Resolve selected Java and Kotlin Servlet request sources by API identity
  across redirect, path traversal, response-header and outbound-URL checks.
  Follow arbitrarily named parameters, aliases and selected helper returns;
  recognize both Jakarta and Javax APIs and reject declared local lookalikes.
  Preserve tainted argument flow through unsupported getter overloads and keep
  existing public rule IDs and the separate JDBC receiver analysis.

- Add native Terraform HCL scanning for explicit AWS public SSH/RDP ingress
  and public S3 canned ACLs. Resolve selected literal/local configuration and
  same-directory bucket protections, distinguish conflicting or unknown inputs
  from clean scans, and preserve exact source locations and scoped suppressions.
  Integrate `.tf` discovery, project policy, JSON/SARIF/text reports, context-aware
  caching, explain metadata and verified runtime assets. This bounded AWS slice
  does not execute Terraform or claim deployed infrastructure coverage.

- C# SQL analysis models the culture-aware `TryParse` overloads as SQL-inert
  too (#171): `int.TryParse(raw, NumberStyles.Integer,
  CultureInfo.InvariantCulture, out var n)`, `DateTime.TryParse(raw, provider,
  DateTimeStyles..., out var d)` and `T.TryParse(raw, provider, out var r)`.
  Styles must be declared NumberStyles/DateTimeStyles constants, optionally
  combined with `|`, and the provider must be `null` or the invariant or current
  `CultureInfo`, `NumberFormatInfo` or `DateTimeFormatInfo`. The arguments
  must match a BCL overload of the receiver type, in its order, so a call that
  could bind to a C# 14 extension member is not taken as BCL. A provider or
  style passed in from elsewhere, `Dictionary.TryGetValue` and cross-file
  helpers still report incomplete analysis.

- Follow Python `functools.partial` through captured arguments, keyword
  overrides, helper returns, bound receivers and live closure cells. Preserve
  subprocess executable and interpreter-source roles; unsupported mutable
  partial objects, argument expansions and callback consumers remain incomplete.

- Propagate Python module-global assignments through normal and exceptional
  helper returns, including callable identities, object aliases and strong
  clean resets. Keep conditional writes and same-name local, class and
  comprehension bindings separate. Report incomplete analysis for unsupported
  foreign writes, global deletions and deferred global-write timing.

- Resolve native GZIP I/O and inherited metadata members before same-named
  Kotlin extensions, preserving genuine extension overloads. Carry closure
  through `use` and explicit `close`; later effects on unresolved borrowed
  backing aliases report incomplete analysis instead of a clean result.

- Track Kotlin GZIP stream ownership, including independent inflater/deflater
  cleanup, backing-stream aliases, nested wrappers and ownership returns.
  Preserve obligations on header I/O and invalid buffer-size failures;
  `finish()` leaves the stream open. Compression-only code no longer selects
  archive-entry analysis, while unresolved borrowed aliases remain incomplete.

- Publish primary reports atomically after rendering and writer completion.
  Protect selected source and comparison baselines from every report path,
  including symlink and hardlink aliases; preserve prior reports on early
  failures, interrupts and failed writers. Empty Git selections emit complete
  machine reports, and rendering or delivery failures remain exit 2.

- Track Kotlin socket streams as aliases of their socket and accepted clients
  as independent resources. Closing a socket or either stream invalidates the
  related aliases; getter and accept failures retain outstanding cleanup.
  Native socket members take precedence over same-named Kotlin extensions.
  Keep I/O exception subtypes reachable in catch handlers, preserving exact
  explicit throws and narrowed exception identities through rethrows.

- Track Kotlin stream ownership through standard buffering and character
  conversion wrappers. Closing a wrapper closes its backing resource;
  returning a live wrapper transfers ownership, while escaping from `use`
  retains the closed-resource finding. Model buffer-size and charset
  construction failures so cleanup must also cover the underlying stream.

- Analyze Swift response-header values with the scoped request-flow engine.
  Follow assignments, branches, helper bodies, aliases and interpolation;
  require both CR and LF protection on the actual value. Recognize bounded
  full-string stripping and safe percent encoding, reject name-only sanitizer
  trust, and retain distinct redirect/header obligations for mixed names.

- Refuse incomplete, failed, or contradictory baseline reports in `--new-only`
  scans before they can suppress current findings. Completion metadata is
  checked at report and scanner boundaries without buffering the report;
  legacy fingerprint arrays remain supported. Reject `--new-only` without a
  baseline before touching output files.

- Keep uncoded Cargo package-discovery errors visible as warnings when the
  native command succeeds; coded compiler errors and failed commands still
  block. Read cargo-audit's structured vulnerability and informational-warning
  fields instead of counting advisory URLs. Vulnerabilities, unsoundness,
  denied warnings and unclassifiable reports continue to block a clean scan.
  Configured advisory ignores or coverage filters report incomplete coverage
  rather than establishing an unfiltered clean audit.
- Run explicitly selected Rust Cargo manifests in their original complete
  workspace, preserving all formatter, Clippy, test and dependency checks.
  Filtered copies no longer turn omitted member manifests into false compiler
  and policy errors; changed or unmapped manifest/lock context remains partial.

### Python analysis and bounded reporting

- Model SQL execution in supported `any()` / `all()` generator predicates
  without treating the generator as an eager list (GH #201). Short-circuit
  exits retain their own SQL state, body failures close the cursor, and
  later iterations preserve taint provenance. Stable builtin aliases,
  generator aliases and nested predicates retain their binding semantics.
  Opaque callbacks, unresolved finalizer and heap/cell effects, shadowed
  builtins and effectful partial-cursor resumption still report incomplete
  analysis. Pure predicates over retained exact lists and tuples preserve
  the existing read-only behavior without releasing finalizable elements.
  Native JSON/SARIF regressions and independent SQLite witnesses cover the
  reporter's constant queries and security-sensitive counterexamples.
- Keep SQL binding and builtin-scope discovery compatible with Python 3.9,
  whose AST module does not expose structural pattern-matching node types.
- Reuse immutable SQL binding lookups and relevant callable-summary inputs
  so large Python modules complete without increasing taint work limits.
  SQL indexing scales its default allowance with input size under a fixed
  ceiling; explicit caller budgets and incomplete-analysis errors remain exact.
- Track temporary callable replacements through `globals()` item writes,
  updates and ordinary helper calls. Restored clean calls stay clean; dynamic
  keys and unsupported namespace escapes report incomplete analysis.
- Refuse namespace mappings stored in containers, objects or callable captures
  until those write effects can be modeled, while retaining ordinary containers
  and command findings through returned namespace mappings.
- Retain namespace-producing authority when a builtin or user factory is
  stored in an object field. Unsupported factory escapes report incomplete
  analysis and preserve observed findings; ordinary factories remain clean.
- Launch optional Python analyzers with the detected `uv` executable's
  `tool run` command, so a missing `uvx` companion does not break text scans
  or warm-cache summaries. Analyzer failures still report incomplete coverage.
- Honor plain-output requests in captured Python tools even when the parent
  forces terminal colors, retaining their full diagnostics and exit status.
- Build JavaScript finding-location indexes for the current reporting file
  instead of retaining every selected file's newline offsets during analysis.
  The original connected-component memory and finding checks remain unchanged.

### JavaScript precision (5.5.27)

- Playwright response predicates compare public HTTP methods and route paths
  without inheriting secret taint from unrelated variables with the same name.
  The model requires the actual test/page fixture binding and retains secret
  content comparisons, rebound receivers, shadowed constructors and unknown
  callback provenance.
- Computed equality reads using `==` or `===` no longer count as prototype
  property writes. Actual computed assignments and request-derived object
  merges remain critical.
- Paired incumbent/candidate checks cover 29 source programs; the actual
  CommunitAI authentication/voting test source no longer emits its 22 false
  critical metadata/equality diagnostics. These are precision corrections,
  not a calibrated security-coverage score.

### Fixed

- Self-updates and fresh installations prepare a complete authenticated runtime
  before publishing the runner (GH #199). Version-bound module generations,
  serialized publication, and a runner-digest lease preserve concurrent scans
  and the previous installation on download or verification failure. Explicit
  same-version updates and doctor repair verify the complete cache; recognized
  historical v5.5.3 contracts migrate without accepting arbitrary mismatches.
  Cron preserves the public verification key, cache location, and Bash path.
  Release manifest signatures are mandatory by default, and partial installer
  repair or scanner environment errors no longer report installation success.

- Repeated initialization calls to simple Python factories no longer create
  contexts for unrelated globals added later in the module. A conservative
  syntax proof restricts pruning to direct lexical reads, retaining relevant
  defaults, deferred child reads, explicit overrides, imported ownership,
  and broad incomplete-analysis recovery. The unchanged-budget regressions
  cover 10, 50, and 200 calls with unsafe, clean, and mixed captured values.
- Python factory-created functions and lambdas retain their own evaluated
  default values, references, and callable identities. A later safe factory
  call no longer overwrites an earlier tainted callback. Symbolic default
  inputs preserve summary reuse across concrete values; explicit overrides,
  mutable aliases, async/generator paths, header proofs, and incomplete
  factory recovery have exact-site regressions.
- Captured function and deferred-call values cache immutable hashes and
  compare shared subgraphs once per object pair, including evidence paths.
  Mixed capture nesting has an explicit finite shape limit with partial
  reporting and retained findings; ordinary call chains retain summary-based
  convergence.
- Python function setup no longer copies every closure name into every
  function. Lexical dependencies stay local; escaped-callable reads recover
  their required symbolic globals lazily, and incomplete-call alias recovery
  retains its conservative coverage. Function initialization probes required
  names instead of scanning the entire module namespace for every solve.
- Parallel Python detectors retain completed findings when a worker times out,
  exits abruptly, or emits a malformed/truncated response. An explicit final
  record is required for completion; incomplete runs still exit 2 and cannot
  populate successful cache entries. The private protocol uses UTF-8 even
  under ASCII or Latin-1 caller environments.

- Python taint and HTTP response-header analysis address the large-module
  budget regression in GH #198. Source-order fixed-point passes reuse module
  initialization only while their namespace, observed inputs, and evidence
  remain unchanged; declaration replay preserves defaults and class bindings,
  and active import cycles retain their conservative path. The header detector
  no longer has a separate fixed 250,000-expression cutoff.
- Python flow work is bounded both per source and cumulatively per function,
  including repeated passes and callback contexts. Positive-integer
  `UBS_PYTHON_FLOW_MAX_STEPS` and `UBS_PYTHON_FLOW_SCOPE_STEPS` overrides let
  callers pin those limits independently of `UBS_MODULE_TIMEOUT`. Exhausted
  functions no longer erase findings from independent functions; genuine
  limits still produce partial results, exit 2, and scope/location diagnostics.
  Interrupted summaries preserve observed container writes, return sources,
  and exception payloads through ordinary calls, aliases, awaited calls,
  generator completions, and previously completed callback contexts without
  trusting unfinished sanitizer guarantees. Recovery uses the remaining file
  allowance. Public synthetic 6,568- and 9,696-line
  modules check all 13 planted semantic findings and clean controls; a separate
  6,551-line module retains 13 planted header findings. Forced-limit regressions
  check partial reports with retained findings. The reporter's private inputs
  remain unavailable, so their exact findings have not been independently rerun.

- Python SQL builder wrappers retain unresolved return dependencies through
  assignments, branches and containers. Visiting a helper no longer certifies
  an unsupported inner query result. A separate closed string-shape proof
  keeps ordinary length operations clean while preserving callback checks
  and explicit incomplete analysis for unresolved SQL forwarding.

- Python SQL flow retains queries built inside invoked local execution facades,
  including helper returns and captured templates. Unresolved forwarding and
  SQL-bearing heap or closure writes remain explicitly incomplete, while
  proven primitive operations and real APIs' bound data remain distinct.
  A bounded lexical reachability solver reuses completed dependency proofs
  without increasing analysis budgets or caching live value state.

- Suppression parsing reuses immutable results for identical source text and
  language across detector instances. Each caller receives independent mutable
  markers and formatter metadata, so one rule cannot change another rule's
  suppression decisions. Reuse is bounded by entry, source-byte and retained
  object budgets; oversized inputs and parser failures keep their original
  behavior. A live 375-file comparison preserves every parsed interval and
  marker while reducing repeated parsing passes from about six seconds to
  one tenth of a second, with a small first-pass admission cost.

- Python SQL execution retains its API identity through stable import and
  module-member aliases, including keyword query arguments. Lexical shadows
  and verified plain replacements stay distinct. Conditional rebinding,
  captured aliases and mutated imported members remain explicitly incomplete
  when dynamic SQL reaches an unresolved callable; such calls cannot borrow
  the original API's parameter-binding contract.

- Python's SQL detector takes syntax evidence from literal strings and tracked
  values. Identifiers such as `call`, `select` and `update` no longer create
  SQL templates; interpolated SQL still produces the existing findings.

- Python SQL flow accepts generator-based `dict.fromkeys` with proven
  immutable primitive and tuple keys, including mixed and nested keys.
  Generator effects and the separately evaluated default retain their SQL
  provenance. Escaped lists lose stale element proofs; an immediate
  one-argument consumer can borrow a still-private list until exhaustion.
  Unknown hash/equality callbacks and unproved record keys remain incomplete.

- Python SQL analysis distinguishes ordinary data fields on a closed local
  application object from exports of the receiver. Local `execute` methods
  that maintain counters no longer become SQL sinks merely because they
  touch fields. Method replacement, descriptors, foreign receivers and SQL
  forwarded through fields remain conservative. Receiver captures in
  generators require a verified eager consumer; decorated or retaining
  consumers cannot inherit that proof.

- Local variadic process wrappers such as the `raw(*args)` example in GH
  #195 no longer force partial SQL analysis merely because of their name.
  The proof checks closed callable/import bindings, actual primitive
  arguments, and private instrumentation storage. Opaque SQL forwarding,
  exported closures, mutated imports, and file/path protocol callbacks keep
  their findings or explicit incomplete-analysis result.

- Python SQL flow preserves hash/equality callback boundaries when building
  dictionaries and sets. Custom keys that can change captured SQL state now
  produce explicit incomplete analysis instead of a clean result; findings
  from eagerly evaluated keys and values remain visible. Proven immutable
  primitive keys, including mixed tuple keys, retain complete analysis.
- Closed process-log helpers remain independent when a separate function
  contains unsafe SQL. Private log proofs check primitive stored values and
  every direct, aliased and identity-wrapped call; opaque objects, finalizers,
  exported callables and altered defaults cannot erase SQL effects.

- Python's I/O-in-loop rule checks that a candidate call actually repeats.
  Comments, loop-like identifier text, one write around a generator argument,
  and proven buffered EOF drains no longer produce performance warnings.
  Repeated I/O, uncertain stream ownership and cursor resets remain candidates;
  the existing project-wide threshold and suppression rules are unchanged.
  Structural filtering applies to native Python; notebook code cells and Cython
  keep their masked lexical candidates.
- Python's constant-time comparison analyzer resolves supported local
  structural fingerprints from their receiver and method body. The C# flow
  analyzer no longer needs a secret-comparison suppression for its state
  signature. Unknown signatures, secret-bearing records, mutable aliases
  and escaped receivers remain security findings.
  Secret evidence also survives branch joins, loop backedges and caught
  exceptions. Secret containers and chained comparisons retain findings;
  stable local unkeyed digest wrappers keep public checksums quiet.
- Python SQL analysis separates independent deferred helpers from reachable
  SQL effects, resolves bounded ordinary attribute-name tables, and checks
  local `execute` wrappers before treating their names as database APIs.
  Rebinding, namespace reflection, generator-key callbacks and unresolved
  SQL forwarding remain conservative. Escaped setter capabilities, stored
  instances, imported bound methods and opaque descriptors invalidate local
  method proofs; forwarding a record field preserves its SQL evidence.
  The Kotlin flow analyzer retains `run_statement` until receiver ownership
  is proven, and the PHP analyzer's four eager dictionary comprehensions
  remain until record-state writes have a sufficient heap proof. Restoring
  those workarounds must not hide callback-mediated SQL execution.
- Reassessed the 24 v5.5.26 release suppressions from GH #195: removed six
  I/O-loop markers and one comparison marker after detector regressions
  passed. Retained fifteen genuine high-parameter-count findings tracked by
  bead `8tqg`, the explicit descriptor-ownership marker, and the development
  JSON check's intentional-failure marker.

---

## [v5.5.26] - 2026-11-01 [Release]

### Known issues

The first five are in v5.5.3 as well.

- **Elixir scans can end partial (exit 2)** (#168). A public function that calls `apply/2,3`, or a file that runs SQL and passes a callback to a function the engine doesn't model, such as `spawn`, stops the SQL analysis. The report says `error: environment`, `reason: module-failed`, but there is nothing to fix in the environment. Findings are still reported, and `UBS_ALLOW_PARTIAL=1` returns the findings exit code.
- **C# scans can end partial (exit 2) on a `ref`/`out` call the engine can't resolve** (#171), in a file with a SQL sink: `Dictionary.TryGetValue`, the `TryParse` overloads that take number styles or format providers, and cross-file helpers. The report now says `error: analysis`, `reason: analysis-incomplete`, with the file and line. `MailAddress.TryCreate` and the two-argument `TryParse` family no longer end partial.
- **JavaScript and TypeScript taint analysis can stop at its work limit (exit 2)** (#177). The shape is many helpers called in sequence on one growing array. With no request source in that component, it now finishes, at 160 helpers in our rerun. With a request source in the component, 15 helpers finished and 40 stopped at `js.taint.command`. The report says `error: environment`, `reason: module-failed`, though the cause is the limit. Treat those results as partial, not clean.
- **A Kotlin `lazy { … }` or `= { … }` property that builds an outbound request from a class field scans as an ordinary initializer.** If a request handler later puts request data in that field, the SSRF is not reported and the scan says ok, as in v5.5.13 and v5.5.3. Java lambdas, anonymous classes and Kotlin `object :` expressions in field initializers report incomplete analysis (exit 2) instead. A narrower check is tracked in bead `ultimate_bug_scanner-tz17`.
- **`scripts/verify.sh` with no key fails on this release.** It defaults to keyless cosign, and this release has no keyless signatures, SLSA attestation or image signatures, because those need a GitHub Actions run and it was built and signed by hand. `SHA256SUMS` is signed with the project's minisign key, so set `UBS_MINISIGN_PUBKEY` first, as the README's integrity-first install shows.
- **Python scans can end partial (exit 2) on `dict.fromkeys` over a generator** (#195), in a file the SQL detector reads, when the keys aren't proven to be strings, numbers or `None`. A dict comprehension builds the same dict and scans clean. ubs's own self-scan, which `scripts/cut-release.sh` requires, hit this and a second detector limit in two of its analyzer files, which were rewritten without behaviour change. The self-scan also carries 24 rule-scoped suppressions, with a reason at each site: 15 `py.functions.high-param-count` (bead `ultimate_bug_scanner-8tqg`), 6 `py.perf.io-in-loop`, two of them matches on comment text, and one each of `python.ctcompare.secret_eq`, `py.io.open-missing-with` and `py.parsing.json-loads-no-try`.

### Added

- PostgreSQL SQL migrations now have a native bounded scanner for SECURITY
  DEFINER search-path hazards and PUBLIC execution privileges. It models
  overload signatures, grants/revokes, transaction publication and savepoints,
  preserves explicit incomplete states, and participates in ordinary selection,
  policy, incremental caching and machine reports. Independent semantic cases
  and native JSON/SARIF fixtures cover unsafe migrations and hardened controls.

- Elixir error handling now follows non-bang File results through local helpers,
  bindings, branches, matches and synchronous callbacks. Discarded or overwritten
  results produce `ex.error.unhandled-file-result`; correctly handled or returned
  results stay clean. Unsupported result consumers, deferred callbacks and module
  attribute storage report incomplete analysis instead of a successful clean scan.

- Opt-in `UBS_KEEP_TEMP=1` retains scanner scratch across static Rust, Python,
  JavaScript/TypeScript, and Bash scans, including error paths and helper spill
  databases. Unsupported languages and cleanup-capable build, auditor, update,
  and service operations refuse explicitly. Linux regression scans check real
  bug and clean controls under a kernel deletion guard and syscall tracing.

- Kotlin category 13 now follows request data into JDBC SQL execution, including Java synthetic properties, source-local helper summaries, SQL captured by prepared statements and statement-owned batch queues. Static SQL with actual value binding stays clean. Named arguments, literal defaults and multiline expression bodies retain helper flow; unsupported receiver and default semantics report incomplete analysis. JSON and SARIF retain source-to-sink evidence, and the SQL work limit participates in cache invalidation.

### Fixed

- The CLI contract check for `--rules` now takes the modules that honour the flag from the `--rules` entry in `modules/contract.json`. Every other module must refuse the flag as documented (exit 2, `--rules is unsupported for <module>`), so PostgreSQL SQL is checked against its refusal instead of showing as uncovered. The contract's `--rules` list now names Elixir, which already honoured the flag.

- File watching now observes active custom rules from project/environment policy
  and sgconfig rule directories, including internal aliases, so rule-only edits
  replace stale reports without expanding source selection. Cyclic source links
  report invalid input and resume after repair instead of stopping the watcher.

- Ruby path traversal analysis now follows proven `Pathname` receivers through
  filesystem reads, writes, directory operations and selected helpers. It checks
  both paths for rename/link operations, invalidates guards after path changes,
  and keeps non-path arguments and unrelated receivers clean. Independent unsafe
  and safe controls cover standalone and runner JSON/SARIF output.

- Java/Kotlin SQL analysis recognizes selected Spring JdbcTemplate/JdbcOperations
  and NamedParameterJdbcTemplate/NamedParameterJdbcOperations execution APIs.
  Scoped receiver identity and helper flow distinguish query text from separately
  bound values: parameters never sanitize a request-derived query. Genuine Spring
  SQL execution is excluded from HTTP sinks, while unsupported creator/callback
  forms retain an explicit incomplete-analysis result.

- Java/Kotlin archive extraction follows entry identity and extraction targets
  through scoped helper summaries, branches and supported iteration. Findings
  belong to actual filesystem writes, with source-to-sink witnesses; path
  construction alone stays clean. Containment checks must protect the same
  target under a trusted root, including roots passed through helpers. Escaped
  archive objects and unsupported analysis report incomplete scan status.

- Python header injection follows header names and values through scoped helper
  summaries and branches. Encoder identity, option values, CR/LF removal and
  dominating rejection checks determine safety; shadowed encoders, decoding,
  effectful guards and formatting that can reintroduce control characters no
  longer hide unsafe sinks. Unsupported candidate code reports incomplete
  analysis, and a structural sink filter avoids unnecessary whole-file flow work.

- Ruby archive extraction follows entry names through scoped helpers, aliases
  and branches to actual extraction and filesystem writes. Only validation of
  the selected destination proves containment; safe-looking names and unrelated
  guards cannot hide unsafe writes. Fixed destinations and archive names used
  only as file contents stay clean; unsupported archive operations report
  incomplete analysis.
- Python taint analysis deduplicates recursive context keys and preserves
  explicit callable overrides, preventing non-converging self-scans. Allow-list
  indexing and unchanged-global handling avoid repeated work; the whole-repo
  latency target remains open.
- Java/Kotlin SSRF checks follow request-derived destinations through local
  helpers, branches, reassignments and JDK request-builder aliases. Scheme and
  exact-host validation must protect the same URI/URL value; helper names and
  unrelated checks confer no safety. Request bodies and headers stay separate
  from destinations, builder copies and immutable requests retain their own
  state, and Kotlin annotated parameters are recognized as sources. Unsupported
  URI-template expansion and escaping builder state report incomplete analysis.
- Python file checks recognize explicit cleanup of raw descriptors when the
  same binding is closed immediately or by a guaranteed `finally` block.
  Ownership registration requires a visible, earlier standard-library import;
  unrelated, conditional and late cleanup imports cannot hide descriptor leaks.
  Conditional cleanup, rebinding and exceptions before close remain reported.
- Python taint analysis refreshes helper summaries when callable identities,
  aliases, heap facts or reachability change without new scalar taint. Temporary
  global callable replacements remain specific to their invocation even after
  restoration, and unpublished module namespaces do not create redundant call
  contexts. Syntax preparation also reuses each lexical scope walk.
- Ruby response-header checks track scoped values, helpers, aliases and branches
  through the shared flow engine. Safety requires actual CR/LF removal, verified
  encoding or dominating rejection; later concatenation and interpolation
  invalidate safety when they reintroduce controls. Local hashes and response
  bodies stay separate from header sinks, findings retain source-to-sink traces,
  and failed analysis reports partial results while preserving other findings.
- Java/Kotlin response-header checks follow actual values, local helper returns,
  assignments and reachable branches instead of trusting sanitizer names.
  CR/LF safety requires complete removal, URL-component encoding or a dominating
  rejection of both characters. Partial replacements, regex backreferences,
  Kotlin template replacements and later control-character concatenation retain
  findings; constant overwrites and verified safe values stay clean.
- Python SQL analysis transfers immutable nonlocal cells through private list
  helpers, including recursive calls and exception prefixes. Calls before a
  helper is cleared in `finally` retain the executed definition's identity;
  escaped callables and mutable cell aliases remain incomplete. Generator
  iteration over a copied slice preserves the original list's ownership.
- Regex import escape checks reuse the existing binding index instead of
  traversing the full source again; module-table and dynamic-loader escapes
  still invalidate regex result proofs at the same analysis limit.
- Python SQL analysis invalidates builtin return-shape proofs when reflective
  `getattr` calls can expose frame dictionaries, including computed names,
  expanded arguments, escaped callable aliases and explicit reflective
  attribute factories. Replacing `enumerate` through those dictionaries can
  no longer hide interpolated SQL values.
- Native Bash checks keep scanning after heredoc-looking text in literal output,
  assignments and command arguments. Quoted headers and trailing comments cannot
  hide later executable code; genuine redirections on the same line still
  exclude their data bodies.
- Python SQL analysis distinguishes read-only generator projections from their
  construction inputs and lookup indexes from selected values. Supported
  read-only streaming loops recheck late bindings on each backedge; unsupported
  deferred effects still report incomplete analysis.
- Read-only `next()` values, defaults, generator unpacking and reducer results
  retain SQL facts. Proved local builtin lists support eager `append`/`extend`
  and in-place concatenation. Unresolved list aliases report incomplete
  analysis instead of dropping values written through those aliases.
- Exact builtin collection shapes survive flow joins and project through
  dynamic, nested and starred unpacking. Collection concatenation retains
  risky contents without hiding SQL string construction after unpacking.
- Immutable tuple elements retain bounded nested shapes through private-list
  updates, indexing and unpacking. Empty contents remain distinct from unknown
  contents; recursively wrapped tuple types widen to a finite fixed point.
  Supported genuine standard-library regex matches preserve numeric offsets;
  shadowed factories, patched modules and escaped imports provide no type proof.
- Pattern matching keeps alternative branch stores separate and projects
  destructured captures from their elements. Proved local list pops preserve
  returned SQL facts without treating a truth test as an escaping alias.
- SQLite regression witnesses run test-authored programs in isolated child
  interpreters, preserve their actual results and retain failure diagnostics.
- Python SQL analysis retains findings discovered before an unsupported flow,
  then reports the original incomplete-analysis error. Canonical and standalone
  JSON/SARIF reports keep that evidence without returning a successful scan.
- Standalone SARIF reports retain module failure reasons, including failures
  omitted from a combined report's failure list. An error flag remains a failed
  invocation even when another status field says the analysis completed.
- SQL consumer resolution recognizes exception and pattern bindings that shadow
  builtins. Short-circuit generator consumers check captured helper effects;
  unresolved lexical frames and cursor changes remain explicitly incomplete.
- Stable same-file eager consumers retain yielded SQL values, return/finally
  results and callee sinks in an isolated lexical frame. Unsupported cursor
  retention, caller-heap writes and SQL-bearing opaque calls remain incomplete.
- Sealed self-recursive closures solve captured-list effects and return values
  to a fixed point under the existing analysis budget, including writes before exceptions.
  Sibling closures use their defining lexical cells and actual call inputs;
  an uncalled definition does not execute its SQL sinks. A later unsupported
  effect preserves already discovered callee findings in the partial report.
  Nonreturning recursive calls retain valid branch, handler and optimized-assert
  bypasses rather than hiding a reachable sink.
  List mutations during later argument evaluation refuse analysis instead of
  treating an earlier reference as an immutable value snapshot.
- Validated mutually recursive sibling closures use the existing summary
  worklist for shared-list effects and return values. Calls retain their real
  lexical owner and require every group definition to have executed. Escaped
  functions and unresolved shadowed cells remain incomplete. A caught exception
  preserves private-list ownership only when the callee's exit store proves it;
  actual escapes still revoke that proof.
- Constant-integer list `insert` and `__setitem__` writes retain SQL contents
  without changing previously captured scalar values. Escaping, reflected and
  unbound builtin-list mutator capabilities report incomplete analysis until
  their receiver effects can be modeled; they cannot silently certify a scan.
- Indexed assignment, annotation, augmentation and supported slice writes retain
  possible SQL contents in private builtin lists. Loop, comprehension and
  destructuring targets apply the same stores in Python evaluation order.
  Rebound or escaped receivers, generator-valued stores and mutations during
  iteration remain explicitly incomplete rather than hiding an unsafe query.
- Direct builtin `enumerate` keeps its integer index separate from yielded SQL
  contents. Mutable-builtin namespace access invalidates that shape proof.
  Sealed local closures transfer supported indexed-list writes without allowing
  a captured list to escape as another object's lookup key.
- Python frame dictionaries invalidate builtin index-shape and validator binding
  proofs: replacing a callable through `f_builtins` or `f_globals` cannot hide
  SQL carried by its return value, including aliased frame access.
- Help, findings merge, SARIF conversion and suppression load without importing
  the scanner registry. They preserve independently produced findings when an
  analyzer import fails; scans and self-tests still fail on that broken registry.
- Literal-string `join` and stable same-file helpers whose returns all construct
  exact builtin strings retain that shape during list-slice writes. Their SQL
  facts and call effects still apply. Decorators, replaced callables, generators
  and custom string-subclass iteration cannot inherit this proof. A single
  formatted value may preserve a subclass returned by `__format__` unless its
  operand is proved an exact builtin primitive. Supported local helpers are
  interpreted with their actual call inputs to retain returned text provenance.
- Exact builtin numeric arithmetic, unmodified builtin `len`, and sequence
  repetition preserve their result shapes and SQL contents through list writes.
  Repeated lists own their newly allocated outer storage. Builtin `enumerate`
  also retains integer indexes with positional or keyword `start`; custom
  arithmetic, opaque repetition counts and replaced length functions do not
  inherit those proofs. Eager call effects and existing analysis limits remain.
- Closed numeric list trees retain their primitive element types through
  tracked child aliases and supported numeric writes, appends and pops. This
  allows numeric parser-frame stacks to complete SQL analysis. Nonnumeric
  writes, unknown helper borrows and untracked alias exports remain explicitly
  incomplete; an escaped object cannot recover an earlier private type proof.
- Python SQL suppression uses statement-owned comments and exact rule ids.
  Marker text in strings, unrelated statements or another rule's scope no longer
  hides SQL findings. Valid multiline comments suppress their owning statement;
  suppression does not remove modeled effects or incomplete-analysis failures.
- LDAP receiver analysis distinguishes stable local builtin sets from directory
  connections and revokes that proof for rebinding and reflective mutation.
- Editor directory walks transfer descriptor ownership before closing the parent,
  so a reported parent-close error does not leak the newly opened child.
- Editor diagnostics retain a root-level module error as incomplete analysis,
  even when the producer reports `status: ok` and exits successfully. Available
  findings remain visible, and incomplete reports still require a valid ledger.

---

- Installed runners resolve JSON/JSONL/SARIF conversion helpers from their
  selected module directory, preserving findings when the executable and
  modules live in separate directories. Failed SARIF conversion exits 2.
- Clean React hook examples handle fetch rejections instead of dropping their
  promises. Strict JSON/SARIF clean-directory controls and buggy positive controls
  retain the dangling-promise warning and verify both formats.
- Checksum pins connect the already-committed Python SQL value-capture changes:
  evaluation-time argument snapshots, eager comprehension scope and writes, and
  lazy generator aliases with shared exhaustion. This does not complete the
  broader cross-language taint-engine work.
- Kotlin broad exception handlers now report swallowed cancellation when their protected code reaches a resolved `delay`, `yield`, `awaitCancellation`, or direct cancellation throw. Catch ordering, type tests, scoped aliases and reachable branches distinguish propagation from swallowing; ordinary synchronous handlers remain quiet. Captured writes cannot leave stale rethrow proofs, and explicit imports retain their actual Kotlin precedence. Direct Kotlin SARIF also records incomplete analysis as a failed invocation with its reason.
- Ruby request-flow analysis now resolves constant receivers through lexical namespaces, explicit root qualification, stable aliases and visible superclass constants. Namespaced helper calls retain their source and sink flow, while custom or overridden `File` methods cannot borrow built-in path-sanitizer proofs. Alias assignment order and both singleton-definition spellings preserve the actual receiver; uncertain rebindings and conditional definitions retain findings and report incomplete analysis.
- Ruby literal allowlists use the constant selected by actual lexical lookup. Nested or compact namespace scopes cannot borrow an outer constant's safety proof, and ordinary literal-array calls no longer become incomplete namespace calls. Conditional definitions, reassignments, selected singleton overrides and request-derived shared mutations remain explicit analysis boundaries.
- Java path-traversal analysis parses array initializers (`boolean[] flag = {false};`, `new String[] {a, b}`, nested initializers) as expressions whose elements carry data, so a file containing one no longer ends the Java module with exit 2 (#184). Multi-dimensional and C-style declarators (`String[][] m`, `String m[]`) now bind their variable instead of dropping the flow. Lambda and anonymous-class bodies, including those inside an initializer, still report incomplete analysis.
- JavaScript/TypeScript constant-time comparison analysis no longer treats a metadata member of a call result as the secret that flowed into the call. `result.type !== "success"` after `await WebBrowser.openAuthSessionAsync(authorization.authorize_url, ...)` is quiet, because a secret-sounding callee name or argument does not make the returned object's discriminant secret (#181, #185). Aliases of a secret (`result = authorization`), names that are also assigned a secret elsewhere, value members (`result.value`, `exchanged.accessToken`) and members read off the call expression itself are still reported.
- The C# ast-grep rule `cs-task-result-deadlock` now follows the same receiver classification as `cs.pattern.blocking-result`: a record's own `Result` property or a named tuple element is no longer reported as a blocking Task `.Result`, while Task/ValueTask and unresolved receivers (including a `.Result` on a later line than its receiver) still are (#169).
- SARIF `artifactLocation.uri` values are now RFC 3986 URIs (SARIF 2.1.0 sections 3.10.1-3.10.2), in primary locations and taint code flows. Absolute paths are written as `file:///...` URIs and relative paths as percent-encoded relative references, so a space, `#`, `?` or `%` in a file name no longer reads as URI syntax. Existing `file://` values are kept, the `permalink` property encodes its path once, and the module scaffold's own SARIF output does the same. Consumers that treated `uri` as a native path must decode it.
- C# SQL analysis models the BCL value-type `TryParse` family (`int.TryParse(text, out var n)`, and the same two-argument form on the other integral types, `bool`, `float`, `double`, `decimal`, `char`, `Guid`, `DateTime`, `DateTimeOffset`, `TimeSpan`, `DateOnly` and `TimeOnly`) as SQL-inert, so such a call in a SQL-bearing file no longer makes the C# module partial (#171). The input must be a string literal, `null`, a string-typed local or parameter, or a direct ASP.NET request read. Parsed request data keeps its provenance. Other overloads, named arguments, shadowed receivers and `Dictionary.TryGetValue` still report incomplete analysis.

- Native Go analyzer reports no longer stop at a 16 MiB aggregate output limit. `go vet` package and diagnostic arrays and `govulncheck` messages are read incrementally with bounded individual records. Valid diagnostics survive truncated, corrupt, oversized or failed output, and incomplete tool coverage remains explicit. A real 18.8 MB vet report now retains all 13,000 source diagnostics with exact locations.
- JavaScript writes to the unshadowed global `undefined` no longer suppress parameter defaults or erase unsafe data. Right-hand-side effects and assignment results remain visible; strict-mode writes preserve their exceptional exits through catch and finally. Local shadows stay distinct, and ambiguous global declaration environments report incomplete analysis instead of a clean result.
- C# null analysis no longer keeps stale guard proofs after captured helper writes, delegate calls, by-reference arguments or known accessor and disposal effects. Constructor writes to borrowed objects remain visible while fresh receiver fields stay separate. Nullable and reference-valued dictionary lookups require a value check; namespace-qualified bindings and exceptional exits keep their own state. Findings established before an unsupported scope survive in JSON and SARIF, including findings in later files, while the report explicitly marks incomplete analysis.
- JavaScript destructuring retains null, undefined and noniterable entry failures before defaults or function bodies can hide unsafe data. Default and bypass exceptions retain their separate stores; parenthesized templates remain strings, and parameter initializers resolve shadowed `undefined` in their actual scope. Unary `void` preserves operand effects while supplying a clean undefined value.
- External analyzer completion now accounts for inherited child processes, ignored child-exit signals, and native AST errors on stderr, including errors beyond the preview. Corrupt stream records remain recorded if consumption stops early; incomplete AST output cannot become a clean result through missing error collectors, inconsistent exit codes, or a prefilter failure.
- JavaScript calls capture spread elements before later argument effects, evaluate spread expressions once, and keep updates that later parameter defaults make to earlier bindings. Destructuring assignments also retain receivers returned by calls, including their computed-key effects, exceptions and DOM sink writes.
- JavaScript taint analysis preserves field identity through object and array destructuring in declarations, assignments and function parameters. Rest bindings are fresh shallow copies, defaults retain their ordered effects and exceptions, and member targets retain borrowed aliases and direct sink checks. Separate callers and clean sibling fields remain distinct.
- C# null-guard analysis follows scoped branches, assignments and actual exit targets, including constructors, accessors and braced callbacks. Comments, unrelated bindings and nested conditional exits no longer create false proofs; uncertain selected control flow reports incomplete analysis. The exception rethrow rule matches the active catch binding and respects callable and finally boundaries, avoiding recommendations that would replace unrelated throws or produce invalid C#.
- AST diagnostics and the ripgrep prefilter consume complete newline-delimited output with bounded record memory. Large Rust, JavaScript, TypeScript and TSX scans no longer stop at the former 16 MiB total-output ceiling; malformed records, tool failures and timeouts still mark analysis incomplete and retain valid diagnostics. Temporary output handles close on capture and consumer failures.
- JavaScript taint analysis preserves captured object identities in nested helpers, so writes and array mutations through unassigned object parameters reach their callers. Field-specific reads and definite cleanup remain precise, with separate clean and tainted caller controls.
- JavaScript taint analysis reuses scalar helper summaries inside allocating callers without copying unrelated heap state. Heap callers are revisited when those summaries change; captured objects and object arguments retain their contextual analysis.
- Components proven to contain no modeled taint source avoid unnecessary heap expansion. The proof checks every selected module using the analyzer's source patterns and parsed parameter origins; source-bearing components retain the same analysis and work limits.

---

## [v5.5.9] - 2026-10-19 [Tag]

Git-only source delivery; signed release assets and installed-tool upgrades are separate.

### Fixed

- Swift request-flow analysis no longer treats ordinary API `.write(...)` calls
  without an outer `to:` argument as Foundation file writes. Real file destinations,
  nested sinks, interpolation and request-derived values retain their checks.
- Swift comment tokenization uses explicit ordered appends, preserving newline
  offsets while allowing the Python SQL analyzer to complete its own source scan.

---

## [v5.5.8] - 2026-10-16 [Tag]

Git-only source delivery; signed release assets and installed-tool upgrades are separate.

### Fixed

- Python descriptor analysis recognizes adjacent `ExitStack.callback(os.close, fd)`
  registration inside branches and loops, and immediate ownership transfer to
  a resolved `os.fdopen` context. Leaks still warn when registration is conditional,
  the stack escapes, an intervening operation can raise, or `closefd` is false or
  unknown. Calling `.close()` on an integer no longer hides a descriptor leak.
  A builtin `open` context also owns the raw descriptor returned directly by
  its inline `opener`, while shadowed or unresolved owners retain warnings.
- Standalone Python SARIF retains every concrete finding's location and message
  by reading the complete findings sink instead of the grouped summary. Missing
  or corrupt evidence and failed SARIF conversion return an explicit error.

---

## [v5.5.7] - 2026-10-15 [Tag]

Git-only source delivery; signed release assets and installed-tool upgrades are separate.

### Fixed

- JavaScript logical assignments (`||=`, `&&=`, `??=`) retain the path that
  skips the right-hand side, so conditional cleanup cannot hide unsafe data.
  Scalar and property assignments share that flow. Throwing right-hand sides
  no longer erase the normal bypass; computed keys and receivers are evaluated
  before the split, and returned object aliases remain intact. This bounded
  analysis conservatively retains both paths rather than proving truthiness.
- Paired direct-analysis and public JSON/SARIF controls cover conditional
  cleanup, RHS sink effects, exception paths, receiver rebinding and aliases.
  Other inherited expanded JavaScript heap failures remain tracked separately;
  this repair is not a clean whole-suite qualification claim.

---

## [v5.5.6] - 2026-10-15 [Tag]

Git-only source delivery; signed release assets and installed-tool upgrades are separate.

### Fixed

- Swift lifecycle analysis follows `do`/`catch` exception paths, nested rethrows,
  and scope-exit `defer` cleanup. Filtered and typed handlers retain unmatched
  exceptions; catch bindings cannot discharge a same-named outer resource.
  Throwing branch/loop conditions also retain their exceptional exits.
- Request-flow and outbound-URL activation distinguish lexically bound native
  Vision requests from incoming web requests. Unknown or shadowed bindings,
  actual request members, upload filenames and unsupported captures remain
  conservative; no source files, rules or severities are excluded.
- Unshadowed process-exit primitives terminate Swift guard failure paths.
  Argument effects are still analyzed, and user-defined replacements do not
  acquire a false non-returning guarantee.

---

## [v5.5.5] - 2026-10-15 [Tag]

Git-only source delivery; signed release assets and installed-tool upgrades are separate.

### Fixed

- Swift request-flow analysis supports identifier and wildcard tuple bindings in
  `for` loops, including nested tuples, lexical shadowing and `where` filters.
  Each component conservatively inherits the sequence's dependencies without
  borrowing another component's validation; request-object identity survives
  destructuring. This may overreport a clean sibling of a tainted component.
  Iterating request headers, query/parameter collections or content creates
  an untrusted element read, including scalar aliases and tuple components.
  Unsupported case, cast and optional patterns still fail closed.
- Collection `append(contentsOf:)` labels no longer activate unrelated
  file-reading analysis. Real file reads and request inputs, including nested
  reads in the appended expression, retain their analysis obligations.
- JavaScript nested default captures and heap completions retain their
  dependencies through recursive function summaries.

---

## [v5.5.4] - 2026-10-15 [Tag]

Git-only source delivery; signed release assets and installed-tool upgrades are separate.

### Fixed

- Swift request-flow analysis distinguishes filename argument labels, such as
  `IntentFile(filename: name)`, from untrusted filename values. Clean App Intents
  exports no longer activate unrelated unsupported closure analysis. Actual
  upload members, request inputs, interpolations, dictionary keys and ternary
  values retain their conservative source classification and fail-closed behavior.
- Malformed internal exclusion-policy JSON fails with an explicit scanner-policy
  diagnostic and retains its decoding cause; it is never replaced with an empty
  policy. Valid project-anchored exclusions retain their original scope.
- JavaScript taint summaries now widen recursive calls per recursion entry, so
  recursive interpreters converge without mixing unrelated callers' heap
  allocations. Adapted tryingET's proposed fix for #180, with regressions for
  recursive copying, deep cloning, shared mutations and clean caller isolation.
- Helper calls inside recursive summaries retain caller and call-site isolation.
  Escaping catch-rest and CommonJS allocations preserve their tagged identities,
  avoiding analyzer crashes and unrelated clean/tainted value mixing.
- Nested heap-returning functions capture unassigned formal parameters, fixing
  the related `get()` false negative. State inequality now includes heap and
  captured-cell changes when scheduling dependent summaries.

---

## [v5.5.3] - 2026-10-14 [Release]

### Fixed

- Python URL guards reject host allow-lists rebound by pattern captures, class/function definitions, exception targets or wildcard imports. These bindings do not have ordinary assignment nodes and could previously hide an arbitrary outbound request after an apparently exact HTTPS/host check. Literal, unchanged allow-lists still pass; real JSON/SARIF scans preserve the unsafe request's SSRF finding and failure status.

---

## [v5.5.2] - 2026-10-14 [Tag]

Included in the v5.5.3 release.

### Fixed

- Python SSRF taint analysis recognizes terminating local URL guards that resolve the stdlib parser and require HTTPS plus membership in a literal, non-escaping host allow-list. Unsafe alternate branches, mutable allow-lists, parser shadowing, reassigned destinations and unrelated sanitizer domains retain their findings.
- Doctor repair tests package epoch-dated prebuilt ast-grep binaries with ZIP's minimum representable timestamp, preserving exact binary bytes and the original repair/checksum assertions. JavaScript precision fixtures now contain executable float comparisons instead of relying on comment text to meet the existing warning threshold.
- Release-generation preparation closes descriptors when a directory cannot become a buffered stream, keeps descriptor ownership explicit and delimits download URL arguments. The file-ownership detector recognizes exact stdlib `ExitStack.callback(os.close, fd)` registration; unclosed descriptors, wrong closers, reassigned/shadowed APIs and escaped stacks still warn.
- JSONL finding, scanner and totals records use one combined-scan timestamp, matching same-scan exports across second boundaries. Original module timestamps remain available as scanner_timestamp; legacy finding timestamps are retained separately. Summary-only scanner records preserve their coverage status.
- Rust compiler diagnostics retain coded and ANSI-colored errors as findings. Unavailable Cargo/RCH phases remain partial, and their reports preserve the actionable transport/admission summary instead of a trailing colored tracing frame.
- Preserve the published v5.5.1 protections against ast-grep launcher recursion and obsolete installed contracts alongside the newer scanner changes. Failure to create the launcher isolation path now refuses the scan before any module runs; the fallback diagnostic does not interpret launcher filenames as shell code.
- Carry explicit incomplete semantic coverage through the shipped meta-runner as `analysis` / `analysis-incomplete`, retaining exit 2, partial status and supported findings. Tooling failures still take precedence. JSONL totals retain the same failure identity as JSON, and JSON/JSONL schemas accept partial scanner reports.
- Python opaque import cycles preserve callback ownership instead of re-solving foreign functions against the cycle's globals. This prevents an unrelated cycle from overwriting a helper summary and hiding a later unsafe command flow. Immutable AST and lexical-scope walks are reused during preparation; selected files, import opacity, fixed-point rules and timeout limits are unchanged.
- JavaScript operator checks use executable source, preserving real operations and template interpolations while excluding strings, comments and regular expressions. The strict corpus snapshot excludes six former bitwise findings on regex/string bytes; all other 1,009 records and generated rule coverage remain unchanged.

---

## [v5.5.1] - 2026-10-14 [Release]

### Fixed

- **Scans no longer spawn ast-grep without end when the installer placed ast-grep's `sg` launcher as `ast-grep`.** ast-grep's release archives contain the real `ast-grep` and `sg`, which recent ast-grep releases turned into a small deprecation launcher that runs `ast-grep` from `PATH`. When `ast-grep` was not installed, `install.sh` (v5.4.16 to v5.5.0) unpacked the 0.45.3 archive and installed whichever of the two `find` listed first as `~/.local/bin/ast-grep`. When that was the launcher, it ran itself recursively: a single-file Python scan timed out after 300 s with thousands of short-lived processes, and in a 4 GiB container the kernel killed ast-grep and everything after it. The installer now installs only the member named `ast-grep`, and treats a launcher already on `PATH` as missing, so re-running it repairs the install. The runner recognises the launcher from its bytes, without executing it, and for that run puts a verified ast-grep (another one on `PATH`, or its own tool cache) ahead of it on `PATH`, so no language module runs the launcher; it warns once per run and points at `install.sh` for the repair. Before, only JavaScript scans resolved a verified ast-grep, so every other module ran whatever `ast-grep` was first on `PATH`.
- **`ubs --update` from v5.4.x no longer leaves every scan refusing** (#174). The updater replaces the runner and its daemon companion but not the cached `contract.json`, so the first scan after updating from v5.4.x failed closed with "contract.json failed verification (checksum mismatch …); refusing to scan" until `ubs doctor --fix`. A cached contract that is byte for byte one of the contracts earlier releases shipped (v5.4.0 through v5.4.19) is now refreshed from this release and verified against this runner's pin before the scan continues. Any other mismatch is still fatal and the cached file is kept for inspection (#129), as is a refresh that cannot be downloaded or does not verify. A contract in a checkout is never refreshed.

### Known issues

The known issues of v5.5.0 are unchanged: Elixir (#168) and C# (#171) scans can end partial where v5.4.17 exited 0, concurrent first scans can race on the ast-grep tool cache (#170), and `cs.pattern.blocking-result` reports any `.Result` (#169).

---

## [v5.5.0] - 2026-10-13 [Release]

First published release since v5.4.17. It includes everything under the git-only tags v5.4.18 and v5.4.19 below, which never had release assets, and the work that moved `VERSION` from 5.4.20 to 5.4.40 on `main` without a tag. Installs that update through `ubs --update` or the installer go from v5.4.17 straight to this version.

### Known issues

- **Elixir scans can end partial (exit 2) where v5.4.17 exited 0** (#168). A public function that calls `apply/2,3`, or a file that runs SQL (`Ecto.Adapters.SQL`, a `Repo` query) and also calls `Code.eval_*` or passes a callback to a function the engine does not model (`spawn`, `Task.async`, `Enum.reduce`, ...), makes the Elixir module report "analysis incomplete". Findings are still reported. `UBS_ALLOW_PARTIAL=1` returns the findings exit code (0 or 1) instead of 2. The engine treats such calls as unknown execution on purpose; #168 proposes treating calls that no request data reaches as opaque.
- **C# scans can end partial (exit 2) where v5.4.17 exited 0** (#171). In a file that contains a SQL sink, a `ref`/`out` call the C# SQL engine cannot resolve (`MailAddress.TryCreate(raw, out _)`, a cross-file helper, Dapper dispatch) makes the C# module report "analysis incomplete", even when the SQL is parameterized and the call is unrelated. The run reports `error: environment`, but `ubs doctor` has nothing to fix. Findings are still reported; `UBS_ALLOW_PARTIAL=1` returns the findings exit code. Same mechanism as the Elixir case above.
- **Concurrent scans can fail with "extracted ast-grep did not execute correctly"** (#170, also in v5.4.17). When `ast-grep` is not on `PATH`, every run re-extracts the cached ast-grep binary over itself, so a scan that starts while another is extracting can execute a half-written file and exit 2. Putting an `ast-grep` binary on `PATH` avoids the cache.
- **C# `cs.pattern.blocking-result` reports any `.Result`** (#169, also in v5.4.17): a record or tuple member named `Result`, and comments, are reported as critical blocking calls, not only `Task.Result`.

### Changed

- Preserve Swift SDK and Elixir Mix task argument boundaries in optional analyzer calls. Follow the actual bundled library during ShellCheck, retain trap callbacks with function-local annotations, and remove unused private helpers; lint severity gates remain unchanged.
- Simplify analyzer call contracts: preserve source spans with evaluated arguments and named labels, capture Python callable/receiver identity separately from argument inputs, and keep fluent Swift call locations distinct. Remove unused C++ callback inputs; resource acquisition labels and Go decoder expression coordinates remain paired with their source locations.
- Validate one-based diagnostic source-line lookups in the shared location utility, rejecting invalid anchors rather than allowing negative indices to wrap. JavaScript async and block-function checks, Rust secret comparisons and Swift shell findings retain the original source evidence for valid lines.
- Recognize bounds guards that record a diagnostic before an unconditional exit. Rebinding the index invalidates an earlier guard, and comprehension filters only protect expressions evaluated after them; the index warning threshold is unchanged.

### Added

- Ruby traces request-derived SQL into ActiveRecord connections through aliases, local helpers, explicit model inheritance and `with_connection` callbacks. The critical `ruby.security.sql-injection` finding distinguishes query text from genuine bind values, preserves raw Arel SQL nodes and their mutations, and honors local overrides, root-qualified names and joined receiver branches. Unsupported quoting, bind-value types and array-template contexts remain explicitly incomplete while independently proven findings are retained.
- Load declarative project policy from `.ubs.json`, with explicit `--config` and `--no-config` controls. Language selection, path exclusions, profiles, categories, warning gates and custom rule directories share the existing scan pipeline and documented CLI/environment precedence. Validate complete bounded JSON before output writers, preserve target scope and repository-anchored exclusions, and include effective policy in native cache identity. Selected-file watching observes policy creation, edits and removal; custom rules disable whole-report service reuse so external policy edits cannot return a stale clean result. Numeric timing instrumentation remains independent of strict severity gating.
- JDBC SQL provenance tracks request-derived queries assembled through real `StringBuilder` and `StringBuffer` objects. Separate `append` calls and aliases update the selected builder, while `toString`, prepared statements and queued batches retain the SQL snapshot they captured. Reassignment, resets, branches and loops preserve object identity; bound parameters and scoped application APIs remain distinct. Unsupported builder mutation or escape produces an explicit incomplete result.
- Export JSON, JSONL, SARIF, and TOON sidecars from one scan with repeatable `--also=FORMAT:FILE` options. Every format uses the same findings, baseline filter, coverage status, timestamps, and profile snapshot. Destination aliases are rejected before opening the primary output, and failed rendering or delivery preserves existing sidecars and reports an explicit error.
- JDBC SQL provenance follows commands queued by `Statement.addBatch` into `executeBatch` and `executeLargeBatch`. Captured SQL follows statement identity through aliases, reassignment, branches, and loops; clearing or successfully executing a batch discharges only the selected queue. Prepared-statement parameters remain separate from SQL construction, and unsupported queue effects remain explicit incomplete analysis.

- Java SQL provenance recognizes actual Jakarta and javax Servlet request APIs, including parameters, headers, and selected URL components. Request aliases, helper returns, and casts retain their identity through JDBC execution; exact helper overloads use declared API or scoped local-class types so fixed-value overloads stay distinct from request-producing ones. Bound parameters, genuine numeric validation, local API shadows, and application-owned request attributes retain their separate semantics.
- Java scans report `java.security.jwt-signature-bypass` when actual Auth0 verification uses `Algorithm.none()`. The detector follows algorithms captured by builders and verifiers through aliases, reassignment, fluent claim settings, and immutable fields, then reports the execution site. Real API imports, class ownership, and lexical scopes keep signed verification, unused construction, signing-only and decode-only code, and similarly named application APIs distinct. Selected callback, method-reference, and mutable-state effects that need further analysis remain explicit incomplete results; JWT bounds participate in cache invalidation.
- Java JDBC analysis reports `java.security.sql-injection` when request-derived SQL from JDK HTTP handlers reaches a real `Statement` execution or an executed prepared statement. Local aliases, helper calls, branches, grouped receivers, and query reassignment retain the SQL captured at preparation; generated-key arguments and later parameter setters do not sanitize interpolated query text. Genuine parameter binding and proven static SQL remain distinct from unknown provenance. Ordinary scans qualify overlapping SQL heuristics and exclude actual JDBC and executor calls from HTTP sink classification, while unsupported selected effects and exhausted bounds retain incomplete results and valid neighboring findings.
- Java scans report `java.security.trust-all-certificates` when a real `SSLContext.init` installs an anonymous `X509TrustManager` whose server-certificate validation explicitly accepts every chain. The detector follows captured local manager and array identities, selects the first applicable trust manager, and invalidates evidence after array replacement or escape to an unknown callee. Default trust, validating delegates, rejecting callbacks, unrelated APIs, and uninstalled managers retain their distinct behavior.
- Native Kotlin resource analysis follows selected JVM files, streams, and sockets through local aliases, helper calls, returns, branches, loops, and exceptional exits. `kotlin.resource.unclosed`, `kotlin.resource.use-after-close`, and `kotlin.resource.escape-from-use` report the actual handle and source location; `use` and `finally` cleanup retain their ownership effects. Unknown selected callback or heap effects and exhausted bounds remain explicit incomplete results. Profiles, suppression, selection, caching, and JSON/SARIF output share the ordinary scan path.
- Ordinary Java scans report `java.insecure-ssl` for proven always-accepting HTTPS hostname verifiers, including multiline and block lambdas, anonymous verifiers, and stable local aliases. Actual API imports, receiver types, and method/lambda scopes keep secure delegates, rejecting callbacks, unrelated setters, and lexical examples clean. Native and optional AST evidence agree without duplicate counted findings; incomplete inputs retain valid neighboring findings and cannot become successful cache entries.
- Native Kotlin coroutine analysis reports selected cancellation handlers that do not propagate cancellation, JVM `Thread.sleep` in established coroutine contexts, and unowned `GlobalScope` jobs. Imported aliases and lexical shadowing select the actual APIs; structured parent ownership, explicit IO dispatch, joins/cancellation, and deliberate transfers stay distinct from discarded jobs. Printing a job or checking it for null does not transfer ownership.
- PHP and PHTML are scanned by a thirteenth module, `ubs-php.sh`. It follows request data into SQL, command and code execution, dynamic includes, unsafe deserialization and context-sensitive output, tracks concrete PDO and mysqli receivers and prepared-query snapshots separately from bound values, and invalidates an escaping proof when a later operation can undo it. Language discovery, `--only`, configuration, exclusions, suppression, profiles, the cache, rule explanations and JSON/SARIF output treat it like the other modules; unsupported syntax or an exhausted budget reports incomplete analysis and keeps the findings already made.
- C# scans report `cs.security.sql-injection` when ASP.NET request data reaches Dapper text-SQL execution, including the selected sync, async and `Type`-leading overloads. SQL text is kept separate from bound values, and each finding carries the execution trace.
- Elixir scans follow request data into Ecto SQL adapters and declared SQL-backed repos through local helpers, rebinding, aliases, imports, query variants, bindings and iodata. Precise call-site findings replace the raw-query regex; the separate fragment heuristic stays.
- Elixir request flow continues through invoked anonymous functions, immutable captures, selected same-file helpers and synchronous `Enum.each`/`Enum.map` over finite lists. Unknown or deferred callbacks, external code evaluation and exhausted bounds are reported as partial analysis.
- Rust SQL-injection analysis crosses local helper boundaries: helper returns that carry taint or constructed SQL, and helpers that pass a parameter to a sink, are summarized with a finite fixed point. Branches are joined, loop back edges are solved, and SQL text is kept apart from bound values and receivers. Ambiguous duplicate function names are not guessed. The new `sql_flow` engine also has a checkout CLI with JSON and text output.
- Rust and C# redirect analysis is scoped dataflow with an explicit completion status, and Rust follows qualified redirect flows. The Rust constant-time comparison detector covers array and slice comparisons, and the hard-coded-secret and redirect detectors gained taint propagation and control-flow guards.
- TypeScript and JavaScript taint analysis follows values across files: external import aliases, `export =` values, CommonJS and export-assignment object interfaces with literal keys, exported object methods, method receivers (`this`) through cross-file summaries, and live ESM namespace receivers through aliases and re-exports. Type-only imports are erased. Dynamic keys, spreads, accessors, generators and other unsupported forms cannot produce a clean partial interface. No excluded dependency is loaded and no scanned source is executed.
- Ruby request-flow analysis is scoped and reports whether the scan completed. It follows `rescue`, `ensure` and `retry` paths.
- Java and Kotlin redirect analysis is scoped request flow with typed validation. Swift and Elixir gain scoped request-to-sink analysis.
- Python interprocedural analysis covers cyclic call graphs, class-qualified calls, bound classmethods and receiver effects.

### Fixed

- `react.list-missing-key` now checks JSX list roots instead of every static self-closing element. It recognizes paired roots and fragments, actual `key` attributes, and inline `map`, `flatMap` and `Array.from` mapper returns. Nested children, unrelated callback arguments and local JSX values no longer produce missing-key findings. The rule ID and warning severity are unchanged; TSX and JSX regression scans cover both intended clean cases and real missing keys.
- `py.io.open-no-encoding` no longer fires on a callee whose name merely ends in "open" (#167). `subprocess.Popen(...)`, `urlopen(...)`, `os.popen(...)` and `os.fdopen(...)` matched the `open(` substring and were reported as text-mode file opens. The rule now requires `open(...)` itself or an `.open(...)` method.
- A JavaScript `for...of` over a non-empty array literal runs its first iteration, so request data captured by a closure assigned inside the loop is no longer reported clean (#163).
- A JavaScript loop whose condition has side effects reaches a fixed point instead of exhausting the taint budget (#164).
- JSONL findings keep their `project`/`project_aggregate` scope and an explicitly supplied count, including zero and null (#165).
- The 198-line JavaScript file from #162 completes in about two seconds. On v5.4.17 it ran into the module timeout and returned a partial report with no file scanned. The route-parameter regex fix for #156 (listed under v5.4.18) also reaches installed copies with this release.
- A Ruby file with request-derived `eval` or `send` yields a critical finding and exit 1 (#161). A change on `main` after v5.4.19, which no tag carried, had made such a file abort the scan with "analysis incomplete" and exit 2.
- The analyzer runtime works on Python 3.9 again.
- Python analysis fails closed when it is incomplete or when a source file changes during the scan, and source suppressions are honored in every output format.
- The Swift and Elixir drivers keep the findings they have and report an incomplete scan instead of a clean one.
- The scanner and the daemon are distributed from the same verified generation, and the helper, shared-library, module and release checksum tables are regenerated together.
- `ubs watch` keeps running when a watched file or directory is replaced by a link that leaves the repository, and reports it as an `invalid` state, as it did in v5.4.17. Since repository scan policy discovery was added (`c396e525`), the watch ended with "Selected path is outside the served repository" and exit 2. Policy discovery now stays inside the served root in that case.
- The repository's own scan (`./ubs . --ci --fail-on-warning`, which `scripts/cut-release.sh` requires) is clean again. Analyzer code added since v5.4.19 had raised 29 warnings in four rule families, which is why no version after v5.4.19 could be cut. The C# flow policy hooks take one `Call` record instead of nine or ten positional parameters; the 16 index sites and 5 regex sites were each verified before a rule-scoped marker with the reason was added (index bounds checked against how each table or pair map is built; each regex ran in under a millisecond on 20,000-character adversarial input), so none is a blanket suppression; the comment in `scripts/check_docs_claims.py` no longer quotes a regex that the rule read as code.
- The `csharp-dapper-clean` and `elixir-callback-sql-clean` manifest cases forbid their rule ids, so the rule-coverage golden has no weak cases; the golden is regenerated for the four new cases.
- The peak-RSS tests find GNU `time` through `PATH` instead of the fixed `/usr/bin/time`, and fail by name when it is missing or not GNU time (#166, the `time` half; the long socket-path half is still open).
- Continue bounded JavaScript taint analysis across independent sink domains and selected import components. Preserve findings from resolved domains, release failed analysis state before continuing, and report a bounded aggregate incomplete result after emitting retained findings. Partial runs remain excluded from the scan cache.

- Request-controlled Ruby eval-family calls, dynamic method selectors, and shell interpolation produce critical execution findings with source evidence. Static string and symbol selectors follow ordinary call analysis only while their literal identity remains unchanged; unresolved dispatch remains explicit partial analysis. Runtime execution invalidates validation proofs, and matching lexical alerts are qualified into one counted finding across cold scans, cache replay, JSON, and SARIF.

- Bound JavaScript taint heap work per sink domain and selected import component, including copies, state joins, allocation translation, and materialization. Pathological expansion produces explicit incomplete analysis with retained findings instead of consuming unbounded time and memory; ordinary field-sensitive and sink-free analyses retain their behavior.

- JavaScript analyzer exceptions preserve findings already emitted, continue the remaining registered analyzers, and produce explicit partial results with accurate file counts. Incomplete scans are never saved as successful cache entries; direct callers without an error collector still receive the exception.

- Parallel Python detector results use newline-delimited JSON boundaries, preserving findings whose messages contain Unicode line-separator characters in the capture and cache pipeline.
- Python index guards follow the actual short-circuit and branch outcomes: an unsafe `or` alternative or false branch can no longer borrow a bound from an unrelated true case, while bounded `or`, negated comparisons and truthy predecessor loops avoid false findings. Equality-to-zero splits only protect a one-step predecessor; severity thresholds are unchanged.
- Python detector passes now honor parallel jobs using bounded worker processes (auto uses up to four workers). Each detector still sees the entire selected project, preserving project-wide severity thresholds, deterministic record ordering, partial-failure diagnostics, and cache admission; small scans and explicit single-worker runs stay serial.
- Python taint analysis incrementally joins changed exception-path state instead of rebuilding the entire collector at every potentially raising expression. Mutable heap updates, callable rebinding and deletion, comprehension exits, and shortest evidence paths retain the same findings as complete fresh joins; scan coverage and deadlines are unchanged.
- Python security detectors reuse a bounded UTF-8 source-line index for AST expression lookups instead of splitting the whole file for every lookup. The shared lookup preserves missing-location behavior, Unicode byte offsets, multiline spans, CR/LF line endings and form feeds; detector rules, findings and scan deadlines remain unchanged.
- JavaScript secret-comparison analysis distinguishes JSX attribute names from assignments to local variables. Public `id` and `className` values no longer acquire file-wide secret taint from nearby documentation prose, while actual alias assignments inside JSX expressions, plain statements, arguments and conditional bodies remain checked.
- Interpreter selection resolves named and relative executables before creating the per-run `python3` wrapper, preventing `UBS_PYTHON=python3` from recursively executing its own wrapper and hanging scans. Relative PATH entries remain bound to the original directory, virtualenv symlinks preserve their environment, and unusable `python3` candidates fall through to a verified `python` or `py -3` interpreter.
- Ruby lifecycle analysis follows selected same-file helper arguments, aliases, returned handles, branch results, and exceptional exits. Discarded helper-created resources remain caller obligations, and helper cleanup or a raised exception affects the actual caller bindings while retaining existing `ensure` and HTTP lifetime behavior.
- Ruby conditional cleanup now handles short-circuit operators, negation, ternaries, and the success-versus-timeout result of a timed thread join. Static factory constants, positional defaults before required parameters, persistent `for` bindings, and indexed resource collection replacement retain their ownership effects. Lifecycle rule profiles filter individual rules and bypass parsing when all three rules are disabled.
- Bash scans bound source volume per ShellCheck batch as well as file count, avoiding the reproduced process failure when many large scripts share one invocation. Oversized scripts run individually, and missing files, tool failures, and findings from later batches retain their explicit reporting.
- Elixir resource checks follow the actual File, Port, and Task acquired in each scope through aliases, rebinding, selected helper calls, branches, and `try/after`. Closing or awaiting another handle no longer hides an outstanding obligation, and callback-managed files and resources owned by a completed task worker retain their automatic cleanup.
- Elixir lifecycle analysis retains File/Port return values and Task yield/timeout alternatives when choosing cleanup paths. Unsupported ownership transfers, saved callbacks, delayed-write modes, and exhausted analysis produce incomplete reports instead of a clean result. Existing rule IDs, category filters, suppression, and structured acquisition locations remain available.
- Kotlin null analysis follows lexical bindings, aliases, assignments, branch exits, short circuits, loops, and exception/finally paths before reporting a selected unsafe `!!`. Non-null Elvis fallbacks, including `println`'s Unit result, and genuine exit guards remain clean. Executable string interpolation retains its source locations. Unmodeled captured mutation and exhausted native analysis produce explicit incomplete results that are not cached as successful scans.
- Ruby resource analysis tracks individual file handles, HTTP sessions, threads, and collection members through aliases, branches, loops, returns, and `ensure`. Unrelated cleanup no longer hides a leak, collection-wide joins satisfy the actual member obligations, and a timed join cannot prove thread completion. Repeated `Net::HTTP#finish` reports its invalid lifetime and exception path; valid repeated file closes and thread joins remain clean. Disabled lifecycle categories skip analysis before parsing, and inline suppression applies to the selected statement and rule without hiding analysis errors.
- Scans, `--update-modules`, and `doctor --fix` preserve helper source files in a checkout, including tracked helpers selected by an installed runner through `--module-dir`. A checksum mismatch reports an integrity error with remediation instead of downloading over local edits. Verified repair remains available for ordinary installed caches.
- Reported durations are correct in locales whose decimal separator is a comma (#160). Bash prints `EPOCHREALTIME` with the `LC_NUMERIC` separator (`1791357093,406751` under `ru_RU`/`de_DE`), and the runner, the shared module library and `scripts/bench.sh` all split it at a literal `.`, so they read the microsecond field as the epoch: `Finished js (-506488s)`, and roughly one run in ten printed `value too great for base` when the fraction started with `0`. The split now happens at whatever separator is present. Findings and exit codes were never affected.
- All twelve language modules return an environment error when scan-file list or findings-sink preparation fails. Shared selection checks both enumeration and destination writes, rejects missing requested lists, and preserves valid empty selections. C++ also propagates text/JSON/SARIF delivery failures and retains incomplete analysis when findings are present.
- C++ request analysis recognizes qualified `std::getenv` calls for CGI request variables in both path and redirect flows. Ordinary process environment variables and selected application-defined helpers remain separate; native delivery tests retain the expected unsafe finding and exit status.
- Swift resource lifecycle analysis follows selected acquired objects through lexical bindings, aliases, reassignment, branches, loops, early exits, and deferred cleanup. Cleanup of another timer, observer, request task, subscription, display link, or dispatch source cannot discharge the selected object. Observer removal checks its actual token, notification center, and name/object filters; stored-property cleanup stays within its owning type.
- Swift lifecycle checks honor one-shot timers and the automatic descriptor ownership of Foundation FileHandle URL/path initializers. Unsubscribed timer publishers have no invalidation obligation. Unsupported callback execution, resource collection ownership, and field transfers report incomplete analysis, and structured findings retain the actual acquisition path and line.
- C/C++ request-path and redirect analysis follows selected helper definitions, lexical bindings, reference aliases, and branch/loop dataflow. It detects cpp-httplib `set_redirect`, separates path/URL operands from status and mode arguments, and ties local URL, literal-host allowlist, and canonical-root proofs to the checked value. Arbitrary sanitizer names and unrelated nearby guards no longer suppress unsafe flow; unsupported preprocessing and exhausted analysis remain explicit errors.
- C/C++ redirect regression fixtures now reject backslash, tab, CR, and LF authority bypasses while retaining their original HTTPS host allowlist. Independent compiled C++ and browser URL checks preserve both unsafe cases and valid destinations.
- Ruby numbered-block reference checks expose their bounds explicitly, preserving keyword and nested-block behavior while avoiding false index-arithmetic warnings in the repository self-scan.
- Ruby taint analysis binds implicit `_1` block parameters through the existing block return and mutation flow, including ternaries, keyword arguments, hashes, interpolation, and nested explicit-parameter scopes. Symbol literals remain separate from parameter references; unsupported numbered arity and invalid parameter combinations report incomplete analysis.
- Java and Kotlin path-member contracts require tracked filesystem receiver identity. Custom String methods named `normalize`, `getName`, `getFileName`, or canonical/conversion methods cannot preserve basename or containment proof, while genuine Path/File operations retain their existing safe behavior.
- Ruby taint analysis tracks mutable object identity separately from shared source data. String replacement and clearing update actual aliases, copied strings remain independent, shallow array copies retain shared elements, and mutations through selected helpers or saved block receivers stay visible. Conditional aliases and repeated loop/retry allocations retain conservative updates so cleaning one possible object cannot hide another object's taint.
- Java and Kotlin path analysis retains basename provenance when a leaf is reused as a directory prefix, includes directory enumeration and traversal sinks, and invalidates leaf proofs after absolute canonicalization or unknown transformations. File read/write constructors select their path operand; `Files.write` and `writeString` return the destination path without treating written content as a path. Safe terminal file leaves and complete dot-component guards remain accepted.
- Ruby taint analysis tracks every variadic `File.delete`/`unlink` path, selects the correct `File` and `FileUtils` `chmod`/`chown` path operands, and inspects the second `HTTP.request` argument as the URL. Literal array splats preserve argument order; modes, owners, headers, and body options stay separate from path and URL operands.
- Ruby request taint follows the actual return values of `map`/`collect`, `tap`/`each`, and `then`/`yield_self` blocks into outbound URL and filesystem sinks. Block assignments, `next`, `break`, parameter shadowing, and exceptional exits retain their selected value flow; clean mapping and replacement results no longer inherit discarded inputs.
- Java and Kotlin path analysis rejects canonical String prefix checks as containment and invalidates containment after `resolveSibling` or unmodeled chained transformations. Selected Kotlin helper calls bind named arguments to their formal parameters, redirect sinks select the named `url`, and helper selection excludes sibling scopes and respects callable parameters while retaining conservative overload handling.
- The runner forwards `--exclude-tests` to the Rust module. The module has
  supported it since v5.1.0 (drop matches inside test functions/modules and
  files reachable only through `cfg(test)`-gated `mod` declarations), but the
  runner rejected it as an unknown option (exit 2), so a gate that runs `ubs`
  could not separate test code from production code. Production findings
  still count: on the `exclude_tests_mod` fixture, the scan drops from 2
  critical / 8 warning to 1 critical / 3 warning and still exits 1 on the
  production `panic!`. Manifest cases `rust-exclude-tests-meta-runner-*` cover
  both runs through the runner.

---

## [v5.4.19] - 2026-10-05 [Tag]

### Added

- The main runner exposes the existing local scan service through `ubs serve`,
  `ubs --client`, and `ubs daemon watch|status|stop|cancel`. It verifies the
  matching service's checksum before executing its bytes with isolated Python
  startup. The checkout save hook prefers this verified client, including when
  an unrelated frontend appears on PATH. Installers and self-update publish its
  verified companion before replacing the runner. Release, Docker, Nix and
  portable-bundle payloads include the service; the installer embeds the same
  save hook. Keeping analysis warm for edited-file latency below 100 ms remains
  unfinished.
- The generated Git pre-commit hook now propagates scanner failures through
  its report pipeline and uses the canonical client while retaining the full
  project and fail-on-warning policy.

### Fixed

- Uninstall removes the installed runner's checksum-matching daemon companion. Tampered files, symlinks and other generations are preserved.
- The Docker image includes Git so staged-file and diff selections can use the same Git-backed paths as ordinary installations.
- Java and Kotlin request-path analysis uses finite dataflow and local helper summaries. Clean reassignments and separate function scopes no longer produce traversal findings, while branch and loop alternatives retain unsafe paths. JSON reports retain source-to-sink evidence and SARIF renders it as code flows. Kotlin top-level statements keep their original locations when local functions are present. Recognized request-derived field, array, captured-global and initializer effects that remain unsupported report incomplete analysis instead of a clean result; cross-file and virtual dispatch remain unfinished.
- JavaScript taint joins reuse an identical immutable fact when every input is that same fact, preserving the existing shortest-path evidence for distinct inputs.
- JavaScript taint discovers the component's actual sinks before constructing function scopes and capture relationships. Components without supported sinks avoid that work; components with sinks solve only the relevant rules and release each rule's flow state after retaining its concrete findings.
- JavaScript closure analysis no longer builds an unused legacy table of whole block states. Captured cells and call-time heap effects continue through the current flow representation.
- JavaScript call analysis releases recursive argument-expansion closures when expansion finishes or raises, so completed transfers do not retain their input heaps while waiting for cyclic garbage collection.
- JavaScript loop analysis keeps earlier iteration states while heap-call summaries are pending, preventing repeated resets of the loop fixed point and unbounded retention of exception states.
- JavaScript taint reports unsafe DOM property writes when whitespace follows the assignment operator; the sink's untrimmed position now matches the parsed right-hand side.
- JavaScript heap-call summaries retain borrowed objects and escaping results or cell writes, including exceptional exits. Allocations local to a completed helper no longer accumulate in its callers' heaps.
- JavaScript balanced-list parsing materializes only the requested source span before walking it, preserving component offsets and assignment operators across span boundaries.
- JavaScript taint retains lexical bindings while parsing function statements for the scope being evaluated. Module bodies keep their resolved imports and exports; large import components no longer retain every function's parsed body together.
- JavaScript JSON reports write findings incrementally. Cache reconciliation preserves selection-wide thresholds, gates and suppressors without creating another whole findings collection, and releases cached records before rendering reports.
- Ruby scans return an environment error when the temporary AST rule directory cannot be created, instead of generating rules in the caller's working directory. Temporary paths are passed as arguments to the rule generator.

---

## [v5.4.18] - 2026-10-05 [Tag]

### Fixed

- JavaScript scans release the source graph used for cache invalidation before analysis and detach completed import components' taint scopes. Masked scopes share component source and statement records use compact storage. Two cold 400,000-line synthetic regressions peaked at 177.7 MiB for connected imports and 56.8 MiB for independent modules; each retained its two planted XSS findings and clean controls. These are maintenance measurements, not a same-invocation comparison with an incumbent.
- JavaScript text reports count NDJSON findings incrementally and retain only their displayed samples. Reading NDJSON no longer retains the whole serialized file, and Unicode line separators inside a JSON string stay intact.
- Python float-equality warnings require Python code. Comparisons quoted in comments and dependency constraints no longer count toward the warning threshold; real comparisons keep their original locations and severity. Cython source remains covered, and notebook code cells are distinguished from Markdown, outputs and metadata while retaining JSON source locations.
- Python index analysis retains the lower bound of unchanged one-based indices collected in a private list. Unknown writes, aliases, rebinding and a shadowed `enumerate` retain their findings; the severity threshold is unchanged.

### Deeper analysis and editor integration

- C# request taint follows local helper summaries and aliased `ref`/`out` effects, with flow evidence in JSON and SARIF. The shared flow helper is pinned in the verified runtime.
- LSP diagnostics support versioned pull requests and cancellable scan subscribers, with bounded delivery and revalidation before deferred results are published.

---

## [v5.4.17] - 2026-10-01 [Release]

### Fixed

- `ubs --update` exits 0 after a successful update. Since v5.4.9 the updater restarted the newly installed `ubs` with an empty argument list, because option parsing had already consumed the command line. The new binary then scanned the current directory and `ubs --update` returned that scan's exit code. `--update` now stops after installing and prints `Update check complete.` The opt-in auto-update (`UBS_ENABLE_AUTO_UPDATE=1` before a scan) restarts the new version with the command line exactly as it was typed (`6ba9943`).
- The updater's cleanup no longer fails when its work directory is already gone, so the cleanup can no longer trigger the error handler.

Updating from v5.4.16 or earlier still uses the old updater, so that one update may print scan output and return a scan's exit code even though v5.4.17 installed correctly. Run `ubs --version` to confirm.

---

## [v5.4.16] - 2026-10-01 [Release]

First published release since [v5.4.9](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.4.9). The tags v5.4.10 through v5.4.15 exist in git but never got release assets, so `ubs --update` and the `curl | bash` installer stayed on v5.4.9; everything those tags contained is included here.

### Custom rules

- Shared rule packs ([#144](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/144)). `--rules` can be given more than once, `UBS_RULES=DIR[:DIR...]` supplies rule directories when no `--rules` is passed, and a project's own rules load in every language module, not just JavaScript and Python. Several directories load as one policy. Nested rule directories and `.yaml` rule files are no longer dropped (`d58f0f2`, `38925df`, `fb193d3`).
- `--rules=DIR` now applies to the Bash module, and a missing `--rules` directory is an error instead of being accepted silently ([#138](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/138)).
- `py.security.sql-injection` accepts a configurable list of identifier sanitizers, so a validated table or column name is no longer reported ([#133](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/133)).

### Missed or wrong findings

- Python and C++ taint findings no longer vanish when the project itself sits under a directory named `build`, `dist`, `.cache` or `node_modules` ([#151](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/151)).
- A directory named `bin/` is scanned instead of being skipped as build output ([#136](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/136)).
- Rust: a partly cached scan reports exactly what a cold scan reports. It no longer duplicates `guarded-later-unwrap` findings or loses the tech-debt total, and a warm scan keeps tech-debt findings in category order ([#150](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/150)).
- JavaScript: lockfiles and manifests (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) are no longer scanned as code, so integrity hashes are not reported as loose equality ([#149](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/149)).
- JavaScript: `window.fetch()` without an abort signal is reported even when a formatter puts `.fetch(` on the line after `window` ([#148](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/148)).
- JavaScript taint: a property name or object key that happens to match a tainted variable's name no longer carries that variable's taint ([#146](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/146)). Numbers, database query rows and `res.json(...)` are no longer treated as injection vectors.
- `ctcompare` no longer pairs operands across `||` / `&&` (a `typeof` guard was reported as an unsafe secret comparison, [#135](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/135)) and no longer treats an authorization scope label as a secret ([#143](https://github.com/Dicklesworthstone/ultimate_bug_scanner/issues/143)).
- Python: five rules stopped reporting code that is not a bug. `python.ctcompare.secret_eq` no longer treats a code signature (`sig = self._call_signature(node)`), a literal tuple key or `signal.SIG_DFL` as a secret; `py.security.shell-true` ignores a `def` whose parameter defaults to `shell=True`; the type-equality rules ignore methods whose names end in `type` and the bool-rejecting `type(n) is int` idiom; `py.control-flow.finally-transfer` requires the `return`/`break`/`continue` to be inside the `finally` block; and `py.functions.high-param-count` no longer counts `self`, a bare `*` or commas inside type annotations (`eb4de96`).
- Python resource lifecycle: a closure that is called releases the resource it closes over, and ownership tracking was tightened.
- `--staged` scans the content staged in the git index, not the working-tree bytes.

### Deeper analysis

- Taint analysis for Python, JavaScript/TypeScript and Go now follows data through local function summaries, across files in the selected set (ESM, TypeScript and CommonJS imports in JS; selected modules in Python; packages in Go), through object fields and arrays, callbacks (`map`, `reduce`, `reduceRight` and other native array methods), exceptions and `catch` bindings, comprehensions, `match` statements, and FastAPI request inputs. Python adds URL-aware SSRF detection and finds interpreter payloads passed to process-execution APIs. Go follows request decoding into pointer destinations.
- Analyzers fail closed: a malformed AST result or a crashed analyzer is reported as incomplete coverage instead of a clean result, and findings already produced are kept.
- The pre-filter that skips checks for files that cannot match only excludes a check when it can prove that, and keeps candidates when the optimizer fails.

### New in a checkout: local scan service and editor diagnostics

These are optional frontends that ship in the repository; the installer does not install them yet.

- `ubs-daemon serve` / `ubs-daemon client` run a repository-local scan service that agents and save hooks can call, with explicit-file, directory and git-scoped scans, bounded parallel workers, per-scan cancellation and `watch` rescans. A missing daemon falls back to an ordinary scan. See `docs/daemon.md`.
- `ubs-lsp` publishes UBS findings to editors over LSP for saved files, with an opt-in mode that scans unsaved buffers in an isolated snapshot. See `docs/editor.md`.

### Install and supply chain

- `verify.sh` can verify a whole release, including every pinned module and helper, without running anything (`--verify-only`), and can export the verified runtime as a portable bundle for offline machines (`--bundle-output FILE.tar.gz`).
- A verified install no longer re-executes the unsigned installer from `main`, and post-install checks run the `ubs` that was just installed rather than whichever one is first on `PATH`.
- The installer does not add a UBS Claude hook on top of an existing dcg hook, and repairs user-scope hook paths.
- Helper checksum generation skips git-ignored files such as `.ruff_cache`, so a local cache can no longer end up pinned as a helper asset.

### Assets

`install.sh`, `ubs`, `verify.sh`, `git_safety_guard.py`, `SHA256SUMS` signed with the release minisign key (`SHA256SUMS.minisig`), `ubs.rb` and `sbom.spdx.json`, the same set as v5.4.9. The release was cut and signed locally; Cosign bundles, SLSA provenance and the GHCR image are produced only by GitHub Actions and are not part of it.

---

## [v5.4.9] - 2026-09-19 [Release]

### Target selection

- Name a single-file target one way. `prepare_single_file_target` resolved two of its three branches by using the path as written, so `ubs ../proj/a.py` produced `<scan_root>/../proj/a.py`. That still starts with `<scan_root>/`, so the report rewrote every mention of the target to `../proj/a.py` while producers that skip that rewrite emitted the resolved path: one file, one scan, `totals.files` of 1, and two different `file` values in the same document, which anything grouping or deduplicating by `file` sees as two locations. `a.py`, `./a.py` and an absolute path were always consistent — only a spelling that has to be resolved split. The target is now canonicalised once, the way the third branch always did, so every spelling of the same file agrees; `ubs /a/../b/c.py` is fixed by the same change. Measured against the released v5.4.8, which reports two spellings for the `..` form where this reports one. (#122)
- Assert the invariant in `test_cli_contract.py` across json, sarif and text: the set of distinct spellings of a single-file target is exactly one. Confirmed to fail against v5.4.8.

- Make a leading slash actually anchor a single-component ignore pattern. `ignore_globs_for_rg` mapped `/target` by stripping the slash, and the resulting bare glob `target` matches a file or directory of that name at **any** depth in rg — so the anchor silently did nothing, and `a/b/target` was dropped along with the root one. `/ignored/**` anchored correctly only because stripping left a separator behind. The function's own header comment said a leading slash anchors, and `.ubsignore` is documented as gitignore-like, where it does; the code was the side that disagreed, so the code is what changed. Both spellings now emit the slash (`!/target`, `!/ignored/**`), which was verified against real `rg` to select exactly what `!ignored/**` did for the multi-component case. The shared `ubs_ignore` matcher — the one both non-rg selection paths use — strips the anchor and matches against the whole relative path, keeping all three paths in agreement. Measured end to end: with `--exclude /ignored` over a tree holding `ignored/bad.py`, `nested/ignored/keep.py` and `root.py`, v5.4.8 scanned 1 file and this scans 2. (#121)
- Cover the anchored single-component shape in `IgnoreMatcherParityTest`, whose matrix runs the real `ignore_globs_for_rg` against real `rg` and the generated matcher, plus a direct assertion that `/ignored` keeps `nested/ignored/keep.py`. Confirmed to fail against the pre-fix mapping, which routed `/ignored` to the any-depth component matcher.

---

## [v5.4.8] - 2026-09-18 [Release]

### Scanners

- State the text-output contract and stop inventing counts from text that does not meet it. In `--format=json` the runner validates a module's contract document and rejects a non-conforming one; in `--format=text` it scraped `Critical issues:` / `Warning issues:` / `Files scanned:` out of whatever the module printed. A module that printed one garbage line and exited 0 therefore had counts invented for it — with a stub doing exactly that, text mode reported `Critical: 100` (42 scraped from the stub plus the Bash scanner's real 1) while json mode correctly reported only the Bash critical. Exiting 0 is what put this outside the "a module that exits non-zero must never be folded in as success" cluster. A contract-v2 module now announces itself with one line matching `^\s*UBS module:.*\(contract v2\)` (recorded in `modules/contract.json` as `formats.text_marker`): proof of origin, which is what a scrape needs and what a `Summary Statistics:` trailer cannot give, since the trailer is the counts block in question. Text without it is `MODULE_INVALID_TEXT` — status error, exit 2, counts discarded — the same treatment json mode has given a non-conforming document since bead B10. The module's text is still shown to a human either way, and enforcement is gated on the module advertising contract v2, so a third-party v1 module keeps the legacy scrape. (#110)
- Emit the contract marker from the Rust, Swift and C# modules, which were the three of twelve that did not. Verified by running every module and grepping its real output rather than reading the code — which also confirmed the marker survives `-q`, load-bearing because the meta-runner passes `-q` straight through to the modules.
- Make `scripts/new-module.sh` scaffold a conforming module. The generated `render_text` printed `UBS module: <name> v<version>` without the `(contract v2)` marker, so a newly scaffolded module would have had its counts discarded by the runner, and it printed `Summary: files N, critical N` — none of the labels the runner scrapes — so it reported zeros however much it found. Both were caught by the new conformance check on the scaffold's own output.

### Test suite

- Assert text mode for every row of the status-invariant matrix. The `garbage-output` row carried `assert_text=False` and printed a SKIP pointing at #110, because a module that exits 0 was outside what the exit-code rules could catch; the text contract catches it now. The row also checks that the fabricated `Critical: 100` never reaches the human summary. With every row asserting, the `assert_text` column and its skip branch were dead and are gone rather than left as a skip that can never fire.
- Hold every module to the text contract in `contract_conformance.py`, so a module that stops emitting the marker fails its own conformance check rather than silently losing its counts at the runner.

---

## [v5.4.7] - 2026-09-18 [Release]

### Target selection

- Detect languages when there is no `modules/contract.json`, which is every installed copy of UBS. The contract carries the per-language extension lists and was the file listing's only source of them, but it is not a checksum-verified asset, so it is never downloaded or cached — only a repo checkout has one next to the runner. With no contract nothing matched any language, every per-language file list came back empty, and `detect_lang` reads an empty list as "this language is absent". An installed `ubs` therefore answered `no-supported-languages` and exited 3 for **every** project — it scanned nothing, on everything — while a checkout of the same version scanned the same tree fine. Reproduced identically on v5.4.5, so this predates the current release; `--include-ext=py,rs` was an accidental workaround, because that path was the only one consulting the runner's built-in extension map. The listing now falls back to that map when a language has no contract entry, so the runner's own knowledge that `.py` is Python no longer depends on an optional data file. The contract still wins wherever it is present, and shipping it as a verified asset (which would also restore manifest-file detection, `Cargo.toml` in a directory with no `.rs`) is tracked separately.
- Guard it with the inverse of the issue-53 check: `test_meta_runner_modes.py` now reproduces the installed layout exactly — a runner with no `modules/` sibling and a module directory holding every module and helper but no contract — and requires that a directory with `.py` and `.rs` files is scanned rather than reported unsupported. Verified against the released runner, where all three assertions fail.

---

## [v5.4.6] - 2026-09-18 [Release]

### Scanners

- Stop nine more scanners reporting a failed ast-grep layer as a clean scan. `py_ast.py` was fixed for this in #103; the same code was still in `java_ast.py`, `csharp_ast.py`, `elixir_ast.py`, `swift_ast.py`, `go_ast.py`, `rust_ast.py`, `js_ast.py`, `ruby_ast.py` and the inline layer in `bash_scan.py`. Each caught `OSError`/`TimeoutExpired` and continued, and none read `returncode` — but `ast-grep scan` exits 0 with no error-level diagnostics and 1 when it found some, so an unreadable config, a bad path or an internal error exits outside `{0, 1}` and the layer contributed zero findings. A rule pack that never ran was therefore indistinguishable from one that ran and matched nothing, and because each module recounted severities afterwards, criticals from the regex layers relabelled the failure as the ordinary exit 1. Against an `ast-grep` that exits 2, seven of these modules reported `status: ok` and exit 1, and Ruby — which raised instead of swallowing — died with a traceback, exit 1 and no report at all. Every one now reports `status: partial`, `module_error: ANALYZER_ERROR`, a message naming the failing invocation, and exit 2, while keeping the findings the other layers did produce: a failure must not throw away evidence, and an incomplete scan must not be reported as a finished one. (#111)
- Stop an incomplete scan poisoning the cache. Every scanner stored its per-file results even when a layer had failed, so the run after a failure hit the cache and reported the findings it could not produce as a clean, finished scan — the same false clean, now persisted past the failure. A scan with errors no longer writes cache entries. This also applied to the Python path that #103 already fixed.
- Report an analysis failure in the Rust module's summary. Its JSON summary is built in the module rather than by the analyzer, so it kept saying `status: ok` while the process exited 2, and the parity recount overwrote the analyzer's exit whenever the regex layers found a critical. It now carries `ANALYZER_ERROR` with the analyzer's own message, and an incomplete analysis outranks `CARGO_UNAVAILABLE` (cargo being absent still leaves a finished scan of everything else; an analyzer that could not run does not).
- Fall back to the regex narrowing analyzer when either Rust guard scan fails, not only when both do. `rust_scan`'s own `_emit_guard_matches` runs two `ast-grep run --pattern` spawns into one file; one failing after the other succeeded left a partial match file, which still yields some issues, so the existing "empty means fall back" test did not fire and narrowing silently covered less than the whole tree. A failed spawn is now treated exactly like an absent `ast-grep`. On the Rust fixtures the regex walk is a superset of the AST path (2 issues against 0), so nothing is lost.

### Test suite

- Assert the per-module half of the status invariant for all ten scanners that spawn ast-grep. `test_status_invariants.py` covered the run level with a stub module; it now also runs each real scanner against a stub `ast-grep` that exits 2 and requires exit 2, a non-`ok` status, `ANALYZER_ERROR`, and that the other layers' findings survive. Verified against the pre-fix modules: every new check fails there. C/C++ and Kotlin are deliberately absent and the reason is recorded in the test — cpp has no ast-grep layer and Kotlin's rule pack only feeds the prefilter index, so neither one ever spawns the binary and neither can swallow its failure.

---

## [v5.4.5] - 2026-09-17 [Release]

### Installer

- Stop the streamed installer relaunching itself forever. A `curl | bash` install resolves its version from `releases/latest`, then compared that release version against `main/VERSION` — the unreleased development version, which is routinely ahead of the newest tag. That reported a phantom update, `--easy-mode` auto-accepted it, and the installer `exec`'d another copy of `main/install.sh`, which resolved to the same release and repeated: 66 relaunches in 25 seconds with no output and no progress. It blocked ACFS 0.9.0's updater at UBS, so DSR, EE, FMD, PI and PFR were never reached. A streamed installer is by construction already the newest installer and now reports that instead of comparing across version lines, and a self-update carries a sentinel in the environment so at most one can occur per chain — `exec` replaces the process, so an in-script counter cannot survive. The legitimate self-update path, a checkout older than `main`, still fires exactly once. (#124)

### Scanners

- Sort generated rule ids in the C locale in all ten language modules. `--list-rules` ended its pipeline with a bare `sort -u`, so the inventory order depended on `LC_COLLATE`; under `en_US.UTF-8` it differs from byte order both on case (`java.optional-isPresent-then-get` against `java.optional-isempty-negation`) and on punctuation (`go.context-todo` against `go.context.cancel-defer-in-if`). Five modules disagreed with the dumped rule ids on a developer machine while passing wherever `LANG` happened to be C; the other five were one camelCase or dotted rule id away from the same break. `--list-rules` is machine-readable output that ACFS and the test suite both diff, so it is now byte-deterministic regardless of environment.
- Recompute Python and Rust interval suppressions against the selected files, and preserve `rust_scan` context.

### Target selection

- Fail every unstageable target with the same workspace banner. Splitting shadow-workspace staging into in-tree files, external files and directory targets left only the first branch emitting `Failed to prepare files workspace`. An unreadable external target still failed loudly with tar's diagnostic and a non-zero exit, so the behaviour was never unsafe, but the marker the CLI contract matches on was gone — the issue #98 guarantee was no longer actually asserted for external files or directories. All four paths now exit through one place. (#98)
- Use one ignore matcher for every path, stage external file targets under a mirrored destination, and widen the ripgrep glob parity matrix. Fixes bracket expressions, a fourth ignore reader, and the external-file count.

### Test suite

- Give each suite run its own uv environment. Two concurrent runs shared one path, so the second one's `uv sync` re-created the environment while the first was using it, and every test that spawned a subprocess died reporting a missing Python — 44 tests in one run, across three unrelated modules. Concurrent runs are the normal case, so the shared path was a race by default rather than under load.
- Measure the work a warm cache skips rather than raw wall clock. The previous assertion required a 5x speedup, which is not reachable: every invocation pays a fixed start-up cost that caching cannot remove and that was counted on both sides of the ratio. On a quiet machine the cache eliminates essentially all work — a 143x reduction in scan time — and the old metric reported that as 5.71x, so the assertion sat within a few percent of a ceiling it could never clear and failed whenever the host was busy. (#125)
- Report the actual cause when the findings-parity and garbage-envelope checks fail. Between them these reported a renderer disagreement when a scan had errored, a count mismatch when the counts were equal and the exit codes differed, a scraped-value leak when a commit SHA happened to contain the digits being searched for, and an installer self-relaunch loop when the host was merely too slow. Build-tool diagnostics are also excluded from cross-scan comparison: they exist only when the build tool recompiled, so a shared cargo target directory decided whether the check passed. (#126)
- Exclude build-tool diagnostics from the TOON comparison and the recorded SARIF counts as well, finishing the previous entry: the filtered JSON count was compared against an unfiltered TOON count, which read as the TOON renderer inventing two findings. A scan that came back `status=partial` also printed as `incomplete JSON scan (exit=2)`, which names the exit code and drops the explanation `ubs` had already written; the three conditions folded into that message are now separate and name the module error. (#126)
- Let a busy host raise the conformance harness's per-probe cap with `UBS_CONFORMANCE_TIMEOUT`. The 45s cap exists so a hung module cannot wedge the suite, but a fixed wall-clock cap also asserts performance: on a host simultaneously building a large Rust crate, two golang probes reported exit 124 at 45s and took 3.84s and 3.41s on the same checkout once the build finished, one of them having already written its complete output before it was killed.

## [v5.4.4] - 2026-09-16 [Tag]

- Index suppression intervals once instead of rescanning every statement for each finding. Preserve shortest-span selection, original tie order, rule scopes, formatter markers, and mutable-index behavior. On the same frozen CASS `src/lib.rs`, one sequential remote comparison took 196.853 seconds with v5.4.3 and 65.014 seconds with this change (3.03× observed); all 10,341 finding records were byte-identical. This single comparison is not a general performance guarantee.
- Add differential coverage for overlapping and duplicate intervals, boundaries, empty indexes, and mutation fallback, plus deterministic operation-count coverage on 20,000 statements.

---

## [v5.4.3] - 2026-09-16 [Tag]

- Restrict Rust `Rc<RefCell>` findings to executable source, excluding documentation, comments, and string literals while preserving live-code findings and exact rule-scoped suppressions.
- Select Python JSON previews in stable source order before applying the sample cap, so file discovery, parallel work and cache replay preserve the displayed finding sites.
- Preserve finding paths, source locations, and rule-scoped suppressions when merging AST and pattern reports. Restore 14 Rust diagnostics lost during grouped-report conversion, with exact source-site regression coverage.
- Recompute Python thresholds, suppression, and project conditions from cached raw matches for the selected files. Missing-return findings select stable source sites regardless of file discovery order. Swift cache replay also recomputes project conditions after file selections or contents change.
- Preserve Swift project notes and aggregate findings in SARIF without inventing source locations. Baseline comparisons count zero-occurrence notes as zero and positive aggregates by their reported count, retaining warning severity.
- Reduce warm-cache startup work through lazy scheduler imports and fewer path allocations while retaining full helper-content hashing for cache invalidation.
- Require literal credentials for Java secret rules and scoped Future receiver evidence for blocking `get()`/`join()` checks. Ordinary strings, Optional/Map/Supplier receivers, shadowed names, and calls with applicable exception handlers no longer trigger those rules. Honor category selection for the Optional `isPresent()`/`get()` diagnostic across reports and cache replay.
- Apply exact rule scopes before native C++, Rust, Java, Swift, and C# report counts and rendering. Recognize suppression aliases only in actual comments, distinguish Rust lifetimes from character and raw-string literals, and keep trailing or formatter-moved comments within their statement or control header. Text samples carry their public rule IDs, including cached samples, so unrelated diagnostics survive. Validate both SARIF provenance runs and nested exported rule packs against their complete inventories.
- Assemble release files before hashing and signing them, using the flat asset names consumed by installers. Decode the configured signing key into a private temporary file outside the published payload.
- Keep verified installs on the selected release when handing off to the downloaded installer. Previously, selecting an older release could verify its installer but then install the latest runner.
- Keep Rust namespace match arms and boolean result bindings out of secret-comparison operands. Distinguish request `Path(...)` extractors from filesystem `.path()` calls when tracking SQL inputs.
- Recognize Rand's cryptographic thread generator and separate ordinary clocks, deadlines and PID-based filenames from secret generation. Keep predictable token values and weak generators actionable. Bind outbound-URL findings to actual URL arguments and lexical variable scopes; parse complete command arguments so a fixed Cargo test executable is not mistaken for user input.

---

## [v5.4.2] - 2026-09-10 [Release]

### Fixes

- **A scanner module that did not complete could be folded into the report as a completed one (#103, #104, #105, #106).** Six symptoms, one shape: the human status line, the machine `status` field and the exit code were each computed on their own path, so they could disagree about whether the scan finished.
  - **A failed Ruff invocation was reported `✓ OK Ruff clean` and exit 0.** `run_uv_tool_text` discarded the process status with `|| true`, and the caller decided "clean" from an empty `[]` document alone — so exit 2 with `[]` was a green gate. The optional-analyzer callers now keep the exit status and validate each tool's actual contract: `ruff check` (0 = no violations, 1 = violations, anything else = error), `bandit` and `pip-audit` likewise, plus an exit-vs-document contradiction check and an unparseable-document check. A tool that produced no result document at all (a launcher that could not provision it offline, say) is reported as missing coverage, not as a clean lint. Ruff is invoked with `--no-fix` so a project config that enables fixing cannot make a scan rewrite the tree it was asked to inspect.
  - **The consolidated ast-grep layer swallowed launch failures, timeouts and non-zero exits** with a bare `continue`, so a rule pack that never ran was indistinguishable from one that found nothing. `ubs_core.py_ast` now records each failure, keeps the records it did parse, and `ubs_core.py_scan` reports `status: partial` with `module_error: ANALYZER_ERROR` and exits 2.
  - **The Python module's exit recount overwrote an abnormal scanner status with the ordinary finding exit 1** whenever criticals existed, so "the scanner crashed" and "the scanner found bugs" became the same exit code. Incompleteness now dominates severity, and the findings are still emitted.
  - **Module exit 2 discarded every healthy scanner's results.** It was the one abnormal exit handled separately: it replaced JSON/JSONL/SARIF with a minimal error envelope and returned before the requested exports, so whether a completed scanner's findings survived depended on the numeric error code of an unrelated module (exit 7 kept them; exit 2 did not). Every abnormal outcome now converges on the partial-result path — the failure is recorded in `failed_modules` with the same `error`/`reason`/`exit_code` identity the old envelope carried, healthy findings stay in the envelope, requested reports are still written, and the run still exits 2. Run status stays `partial` whenever something usable came back; `error` is reserved for the case the old envelope actually described — a module that could not run at all with no other scanner to report. SARIF failed invocations carry `exitCode` again alongside `executionSuccessful: false`.
  - **An incomplete scan produced false baseline improvements.** An unchanged tree whose Python scanner timed out reported `-3 critical` — three defects "fixed" that were simply never looked for — saved that partial run as a baseline, and rendered an HTML report with no hint that anything was missing. Comparisons now qualify both observations and emit `comparison.status: "unavailable"` with a reason (`current_scan_incomplete`, `baseline_incomplete`, `baseline_missing`, `baseline_unreadable`) instead of a number; `--save-baseline` refuses to record a baseline from an incomplete scan and leaves any existing one untouched; the HTML report carries an "Incomplete scan" banner listing the failed modules; and the text `Δ vs baseline` line is qualified the same way instead of recomputing an unchecked delta. `--new-only` no longer relabels `status` as `ok` when filtering leaves zero new findings: a filter changes findings, never execution state.
  - **A requested report or baseline could fail to write with exit 0.** `mkdir -p … || true` plus `cp … 2>/dev/null || true` in the Python module and the meta-runner's `--save-baseline` meant a missing or non-directory parent produced a success exit with nothing on disk, and the top-level `--report-json` writer raised a traceback and exited 1 (a findings code) rather than the documented environment code 2. Every requested `--summary-json`, `--report-json`, `--html-report`, `--save-baseline` and `--beads-jsonl` is now checked; a delivery failure names the path and exits 2. Writes are staged beside the destination and renamed into place, so a failed write never truncates the artifact that was already there. `--summary-json` is honoured in text mode too, instead of silently producing nothing.
- **`ubs --update` treated a linked git worktree as an installed binary (#107).** An ordinary clone has a `.git` directory; a worktree created with `git worktree add` has a regular `.git` *file*, and the development-checkout guard tested only for the directory. In a read-only worktree that surfaced as "installed binary is not writable" and exit 1 where the same binary under a `.git` directory exits 0; in a writable one the next stop was release acquisition over tracked source. Both layouts are recognised now, still by looking only at the scanner's own directory — an installed binary that happens to live inside somebody's repository is still updatable.

### Changes

- **New gate: `test-suite/shareable/test_status_invariants.py`.** Across the matrix of module outcomes (clean, findings, exit 2, exit 7, garbage output, timeout) it asserts that the status line, the report `status` field and the exit code agree, that a completed scanner's findings and the requested reports survive every failure, and that `--new-only`, `--save-baseline`, comparisons and artifact delivery keep execution state intact. 63 checks; 16 of them fail against v5.4.1.
- The `--schema` documents and the README now describe run status `error`, the `module-incomplete` reason, the qualified `comparison` block and the delivery-failure exit code.

- **The self-scan gate was failing on ubs itself: `./ubs . --ci --fail-on-warning` reported 705 warnings, every one a false positive.** Six rule families, all of them wrong on *any* project of this shape, not just ours:
  - **`py.numeric.division-heavy` read `pathlib` joins as division** — 78 of the 85 warnings were `rules_dir / name`. `PurePath` overloads `/`, so a `BinOp(Div)` is only arithmetic when neither operand is a path; the new `ubs_core.py_detectors._pathlike` decides that from constructors (`Path(...)`, `Path.cwd()`), path-returning members (`.parent`, `.resolve()`), file-local bindings, annotations and callee/identifier naming. The divisor test also moved from a source-text prefix (which accepted `base / f"{x}.yml"` because an f-string starts with `f`) to the AST node kind.
  - **`py.debug.print` failed every command line tool for printing.** The ladder counted `print(` project-wide and turned warning above 50, so 75 of the 76 files it flagged were CLI entry points doing their job. A module that declares a CLI role — shebang, `__main__` guard, `argparse`/`click`/`typer`, or `sys.argv` — is now exempt; a library module that prints instead of logging still reports.
  - **`py.collections.index-arithmetic` had no notion of a bound** — 224 warnings, all guarded. It is now an AST walker (`ubs_core.py_detectors.index_arithmetic`) that clears an offset when an enclosing comparison bounds it (`i + 1 < len(line)`, `0 <= idx - 1`, `idx == 0 or …`, `if idx:`), when the loop supplies the bound (`range(len(x) - 1)`, `range(1, n)`, `enumerate(seq, start=1)`), when an earlier `assert` or `if …: break` establishes it, or when `IndexError` is handled. The info tier gained its own id, `py.collections.index-arithmetic-info`, matching `ruby.collections.index-arithmetic-info`.
  - **`py.io.open-missing-with` counted the substring `open(` on raw lines** — 47 warnings on docstrings, comments and `re.compile(r"open\(")` in rule tables. It now walks the AST and understands `with`, `contextlib.closing`, `ExitStack.enter_context` and an explicit `.close()` in the same scope.
  - **`py.comparison.is-literal` / `py.is-literal` flagged `x is True`.** `True`/`False` are interned singletons like `None`, and the advice was actively wrong: `1 == True`, so code written as `value is True or value == 1` is deliberately separating the two. Both rules now cover int/str/bytes/collection literals only.
  - **The Python pattern layer matched inside string literals**, so a rule table quoting `$X == None`, `hashlib.md5($$$)` or `TODO` reported itself (~85 warnings). Patterns are now matched against a string-blanked, comment-preserving view of each `.py`/`.pyi` file (offset-preserving, so line numbers and code samples are unchanged); rules whose evidence genuinely lives in a literal opt out with `Pattern.scan_strings`.
- **`py.deprecations.deprecated-api` reported `import importlib` as the removed `imp` module.** The legacy `^import[[:space:]]+imp` had no right-hand boundary. Bug-for-bug parity ends where the bug is user-visible.
- **`py.json-load-no-try` never saw a `try` more than one node up**, so correctly guarded `try: json.load(f)` was reported — the same defect already fixed for `py.json.loads-no-try` (`stopBy: end` plus a required `except_clause`).

### Changes

- **Real defects the corrected rules then found, and their fixes:**
  - **Exponential backtracking in the Java/C# type-prefix regexes** (`csharp_detectors/security_randomness.py`, `java_detectors/security_randomness.py`, `csharp_detectors/header_injection.py`). The token character class contained a space and sat next to `\s+` under a `+`, so a scanned source line of space-separated identifiers cost ~6× per extra token: 34 tokens took 1.65 s, 50 would take hours. Removing the space from the class makes the split unique and matching linear, with identical results on real declarations.
  - **`args[i + 1]` after `args.index("--root")`** in two rust detectors crashed with `IndexError` when `--root` was the last argument; they now exit with a message.
  - **`subprocess.run([sg, "--version"])` had no timeout and inherited stdin**, so resolving `sg` to util-linux's setgid launcher instead of ast-grep hung the scan. The probe is now bounded and reads from `/dev/null`.
  - **`json.loads` on the NDJSON sinks was unguarded in 21 places.** A truncated final line (disk full, interrupted run, a helper killed mid-write) replaced the whole report with a `JSONDecodeError` traceback, even though the severity counters that decide the exit code never come from that re-read. `ubs_core.io.read_ndjson` / `parse_ndjson_lines` skip an unparseable record, name it on stderr, and return the rest.
- New `Pattern` controls: `scan_strings` (match inside string literals) and `exclude_file_regex` (skip a file for one rule based on its role), both applied to the same view the rule is matched against.
- Regression coverage: `test-suite/quality/test_python_precision.py` (44 tests) plus manifest cases `python-pathlib-division-clean`, `python-index-arithmetic-{clean,buggy}` and `python-debug-print-{cli-clean,library-buggy}`.
- `docs/security.md` now publishes the current minisign public key (`97732BB3E99E8CBE`) instead of only describing where it should be published.
- **The self-scan gate now has somewhere to run.** `./ubs . --ci --fail-on-warning` became honest in this cycle but nothing enforced it, so the next regression would have shipped unnoticed. `scripts/cut-release.sh` runs it as a step-1 sanity check — ahead of every mutation, so a red tree aborts with `VERSION`, the checksums and the changelog exactly as they were, instead of leaving a half-bumped tree to unpick — and refuses to cut the tag. There is no opt-out at release time. `.githooks/pre-push` is the local backstop running the identical command; it is opt-in per clone (`git config core.hooksPath .githooks`), skips pushes that only delete refs, and can be overridden once with `UBS_SKIP_SELF_SCAN=1` for a push that cannot wait. Documented in the README ("The Self-Scan Gate", "Local Git Hooks") and `docs/release.md`.

---

## [v5.4.1] - 2026-09-09 [Release]

### Fixes

- **`install.sh` under stock macOS bash 3.2 died with `line 49: app: unbound variable` instead of the "install a modern bash" guidance.** The dependency-digest table (`declare -A DEP_ASSET_SHA256`) was placed above the bash-version guard in 6aa8179, so bash 3.2 failed on the associative array before reaching the guard (`curl … | bash` on a Mac without Homebrew bash, or any run with a stripped `PATH`). The guard now precedes every bash-4 construct again; `test-suite/install/run_tests.sh` checks that ordering statically and runs its stripped-`PATH` `--dry-run` scenario under the harness's own bash so the check is meaningful on macOS too.
- **Three security false positives from GH #102 (JS hardcoded secrets, Python unsafe YAML, Python constant-time compare).**
  - `js.security.hardcoded-secrets` no longer reports SCREAMING_SNAKE identifier codes stored under credential-named keys (`Object.freeze({ CREDENTIALS: 'E_CREDENTIALS' })`, `INVALID_TOKEN: 'ERR_INVALID_TOKEN'`). The exemption applies to declaration/property/assignment literals only; a literal fallback for a secret-bearing `process.env` variable is still reported whatever its shape, and uppercase keys or `Object.freeze` wrappers around real literals still fire (`modules/helpers/ubs_core/analyzers/sec_hardcoded_secrets.py`).
  - `py.yaml-unsafe` (ast-grep) fired on **every** `yaml.load(...)` call, `Loader=yaml.SafeLoader` included: its `not: has: pattern: Loader=$L` never matched a `keyword_argument` node. The rule now matches only single-argument `yaml.load($STREAM)` / `yaml.load_all($STREAM)`; the category-7 regex `py.security.yaml-load` matches the same shape (a positional Loader is no longer a hit). Calls that name a Loader are classified by the unsafe-deserialization detector: `Loader`/`UnsafeLoader`/`FullLoader`/`None`, subclasses of those (a reassuring name is not evidence), and SafeLoader subclasses that register `python/` tags, `construct_python_*` constructors, or constructors/methods reaching eval/exec/`__import__`/pickle are critical under the new `py.security.yaml-unsafe-loader`; loaders imported from elsewhere, computed at runtime, or with unresolvable bases/registrations are a `py.security.yaml-loader-unresolved` warning for manual review. Trivial and strict-mapping SafeLoader subclasses are clean.
  - `python.ctcompare.secret_eq` treated any `.digest()`/`.hexdigest()` call as secret material, so a public SHA-256 manifest check (`entry["sha256"] != hashlib.sha256(payload).hexdigest()`) was a critical. An unkeyed hashlib digest of non-secret data (constructor call, or a hash object only ever fed non-secret bytes) is now an integrity check; keyed MACs (`hmac.new`, `blake2b(..., key=)`), hashes of secret material (`sha256(password)`), hash objects `update()`d with a secret, and unresolved receivers stay reported (`modules/helpers/ubs_core/analyzers/ctcompare_py.py`).
  - Regression fixtures and manifest cases: `test-suite/js/security/error-code-constants-{buggy,clean}.mjs`, `test-suite/python/security/yaml_loader_{buggy,clean}.py`, `test-suite/python/security/public_checksum_compare_{buggy,clean}.py`; `test-suite/quality/test_security_precision.py` pins the per-line expectations and executes the checksum fixture's accept-intact/reject-modified runtime contract.

### Changes

- **C#/Swift/Elixir/C++ ast-grep rule packs moved out of the module shell heredocs into `ubs_core` (`csharp_rules.py`, `swift_rules.py`, `cpp_rules.py`, `elixir_ast.py`, `elixir_rules.py`).** `--list-rules` / `--dump-rules` now work for every language (cpp, elixir and python included) instead of the previous subset; `modules/contract.json` and the meta-runner advertise the full flag surface. New coverage fixtures: `test-suite/csharp/buggy/AstRulePackBuggy.cs`, `test-suite/elixir/ast_grep_rule_pack_coverage.ex`, `test-suite/swift/ast_grep_rule_pack_coverage.swift`.
- `.ubsignore` skips `tmp-rel-*` release scratch directories.

---

## [v5.4.0] - 2026-09-08 [Tag]

### Changed

- **Epic A: Engine core refactored onto contract v2 and shared ubs_core.** Removed all legacy module code paths and `UBS_LEGACY_MODULE_*` flags across all 10 language modules (`ubs-cpp.sh`, `ubs-csharp.sh`, `ubs-elixir.sh`, `ubs-golang.sh`, `ubs-java.sh`, `ubs-js.sh`, `ubs-python.sh`, `ubs-ruby.sh`, `ubs-rust.sh`, `ubs-swift.sh`). Removed over 65,000 lines of redundant code, bringing every module under 1,000 lines (e.g. `ubs-java.sh` reduced to 504 lines from 6,096 lines). All 10 modules achieve 100% pass on the contract conformance harness (`scripts/contract_conformance.py` with empty allowlist), all 472 manifest test cases pass, and all scripts pass `shellcheck -S warning`.

### Added

- **Graham's LPT scheduler with fitted cost model and work-stealing file shards (Epic C, C5).** Multi-module scans dispatch language modules longest-expected-first onto $\min(\text{nproc}, \text{JOBS})$ worker slots based on linear cost model coefficients ($a_{\text{lang}} \cdot \text{files} + b_{\text{lang}}$ in `benchmarks/cost-model.json`), provably achieving Graham's approximation bound $\text{makespan} \le (4/3 - 1/(3m)) \cdot \text{OPT}$. Real-time slot reclamation via `wait -n -p` tracks per-slot busy duration and emits slot utilization metrics in `profile.slots` and `profile.slot_utilization`. Within language modules, `ubs_core.shards` distributes file shards from a shared queue with work stealing across `--jobs` workers so straggler files do not serialize scanning. Unit tests in `test-suite/quality/test_scheduler.py` verify Graham's bounds against brute-force optimal schedules across dozens of problem instances.
- **Merkle-keyed incremental scan cache (Epic C, C4).** Per-file finding replay and directory-level Merkle subtree caching in `modules/helpers/ubs_core/cache.py` key cache entries by engine version, module checksum, rulepack hash, and options, using git ls-files blob IDs (clean git tree) or content hashes. Atomic writes and lock-free reads allow transparent caching across all 12 language scanners, with `--no-cache`, `UBS_CACHE_DIR`, and `ubs doctor --prune-cache` controls. Profile extras report cache statistics and hit rates.
- **Whole-project shadow copy eliminated.** All ten language modules implement contract v2 and receive per-language file lists via `--files-from` against the source tree directly. The meta-runner no longer builds a temporary shadow workspace copy for whole-project scans; `copy_file_list` is retained only for explicit multi-file targets, directory targets, and git modes (`--staged`/`--diff`). `copy_ms` has been dropped from the `profile` object (leaving `total_ms`, `list_ms`, `fanout_ms`, `merge_ms`, `modules{lang: ms}`) and the text profile summary line. Verified by `test_no_shadow_copy_for_whole_project` (scans with failing `rsync`/`tar` PATH shims succeed with identical totals and an empty shim log).
- **`scripts/cut-release.sh` is the one supported release path.** It bumps `VERSION`, `UBS_VERSION` and the README badge atomically, regenerates `MODULE_CHECKSUMS`/`HELPER_CHECKSUMS`/`SHA256SUMS`, rolls this changelog's `[Unreleased]` section under the new tag, verifies everything, then commits and creates the annotated tag. It never pushes, and it refuses to commit or tag unless `--yes` is passed or a terminal confirms (`--dry-run` previews, `--no-commit` only stages). CI runs the dry-run on every push. `docs/release.md` now documents this flow instead of the hand-run steps that produced #83/#86/#97.
- **Keyless cosign signatures and provenance for the release blobs.** The release workflow now signs `install.sh`, `ubs`, `SHA256SUMS` and `git_safety_guard.py` with `cosign sign-blob` (one `<asset>.sigstore.json` bundle each, attached to the release) and records GitHub build-provenance attestations for them, alongside the existing minisign signature. `scripts/verify.sh` verifies with cosign when no minisign key is configured (`UBS_VERIFY_WITH` forces a path), so integrity-first installs no longer need a pre-shared key. Exercised by the next release run, not locally.
- **Fail-closed helper verification.** A cached helper asset that fails checksum verification is now refused for scanning (exit 2 with a clear message) instead of being used anyway; `UBS_ALLOW_UNVERIFIED_HELPERS=1` is the explicit escape hatch and `UBS_REPO_RAW_BASE` lets tests serve assets from a local `file://` mirror. Covered by `test-suite/shareable/test_supply_chain.py` (tampered module, tampered helper, offline cache, mirror override).
- **`--exclude` takes path globs; languages move to `--exclude-langs`.** The README has documented `--exclude=legacy` as a path filter for a long time while the code treated the value as a language list. `--exclude=GLOB[,..]` now joins the `.ubsignore`/default ignore list (shadow-workspace copy, size guard, explicit file lists and every module's `--exclude` all honour it) and `--exclude-langs=CSV` carries the old meaning. No compatibility shim: a stale `--exclude=js` whose value names a language and matches no path exits 2 with the exact replacement flag, so an old invocation can never silently skip a directory that happens to share a language's name. Covered by five checks in `test_cli_contract.py`.
- **Profiling and a benchmark corpus.** `UBS_PROFILE=1` adds a `profile` block to json/toon output (`total_ms`, `list_ms`, `fanout_ms`, `merge_ms`, `modules{lang: ms}`) and a `Profile:` line to the text summary, measured in milliseconds inside the meta-runner (module wall time is recorded per language). `scripts/bench.sh` scans a fixed corpus — the fixture tree and a deterministic synthetic ~50K-line tree (plus `--large` 400K and `--oss` pinned repositories on demand) — N times and writes `benchmarks/latest.json` (median wall, CPU, peak RSS, timeouts, totals, engine and host facts) and appends to `benchmarks/history.ndjson`. `scripts/bench_cusum.py` runs a two-sided CUSUM on log wall time against `benchmarks/baseline.json` (k=0.5σ; h=6σ after measuring that h=4σ alarmed on 13.7% of white-noise windows) so noisy runners do not flake while a persistent 10% slowdown still trips within eight samples; unit-tested on white noise and a 10% step. A nightly `bench` job records `benchmarks/latest.json` (PR via the bot) and compares against the committed baseline once one exists.
- **`ubs robot-docs` and `ubs --schema` for agent loops.** `ubs robot-docs [guide|commands|examples|exit-codes|formats|env|all]` prints one JSON document (with `schema_version` and `ubs_version`) describing the workflow, every subcommand and flag with an example, the exit-code contract, the output formats and the environment variables. `ubs --schema[=json|jsonl|sarif|toon|error|all]` prints JSON Schema (draft 2020-12) for each output format, covering the combined report, the no-supported-languages result, the error envelope, partial runs and the SARIF invocation semantics. Both answer from static data before any lock, network or scan. Tests validate real outputs (clean, findings, partial, environment error, no-scan, JSONL lines, SARIF ok/partial/error) against the schemas with `jsonschema` (new test-only dependency group) and check that every advertised flag parses. Also fixed: `ubs --help` executed part of its own `--output` description as a command (backticks inside the unquoted usage heredoc).
- **CLI contract hardening.** `--format sarif` (space form), `--no-color`, `--output FILE`/`-o`, `--include-ext=`, `--rules=`, `--list-categories` and `--` are accepted; unknown options and invalid formats exit 2 instead of being silently treated as paths; `CI=true` also disables auto-update. `test-suite/shareable/test_cli_contract.py` pins the contract (12 checks) and runs in CI.
- **Manifest SARIF expectations.** `test-suite/run_manifest.py` parses SARIF output natively and manifest cases can assert `min_runs`, `min_results`, `require_rule_ids` and `forbid_rule_ids` per scan; JS/TS/polyglot SARIF cases were added.
- **Constant-time comparison detector (Python, Go) uses the two-tier vocabulary from #85.** Only qualified identifiers (`auth_token`, `api_key`, `password`) or strong terms count as secrets; bare `token`/`key`/`id` and metadata like `token_count` no longer trip the rule. New positive/negative fixtures under `test-suite/{python,golang}/security/parser_token_compare_*`.
- **Installer never installs an unverified `./ubs` by accident, and dependency binaries are digest-checked.** A `ubs` file in the current directory used to be installed silently, ahead of the verified release — a trap for `curl | bash` run from a directory containing a stale or planted copy. It is now installed only with `--local` (or when `install.sh` runs from a repository checkout, where the runner sits next to it), otherwise the installer says it is ignoring the file and fetches the verified release. ast-grep 0.45.3, jq 1.8.2 and typos 1.50.1 binaries are verified against pinned SHA-256 digests (five, five and five platform assets), ripgrep 15.2.0 against its published `.sha256` sidecars; a mismatch or unknown digest refuses the install, and `--skip-verification` names every verification it skips. `UBS_INSTALLER_BINARY_BASE` redirects dependency downloads (used by the harness to serve a tampered archive from a local mirror). The non-existent typos Windows-arm64 asset is no longer attempted.
- **`install.sh --uninstall` removes everything the installer wrote.** The quick-reference block now carries explicit begin/end markers (HTML comments) so it can be stripped from `.cursor/.gemini/.windsurf/.cline/.opencode` rules files, `.codex/rules/ubs.md` and `AGENTS.md` (legacy unmarked blocks are recognised too); files the installer created are deleted when nothing else is left. Uninstall also removes the Claude Code hook scripts and their `settings.json` registrations, `.github/copilot-instructions.md`, the Continue commands, the Aider `lint-cmd`/`auto-lint` lines, the auto-update cron job, the module cache, `install.conf` and `session.md`, the git pre-commit hook wherever git actually runs hooks from, the fish `ubs` function (all four lines) and the binary from every install directory the installer could have used. The harness proves it: `test_uninstall_roundtrip` fakes every agent, installs in easy mode and checks the filesystem is identical to the pre-install snapshot except the deliberate rc backup.
- **Installer hygiene.** A lock left behind by a killed installer no longer wedges every later run: the lock records its PID and is reclaimed when that process is gone (or, for PID-less locks, after an hour); a live lock still blocks. `--dry-run` now really touches nothing — no lock directory, no `~/.local/bin`, no `session.md`. The runner is downloaded into the installer's work directory (cleaned on every exit path) instead of `<install dir>/ubs.tmp`, which cleanup could not remove and which failed under a root-owned directory (#95). The `skip_bun` config key works like the flag, the ripgrep FreeBSD branch no longer requests an asset upstream never published, and five dead variables are gone. Harness scenarios `test_dry_run_touches_nothing` and `test_stale_lock_recovered` pin the behaviour.
- **Installer.** Claude Code integration writes a hook that reads the tool call JSON on stdin (the `$FILE_PATH` contract never existed), registers PostToolUse/PreToolUse hooks in `.claude/settings.json` idempotently, and installs `git_safety_guard.py` (verified against `SHA256SUMS`, shipped with each release). `--help`/`--info` work before the lock or any network access, action flags are order-independent, and a missing PATH entry is a warning rather than a failed install. `test-suite/install/run_tests.sh` gained three scenarios and runs in CI.
- **Docker image** ships the modules, installs `rsync`/`python3`/`unzip`, and pre-provisions the digest-verified ast-grep into `/opt/ubs/tools` at build time, so `docker run --network=none` scans work offline; a `docker-smoke` CI job proves it.
- **`scripts/new-module.sh` scaffolds a contract-v2 module.** One command creates `modules/ubs-<lang>.sh` (strict mode, the shared library, the contract's flag core, NUL-safe file discovery, one in-memory finding list rendered as text, json and SARIF, `--skip`/`--list-categories`, exit codes per the contract, `contract: v2` in `--help`), a buggy/clean fixture pair with a README, and two manifest cases; it refuses to overwrite anything and prints the shared-file steps it leaves to you. `quality/test_new_module.py` scaffolds a dummy language into a throwaway root and checks lint, both fixtures in json, SARIF levels, the toon refusal, `--skip`, and the overwrite refusal.
- **The module contract is a file.** `modules/contract.json` describes the language-module CLI in one place: the shared flag core, the flags only some modules accept (with their module lists), formats, exit codes, environment, summary keys, the rule-id grammar, and per module its extensions, manifest files and contract version. `scripts/gen_module_readme.py` renders the Options block of `modules/README.md` from it (`--check` flags drift), and `scripts/check_docs_claims.py` verifies the contract against every module's argument parser in both directions. Bead B4c (per-language file lists) and A8 (contract conformance) consume it.
- **`bin`, `obj` and `env` are ignored by content, not by name.** The flat default-ignore list skipped every `bin/`, `obj/` and `env/` regardless of what was inside, so a Go program under `bin/`, a Python package named `env` or sources kept under `bin/` were silently never scanned. The scan-list builder now decides per directory: `obj/` is skipped when it is C# build output, `env/` when it is a virtualenv, `bin/` when nothing under it has a source extension; the golang and cpp modules no longer drop `bin` wholesale either. `.pnpm` and `.bun` stores are always skipped. The CLI contract check builds each case and asserts what is and is not scanned.
- **The toon encoder is provisioned without a prompt, and `ubs doctor --fix` can fetch it.** Non-interactive installs (`curl … | bash -s -- --non-interactive`, CI, containers) now install toon_rust's `toon` from the digest-pinned release by default; `--skip-toon` (or `skip_toon` in install.conf) opts out and interactive runs still ask. `ubs doctor --fix` provisions the same asset into the tool cache next to ast-grep, verifying it against `TOON_ASSET_SHA256` before anything is placed, and `ubs` resolves the encoder as `TOON_TRU_BIN` > `TOON_BIN` > `tru` > `toon` > the cached binary. `scripts/check_docs_claims.py` fails when the digest tables in `ubs` and `install.sh` differ; the installer harness and the CLI contract both refuse a tampered asset served from a local mirror.
- **The benchmark records the single-file hook overhead.** `scripts/bench.sh` times `ubs FILE --ci` against the Python module alone on the same file (alternating pairs, warm-up discarded) and writes `single_file` with meta/module p50 and overhead p50/p95 next to the corpus results; `scripts/bench_cusum.py` tracks `overhead_ms_p95` in raw milliseconds (σ = max(20 ms, 15%) — the log transform is wrong for a difference near zero) and reports the 150 ms target as information until the fast-path work (bead C3b) turns it into a gate.
- **`python3` is found even where only `python` exists.** Git for Windows and some Windows installs ship `python` or the `py` launcher but no `python3`; the meta-runner, the modules and the 14 helpers all call `python3`. `ubs` now checks at start-up and, when python3 is missing but `python`/`py -3` is Python 3.9 or newer, prepends a per-run shim directory with a `python3` wrapper to PATH, so everything downstream works unchanged; `UBS_PYTHON=/path` forces an interpreter. `ubs doctor` prints the interpreter in use (and that it came through the shim). The CLI contract check rebuilds PATH without any python3 and requires helper-backed findings.
- **rsync is no longer required for anything.** Explicit multi-file targets, directory targets and `--staged`/`--diff` used to exit 1 with "rsync not found" (Git for Windows ships none); every workspace copy now goes through one helper that tries rsync, then tar, then a Python copy, driven by NUL-separated file lists. Directory targets are listed with the same ignore, binary/data and size rules as whole-project scans. `UBS_TEST_NO_RSYNC=1` is the test seam; the CLI contract checks both paths produce identical totals.
- **SARIF carries the heuristic findings, not only the ast-grep run.** `--format=sarif` from the Python, Rust, Ruby, Elixir and C++ modules used to contain only ast-grep results (Elixir's was always empty), so a file whose findings were all heuristic produced a SARIF with zero results while text and json reported criticals. Each of those modules now records its findings and code samples during the run and emits one document: the ast-grep run plus a `ubs-<lang>-heuristics` run with one result per recorded sample (rule ids `<lang>.heuristic.<slug>`, level by severity, real locations, `properties.occurrences` carrying the finding's full count; every result keeps a physical location, as the rule-quality harness requires). The meta-runner's SARIF permalink step no longer aborts on results without locations, and the rule-quality harness measures the ast-grep rule pack from the ast-grep runs only. `test-suite/shareable/test_sarif_parity.py` audits every language (json samples vs SARIF results) and `run_all.sh` asserts it for the five patched modules; JS heuristics and the modules without per-finding json records (bead K2) are reported, not asserted.
- **`--report-json` no longer costs a python process per finding.** The Python and JavaScript modules appended every finding (Python: every code sample too) through a fresh `python3` process, about 0.8 s per run in interpreter start-ups on one file; records are now plain TSV appends and one process assembles the report. The JSON produced is unchanged (the meta-runner's per-finding records and the shareable permalink checks pin it).
- **One post-processing pass per module run.** Inline suppressions, workspace and single-file path restoration, text-to-summary parsing, the partial marker and the metrics merge used to be four to six separate python/jq/sed spawns per module; they are now one python process (`postprocess.py`, written once per run), and the `.ubsignore` parser is plain bash. Semantics are unchanged (the contract, manifest, shareable and suppression checks pin them); hosts without python3 keep the old per-step chain.
- **Single-file scans skip the workspace.** `ubs FILE --ci` (what the agent hooks run on every edit) now hands one explicit source file straight to the module that owns its extension: no shadow workspace, no path restoration, no per-language detection probes. Measured on one Python file the meta-runner's own cost dropped from about 2.1 s to about 0.3 s on top of the module; the rest of what remained was the module doing project-level work for a directory target, which no longer happens. Findings keep the same path form as before (relative to the directory you ran from, permalinks included), and the inline-suppression pass is skipped when the file carries no `ubs:ignore`/`noqa`/`nolint` marker. Two or more targets, directory targets, `--staged`/`--diff` and files with extensions no module owns keep the workspace path unchanged. Measured text-mode overhead on top of the module is now about 0.3 s (the bead's 150 ms target is not met; what remains is a handful of jq/python passes over the output).
- **Whole-project scans copy only the files they will scan.** The meta-runner now lists the scan set up front (`rg --files` with the ignore patterns, then a pass that leaves out binary, media, archive and data files by extension and anything above `UBS_MAX_FILE_MB`, default 8 MB) and both the size guard and the shadow workspace use that list: a data directory next to the code no longer makes a small project "too large", and the workspace holds source files only. Modules scan the workspace exactly as before, so results are unchanged. `UBS_PROFILE=1` gains `list_ms`; the size-guard message says how many files were left out and why. New default ignores: `.next`, `.turbo`, `.nuxt`, `.svelte-kit`, `.output`, `storybook-static`, `.cache`, `.parcel-cache`. Still pending from bead B4: per-language file lists handed to modules (`--files-from`), language-scoped `bin`/`obj`/`env`, and vendor-layout detection.
- **The installer provisions toon_rust's encoder.** `install.sh` now offers the `toon` binary from Dicklesworthstone/toon_rust the way it offers ripgrep and jq: a release archive for linux/macOS amd64/arm64 (and Windows amd64) whose SHA-256 is pinned in `DEP_ASSET_SHA256` and checked before anything is moved into place, with `cargo install tru` as the fallback. `--skip-toon` (and `skip_toon` in install.conf) leaves it alone; the install summary and the readiness facts behind `ubs sessions` report `toon`. `ubs` resolves the encoder as `TOON_TRU_BIN` > `TOON_BIN` > `tru` > `toon` on PATH, so a plain `cargo install tru` (which installs the binary as `toon`) works without configuration. The installer harness refuses a tampered toon archive served from a local mirror and covers `--skip-toon`; the macOS smoke job installs the darwin asset from the real release and scans with `--format=toon`.
- **Shared module library (`modules/lib/ubs-common.sh`).** Every language module now sources one library for the primitives that lived in four to seven drifting copies: `json_escape` (one body; escapes every control character, safe under `set -u`, stdin fallback), `ubs_export_locale` (seven modules assigned `LC_ALL=C` without exporting it, so `sort`/`grep` ran under the user's locale), `ubs_validate_format` (a module asked for `--format=toon|jsonl` used to fall back to text silently; it now exits 2 explaining that the meta-runner produces those from json), `ubs_normalize_severity`, `ubs_now_ms`, `ubs_die`, `ubs_with_timeout`, and NUL-safe `ubs_list_files`/`ubs_count_files`. The library ships and is checksum-verified through the helper channel (`HELPER_ASSETS`/`HELPER_CHECKSUMS` key `lib/ubs-common.sh`), so cached modules always find it next to themselves; `quality/test_ubs_common.py` pins its behaviour (12 tests). Still per-module for now: file listing and counting call sites, finding emission and rendering (beads A4/A7).
- **JavaScript/TypeScript constant-time comparison detector uses the same two-tier vocabulary as Rust, Python and Go (#85).** A bare `token`, `key`, `nonce` or `session` no longer marks an identifier as a secret; qualified names (`authToken`, `api_key`, `sessionSecret`) and strong terms (`password`, `hmac`, `csrf`, `authorization`) still do, data-flow taint from an assigned secret still fires, and the issue #61 same-concept rule keeps `doneToken !== sessionNonce` quiet. This removed five false positives on UBS's own `type_narrowing_ts.js` helper; the fixtures that relied on bare `token` now use qualified names.
- **UBS scans itself in CI.** The `test` job runs `./ubs . --ci --fail-on-warning` on the repository and fails on any warning or critical; `.ubsignore` now skips only the fixture trees (the Go and TypeScript helpers were being ignored to hide findings, which are fixed instead). Bash < 4 is refused with exit 2 and a `brew install bash` hint by both `ubs` and `install.sh`.
- **Documentation claims are checked against the code.** `scripts/check_docs_claims.py` (stdlib, run by `run_all.sh` and the CI lint job) fails when a `--flag` shown on a `ubs`/`install.sh` command line in the docs is not accepted by the binaries (ubs, its subcommands, every module, the installer), when a "N languages" claim disagrees with `ALL_LANGS`/the module count, when `modules/helpers` and `HELPER_CHECKSUMS`/AGENTS.md disagree, when `VERSION`/`UBS_VERSION`/the README badge differ, when the Python pin differs anywhere (pyproject, uv.lock, workflows, flake, docs), when README's exit-code table differs from `robot-docs`, or when an installer help option has no parser arm. Its first run found and fixed two real gaps: `--profile` was accepted but absent from `ubs --help`, and `ubs sessions --config-dir` was only documented in the subcommand help. `modules/README.md` is checked too: every module on disk must be named, and every flag in its Options block must have a parser arm in each module it is claimed for (all modules by default, the parenthesised subset, "all modules except X", or "same modules as --other").
- **One PR gate, sharded manifest.** `run_manifest.py --shard I/N` runs a deterministic, order-preserving slice of the enabled cases (every case in exactly one shard, sizes within one; unit-tested). `ci.yml` now runs the manifest as four parallel shards next to the harness, installer, self-scan, Docker and macOS jobs, and no longer duplicates a 14-case smoke subset; `manifest.yml` is retired to a manual no-op (workflow files are never deleted here) and `test-suite.yml`'s full `run_all.sh` moves to main pushes, a nightly schedule and manual runs instead of every PR.
- **Test runner names the step that wrote into the checkout.** `run_all.sh` snapshots the untracked-file set before the gates and after every step reports new paths outside `test-suite/artifacts/`, `test-suite/goldens/` and `.beads/` with the step's name; in CI (or `UBS_TEST_HYGIENE=strict`) the run fails, locally it warns because other agents create files in the checkout concurrently. Nothing is deleted. Background: a contract check once left four report files at the repo root and nobody noticed for hours. `quality/test_run_all_hygiene.py` pins the behaviour.
- **Test runner reports every failure, and golden mismatches say what to do.** `test-suite/run_all.sh` runs each gate through `run_step`, prints a PASS/FAIL line per gate and a summary naming every failed step instead of aborting at the first `set -e` failure. A golden mismatch in the rule-quality harness now classifies itself — `COVERAGE REGRESSED` (rules/results/counts went down: fix the detector or fixture) versus `GOLDEN STALE` (additions only) — lists the differing paths and prints the exact regenerate command. A `goldens-bot` CI job regenerates both goldens on every push to `main` and opens or updates one PR with the diff, so stale goldens no longer keep CI red for weeks.
- **shellcheck at warning level is now a gate** for `ubs`, `install.sh`, `scripts/`, the test harnesses and the git/Claude hooks (the language modules stay at error level until the shared-library work retires their unused boilerplate). The remaining warnings in the meta-runner and installer were fixed: masked return values in `local x=$(…)`, an array/scalar name clash in the text-report parser, unquoted command-substitution splitting of the detected-language list, and an assigned-but-never-read remote URL.
- **README no longer advertises a Scoop install.** The `dicklesworthstone/scoop-bucket` exists and lists ubs, but carries no `ubs.json` manifest, so the documented `scoop install` failed; the section is gone until the manifest is published (tracked in bead s2k5.2).
- **CI coverage for the other platforms and channels.** A `macos-smoke` job proves the bash-3.2 guard, runs `ubs doctor`, smoke scans and the installer harness under Homebrew bash, and checks the Homebrew tap install; the Nix workflow now runs the packaged `ubs` and asserts the dev shell provides the documented tools; the lint job checks that `CHANGELOG.md` keeps an `[Unreleased]` section. The installer harness gained an agent-detection scenario (fake TabNine, Replit and Copilot; `crontab` shimmed) that pins the README integration table to the code. A `windows-smoke` job (windows-latest, Git Bash) runs `--version`, `doctor`, JS and Python smoke scans, a directory with spaces, a CRLF fixture and a single-file scan; it was written without a Windows machine to observe it on, so its first run on `main` is the observation.

### Fixes

- **Threshold-ladder pattern finding reconciliation in warm-cache scans.** Multi-occurrence patterns with minimum count thresholds (such as `py.debug.print`) now reconcile total finding counts across both cached and newly scanned files before emitting findings, preventing stale warnings when scanning small subsets of clean files from a warm cache.
- **The Swift shell-execution rule no longer reports every SwiftUI `.font(.system(size:))` as `system(3)`.** `\b(?:system|popen)\s*\(` matches at the boundary between `.` and the name, so Swift's implicit- and qualified-member expressions — `.font(.system(size: 13))`, `Font.system(size: 12)` — were reported at Critical severity: 588 findings and zero true positives on a 117-file SwiftUI app, which makes the CI gate the tool advertises unusable there. `system`, `popen` and `posix_spawn` now require that no `.` or identifier character precede the name, and a Swift method *declaration* named `system` or `popen` is not a call to the C one either. Module-qualified C calls (`Darwin.system(...)`, `Glibc.popen(...)`) are the one legitimate dotted form and are still reported. Manifest cases `swift-shell-exec-member-calls-clean` (the reporter's false positives, plus same-named method declarations) and `swift-shell-exec-free-functions-buggy` (`system`, `popen`, `posix_spawn` with `sh -c`, `Darwin.system`, and a shell-backed `Process`) pin both directions. (#101)
- **A broken cargo environment is partial, not critical.** When cargo exits without compiler diagnostics (a build wrapper such as rch returning 103 or "remote build admission is paused", a missing toolchain component), the Rust module used to report a critical per phase, so a clean crate came out with three criticals. Those failures are now warnings with a "Not evaluated" info per phase and the wrapper's message; the module reports `status: partial` with `module_error: CARGO_UNAVAILABLE`, which the meta-runner now keeps (it used to overwrite a module's status with its own), so the run is `partial` and exits 2 unless `UBS_ALLOW_PARTIAL=1`. Real compiler errors, clippy lints and test build failures with diagnostics stay exactly as before. Manifest case `rust-clean-cargo-unavailable` pins it with a cargo shim.
- **cargo-deny no longer turns every Rust project without a deny.toml into a critical.** cargo-deny's built-in policy allows no license at all until a `deny.toml` lists them ("license is not explicitly allowed"), so the module's `licenses` check reported "cargo-deny errors" for any crate that had not configured it. The Rust module now runs `cargo deny check advisories bans sources` by default and adds `licenses` only when `deny.toml`, `.deny.toml` or `.cargo/deny.toml` exists, with an info line saying the licenses check was skipped and why.
- **Rust cargo phases ran nothing from v5.0.0 to v5.3.13 and reported "clean".** `run_cargo_subcmd` built its argv with an unquoted `($@)` from a single `bash -lc '<cmd>'` string, so every one of the eight cargo phases (categories 12-14) executed `bash -lc cd`, produced an empty log, and was scored as 0 warnings / 0 errors. Commands are now passed as argv and run directly in the scan root (no login shell, so the caller's PATH decides which `cargo` runs), a non-zero exit without diagnostics is reported as a failure with the exit code and last log line instead of "clean", and the cargo phases refuse to run when the scan root has no `Cargo.toml` (targeted scans run in a shadow workspace; cargo would otherwise resolve a manifest above the temp dir). Static-only mode is now reachable and honest: the meta-runner forwards `--no-cargo` to the Rust module, `UBS_SKIP_RUST_BUILD=1` covers dependency hygiene (category 14) as well, each skipped category emits a typed `Not evaluated: ...` finding with the reason, the unqualified "EXCELLENT" banner is withheld when cargo phases were skipped, and the findings JSON carries `meta.cargo_execution {status, reason, invoked, skipped_categories}`. `test-suite/shareable/test_meta_runner_modes.py` now plants a sentinel `cargo` on PATH as a positive control. The tool-detection banner also names the lever that actually suppressed the phases (`--no-cargo`, `UBS_SKIP_RUST_BUILD=1`, `cargo not found on PATH`, `no Cargo.toml in scan root`) instead of always claiming `--no-cargo`. (#99)
- **Machine-readable error envelope; partial runs are no longer green.** A scanner module that times out or crashes is now reported with `status: timeout|error` on the scanner, `status: partial` plus `failed_modules` at the top level, and the run exits 2 (`UBS_ALLOW_PARTIAL=1` restores the findings-based exit; the envelope still says partial). Previously a timeout produced a synthetic critical finding and a findings-style exit that CI read as "one bug", and environment errors / size refusals were text on stderr with an empty stdout in `--format=json|sarif` mode. Refused scans (directory too large, `$HOME`, `/`) and environment errors now emit one object on stdout in every machine format — `{"error","status","reason","exit_code":2,…}`, `"type":"error"` in JSONL, and a SARIF run with `invocations[0].executionSuccessful=false` — with the human text on stderr. SARIF output of a partial run marks every run `executionSuccessful=false` with a `toolExecutionNotification` per failed module. Covered by seven new checks in `test_cli_contract.py` (`UBS_TEST_RUNNER_NO_AST_GREP=1` is the runner's test seam for the ast-grep error; the JS module's `UBS_TEST_FORCE_NO_AST_GREP` keeps its meaning).
- **A checkout's own modules are never downloaded over.** When `ubs` runs from a repository checkout it uses `modules/` next to itself; `--update-modules` and the checksum-mismatch "refresh" used to re-download the tagged module over that working tree (which silently reverted an edited `ubs-python.sh` to the v5.3.13 copy). Both now leave checkout modules alone: `--update-modules` prints a notice, and a checkout module that does not match `MODULE_CHECKSUMS` fails with the exact fix (`scripts/update_checksums.sh`) instead of being replaced.
- **Shareable output parity: git metadata and permalinks in JSON and SARIF, honest HTML baseline.** stdout `--format=json` now carries `git.{repository,commit,blob_base}` and every finding sample with a file and line gets a GitHub `permalink`; SARIF result locations carry `properties.permalink`. Permalinks are built relative to the git top level, so scanning a subdirectory no longer links to the wrong path (the text report had the same bug). The per-finding samples in stdout JSON used to name the shadow workspace (`/tmp/tmp.XXXX/scan/…`); they now name the user's paths. The HTML report shows the Baseline/Δ columns only when `--comparison`/`--baseline` was given (a zero baseline made every count look like a regression), and text mode prints a one-line `Δ vs baseline` when a comparison is present. `test_shareable_reports.py` now checks all of this, including that deltas are numerically correct and that the `--baseline` alias works.
- **`--format=toon` fails loudly without an encoder.** When toon_rust's `tru` is missing, not on PATH, or `TOON_TRU_BIN` points at something else, ubs used to print plain JSON while reporting `Format: toon`; it now exits 2 with the environment error envelope (`reason: toon-encoder-missing`) before scanning, with the install hint on stderr. `UBS_TEST_FORCE_NO_TOON=1` remains the test seam; the `toon-format-fallback` manifest case and two contract checks pin the behaviour.
- **Python `py.json.loads-no-try` no longer reports guarded calls.** The ast-grep pattern only recognized a `try` whose body was a single statement, so every `json.loads` inside a multi-statement `try … except` was reported as unguarded (found by the self-scan on the new claim checker). The rule now looks for any enclosing `try` statement with an `except` clause.
- **Scan-mode mismatches are fatal.** When a module fails checksum verification or cannot be provisioned, the meta-runner now exits 2 instead of reporting a partial "clean" result, and the negated `$?` test that hid this is gone.
- **`--format=sarif` no longer fails for JavaScript/TypeScript with "Duplicate rule id".** The per-grammar rule variants introduced for #93 reuse each base rule's id on purpose, but SARIF mode loaded the whole rule directory into one `ast-grep scan -c`, which rejects duplicate ids — every SARIF scan of a JS/TS tree has exited 2 since v5.3.12 (the meta-runner then emitted a degraded summary-only SARIF run). `modules/ubs-js.sh` now scans the base pack and each `__variants-<grammar>.yml` as separate rule sets and merges the SARIF runs (`run_sarif_rule_pack_scan`). The rule-pack SARIF evidence golden was regenerated: the JS corpus now reports 201 results across 37 rules because `.ts`/`.tsx` fixtures finally contribute.
- **Test gates are green again on non-C locales and on `main`.** `test-suite/run_all.sh` sorts dumped rule ids under `LC_ALL=C` so the Go inventory check no longer depends on the developer's collation, and `rust-loop-scope-collection-push-clean` (a #96 perf-heuristic regression fixture) dropped a stray `security` tag that made the quality harness demand a non-existent buggy twin — the reason the "UBS Test Suite" workflow had been red since 2026-08-17. `test-suite/goldens/rule_coverage.json` regenerated accordingly.

### Housekeeping

- **Rust fixture crates declare `license = "MIT"`.** The Rust module now runs `cargo deny check advisories bans licenses sources`, and cargo-deny's default policy reports an unlicensed crate as an error, which turned the `rust-clean` manifest case red; the four fixture manifests under `test-suite/rust/` carry the repository's license so the clean fixture stays clean. `scripts/bench_cusum.py` reports a corrupt history, latest or baseline file as one clear error instead of a traceback.
- **Dev toolchain pinned to CPython 3.14.** `pyproject.toml` (`>=3.14,<3.15`), `uv.lock`, every workflow (`python-version: "3.14"`, `uv sync --locked --python 3.14`), the Nix dev shell (`python314`) and the docs now agree on one interpreter; the helpers shipped to users keep running on the system `python3` (≥ 3.9) as before.
- **Dependency refresh.** ast-grep pin 0.40.1 → 0.45.3 (new `AST_GREP_ASSET_SHA256` digests for all five targets; CI installs the same version via `@ast-grep/cli@0.45.3`); installer binary fallbacks ripgrep 14.1.0 → 15.2.0, jq 1.7.1 → 1.8.2, typos 1.28.4 → 1.50.1; release toolchain jq 1.8.2 / ripgrep 15.2.0 (`ripgrep_<ver>-1_amd64.deb` naming) / uv 0.12.9 / syft v1.51.1 / cosign v3.1.3 via cosign-installer v4.1.2 (Cosign v3 bundles need Cosign ≥ 3 to verify — noted in `docs/security.md`); GitHub Actions bumped to their current majors (checkout v7, upload-artifact v7, download-artifact v8, setup-uv v10, install-nix-action v31 with Nix 2.35.2, docker/* v4 and build-push-action v7, action-gh-release v3, repository-dispatch v4, sbom-action pinned to v0.24.2); toon_rust v0.2.4; `flake.nix` on nixpkgs `nixos-26.05`; Docker base `debian:trixie-slim`.
- `MODULE_CHECKSUMS` (js, python, golang) and `SHA256SUMS` regenerated; `scripts/check-version-tag-drift.sh` will flag those modules against `v5.3.13` until the next tag is cut with `scripts/cut-release.sh`.
- **Docs corrected to match the code:** AGENTS.md, SKILL.md, `modules/README.md` and the README now state 10 languages, the real flag set, exit codes 2/3, the stdin hook contract, the measured performance table, and the suppression comment placements that actually work.

---

## [v5.3.13] - 2026-08-17 [Release]

### Fixes

- **#95 — installer no longer sudo-creates user-path install dirs; clear EACCES diagnostics; real resolved tag in the banner (`d5fc4d4`).** Root cause (found in the v5.3.12 release e2e): with `--install-dir` pointing at a user-writable path that did not exist yet, `maybe_sudo()` probed the missing directory with `-w`, which always fails, so the installer took the sudo branch and created the bin dir root-owned; the subsequent unprivileged download then died with a misleading network-flavored error (curl exit 23 / EACCES). `maybe_sudo()` now probes the nearest *existing* ancestor of the target, chowns back any sudo-created path under `$HOME`, and re-evaluates `use_sudo` once the directory exists. Permission failures are now diagnosed as permission failures, and the completion banner reports the actually-resolved release tag instead of a guess.
- **#96 — Rust loop-context false positives (`548540e`).** `for\b[^{;]*\{` matched `impl Trait for Type {` and `for<'a>` HRTBs, so every allocation inside a loop-free impl body was flagged as string-allocation-inside-loop; the loop regex now requires an `in` clause before the brace. Cold error-path closures (`map_err`, `ok_or_else`, `unwrap_or_else`, `or_else`, `map_or_else`, `expect_err`) and `async`/`async move` blocks are masked so failure-branch or deferred allocations are not charged as per-iteration cost. Clean fixture and manifest row added.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.13`; `SHA256SUMS` regenerated against the final `5.3.13` bytes. The rust module change in #96 already refreshed `MODULE_CHECKSUMS` in its own commit, so `scripts/check-version-tag-drift.sh` reconciles once `v5.3.13` is tagged.

---

## [v5.3.12] - 2026-08-17 [Release]

### Fixes

- **#90 — deep_guard recognizes membership-test guards and calibrates severity (`387e85b`).** `Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : fallback` — the exact reported false positive — is no longer flagged: membership-test ternary conditions (`hasOwnProperty.call`, `Object.hasOwn`, the binary `in` operator) now mark the whole ternary as a guarded region, `if` bodies guarded by a membership test are treated consistently, and static `Builtin.prototype.method` chains count as guarded. The persisted deep_guard metric (extras/report JSON) now carries an explicit `severity` field mirroring the printed tier — warning at worst, info otherwise, good when fully guarded — across js/python/ruby, so downstream consumers can never surface defensive-access lint as Critical.
- **#91 — `ubs:ignore` placement is honored (`25729a1`).** The suppression marker now works when it sits on the previous line, on any physical line of a multi-line statement, or after a formatter moves a trailing marker inside a block-opening `{`. README documents the accepted placements. Fixture: `suppression_placement.ts`.
- **#92 — multi-line `.then().catch()` no longer trips then-no-catch (`25729a1`).** The grep double-check that re-flagged multi-line `.then().catch()` chains (and comments mentioning `.then(`) was removed, so those stay clean under `--fail-on-warning`.
- **#93 — TS/TSX rule-variant coverage (`25729a1`, calibration follow-up `2f0275e`).** `js.async.then-no-catch` language variants now fire on `.ts` and `.tsx`, not only `.js`. Follow-up calibration: `js.async.await-no-try` is info severity (bare `await` cannot see caller-side try/catch or a returned `.catch()`; dangling-promise and then-no-catch still cover genuinely unhandled cases), the hook-deps keyword set includes TS operator words seen in `.ts`/`.tsx` callbacks, module-level function names are skipped as hook deps, and `catch (err)` bindings are callback-local.
- **#94 — Python interpolated-SQL provenance tiers (`25729a1`).** Interpolated SQL is now classified static / unknown / tainted: module-level constant f-strings (the Alembic seed-migration pattern) are silent, imported names of unknown origin report as Warning rather than Critical, and tainted interpolation keeps its Critical tier.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.12`; `SHA256SUMS` regenerated against the final `5.3.12` bytes. The js/python/ruby module changes above already refreshed `MODULE_CHECKSUMS` in their own commits, so `scripts/check-version-tag-drift.sh` reconciles once `v5.3.12` is tagged.

---

## [v5.3.11] - 2026-08-16 [Release]

### Features

- **#88 — directories are now accepted as extra positional scan targets (union scan, `a91f242`).** `ubs src/ test/ scripts/` previously failed with a misleading `file not found: test/` because every extra positional arg was validated as a regular file (pre-existing since v5.0.7). Positional targets are now collected and classified after the parse loop: exactly one directory keeps the classic whole-project scan, while any other shape becomes an explicit target list that may mix files **and** directories, scanned as a union from one shadow workspace rooted at the cwd. Directory targets copy recursively with the global ignore patterns (defaults + `.ubsignore`) and respect the `UBS_MAX_DIR_SIZE_MB` size ceiling; explicitly named files still win over ignore patterns; missing targets report `scan target not found` and exit 2.

### Fixes

- **HIGH: `..` directory targets no longer escape the shadow workspace (`58de8a8`, #88 follow-up).** A relative directory target containing `..` (e.g. `ubs ../lib main.c` from a subdirectory) survived into the shadow-copy destination path, so the copy landed *outside* `files_scan` and the named directory was silently never scanned — while the run still exited 0 with a green summary. Directory targets are now canonicalized (`cd && pwd -P`) before deriving the in-workspace relative path: targets under the scan root keep their relative layout, targets outside it are nested under their full path with the leading slash stripped, matching the containment absolute-path directory targets already had.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.11`; `SHA256SUMS` regenerated against the final `5.3.11` bytes. Modules/helpers are byte-identical to v5.3.10, so `MODULE_CHECKSUMS`/`HELPER_CHECKSUMS` are unchanged and `scripts/check-version-tag-drift.sh` holds once `v5.3.11` is tagged.

---

## [v5.3.10] - 2026-08-16 [Release]

### Fixes

- **Self-update hardening (`f70f721`) — supersedes v5.3.9's published `ubs` asset, which still carries the buggy updater.** Post-release adversarial review of the v5.3.9 self-update found two HIGH bugs, both fixed:
  - **Symlinked installs no longer break on self-update.** The updater staged and `mv`'d against `$0` verbatim, so when `ubs` was invoked through a symlink (e.g. a Homebrew-style `bin/ubs -> ../cellar/.../ubs`), the symlink itself was replaced with a regular file and the real install was left stale. `script_path()` now resolves symlinks and the update replaces the actual target.
  - **Install permissions survive self-update.** The staged copy inherited `mktemp`'s `0600` mode, and a failure of the follow-up `chmod` was swallowed — a root-owned install could be left non-executable (or unreadable) for other users. The updater now captures the existing install's mode, applies it to the staged file, and treats a `chmod` failure as fatal before the atomic replace.
- **MEDIUM: overriding `UBS_RELEASE_BASE` now warns loudly** that update artifacts are being fetched from a non-default base, instead of silently redirecting the supply chain.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.10`; `SHA256SUMS` regenerated against the final `5.3.10` bytes. Modules/helpers are byte-identical to v5.3.9, so `MODULE_CHECKSUMS`/`HELPER_CHECKSUMS` are unchanged and `scripts/check-version-tag-drift.sh` holds once `v5.3.10` is tagged.

---

## [v5.3.9] - 2026-08-15 [Release] — superseded by v5.3.10

### Security

- **#87 — the install path and self-update now actually verify signed release artifacts.** Three gaps closed by `bf8b92d`:
  - `install.sh`'s live install path previously fetched `ubs` **and** its `SHA256SUMS` from the same unpinned `main` branch (self-referential, so not independent verification) while the correct verification functions sat as dead code. The installer now downloads `ubs` from the **release artifacts** (release-pinned via `VERSION`, or GitHub's `releases/latest/download` alias when piped from curl) and verifies it through `fetch_checksum_bundle` + `verify_download_checksum`; unfetchable or mismatched checksums abort with a clear error — no silent fallback to unverified sources. When `UBS_MINISIGN_PUBKEY` is set, the `SHA256SUMS` minisign signature is verified as well.
  - `ubs --update` no longer swallows failures: fetch or verification errors propagate as a nonzero exit instead of always exiting `0`.
  - Self-update no longer overwrites `$0` with unpinned, unverified `main` content — it is pinned to release artifacts and verified against the release `SHA256SUMS` before the binary is atomically replaced.
- This release exists so the fix is user-visible: the hardened installer/self-updater only reaches users through release artifacts, which v5.3.9 provides.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.9`; `SHA256SUMS` regenerated against the final `5.3.9` bytes so `scripts/check-version-tag-drift.sh` holds once `v5.3.9` is tagged (modules/helpers are unchanged since v5.3.8).

---

## [v5.3.8] - 2026-08-04 [Release]

### Fixes

- **#68 — "nothing was checked" is no longer a pass.** When no scanner actually ran (unsupported-language-only trees, module resolution failures), the meta-runner now exits with a distinct code `3` no-scan contract instead of a green exit `0`, so CI gates cannot silently pass on an empty scan.
- **#69/#71 — `--emit-findings-json` emits valid JSON for samples containing double quotes and control characters** (Rust module); two golden cases (`rust-findings-json-escaping`, `rust-findings-json-control-chars`) pin the escaping.
- **#70 — the Rust module's embedded analyzers consume the module's authoritative filtered file list** (`--exclude` / `--strict-gitignore` / `--exclude-tests`) instead of re-walking the tree, with new `exclude_dirs` / `exclude_tests_mod` fixture pairs pinning both directions.
- **#75 — scanner exclusions are forwarded to the JS/TS type-narrowing helper**, so excluded paths can no longer resurface as narrowing findings.
- **#76 — `continue`/`break` are treated as guard exits in TS type narrowing** (both the compiler-API path and the single-line fallback analyzer), eliminating false "possibly undefined" reports after early-continue guards.
- **#77 — inline `ubs:ignore` is honored on archive entry-path findings** in the JS analyzer.
- **#79 — `--version` reports the UBS install's own git suffix, not the caller's cwd**, pinned by a version-identity check in `test_meta_runner_modes.py`.
- **#81 — Elixir/Ruby scanned-file counts no longer depend on awk NUL handling**, restoring correct per-module file totals.
- **#84 — inline `ubs:ignore` suppressions drop from JS totals at count time**, so a fully suppressed file yields exit `0` instead of a nonzero exit with phantom counts (reported via the Homebrew tap install).
- **#85 — parser/domain vocabulary no longer triggers the Rust constant-time comparison detector.** The detector's sensitivity vocabulary is now two-tier: strong terms (`secret`, `password`, `signature`, `csrf`, `hmac`, ...) fire standalone unless followed by schema/metadata vocabulary (`signature_format`, `credential_type`, `jwt_header`), while weak parser/domain vocabulary (`token`, `key`, `digest`, `nonce`, `session`, ...) requires a security qualifier (`auth_token`, `api_key`, `session_token`). A bare parser `token` iterator can no longer taint comparisons like `candidate == "BR2"` (the NAIC bond-holdings parser false positive reported in PR #85; implemented independently per the no-outside-contributions policy). New fixture `test-suite/rust/clean/parser_token_compare.rs` pins the family.
- The JS type-narrowing helper now tolerates `typescript` packages that lack the compiler API, falling back to the heuristic analyzer instead of erroring.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.8`; `MODULE_CHECKSUMS`, `HELPER_CHECKSUMS`, and `SHA256SUMS` regenerated against the final `5.3.8` bytes so `scripts/check-version-tag-drift.sh` holds once `v5.3.8` is tagged.

---

## [v5.3.7] - 2026-07-23

### Fixes

- **#66 — the Python "'is' with literals" check no longer matches the English word "is" inside string literals or comments.** The check was a bare `rg` for ` is <literal>`, so any prose containing `... is "respond"` — LLM prompt templates in triple-quoted strings, docstrings, `# comments` — was reported as an identity comparison. The text lived inside a string, so a `# ubs:ignore` marker could not even be attached to suppress it, and prompt-carrying modules could never pass a `--fail-on-warning` gate. The check is now AST-backed (`ast.Compare` with an `Is`/`IsNot` operator against a `str`/`bytes`/`int`/`float`/`complex`/`bool` constant, a container display, an f-string, or a signed numeric literal), so only a real `is` operator in code can produce a finding; `x is None` remains unflagged, `ubs:ignore` still suppresses, and the old regex is retained as a fallback when `python3` is unavailable. New paired fixtures `test-suite/python/quality/is_literal_{clean,buggy}.py` pin both directions.
- **#67 — `py.open-no-encoding` no longer fires on `open()` calls that pass `encoding=`.** The rule's exclusion clause, `has: { pattern: encoding=$ENC }`, parsed standalone as an *assignment statement* and could therefore never match a `keyword_argument` node — so the rule fired on every `open()` call in a file, single-line ones included. The exclusion is now an anchored `context`/`selector` pattern matched against the direct children of the call's `argument_list`, which sees a formatter-wrapped multi-line argument list exactly like a single-line one. Explicit binary mode (positional `"rb"`/`"wb"`/… or `mode="rb"`) is also excluded, since `encoding=` is a `TypeError` there. `py.open-no-with` (the other half of the report, fixed in #64 by matching a `with_item` ancestor) is now pinned by a regression fixture so multi-line `with open(...)` cannot regress again. New paired fixtures `test-suite/python/quality/open_with_encoding_{clean,buggy}.py`; both rules still fire on a non-context-managed `open()` and a text-mode `open()` without `encoding=`.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.7`; `MODULE_CHECKSUMS` and `SHA256SUMS` regenerated against the edited `modules/ubs-python.sh`, keeping `scripts/check-version-tag-drift.sh` satisfiable once `v5.3.7` is tagged.

---

## [v5.3.6] - 2026-07-19 [Release]

### Housekeeping

- **#65 — version bumped to `5.3.6` to clear version-tag checksum drift.** The `modules/ubs-python.sh` changes released in #64 left `MODULE_CHECKSUMS` on `main` ahead of the `v5.3.5` tag; bumping `VERSION`, `UBS_VERSION`, and the README badge restores the invariant that a runner from `main` can fetch its modules from `v$UBS_VERSION`.

---

## [v5.3.5] - 2026-07-10 [Release]

### Fixes

- **#61 — the JS/TS "Secret/token comparisons without timing-safe equality" rule no longer fires on public nonces or literal-tainted names.** The rule's file-wide, scope-blind identifier taint produced false-positive CRITICALs in two shapes: (1) a sensitive word appearing only inside a string literal (e.g. `"completion_token"` in a `Set` of strings) tainted the same-named variable for the whole file — string-literal contents are now stripped before deciding taint (same flat-taint class fixed for Go in #54); (2) a comparison of two differently-named sensitive concepts (e.g. `doneToken !== sessionNonce`) was flagged even though it is not a secret self-comparison — weak terms are now grouped into concept families, and a purely name-based (no data-flow taint) two-sided comparison is only flagged when both operands name the SAME concept. Real checks such as `userToken === validToken` still fire. Adds a public-nonce clean fixture, manifest case, and a positive control to the buggy fixture.
- **toon_rust#62 — the TOON encoder is now identified by content, not basename.** `looks_like_toon_rust_encoder` hard-banned any binary named `toon` and only accepted `tru`; toon_rust now installs its Rust encoder as `toon`, so the basename ban rejected a correct install and UBS silently fell back to JSON output. The probe now matches the `--help`/`--version` signature of the Rust reference implementation, accepting the real encoder under either name while still rejecting the unrelated Node.js `toon` CLI.

### Housekeeping

- Rotated the minisign release-signing key (README/`docs/security.md` pubkey).
- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.5`; `SHA256SUMS` refreshed against the bumped `ubs` bytes. Resolves the version-tag checksum drift reported in #63 (main's js module vs the v5.3.4 tag).

---

## [v5.3.4] - 2026-07-06 [Release]

### Fixes

- **#60 — each language module is now bounded by a per-module `timeout` and its process group is reaped, eliminating whole-scan hangs.** A single misbehaving module (e.g. a `ripgrep`/helper subprocess that stalled or spawned children) could previously wedge the entire scan indefinitely. The meta-runner now runs every language module under `timeout`, tears down the module's full process group on exit, and reports a distinct `MODULE_TIMEOUT` result instead of blocking forever, so one slow language can no longer take down the run.
- **#58 — `install.sh` no longer aborts the install when the pre-commit hook cannot be set up outside a real git repo**, and the hook is now written to git's real hooks directory (honoring worktrees and `core.hooksPath`) rather than a hardcoded `.git/hooks` path.

### Housekeeping

- `VERSION`, `UBS_VERSION` (in `ubs`), and the README version badge bumped to `5.3.4`; `SHA256SUMS` refreshed against the bumped `ubs` bytes.

---

## [v5.3.2] - 2026-05-24

### Fixes

- **#51 follow-up — two more source-scanning count pipelines now honor `// ubs:ignore`.** Second-pass fresh-eyes review found two further bypass sites that v5.3.0 / v5.3.1 missed: `modules/ubs-golang.sh` "exec shell interpreter" rg-fallback (cat 5 SECURITY — pipes `rg ... | wc -l` directly, ignoring per-line markers), and `modules/ubs-swift.sh` "URLSession task creation sites" (cat 14 NETWORKING — strips line content via `awk -F: '{print $1":"$2}' | sort -u | wc -l` for unique-tuple counting, so `// ubs:ignore` in the content was dropped before any counter could see it). Golang fix pipes through `count_lines()`; Swift fix inserts `grep -v 'ubs:ignore'` BEFORE the content-stripping awk so the marker has a chance to filter. `MODULE_CHECKSUMS` (golang, swift) and `SHA256SUMS` refreshed.

---

## [v5.3.1] - 2026-05-24

### Fixes

- **#51 follow-up — three additional source-scanning count pipelines now route through `count_lines()`.** Fresh-eyes review of the v5.3.0 sweep found three source-scanning pipelines that still went through `grep -c` / `grep -Ec` and silently ignored per-line `// ubs:ignore` / `# ubs:ignore` markers: `modules/ubs-swift.sh` "String += in loops" (cat 17 PERFORMANCE), `modules/ubs-swift.sh` "sleep/usleep in tests" (cat 21 TESTING), and `modules/ubs-rust.sh` "todo!/unimplemented! in tests" (cat 11 TESTS & BENCHES). All three now use `count_lines()`; the trailing `awk 'END{print $0+0}'` post-processor is replaced with `${count:-0}`. `MODULE_CHECKSUMS` (rust, swift) and `SHA256SUMS` refreshed.

---

## [v5.3.0] - 2026-05-24

### Fixes

- **#51 — `ubs:ignore` now respected by every count pipeline.** PR #24 introduced the `count_lines()` helper that strips per-line `// ubs:ignore` / `# ubs:ignore` markers, but a subset of rules in 6 language modules piped their `GREP_RN` output straight through `grep -c` / `grep -cw`, bypassing the helper. Those rules silently ignored the marker. This release routes every source-scanning count through `count_lines()`. 21 bypass patterns fixed across `ubs-js.sh` (7), `ubs-python.sh` (8), `ubs-java.sh` (3 unique × 7 duplicates from copy-pasted templates = 10 lines), `ubs-cpp.sh` (2), `ubs-golang.sh` (1), and `ubs-swift.sh` (1). Tool-output counters (cargo audit log, xcodebuild output, mix dialyzer output, SARIF JSON, Cargo.toml section headers) are intentionally left as `grep -c` since `ubs:ignore` is not meaningful there.

### Features

- **#52 — per-language `--skip-LANG=N` plus loud warning on ambiguous bare `--skip=N`.** Category numbers are NOT stable across language modules — `--skip=8` silences `FUNCTION & SCOPE ISSUES` in JS but `SECURITY FINDINGS` (critical TLS bypass, hardcoded secrets) in Rust. Two changes ship together:
  - **New flag `--skip-LANG=N[,M,...]`** silences categories in one language module only. `LANG` accepts the same aliases as `--only` / `--exclude` (e.g. `--skip-c=5`, `--skip-cs=8`, `--skip-ex=4`). Bare `--skip=N` still applies globally for backwards compatibility; the two combine into a single `--skip=` CSV per module.
  - **Stderr warning on ambiguous bare `--skip=N`.** When bare `--skip=N` is used AND two or more language modules will run, UBS now prints a stderr warning that names what category `N` maps to in each active module and recommends the `--skip-LANG=N` form. Single-language runs (`--only=js --skip=8`) stay quiet; per-language flag use stays quiet. Built on top of an embedded category-name lookup harvested from each module's `print_header "N. NAME"` lines.

### Tests

- New regression suite `test-suite/shareable/test_skip_categories.py` (wired into `run_all.sh`) covers all four scenarios:
  - #51 `Function declarations in blocks` rule: fires baseline, suppressed when every matching line carries `// ubs:ignore`.
  - #52 single-language `--skip=N`: no warning.
  - #52 polyglot `--skip=N`: warning emitted, names cat per language.
  - #52 `--skip-LANG=N`: only the target module is affected; Python's critical `Mutable default arguments` (cat 8) keeps firing when only `--skip-js=8` is set.

---

Scope window: full project history remains documented below; this update reconstructs `v5.1.2...v5.2.75` in detail and updates the open comparison target to `v5.2.75`.

## Version Timeline

| Marker | Date | Release state | Evidence |
|--------|------|---------------|----------|
| `v5.2.75` | 2026-05-06 | Latest git tag, tag-only | [`v5.2.75` tag](https://github.com/Dicklesworthstone/ultimate_bug_scanner/tree/v5.2.75) |
| `v5.2.61` | 2026-05-06 | Latest GitHub Release observed | [`v5.2.61` release](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.2.61) |
| `v5.1.2` | 2026-04-25 | Previous changelog baseline release | [`v5.1.2` release](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.1.2) |
| `v5.0.7` | 2026-03-25 | Prior detailed release section | [`v5.0.7` release](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.7) |
| `v4.6.0` | 2025-11-17 | Early public tag | [`v4.6.0` tag](https://github.com/Dicklesworthstone/ultimate_bug_scanner/tree/v4.6.0) |

## [v5.2.75] - 2026-05-06 **[Tag]**

> Current reconstruction point. This section covers the post-`v5.1.2` expansion train (`v5.1.3...v5.2.75`): 197 non-merge commits, 176 `v5.1.x`/`v5.2.x` tags, GitHub Release assets through `v5.2.61`, and git-only tags from `v5.2.62` through `v5.2.75`.

### Release and Tag State

- **Latest git tag:** [`v5.2.75`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/tree/v5.2.75), tagged at commit [`6cb0180`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6cb0180).
- **Latest GitHub Release:** [`v5.2.61`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.2.61), published 2026-05-06 and marked latest in GitHub release metadata.
- **Tag-only window:** `v5.2.62` through `v5.2.75` are git tags without corresponding GitHub Release assets at the time this changelog was reconstructed.
- **Research memo:** detailed evidence, tracker workstreams, and coverage ledger are in [`docs/reports/CHANGELOG_RESEARCH.md`](docs/reports/CHANGELOG_RESEARCH.md).

### Version Spine Since `v5.1.2`

| Version range | Dates | Status | Capability wave | Inspect first |
|---------------|-------|--------|-----------------|---------------|
| `v5.1.3` - `v5.1.11` | 2026-04-26 to 2026-04-27 | Release/tag mixed | Rust safety expansion plus runner checksum/fetch hardening after the `v5.1.2` module-download regression | [`fb7a68f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/fb7a68f), [`4ef6c42`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/4ef6c42), [`60f9c23`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/60f9c23) |
| `v5.1.12` - `v5.1.32` | 2026-04-27 to 2026-04-28 | Release/tag mixed | JavaScript/TypeScript browser, async, and trust-boundary rules | [`df1a38f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/df1a38f), [`8a8e9b5`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8a8e9b5), [`144a80c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/144a80c) |
| `v5.1.33` - `v5.1.42` | 2026-04-28 | Release/tag mixed | Archive-extraction path traversal across Python, Go, Java, Ruby, C#, Swift, C++, Elixir, and Kotlin | [`75ea78c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/75ea78c), [`008f1ef`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/008f1ef), [`0cae370`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0cae370) |
| `v5.1.43` - `v5.1.75` | 2026-04-28 to 2026-04-29 | Release/tag mixed | Python web-security pack: Flask/Django/FastAPI sinks, deserialization, cookies, uploads, header/open-redirect/SSRF families | [`7bbee86`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7bbee86), [`1f3d436`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1f3d436), [`906edf6`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/906edf6) |
| `v5.1.76` - `v5.1.87` | 2026-04-29 to 2026-04-30 | Release/tag mixed | JavaScript/TypeScript security hardening: JWT bypass, CORS, cookies, randomness, TLS, SSRF, response headers, path traversal | [`2c81897`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2c81897), [`ed9fcbd`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ed9fcbd), [`f2d7477`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f2d7477) |
| `v5.1.88` - `v5.2.20` | 2026-04-30 to 2026-05-02 | Release/tag mixed | Cross-language path traversal and SSRF: headers, route values, servlet/Rack/Ktor/ASP.NET/Swift/Elixir sources | [`39e40d7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/39e40d7), [`5310071`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5310071), [`20e3fe7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/20e3fe7) |
| `v5.2.21` - `v5.2.38` | 2026-05-02 to 2026-05-03 | Release/tag mixed | Open redirect and response header injection coverage across all supported language families | [`968fb3a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/968fb3a), [`b78839c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b78839c), [`c554c3e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c554c3e) |
| `v5.2.39` - `v5.2.48` | 2026-05-03 to 2026-05-04 | Release/tag mixed | Security-sensitive randomness and hardcoded-secret detectors across Elixir, Ruby, Java/Kotlin, C#, Swift, C++, JS/TS, Rust, and Go | [`2911f58`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2911f58), [`41c507b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/41c507b), [`c39b4b2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c39b4b2) |
| `v5.2.49` - `v5.2.57` | 2026-05-04 to 2026-05-05 | Release/tag mixed | Secret comparison, hardcoded-secret environment fallbacks, credentialed CORS, and insecure cookie expansion | [`7ad487e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7ad487e), [`61639f3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/61639f3), [`872ddeb`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/872ddeb) |
| `v5.2.58` - `v5.2.67` | 2026-05-05 to 2026-05-06 | Release/tag mixed through `v5.2.61`, then tag-only | JWT verification and claim-binding, prototype pollution, reverse-proxy SSRF, and credentialed CORS follow-up | [`52be770`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/52be770), [`d23de5d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d23de5d), [`f3c36ec`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f3c36ec) |
| `v5.2.68` - `v5.2.75` | 2026-05-06 | **Tag-only** | Request-derived SQL injection taint and route parameter propagation for Rust, Go, and TypeScript | [`039e94e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/039e94e), [`3fc8537`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3fc8537), [`6cb0180`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6cb0180) |

### Representative commits

- **Latest tag:** [`6cb0180`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6cb0180) tracks destructured TypeScript route params as SQL taint sources.
- **Latest GitHub Release:** [`v5.2.61`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.2.61) is the newest published release asset set observed during reconstruction.
- **Rust SQL taint:** [`3fc8537`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3fc8537) detects request-derived SQL injection in Rust.
- **Go SQL taint:** [`933f440`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/933f440) treats `PathValue` route parameters as tainted SQL sources.
- **Cross-language header injection:** [`c554c3e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c554c3e) closes the response-header injection wave with C++ coverage and clearer TOON encoder errors.

### Rust Detector Expansion

UBS gained a broad Rust audit wave before the later cross-language security packs. This work moved the Rust module beyond obvious panics and unwraps into protocol and trust-boundary bugs that commonly appear in agent-written web services and CLI tools.

**Delivered capability**

- Detect request-derived SQL injection in raw query construction, including later placeholder-aware fixes so tainted SQL text is still flagged when a call uses bind placeholders ([`3fc8537`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3fc8537)).
- Detect credentialed wildcard CORS and JWT verification bypass or insufficient issuer/audience binding ([`88e881c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/88e881c), [`d23de5d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d23de5d), [`c10266b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c10266b)).
- Detect archive extraction path traversal and predictable temp-file writes ([`4a63349`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/4a63349), [`96146c1`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/96146c1)).
- Detect request-derived SSRF URLs, open redirects, response header injection, and path traversal sources shared with the larger web-security family ([`a8d859f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a8d859f), [`968fb3a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/968fb3a), [`9d54688`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9d54688)).
- Add Rust-specific bug patterns for iterator/unsafe-API filtering, panic-prone `Drop`, direct indexing panic surfaces, command/path trust boundaries, and unsafe initialization APIs ([`fb7a68f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/fb7a68f), [`85b39c1`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/85b39c1), [`86105bc`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/86105bc), [`8c39136`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8c39136), [`d12814a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d12814a), [`b8b04a1`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b8b04a1)).

**Closed workstreams**

- Lightweight taint analysis (`ultimate_bug_scanner-4jg`).
- Async error path coverage (`ultimate_bug_scanner-e3j`).
- Type-narrowing and resource lifecycle helper expansion (`ultimate_bug_scanner-4se`, `ultimate_bug_scanner-4sm`, `ultimate_bug_scanner-8d7`).

### JavaScript and TypeScript Detector Expansion

The JS/TS module received the densest single-language expansion: browser API misuse, Node/Express trust boundaries, cancellation leaks, token validation, route-parameter taint, and AST-backed false-positive controls.

**Delivered capability**

- Detect browser trust-boundary bugs such as unsafe `window.open` targets, unsafe JSX blank targets, unsanitized React HTML sinks, wildcard `postMessage` origins, and missing origin checks ([`df1a38f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/df1a38f), [`8a8e9b5`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8a8e9b5), [`b2e8509`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b2e8509), [`11651c6`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/11651c6), [`9fb2788`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9fb2788)).
- Add async callback misuse coverage for React effects, `forEach`, `map`, array predicates, timers, `addEventListener`, `new Promise`, EventEmitter listeners, sort/flatMap/reduce callbacks, direct `await` on `map(async ...)`, `Promise.all` over `forEach`, and async JSX handlers ([`5b679ec`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5b679ec), [`9761a4d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9761a4d), [`fe4254d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/fe4254d), [`1fc0b34`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1fc0b34), [`e153597`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e153597), [`144a80c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/144a80c)).
- Add web security detectors for JWT verification bypass, insecure cookies, credentialed wildcard CORS, randomness, disabled TLS verification, SSRF, response header injection, open redirect, archive extraction traversal, and filesystem path traversal ([`2c81897`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2c81897), [`79aa5ac`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/79aa5ac), [`ed9fcbd`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ed9fcbd), [`cb47d26`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/cb47d26), [`8f3633a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8f3633a), [`f2d7477`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f2d7477)).
- Add TypeScript-specific prototype-pollution, proxy-target SSRF, raw SQL injection, and destructured route-parameter taint propagation ([`f3c36ec`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f3c36ec), [`5c8f4b8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5c8f4b8), [`039e94e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/039e94e), [`0a77f0a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0a77f0a), [`6cb0180`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6cb0180)).

**Closed workstreams**

- TS server narrowing analyzer (`ultimate_bug_scanner-stk`).
- JS/TS AST scanning guarantee and high-severity AST confirmation (`ultimate_bug_scanner-js-ts-ast-guarantee`, `ultimate_bug_scanner-js-highsev-ast-confirm`).
- JS global-pollution false-positive follow-up (`ultimate_bug_scanner-js-global-pollution-fp-fix2`).

### Python Web-Security Pack

Python coverage expanded from general static checks into framework-aware request/response flows. The detector set now covers bugs that appear in Flask, Django, FastAPI, Starlette-style middleware, `requests`/HTTPX integrations, CSV/Excel export paths, and upload handling.

**Delivered capability**

- Detect Python request-derived open redirects, path traversal, SSRF-prone outbound URLs, JWT verification bypasses, interpolated SQL sinks, and command-injection dataflow ([`7bbee86`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7bbee86), [`b4c9cbb`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b4c9cbb), [`1f3d436`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1f3d436), [`ed1c12f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ed1c12f), [`0822f25`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0822f25), [`3308c97`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3308c97)).
- Add unsafe deserialization, missing HTTP timeout, unsafe upload path, cookie/CORS, response-header injection, Host-header poisoning, template/NoSQL/LDAP/email-header injection, and subprocess-timeout families ([`4e3b29e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/4e3b29e), [`03314a5`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/03314a5), [`a73be83`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a73be83), [`ad51dba`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ad51dba), [`8cb3c8d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8cb3c8d), [`e911430`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e911430), [`9fbf35a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9fbf35a), [`906edf6`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/906edf6)).
- Improve helper-driven Python resource lifecycle analysis through AST migration and follow-up fixes, then propagate checksum updates so installed scanners accepted the helper changes.

**Closed workstreams**

- Python resource helper and lifecycle AST migration (`ultimate_bug_scanner-41t`, `ultimate_bug_scanner-mma`).
- Bandit `.ubsignore` forwarding and test coverage (`ultimate_bug_scanner-2yvh`).

### Cross-Language Web Vulnerability Families

After the single-language Rust, JS/TS, and Python waves, UBS moved into repeated cross-language vulnerability families. The project pattern became: introduce one detector family, add intentionally buggy and clean fixtures, update the manifest, then regenerate module checksums.

**Delivered capability**

- **Archive extraction traversal:** Python, Go, Java, Ruby, C#, Swift, C++, Elixir, Kotlin, JS/TS, and Rust received zip-slip style extraction checks ([`75ea78c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/75ea78c), [`008f1ef`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/008f1ef), [`0cae370`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0cae370), [`78c8f4e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/78c8f4e)).
- **Request-derived path traversal:** JS/TS, Python, Go, C/C++, Java, Ruby, C#, Swift, Elixir, and Kotlin now recognize common request/header/route-derived filesystem sinks ([`f2d7477`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f2d7477), [`39e40d7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/39e40d7), [`876b87a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/876b87a), [`d6ae4de`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d6ae4de), [`817c395`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/817c395)).
- **SSRF:** Go, Java/Kotlin, Ruby, C#, Swift, Elixir, C/C++, Rust, and JS/TS picked up request-derived outbound URL detection, including host/header sources and reverse proxy target flows ([`5310071`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5310071), [`6c96eeb`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6c96eeb), [`64a6a22`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/64a6a22), [`a8d859f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a8d859f), [`868a781`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/868a781)).
- **Open redirects:** C/C++, Elixir, Swift, Ruby, C#, Java/Kotlin, Go, Rust, Python, and JS/TS now detect request-derived redirect targets ([`f66395a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f66395a), [`867146e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/867146e), [`42aa7ca`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/42aa7ca), [`5fadcc3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5fadcc3)).
- **Response header injection:** Rust, Go, Java/Kotlin, C#, Ruby, Swift, Elixir, C/C++, and JS/TS received request-derived header sink detection, plus follow-up fixes for multiline Java/Kotlin sinks ([`9d54688`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9d54688), [`3e0ef11`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3e0ef11), [`b78839c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b78839c), [`ccff15c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ccff15c), [`c554c3e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c554c3e)).

**Closed workstreams**

- Lightweight taint analysis (`ultimate_bug_scanner-4jg`) provided the underlying model for many of these request-derived sink rules.
- Resource lifecycle and type narrowing packs continued supplying helper coverage for languages where pure regex is too noisy.

### Secrets, Randomness, JWT, CORS, and Cookie Hardening

The next security wave targeted classes where simple grep is usually noisy unless narrowed by context: hardcoded credentials, security-sensitive randomness, secret comparisons, JWT parse/decode misuse, issuer/audience validation, cookie settings, and credentialed CORS.

**Delivered capability**

- Detect security-sensitive non-crypto randomness in Elixir, Ruby, Java/Kotlin, C#, Swift, C/C++, JS/TS, and related fixtures ([`2911f58`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2911f58), [`054d692`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/054d692), [`41c507b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/41c507b), [`a0f1e25`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a0f1e25)).
- Add hardcoded-secret detectors and environment-fallback follow-ups for JS/TS, Elixir, Rust, Go, Java/Kotlin, Ruby, Swift, and C# ([`1044a09`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1044a09), [`f72212b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f72212b), [`c39b4b2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c39b4b2), [`cdb6ffe`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/cdb6ffe)).
- Detect non-constant secret comparisons in JS/TS, Go, and Rust ([`7ad487e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7ad487e), [`61639f3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/61639f3), [`1eb42a3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1eb42a3)).
- Add JWT parse/decode verification bypass and issuer/audience binding checks for Go, Rust, and JS/TS ([`52be770`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/52be770), [`d23de5d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d23de5d), [`c823e4f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c823e4f), [`8a61546`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8a61546)).
- Expand credentialed wildcard CORS and insecure auth/session cookie checks in JS/TS, Go, Rust, and Python ([`ed9fcbd`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ed9fcbd), [`2e44bb5`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2e44bb5), [`872ddeb`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/872ddeb), [`88e881c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/88e881c)).

### SQL Injection and Route-Parameter Taint Follow-Up

The latest tag-only slice (`v5.2.68` - `v5.2.75`) focused on request-derived SQL injection in Rust, Go, and TypeScript. This is the newest capability area and should be inspected first when cutting the next GitHub Release.

**Delivered capability**

- TypeScript raw SQL detection now tracks tainted strings from request parameters, including destructured route params and `params.<name>` patterns common in modern app routers ([`039e94e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/039e94e), [`0a77f0a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0a77f0a), [`6cb0180`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6cb0180)).
- Go SQL injection detection now treats `r.PathValue(...)`, request fields, and related request-derived values as tainted SQL sources; follow-up fixes preserve detection even when placeholders are present ([`933f440`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/933f440), [`6c45624`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6c45624), [`bb9e705`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/bb9e705)).
- Rust SQL injection detection catches request-derived raw query construction and placeholder-masked tainted SQL strings ([`3fc8537`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3fc8537)).

### Runner, Installer, Output, and Integrity Work

While detector coverage expanded, the project also hardened distribution and agent-facing operation.

**Delivered capability**

- Pin module fetches to the installed release tag after the `v5.1.2` checksum mismatch regression, while preserving update checks against the current upstream version ([`v5.1.2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.1.2)).
- Keep module and helper SHA-256 checksums current after detector/helper edits; later work added version/tag drift checks and release closeout scripts.
- Add TOON output and `tru` integration with graceful fallback, plus README/help updates for token-efficient agent consumption.
- Improve CLI UX and automation surfaces such as `--version`, JSONL output, and Beads export helper behavior.
- Expand installer handling for `ast-grep` requirements, checksum auto-fix, install smoke tests, and secure distribution documentation.

**Closed workstreams**

- Runner and installer compatibility (`ultimate_bug_scanner-fbq`, `ultimate_bug_scanner-install-ast-grep-required`, `ultimate_bug_scanner-e3m`, `ultimate_bug_scanner-6q2`, `ultimate_bug_scanner-fln`).
- TOON output and encoder integration (`ultimate_bug_scanner-1tc`, `ultimate_bug_scanner-2kp`, `ultimate_bug_scanner-9vy`, `ultimate_bug_scanner-psu`).
- Release workflow and supply-chain docs (`ultimate_bug_scanner-1de`), with secure distribution work still tracked separately as in progress.

### Notes for Future Agents

- Do not infer release status from tags. `v5.2.75` is the newest tag; `v5.2.61` is the newest GitHub Release at the time of this update.
- The recent version train is intentionally granular: most tags represent one detector slice plus fixtures, manifest updates, version bump, and checksum refresh.
- For a release cut after this changelog, inspect `v5.2.62...v5.2.75` first because those commits are tag-only and not yet represented by GitHub Release assets.
- The Beads tracker captures the larger workstreams; the newest detector slices are mostly evidenced directly by git commits and tags.

**Full diff:** [`v5.1.2...v5.2.75`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.1.2...v5.2.75)

---

## [v5.1.2] - 2026-04-25 **[Release]**

### Bug fix

- **Module fetch URL pinned to release tag instead of `main`** — every installed copy of UBS broke as soon as `main` advanced past the release the user had installed (issue #43). The launcher pins per-language module checksums, but `REPO_RAW` pointed at `main/modules/…`, so the moment any module changed on `main` the checksum verification rejected the download and the scanner refused to start. Fixed by pinning `REPO_RAW` to `v${UBS_VERSION}/…` for module/helper fetches while keeping the self-update probe on `main` (so stale installs still discover newer releases). Resolves the "expected `<pin>`, got `<current main>`" failure reported on macOS / Homebrew installs.

---

## [v5.0.7] - 2026-03-25 **[Release]**

> 80 commits since v5.0.6 — biggest release since v5.0.0.

### 9th Language: C#

UBS now scans C# codebases, bringing the total to 9 supported languages.

- Add complete `ubs-csharp.sh` language module with test suite ([`7670efc`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7670efc40040aba5d5c1ab9c72b969f257c048da))
- Add C# AST-level analysis helpers, test fixtures, and expand scanner coverage ([`908d307`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/908d30726f2391dfb4f3df2ab0fe0359df102532))
- Integrate async task-handle analysis, structured ast-grep ingestion, and Ruby/Swift resource lifecycle helpers for C# ([`7e755e8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7e755e8edca190eed561f05d3ca3b119cfdacf7f))
- Add C++ AST resource lifecycle helper; harden C#/Java modules; pass-through dotnet CLI flags ([`0f8f182`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0f8f1822c71a2f29f5665ca0f642aad051fa6a72))

### New Scanner Capabilities

- Multi-file scanning with `--files` flag for targeted analysis ([`9ce7471`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9ce7471b51e24c632e9b5ff4cc0f0ad938ed3bde))
- TOON format output (`--format=toon`) for ~50% smaller token cost via the `tru` encoder ([`5e9cee8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5e9cee81ab5241473fd0cf37fbed4668fe303f45))
- `TOON_BIN` env var support for `toon_rust` (`tru`) binary ([`6ab8f16`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6ab8f16))
- `--skip-size-check` flag and `load_ignore_patterns` for `.ubsignore`-aware size calculation ([`c27235e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c27235e219e40ea4acd99327fcd3d13b6cd1e983))
- Add Claude Code `SKILL.md` for automatic capability discovery ([`a59f7bb`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a59f7bba4d66cc2759f074f89a35c66bb37cf470))

### False-Positive Reduction and Scanner Accuracy

- Eliminate false positives in JS credential detection and Python mutable default checks ([`c54c27c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c54c27c8c4383ba6a9d2768172e6194c003a5aaa))
- Bypass whole-repo size guards for targeted scan modes (`--files`, `--staged`) ([`4c3bd50`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/4c3bd5071bb5d8db9050862014e98ad7ec34748c))
- Fall through to Python size-check when `.ubsignore` has path patterns (#16) ([`f90f948`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f90f948bba2e13c005e38614fa8ca5dca9df60b5))

### Installer and Platform Fixes

- Prevent Cellar path error in Homebrew installs (closes #29) ([`f00743a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f00743ad604bf82e1caeb9ccd54af54dc9bdcc00))
- Bash 4.0 version gate, `script_dir` symlink resolution, checksum refresh (#25, #26, #27) ([`c9a8316`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c9a831650c95b95c5a6bbb3cc70d48973f635de5))
- Correct module download URL to use main branch ([`97bb3c0`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/97bb3c0f3243a37324318322cf5ef39501f4a1ce))

### Suppression and Ignore System

- Implement inline `ubs:ignore` suppression and apply `.ubsignore` in `--staged` mode (#24) ([`4b8a111`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/4b8a111261d3c5e6b47684759c916065ed78a401))
- Expand `.ubsignore` glob patterns for Bandit exclusions (#22) ([`9c81a5c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9c81a5c8ea7062bf6cd4f0df300b58d3a4c20502))
- Respect `.ubsignore` patterns when calculating directory size ([`d29ec78`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d29ec7807f39d43d460a7d314a40d2fd110fbf9d))

### Robustness

- Skip `du` on macOS/BSD when exclude patterns are needed ([`8cbb069`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8cbb069d4fc8ef96dd8b6adf87b41fc45dbe4eec))
- Escape backtick `` `as` `` in Rust module to prevent command substitution ([`b742cbc`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b742cbc0ed5daf485523da143431d662362c52a9))
- Exclude `.venv` from language detection in `detect_lang()` ([`27a0d96`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/27a0d960f15816ff74ad03acae74a624498f080a))
- Remove nonexistent `ubs-c.sh` module reference from `ALL_LANGS` ([`11dd82a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/11dd82a85a11bd89e2568253f6b64c89a4e876ba))
- Improve shell script robustness and detection patterns ([`3d9dc12`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3d9dc127d4ae829203a83e93e71189515f78bbbe))
- Add safety guards to prevent disk exhaustion (#12) ([`b9f3982`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b9f39825f99b1eedd1d2be75a3b75ed9902c0f2f))
- Validate `du` output is numeric before size comparison ([`dbd1da0`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/dbd1da0))
- Initialize helpers before scan ([`b0228a4`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b0228a4))
- Migrate Codex rules to directory format for v0.77.0+ ([`c8f2672`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c8f2672))

### Continuous Integration

- Add CI workflow for build, test, and lint ([`e58e2c2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e58e2c2958dc28d6c19f0b477eaa5955a6b8f0a2))
- Add ACFS notification workflow for installer changes ([`88464ea`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/88464ea))

### Session-Mined Bug Patterns

- Add 37 session-mined bug patterns for Go, Rust, Python, and JS/TS ([`1ed3c4c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1ed3c4c))
- Concurrent agent refinements to bug detection rules ([`6539a45`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6539a45))
- Refine Go and JS/TS ast-grep rules to reduce false positives ([`5f50e30`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5f50e30))

### Other

- Update license to MIT with OpenAI/Anthropic Rider ([`534c897`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/534c8977a2d13daa9206c408a46c6c8bb4f19971))
- Add MIT license file ([`3d6d7f3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3d6d7f341636220af6c56763371b0478f1c410a2))
- Add GitHub social preview image ([`b3bdbf8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b3bdbf8b51f812d25ab3a85242692b93d53195ac))
- Add Homebrew package manager installation option to README ([`22254dc`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/22254dc))
- Prioritize Homebrew/Scoop installation methods in docs ([`883969c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/883969c))
- Add comprehensive CHANGELOG.md documenting project history ([`1149f8f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1149f8f))

**Full diff:** [`v5.0.6...v5.0.7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.0.6...v5.0.7)

---

## [v5.0.6] - 2026-01-05 **[Release]**

> Title: "Documentation Deep-Dive"

### AST Rule Architecture Documentation

Added 201 lines of technical deep-dive documentation covering scanner internals that were previously undocumented:

- AST rule architecture with ancestor-aware pattern matching and the critical `stopBy: end` directive for ast-grep rules ([`2b632f0`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2b632f0aadb6e7aa48bdb97495f959606868ea58))
- Inline suppression comment syntax documentation for JavaScript, Python, and Ruby
- Cross-language async error detection table mapping patterns across all 8 languages
- Helper script SHA-256 verification documentation
- Unified severity normalization ASCII table

### JS/TS AST Rule Accuracy

Three fixes to ast-grep rules that reduced false positives in promise chain analysis:

- Fix `then-without-catch` rules and `Promise.all` consistency ([`5fc2095`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5fc20955bfd88257ff38a50a2b43ef166f4eaff0))
- Improve `.catch()` chain detection in ast-grep rules ([`f89e0b5`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f89e0b5eb85b18081fd6df34b4c3b9c6bca97526))
- Add `stopBy: end` to ast-grep rules for proper ancestor traversal ([`688ea6d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/688ea6d0e2fc407856440636ce8af7583b8c8379))

### Cross-Language Scanner Fixes

- Repair JS `typeof` detection and Go false positive ([`2377537`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2377537a1b78ec7feddf6ed5b131f3118a222ca8))
- Correctly parse UBS summary JSON from JSONL output in test suite ([`7868512`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/786851256046bb643dbcf93640a521df9c000d56))

**Full diff:** [`v5.0.5...v5.0.6`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.0.5...v5.0.6)

---

## [v5.0.5] - 2026-01-05 **[Release]**

> Title: "Documentation Release"

Documentation-only release. No code changes; all features documented were already present in v5.0.4.

### Comprehensive Feature Documentation

Added documentation for 8 previously undocumented feature systems (~386 lines), growing the README from ~2,026 to ~2,410 lines ([`ff5b90f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ff5b90f91f575673a6680d8d385f9ce9bfaa739d)):

| System | What Was Documented |
|--------|---------------------|
| Safety Guards | `git_safety_guard.py` hook that blocks destructive commands |
| Agent Detection | All 12+ detected coding agents (Aider, Continue, Copilot, TabNine, Replit, etc.) |
| Type Narrowing | AST-based deep type safety for TS/JS, Rust, Kotlin, Swift |
| ast-grep Provisioning | Automatic binary download with SHA-256 verification |
| Maintenance Commands | `ubs doctor` and `ubs sessions` commands |
| Test Suite | Manifest-driven testing with `run_manifest.py` |
| Auto-Update | `--update`, `--no-auto-update`, CI mode behavior |
| Beads Integration | `--beads-jsonl` flag for issue tracking |

### Bug Fixes

- Multiple helper file bugs found via code exploration ([`61fdbde`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/61fdbdea9ab3ff4225b00319b36a50b7f9189b36))
- Use ast-grep for var declaration finding display ([`dc55bee`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/dc55bee01843e8b40fbbce3455ed1da3226e64e8))
- Use ast-grep for division finding display when available ([`aa834ee`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/aa834ee0b39de0bb78cf7129c92e64e27ed7f52d))

**Full diff:** [`v5.0.4...v5.0.5`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.0.4...v5.0.5)

---

## [v5.0.4] - 2026-01-05 **[Release]**

> Security patch release.

### Security: `git_safety_guard.py` Bypass Fix

**Critical:** The git safety guard could be bypassed by using absolute paths to the `rm` command (e.g., `/bin/rm -rf /important`). Added `_is_rm_command()` helper that recognizes both `rm` and any path ending in `/rm` ([`8907eec`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8907eec8c0ca08e0c04bea467f07bb5d9ab7e65d)).

| Command | Before v5.0.4 | After v5.0.4 |
|---------|---------------|--------------|
| `rm -rf /important` | Blocked | Blocked |
| `/bin/rm -rf /important` | **Allowed** (bug) | Blocked |
| `/usr/bin/rm -rf /important` | **Allowed** (bug) | Blocked |

All users of Claude Code with the `git_safety_guard.py` hook should update.

### Supply-Chain Integrity

- Add defense-in-depth checksum monitoring CI workflow ([`55bdf23`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/55bdf23cb68f593bd5e12345b788f18f67b324ec))

### Bug Fixes

- Handle repos without git remote gracefully ([`3d20cc4`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3d20cc47ff2bb0e6ac372b77cfa11a002d881a29))
- Resolve PATH issue in git pre-commit hook ([`c9779f7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c9779f7590934ccd018a8d760ce7e1f7a51473b1))
- Handle uppercase `-R`/`-F` flags in `rm_rf_targets_are_safe` ([`de62531`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/de625315421a03e363028411fdca78d0e9dd6230))
- Catch `rm` bypass variants in `git_safety_guard.py` ([`ec72ce7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ec72ce7de7a20275bcabdfa4c7df437cadd56387))
- Fix output variables bug in checksum-health workflow ([`f43f420`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f43f420ce594875db0ee3729819056439fb20d90))
- Fix GH workflow multi-line output bug and sync checksums ([`ce4e71d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ce4e71d0fa3c191075bc77d8d866f4995afda650))

**Full diff:** [`v5.0.3...v5.0.4`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.0.3...v5.0.4)

---

## [v5.0.3] - 2025-12-30 **[Release]**

### Docker

- Include version tag in Docker image tags ([`162ed53`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/162ed537bc9e3fad534dc9a7846ff7db3af2dd8d))

**Full diff:** [`v5.0.2...v5.0.3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.0.2...v5.0.3)

---

## [v5.0.2] - 2025-12-30 **[Release]**

### Docker

- Skip SBOM generation for PR builds in OCI workflow ([`a468726`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a468726721380def2d96c82d0993eb18307d7594))

Version bump for ARM64 Docker release.

**Full diff:** [`v5.0.1...v5.0.2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.0.1...v5.0.2)

---

## [v5.0.1] - 2025-12-30 **[Release]**

### Docker: Multi-Architecture Support

- Add multi-platform Docker builds (amd64 + arm64) ([`420370a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/420370adf0fc40043aa5acbaa0f59d0716f19c98))

### Security Hardening

- Make `git_safety_guard` `rm -rf` allowlist non-bypassable ([`096e1ee`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/096e1ee24a9e10eabb42e2615339d4e9f3ea6f05))
- Harden supply-chain verification and machine output ([`f2e320a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f2e320ad18962cecaa995a6f6ab9f4058eb24b48))
- Allow `rm -rf` on temp directories in hooks ([`3a369ed`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3a369ed470c42bbf53b74f4d416774d6b4291f33))

### Scanner Accuracy

- Correct ripgrep TypeScript file detection in JS module ([`355a78d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/355a78d0afe2a34e05373e1281f77244e564fdd7))
- Address false positives in Go heuristics; add Bun runtime support ([`e7a6cd8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e7a6cd84d03aa57738f03db1364102d2c0dd341e))
- Remove tautological return expressions in type narrowing helpers ([`e401c5b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e401c5beee72339289f54bcc9ffef6ae5a711bf4))

### Installer

- Reduce installer noise and improve Node.js detection ([`e089b32`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e089b32ca1ec47a0aa58454a581408e68b8b69e5))
- Update typos binary download URL ([`ee41575`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ee41575c65bc82ec6da3bd5591702b4e2a8d33d5))

### AI Agent Ecosystem

- Convert `.codex/rules` to directory structure for Codex CLI v0.77.0+ ([`cc9c6a9`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/cc9c6a97ff5c866c7a61ea7dc48c48982ce1820c))
- Add Codex CLI v0.77.0+ migration guidance to README ([`72546dc`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/72546dc0e328a8d9439dcf9db8d5cde25dace84f))
- Add contribution policy section to README ([`efa70e2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/efa70e26779c564da5858b6f1c4e05d66d42b4ce))

**Full diff:** [`v5.0.0...v5.0.1`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.0.0...v5.0.1)

---

## [v5.0.0] - 2025-12-19 **[Release]**

> 105 commits, 10,600+ line additions across 50 files since v4.6.5.

### Breaking Changes

1. **ast-grep is now required** for JS/TS scanning. Install via `brew install ast-grep`, `cargo install ast-grep`, or `npm i -g @ast-grep/cli`.
2. **Exit code 2** now indicates environment errors (missing required tools), distinct from exit code 1 (findings detected).
3. **Windows paths** now parsed correctly (`C:/path:line:code`). Downstream tooling that depended on the old broken parsing may need adjustment.

### Windows Compatibility

Full Windows support via Git Bash / WSL:

- Add `.ubsignore` fallback chain when rsync unavailable: rsync -> tar -> Python ([`db01365`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/db013652d59ae2b3b3f490e446453609307a543d))
- Fix Windows path parsing across all 8 language modules with `parse_grep_line()` helper ([`50b23db`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/50b23dba869d40eda4d7cf06a9fc91172a131402), [`e647ca8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e647ca83cb8e8127a6096cd978ff07a56b458de5))
- Portable SHA-256 verification: sha256sum / shasum / openssl ([`be2dc39`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/be2dc399baf342f21535516463cb268fef83070e), [`dafce5f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/dafce5f519f47e805dbcedffcc0eee55d732056b))

### AST Accuracy Enforcement

JS/TS scanning now requires ast-grep to eliminate noisy grep-based false positives. Six key improvements:

- Enforce ast-grep; AST-confirm noisy JS/TS findings ([`a17b0f7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a17b0f74d845ac252d8804025808dd4413a41882))
- Type narrowing properly gated to TypeScript inputs only ([`fed9b86`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/fed9b868ad8f1eef90a5494374cfc8136bdbc1a2))
- AST-based division/modulo detection with regex fallback ([`9583f87`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9583f87691585f584bd32d2127e0231237046ff8))
- AST-based bare `var` declaration detection ([`73202c9`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/73202c902eac72535fa03c63ff5ca914919cab2d))
- AST `await-without-try` rule for async false-positive reduction ([`24a67a0`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/24a67a0debd7006a1341f4e867883612cc14a7a5))
- Stricter async via AST: dangling-promise uses AST context ([`1f3cbd2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1f3cbd2fcd87a675da429610cb04b794202f07fd))
- Cut noisy false positives for division, var, JSX globals ([`5f8d235`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5f8d235feb6fa505d1fe1a1a5c9a9064ea9f5515))

### Module Upgrades to v3.0+ Standards

All 8 language modules upgraded to standardized v3.0+ architecture ([`0bc391f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0bc391f0a5b1aaebb061f7b86c391671bfc009fe), [`614461d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/614461db1606a954d38834cea404dd40120a1b52)):

| Module | Version | Highlights |
|--------|---------|------------|
| ubs-js.sh | v3.0 | React hook dependency analysis, full AST-powered detection |
| ubs-python.sh | v3.0 | Scope-aware resource lifecycle, AST-based mutation/json.loads |
| ubs-golang.sh | v7.1 | Return/defer handling, context leak detection, AST resource lifecycle |
| ubs-cpp.sh | v7.1 | Modern C++20 patterns, RAII checks, AST caching |
| ubs-rust.sh | v3.0 | Type narrowing, cargo integration, async detection |
| ubs-java.sh | v3.0 | JDBC lifecycle with CallableStatement, CompletableFuture checks |
| ubs-ruby.sh | v3.0 | Block/ensure analysis, command injection detection |
| ubs-swift.sh | v1.8.0 | Guard-let analysis, regex-based AST rules, 23 analysis categories |

### Scope-Aware Resource Lifecycle Analysis

Resource lifecycle analyzers upgraded to be scope-aware, properly handling return/yield/defer:

- Go resource lifecycle analyzer handles return/defer correctly ([`3d5ec19`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3d5ec190b15ef097906df148ac428e7a33c2edd5))
- Python resource lifecycle analyzer handles return/yield ([`9133d97`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9133d9704f475adcfff3f0dffa33fc08dfdcfb8a))
- React hook dependency analysis and TS type narrowing improvements ([`39e331e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/39e331eaf41c7f315b27f9021d026c6def4b7542))

### Security and Supply Chain

- Add Claude Code hook (`git_safety_guard.py`) to block destructive git commands ([`38d1038`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/38d1038bedfbb52d317a2346d20d6f8594b16636))
- SHA-256 checksums auto-synced via GitHub Action ([`9358e4f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9358e4fbda66e45b845b3b223105216f330eabb5))
- Multi-layered checksum verification system ([`4e61674`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/4e616749210575adb072e94f6e1f087200b43053))
- Inline suppression: `ubs:ignore`, `nolint`, `noqa` markers respected ([`44c9899`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/44c9899d2610a9bd6f3264dcf44354c35e78654b))

### Installer Hardening

- Installer downloads from main and verifies checksums ([`bc461b0`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/bc461b008638fded5055547ef76374d6feb9db21))
- Installer handles piped-from-curl execution correctly ([`b317122`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b3171220e3fd1cbd904c180790ca64c4a28537c4))
- Installer rerun after checksum auto-fix via doctor ([`93d820e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/93d820e9ef92adab7df6892eaa7fe3289d3d7a7e))
- Smoke test uses detectable NaN bug for validation ([`5b2f0d8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5b2f0d8ecd13453f466536f87a59f3d1190efaa9))
- Portable `mktemp` fallback ([`501ace9`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/501ace93de46c08ea13024f76a4905ef99d29c21))

### AI Agent Quality Guardrails

- Add quality guardrails for Cursor, Codex, Gemini, Windsurf, Cline, and other coding assistants ([`fbb479a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/fbb479a0d070263a8002553ef788ecd6e9fc3fca))

### CI / Test Infrastructure

- Run test/manifest via `uv` Python with `UBS_LOG_JSON` ([`c11c55e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c11c55e02d3904683034538c37db9775a4a1880f))
- Install ast-grep via npm for JS rule accuracy in CI ([`d364ac8`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d364ac84a93423a26931921970c67c89b62c715e))

**Full diff:** [`v4.6.5...v5.0.0`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.5...v5.0.0)

---

## [v4.6.5] - 2025-11-22 **[Release]**

CI release-pipeline fix only. No scanner changes.

- Avoid duplicate asset names in release publish ([`952df6f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/952df6f))

**Full diff:** [`v4.6.4...v4.6.5`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.4...v4.6.5)

---

## [v4.6.4] - 2025-11-22 **[Release]**

CI release-pipeline fix only. No scanner changes.

- Disable uv cache to avoid missing cache path error ([`9135bb7`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9135bb7))

**Full diff:** [`v4.6.3...v4.6.4`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.3...v4.6.4)

---

## [v4.6.3] - 2025-11-22 **[Tag]**

CI release-pipeline fix only. No scanner changes.

- Fix setup-uv input name ([`c04abca`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c04abca))

**Full diff:** [`v4.6.2...v4.6.3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.2...v4.6.3)

---

## [v4.6.2] - 2025-11-22 **[Tag]**

CI release-pipeline fix only. No scanner changes.

- Fix jq download URL for release workflow ([`e10b60c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e10b60c))

**Full diff:** [`v4.6.1...v4.6.2`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.1...v4.6.2)

---

## [v4.6.1] - 2025-11-22 **[Tag]**

- Fix release workflow YAML and bump version ([`592486d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/592486d6e139813362ee81fb1a1515be4e11cab3))

**Full diff:** [`v4.6.0...v4.6.1`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.0...v4.6.1)

---

## [v4.6.0] - 2025-11-22 **[Tag]**

> First tagged version. Encompasses all development from the initial v4.4 commit (2025-11-16) through the polyglot architecture, 8-language module system, and full test suite.

### Multi-Language Scanner Architecture

Refactored from a monolithic JavaScript-only scanner into a modular polyglot system supporting 8 languages. Each language module runs as an independent shell script with standardized output ([`d392951`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d392951bc2dc67bd44b5502534f67f1768c23182), [`c24548e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c24548e0da1b2916e99406701502b32e4a9a7695)).

### Language Modules

- **JavaScript/TypeScript** (`ubs-js.sh`): 1000+ bug patterns including `=== NaN`, missing `await`, `innerHTML` XSS, `parseInt` radix, React hook dependencies, `var` declarations, dangling promises, taint analysis ([`3078280`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3078280)), scope-aware await detection ([`a9d5232`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a9d5232))
- **Python** (`ubs-python.sh`): Mutable defaults, bare `except`, `eval()`/`exec()`, taint analysis ([`449115f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/449115f)), AST-based resource lifecycle analyzer ([`242c25f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/242c25f169f110095fc7eecc5cd0fe03a7295dec)), AST-based mutation and `json.loads` detection ([`da870dc`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/da870dc))
- **Go** (`ubs-golang.sh`): Goroutine leaks, context cancellation, `defer` in loops, `sync.Mutex` misuse, taint analysis ([`befe150`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/befe150)), AST-based resource lifecycle analyzer ([`790a968`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/790a96840860788f0add3e12dde6b497be96a08d))
- **Rust** (`ubs-rust.sh`): `.unwrap()` panics, async error detection, taint analysis metadata ([`f9647e4`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f9647e4)), enhanced async detection with `UBS_SKIP_RUST_BUILD` support ([`9c6ac3b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9c6ac3b)), JSON export and finding recording system ([`0871e5b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0871e5b))
- **C++** (`ubs-cpp.sh`): `strcpy`/`sprintf` buffer overflows, raw pointer misuse, RAII checks, modern C++20 patterns, AST caching ([`a3f21f9`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a3f21f9))
- **Java** (`ubs-java.sh`): JDBC resource lifecycle with Statement/ResultSet/CallableStatement tracking ([`587187b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/587187b835916042169115eb51646a289fed0302), [`d38b00c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/d38b00c74ac8727b3b9670e69b4cd045fa2555cd)), AST-grep integration via Python-based result parser ([`2b57508`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2b5750862ba37053e95cbe9a4c958550daf7a983))
- **Ruby** (`ubs-ruby.sh`): Unsafe YAML deserialization, command injection, block/ensure analysis, restructured code organization ([`b4ba59b`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/b4ba59b))
- **Swift** (`ubs-swift.sh`): Guard-let analysis, Objective-C bridging patterns, 23 analysis categories, integrated type narrowing ([`a0032c3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a0032c354f000dab4f3372f430e7151d5dd5522e), [`36b2666`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/36b26660ba7a39f2358ec2b9b333ab6880dd8316))

### Taint Analysis

Lightweight taint analysis added across multiple languages, tracking data flow from sources (user input, file reads, network) through code to sinks (SQL, exec, eval):

- JavaScript: Comprehensive taint analysis with sophisticated data flow tracking ([`3078280`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3078280), [`9639572`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/9639572))
- Python: Complete taint analysis for security checks ([`449115f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/449115f))
- Go: Taint analysis with SQL parameterization detection ([`befe150`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/befe150), [`0037e9d`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0037e9d))

### Resource Lifecycle Detection

AST-powered resource lifecycle correlation detects unclosed files, sockets, connections, and context leaks:

- ast-grep resource lifecycle rules for all languages ([`7513b4f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7513b4f4192982f1acbcf6410d0246de938b407a))
- Resource lifecycle correlation in Java and Ruby modules ([`952d82a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/952d82a7429c0da0fa207641719378092f1beb9f))
- Resource lifecycle correlation across all languages ([`647264e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/647264e5f3980d405167594c1ee70d86a8d082e6))

### Async Error Path Coverage

Detection of unhandled async errors across all supported languages:

- JavaScript and Python async error path coverage ([`c846114`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c84611443c79d9518eec29bf67eb0a468f99d52b))
- C++/Go/Java/Rust async error path coverage ([`5bd168e`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5bd168e2b212792c81bdd3b212bd32733dde3664))

### Type Narrowing Analysis

Deep type safety checks that detect missing null guards and type checks:

- TypeScript type narrowing safety analyzer ([`7cd2478`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7cd2478))
- Rust and Kotlin type narrowing with comprehensive test coverage ([`f13d305`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f13d305))
- Swift type narrowing support ([`6b5a0e3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6b5a0e3))
- Kotlin/Swift helpers with improved pattern detection ([`e934da3`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/e934da3b17cb18673ee409179185c01eb4e84269))

### Core Scanner Features

- Git-aware scanning: `--staged` mode for pre-commit checks, `--diff` for working tree changes
- Strictness profiles: `--profile=strict` (fail on warnings), `--profile=lenient`
- Machine-readable output: `--format=json`, `--format=jsonl`, `--format=sarif`
- Smart silence: suppress known-clean patterns
- `.ubsignore` support for project-specific exclusion patterns ([`363f857`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/363f857))
- `ubs doctor` diagnostics and `ubs sessions` session management
- Category packs: `--category=resource-lifecycle` for focused scanning
- Shareable reports with GitHub permalinks ([`6ad2017`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6ad2017))
- HTML report output ([`6ad2017`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6ad2017))
- Baseline comparison with `--comparison=<baseline.json>` ([`6ad2017`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6ad2017))

### Metrics Collection

- Comprehensive metrics collection infrastructure for tracking scan performance ([`76b5024`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/76b502417b04a7732940ccf0c671ded7e6afa1fe))
- Metrics collection in JS, Python, and Ruby modules ([`fd19ad4`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/fd19ad456988956dc549ea93eabc0a1b8d8368f7))

### Installer

- curl|bash one-liner installer with ripgrep auto-detection ([`6c5bf4a`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/6c5bf4a617724bf48bdacb70f5a70f35895d7e4a))
- `--easy-mode` flag for fully automated installation
- Fish shell support ([`8e0c0b4`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8e0c0b4))
- Homebrew bash detection and daily auto-updates ([`376feb6`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/376feb611ec387dd8e2e3c10b361d9cc6624112b))
- Bun support for TypeScript installation ([`250fd82`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/250fd8280a17c4533ecb7a2345412013042c0ca3))
- Non-interactive uninstall support ([`81af909`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/81af9090b6fab6476e73c86aaa87ef3a30185e0a))
- Automatic bash upgrade on macOS ([`8b5b925`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/8b5b925301f290bf476975b9a6daca0d7bc15266))
- WSL detection and BSD platform support ([`60949b1`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/60949b11a07c208fa5f6af9296246fb024f280fc))
- Concurrency protection with `flock`-based locking and automatic fallback ([`0190606`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0190606), [`263479c`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/263479cab581080fc9c9238a8f878b7d4e225b71))
- Dry-run mode, self-test, and stale binary detection ([`f09e7db`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f09e7db))
- `typos` CLI integration for spell-checking ([`0657dec`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/0657dec))
- Swift guard readiness diagnostics ([`3485e76`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/3485e76deb6c824c10675f29564f61ac5a6cf2b8))

### Test Suite

- Comprehensive polyglot test suite with buggy and clean code examples across all 8 languages ([`a06ebce`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/a06ebcee951c53f23757d3bc5dbbb1f3867b723d))
- 275+ additional bug patterns across 12 test files ([`2a7ac95`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/2a7ac95d12a9d803deb57e0a288ab84a8dfa40df))
- Framework-specific anti-patterns for React and Node.js/Express ([`7fa23cf`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7fa23cf18ee60bdba947163865f6eb6b235f86c4))
- Realistic full-application scenarios (e-commerce + authentication) ([`db94400`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/db94400ff41c71407df4b09590c4f2bebf6229ec))
- Edge case tests for Unicode, timezones, floating-point arithmetic ([`7131633`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/7131633d21abd673782bbf64ca1c42f95fb9f363))
- Manifest-driven test automation infrastructure ([`bd09105`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/bd09105498dea509e3c486282f6d035da213cad4))
- GitHub Actions workflow for automated manifest test suite ([`5d83279`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5d83279))
- Async error path coverage fixtures for all languages ([`12d3507`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/12d350725eafe1e87b3dd8f32e34ffd1ec56bc2b), [`f59787f`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/f59787f36547b65bf7240d3632406e1b570d0c01))
- Resource lifecycle test cases for all languages ([`5cfebca`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/5cfebca97f24098c859e57f52b646e4181a0e128))
- Security vulnerability test fixtures ([`ed438eb`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/ed438eb6047d02cb35a2a5018b7b0fa4abdbea36))
- Performance and resource management test cases ([`c2da421`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c2da421385ddc1e3afd1aa9a985702c36a58a9dc))

### Documentation

- 12 installer bugs fixed alongside major README improvements ([`92b0c85`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/92b0c85a3330d8e92664a45787098a3484b9376f))
- Project justification and rationale section with FAQ ([`c841e66`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/c841e66432b30b2ff5fead6e33a681c2a6a78ee9))
- Language coverage comparison matrix ([`1a9f652`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/1a9f652))
- Release workflows and supply chain documentation ([`8144864`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/81448644dfe9dabe9ffd2c4aa8334de4f54752b6))

---

## Pre-v4.6.0 (v4.4 initial commit)

- **2025-11-16**: Initial release of Ultimate Bug Scanner v4.4 as a JavaScript/TypeScript-focused bug scanner ([`689c581`](https://github.com/Dicklesworthstone/ultimate_bug_scanner/commit/689c58100a0bd40d8bef0357aaa50c7a3a19f6f2))

---

<!-- Link references -->
[Unreleased]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v5.2.75...HEAD
[v5.2.75]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/tree/v5.2.75
[v5.2.61]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.2.61
[v5.1.2]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.1.2
[v5.0.7]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.7
[v5.0.6]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.6
[v5.0.5]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.5
[v5.0.4]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.4
[v5.0.3]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.3
[v5.0.2]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.2
[v5.0.1]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.1
[v5.0.0]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v5.0.0
[v4.6.5]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v4.6.5
[v4.6.4]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/releases/tag/v4.6.4
[v4.6.3]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.2...v4.6.3
[v4.6.2]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.1...v4.6.2
[v4.6.1]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/compare/v4.6.0...v4.6.1
[v4.6.0]: https://github.com/Dicklesworthstone/ultimate_bug_scanner/tree/v4.6.0
