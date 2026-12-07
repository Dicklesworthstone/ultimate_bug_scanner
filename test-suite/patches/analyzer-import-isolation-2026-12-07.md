# Analyzer import isolation checkpoint — 7 December 2026

Status: activated in development version 5.5.240. The archive remains as the exact implementation and regression checkpoint; do not apply it again to an activated checkout.

The consolidated patch covers the shared registry/discovery code, CLI integration, error-collecting lookups in ten language adapters, and seven new regressions. A failed analyzer import retains healthy sibling findings and partial-analysis status. Failed imports lose their own registrations while successful nested dependencies survive. Registry locks cover mutation and snapshots; Python imports run outside those locks. Strict queries and self-tests retain their failure behavior, and KeyboardInterrupt remains unsuppressed.

## Exact preserved implementation

Apply `analyzer-import-isolation-corrected-2026-12-07.apply-patch` once. Its production base is 4a90162982879023223baba130d8696df56571f5; these fourteen paths remain unchanged by the later checkpoint commits and Ruby stdin activation. The consolidated archive produces all fourteen tested frozen file hashes exactly. It excludes the superseded broad discovery lock and requires neither earlier recovery patch.

Archive SHA256: b3e2de5e23365b8f64debd123c2cd2195c0df73122edbe364be43d91076cce73. Size: 28,545 UTF-8 bytes, 565 lines.

## Observed qualification

Genuine DSR completed ten focused tests: seven new import-failure, rollback/retry, reporting, strictness/interruption and concurrency tests, plus three existing discovery tests. The existing embedded self-test method also passed, including its requirement for more than 400 embedded tests. Baseline probes demonstrated that an unrelated failed import erased a healthy Python eval finding; the corrected candidate retained the exact finding with partial JSON/SARIF status and exit code 2.

Focused log SHA256: 0addd30b2f596d1063370f4944dee22c07afae405bdc672451fe8811b0b40c2d.
Embedded self-test log SHA256: 031d2a8721c027e86768057eee9075ac56e88de3dcd9465c6fbf55fa7c6d0607.

Fault-injection tests used a private copied package with real subprocesses and analyzers. They are not a claim that a corrupted installed package bypassed integrity verification. Reconstruction during the executor outage added no new runtime qualification; every resulting source hash matched the already tested manifest.

Activation applied the corrected patch and regenerated canonical transitive pins and version metadata. The activation commit records fresh integration checks from the restored executor. Earlier repository-wide ShellCheck attempts were OS-killed with exit 137, and the broad suite reported failures before another executor outage interrupted it. No full-suite or release pass is claimed by this checkpoint.
