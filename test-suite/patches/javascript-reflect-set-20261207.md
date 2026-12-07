# Reflect.set implementation checkpoint — 7 December 2026

Status: activated in development version 5.5.241, including the boundary followup. The archives remain as implementation checkpoints; do not apply them again to an activated checkout.

The first patch reproduces the authored JavaScript transfer and maintained tests byte for byte. It models ordinary data-property writes, captured native aliases, selected helpers, explicit receivers, argument snapshots, Boolean results, clean overwrites and conservative descriptor/coercion boundaries.

Apply `javascript-reflect-set-20261207.patch` first, followed by `javascript-reflect-set-boundaries-followup.apply-patch`. The production base is unchanged between 4a90162982879023223baba130d8696df56571f5 and 87605d474328c9d364a049ec71b458382202e442. The existing separately authored candidate archive is preserved.

## Observed qualification

- Eight maintained source/native Node methods passed before the final unknown-callee correction (DSR log SHA256 770a8660faa3f0d604a15d90c546995466fd01057e65f8adf53a896297e7e86a).
- The unknown-callee correction's regression and all 16 real module/runner JSON/SARIF/cache/edit/suppression invocations subsequently passed (DSR log SHA256 d75f22e8e41e66056558fcd23e3ff8de209938c53fea2363205c7b62b417da8a).
- Independent source review then reproduced four incorrectly complete unsupported call shapes: Reflect.apply of the native writer, grouped invocation, invocation of a returned writer, and escape of the writer to an opaque call. Native .apply and literal setter controls already report incomplete analysis. The six-case probe had two passes and four failures (log SHA256 1fda3b51bbc8522e9d10314d06e36a9aa42beafc466c9a9778c3a00a420e5b75).
- The followup patch adds narrow incompleteness guards and retained-finding/clean-control regressions. Its original apply attempt failed during executor loss. On the restored executor, both patches were applied and all ten maintained source/native methods passed, including the four formerly incorrectly complete boundary shapes and two clean controls (DSR log SHA256 2ad2c58b7a0fc90426c5f06eb7c7fe267a18a580acf437f48d47b42765172e01).

Base-candidate identities: taint_js.py SHA256 8abf86bcf0f4d72563a3e43082cd5f7488fa957a5e016c90a4991a2bd004ba32; maintained test SHA256 8f062c7bd09f2184898bb3e447ab3e371ead9a9f8b64f2a33fc8b4e8cfb6aec3.

The activation commit records the fresh public contracts and canonical integrity checks. Activated source SHA256: 2ddc56658730cd57753d9b2646304d5edd813a207028c2b9b026408c3a8da2b3; maintained tests: 78568834e17684b7b71da2f98265f58e78bd790c81de3343dac37e7367dc5ea6. Broader-suite failures remain separate from focused passes; this checkpoint does not claim full-suite or release qualification.
