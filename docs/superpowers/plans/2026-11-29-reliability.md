# Soteria reliability implementation plan

**Goal:** Fix the reviewed solver and integration faults, bound verifier resources, and automate compatibility checks.

**Architecture:** Preserve the VM instruction set and deterministic execution. Use an explicit semantics version alongside the opcode fingerprint. Limit and reuse verifier instances. Investigate gadget composition with concrete examples before changing generated programs.

**Tech stack:** Rust WASM SIMD, Go/wazero, JavaScript workers, browser integration tests.

This records the initial reliability pass. The epoch plan supersedes its temporary difficulty cap: the final implementation supports difficulty 33.

- [x] Solver: add failing boundary tests; cap Go difficulty at 29; test near exhaustion; reject best-effort K=1; expose actual attempt counts.
- [x] Verifier: test bounded concurrency, cancellation, reuse, isolation, and closure; implement a bounded instance pool; benchmark allocations.
- [x] Compatibility: add shared semantics version; reject module and proof mismatches; preserve fail-closed Anubis error wrapping.
- [x] Build checks: generate fresh assets; test default and shuffled numbering; add browser-to-Go proof checks and CI.
- [x] Gadget investigation: construct aliased store/load sequences; inspect registers, memory, and final digest; document the limits of isolated injectivity tests.
- [x] Integration: review changes, regenerate assets, run Rust and Go suites, race tests, browser tests where available, and update README/HANDOFF.

Validation commands include `cargo test --release --offline`, `go generate ./challenge/soteria`, `go test ./...`, and `go test -race ./challenge/soteria`.

See `2026-11-29-epochs.md` for the final protocol and validation results.

## Validation results

- 65 Rust tests passed with default numbering and seed 42; three benchmarks remain ignored.
- Go tests passed with freshly generated default and seed-42 assets.
- The full Go challenge suite passed with the race detector.
- Chromium, Firefox, and WebKit passed proof submission, exact attempt counts, and worker version rejection with both builds.
- Pool lifecycle tests passed 20 repeated runs and three race-detector runs.
- Verifier benchmark: about 31 KB and 14 allocations per call, compared with the earlier 7.99 MB and 139 allocations.
- Independent reviews found no blocking solver, pool, or compatibility defects. Documentation and pairwise assertion findings were corrected.
- Remote GitHub Actions has not run. Local assets were restored to default numbering after the shuffled checks.

The gadget test demonstrates a narrow case in which differing memory survives register-state collapse. It does not prove arbitrary composition safe. No gadget algorithm change was made.
