# ASIC resistance experiment plan

**Goal:** Measure the cost of larger scratchpads and a higher memory-gadget weight before changing deployed challenges.

**Architecture:** Add a standalone WASI benchmark using the existing public challenge API. Compare four arena sizes with default and increased memory weights. Run identical workloads under Wasmtime and Node/V8. This measures WASM runtime cost, not native or ASIC advantage.

**Scope:** Branch from committed revision 9bfbc54. Leave the main checkout's uncommitted reliability and epoch changes intact. Keep challenge semantics and deployment defaults unchanged.

## Design

The alternatives are increasing arena size, increasing memory weight, and redesigning fill/fold. Compare the first two independently before attempting a semantic redesign.

Use 16, 64, 256, and 1,024 KiB arenas. Increase memory category weight from 3 to 12 while retaining the other category weights. This increases all memory gadgets, including dependent accesses; it does not guarantee a pointer chase in every program. Keep 32 gadgets and 256-nonce program blocks.

Measure complete attempts across four fixed seeds with multiple samples. Warm each profile, rotate execution order, and include program regeneration at block boundaries. Emit raw CSV timings and digest checksums. Require matching checksums across runtimes. Report estimated attempts affordable at equal elapsed time, without claiming equal security.

Measure fill, fold, and SHA separately as diagnostic microbenchmarks. Their timings are not an additive decomposition of VM execution. Validate candidate proofs and reject changed proofs before trusting measurements.

## Tasks

- [x] Add a standalone example with profile selection, bounded workload arguments, and CSV output.
- [x] Test all profiles through solve and verification, including rejected modified challenges.
- [x] Add a Node WASI runner for the same compiled artifact.
- [x] Run Rust tests, example tests, formatting, and both benchmark runtimes.
- [x] Compare every checksum and document results, limitations, and next experiment.
- [x] Request an independent code review, resolve findings, and leave changes in the isolated worktree.

## Validation commands

```sh
cargo test --release -p soteria
cargo test --release -p soteria --example memory_profiles
cargo build --release -p soteria --example memory_profiles
wasmtime target/wasm32-wasip1/release/examples/memory_profiles.wasm 256 5
node scripts/run-wasi.mjs target/wasm32-wasip1/release/examples/memory_profiles.wasm 256 5
cargo fmt --all -- --check
```

A real browser/phone measurement and an optimized native solver remain necessary before selecting deployment parameters or making ASIC-resistance claims.

## Outcome

The 256-KiB memory profile costs about 11–12 times the baseline per attempt. Keep it experimental. See `docs/experiments/asic-resistance.md` for raw-data links, reproduction steps, and limitations. An optimized native solver and real browser measurements remain future work.
