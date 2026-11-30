# ASIC resistance: memory profile experiment

This experiment measures the runtime cost of larger active scratchpads and a higher memory-gadget weight.
It does not establish ASIC resistance or measure an optimized native attacker.
The experiment leaves deployed challenge parameters and VM semantics unchanged.

## Reproduce

From the repository root, run:

```sh
cargo test --release --workspace
cargo test --release -p soteria --example memory_profiles
python3 scripts/test-memory-profiles.py
cargo build --release -p soteria --example memory_profiles

taskset -c 19 wasmtime target/wasm32-wasip1/release/examples/memory_profiles.wasm 256 5 > docs/experiments/asic-wasmtime.csv
taskset -c 19 node scripts/run-wasi.mjs target/wasm32-wasip1/release/examples/memory_profiles.wasm 256 5 > docs/experiments/asic-node.csv
python3 scripts/summarize-memory-profiles.py docs/experiments/asic-wasmtime.csv docs/experiments/asic-node.csv
```

Choose an allowed CPU for your host instead of CPU 19.
Run the two runtimes sequentially, without concurrent builds or other heavy workloads.
The benchmark arguments are batches per seed and sample count. Defaults are 256 batches and five samples.

## Method

Each profile uses 32 gadgets, fill, fold, and a fresh program every 256 nonces.
The active scratchpad sizes are 16, 64, 256, and 1,024 KiB per lane.
VM allocation remains four 1-MiB lanes for every profile.

The default category weights are `[8, 3, 2, 3, 2, 1]`.
The memory profile uses `[8, 3, 2, 12, 2, 1]`.
The categories are ALU, taps, float, memory, lane movement, and expensive operations.
Increasing memory weight also decreases the relative frequency of every other category, including expensive fold gadgets.
This experiment increases all memory gadgets. It does not isolate pointer chasing or guarantee its presence in each generated program.

Each profile uses seeds 1, 17, 101, and 1009 with identical nonce ranges across runtimes.
Each measured sample executes 256 batches per seed, or 1,024 nonces.
The benchmark warms each challenge with 128 batches before measurement and rotates profile order between samples.
Timed attempts include program regeneration, VM reset, execution, and checksum accumulation.
They exclude challenge construction, initial allocation, warmup, and output formatting.

Each table entry is the median of five samples. Each sample first averages the four seed timings.
Relative cost is the median of the five paired ratios against the 16-KiB default profile.
The 100-ms column estimates affordable attempts from measured throughput. It excludes startup and is not a solve-time guarantee.
Equal elapsed time does not imply equal attack cost or security.

Helper measurements isolate fill, fold, and SHA calls with checksum overhead.
Fill and fold timings are per lane. SHA timings are per four-lane call over 64-byte inputs.
These microbenchmarks are diagnostic. They are not an additive decomposition of the interpreter's execution time.

The checksum is a noncryptographic rolling XOR/multiply over output bytes.
Full attempts consume every digest byte. Fill consumes the final 32 bytes and makes the complete output observable to the compiler.
Helper checksums include warmup calls. The summarizer checks complete matrices, repeatability, work counts, and cross-runtime checksums.

## Measurement environment

- Base revision: `9bfbc54`, before the main checkout's uncommitted reliability and epoch work.
- Host: Linux AArch64 with mixed Cortex-X925/Cortex-A725 cores. Both runs use CPU 19.
- Rust: `1.98.0 (88d9e12ae 2026-08-18)`, release profile, WASI preview 1, SIMD enabled.
- Wasmtime: `51.0.0 (32656dc48 2026-11-20)`.
- Node: `v26.13.1`, V8 `14.6.202.34-node.40`.
- Node emits its expected experimental WASI warning.

CPU affinity reduces scheduler effects. Frequency scaling, temperature, and other host activity remain uncontrolled.
Node/V8 runs WASM outside a browser. These measurements do not represent phone or browser-worker performance.

## Results

All 205 workload checksums match across runtimes.

### docs/experiments/asic-wasmtime.csv

| KiB/lane | Mix | µs/nonce | Relative cost | Attempts in 100 ms |
| ---: | --- | ---: | ---: | ---: |
| 16 | default | 9.32 | 1.00× | 10733 |
| 16 | memory | 8.88 | 0.96× | 11262 |
| 64 | default | 29.85 | 3.20× | 3350 |
| 64 | memory | 28.38 | 3.05× | 3524 |
| 256 | default | 111.71 | 12.02× | 895 |
| 256 | memory | 106.11 | 11.40× | 942 |
| 1024 | default | 441.36 | 47.59× | 227 |
| 1024 | memory | 418.65 | 44.94× | 239 |

Helper medians (µs/call; fill/fold: one lane, SHA: four lanes):

- fill, 16 KiB: 2.677
- fold, 16 KiB: 2.836
- fill, 64 KiB: 10.746
- fold, 64 KiB: 11.357
- fill, 256 KiB: 43.018
- fold, 256 KiB: 45.659
- fill, 1024 KiB: 172.294
- fold, 1024 KiB: 182.590
- sha, 0 KiB: 1.246

### docs/experiments/asic-node.csv

| KiB/lane | Mix | µs/nonce | Relative cost | Attempts in 100 ms |
| ---: | --- | ---: | ---: | ---: |
| 16 | default | 9.56 | 1.00× | 10462 |
| 16 | memory | 9.10 | 0.96× | 10993 |
| 64 | default | 31.85 | 3.34× | 3140 |
| 64 | memory | 30.35 | 3.18× | 3295 |
| 256 | default | 121.03 | 12.69× | 826 |
| 256 | memory | 115.16 | 12.07× | 868 |
| 1024 | default | 479.32 | 50.19× | 209 |
| 1024 | memory | 455.40 | 47.64× | 220 |

Helper medians (µs/call; fill/fold: one lane, SHA: four lanes):

- fill, 16 KiB: 2.935
- fold, 16 KiB: 3.174
- fill, 64 KiB: 11.908
- fold, 64 KiB: 12.568
- fill, 256 KiB: 47.791
- fold, 256 KiB: 50.186
- fill, 1024 KiB: 190.861
- fold, 1024 KiB: 199.774
- sha, 0 KiB: 1.047

## Interpretation and next step

The 256-KiB memory profile costs 11.40 times the baseline in Wasmtime and 12.07 times in Node/V8.
At equal runtime, the client processes roughly one twelfth as many attempts.
These results do not justify changing deployment defaults.

The memory profile is slightly faster than the default mix at each size.
A plausible explanation is its lower frequency of expensive operations, including `FoldTap`.
The category comparison does not isolate that cause.
More memory gadgets do not automatically mean more work or stronger ASIC resistance.

Fill and fold costs grow approximately with arena size.
For Node/V8 at 256 KiB, their isolated costs total about 98 microseconds per lane.
A full candidate attempt costs about 115 microseconds per nonce.
The separate measurements suggest that fixed mixing routines are a major cost, but they do not establish an exact percentage.

The next experiment needs an optimized native implementation of fill, fold, SHA, and the complete solver.
Its first acceptance check must be matching outputs against the WASM implementation across seeds, nonce blocks, and arena sizes.
Hardware SHA and native SIMD can then establish a practical attacker baseline.
A scalar reference implementation alone does not establish that baseline.

If native helper acceleration dominates, increasing scratchpad size alone can amplify the browser's disadvantage.
That result would support an experiment with generated operations between dependent memory updates.
Such a semantic change needs separate analysis for computation shortcuts and memory-recomputation tradeoffs.
Real browser and phone measurements remain necessary before choosing production parameters.

## Validation

- Existing Rust workspace: 61 passed, three ignored benchmark tests.
- Example: three tests passed, covering all profiles, workload bounds, and checksum cancellation.
- Summary tool: seven tests passed, including matching but truncated runs.
- Final benchmark: 205 rows per runtime, five samples, all workload checksums matched.
- Independent review: checksum cancellation fixed and tested. Expected sample count validation added after follow-up review.
- Formatting and whitespace checks passed.

The work did not run Go integration or browser tests because it changes no deployed modules or wire semantics.
The raw CSV files preserve all measured samples. The summarizer defaults to five expected samples.
For a different sample count, pass that count as its third argument.
