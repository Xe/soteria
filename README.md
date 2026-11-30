# soteria

soteria is a 4-lane SPMD VLIW virtual machine in WASM SIMD, built for proof-of-work
challenges where every solve attempt gets a freshly generated program.

```sh
cargo test --release   # builds for wasm32-wasip1 with +simd128, runs under wasmtime
```

## Machine

| State | Count | Notes |
|---|---|---|
| i32 registers | 16 | `r15` starts as the lane's nonce |
| f32 registers | 4 | NaNs canonicalized to `0x7FC00000` |
| predicates | 16 | `p0` hardwired true, `p15` = solved |
| memory | 1 MiB per lane | little-endian, addresses masked to 20 bits |

Each `v128` register holds one value per lane, so one bundle runs four nonces.
A bundle is 4 slots × 8 bytes: `op, guard, d, a<<4|b, imm:i32le`. The guard
byte picks a predicate (bit 4 negates); a slot only commits in lanes where its
guard is true.

All slots read pre-bundle state, then writes commit in slot order. That means
`add r1, r2, r0 | add r2, r1, r0` swaps registers.

## Instructions

| Op | Effect |
|---|---|
| `li d, imm` / `addi d, a, imm` | `rd = imm` / `rd = ra + imm` |
| `add sub mul xor and or d, a, b` | `rd = ra OP rb` |
| `mulhu d, a, b` | high 32 bits of the unsigned 64-bit product (`u64x2.extmul` + shuffle) |
| `shl shr rotr d, a, imm` | shift by immediate (WASM SIMD has no per-lane shifts) |
| `clz d, a` | count leading zeros (via the f32 exponent trick) |
| `bswap d, a` | reverse byte order (one `i8x16.swizzle`) |
| `popcnt d, a` | count set bits (`i8x16.popcnt` + two pairwise adds) |
| `ld d, [a + imm]` / `st [a + imm], b` | 32-bit, 4-byte aligned |
| `sha256 a, b` | `mem[rb..+32] = sha256(mem[ra..+64])`, 64/32-byte aligned |
| `fill a, [b]` | `mem[128..(ra & 0xFFFFF)+1] = expand(mem[rb..+32])`, sequential keyed stream |
| `fold a, b` | `mem[rb..+32] = fold(mem[0..(ra & 0xFFFFF)+1])`, ordered ARX-multiply fold of the scratchpad |
| `cmpeq cmplt cmpltu pd, a, b` | integer compares into predicates |
| `pand por pxor pd, pa, pb` / `pnot pd, pa` | predicate logic |
| `pmov d, pa` | `rd = pa ? -1 : 0` |
| `fcvt fd, a` / `ftrunc d, fa` | int to float / saturating float to int |
| `fbits d, fa` / `ffrom fd, a` | bitcast float to int / int to float |
| `fadd fsub fmul fdiv fd, fa, fb` / `fsqrt fd, fa` | float math |
| `flt pd, fa, fb` | float compare |
| `subleq a, b, imm` | `rb -= ra; if rb <= 0 { pc = imm }` |
| `bp pa, imm` | `if pa { pc = imm }` |
| `pany pd, pa` | `pd` = any lane of `pa`, broadcast (the only cross-lane op) |
| `halt` | stop after this bundle commits |

At most one of `subleq`, `bp` or `halt` per bundle. Control flow must be
lane-uniform (its guard and condition all-true or all-false), otherwise the
batch traps with `DivergentControl`.

## Verification

Nonces are grouped into lane-aligned batches (`nonce & !3`). The server
verifies by rerunning the whole batch, so client and server agree on traps
bit-for-bit. Generated gadget programs carry a fuel bound that covers the
maximum loop count. Runs with fewer loop iterations can leave fuel unused.

## Gadget challenges (`gadgets.rs`, `sched.rs`)

A challenge's hash is `sha256(challenge ‖ nonce)` → a seed-chosen chain of
gadgets over the state `r1..r8` → `sha256(state ‖ fold(scratchpad))` →
compare the first word to a threshold. The fold means every store reaches the
digest, so an attacker's compiler can't delete stores as dead code. Before the
gadgets run, `fill` expands `sha256(challenge ‖ nonce)` into the arena, so
memory is different for every challenge and every nonce. There are 40 gadgets:

| Group | Gadgets |
|---|---|
| ALU | `AddRot`, `XorRot`, `SubRot`, `MulOdd`, `AddBswap`, `BswapTap`, `XorShift`, `ChTap`, `MajTap`, `SigmaTap`, `MulAddTap`, `VarRot`, `CondRepeat` |
| Taps | `PopcntTap`, `ClzTap`, `MulHiTap`, `CmpMaskTap`, `SMulHiTap` |
| Float taps | `SqrtTap`, `DivTap`, `FMulTap`, `FAddTap`, `HypotTap`, `RsqrtTap`, `FStateMix`, `FStateTap` |
| Memory | `MemLoad`, `MemScatter`, `MemChase`, `MemRmw`, `MemXorLoad`, `MemWalk`, `MemBlock` |
| Lane movement | `CondSwap`, `WordRotate`, `CondNegate`, `CondWordRotate` |
| Expensive | `ShaAnchor`, `ShaFeistel`, `FoldTap` |

With independent memory inputs, gadgets except `ShaAnchor` use invertible
state updates, mostly in Feistel form (`x op= f(y, z, …)` with `x` not an input to `f`), so lossy ops
can't collapse the state space. Gadgets emit sequential steps; the list
scheduler packs them into bundles around register, predicate, float and
memory hazards (about 2.7 slots per bundle on the default mix). Float taps
xor in the result's bits (`fbits`), not its truncated value, so they preserve
the floating-point bit pattern. This local construction does not prove that gadget
sequences preserve register-state injectivity: earlier stores can feed later
updates. The targeted `aliased_store_and_load_preserve_information_in_the_fold`
test demonstrates equal register outputs with different memory and final digests.
It does not prove security for arbitrary sequences.

`MemWalk` is an 8-hop pointer chase: each address comes from the previous load, so it costs memory latency rather than throughput.
The other memory taps address a 16 KiB window half the time, a 256 KiB
window a quarter of the time and the whole scratchpad otherwise, like
RandomX's L1/L2/L3 scratchpad levels. `MemBlock` is RandomX's register-file
exchange cut down to stay invertible: the 32-byte block at key word `k` is
xored into the other seven words, then written back elsewhere as
`m ^ rotr(k, r)`. `FStateMix` and `FStateTap` carry float state across
gadgets, like RandomX's F registers: two f32 words at `mem[40..48]`, each
updated by xoring in float arithmetic on the other, so rounding carries along
the chain while every update stays invertible.
`VarRot` rotates by `y & 31` per lane, a barrel of five guarded fixed
rotates, since WASM SIMD only shifts by a scalar. `CondRepeat` is the only
loop: it runs two gadgets `1 + (3 bits of z)` times per lane, and the batch
keeps going while `pany` says some lane wants more, so every lane pays for
the largest count (about 6.9 iterations on average). `RsqrtTap` is the
fast inverse square root as a tap: the `0x5F3759DF` integer guess, then one
Newton step in a fixed float order.

Difficulty axes (`Params`): gadget count, category mix, scratchpad size,
threshold (smooth success probability), number of solutions (less variance),
chaining (solutions can't be searched in parallel), and program blocks.
With `block = k`, nonce `n` of each sub-challenge runs the program built from
`block_seed(seed, sub, n >> k)` instead of one program per challenge, so an
attacker who compiles programs pays for a compile every 2^k nonces. Building a
default program costs about half a batch attempt in the interpreter.
`cargo test --release bench_solve -- --ignored --nocapture` times solves
under wasmtime for Anubis difficulties 4 through 12, where difficulty d is
2^d expected attempts (about 129k nonces/s, 32 ms at difficulty 12, on an
M-series Mac). `bench_scratchpad` does the same for scratchpads of 16 KiB to
1 MiB, where `fill` and `fold` dominate the cost.
`Challenge::with_budget` picks the threshold so expected work equals a given
number of bundle-equivalents: bundles plus the real cost of `fill`, `fold`
and `sha256`, which take 1 fuel each but do far more work (`attempt_cost`).

## Best-effort solving (`best.rs`)

Instead of searching until a digest falls under a threshold, the client hashes
until a deadline, keeps the K lowest 64-bit digest prefixes (`Best`) and
submits only their nonces. K must be between 2 and 32; finite estimator
variance requires K greater than 2. The server reruns each distinct batch once and
credits `N^ = (K - 1) / u_(K)` attempts, where `u_(K)` is the largest
submitted prefix as a fraction of 2^64. That estimate is unbiased with a
relative error of about `1 / sqrt(K - 2)`, 18% at the maximum K of 32.
Submitting anything but the true K lowest only lowers the credit. Slow
devices earn partial credit instead of nothing.

## Assembler (`asm.rs`)

`asm::assemble` accepts exactly what `disasm::listing` prints, plus labels
(`loop:`), symbolic targets (`@loop`) and `;` comments, so any listing
round-trips. It's two passes: the first records which bundle each label
points at, the second parses slots against a per-opcode operand signature.

## Typed client and server components

[`wit/soteria.wit`](wit/soteria.wit) defines the client and server interfaces.
Both guests use typed records for challenge parameters, proofs, and lane progress.
`wit-bindgen` generates the Rust boundary. Gravity generates Go bindings for wazero.
`wasm-tools` packages components, and jco generates the browser bindings.
The VM still uses Wasm SIMD. No WASI host services are required.

Install Rust, Go, Node.js, npm, and Wasmtime. Add the Wasm targets, then build:

```sh
rustup target add wasm32-unknown-unknown wasm32-wasip1
go generate ./challenge/soteria
cargo test --release
go test ./...
npm test
npx playwright install chromium firefox webkit
npm run test:browser
```

`go generate` installs pinned Gravity and wasm-tools versions under `target/tools`
when they are missing. It installs the locked npm tools and builds both guests
in one Cargo invocation. Set `SOTERIA_OPCODE_SEED` for that invocation to select
the opcode numbering for both guests.

The generated Go packages embed core Wasm under `challenge/soteria/internal`.
Generated components and JavaScript declarations live under `target/components`.
Browser assets live under `challenge/soteria/static/public`.
Wasm and browser assets are ignored by Git; regenerate them before a Go build.
Generated Go bindings are tracked and must match the pinned generator output.

The client owns one job per instance. `startSolve` starts a threshold solve;
`startSearch` starts a best-effort search with K between 2 and 32. `step` returns `working` or `done`.
`snapshot` returns owned solution and lane lists, actual attempts, and the best-effort estimate:

```js
client.startSearch(input, 32);
while (performance.now() < deadline && client.step(16) === "working") {}
const { solutions, lanes, attempts, estimate } = client.snapshot();
```

Each lane record contains `nonce`, `head`, `bestNonce`, and `bestHead`.
The worker posts these records to the lane visualizer.
The server exports `verify`, `verifyBest`, `semanticsVersion`, and `fingerprint`.
Invalid proofs return false or zero credit. Invalid inputs return typed failures.
Go callers recover failures with `errors.As` and `ResultError[Failure]`.
JavaScript callers receive errors whose `payload` holds the WIT failure case.

The page sends structured JSON. Seeds use decimal strings to preserve all 64 bits;
the worker converts them to `BigInt`. Challenge bytes use numeric arrays.
All browser dependencies share a content-versioned URL directory.
The proof URL carries decimal nonces and epochs, `semanticsVersion`, and the hexadecimal opcode fingerprint.

This replaces the previous raw-memory ABI without a compatibility shim.
The `.sotb` program format and proof semantics are unchanged.
`TestJcoGravityInterop` compares both hosts using the same large seed, snapshots,
nonces, and best-effort credit. Browser tests exercise the real Anubis method,
including the fallback for an incorrect Wasm MIME type.

## Epoch proofs and verifier pooling

Threshold solving supports difficulties 0 through 33. Each solution is a typed
`{epoch, nonce}` record. After an unsuccessful nonce space, the solver advances
the epoch and starts again at nonce zero. Chained sub-challenges restart at epoch zero.

Epoch zero preserves the original sub-challenge input. Later epochs hash the
base sub-challenge, the little-endian epoch, and the domain tag
`soteria/nonce-epoch/v1` in a zero-padded 64-byte SHA-256 message.
This input also changes block-program seeds. Verification derives the submitted
epoch directly and runs one aligned batch, without searching earlier epochs.
The `exhausted` failure occurs only after the last nonce of epoch `4294967295`.
This finite space does not guarantee that every challenge has a solution.

Both guests export semantics version 2. Go rejects unsupported versions and
mismatched client/server versions. The worker rejects a mismatched page version.
HTTP submissions require one epoch per nonce and `semanticsVersion=2`.
Outstanding pages from an older interface must reload.

Best-effort mode remains in epoch zero and rejects nonzero-epoch submissions.
Snapshots include the cumulative attempt count as a `u64`, which saturates
instead of wrapping. Generated JavaScript bindings return an unsigned `BigInt`.
The progress display converts it to a Number, so extremely large counts lose precision.

The Go verifier pool grants exclusive ownership of each instance during a call.
Each pool permits at most `min(GOMAXPROCS, 16)` active instances, with an
8 MiB linear-memory cap per instance. Admission respects cancellation.
Errors, traps, and cancellation discard instances. Client instances are not pooled.

## Tools (`soteria-cli`)

`soteria-asm` assembles a `.sot` listing into a `.sotb` file, and
`soteria-disasm` prints the listing back; the round trip is byte-exact. A
`.sotb` file is the magic `SOTB`, the build's opcode fingerprint, then the
encoded program, so a build with a different `SOTERIA_OPCODE_SEED` refuses it
instead of decoding garbage. `--raw` reads or writes bare program bytes.
Both run natively through cargo aliases:

```sh
cargo soteria-asm programs/hashcash.sot       # writes programs/hashcash.sotb
cargo soteria-disasm programs/hashcash.sotb
cargo soteria-asm programs/hashcash.sot --check
```

## Per-build opcode numbering (`build.rs`)

Set `SOTERIA_OPCODE_SEED` at build time to Fisher-Yates shuffle all 256 byte
values; opcode *i* is encoded as `PERM[i]`, and every other byte decodes as
`BadOpcode`. Unset means the identity mapping. Derive the seed from the
commit (`0x$(git rev-parse HEAD | cut -c1-16)`) so builds stay reproducible,
and ship `opcodes::FINGERPRINT` with challenges so mismatched clients fail
fast. Only the instruction encoding changes: the assembler, disassembler and VM
semantics are untouched.

## Integration tests

Run `go generate ./challenge/soteria` before Go tests to rebuild embedded assets.
Run `go test ./...` and `CGO_ENABLED=1 go test -race ./challenge/soteria`.

For browser tests, run `npm ci` in `tests/browser`, then
`npx playwright install chromium firefox webkit`. From the repository root,
run `SOTERIA_BROWSER=chromium go test ./challenge/soteria -run TestBrowserProof -count=1`.
Repeat with `firefox` and `webkit`. These tests use the real page and worker,
submit proofs to Go, and check the actual attempt count and version handling.

The GitHub Actions workflow rebuilds assets and runs these checks with default
and shuffled opcode numbering.
