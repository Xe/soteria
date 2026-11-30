//! Gadget-composed challenges.
//!
//! Each challenge's hash function is
//!
//! ```text
//! state  = sha256(challenge || nonce)            // 8 words in r1..r8
//! state  = g_n(... g_2(g_1(state)))              // seed-chosen gadgets
//! digest = sha256(state || fold(scratchpad))
//! solved = be32(digest[0..4]) < threshold
//! ```
//!
//! With `Params::block` set, the gadget sequence is not fixed per challenge:
//! nonce n of sub-challenge `sub` runs the program built from
//! `block_seed(seed, sub, n >> block)`, so a program compiled ahead of time
//! is only good for 2^block nonces.
//!
//! Gadget rules: straight-line code, a fixed cost, and bijective on r1..r8
//! (except `ShaAnchor`, which is a random function). Bijectivity matters: if
//! the state could collapse, an attacker could memoize final hashes. Most
//! gadgets are Feistel taps, `x op= f(y, z, ...)` with x not among the
//! inputs to f, which is invertible whatever f is. That's what lets lossy ops
//! like clz, popcnt, float sqrt and memory loads feed the state safely.
//!
//! Registers: r0 = 0, r1..r8 = state, r9..r13 = temps (r13 is the
//! `CondRepeat` counter inside its loop), r14 = scratchpad mask, r15 = nonce.
//! p1..p6 = temps, p15 = solved. f0..f3 = temps.
//! Memory: 0..32 challenge, 32..36 nonce, 40..48 float state (`FSTATE`),
//! 64..128 hash block,
//! 128..scratchpad the arena, expanded from sha256(challenge || nonce).

use crate::puzzle::SplitMix;
use crate::sched::{schedule, sequential, Step};
use crate::{lanes, sha4, Bundle, Op::*, Program, Slot, Vm, ARENA_START, LANES, MEM_SIZE};
use core::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gadget {
    // ALU: cheap diffusion
    AddRot,
    XorRot,
    SubRot,
    MulOdd,
    AddBswap,
    BswapTap,
    XorShift,
    // Bit-counting taps
    PopcntTap,
    ClzTap,
    // Float taps
    SqrtTap,
    DivTap,
    // Memory
    MemLoad,
    MemScatter,
    // Lane-level data movement
    CondSwap,
    WordRotate,
    // Expensive, SIMD-friendly
    ShaAnchor,
    // ALU, SHA-2 style boolean functions and products
    ChTap,
    MajTap,
    SigmaTap,
    MulAddTap,
    // Multiply-high and predicate taps
    MulHiTap,
    CmpMaskTap,
    // Float taps
    FMulTap,
    FAddTap,
    HypotTap,
    // Memory
    MemChase,
    MemRmw,
    MemXorLoad,
    // Lane-level data movement
    CondNegate,
    CondWordRotate,
    // Expensive
    ShaFeistel,
    FoldTap,
    // Memory, latency-bound
    MemWalk,
    // ALU, data-dependent rotate
    VarRot,
    // Control: a data-dependent loop
    CondRepeat,
    // Signed multiply-high tap
    SMulHiTap,
    // Float: fast inverse square root
    RsqrtTap,
    // Memory: a register-file exchange
    MemBlock,
    // Float state carried across gadgets
    FStateMix,
    FStateTap,
}

pub const ALL: [Gadget; 40] = {
    use Gadget::*;
    [
        AddRot,
        XorRot,
        SubRot,
        MulOdd,
        AddBswap,
        BswapTap,
        XorShift,
        PopcntTap,
        ClzTap,
        SqrtTap,
        DivTap,
        MemLoad,
        MemScatter,
        CondSwap,
        WordRotate,
        ShaAnchor,
        ChTap,
        MajTap,
        SigmaTap,
        MulAddTap,
        MulHiTap,
        CmpMaskTap,
        FMulTap,
        FAddTap,
        HypotTap,
        MemChase,
        MemRmw,
        MemXorLoad,
        CondNegate,
        CondWordRotate,
        ShaFeistel,
        FoldTap,
        MemWalk,
        VarRot,
        CondRepeat,
        SMulHiTap,
        RsqrtTap,
        MemBlock,
        FStateMix,
        FStateTap,
    ]
};

/// Relative weights per gadget category. Shifting weight moves cost between
/// ALU latency, float units, memory, and SHA throughput.
#[derive(Clone, Copy, Debug)]
pub struct Mix {
    pub alu: u32,
    pub taps: u32,
    pub float: u32,
    pub memory: u32,
    pub lanes: u32,
    pub sha: u32,
}

impl Default for Mix {
    fn default() -> Self {
        Mix {
            alu: 8,
            taps: 3,
            float: 2,
            memory: 3,
            lanes: 2,
            sha: 1,
        }
    }
}

impl Mix {
    fn pick(&self, rng: &mut SplitMix) -> Gadget {
        use Gadget::*;
        let groups: [(u32, &[Gadget]); 6] = [
            (
                self.alu,
                &[
                    AddRot, XorRot, SubRot, MulOdd, AddBswap, BswapTap, XorShift, ChTap, MajTap,
                    SigmaTap, MulAddTap, VarRot, CondRepeat,
                ],
            ),
            (
                self.taps,
                &[PopcntTap, ClzTap, MulHiTap, CmpMaskTap, SMulHiTap],
            ),
            (
                self.float,
                &[
                    SqrtTap, DivTap, FMulTap, FAddTap, HypotTap, RsqrtTap, FStateMix, FStateTap,
                ],
            ),
            (
                self.memory,
                &[
                    MemLoad, MemScatter, MemChase, MemRmw, MemXorLoad, MemWalk, MemBlock,
                ],
            ),
            (
                self.lanes,
                &[CondSwap, WordRotate, CondNegate, CondWordRotate],
            ),
            (self.sha, &[ShaAnchor, ShaFeistel, FoldTap]),
        ];
        let total: u32 = groups.iter().map(|g| g.0).sum();
        assert!(total > 0, "mix needs at least one nonzero weight");
        let mut x = rng.below(total as u64) as u32;
        for (w, gs) in groups {
            if x < w {
                return rng.pick(gs);
            }
            x -= w;
        }
        unreachable!()
    }
}

/// The difficulty axes.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Number of gadgets: linear cost per attempt.
    pub gadgets: usize,
    pub mix: Mix,
    /// Scratchpad bytes, a power of two in 256..=MEM_SIZE (1 MiB): memory
    /// footprint. Past the CPU caches, `MemWalk` hops become cache misses.
    pub scratchpad: u32,
    /// Success iff the first digest word (big-endian) is below this:
    /// probability threshold / 2^32, so difficulty scales smoothly.
    pub threshold: u32,
    /// Nonces required. Same expected work at a higher threshold, less variance.
    pub solutions: u32,
    /// Each solution's digest becomes the next sub-challenge, so solutions
    /// can't be searched in parallel.
    pub chained: bool,
    /// Fold the whole scratchpad into the final hash block. Without this,
    /// stores that are never reloaded are dead code an attacker can skip.
    pub fold: bool,
    /// Expand sha256(challenge || nonce) into the arena before the gadgets
    /// run, so memory contents differ per challenge and per nonce.
    pub fill: bool,
    /// log2 of the nonces that share a program, 0 or 2..=31. 0 uses one
    /// program for the whole challenge. Otherwise each block of 2^block
    /// nonces (lane-aligned, since block >= 2) in each sub-challenge gets its
    /// own program, so compiling a program can't be amortized over the whole
    /// search.
    pub block: u32,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            gadgets: 32,
            mix: Mix::default(),
            scratchpad: 1 << 14,
            threshold: 1 << 24,
            solutions: 1,
            chained: false,
            fold: true,
            fill: true,
            block: 0,
        }
    }
}

/// One mix round (32 bytes in each of the 4 lanes, as `fill` and `fold` do)
/// in bundles. Measured by `calibrate_memory_cost` on the interpreter; it
/// will shift when the interpreter gets faster or challenges get compiled.
pub const ROUND_COST: f64 = 0.26;
/// One `sha256` (two 4-lane compressions) in bundles, measured the same way.
pub const SHA_COST: f64 = 16.0;

const STATE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
/// Dependent loads in one `MemWalk`.
pub const WALK_HOPS: usize = 8;
/// Address windows for memory taps, like RandomX's L1 and L2 scratchpad
/// levels. Both are clamped to the scratchpad.
pub const L1_WINDOW: i32 = 1 << 14;
pub const L2_WINDOW: i32 = 1 << 18;
/// Most iterations one lane of a `CondRepeat` asks for.
pub const REPEAT_MAX: u32 = 8;
/// Gadgets in a `CondRepeat` body.
pub const REPEAT_BODY: usize = 2;
const MASK: u8 = 14;
/// Two f32 words of float state, like RandomX's F registers but in memory:
/// every float register is a temp. Zero until a `FStateMix`, and `fold`
/// covers them.
pub const FSTATE: i32 = 40;
/// `CondRepeat`'s counter, taken out of the temps while its body runs.
const COUNTER: u8 = 13;

pub(crate) struct Temps {
    r: usize,
    p: usize,
    f: usize,
    /// Integer temps are r9 .. r9 + n.
    n: usize,
}

impl Temps {
    fn new() -> Self {
        Temps {
            r: 0,
            p: 0,
            f: 0,
            n: 5,
        }
    }
    // Round-robin so neighbouring gadgets use different temps and can co-issue.
    fn r(&mut self) -> u8 {
        self.r += 1;
        9 + (self.r % self.n) as u8
    }
    fn p(&mut self) -> u8 {
        self.p += 1;
        1 + (self.p % 6) as u8
    }
    fn f(&mut self) -> u8 {
        self.f += 1;
        (self.f % 4) as u8
    }
}

fn one(op: crate::Op, d: u8, a: u8, b: u8, imm: i32) -> Step {
    vec![Slot::new(op, d, a, b, imm)]
}

/// Store r1..r8 to the block, hash it in place, reload.
fn sha_block(t: u8, steps: &mut Vec<Step>, reload: bool) {
    for (i, &r) in STATE.iter().enumerate() {
        steps.push(one(St, 0, 0, r, 64 + 4 * i as i32));
    }
    steps.push(one(Li, t, 0, 0, 64));
    steps.push(one(Sha256, 0, t, t, 0));
    if reload {
        for (i, &r) in STATE.iter().enumerate() {
            steps.push(one(Ld, r, 0, 0, 64 + 4 * i as i32));
        }
    }
}

/// A program under construction: bundles so far, plus straight-line steps
/// not yet scheduled. Control flow splits the steps into separately
/// scheduled segments, since the scheduler can't move code across a branch.
struct Code {
    bundles: Vec<Bundle>,
    steps: Vec<Step>,
    unscheduled: bool,
}

impl Code {
    fn new(unscheduled: bool) -> Self {
        Code {
            bundles: Vec::new(),
            steps: Vec::new(),
            unscheduled,
        }
    }

    fn flush(&mut self) {
        let b = if self.unscheduled {
            sequential(&self.steps)
        } else {
            schedule(&self.steps)
        };
        self.bundles.extend(b);
        self.steps.clear();
    }

    fn finish(mut self) -> Program {
        self.flush();
        let halt = Slot::new(Halt, 0, 0, 0, 0);
        // Share the last bundle unless it already holds a control op.
        let last = self.bundles.last_mut();
        let last = last.filter(|b| !b.iter().any(|s| matches!(s.op, Halt | Subleq | Bp)));
        match last.and_then(|b| b.iter().position(|s| s.op == Nop).map(|i| (b, i))) {
            Some((b, i)) => b[i] = halt,
            None => self.bundles.push(crate::bundle(&[halt])),
        }
        Program::new(self.bundles).unwrap()
    }
}

/// Emit one gadget, drawing its state words from `pool`.
fn emit_any(
    g: Gadget,
    pool: &[u8],
    mix: &Mix,
    rng: &mut SplitMix,
    tmp: &mut Temps,
    code: &mut Code,
) {
    if g != Gadget::CondRepeat {
        return emit(g, pool, rng, tmp, &mut code.steps);
    }
    // Run REPEAT_BODY gadgets c = 1 + (3 bits of z) times per lane. The
    // loop continues while any lane's count is positive, so every lane runs
    // the batch maximum: a scalar solver can't skip iterations that SIMD
    // lanes pay for. z is kept out of the body's pool, so the count
    // survives the loop and the loop can be undone.
    let z = pool[rng.below(pool.len() as u64) as usize];
    let s = rng.below(30) as i32;
    code.steps.extend([
        one(Shl, COUNTER, z, 0, 29 - s),
        one(Shr, COUNTER, COUNTER, 0, 29),
        one(Addi, COUNTER, COUNTER, 0, 1),
    ]);
    code.flush();
    let start = code.bundles.len() as i32;
    let body: Vec<u8> = pool.iter().copied().filter(|&r| r != z).collect();
    tmp.n -= 1;
    // No nested loops, and nothing from the SHA group: a FoldTap repeated
    // 8 times would swamp the rest of the program. CondRepeat is an ALU
    // gadget, so a mix that picks it can always pick something else.
    for _ in 0..REPEAT_BODY {
        let g = loop {
            use Gadget::*;
            match mix.pick(rng) {
                CondRepeat | ShaAnchor | ShaFeistel | FoldTap => continue,
                g => break g,
            }
        };
        emit(g, &body, rng, tmp, &mut code.steps);
    }
    tmp.n += 1;
    let (p, q) = (tmp.p(), tmp.p());
    code.steps.extend([
        one(Addi, COUNTER, COUNTER, 0, -1),
        one(CmpLt, p, 0, COUNTER, 0),
        one(PAny, q, p, 0, 0),
    ]);
    code.flush();
    code.bundles
        .push(crate::bundle(&[Slot::new(Bp, 0, q, 0, start)]));
}

/// A register holding this gadget's address mask: the L1 window half the
/// time, L2 a quarter, the whole scratchpad a quarter. Most taps then stay
/// in a cache-sized window while some still reach the whole arena. The mask
/// doesn't depend on the state, so the scheduler can hoist it.
fn tier_mask(rng: &mut SplitMix, tmp: &mut Temps, out: &mut Vec<Step>) -> u8 {
    let window = match rng.below(4) {
        0 | 1 => L1_WINDOW,
        2 => L2_WINDOW,
        _ => return MASK,
    };
    let m = tmp.r();
    out.extend([one(Li, m, 0, 0, window - 1), one(And, m, m, MASK, 0)]);
    m
}

/// Emit one straight-line gadget as sequential steps.
pub(crate) fn emit(
    g: Gadget,
    pool: &[u8],
    rng: &mut SplitMix,
    tmp: &mut Temps,
    out: &mut Vec<Step>,
) {
    use Gadget::*;
    // Distinct state words: x is the target, y/z/w are inputs (never x).
    let mut regs = pool.to_vec();
    for i in (1..regs.len()).rev() {
        regs.swap(i, rng.below(i as u64 + 1) as usize);
    }
    let &[x, y, z, w, u, v, ..] = regs.as_slice() else {
        unreachable!("pools hold at least 6 words")
    };
    let k = 1 + rng.below(31) as i32;
    let odd = (rng.next() as i32) | 1;
    let imm = rng.next() as i32;

    match g {
        AddRot => out.extend([one(Add, x, x, y, 0), one(Rotr, x, x, 0, k)]),
        XorRot => out.extend([one(Xor, x, x, y, 0), one(Rotr, x, x, 0, k)]),
        SubRot => {
            let t = tmp.r();
            out.extend([one(Rotr, t, y, 0, k), one(Sub, x, x, t, 0)]);
        }
        MulOdd => {
            let t = tmp.r();
            out.extend([one(Li, t, 0, 0, odd), one(Mul, x, x, t, 0)]);
        }
        AddBswap => out.extend([one(Addi, x, x, 0, imm), one(Bswap, x, x, 0, 0)]),
        BswapTap => {
            let t = tmp.r();
            out.extend([one(Bswap, t, y, 0, 0), one(Xor, x, x, t, 0)]);
        }
        XorShift => {
            let t = tmp.r();
            out.extend([one(Shr, t, x, 0, k), one(Xor, x, x, t, 0)]);
        }
        PopcntTap => {
            let t = tmp.r();
            out.extend([
                one(Xor, t, y, z, 0),
                one(Popcnt, t, t, 0, 0),
                one(Rotr, t, t, 0, k),
                one(Add, x, x, t, 0),
            ]);
        }
        ClzTap => {
            // The count has 33 values, so offset it and take the high half
            // of a product with y: a full 32-bit tap.
            let t = tmp.r();
            out.extend([
                one(And, t, y, z, 0),
                one(Clz, t, t, 0, 0),
                one(Addi, t, t, 0, imm),
                one(Mulhu, t, t, y, 0),
                one(Add, x, x, t, 0),
            ]);
        }
        SqrtTap => {
            // Halve y so the root is never NaN, and tap the float's bits
            // rather than its truncated value.
            let (f, t) = (tmp.f(), tmp.r());
            out.extend([
                one(Shr, t, y, 0, 1),
                one(FCvt, f, t, 0, 0),
                one(FSqrt, f, f, 0, 0),
                one(FBits, t, f, 0, 0),
                one(Xor, x, x, t, 0),
            ]);
        }
        DivTap => {
            let (fa, fb, t) = (tmp.f(), tmp.f(), tmp.r());
            out.extend([
                one(FCvt, fa, y, 0, 0),
                one(FCvt, fb, z, 0, 0),
                one(FDiv, fa, fa, fb, 0),
                one(FBits, t, fa, 0, 0),
                one(Add, x, x, t, 0),
            ]);
        }
        MemLoad => {
            let m = tier_mask(rng, tmp, out);
            let t = tmp.r();
            out.extend([
                one(And, t, y, m, 0),
                one(Ld, t, t, 0, 0),
                one(Xor, x, x, t, 0),
            ]);
        }
        MemScatter => {
            // Store y, then add in a load. Even if the addresses alias, x += y
            // is still invertible, which x ^= x would not be.
            let m = tier_mask(rng, tmp, out);
            let (t1, t2) = (tmp.r(), tmp.r());
            out.extend([
                one(And, t1, z, m, 0),
                one(St, 0, t1, y, 0),
                one(And, t2, w, m, 0),
                one(Ld, t2, t2, 0, 0),
                one(Add, x, x, t2, 0),
            ]);
        }
        CondSwap => {
            // Swap x and y in lanes where z < w. Conditioning on words that
            // aren't swapped keeps it a bijection; `if x < y swap` would sort,
            // and sorting collapses (1,2) and (2,1) into one state.
            let p = tmp.p();
            out.push(one(CmpLtu, p, z, w, 0));
            out.push(vec![
                Slot::new(Addi, x, y, 0, 0).when(p),
                Slot::new(Addi, y, x, 0, 0).when(p),
            ]);
        }
        WordRotate => {
            // (x, y, z, w) <- (y, z, w, x) in one bundle, no temporaries.
            out.push(vec![
                Slot::new(Addi, x, y, 0, 0),
                Slot::new(Addi, y, z, 0, 0),
                Slot::new(Addi, z, w, 0, 0),
                Slot::new(Addi, w, x, 0, 0),
            ]);
        }
        ShaAnchor => sha_block(tmp.r(), out, true),
        ChTap => {
            // SHA-256 Ch: bits of z where y is set, else bits of w.
            let t = tmp.r();
            out.extend([
                one(Xor, t, z, w, 0),
                one(And, t, t, y, 0),
                one(Xor, t, t, w, 0),
                one(Add, x, x, t, 0),
            ]);
        }
        MajTap => {
            // SHA-256 Maj: bitwise majority of y, z, w.
            let (t1, t2) = (tmp.r(), tmp.r());
            out.extend([
                one(And, t1, y, z, 0),
                one(Or, t2, y, z, 0),
                one(And, t2, t2, w, 0),
                one(Or, t1, t1, t2, 0),
                one(Xor, x, x, t1, 0),
            ]);
        }
        SigmaTap => {
            // SHA-256 style Sigma: three rotations of y xored together.
            let (t1, t2) = (tmp.r(), tmp.r());
            let k2 = 1 + rng.below(31) as i32;
            let k3 = 1 + rng.below(31) as i32;
            out.extend([
                one(Rotr, t1, y, 0, k),
                one(Rotr, t2, y, 0, k2),
                one(Xor, t1, t1, t2, 0),
                one(Rotr, t2, y, 0, k3),
                one(Xor, t1, t1, t2, 0),
                one(Add, x, x, t1, 0),
            ]);
        }
        MulAddTap => {
            let t = tmp.r();
            out.extend([one(Mul, t, y, z, 0), one(Add, x, x, t, 0)]);
        }
        MulHiTap => {
            let t = tmp.r();
            out.extend([one(Mulhu, t, y, z, 0), one(Xor, x, x, t, 0)]);
        }
        SMulHiTap => {
            // Signed high half from the unsigned one: subtract z where y is
            // negative and y where z is negative.
            let (t, m, p) = (tmp.r(), tmp.r(), tmp.p());
            out.extend([
                one(Mulhu, t, y, z, 0),
                one(CmpLt, p, y, 0, 0),
                one(PMov, m, p, 0, 0),
                one(And, m, m, z, 0),
                one(Sub, t, t, m, 0),
                one(CmpLt, p, z, 0, 0),
                one(PMov, m, p, 0, 0),
                one(And, m, m, y, 0),
                one(Sub, t, t, m, 0),
                one(Xor, x, x, t, 0),
            ]);
        }
        CmpMaskTap => {
            // x += y < z ? w : 0
            let (p, t) = (tmp.p(), tmp.r());
            out.extend([
                one(CmpLtu, p, y, z, 0),
                one(PMov, t, p, 0, 0),
                one(And, t, t, w, 0),
                one(Add, x, x, t, 0),
            ]);
        }
        FMulTap => {
            let (fa, fb, t) = (tmp.f(), tmp.f(), tmp.r());
            out.extend([
                one(FCvt, fa, y, 0, 0),
                one(FCvt, fb, z, 0, 0),
                one(FMul, fa, fa, fb, 0),
                one(FBits, t, fa, 0, 0),
                one(Xor, x, x, t, 0),
            ]);
        }
        FAddTap => {
            // Raw bits as floats: every exponent, subnormals and NaNs
            // included. fadd canonicalizes any NaN it produces.
            let (fa, fb, t) = (tmp.f(), tmp.f(), tmp.r());
            out.extend([
                one(FFrom, fa, y, 0, 0),
                one(FFrom, fb, z, 0, 0),
                one(FAdd, fa, fa, fb, 0),
                one(FBits, t, fa, 0, 0),
                one(Sub, x, x, t, 0),
            ]);
        }
        RsqrtTap => {
            // Fast inverse square root of y >> 1 as float bits (so never
            // negative): the integer guess, then one Newton step,
            // g * (1.5 - (g * g) * half), in a fixed order with no FMA.
            let (a, g, c) = (tmp.r(), tmp.r(), tmp.r());
            let (fh, fg, fc, fw) = (tmp.f(), tmp.f(), tmp.f(), tmp.f());
            out.extend([
                one(Shr, a, y, 0, 1),
                one(Shr, g, a, 0, 1),
                one(Li, c, 0, 0, 0x5F37_59DF),
                one(Sub, g, c, g, 0),
                one(FFrom, fh, a, 0, 0),
                one(FFrom, fg, g, 0, 0),
                one(Li, c, 0, 0, 0x3F00_0000),
                one(FFrom, fc, c, 0, 0),
                one(FMul, fh, fh, fc, 0),
                one(Li, c, 0, 0, 0x3FC0_0000),
                one(FFrom, fc, c, 0, 0),
                one(FMul, fw, fg, fg, 0),
                one(FMul, fw, fw, fh, 0),
                one(FSub, fw, fc, fw, 0),
                one(FMul, fw, fg, fw, 0),
                one(FBits, a, fw, 0, 0),
                one(Xor, x, x, a, 0),
            ]);
        }
        FStateMix => {
            // F_i ^= fbits(F_j op y): float arithmetic on the other word, so
            // rounding carries along the F0 -> F1 -> F0 chain, but the
            // update is an xor and can be undone. y is raw bits, as in
            // FAddTap. The state words are untouched.
            let i = rng.below(2) as i32;
            let op = [FAdd, FSub, FMul][rng.below(3) as usize];
            let (t, u, fa, fb) = (tmp.r(), tmp.r(), tmp.f(), tmp.f());
            out.extend([
                one(Ld, t, 0, 0, FSTATE + 4 * (1 - i)),
                one(FFrom, fa, t, 0, 0),
                one(FFrom, fb, y, 0, 0),
                one(op, fa, fa, fb, 0),
                one(FBits, t, fa, 0, 0),
                one(Ld, u, 0, 0, FSTATE + 4 * i),
                one(Xor, u, u, t, 0),
                one(St, 0, 0, u, FSTATE + 4 * i),
            ]);
        }
        FStateTap => {
            // x += fbits(F_i op y): the float state reaches the state words.
            let i = rng.below(2) as i32;
            let op = [FAdd, FMul][rng.below(2) as usize];
            let (t, fa, fb) = (tmp.r(), tmp.f(), tmp.f());
            out.extend([
                one(Ld, t, 0, 0, FSTATE + 4 * i),
                one(FFrom, fa, t, 0, 0),
                one(FFrom, fb, y, 0, 0),
                one(op, fa, fa, fb, 0),
                one(FBits, t, fa, 0, 0),
                one(Add, x, x, t, 0),
            ]);
        }
        HypotTap => {
            let (fa, fb, t) = (tmp.f(), tmp.f(), tmp.r());
            out.extend([
                one(FCvt, fa, y, 0, 0),
                one(FCvt, fb, z, 0, 0),
                one(FMul, fa, fa, fa, 0),
                one(FMul, fb, fb, fb, 0),
                one(FAdd, fa, fa, fb, 0),
                one(FSqrt, fa, fa, 0, 0),
                one(FBits, t, fa, 0, 0),
                one(Add, x, x, t, 0),
            ]);
        }
        MemChase => {
            // Two dependent loads: latency, not bandwidth.
            let m = tier_mask(rng, tmp, out);
            let t = tmp.r();
            out.extend([
                one(And, t, y, m, 0),
                one(Ld, t, t, 0, 0),
                one(And, t, t, m, 0),
                one(Ld, t, t, 0, 0),
                one(Xor, x, x, t, 0),
            ]);
        }
        MemRmw => {
            // mem[z] += y, then x ^= the new value.
            let m = tier_mask(rng, tmp, out);
            let (t1, t2) = (tmp.r(), tmp.r());
            out.extend([
                one(And, t1, z, m, 0),
                one(Ld, t2, t1, 0, 0),
                one(Add, t2, t2, y, 0),
                one(St, 0, t1, t2, 0),
                one(Xor, x, x, t2, 0),
            ]);
        }
        MemXorLoad => {
            let m = tier_mask(rng, tmp, out);
            let t = tmp.r();
            out.extend([
                one(Xor, t, y, z, 0),
                one(And, t, t, m, 0),
                one(Ld, t, t, 0, 0),
                one(Sub, x, x, t, 0),
            ]);
        }
        CondNegate => {
            // x = -x in lanes where y < z, as (x ^ m) - m with m = 0 or -1.
            let (p, t) = (tmp.p(), tmp.r());
            out.extend([
                one(CmpLtu, p, y, z, 0),
                one(PMov, t, p, 0, 0),
                one(Xor, x, x, t, 0),
                one(Sub, x, x, t, 0),
            ]);
        }
        CondWordRotate => {
            // WordRotate in lanes where u < v. u and v aren't rotated, so the
            // condition survives and the step can be undone.
            let p = tmp.p();
            out.push(one(CmpLtu, p, u, v, 0));
            out.push(vec![
                Slot::new(Addi, x, y, 0, 0).when(p),
                Slot::new(Addi, y, z, 0, 0).when(p),
                Slot::new(Addi, z, w, 0, 0).when(p),
                Slot::new(Addi, w, x, 0, 0).when(p),
            ]);
        }
        ShaFeistel => {
            // Hash every state word but x (zero in its place) and xor one
            // digest word into x: SHA-256 cost, still a bijection.
            let (t, i) = (tmp.r(), rng.below(8) as i32);
            for (j, &r) in STATE.iter().enumerate() {
                let r = if r == x { 0 } else { r };
                out.push(one(St, 0, 0, r, 64 + 4 * j as i32));
            }
            out.extend([
                one(Li, t, 0, 0, 64),
                one(Sha256, 0, t, t, 0),
                one(Ld, t, 0, 0, 64 + 4 * i),
                one(Xor, x, x, t, 0),
            ]);
        }
        CondRepeat => unreachable!("emit_any builds loops"),
        VarRot => {
            // x = rotr(x + z, y & 31). WASM SIMD rotates every lane by the
            // same scalar, so the per-lane amount is a barrel: bit b of y,
            // shifted into the sign bit, guards a fixed rotate by 1 << b.
            out.push(one(Add, x, x, z, 0));
            for b in 0..5 {
                let (t, p) = (tmp.r(), tmp.p());
                out.extend([
                    one(Shl, t, y, 0, 31 - b),
                    one(CmpLt, p, t, 0, 0),
                    vec![Slot::new(Rotr, x, x, 0, 1 << b).when(p)],
                ]);
            }
        }
        MemWalk => {
            // A chain of dependent loads: each address comes from the last
            // loaded word, so the hops can't overlap and cost a memory
            // latency each, which varies far less between phones and
            // desktops than ALU throughput does. Adding z between hops means
            // two states that land on the same word don't share the rest of
            // the walk. Every loaded word goes into x. The walk always spans
            // the whole scratchpad: its point is the miss.
            let t = tmp.r();
            out.push(one(Xor, t, y, z, 0));
            for hop in 0..WALK_HOPS {
                if hop > 0 {
                    out.push(one(Add, t, t, z, 0));
                }
                out.extend([
                    one(And, t, t, MASK, 0),
                    one(Ld, t, t, 0, 0),
                    one(Add, x, x, t, 0),
                ]);
            }
        }
        MemBlock => {
            // RandomX's loop prologue and epilogue, cut down to stay
            // invertible. Key k = x is never written: every other pool word
            // gets one word of the 32-byte block at k, then the block goes
            // back at a second k-derived address as m ^ rotr(k, r). Storing
            // the updated words would leave copies of the state for a later
            // tap to cancel against; storing only functions of k and memory
            // leaves just k itself at risk, like MemScatter.
            let (b, a, c, t) = (tmp.r(), tmp.r(), tmp.r(), tmp.r());
            out.extend([
                one(Li, b, 0, 0, !31),
                one(And, b, b, MASK, 0),
                one(And, a, x, b, 0),
                one(Rotr, c, x, 0, k),
                one(And, b, c, b, 0),
            ]);
            let words = &regs[1..];
            for (i, &r) in words.iter().enumerate() {
                out.extend([one(Ld, t, a, 0, 4 * i as i32), one(Xor, r, r, t, 0)]);
            }
            for i in 0..words.len() as i32 {
                out.extend([
                    one(Ld, t, a, 0, 4 * i),
                    one(Xor, t, t, c, 0),
                    one(St, 0, b, t, 4 * i),
                ]);
            }
        }
        FoldTap => {
            // Fold the scratchpad mid-program, so stores before this point
            // matter twice and the fold can't be deferred to the end.
            let (t, i) = (tmp.r(), rng.below(8) as i32);
            out.extend([
                one(Li, t, 0, 0, 96),
                one(Fold, 0, MASK, t, 0),
                one(Ld, t, 0, 0, 96 + 4 * i),
                one(Add, x, x, t, 0),
            ]);
        }
    }
}

/// A compiled challenge family.
pub struct Challenge {
    pub seed: u64,
    pub params: Params,
    /// The program built from `seed`. With `params.block` = 0 every nonce
    /// runs it; otherwise it's a representative sample for `attempt_cost`,
    /// and nonces run `program_for` instead.
    pub gadgets: Vec<Gadget>,
    pub program: Program,
    unscheduled: bool,
    /// The last block program built, keyed by its seed. Callers walk nonces
    /// in order, so one entry is enough.
    cache: RefCell<Option<(u64, Program)>>,
    /// Reused between attempts: a fresh `Vm` would zero all of `MEM_SIZE`
    /// in every lane, `reset` only what the last run touched.
    vm: RefCell<Option<Vm>>,
}

/// Program seed for nonce block `block` of sub-challenge `sub`. Distinct
/// blocks of one sub-challenge always get distinct seeds.
pub fn block_seed(seed: u64, sub: &[u8; 32], block: u32) -> u64 {
    let s = u64::from_le_bytes(sub[..8].try_into().unwrap());
    SplitMix(seed ^ s ^ (block as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).next()
}

impl Challenge {
    pub fn new(seed: u64, params: Params) -> Self {
        Self::build(seed, params, false)
    }

    /// Same program, one step per bundle. Reference semantics for tests.
    pub fn new_unscheduled(seed: u64, params: Params) -> Self {
        Self::build(seed, params, true)
    }

    /// Pick the threshold so that expected total work is `budget`
    /// bundle-equivalents (see `attempt_cost`). Every other axis is left as given.
    pub fn with_budget(seed: u64, mut params: Params, budget: f64) -> Self {
        let cost = Self::new(seed, params).attempt_cost();
        let attempts = budget / (cost * params.solutions as f64);
        params.threshold = (4_294_967_296.0 / attempts.max(1.0)).clamp(1.0, u32::MAX as f64) as u32;
        Self::new(seed, params)
    }

    fn build(seed: u64, params: Params, unscheduled: bool) -> Self {
        let s = params.scratchpad;
        assert!(s.is_power_of_two() && (256..=MEM_SIZE as u32).contains(&s));
        assert!(params.solutions >= 1 && params.threshold >= 1);
        assert!(params.block == 0 || (2..=31).contains(&params.block));
        let (gadgets, program) = compile(seed, &params, unscheduled);
        Challenge {
            seed,
            params,
            gadgets,
            program,
            unscheduled,
            cache: RefCell::new(None),
            vm: RefCell::new(None),
        }
    }

    /// Bundles in the program. Without `CondRepeat` this is also the exact
    /// fuel; with it, see `fuel`.
    pub fn bundles(&self) -> usize {
        self.program.bundles().len()
    }

    /// Fuel that always suffices for the `seed` program.
    pub fn fuel(&self) -> u64 {
        fuel(&self.program)
    }

    /// Expected work per attempt in bundle-equivalents. `fill`, `fold` and
    /// `sha256` cost 1 fuel each but do far more work, so they're charged by
    /// what they compute: mix rounds over the scratchpad and SHA-256
    /// compressions. Loop bundles count `expected_repeats` times.
    pub fn attempt_cost(&self) -> f64 {
        let s = self.params.scratchpad as f64;
        let runs = runs(&self.program, expected_repeats());
        let cost = self.program.bundles().iter().map(|b| {
            let mem: f64 = b
                .iter()
                .map(|slot| match slot.op {
                    Sha256 => SHA_COST,
                    Fill => (s - ARENA_START as f64) / 32.0 * ROUND_COST,
                    Fold => (s / 32.0 + 4.0) * ROUND_COST,
                    _ => 0.0,
                })
                .sum();
            1.0 + mem
        });
        cost.zip(runs).map(|(c, n)| c * n).sum()
    }

    /// Expected bundle-equivalents to solve every sub-challenge: the single
    /// "work" number a policy can reason about.
    pub fn expected_work(&self) -> f64 {
        self.attempt_cost()
            * (4_294_967_296.0 / self.params.threshold as f64)
            * self.params.solutions as f64
    }

    /// The program nonce `nonce` of sub-challenge `sub` runs.
    pub fn program_for(&self, sub: &[u8; 32], nonce: u32) -> Program {
        match self.params.block {
            0 => self.program.clone(),
            b => {
                compile(
                    block_seed(self.seed, sub, nonce >> b),
                    &self.params,
                    self.unscheduled,
                )
                .1
            }
        }
    }

    /// Run one lane-aligned batch; returns (solved, final digest) per lane.
    pub fn attempt(&self, sub: &[u8; 32], base: u32) -> Option<[(bool, [u8; 32]); LANES]> {
        assert_eq!(base % LANES as u32, 0);
        if self.params.block == 0 {
            return self.run(&self.program, sub, base);
        }
        let key = block_seed(self.seed, sub, base >> self.params.block);
        let mut cache = self.cache.borrow_mut();
        if cache.as_ref().is_none_or(|c| c.0 != key) {
            *cache = Some((key, compile(key, &self.params, self.unscheduled).1));
        }
        self.run(&cache.as_ref().unwrap().1, sub, base)
    }

    fn run(
        &self,
        program: &Program,
        sub: &[u8; 32],
        base: u32,
    ) -> Option<[(bool, [u8; 32]); LANES]> {
        // The memory image is the sub-challenge, then zeros.
        let fuel = fuel(program);
        let mut slot = self.vm.borrow_mut();
        let vm = match slot.as_mut() {
            Some(vm) => {
                vm.reset(sub, base, fuel);
                vm
            }
            None => slot.insert(Vm::new(sub, base, fuel)),
        };
        vm.run(program).ok()?;
        let solved = lanes(vm.p[15]);
        Some(core::array::from_fn(|l| {
            let o = l * MEM_SIZE + 64;
            (solved[l] != 0, vm.mem[o..o + 32].try_into().unwrap())
        }))
    }

    pub(crate) fn first_sub(&self, challenge: &[u8; 32]) -> [u8; 32] {
        derive(challenge, 0)
    }

    pub(crate) fn next_sub(&self, challenge: &[u8; 32], i: u32, digest: &[u8; 32]) -> [u8; 32] {
        if self.params.chained {
            *digest
        } else {
            derive(challenge, i + 1)
        }
    }

    /// Client: find `solutions` nonces in epoch zero.
    pub fn solve(&self, challenge: &[u8; 32], max_batches: u32) -> Option<Vec<u32>> {
        let mut sub = self.first_sub(challenge);
        let mut nonces = Vec::new();
        for i in 0..self.params.solutions {
            let (nonce, digest) = (0..max_batches).find_map(|b| {
                let base = b * LANES as u32;
                let r = self.attempt(&sub, base)?;
                r.iter()
                    .position(|x| x.0)
                    .map(|l| (base + l as u32, r[l].1))
            })?;
            nonces.push(nonce);
            sub = self.next_sub(challenge, i, &digest);
        }
        Some(nonces)
    }

    /// Server: verify legacy epoch-zero nonces.
    pub fn verify(&self, challenge: &[u8; 32], nonces: &[u32]) -> bool {
        if nonces.len() != self.params.solutions as usize {
            return false;
        }
        let proofs: Vec<_> = nonces
            .iter()
            .map(|&nonce| Proof { epoch: 0, nonce })
            .collect();
        self.verify_proofs(challenge, &proofs)
    }

    /// Server: rerun one batch per proof, independently of its epoch number.
    pub fn verify_proofs(&self, challenge: &[u8; 32], proofs: &[Proof]) -> bool {
        if proofs.len() != self.params.solutions as usize {
            return false;
        }
        let mut base_sub = self.first_sub(challenge);
        for (i, proof) in proofs.iter().enumerate() {
            let sub = epoch_sub(&base_sub, proof.epoch);
            let n = proof.nonce;
            let lane = n as usize % LANES;
            let Some(r) = self.attempt(&sub, n - lane as u32) else {
                return false;
            };
            if !r[lane].0 {
                return false;
            }
            base_sub = self.next_sub(challenge, i as u32, &r[lane].1);
        }
        true
    }
}

/// Build the program for one seed: gadgets plus prologue and epilogue.
fn compile(seed: u64, params: &Params, unscheduled: bool) -> (Vec<Gadget>, Program) {
    let s = params.scratchpad;
    let mut rng = SplitMix(seed);
    let mut tmp = Temps::new();
    let mut code = Code::new(unscheduled);
    let steps = &mut code.steps;
    steps.extend([
        one(St, 0, 0, 15, 32),
        one(Li, MASK, 0, 0, (s - 1) as i32),
        one(Li, 9, 0, 0, 64),
        one(Sha256, 0, 0, 9, 0),
    ]);
    for (i, &r) in STATE.iter().enumerate() {
        steps.push(one(Ld, r, 0, 0, 64 + 4 * i as i32));
    }
    // After the loads in program order, so it can share their bundle
    // (the scheduler treats memory as one resource).
    if params.fill {
        steps.push(one(Fill, 0, MASK, 9, 0));
    }

    let gadgets: Vec<Gadget> = (0..params.gadgets)
        .map(|_| params.mix.pick(&mut rng))
        .collect();
    for &g in &gadgets {
        emit_any(g, &STATE, &params.mix, &mut rng, &mut tmp, &mut code);
    }
    let steps = &mut code.steps;

    // Epilogue: block = state (64..96) || fold(scratchpad) (96..128), then hash.
    for (i, &r) in STATE.iter().enumerate() {
        steps.push(one(St, 0, 0, r, 64 + 4 * i as i32));
    }
    if params.fold {
        steps.push(one(Li, 10, 0, 0, 96));
        steps.push(one(Fold, 0, MASK, 10, 0));
    }
    steps.push(one(Li, 9, 0, 0, 64));
    steps.push(one(Sha256, 0, 9, 9, 0));
    steps.extend([
        one(Ld, 9, 0, 0, 64),
        one(Bswap, 9, 9, 0, 0),
        one(Li, 10, 0, 0, params.threshold as i32),
        one(CmpLtu, 15, 9, 10, 0),
    ]);

    (gadgets, code.finish())
}

/// Mean of the batch's `CondRepeat` iterations: the largest of LANES
/// uniform counts in 1..=REPEAT_MAX.
pub fn expected_repeats() -> f64 {
    let m = REPEAT_MAX as f64;
    (0..REPEAT_MAX)
        .map(|k| 1.0 - (k as f64 / m).powi(LANES as i32))
        .sum()
}

/// Times each bundle runs, with `n` iterations per loop. Loops are the
/// backward `bp`s `CondRepeat` emits, and never nest.
fn runs(program: &Program, n: f64) -> Vec<f64> {
    let b = program.bundles();
    let mut runs = vec![1.0; b.len()];
    for (end, bundle) in b.iter().enumerate() {
        for s in bundle
            .iter()
            .filter(|s| s.op == Bp && s.imm as usize <= end)
        {
            runs[s.imm as usize..=end].iter_mut().for_each(|r| *r = n);
        }
    }
    runs
}

/// Fuel that always suffices: every loop at REPEAT_MAX iterations.
pub fn fuel(program: &Program) -> u64 {
    runs(program, REPEAT_MAX as f64).iter().sum::<f64>() as u64
}

/// Batches in the nonce space: `batch * LANES` must fit in a u32.
pub const BATCHES: u32 = 1 << 30;

/// One solution in a domain-separated nonce epoch.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    pub epoch: u32,
    pub nonce: u32,
}

/// Derive the input for a nonce epoch. Epoch zero preserves legacy proofs.
/// Other epochs hash base_sub || epochLE || "soteria/nonce-epoch/v1" || zero padding.
/// This input also keys nonce-block program generation.
pub fn epoch_sub(base_sub: &[u8; 32], epoch: u32) -> [u8; 32] {
    if epoch == 0 {
        return *base_sub;
    }
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(base_sub);
    b[32..36].copy_from_slice(&epoch.to_le_bytes());
    let domain = b"soteria/nonce-epoch/v1";
    b[36..36 + domain.len()].copy_from_slice(domain);
    sha4::sha256x4([&b; 4])[0]
}

/// Outcome of `Solver::step`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Working,
    Done,
    /// Exhausted every u32 epoch before finding every solution.
    Exhausted,
}

/// What one lane of a `Solver` has seen, for progress displays. A digest's
/// head is `be32(digest[0..4])`, the word compared against the threshold.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lane {
    /// Nonce and head of the lane's latest attempt.
    pub nonce: u32,
    pub head: u32,
    /// Lowest head for the current sub-challenge (the last one, once
    /// solved), and its nonce.
    pub best_nonce: u32,
    pub best_head: u32,
}

impl Lane {
    /// No attempts yet: every head reads as `u32::MAX`.
    pub const EMPTY: Lane = Lane {
        nonce: 0,
        head: u32::MAX,
        best_nonce: 0,
        best_head: u32::MAX,
    };
}

/// `Challenge::solve` in resumable steps, for callers that must yield, such
/// as a browser worker checking a deadline. Matches `solve` in epoch zero,
/// then derives fresh epochs if a sub-challenge exhausts its nonce space.
pub struct Solver {
    challenge: [u8; 32],
    base_sub: [u8; 32],
    epoch: u32,
    epochs: Vec<u32>,
    sub: [u8; 32],
    batch: u32,
    attempted_batches: u64,
    nonces: Vec<u32>,
    lanes: [Lane; LANES],
}

impl Solver {
    pub fn new(c: &Challenge, challenge: &[u8; 32]) -> Self {
        Solver {
            challenge: *challenge,
            base_sub: c.first_sub(challenge),
            epoch: 0,
            epochs: Vec::new(),
            sub: c.first_sub(challenge),
            batch: 0,
            attempted_batches: 0,
            nonces: Vec::new(),
            lanes: [Lane::EMPTY; LANES],
        }
    }

    /// Run up to `batches` batches. `c` must be the challenge given to `new`.
    pub fn step(&mut self, c: &Challenge, batches: u32) -> Progress {
        for _ in 0..batches {
            if self.nonces.len() == c.params.solutions as usize {
                break;
            }
            if !self.advance_epoch() {
                return Progress::Exhausted;
            }
            let base = self.batch * LANES as u32;
            self.batch += 1;
            self.attempted_batches = self.attempted_batches.saturating_add(1);
            let Some(r) = c.attempt(&self.sub, base) else {
                continue;
            };
            for (l, lane) in self.lanes.iter_mut().enumerate() {
                lane.nonce = base + l as u32;
                lane.head = u32::from_be_bytes(r[l].1[..4].try_into().unwrap());
                if lane.head < lane.best_head {
                    (lane.best_nonce, lane.best_head) = (lane.nonce, lane.head);
                }
            }
            if let Some(l) = r.iter().position(|x| x.0) {
                let i = self.nonces.len() as u32;
                self.nonces.push(base + l as u32);
                self.epochs.push(self.epoch);
                self.base_sub = c.next_sub(&self.challenge, i, &r[l].1);
                self.epoch = 0;
                self.sub = self.base_sub;
                self.batch = 0;
                // Keep the last sub-challenge's bests once done, so a final
                // display still shows them.
                if self.nonces.len() < c.params.solutions as usize {
                    for lane in &mut self.lanes {
                        (lane.best_nonce, lane.best_head) = (0, u32::MAX);
                    }
                }
            }
        }
        if self.nonces.len() == c.params.solutions as usize {
            Progress::Done
        } else if !self.advance_epoch() {
            Progress::Exhausted
        } else {
            Progress::Working
        }
    }

    // Move to a fresh domain only after the previous epoch's entire nonce space.
    fn advance_epoch(&mut self) -> bool {
        if self.batch != BATCHES {
            return true;
        }
        let Some(epoch) = self.epoch.checked_add(1) else {
            return false;
        };
        self.epoch = epoch;
        self.sub = epoch_sub(&self.base_sub, epoch);
        self.batch = 0;
        self.lanes = [Lane::EMPTY; LANES];
        true
    }

    /// Current search epoch; resets to zero after each accepted solution.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Epoch of each accepted nonce, in the same order as `nonces`.
    pub fn epochs(&self) -> &[u32] {
        &self.epochs
    }

    /// Cumulative nonces attempted across sub-challenges and epochs, including traps.
    /// Saturates at u64::MAX.
    pub fn attempts(&self) -> u64 {
        self.attempted_batches.saturating_mul(LANES as u64)
    }

    /// Solutions found so far, in order.
    pub fn nonces(&self) -> &[u32] {
        &self.nonces
    }

    /// Per-lane progress. A batch that traps leaves it unchanged.
    pub fn lanes(&self) -> &[Lane; LANES] {
        &self.lanes
    }
}

/// Independent sub-challenge i: sha256(challenge || i || zeros).
fn derive(challenge: &[u8; 32], i: u32) -> [u8; 32] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(challenge);
    b[32..36].copy_from_slice(&i.to_le_bytes());
    sha4::sha256x4([&b; 4])[0]
}

/// Program with just gadget `g` (plus halt), for bijectivity tests.
#[cfg(test)]
pub(crate) fn solo(g: Gadget, seed: u64) -> Program {
    let mut rng = SplitMix(seed);
    let mut tmp = Temps::new();
    let mut code = Code::new(false);
    code.steps.push(one(Li, MASK, 0, 0, 0xFFFF));
    emit_any(g, &STATE, &Mix::default(), &mut rng, &mut tmp, &mut code);
    code.finish()
}

#[cfg(test)]
mod solver_boundary_tests {
    use super::*;

    #[test]
    fn final_batch_rolls_over_without_wrapping_nonce() {
        let c = Challenge::new(
            9,
            Params {
                threshold: 1,
                gadgets: 0,
                scratchpad: 256,
                ..Default::default()
            },
        );
        let mut s = Solver::new(&c, &[1; 32]);
        s.batch = BATCHES - 1;
        s.attempted_batches = BATCHES as u64 - 1;
        assert_eq!(s.step(&c, 1), Progress::Working);
        assert_eq!(s.attempts(), 1u64 << 32);
        assert_eq!(s.epoch(), 1);
        assert_eq!(s.sub, epoch_sub(&s.base_sub, 1));
        assert_eq!(s.step(&c, 1), Progress::Working);
        assert_eq!(s.lanes()[0].nonce, 0);
        assert_eq!(s.attempts(), (1u64 << 32) + 4);
    }

    #[test]
    fn last_epoch_exhausts_and_counts_saturate() {
        let c = Challenge::new(
            9,
            Params {
                threshold: 1,
                gadgets: 0,
                scratchpad: 256,
                ..Default::default()
            },
        );
        let mut s = Solver::new(&c, &[1; 32]);
        s.epoch = u32::MAX;
        s.sub = epoch_sub(&s.base_sub, s.epoch);
        s.batch = BATCHES - 1;
        s.attempted_batches = u64::MAX;
        assert_eq!(s.step(&c, 1), Progress::Exhausted);
        assert_eq!(s.epoch(), u32::MAX);
        assert_eq!(s.lanes()[3].nonce, u32::MAX);
        assert_eq!(s.attempts(), u64::MAX);
        assert_eq!(s.step(&c, 0), Progress::Exhausted);
        assert_eq!(s.step(&c, u32::MAX), Progress::Exhausted);
    }

    #[test]
    fn solution_in_last_batch_wins_over_epoch_exhaustion() {
        let c = Challenge::new(
            9,
            Params {
                threshold: u32::MAX,
                gadgets: 0,
                scratchpad: 256,
                ..Default::default()
            },
        );
        let mut s = Solver::new(&c, &[1; 32]);
        s.epoch = u32::MAX;
        s.sub = epoch_sub(&s.base_sub, s.epoch);
        s.batch = BATCHES - 1;
        assert_eq!(s.step(&c, 1), Progress::Done);
        assert_eq!(s.epochs(), &[u32::MAX]);
        assert_eq!(s.nonces(), &[u32::MAX - 3]);
        assert!(c.verify_proofs(
            &[1; 32],
            &[Proof {
                epoch: u32::MAX,
                nonce: u32::MAX - 3
            }]
        ));
        assert!(c.verify_proofs(
            &[1; 32],
            &[Proof {
                epoch: u32::MAX,
                nonce: u32::MAX
            }]
        ));
        assert_eq!(s.step(&c, 10), Progress::Done);
    }

    #[test]
    fn epoch_derivation_has_stable_domain_and_layout() {
        assert_eq!(
            epoch_sub(&[7; 32], 1),
            [
                252, 62, 19, 47, 120, 213, 238, 187, 238, 130, 161, 37, 29, 148, 248, 193, 38, 251,
                114, 28, 238, 36, 67, 9, 124, 237, 153, 81, 75, 216, 133, 40
            ]
        );
    }

    #[test]
    fn epochs_change_programs_and_proofs_bind_chaining() {
        for chained in [false, true] {
            let c = Challenge::new(
                9,
                Params {
                    threshold: 1 << 27,
                    solutions: 2,
                    block: 4,
                    gadgets: 8,
                    scratchpad: 256,
                    chained,
                    ..Default::default()
                },
            );
            let challenge = [1; 32];
            let base = c.first_sub(&challenge);
            assert_eq!(epoch_sub(&base, 0), base);
            assert_ne!(epoch_sub(&base, 1), epoch_sub(&base, 2));
            assert_ne!(
                c.program_for(&base, 0).bundles(),
                c.program_for(&epoch_sub(&base, 1), 0).bundles()
            );
            let mut s = Solver::new(&c, &challenge);
            s.epoch = 1;
            s.sub = epoch_sub(&s.base_sub, s.epoch);
            while s.nonces().is_empty() {
                assert_eq!(s.step(&c, 1), Progress::Working);
            }
            assert_eq!(s.epoch(), 0, "each accepted solution restarts epoch zero");
            while s.step(&c, 32) == Progress::Working {}
            assert_eq!(s.epochs(), &[1, 0]);
            let mut proofs: Vec<_> = s
                .epochs()
                .iter()
                .zip(s.nonces())
                .map(|(&epoch, &nonce)| Proof { epoch, nonce })
                .collect();
            assert!(c.verify_proofs(&challenge, &proofs));
            proofs[0].epoch = 2;
            assert!(!c.verify_proofs(&challenge, &proofs));
            proofs[0].epoch = 1;
            proofs[1].nonce ^= 1;
            assert!(!c.verify_proofs(&challenge, &proofs));
        }
    }
}

#[cfg(test)]
#[path = "gadget_sequences.rs"]
mod sequence_tests;
