use super::*;
use sha2::{Digest, Sha256};

const CHALLENGE: &[u8; 32] = b"xeiaso.net anubis challenge 1234";

#[test]
fn sha256x4_matches_reference() {
    let msgs: [[u8; 64]; 4] =
        core::array::from_fn(|l| core::array::from_fn(|i| (i * 7 + l * 31) as u8));
    let got = sha4::sha256x4([&msgs[0], &msgs[1], &msgs[2], &msgs[3]]);
    for l in 0..4 {
        assert_eq!(got[l][..], Sha256::digest(msgs[l])[..], "lane {l}");
    }
}

#[test]
fn clz_matches_scalar() {
    let cases = [
        0u32,
        1,
        2,
        3,
        0x7FFF_FFFF,
        0x8000_0000,
        0xFFFF_FFFF,
        0x00FF_FFFF,
        0x0100_0000,
        12345,
    ];
    for c in cases.chunks(4) {
        let mut v = [0u32; 4];
        v[..c.len()].copy_from_slice(c);
        let got = lanes(clz32x4(from_lanes(v)));
        for l in 0..4 {
            assert_eq!(got[l], v[l].leading_zeros(), "clz({:#x})", v[l]);
        }
    }
}

#[test]
fn bswap_and_popcnt_match_scalar() {
    let v = [0u32, 0x0102_0304, 0xFFFF_FFFF, 0x8000_0001];
    let prog = Program::new(vec![
        bundle(&[
            Slot::new(Op::Bswap, 1, 2, 0, 0),
            Slot::new(Op::Popcnt, 3, 2, 0, 0),
        ]),
        bundle(&[Slot::new(Op::Halt, 0, 0, 0, 0)]),
    ])
    .unwrap();
    let mut vm = Vm::new(&[], 0, 10);
    vm.r[2] = from_lanes(v);
    vm.run(&prog).unwrap();
    assert_eq!(lanes(vm.r[1]), v.map(u32::swap_bytes));
    assert_eq!(lanes(vm.r[3]), v.map(u32::count_ones));
}

/// A random program over every opcode: random registers, guards and
/// immediates, at most one control op per bundle, branch targets in range.
fn random_program(rng: &mut puzzle::SplitMix, len: usize) -> Program {
    let bundles = (0..len)
        .map(|_| {
            let mut control = false;
            core::array::from_fn(|_| {
                let op = loop {
                    let op = Op::ALL[rng.below(Op::ALL.len() as u64) as usize];
                    let is_control = matches!(op, Op::Halt | Op::Subleq | Op::Bp);
                    // Control ops are rare, or most runs would diverge at once.
                    if is_control && (control || rng.below(8) != 0) {
                        continue;
                    }
                    control |= is_control;
                    break op;
                };
                let imm = match op {
                    Op::Subleq | Op::Bp => rng.below(len as u64) as i32,
                    _ => match rng.below(3) {
                        0 => rng.below(32) as i32,
                        1 => rng.below(1 << 12) as i32,
                        _ => rng.next() as i32,
                    },
                };
                let r = |rng: &mut puzzle::SplitMix| rng.below(16) as u8;
                let mut s = Slot::new(op, r(rng), r(rng), r(rng), imm);
                s.guard = match rng.below(4) {
                    0 => rng.below(32) as u8,
                    _ => 0,
                };
                s
            })
        })
        .collect();
    Program::new(bundles).unwrap()
}

/// Step `Vm::step` and the frozen reference interpreter side by side and
/// require identical registers after every bundle. Memory is compared at the
/// end, below the dirty mark or, with `full`, entirely (a write above the
/// mark that didn't raise it would only show there); loads carry any earlier
/// difference into the registers.
fn step_both(prog: &Program, a: &mut Vm, b: &mut Vm, full: bool, what: &str) {
    let regs = |vm: &Vm| {
        (
            vm.r.map(lanes),
            vm.f.map(lanes),
            vm.p.map(lanes),
            vm.pc,
            vm.fuel,
            vm.halted,
            vm.dirty,
        )
    };
    while !a.halted {
        let (ra, rb) = (a.step(prog), reference::step(b, prog));
        assert_eq!(ra, rb, "{what}: result at pc {}", b.pc);
        assert_eq!(regs(a), regs(b), "{what}: registers");
        if ra.is_err() {
            break;
        }
    }
    let end = if full { MEM_SIZE } else { a.dirty.max(b.dirty) };
    for l in 0..LANES {
        let o = l * MEM_SIZE;
        assert!(
            a.mem[o..o + end] == b.mem[o..o + end],
            "{what}: final lane {l} memory"
        );
    }
}

#[test]
fn interpreter_matches_reference() {
    let mut rng = puzzle::SplitMix(0x1D1F);
    // Reused through `reset`: zeroing two fresh 4 MiB machines per program
    // would dominate the test.
    let (mut a, mut b) = (Vm::new(&[], 0, 0), Vm::new(&[], 0, 0));
    for n in 0..300 {
        let len = 1 + rng.below(24) as usize;
        let prog = random_program(&mut rng, len);
        let image: Vec<u8> = (0..rng.below(4096)).map(|_| rng.next() as u8).collect();
        let base = (rng.next() as u32) & !3;
        for vm in [&mut a, &mut b] {
            vm.reset(&image, base, 64);
            let mut r = puzzle::SplitMix(n);
            for i in 1..16 {
                vm.r[i] = from_lanes(core::array::from_fn(|_| r.next() as u32));
            }
            // Raw bits, NaNs and all: float writes must still agree.
            for i in 0..4 {
                vm.f[i] = from_lanes(core::array::from_fn(|_| r.next() as u32));
            }
            // Predicates are always all-ones or all-zero per lane.
            for i in 1..16 {
                vm.p[i] = from_lanes(core::array::from_fn(
                    |_| {
                        if r.below(2) == 0 {
                            0
                        } else {
                            !0
                        }
                    },
                ));
            }
        }
        step_both(
            &prog,
            &mut a,
            &mut b,
            n % 16 == 0,
            &format!("random program {n}"),
        );
    }
    for seed in 0..8 {
        let c = gadgets::Challenge::new(seed, gadgets::Params::default());
        let sub = [seed as u8; 32];
        let (mut a, mut b) = (Vm::new(&sub, 8, c.fuel()), Vm::new(&sub, 8, c.fuel()));
        step_both(
            &c.program,
            &mut a,
            &mut b,
            true,
            &format!("challenge {seed}"),
        );
        assert!(a.halted, "challenge {seed} runs to halt");
    }
}

#[test]
fn mulhu_and_pmov_match_scalar() {
    let a = [0u32, 0xFFFF_FFFF, 0x8000_0001, 0x1234_5678];
    let b = [0xFFFF_FFFFu32, 0xFFFF_FFFF, 3, 0x9ABC_DEF0];
    let prog = Program::new(vec![
        bundle(&[
            Slot::new(Op::Mulhu, 1, 2, 3, 0),
            Slot::new(Op::CmpLtu, 4, 2, 3, 0),
        ]),
        bundle(&[
            Slot::new(Op::PMov, 5, 4, 0, 0),
            Slot::new(Op::PMov, 6, 0, 0, 0),
        ]),
        bundle(&[Slot::new(Op::Halt, 0, 0, 0, 0)]),
    ])
    .unwrap();
    let mut vm = Vm::new(&[], 0, 10);
    vm.r[2] = from_lanes(a);
    vm.r[3] = from_lanes(b);
    vm.run(&prog).unwrap();
    let hi: [u32; 4] = core::array::from_fn(|l| ((a[l] as u64 * b[l] as u64) >> 32) as u32);
    assert_eq!(lanes(vm.r[1]), hi);
    let lt: [u32; 4] = core::array::from_fn(|l| if a[l] < b[l] { !0 } else { 0 });
    assert_eq!(lanes(vm.r[5]), lt);
    assert_eq!(lanes(vm.r[6]), [!0; 4], "p0 is always true");
}

#[test]
fn bundle_reads_before_writes() {
    // swap r1 and r2 in one bundle
    let prog = Program::new(vec![
        bundle(&[
            Slot::new(Op::Li, 1, 0, 0, 10),
            Slot::new(Op::Li, 2, 0, 0, 20),
        ]),
        bundle(&[
            Slot::new(Op::Add, 1, 2, 0, 0),
            Slot::new(Op::Add, 2, 1, 0, 0),
        ]),
        bundle(&[Slot::new(Op::Halt, 0, 0, 0, 0)]),
    ])
    .unwrap();
    let mut vm = Vm::new(&[], 0, 10);
    vm.run(&prog).unwrap();
    assert_eq!(lanes(vm.r[1]), [20; 4]);
    assert_eq!(lanes(vm.r[2]), [10; 4]);
}

#[test]
fn predication_is_per_lane() {
    // p1 = nonce < 2; r1 = 7 only where p1, r1 = 9 where !p1
    let prog = Program::new(vec![
        bundle(&[Slot::new(Op::Li, 2, 0, 0, 2)]),
        bundle(&[Slot::new(Op::CmpLt, 1, 15, 2, 0)]),
        bundle(&[
            Slot::new(Op::Li, 1, 0, 0, 7).when(1),
            Slot::new(Op::Li, 1, 0, 0, 9).unless(1),
        ]),
        bundle(&[Slot::new(Op::Halt, 0, 0, 0, 0)]),
    ])
    .unwrap();
    let mut vm = Vm::new(&[], 0, 10);
    vm.run(&prog).unwrap();
    assert_eq!(lanes(vm.r[1]), [7, 7, 9, 9]);
}

#[test]
fn divergent_subleq_traps() {
    // r15 - r0 = nonce lanes 0,1,2,3: only lane 0 is <= 0
    let prog = Program::new(vec![
        bundle(&[Slot::new(Op::Subleq, 0, 0, 15, 0)]),
        bundle(&[Slot::new(Op::Halt, 0, 0, 0, 0)]),
    ])
    .unwrap();
    let mut vm = Vm::new(&[], 0, 10);
    assert_eq!(vm.run(&prog), Err(Error::DivergentControl { pc: 0 }));
}

#[test]
fn two_control_ops_rejected() {
    let b = bundle(&[
        Slot::new(Op::Halt, 0, 0, 0, 0),
        Slot::new(Op::Subleq, 0, 0, 0, 0),
    ]);
    assert_eq!(
        Program::new(vec![b]),
        Err(Error::MultipleControlOps { bundle: 0 })
    );
}

#[test]
fn nan_is_canonical() {
    // f0 = 0/0 from a fresh machine
    let prog = Program::new(vec![
        bundle(&[Slot::new(Op::FDiv, 0, 0, 0, 0)]),
        bundle(&[Slot::new(Op::Halt, 0, 0, 0, 0)]),
    ])
    .unwrap();
    let mut vm = Vm::new(&[], 0, 10);
    vm.run(&prog).unwrap();
    assert_eq!(lanes(vm.f[0]), [0x7FC0_0000; 4]);
}

#[test]
fn memory_addresses_are_twenty_bits() {
    let s = Slot::new;
    let prog = Program::new(vec![
        bundle(&[
            s(Op::Li, 1, 0, 0, 0x12345),
            s(Op::Li, 2, 0, 0, 7),
            s(Op::Li, 5, 0, 0, -1),
            s(Op::Li, 6, 0, 0, 96),
        ]),
        // The top word of memory, and 64 KiB, which used to alias 0.
        bundle(&[s(Op::St, 0, 0, 1, 0xFFFFC), s(Op::St, 0, 0, 2, 0x10000)]),
        // 0x1FFFFC wraps to 0xFFFFC.
        bundle(&[
            s(Op::Ld, 3, 0, 0, 0x1FFFFC),
            s(Op::Ld, 4, 0, 0, 0),
            s(Op::Ld, 7, 0, 0, 0x10000),
        ]),
        // Fold all of memory.
        bundle(&[s(Op::Fold, 0, 5, 6, 0)]),
        bundle(&[s(Op::Halt, 0, 0, 0, 0)]),
    ])
    .unwrap();
    let mut vm = Vm::new(&[], 0, 10);
    vm.run(&prog).unwrap();
    assert_eq!(lanes(vm.r[3]), [0x12345; 4]);
    assert_eq!(lanes(vm.r[4]), [0; 4]);
    assert_eq!(lanes(vm.r[7]), [7; 4]);
    assert_eq!(vm.dirty, MEM_SIZE);
    let mut before = vm.mem[..MEM_SIZE].to_vec();
    before[96..128].fill(0);
    assert_eq!(vm.mem[96..128], fold_lane(&before));
}

#[test]
fn generated_puzzle_roundtrips_and_is_deterministic() {
    let a = puzzle::generate(42, 4, 6, 8);
    let b = puzzle::generate(42, 4, 6, 8);
    let c = puzzle::generate(43, 4, 6, 8);
    assert_eq!(a.program, b.program);
    assert_ne!(a.program, c.program);
    assert_eq!(Program::decode(&a.program.encode()).unwrap(), a.program);
}

#[test]
fn fuel_is_exact() {
    let pz = puzzle::generate(7, 5, 8, 1);
    let mut vm = Vm::new(CHALLENGE, 0, pz.fuel);
    vm.run(&pz.program).unwrap();
    assert_eq!(vm.fuel, 0);
    let mut vm = Vm::new(CHALLENGE, 0, pz.fuel - 1);
    assert_eq!(vm.run(&pz.program), Err(Error::OutOfFuel));
}

#[test]
fn solve_then_verify() {
    for seed in 0..8 {
        let pz = puzzle::generate(seed, 4, 6, 8);
        let nonce = solve(&pz.program, CHALLENGE, pz.fuel, 1 << 14).expect("found a nonce");
        assert!(
            verify(&pz.program, CHALLENGE, nonce, pz.fuel),
            "seed {seed} nonce {nonce}"
        );
        // Every nonce before the first solution must be rejected.
        for bad in nonce.saturating_sub(8)..nonce {
            assert!(
                !verify(&pz.program, CHALLENGE, bad, pz.fuel),
                "seed {seed} accepted {bad}"
            );
        }
        println!("seed {seed}: nonce {nonce}");
    }
}

#[test]
fn lanes_solve_at_equal_rates() {
    // difficulty 4 => p = 1/16, so ~125 hits per lane over 2000 batches
    let pz = puzzle::generate(99, 3, 6, 4);
    let mut hits = [0u32; 4];
    for batch in 0..2000u32 {
        let r = attempt(&pz.program, CHALLENGE, batch * 4, pz.fuel).unwrap();
        for l in 0..4 {
            hits[l] += r[l] as u32;
        }
    }
    assert!(hits.iter().all(|&h| (80..=170).contains(&h)), "{hits:?}");
}

#[test]
fn hashcash_finds_smallest_nonce() {
    for difficulty in [1, 4, 8, 12] {
        let expected = (0u32..)
            .find(|&n| hashcash::verify(CHALLENGE, n, difficulty))
            .unwrap();
        // Small chunks so the search crosses several VM runs.
        let got = hashcash::search(CHALLENGE, difficulty, 16, 1 << 16).unwrap();
        assert_eq!(got, expected, "difficulty {difficulty}");
    }
}

#[test]
fn hashcash_listing() {
    let prog = hashcash::program(16, 1000);
    assert_eq!(Program::decode(&prog.encode()).unwrap(), prog);
    println!("{}", disasm::listing(&prog));
}

mod gadget_tests {
    use super::*;
    use crate::gadgets::{self, Challenge, Mix, Params};
    use std::collections::HashSet;

    fn state(vm: &Vm) -> Vec<[u32; 8]> {
        (0..LANES)
            .map(|l| core::array::from_fn(|i| lanes(vm.r[1 + i])[l]))
            .collect()
    }

    /// Sanity net for bijectivity (which gadgets get by construction, mostly
    /// Feistel form). Each batch feeds a base state, the base with two words
    /// swapped (catches sort-like collapse), the base with one word nudged,
    /// and a random state, over random memory.
    #[test]
    fn every_gadget_is_injective() {
        let mut rng = puzzle::SplitMix(0xABCD);
        // `solo` masks addresses to 64 KiB.
        let image: Vec<u8> = (0..1 << 16).map(|_| rng.next() as u8).collect();
        let mut vm = Vm::new(&image, 0, 0);
        for &g in &gadgets::ALL {
            for seed in 0..8 {
                let prog = gadgets::solo(g, seed);
                let fuel = gadgets::fuel(&prog);
                let mut seen = std::collections::HashMap::new();
                for run in 0..512usize {
                    let (i, j) = (run % 8, (run / 8) % 8);
                    let base: [u32; 8] = core::array::from_fn(|_| rng.next() as u32);
                    let mut swapped = base;
                    swapped.swap(i, j);
                    let mut nudged = base;
                    nudged[j] = nudged[j].wrapping_add(1 + (run as u32 & 7));
                    let random: [u32; 8] = core::array::from_fn(|_| rng.next() as u32);
                    let inputs = [base, swapped, nudged, random];
                    vm.reset(&image, 0, fuel);
                    for w in 0..8 {
                        vm.r[1 + w] = from_lanes(core::array::from_fn(|l| inputs[l][w]));
                    }
                    vm.run(&prog).unwrap();
                    for (inp, out) in inputs.into_iter().zip(state(&vm)) {
                        if let Some(prev) = seen.insert(out, inp) {
                            assert_eq!(prev, inp, "{g:?} (seed {seed}) collapsed two states");
                        }
                    }
                }
            }
        }
    }

    /// A reused machine behaves like a fresh one, however much memory the
    /// last run dirtied.
    #[test]
    fn reset_matches_new() {
        let p = Params {
            gadgets: 64,
            mix: Mix {
                memory: 8,
                ..Default::default()
            },
            scratchpad: 1 << 18,
            ..Default::default()
        };
        let c = Challenge::new(4, p);
        let fuel = c.fuel();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut reused = Vm::new(&a, 0, fuel);
        reused.run(&c.program).unwrap();
        assert!(reused.dirty >= 1 << 17, "{}", reused.dirty);
        reused.reset(&b, 8, fuel);
        reused.run(&c.program).unwrap();
        let mut fresh = Vm::new(&b, 8, fuel);
        fresh.run(&c.program).unwrap();
        let regs = |vm: &Vm| {
            (
                vm.r.map(lanes),
                vm.f.map(lanes),
                vm.p.map(lanes),
                vm.pc,
                vm.fuel,
            )
        };
        assert_eq!(regs(&reused), regs(&fresh));
        assert!(reused.mem == fresh.mem);
    }

    /// Each `MemWalk` hop's address comes from the previous load, so even
    /// scheduled, the gadget takes at least and, ld and add per hop.
    #[test]
    fn mem_walk_is_a_dependent_chain() {
        for seed in 0..8 {
            let prog = gadgets::solo(gadgets::Gadget::MemWalk, seed);
            let loads = prog.bundles().iter().flatten();
            assert_eq!(loads.filter(|s| s.op == Op::Ld).count(), gadgets::WALK_HOPS);
            assert!(prog.bundles().len() >= 3 * gadgets::WALK_HOPS);
        }
    }

    /// Run gadget `g` alone on random state. It picks x, y and z from the
    /// seed, so find the one word that changed and check it against
    /// `f(x, y, z)` for some other two words.
    fn tap_matches(g: gadgets::Gadget, f: impl Fn(u32, u32, u32) -> u32) {
        for seed in 0..16 {
            let prog = gadgets::solo(g, seed);
            let mut rng = crate::puzzle::SplitMix(seed ^ 0x5EED);
            let mut vm = Vm::new(&[], 0, 100);
            let before: [[u32; 4]; 16] = core::array::from_fn(|i| {
                let v = core::array::from_fn(|_| if i == 0 { 0 } else { rng.next() as u32 });
                vm.r[i] = from_lanes(v);
                v
            });
            vm.run(&prog).unwrap();
            let after = vm.r.map(lanes);
            let changed: Vec<usize> = (1..=8).filter(|&i| after[i] != before[i]).collect();
            assert_eq!(
                changed.len(),
                1,
                "{g:?} seed {seed}: one state word changes"
            );
            let x = changed[0];
            let matches = (1..=8).filter(|&y| y != x).any(|y| {
                (1..=8).filter(|&z| z != x && z != y).any(|z| {
                    (0..4).all(|l| after[x][l] == f(before[x][l], before[y][l], before[z][l]))
                })
            });
            assert!(
                matches,
                "{g:?} seed {seed}: r{x} doesn't match the scalar reference"
            );
        }
    }

    /// `VarRot` rotates each lane by its own amount.
    #[test]
    fn var_rot_matches_scalar() {
        tap_matches(gadgets::Gadget::VarRot, |x, y, z| {
            x.wrapping_add(z).rotate_right(y & 31)
        });
    }

    #[test]
    fn smul_hi_tap_matches_scalar() {
        tap_matches(gadgets::Gadget::SMulHiTap, |x, y, z| {
            x ^ ((y as i32 as i64 * z as i32 as i64) >> 32) as u32
        });
    }

    /// One Newton step of the fast inverse square root on `y >> 1` as float
    /// bits, in the VM's association order.
    #[test]
    fn rsqrt_tap_matches_scalar() {
        tap_matches(gadgets::Gadget::RsqrtTap, |x, y, _| {
            let a = y >> 1;
            let half = f32::from_bits(a) * 0.5;
            let g = f32::from_bits(0x5F37_59DF - (a >> 1));
            let r = g * (1.5 - (g * g) * half);
            x ^ if r.is_nan() { 0x7FC0_0000 } else { r.to_bits() }
        });
    }

    /// Memory taps address an L1 window, an L2 window or the whole
    /// scratchpad. `solo` masks to 64 KiB, so L2 and the whole scratchpad
    /// coincide there; L1 must stay below 16 KiB.
    #[test]
    fn memory_taps_use_tiered_windows() {
        let mut rng = puzzle::SplitMix(0x7153);
        let image: Vec<u8> = (0..1 << 16).map(|_| rng.next() as u8).collect();
        let load = |a: u32| u32::from_le_bytes(image[a as usize..][..4].try_into().unwrap());
        let mut tiers = HashSet::new();
        for seed in 0..32 {
            let prog = gadgets::solo(gadgets::Gadget::MemLoad, seed);
            let window = prog
                .bundles()
                .iter()
                .flatten()
                .find(|s| s.op == Op::Li && s.d != 14)
                .map_or(1 << 16, |s| s.imm as u32 + 1);
            tiers.insert(window);
            let mut vm = Vm::new(&image, 0, gadgets::fuel(&prog));
            let before: [[u32; 4]; 9] =
                core::array::from_fn(|_| core::array::from_fn(|_| rng.next() as u32));
            for w in 1..=8 {
                vm.r[w] = from_lanes(before[w]);
            }
            vm.run(&prog).unwrap();
            let after = vm.r.map(lanes);
            let x = (1..=8).find(|&i| after[i] != before[i]).expect("x changes");
            let mask = (window - 1).min(0xFFFF) & !3;
            let ok = (1..=8)
                .filter(|&y| y != x)
                .any(|y| (0..4).all(|l| after[x][l] == before[x][l] ^ load(before[y][l] & mask)));
            assert!(ok, "seed {seed}: MemLoad with a {window}-byte window");
        }
        let want = [
            gadgets::L1_WINDOW as u32,
            gadgets::L2_WINDOW as u32,
            1 << 16,
        ];
        assert_eq!(tiers, HashSet::from(want), "every tier occurs");
    }

    /// `MemBlock` xors the 32-byte block at key k into the other seven
    /// state words, and stores the block at rotr(k, r) as m ^ rotr(k, r).
    #[test]
    fn mem_block_exchanges_the_register_file() {
        let mut rng = puzzle::SplitMix(0xB10C);
        let image: Vec<u8> = (0..1 << 16).map(|_| rng.next() as u8).collect();
        let word = |m: &[u8], a: u32| u32::from_le_bytes(m[a as usize..][..4].try_into().unwrap());
        for seed in 0..16 {
            let prog = gadgets::solo(gadgets::Gadget::MemBlock, seed);
            let mut vm = Vm::new(&image, 0, gadgets::fuel(&prog));
            let before: [[u32; 4]; 9] =
                core::array::from_fn(|_| core::array::from_fn(|_| rng.next() as u32));
            for w in 1..=8 {
                vm.r[w] = from_lanes(before[w]);
            }
            vm.run(&prog).unwrap();
            let after = vm.r.map(lanes);
            let kept: Vec<usize> = (1..=8).filter(|&i| after[i] == before[i]).collect();
            assert_eq!(kept.len(), 1, "seed {seed}: only the key survives");
            let key = kept[0];
            for l in 0..4 {
                let mem = &vm.mem[l * MEM_SIZE..][..1 << 16];
                let (k, a) = (before[key][l], before[key][l] & 0xFFE0);
                let block: Vec<u32> = (0..7).map(|i| word(&image, a + 4 * i)).collect();
                let mut deltas: Vec<u32> = (1..=8)
                    .filter(|&i| i != key)
                    .map(|i| after[i][l] ^ before[i][l])
                    .collect();
                let mut want = block.clone();
                deltas.sort();
                want.sort();
                assert_eq!(deltas, want, "seed {seed} lane {l}: loads");
                // Word i is reloaded just before store i, so even when the
                // blocks coincide, b ends up holding the loaded block ^ c.
                let stored = (1..32).any(|r| {
                    let c = k.rotate_right(r);
                    (0..7).all(|i| word(mem, (c & 0xFFE0) + 4 * i) == block[i as usize] ^ c)
                });
                assert!(stored, "seed {seed} lane {l}: stores");
            }
        }
    }

    /// `FStateMix` xors float arithmetic on one float-state word and a state
    /// word into the other float-state word; `FStateTap` adds float
    /// arithmetic on a float-state word into x.
    #[test]
    fn float_state_matches_scalar() {
        use gadgets::{Gadget, FSTATE};
        let canon = |r: f32| if r.is_nan() { 0x7FC0_0000 } else { r.to_bits() };
        let ops: [fn(f32, f32) -> f32; 3] = [|a, b| a + b, |a, b| a - b, |a, b| a * b];
        let mut rng = puzzle::SplitMix(0xF57A);
        for seed in 0..16 {
            for g in [Gadget::FStateMix, Gadget::FStateTap] {
                let prog = gadgets::solo(g, seed);
                let image: Vec<u8> = (0..64).map(|_| rng.next() as u8).collect();
                let mut vm = Vm::new(&image, 0, gadgets::fuel(&prog));
                let before: [[u32; 4]; 9] =
                    core::array::from_fn(|_| core::array::from_fn(|_| rng.next() as u32));
                for w in 1..=8 {
                    vm.r[w] = from_lanes(before[w]);
                }
                vm.run(&prog).unwrap();
                let after = vm.r.map(lanes);
                let f = |mem: &[u8], i: usize| {
                    let a = FSTATE as usize + 4 * i;
                    u32::from_le_bytes(mem[a..a + 4].try_into().unwrap())
                };
                let changed: Vec<usize> = (1..=8).filter(|&i| after[i] != before[i]).collect();
                let ok = if g == Gadget::FStateMix {
                    assert!(
                        changed.is_empty(),
                        "seed {seed}: FStateMix leaves r1..r8 alone"
                    );
                    (0..2).any(|i| {
                        ops.iter().any(|op| {
                            (1..=8).any(|y| {
                                (0..4).all(|l| {
                                    let mem = &vm.mem[l * MEM_SIZE..];
                                    let other = f32::from_bits(f(&image, 1 - i));
                                    let r = op(other, f32::from_bits(before[y][l]));
                                    f(mem, i) == f(&image, i) ^ canon(r)
                                        && f(mem, 1 - i) == f(&image, 1 - i)
                                })
                            })
                        })
                    })
                } else {
                    assert_eq!(changed.len(), 1, "seed {seed}: FStateTap changes x");
                    let x = changed[0];
                    (0..2).any(|i| {
                        [ops[0], ops[2]].iter().any(|op| {
                            (1..=8).filter(|&y| y != x).any(|y| {
                                (0..4).all(|l| {
                                    let r = op(
                                        f32::from_bits(f(&image, i)),
                                        f32::from_bits(before[y][l]),
                                    );
                                    after[x][l] == before[x][l].wrapping_add(canon(r))
                                })
                            })
                        })
                    })
                };
                assert!(ok, "{g:?} seed {seed}: doesn't match the scalar reference");
            }
        }
    }

    #[test]
    fn megabyte_scratchpad_solves_and_verifies() {
        let p = Params {
            gadgets: 16,
            mix: Mix {
                memory: 8,
                ..Default::default()
            },
            scratchpad: MEM_SIZE as u32,
            threshold: 1 << 29,
            solutions: 2,
            ..Default::default()
        };
        let c = Challenge::new(6, p);
        let challenge = [9u8; 32];
        let nonces = c.solve(&challenge, 1 << 10).expect("solved");
        assert!(c.verify(&challenge, &nonces), "{nonces:?}");
        assert!(Challenge::new(6, p).verify(&challenge, &nonces));
    }

    #[test]
    fn scheduler_matches_sequential() {
        let mut seen = HashSet::new();
        for seed in 0..20 {
            let block = [0, 5][seed as usize % 2];
            let p = Params {
                block,
                gadgets: 48,
                mix: Mix {
                    alu: 1,
                    taps: 1,
                    float: 1,
                    memory: 1,
                    lanes: 1,
                    sha: 1,
                },
                ..Default::default()
            };
            let packed = Challenge::new(seed, p);
            let serial = Challenge::new_unscheduled(seed, p);
            assert_eq!(packed.gadgets, serial.gadgets);
            seen.extend(packed.gadgets.iter().map(|&g| g as usize));
            let sub = [seed as u8; 32];
            for base in [0, 400, 404, 8000] {
                assert_eq!(
                    packed.attempt(&sub, base),
                    serial.attempt(&sub, base),
                    "seed {seed} block {block} base {base}"
                );
            }
        }
        assert_eq!(seen.len(), gadgets::ALL.len(), "some gadget never ran");
    }

    #[test]
    fn packing_stats() {
        let (mut ratios, mut costs, mut bundles) = (vec![], vec![], 0);
        for seed in 0..50 {
            let c = Challenge::new(seed, Params::default());
            let slots: usize = c
                .program
                .bundles()
                .iter()
                .flatten()
                .filter(|s| s.op != Op::Nop)
                .count();
            ratios.push(slots as f64 / c.bundles() as f64);
            costs.push(c.attempt_cost());
            bundles += c.bundles();
            let serial = Challenge::new_unscheduled(seed, Params::default()).bundles();
            if seed == 0 {
                println!(
                    "seed 0: {} steps -> {} bundles, gadgets {:?}",
                    serial,
                    c.bundles(),
                    c.gadgets
                );
            }
        }
        let avg = ratios.iter().sum::<f64>() / ratios.len() as f64;
        println!("average bundles: {:.0}", bundles as f64 / 50.0);
        println!("average slots per bundle: {avg:.2}");
        println!(
            "average attempt cost: {:.0} bundle-equivalents",
            costs.iter().sum::<f64>() / costs.len() as f64
        );
        assert!(avg > 1.5);
    }

    /// Solve time on the interpreter, under wasmtime, at the Anubis method's
    /// difficulties: d means 2^d expected attempts over 4 chained solutions
    /// (`threshold` in challenge/soteria/params.go), with 256-nonce blocks.
    /// Timing includes `Challenge::new`, as the client module's does.
    /// `cargo test --release bench_solve -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_solve() {
        use std::time::Instant;
        const RUNS: u64 = 64;
        println!(
            "{:>10} {:>9} {:>10} {:>10} {:>10} {:>10}",
            "difficulty", "nonces/s", "mean ms", "p90 ms", "max ms", "nonces"
        );
        for d in 4..=12u32 {
            let p = Params {
                threshold: 1 << (34 - d),
                solutions: 4,
                chained: true,
                block: 8,
                ..Default::default()
            };
            let (mut nonces, mut times) = (0u64, vec![]);
            for run in 0..RUNS {
                let challenge = [run as u8; 32];
                let t = Instant::now();
                let c = Challenge::new(run, p);
                let found = c.solve(&challenge, gadgets::BATCHES).unwrap();
                times.push(t.elapsed().as_secs_f64() * 1e3);
                assert!(c.verify(&challenge, &found));
                // solve restarts at nonce 0 per sub-challenge and runs whole batches.
                nonces += found
                    .iter()
                    .map(|&n| (n - n % LANES as u32) as u64 + LANES as u64)
                    .sum::<u64>();
            }
            times.sort_by(f64::total_cmp);
            let total: f64 = times.iter().sum();
            println!(
                "{d:>10} {:>9.0} {:>10.1} {:>10.1} {:>10.1} {:>10.0}",
                nonces as f64 / total * 1e3,
                total / RUNS as f64,
                times[(RUNS * 9 / 10) as usize],
                times[RUNS as usize - 1],
                nonces as f64 / RUNS as f64,
            );
        }
    }

    /// Attempt cost and throughput by scratchpad size, the input to
    /// choosing an arena size:
    /// `cargo test --release bench_scratchpad -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_scratchpad() {
        use std::time::Instant;
        println!(
            "{:>10} {:>10} {:>10} {:>10} {:>10}",
            "scratchpad", "cost", "nonces/s", "us/nonce", "ns/cost"
        );
        for shift in [14, 16, 18, 20] {
            let p = Params {
                scratchpad: 1 << shift,
                block: 8,
                ..Default::default()
            };
            let c = Challenge::new(1, p);
            let batches = (1u32 << 26 >> shift).max(16);
            let t = Instant::now();
            for b in 0..batches {
                std::hint::black_box(c.attempt(&[1; 32], b * LANES as u32));
            }
            let per = t.elapsed().as_secs_f64() / (batches as usize * LANES) as f64;
            println!(
                "{:>7} KiB {:>10.0} {:>10.0} {:>10.1} {:>10.2}",
                1 << (shift - 10),
                c.attempt_cost(),
                1.0 / per,
                per * 1e6,
                per * 1e9 / c.attempt_cost(),
            );
        }
    }

    /// Measures the weights behind `gadgets::ROUND_COST` and `SHA_COST` on
    /// this interpreter. Rerun after interpreter or compiler changes:
    /// `cargo test --release calibrate_memory_cost -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn calibrate_memory_cost() {
        use std::hint::black_box;
        use std::time::Instant;
        let per = |reps: u32, mut f: Box<dyn FnMut()>| {
            f();
            let t = Instant::now();
            for _ in 0..reps {
                f();
            }
            t.elapsed().as_secs_f64() / reps as f64
        };

        let p = Params {
            gadgets: 4000,
            mix: Mix {
                sha: 0,
                ..Default::default()
            },
            scratchpad: 256,
            fill: false,
            fold: false,
            ..Default::default()
        };
        let c = Challenge::new(1, p);
        let n = c.bundles() as f64;
        let bundle = per(
            50,
            Box::new(move || {
                black_box(c.attempt(black_box(&[1; 32]), 0));
            }),
        ) / n;

        // One VM mix round = one 32-byte chunk in each of the 4 lanes.
        let mut buf = vec![0u8; 1 << 16];
        let chunks = (buf.len() / 32) as f64;
        let fill = per(
            200,
            Box::new(move || fill_lane(black_box(&[3; 32]), black_box(&mut buf))),
        ) * LANES as f64
            / chunks;
        let mem = vec![5u8; 1 << 16];
        let fold = per(
            200,
            Box::new(move || {
                black_box(fold_lane(black_box(&mem)));
            }),
        ) * LANES as f64
            / chunks;
        let block = [9u8; 64];
        let sha = per(
            20000,
            Box::new(move || {
                black_box(sha4::sha256x4(black_box([&block; 4])));
            }),
        );

        println!("bundle {:.1} ns", bundle * 1e9);
        println!(
            "fill round {:.2} bundles, fold round {:.2} bundles",
            fill / bundle,
            fold / bundle
        );
        println!("sha256x4 {:.2} bundles", sha / bundle);

        // Building one default program, which `Params::block` pays per block.
        let mut seed = 0;
        let build = per(
            500,
            Box::new(move || {
                seed += 1;
                black_box(Challenge::new(black_box(seed), Params::default()));
            }),
        );
        let attempt = Challenge::new(1, Params::default()).attempt_cost() * bundle;
        println!(
            "default program build {:.1} us, {:.2} attempts",
            build * 1e6,
            build / attempt
        );
    }

    /// Resuming between any two batches finds exactly what `solve` finds.
    #[test]
    fn solver_steps_match_solve() {
        use crate::gadgets::{Progress, Solver};
        for (chained, block) in [(false, 0), (true, 0), (true, 4)] {
            let p = Params {
                threshold: 1 << 27,
                solutions: 3,
                chained,
                block,
                ..Default::default()
            };
            let (c, challenge) = (Challenge::new(8, p), [3u8; 32]);
            let want = c.solve(&challenge, 100_000).unwrap();
            for chunk in [1, 2, 7, 1000] {
                let mut s = Solver::new(&c, &challenge);
                assert_eq!(s.step(&c, 0), Progress::Working);
                while s.step(&c, chunk) == Progress::Working {}
                let attempts: u64 = want.iter().map(|&n| (n as u64 / 4 + 1) * 4).sum();
                assert_eq!(s.attempts(), attempts);
                assert_eq!(
                    s.nonces(),
                    want,
                    "chained={chained} block={block} chunk={chunk}"
                );
            }
        }
    }

    /// `Solver::lanes` reports each batch's digest heads and the lowest head
    /// per lane since the last solution, kept after the final one.
    #[test]
    fn solver_lanes_track_attempts() {
        use crate::gadgets::{Lane, Solver};
        let p = Params {
            threshold: 1 << 27,
            solutions: 2,
            ..Default::default()
        };
        let (c, challenge) = (Challenge::new(8, p), [3u8; 32]);
        let mut s = Solver::new(&c, &challenge);
        assert_eq!(s.lanes(), &[Lane::EMPTY; LANES]);
        let mut sub = c.first_sub(&challenge);
        let mut best = [(0, u32::MAX); LANES];
        let mut base = 0;
        while s.nonces().len() < 2 {
            let found = s.nonces().len();
            s.step(&c, 1);
            let r = c.attempt(&sub, base).unwrap();
            for (l, lane) in s.lanes().iter().enumerate() {
                let head = u32::from_be_bytes(r[l].1[..4].try_into().unwrap());
                assert_eq!((lane.nonce, lane.head), (base + l as u32, head));
                assert_eq!(head < p.threshold, r[l].0, "head is what's compared");
                if head < best[l].1 {
                    best[l] = (lane.nonce, head);
                }
            }
            base += LANES as u32;
            if s.nonces().len() > found {
                let l = r.iter().position(|x| x.0).unwrap();
                sub = c.next_sub(&challenge, found as u32, &r[l].1);
                if s.nonces().len() < 2 {
                    best = [(0, u32::MAX); LANES];
                }
                base = 0;
            }
            let got: Vec<_> = s
                .lanes()
                .iter()
                .map(|l| (l.best_nonce, l.best_head))
                .collect();
            assert_eq!(got, best);
        }
    }

    #[test]
    fn fuel_is_exact_and_budget_hits_target() {
        let c = Challenge::with_budget(
            3,
            Params {
                solutions: 4,
                ..Default::default()
            },
            2e6,
        );
        let rel = c.expected_work() / 2e6;
        assert!((0.99..1.01).contains(&rel), "{rel}");
        // Straight-line programs use their fuel exactly; loops leave some
        // over unless every one runs REPEAT_MAX times.
        for seed in 0..16 {
            let c = Challenge::new(seed, Params::default());
            let mut vm = Vm::new(&[], 0, c.fuel());
            vm.run(&c.program).unwrap();
            if !c.gadgets.contains(&gadgets::Gadget::CondRepeat) {
                assert_eq!(vm.fuel, 0, "seed {seed}");
                assert_eq!(c.fuel(), c.bundles() as u64);
            }
        }
    }

    /// A `CondRepeat` batch loops as often as its hungriest lane, and each
    /// lane asks for 1..=REPEAT_MAX iterations. The word the count comes
    /// from leaves the loop unchanged, or the loop couldn't be undone
    /// (`every_gadget_is_injective` is too coarse to notice).
    #[test]
    fn cond_repeat_runs_the_batch_maximum() {
        let mut rng = puzzle::SplitMix(0xC0DE);
        let mut counts = HashSet::new();
        for seed in 0..32 {
            let prog = gadgets::solo(gadgets::Gadget::CondRepeat, seed);
            let b = prog.bundles();
            let (end, start) = b
                .iter()
                .enumerate()
                .find_map(|(i, b)| {
                    b.iter()
                        .find(|s| s.op == Op::Bp)
                        .map(|s| (i, s.imm as usize))
                })
                .expect("a loop");
            let (len, fixed) = ((end - start + 1) as u64, b.len() as u64);
            let z = b[..start]
                .iter()
                .flatten()
                .find(|s| s.op == Op::Shl && s.d == 13)
                .expect("the counter")
                .a as usize;
            let iterations = |state: [[u32; 8]; 4]| {
                let mut vm = Vm::new(&[], 0, gadgets::fuel(&prog));
                for w in 0..8 {
                    vm.r[1 + w] = from_lanes(core::array::from_fn(|l| state[l][w]));
                }
                vm.run(&prog).unwrap();
                let zs: [u32; 4] = core::array::from_fn(|l| state[l][z - 1]);
                assert_eq!(lanes(vm.r[z]), zs, "seed {seed}: the body wrote r{z}");
                let ran = gadgets::fuel(&prog) - vm.fuel - fixed;
                assert_eq!(ran % len, 0);
                1 + ran / len
            };
            let batch: [[u32; 8]; 4] =
                core::array::from_fn(|_| core::array::from_fn(|_| rng.next() as u32));
            let alone: Vec<u64> = batch.iter().map(|&s| iterations([s; 4])).collect();
            assert!(alone
                .iter()
                .all(|n| (1..=gadgets::REPEAT_MAX as u64).contains(n)));
            assert_eq!(
                iterations(batch),
                *alone.iter().max().unwrap(),
                "seed {seed}"
            );
            counts.extend(alone);
        }
        assert_eq!(
            counts.len(),
            gadgets::REPEAT_MAX as usize,
            "every count occurs"
        );
    }

    /// Same seed and budget at different scratchpad sizes: the memory term
    /// grows with the scratchpad, so the budget buys fewer attempts and the
    /// threshold rises to compensate.
    #[test]
    fn budget_accounts_for_scratchpad() {
        let mut prev: Option<Challenge> = None;
        for shift in [8, 10, 12, 14, 16] {
            let c = Challenge::with_budget(
                5,
                Params {
                    scratchpad: 1 << shift,
                    ..Default::default()
                },
                1e8,
            );
            let rel = c.expected_work() / 1e8;
            assert!((0.99..1.01).contains(&rel), "scratchpad 2^{shift}: {rel}");
            if let Some(p) = prev {
                assert_eq!(p.program.bundles().len(), c.program.bundles().len());
                // fill and fold each charge one round per 32 bytes.
                let rounds = 2.0 * (c.params.scratchpad - p.params.scratchpad) as f64 / 32.0;
                let grew = c.attempt_cost() - p.attempt_cost();
                assert!((grew - rounds * gadgets::ROUND_COST).abs() < 1e-9, "{grew}");
                assert!(c.params.threshold > p.params.threshold);
            }
            prev = Some(c);
        }
        // Without fill and fold the scratchpad size costs nothing.
        let small = Challenge::new(
            5,
            Params {
                scratchpad: 256,
                fill: false,
                fold: false,
                ..Default::default()
            },
        );
        let big = Challenge::new(
            5,
            Params {
                scratchpad: 1 << 16,
                fill: false,
                fold: false,
                ..Default::default()
            },
        );
        assert_eq!(small.attempt_cost(), big.attempt_cost());
    }

    /// With no gadgets there are no loads, so the scratchpad can only reach
    /// the digest through the fold.
    #[test]
    fn scratchpad_reaches_digest_only_with_fold() {
        for fold in [false, true] {
            let c = Challenge::new(
                1,
                Params {
                    gadgets: 0,
                    fold,
                    fill: false,
                    ..Default::default()
                },
            );
            let sub = [7u8; 32];
            let digest = |image: &[u8]| {
                let mut vm = Vm::new(image, 0, c.fuel());
                vm.run(&c.program).unwrap();
                vm.mem[64..96].to_vec()
            };
            let mut a = vec![0u8; c.params.scratchpad as usize];
            a[..32].copy_from_slice(&sub);
            let mut b = a.clone();
            b[0x3000] ^= 1;
            assert_eq!(digest(&a) != digest(&b), fold, "fold={fold}");
        }
    }

    #[test]
    fn arena_depends_on_challenge_and_nonce() {
        let c = Challenge::new(2, Params::default());
        let arena = |sub: &[u8; 32], base: u32| {
            let mut vm = Vm::new(sub, base, c.fuel());
            vm.run(&c.program).unwrap();
            (0..LANES)
                .map(|l| vm.mem[l * MEM_SIZE + 4096..][..64].to_vec())
                .collect::<Vec<_>>()
        };
        let a = arena(b"challenge text number one.......", 0);
        let b = arena(b"challenge text number two.......", 0);
        let c2 = arena(b"challenge text number one.......", 4);
        let set: HashSet<_> = a.iter().chain(&b).chain(&c2).collect();
        assert_eq!(set.len(), 12, "every (challenge, nonce) gets its own arena");
        assert!(a.iter().all(|x| x.iter().any(|&b| b != 0)));
    }

    #[test]
    fn fill_is_sequential_and_keyed() {
        let mut x = [0u8; 256];
        let mut y = [0u8; 256];
        fill_lane(&[1; 32], &mut x);
        fill_lane(&[2; 32], &mut y);
        assert_ne!(x, y);
        let mut short = [0u8; 64];
        fill_lane(&[1; 32], &mut short);
        assert_eq!(short, x[..64], "prefix is stable, so the arena is a stream");
    }

    #[test]
    fn fold_is_order_dependent() {
        let mut m = [0u8; 64];
        m[0] = 1;
        let mut swapped = [0u8; 64];
        swapped[32] = 1;
        assert_ne!(fold_lane(&m), fold_lane(&swapped));
    }

    #[test]
    fn solve_verify_chained_and_not() {
        let challenge = *b"anubis says hi to every phone :3";
        for (chained, block) in [(false, 0), (true, 0), (false, 3), (true, 3)] {
            let p = Params {
                solutions: 3,
                chained,
                threshold: 1 << 26,
                block,
                ..Default::default()
            };
            let c = Challenge::new(11, p);
            let nonces = c.solve(&challenge, 1 << 12).expect("solved");
            assert!(
                c.verify(&challenge, &nonces),
                "chained={chained} block={block} {nonces:?}"
            );
            // Same nonces against a different challenge: ~2^-18 chance to pass.
            assert!(!c.verify(b"a different challenge, same seed", &nonces));
            assert!(!c.verify(&challenge, &nonces[..2]));
            println!("chained={chained} block={block}: {nonces:?}");
        }
    }

    /// With `block` set, each 2^block nonces of each sub-challenge run their
    /// own program, and every mode still agrees with its verifier.
    #[test]
    fn blocks_get_their_own_programs() {
        use crate::best::Best;
        let p = Params {
            block: 4,
            ..Default::default()
        };
        let c = Challenge::new(5, p);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(c.program_for(&a, 16), c.program_for(&a, 31));
        assert_ne!(c.program_for(&a, 15), c.program_for(&a, 16));
        assert_ne!(c.program_for(&a, 16), c.program_for(&b, 16));
        let off = Challenge::new(5, Params::default());
        assert_eq!(off.program_for(&a, 16), off.program);
        assert_eq!(off.program_for(&a, 1 << 20), off.program);

        // Same seed and sub, blocks on or off: different digests, so the
        // block programs really run.
        assert_ne!(c.attempt(&a, 16), off.attempt(&a, 16));
        // The cache doesn't leak between blocks: out of order matches fresh.
        let fresh = |base| Challenge::new(5, p).attempt(&a, base);
        for base in [16, 0, 28, 4, 16] {
            assert_eq!(c.attempt(&a, base), fresh(base), "base {base}");
        }

        let small = Params {
            gadgets: 8,
            scratchpad: 256,
            block: 2,
            ..Default::default()
        };
        let c = Challenge::new(9, small);
        let mut best = Best::new(16);
        c.search_best(&a, &mut best, 0..64);
        assert_eq!(c.verify_best(&a, &best.nonces()), best.estimate());
        let unblocked = Challenge::new(9, Params { block: 0, ..small });
        assert_ne!(unblocked.verify_best(&a, &best.nonces()), best.estimate());
    }
}

#[test]
fn gadget_listing() {
    let c = gadgets::Challenge::new(
        5,
        gadgets::Params {
            gadgets: 5,
            ..Default::default()
        },
    );
    println!("{:?}\n{}", c.gadgets, disasm::listing(&c.program));
}

/// Quake III's fast inverse square root, four lanes at once, two Newton steps.
/// f0 = x on entry, f1 = 1/sqrt(x) on exit.
fn rsqrt_program() -> Program {
    use Op::*;
    let s = Slot::new;
    Program::new(vec![
        bundle(&[
            s(Li, 1, 0, 0, 0x3F00_0000),
            s(Li, 2, 0, 0, 0x3FC0_0000),
            s(FBits, 3, 0, 0, 0),
            s(Li, 4, 0, 0, 0x5F37_59DF),
        ]),
        bundle(&[
            s(FFrom, 2, 1, 0, 0),
            s(FFrom, 3, 2, 0, 0),
            s(Shr, 3, 3, 0, 1),
        ]),
        bundle(&[s(Sub, 3, 4, 3, 0), s(FMul, 0, 0, 2, 0)]),
        bundle(&[s(FFrom, 1, 3, 0, 0)]),
        // Newton step 1: y = y * (1.5 - x2 * y * y)
        bundle(&[s(FMul, 2, 1, 1, 0)]),
        bundle(&[s(FMul, 2, 2, 0, 0)]),
        bundle(&[s(FSub, 2, 3, 2, 0)]),
        bundle(&[s(FMul, 1, 1, 2, 0)]),
        // Newton step 2
        bundle(&[s(FMul, 2, 1, 1, 0)]),
        bundle(&[s(FMul, 2, 2, 0, 0)]),
        bundle(&[s(FSub, 2, 3, 2, 0)]),
        bundle(&[s(FMul, 1, 1, 2, 0), s(Halt, 0, 0, 0, 0)]),
    ])
    .unwrap()
}

fn rsqrt_scalar(x: f32) -> f32 {
    let x2 = x * 0.5;
    let mut y = f32::from_bits(0x5F37_59DF - (x.to_bits() >> 1));
    for _ in 0..2 {
        // Same association as the VM: (y * y) * x2, not (x2 * y) * y.
        y = y * (1.5 - (y * y) * x2);
    }
    y
}

#[test]
fn fast_inverse_sqrt() {
    let prog = rsqrt_program();
    println!("{}", disasm::listing(&prog));
    for xs in [[1.0f32, 2.0, 4.0, 10.0], [0.01, 123.456, 1e6, 3.0e-7]] {
        let mut vm = Vm::new(&[], 0, 20);
        vm.f[0] = f32x4(xs[0], xs[1], xs[2], xs[3]);
        vm.run(&prog).unwrap();
        let got = lanes(vm.f[1]).map(f32::from_bits);
        for l in 0..4 {
            // Bit-exact with the scalar version: same IEEE ops, same order, no FMA.
            assert_eq!(got[l].to_bits(), rsqrt_scalar(xs[l]).to_bits());
            let rel = (got[l] - 1.0 / xs[l].sqrt()).abs() * xs[l].sqrt();
            assert!(rel < 1e-5, "x={} got {} rel {rel}", xs[l], got[l]);
            println!("1/sqrt({}) = {} (rel err {rel:.1e})", xs[l], got[l]);
        }
    }
}

mod asm_tests {
    use super::*;
    use crate::asm::assemble;
    use crate::gadgets::{Challenge, Params};

    #[test]
    fn listings_round_trip() {
        let mut progs = vec![hashcash::program(16, 1000), rsqrt_program()];
        for seed in 0..20 {
            progs.push(puzzle::generate(seed, 4, 8, 8).program);
            progs.push(Challenge::new(seed, Params::default()).program);
        }
        for p in progs {
            let text = disasm::listing(&p);
            assert_eq!(assemble(&text).unwrap_or_else(|e| panic!("{e}\n{text}")), p);
        }
    }

    #[test]
    fn hashcash_from_source() {
        let src = include_str!("../../../programs/hashcash.sot");
        assert_eq!(assemble(src).unwrap(), hashcash::program(16, 1000));
    }

    #[test]
    fn errors_point_at_the_line() {
        let cases = [
            ("halt\nadd r1, r2", "line 2: `add` takes 3 operands, got 2"),
            ("li r16, 1", "line 1: `r16` is out of range (r0..r15)"),
            ("fadd f0, f1, f4", "line 1: `f4` is out of range (f0..f3)"),
            ("bp p1, @nowhere", "line 1: undefined label `nowhere`"),
            ("frobnicate r1", "line 1: unknown instruction `frobnicate`"),
            (
                "nop\nbp p1, @0 | halt",
                "line 2: more than one control op in a bundle",
            ),
            ("x:\nx: halt", "line 2: label `x` defined twice"),
            (
                "add r1, r1, r1 | add r1, r1, r1 | add r1, r1, r1 | add r1, r1, r1 | halt",
                "line 1: 5 slots in one bundle, max 4",
            ),
            (
                "bp p1, @5\nhalt",
                "line 1: branch target @5 is past the end (2 bundles)",
            ),
        ];
        for (src, want) in cases {
            assert_eq!(assemble(src).unwrap_err().to_string(), want, "{src}");
        }
    }
}

#[test]
fn opcode_numbering_is_a_permutation() {
    let bytes: std::collections::HashSet<u8> = Op::ALL.iter().map(|op| op.encode()).collect();
    assert_eq!(bytes.len(), Op::ALL.len(), "two opcodes share a byte");
    for &op in Op::ALL {
        assert_eq!(Op::decode(op.encode()), Some(op));
    }
    let unused = (0..=255u8).filter(|b| Op::decode(*b).is_none()).count();
    assert_eq!(unused, 256 - Op::ALL.len());
    println!(
        "seed {:?}, fingerprint {:#018x}, halt = {:#04x}, subleq = {:#04x}",
        opcodes::OPCODE_SEED,
        opcodes::FINGERPRINT,
        Op::Halt.encode(),
        Op::Subleq.encode()
    );
}

mod best_tests {
    use super::*;
    use crate::best::{self, Best, MAX_BEST};
    use crate::gadgets::{Challenge, Params};

    /// Relative standard deviation of N^ = (K - 1) / u_(K) over N draws.
    fn sigma(n: usize, k: usize) -> f64 {
        ((n - k + 1) as f64 / (n as f64 * (k - 2) as f64)).sqrt()
    }

    /// (mean, standard deviation) of N^ / N across trials.
    fn stats(ratios: &[f64]) -> (f64, f64) {
        let t = ratios.len() as f64;
        let mean = ratios.iter().sum::<f64>() / t;
        let var = ratios.iter().map(|r| (r - mean).powi(2)).sum::<f64>() / (t - 1.0);
        (mean, var.sqrt())
    }

    /// The estimator alone, on uniform u64s: unbiased, with the predicted spread.
    #[test]
    fn estimator_is_unbiased() {
        let mut rng = puzzle::SplitMix(0x5EED);
        let (n, trials) = (4096, 4000);
        for k in [8, 32] {
            let ratios: Vec<f64> = (0..trials)
                .map(|_| {
                    let mut best = Best::new(k);
                    for i in 0..n {
                        best.offer(rng.next(), i as u32);
                    }
                    best.estimate().unwrap() / n as f64
                })
                .collect();
            let (mean, sd) = stats(&ratios);
            let s = sigma(n, k);
            println!("K={k}: mean {mean:.4}, sd {sd:.4}, predicted sd {s:.4}");
            assert!(
                (mean - 1.0).abs() < 4.0 * s / (trials as f64).sqrt(),
                "K={k} mean {mean}"
            );
            assert!((0.85..1.15).contains(&(sd / s)), "K={k} sd {sd} vs {s}");
        }
    }

    /// Through the VM: client search, server verify, credit close to the true
    /// attempt count across many challenges.
    #[test]
    fn best_effort_estimates_attempts() {
        let c = Challenge::new(
            9,
            Params {
                gadgets: 8,
                scratchpad: 256,
                ..Default::default()
            },
        );
        let (batches, k, trials) = (256u32, MAX_BEST, 48);
        let n = batches as usize * LANES;
        let ratios: Vec<f64> = (0..trials)
            .map(|t| {
                let challenge = [t as u8; 32];
                let mut best = Best::new(k);
                // Two calls, as a client checking its deadline would make.
                c.search_best(&challenge, &mut best, 0..batches / 2);
                c.search_best(&challenge, &mut best, batches / 2..batches);
                let nonces = best.nonces();
                let credit = c.verify_best(&challenge, &nonces).unwrap();
                assert_eq!(Some(credit), best.estimate());
                credit / n as f64
            })
            .collect();
        let (mean, sd) = stats(&ratios);
        println!(
            "N={n} K={k}: mean {mean:.4}, sd {sd:.4}, predicted sd {:.4}",
            sigma(n, k)
        );
        assert!(
            (mean - 1.0).abs() < 4.0 * sigma(n, k) / (trials as f64).sqrt(),
            "mean {mean}"
        );
    }

    #[test]
    fn verify_best_rejects_malformed() {
        let c = Challenge::new(
            9,
            Params {
                gadgets: 8,
                scratchpad: 256,
                ..Default::default()
            },
        );
        let challenge = [1u8; 32];
        let mut best = Best::new(8);
        c.search_best(&challenge, &mut best, 0..64);
        let nonces = best.nonces();
        let credit = c.verify_best(&challenge, &nonces).unwrap();

        assert_eq!(c.verify_best(&challenge, &[]), None);
        assert_eq!(c.verify_best(&challenge, &nonces[..1]), None);
        let too_many: Vec<u32> = (0..MAX_BEST as u32 + 1).collect();
        assert_eq!(c.verify_best(&challenge, &too_many), None);
        let mut dup = nonces.clone();
        dup[1] = dup[0];
        assert_eq!(c.verify_best(&challenge, &dup), None);

        // Swapping in a nonce that isn't among the K lowest can only lower the credit.
        let mut worse = nonces.clone();
        worse[0] = (0..256u32).find(|n| !nonces.contains(n)).unwrap();
        assert!(c.verify_best(&challenge, &worse).unwrap() <= credit);
        // Credit is bound to the challenge.
        assert_ne!(c.verify_best(&[2u8; 32], &nonces), Some(credit));
        // A whole batch verifies with one rerun and in any order.
        let mut rev = nonces.clone();
        rev.reverse();
        assert_eq!(c.verify_best(&challenge, &rev), Some(credit));
        assert!(best::estimate(8, u64::MAX) > 6.9 && best::estimate(8, 0).is_finite());
    }
}

mod input_tests {
    use crate::gadgets::{Mix, Params};
    use crate::input::{validate, Error, MAX_GADGETS, MAX_SOLUTIONS, MAX_WEIGHT};

    #[test]
    fn typed_boundary_rejects_invalid_lengths_and_params() {
        let p = Params::default();
        for n in [0, 31, 33, 128] {
            assert_eq!(
                validate(&p, &vec![0; n]),
                Err(Error::InvalidChallengeLength)
            );
        }
        let bad = [
            Params {
                gadgets: MAX_GADGETS + 1,
                ..p
            },
            Params {
                scratchpad: 128,
                ..p
            },
            Params {
                scratchpad: 300,
                ..p
            },
            Params {
                scratchpad: (crate::MEM_SIZE * 2) as u32,
                ..p
            },
            Params { threshold: 0, ..p },
            Params { solutions: 0, ..p },
            Params {
                solutions: MAX_SOLUTIONS + 1,
                ..p
            },
            Params { block: 1, ..p },
            Params { block: 32, ..p },
            Params {
                block: u32::MAX,
                ..p
            },
            Params {
                mix: Mix {
                    alu: 0,
                    taps: 0,
                    float: 0,
                    memory: 0,
                    lanes: 0,
                    sha: 0,
                },
                ..p
            },
        ];
        for p in bad {
            assert_eq!(validate(&p, &[0; 32]), Err(Error::InvalidParams), "{p:?}");
        }
        for field in 0..6 {
            let mut p = p;
            let weights = [
                &mut p.mix.alu,
                &mut p.mix.taps,
                &mut p.mix.float,
                &mut p.mix.memory,
                &mut p.mix.lanes,
                &mut p.mix.sha,
            ];
            *weights.into_iter().nth(field).unwrap() = MAX_WEIGHT + 1;
            assert_eq!(validate(&p, &[0; 32]), Err(Error::InvalidParams));
        }
    }

    #[test]
    fn typed_boundary_accepts_limits_without_changing_values() {
        for block in [0, 2, 31] {
            let p = Params {
                gadgets: MAX_GADGETS,
                solutions: MAX_SOLUTIONS,
                scratchpad: crate::MEM_SIZE as u32,
                threshold: u32::MAX,
                block,
                mix: Mix {
                    alu: MAX_WEIGHT,
                    taps: MAX_WEIGHT,
                    float: MAX_WEIGHT,
                    memory: MAX_WEIGHT,
                    lanes: MAX_WEIGHT,
                    sha: MAX_WEIGHT,
                },
                ..Default::default()
            };
            assert_eq!(validate(&p, &[0xAA; 32]), Ok([0xAA; 32]));
        }
        assert!(validate(
            &Params {
                gadgets: 0,
                scratchpad: 256,
                ..Default::default()
            },
            &[0; 32]
        )
        .is_ok());
    }
}
