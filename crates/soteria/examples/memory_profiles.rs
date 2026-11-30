//! Experimental workload comparison; does not change deployed parameters.
use soteria::gadgets::{Challenge, Mix, Params};
use soteria::{fill_lane, fold_lane, sha4, ARENA_START, LANES};
use std::{hint::black_box, time::Instant};

fn profile(shift: u32, memory_heavy: bool) -> Params {
    Params {
        scratchpad: 1 << shift,
        mix: Mix {
            memory: if memory_heavy { 12 } else { 3 },
            ..Mix::default()
        },
        block: 8,
        ..Default::default()
    }
}

// Consume every digest byte, retaining an easily compared cross-runtime checksum.
fn checksum(state: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *state = (*state ^ u64::from(byte)).wrapping_mul(0x100000001b3);
    }
}

fn attempts(shift: u32, heavy: bool, seed: u64, batches: u32, sample: u32) {
    let c = Challenge::new(seed, profile(shift, heavy));
    let input = [seed as u8; 32];
    // Cross a block boundary in warmup; timed nonce zero rebuilds the first block.
    for b in 0..128 {
        black_box(c.attempt(&input, b * LANES as u32).expect("warmup trapped"));
    }
    let mut digest = 0;
    let start = Instant::now();
    for b in 0..batches {
        let result = c
            .attempt(black_box(&input), b * LANES as u32)
            .expect("attempt trapped");
        for (_, hash) in black_box(result) {
            checksum(&mut digest, &hash);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let units = batches as u64 * LANES as u64;
    let name = if heavy { "memory" } else { "default" };
    println!(
        "attempt,{name},{},{seed},{sample},{units},{:.3},{digest:016x}",
        1 << (shift - 10),
        elapsed * 1e9 / units as f64
    );
}

fn helper(kind: &str, shift: u32, units: u32, sample: u32) {
    let mut mem = vec![0u8; 1 << shift];
    let mut key = [7; 32];
    let mut block = [11; 64];
    fill_lane(&key, &mut mem[ARENA_START..]);
    let mut digest = 0;
    let mut run = |i: u32| {
        key[..4].copy_from_slice(&i.to_le_bytes());
        match kind {
            "fill" => {
                fill_lane(black_box(&key), black_box(&mut mem[ARENA_START..]));
                // Make the entire output observable without timing a second full read.
                black_box(&mem);
                checksum(&mut digest, &mem[mem.len() - 32..]);
            }
            "fold" => {
                mem[..4].copy_from_slice(&i.to_le_bytes());
                checksum(&mut digest, &black_box(fold_lane(black_box(&mem))));
            }
            "sha" => {
                block[..4].copy_from_slice(&i.to_le_bytes());
                for hash in black_box(sha4::sha256x4(black_box([&block; 4]))) {
                    checksum(&mut digest, &hash);
                }
            }
            _ => unreachable!(),
        }
    };
    for i in 0..128 {
        run(i);
    }
    let start = Instant::now();
    for i in 0..units {
        run(i);
    }
    let elapsed = start.elapsed().as_secs_f64();
    let kib = if kind == "sha" { 0 } else { 1 << (shift - 10) };
    // SHA's unit is one four-lane call. Fill and fold units are one lane each.
    println!(
        "{kind},helper,{kib},0,{sample},{units},{:.3},{digest:016x}",
        elapsed * 1e9 / units as f64
    );
}

fn arguments(args: &[String]) -> Result<(u32, u32), &'static str> {
    let usage = "usage: memory_profiles [batches:128..1048576] [samples:1..100]";
    if args.len() > 2 {
        return Err(usage);
    }
    let parse = |index: usize, default: u32| {
        args.get(index)
            .map_or(Ok(default), |s| s.parse::<u32>().map_err(|_| usage))
    };
    let batches = parse(0, 256)?;
    let samples = parse(1, 5)?;
    if !(128..=1 << 20).contains(&batches) || !(1..=100).contains(&samples) {
        return Err(usage);
    }
    Ok((batches, samples))
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (batches, samples) = arguments(&args).unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2);
    });
    println!("operation,profile,kib,seed,sample,units,ns_per_unit,checksum");
    for sample in 0..samples {
        // Rotate profile order to reduce systematic warmup and thermal bias.
        for offset in 0..8 {
            let index = (offset + sample) % 8;
            let shift = 14 + 2 * (index / 2);
            for seed in [1, 17, 101, 1009] {
                attempts(shift, index % 2 == 1, seed, batches, sample);
            }
        }
        for shift in [14, 16, 18, 20] {
            helper("fill", shift, batches, sample);
            helper("fold", shift, batches, sample);
        }
        helper("sha", 14, batches * 64, sample);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_digests_do_not_cancel_the_checksum() {
        let mut state = 0;
        for _ in 0..128 {
            checksum(&mut state, &[7; 128]);
        }
        assert_ne!(state, 0);
        let original = state;
        checksum(&mut state, &[8; 128]);
        assert_ne!(state, original);
    }

    #[test]
    fn workload_arguments_are_bounded() {
        let args = |values: &[&str]| values.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(arguments(&[]), Ok((256, 5)));
        assert_eq!(arguments(&args(&["128", "1"])), Ok((128, 1)));
        for values in [
            vec!["0"],
            vec!["127"],
            vec!["1048577"],
            vec!["x"],
            vec!["256", "0"],
            vec!["256", "101"],
            vec!["256", "1", "extra"],
        ] {
            assert!(arguments(&args(&values)).is_err());
        }
    }

    #[test]
    fn profiles_solve_verify_and_bind_the_input() {
        for shift in [14, 16, 18, 20] {
            for memory_heavy in [false, true] {
                let p = profile(shift, memory_heavy);
                assert_eq!(p.scratchpad, 1 << shift);
                assert_eq!(p.mix.memory, if memory_heavy { 12 } else { 3 });
                assert!(p.fill && p.fold);
                assert_eq!(p.block, 8);
                let c = Challenge::new(
                    17,
                    Params {
                        threshold: 1 << 30,
                        solutions: 2,
                        chained: true,
                        ..p
                    },
                );
                let found = c.solve(&[7; 32], 1024).expect("candidate must solve");
                assert!(c.verify(&[7; 32], &found));
                // Check multiple changed inputs: accepting one by chance is possible.
                assert!((8..16).any(|byte| !c.verify(&[byte; 32], &found)));
            }
        }
    }
}
