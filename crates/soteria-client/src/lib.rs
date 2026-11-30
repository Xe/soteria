//! Client module: solves challenges, and nothing else. Build with
//!
//! ```sh
//! cargo build --release -p soteria-client --target wasm32-unknown-unknown
//! ```
//!
//! for a core module with no imports that a browser can instantiate
//! directly. A search can take seconds, so it runs in steps: start a job,
//! call `soteria_step` with a small batch count until it reports done or the
//! deadline passes, then read the nonces. Run it in a Web Worker; each
//! instance holds one job at a time.
//!
//! - `soteria_solve(ptr, len)`: threshold mode, find `params.solutions` nonces.
//! - `soteria_search(ptr, len, k)`: best-effort mode, keep the K lowest digests.
//!
//! Requests use the layout in `soteria::wire`, with no nonces; both start
//! calls free the request buffer. `soteria_lanes` exposes per-lane digest
//! heads for the challenge page's lane visualizer.

#![cfg(target_arch = "wasm32")]

use soteria::best::{Best, MAX_BEST};
use soteria::gadgets::{Challenge, Lane, Progress, Solver, BATCHES};
use soteria::wire::{self, parse, Request};
use soteria::LANES;
use std::cell::RefCell;

pub use soteria::wire::{ERR_LENGTH, ERR_PARAMS};
/// `soteria_step` was called with no job started.
pub const ERR_NO_JOB: i32 = -3;
/// Threshold mode consumed every nonce in every epoch before finding every solution.
pub const ERR_EXHAUSTED: i32 = -4;

enum Job {
    Solve(Challenge, Solver),
    Search(Challenge, [u8; 32], Best, u32),
}

struct State {
    job: Option<Job>,
    /// What `soteria_nonces` points at, refreshed after every step.
    nonces: Vec<u32>,
    epochs: Vec<u32>,
    /// What `soteria_lanes` points at, refreshed after every step.
    lanes: [Lane; LANES],
}

thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State {
        job: None,
        nonces: Vec::new(),
        epochs: Vec::new(),
        lanes: [Lane::EMPTY; LANES],
    }) };
}

/// Parse a solver request: no nonces allowed.
unsafe fn start(ptr: *mut u8, len: usize) -> Result<(Challenge, Request), i32> {
    let r = parse(&wire::take(ptr, len))?;
    if !r.nonces.is_empty() {
        return Err(ERR_LENGTH);
    }
    Ok((Challenge::new(r.seed, r.params), r))
}

fn set(job: Option<Job>) {
    STATE.with_borrow_mut(|s| {
        s.job = job;
        s.nonces.clear();
        s.epochs.clear();
        s.lanes = [Lane::EMPTY; LANES];
    });
}

/// A zeroed buffer of `len` bytes for the host to fill.
#[no_mangle]
pub extern "C" fn soteria_alloc(len: usize) -> *mut u8 {
    wire::alloc(len)
}

/// Start a threshold-mode job, replacing any current one. 0 or a negative
/// `ERR_*`. Frees the buffer.
///
/// # Safety
/// `ptr` and `len` must come from one `soteria_alloc` call, used once.
#[no_mangle]
pub unsafe extern "C" fn soteria_solve(ptr: *mut u8, len: usize) -> i32 {
    match start(ptr, len) {
        Ok((c, r)) => {
            let solver = Solver::new(&c, &r.challenge);
            set(Some(Job::Solve(c, solver)));
            0
        }
        Err(e) => {
            set(None);
            e
        }
    }
}

/// Start a best-effort job keeping the `k` lowest digests (2..=32).
/// Finite variance requires at least 3. Replaces any current job. 0 or a negative `ERR_*`. Frees the buffer.
///
/// # Safety
/// `ptr` and `len` must come from one `soteria_alloc` call, used once.
#[no_mangle]
pub unsafe extern "C" fn soteria_search(ptr: *mut u8, len: usize, k: u32) -> i32 {
    let started = start(ptr, len).and_then(|j| match (2..=MAX_BEST as u32).contains(&k) {
        true => Ok(j),
        false => Err(ERR_PARAMS),
    });
    match started {
        Ok((c, r)) => {
            set(Some(Job::Search(c, r.challenge, Best::new(k as usize), 0)));
            0
        }
        Err(e) => {
            set(None);
            e
        }
    }
}

/// Run up to `batches` batches (4 nonces each) of the current job. Returns 1
/// when there's nothing left to do (all solutions found, or the best-effort
/// search covered every nonce), 0 to keep going, or a negative `ERR_*`.
/// Best-effort jobs finish when the nonce space is exhausted.
#[no_mangle]
pub extern "C" fn soteria_step(batches: u32) -> i32 {
    STATE.with_borrow_mut(|s| {
        let (code, nonces, epochs) = match s.job.as_mut() {
            None => return ERR_NO_JOB,
            Some(Job::Solve(c, solver)) => {
                let code = match solver.step(c, batches) {
                    Progress::Working => 0,
                    Progress::Done => 1,
                    Progress::Exhausted => ERR_EXHAUSTED,
                };
                s.lanes = *solver.lanes();
                (code, solver.nonces().to_vec(), solver.epochs().to_vec())
            }
            Some(Job::Search(c, challenge, best, next)) => {
                let end = next.saturating_add(batches).min(BATCHES);
                c.search_best(challenge, best, *next..end);
                *next = end;
                (
                    (end == BATCHES) as i32,
                    best.nonces(),
                    vec![0; best.nonces().len()],
                )
            }
        };
        s.nonces = nonces;
        s.epochs = epochs;
        code
    })
}

/// Cumulative nonces attempted by the current job (including trapping batches).
/// Counts all sub-challenges; remains unchanged after completion. Zero without a job.
#[no_mangle]
pub extern "C" fn soteria_attempts() -> u64 {
    STATE.with_borrow(|s| match &s.job {
        Some(Job::Solve(_, solver)) => solver.attempts(),
        Some(Job::Search(_, _, _, next)) => *next as u64 * LANES as u64,
        None => 0,
    })
}

/// Pointer to the current nonces as little-endian u32s: solutions found so
/// far, or the K best so far. Valid until the next `soteria_*` call.
#[no_mangle]
pub extern "C" fn soteria_nonces() -> *const u32 {
    STATE.with_borrow(|s| s.nonces.as_ptr())
}

/// Epochs parallel to `soteria_nonces`, with the same length and lifetime.
#[no_mangle]
pub extern "C" fn soteria_epochs() -> *const u32 {
    STATE.with_borrow(|s| s.epochs.as_ptr())
}

/// Number of u32s at `soteria_nonces`.
#[no_mangle]
pub extern "C" fn soteria_nonces_len() -> usize {
    STATE.with_borrow(|s| s.nonces.len())
}

/// Threshold mode: pointer to 4 lanes of 4 little-endian u32s each: the
/// latest nonce and digest head, then the nonce and head of the lowest digest
/// since the previous solution (kept once the job is done). A head is `be32(digest[0..4])`, solved when below
/// the threshold; `u32::MAX` means no attempt yet. All `u32::MAX` heads in
/// best-effort mode. Valid until the next `soteria_*` call.
#[no_mangle]
pub extern "C" fn soteria_lanes() -> *const u32 {
    STATE.with_borrow(|s| s.lanes.as_ptr().cast())
}

/// Best-effort mode: the attempts the server will credit for the current
/// nonces, once K digests have been seen. 0 otherwise.
#[no_mangle]
pub extern "C" fn soteria_estimate() -> f64 {
    STATE.with_borrow(|s| match &s.job {
        Some(Job::Search(_, _, best, _)) => best.estimate().unwrap_or(0.0),
        _ => 0.0,
    })
}

/// Version of VM and generated challenge semantics.
#[no_mangle]
pub extern "C" fn soteria_semantics_version() -> u32 {
    soteria::SEMANTICS_VERSION
}

/// This build's opcode numbering, sent with the proof so the server can
/// reject a mismatched client.
#[no_mangle]
pub extern "C" fn soteria_fingerprint() -> u64 {
    soteria::opcodes::FINGERPRINT
}

#[cfg(test)]
mod tests {
    use super::*;
    use soteria::gadgets::Params;
    use soteria::wire::request;

    fn submit(req: &[u8]) -> (*mut u8, usize) {
        let ptr = soteria_alloc(req.len());
        // SAFETY: ptr is a fresh req.len()-byte buffer.
        unsafe { core::ptr::copy_nonoverlapping(req.as_ptr(), ptr, req.len()) };
        (ptr, req.len())
    }

    fn nonces() -> Vec<u32> {
        // SAFETY: the pointer and length describe the module's current nonce buffer.
        unsafe { core::slice::from_raw_parts(soteria_nonces(), soteria_nonces_len()).to_vec() }
    }

    /// Stepping in small chunks finds exactly what `Challenge::solve` finds,
    /// and the server accepts it.
    #[test]
    fn solve_in_steps_matches_solve() {
        for chained in [false, true] {
            let p = Params {
                threshold: 1 << 27,
                solutions: 3,
                chained,
                ..Default::default()
            };
            let challenge = [8u8; 32];
            let (ptr, len) = submit(&request(21, &p, &challenge, &[]));
            // SAFETY: from soteria_alloc, used once.
            assert_eq!(unsafe { soteria_solve(ptr, len) }, 0);
            let mut steps = 0;
            // One batch per step: a lucky seed can finish in a few batches.
            while soteria_step(1) == 0 {
                steps += 1;
                assert!(nonces().len() < 3);
            }
            let c = Challenge::new(21, p);
            assert_eq!(
                Some(nonces()),
                c.solve(&challenge, 100_000),
                "chained={chained}"
            );
            assert!(c.verify(&challenge, &nonces()));
            assert!(steps > 1, "should have taken several steps");
            assert_eq!(soteria_step(3), 1, "stays done");
        }
    }

    fn lanes() -> Vec<u32> {
        // SAFETY: soteria_lanes points at 4 lanes of 4 u32s.
        unsafe { core::slice::from_raw_parts(soteria_lanes(), 4 * LANES).to_vec() }
    }

    fn flat(lanes: &[Lane]) -> Vec<u32> {
        lanes
            .iter()
            .flat_map(|l| [l.nonce, l.head, l.best_nonce, l.best_head])
            .collect()
    }

    /// `soteria_lanes` is `Solver::lanes` in the documented layout.
    #[test]
    fn lanes_match_solver() {
        let p = Params {
            threshold: 1 << 27,
            solutions: 2,
            ..Default::default()
        };
        let challenge = [8u8; 32];
        let (ptr, len) = submit(&request(21, &p, &challenge, &[]));
        // SAFETY: from soteria_alloc, used once.
        assert_eq!(unsafe { soteria_solve(ptr, len) }, 0);
        assert_eq!(lanes(), flat(&[Lane::EMPTY; LANES]));
        let c = Challenge::new(21, p);
        let mut solver = Solver::new(&c, &challenge);
        let mut steps = 0;
        loop {
            let done = soteria_step(3);
            solver.step(&c, 3);
            assert_eq!(lanes(), flat(solver.lanes()));
            assert_ne!(lanes()[1], u32::MAX, "a batch ran");
            steps += 1;
            if done == 1 {
                break;
            }
        }
        assert!(steps > 1, "should have taken several steps");

        let (ptr, len) = submit(&request(4, &p, &challenge, &[]));
        // SAFETY: from soteria_alloc, used once.
        assert_eq!(unsafe { soteria_search(ptr, len, 4) }, 0);
        assert_eq!(soteria_step(10), 0);
        assert_eq!(lanes(), flat(&[Lane::EMPTY; LANES]), "search mode");
    }

    #[test]
    fn search_in_steps_matches_best() {
        let p = Params {
            gadgets: 8,
            scratchpad: 256,
            ..Default::default()
        };
        let challenge = [5u8; 32];
        let (ptr, len) = submit(&request(4, &p, &challenge, &[]));
        // SAFETY: from soteria_alloc, used once.
        assert_eq!(unsafe { soteria_search(ptr, len, 16) }, 0);
        assert_eq!(soteria_estimate(), 0.0, "no estimate before K digests");
        for _ in 0..10 {
            assert_eq!(soteria_step(10), 0);
        }
        let c = Challenge::new(4, p);
        let mut best = Best::new(16);
        c.search_best(&challenge, &mut best, 0..100);
        assert_eq!(nonces(), best.nonces());
        assert_eq!(Some(soteria_estimate()), best.estimate());
        assert_eq!(c.verify_best(&challenge, &nonces()), best.estimate());
    }

    #[test]
    fn bad_calls_are_errors() {
        let p = Params::default();
        let start = |req: Vec<u8>, k: Option<u32>| {
            let (ptr, len) = submit(&req);
            // SAFETY: from soteria_alloc, used once.
            unsafe {
                match k {
                    None => soteria_solve(ptr, len),
                    Some(k) => soteria_search(ptr, len, k),
                }
            }
        };
        set(None);
        assert_eq!(soteria_step(1), ERR_NO_JOB);
        assert_eq!(start(request(1, &p, &[0; 32], &[7]), None), ERR_LENGTH);
        assert_eq!(start(request(1, &p, &[0; 32], &[]), Some(0)), ERR_PARAMS);
        assert_eq!(start(request(1, &p, &[0; 32], &[]), Some(1)), ERR_PARAMS);
        assert_eq!(start(request(1, &p, &[0; 32], &[]), Some(33)), ERR_PARAMS);
        let bad = Params {
            scratchpad: 100,
            ..p
        };
        assert_eq!(start(request(1, &bad, &[0; 32], &[]), None), ERR_PARAMS);
        // A failed start leaves no job behind, even if one was running.
        assert_eq!(start(request(1, &p, &[0; 32], &[]), None), 0);
        assert_eq!(start(request(1, &bad, &[0; 32], &[]), None), ERR_PARAMS);
        assert_eq!(soteria_step(1), ERR_NO_JOB);
        assert_eq!(soteria_nonces_len(), 0);
    }

    #[test]
    fn attempts_count_actual_work_and_reset() {
        let p = Params {
            threshold: u32::MAX,
            solutions: 3,
            gadgets: 0,
            scratchpad: 256,
            ..Default::default()
        };
        let (ptr, len) = submit(&request(9, &p, &[1; 32], &[]));
        assert_eq!(unsafe { soteria_solve(ptr, len) }, 0);
        assert_eq!(soteria_attempts(), 0);
        assert_eq!(soteria_step(32), 1);
        assert_eq!(soteria_attempts(), 12);
        assert_eq!(soteria_step(32), 1);
        assert_eq!(soteria_attempts(), 12);
        let (ptr, len) = submit(&request(9, &p, &[1; 32], &[]));
        assert_eq!(unsafe { soteria_search(ptr, len, 2) }, 0);
        assert_eq!(soteria_attempts(), 0);
        assert_eq!(soteria_step(2), 0);
        assert_eq!(soteria_attempts(), 8);
        STATE.with_borrow_mut(|s| {
            if let Some(Job::Search(_, _, _, next)) = s.job.as_mut() {
                *next = BATCHES - 1;
            }
        });
        assert_eq!(soteria_step(32), 1);
        assert_eq!(soteria_attempts(), 1u64 << 32);
        assert_eq!(soteria_step(32), 1);
        assert_eq!(soteria_attempts(), 1u64 << 32);
        set(None);
        assert_eq!(soteria_attempts(), 0);
    }

    #[test]
    fn epochs_parallel_nonces_and_clear_on_restart() {
        let p = Params {
            gadgets: 0,
            scratchpad: 256,
            threshold: u32::MAX,
            solutions: 3,
            ..Default::default()
        };
        let epochs = || unsafe {
            core::slice::from_raw_parts(soteria_epochs(), soteria_nonces_len()).to_vec()
        };
        let (ptr, len) = submit(&request(9, &p, &[1; 32], &[]));
        assert_eq!(unsafe { soteria_solve(ptr, len) }, 0);
        assert_eq!(soteria_step(32), 1);
        assert_eq!(epochs(), vec![0; nonces().len()]);
        assert_eq!(epochs().len(), 3);
        let (ptr, len) = submit(&request(9, &p, &[1; 32], &[]));
        assert_eq!(unsafe { soteria_search(ptr, len, 2) }, 0);
        assert!(epochs().is_empty());
        assert_eq!(soteria_step(32), 0);
        assert_eq!(epochs(), vec![0; 2]);
        let (ptr, len) = submit(&[0; 1]);
        assert_eq!(unsafe { soteria_solve(ptr, len) }, ERR_LENGTH);
        assert!(epochs().is_empty());
        STATE.with_borrow(|s| assert!(s.epochs.is_empty()));
    }

    #[test]
    fn semantics_version_matches_server_side() {
        assert_eq!(soteria_semantics_version(), soteria::SEMANTICS_VERSION);
    }

    #[test]
    fn fingerprint_matches_server_side() {
        assert_eq!(soteria_fingerprint(), soteria::opcodes::FINGERPRINT);
    }
}
