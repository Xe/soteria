//! Typed WIT guest for a stepped browser solver. Each instance owns one job.
#![cfg(target_arch = "wasm32")]

wit_bindgen::generate!({ path: "../../wit", world: "soteria-client" });
use crate::soteria::challenge::types::{Lane, Solution};
use ::soteria::best::{Best, MAX_BEST};
use ::soteria::gadgets::{Challenge, Lane as VmLane, Progress as VmProgress, Solver, BATCHES};
use ::soteria::LANES;
use std::cell::RefCell;

struct Component;
export!(Component);

enum Job {
    Solve(Challenge, Solver),
    Search(Challenge, [u8; 32], Best, u32),
}
struct State {
    job: Option<Job>,
    solutions: Vec<Solution>,
    lanes: [VmLane; LANES],
}
thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State {
        job: None,
        solutions: Vec::new(),
        lanes: [VmLane::EMPTY; LANES],
    }) };
}
fn set(job: Option<Job>) {
    STATE.with_borrow_mut(|s| {
        s.job = job;
        s.solutions.clear();
        s.lanes = [VmLane::EMPTY; LANES];
    });
}

impl Guest for Component {
    fn start_solve(input: ChallengeInput) -> Result<(), Failure> {
        set(None);
        let (c, challenge) = prepare(input)?;
        let solver = Solver::new(&c, &challenge);
        set(Some(Job::Solve(c, solver)));
        Ok(())
    }

    fn start_search(input: ChallengeInput, k: u32) -> Result<(), Failure> {
        set(None);
        if !(2..=MAX_BEST as u32).contains(&k) {
            return Err(Failure::InvalidParams);
        }
        let (c, challenge) = prepare(input)?;
        set(Some(Job::Search(c, challenge, Best::new(k as usize), 0)));
        Ok(())
    }

    fn step(batches: u32) -> Result<Progress, Failure> {
        STATE.with_borrow_mut(|s| {
            let (progress, solutions) = match s.job.as_mut() {
                None => return Err(Failure::NoJob),
                Some(Job::Solve(c, solver)) => {
                    let progress = match solver.step(c, batches) {
                        VmProgress::Working => Ok(Progress::Working),
                        VmProgress::Done => Ok(Progress::Done),
                        VmProgress::Exhausted => Err(Failure::Exhausted),
                    };
                    s.lanes = *solver.lanes();
                    (
                        progress,
                        solver
                            .epochs()
                            .iter()
                            .zip(solver.nonces())
                            .map(|(&epoch, &nonce)| Solution { epoch, nonce })
                            .collect(),
                    )
                }
                Some(Job::Search(c, challenge, best, next)) => {
                    let end = next.saturating_add(batches).min(BATCHES);
                    c.search_best(challenge, best, *next..end);
                    *next = end;
                    (
                        Ok(if end == BATCHES {
                            Progress::Done
                        } else {
                            Progress::Working
                        }),
                        best.nonces()
                            .into_iter()
                            .map(|nonce| Solution { epoch: 0, nonce })
                            .collect(),
                    )
                }
            };
            s.solutions = solutions;
            progress
        })
    }

    fn snapshot() -> Snapshot {
        STATE.with_borrow(|s| Snapshot {
            solutions: s.solutions.clone(),
            lanes: s
                .lanes
                .iter()
                .map(|l| Lane {
                    nonce: l.nonce,
                    head: l.head,
                    best_nonce: l.best_nonce,
                    best_head: l.best_head,
                })
                .collect(),
            attempts: match &s.job {
                Some(Job::Solve(_, solver)) => solver.attempts(),
                Some(Job::Search(_, _, _, next)) => *next as u64 * LANES as u64,
                None => 0,
            },
            estimate: match &s.job {
                Some(Job::Search(_, _, best, _)) => best.estimate().unwrap_or(0.0),
                _ => 0.0,
            },
        })
    }

    fn semantics_version() -> u32 {
        ::soteria::SEMANTICS_VERSION
    }

    fn fingerprint() -> u64 {
        ::soteria::opcodes::FINGERPRINT
    }
}

fn prepare(input: ChallengeInput) -> Result<(Challenge, [u8; 32]), Failure> {
    let p = input.params;
    let m = p.mix;
    let params = ::soteria::gadgets::Params {
        gadgets: p.gadgets as usize,
        mix: ::soteria::gadgets::Mix {
            alu: m.alu,
            taps: m.taps,
            float: m.float,
            memory: m.memory,
            lanes: m.lanes,
            sha: m.sha,
        },
        scratchpad: p.scratchpad,
        threshold: p.threshold,
        solutions: p.solutions,
        chained: p.chained,
        fold: p.fold,
        fill: p.fill,
        block: p.block,
    };
    let challenge = ::soteria::input::validate(&params, &input.challenge).map_err(|e| match e {
        ::soteria::input::Error::InvalidParams => Failure::InvalidParams,
        ::soteria::input::Error::InvalidChallengeLength => Failure::InvalidChallengeLength,
    })?;
    Ok((Challenge::new(input.seed, params), challenge))
}

#[cfg(test)]
mod typed_tests;
