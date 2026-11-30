use super::*;
fn input() -> ChallengeInput {
    ChallengeInput {
        seed: 21,
        challenge: vec![8; 32],
        params: soteria::challenge::types::Params {
            gadgets: 8,
            mix: soteria::challenge::types::Mix {
                alu: 8,
                taps: 3,
                float: 2,
                memory: 3,
                lanes: 2,
                sha: 1,
            },
            scratchpad: 256,
            threshold: 1 << 27,
            solutions: 3,
            chained: false,
            fold: true,
            fill: true,
            block: 8,
        },
    }
}
#[test]
fn stepped_solve_matches_vm_and_lane_progress() {
    for chained in [false, true] {
        let mut input = input();
        input.params.chained = chained;
        let (c, challenge) = prepare(input.clone()).unwrap();
        let mut solver = Solver::new(&c, &challenge);
        Component::start_solve(input).unwrap();
        assert_eq!(Component::step(0), Ok(Progress::Working));
        for _ in 0..10000 {
            let status = Component::step(1).unwrap();
            let expected = solver.step(&c, 1);
            let snapshot = Component::snapshot();
            assert_eq!(nonces(&snapshot), solver.nonces());
            assert_eq!(snapshot.attempts, solver.attempts());
            assert_eq!(
                snapshot
                    .solutions
                    .iter()
                    .map(|s| s.epoch)
                    .collect::<Vec<_>>(),
                solver.epochs()
            );
            assert_eq!(snapshot.lanes.len(), LANES);
            for (a, b) in snapshot.lanes.iter().zip(solver.lanes()) {
                assert_eq!(
                    (a.nonce, a.head, a.best_nonce, a.best_head),
                    (b.nonce, b.head, b.best_nonce, b.best_head)
                );
            }
            assert_eq!(snapshot.estimate, 0.0);
            if status == Progress::Done {
                assert!(matches!(expected, VmProgress::Done));
                assert_eq!(Some(nonces(&snapshot)), c.solve(&challenge, 10000));
                assert!(c.verify(&challenge, &nonces(&snapshot)));
                assert_eq!(Component::step(3), Ok(Progress::Done));
                break;
            }
        }
        assert_eq!(Component::snapshot().solutions.len(), 3);
    }
}
#[test]
fn stepped_search_matches_best_and_credit() {
    let input = input();
    let (c, ch) = prepare(input.clone()).unwrap();
    Component::start_search(input, 16).unwrap();
    assert_eq!(Component::snapshot().estimate, 0.0);
    for _ in 0..10 {
        assert_eq!(Component::step(10), Ok(Progress::Working));
    }
    let mut best = Best::new(16);
    c.search_best(&ch, &mut best, 0..100);
    let snap = Component::snapshot();
    assert_eq!(nonces(&snap), best.nonces());
    assert_eq!(Some(snap.estimate), best.estimate());
    assert_eq!(Some(snap.estimate), c.verify_best(&ch, &nonces(&snap)));
    assert!(snap.lanes.iter().all(|l| l.head == u32::MAX));
}
#[test]
fn failed_starts_clear_job_and_snapshot() {
    for kind in 0..5 {
        Component::start_solve(input()).unwrap();
        Component::step(2).unwrap();
        let mut bad = input();
        let result = match kind {
            0 => {
                bad.challenge.pop();
                Component::start_solve(bad)
            }
            1 => {
                bad.params.block = 1;
                Component::start_solve(bad)
            }
            2 => Component::start_search(bad, 0),
            3 => Component::start_search(bad, 33),
            _ => Component::start_search(bad, 1),
        };
        assert_eq!(
            result,
            Err(if kind == 0 {
                Failure::InvalidChallengeLength
            } else {
                Failure::InvalidParams
            })
        );
        assert_eq!(Component::step(1), Err(Failure::NoJob));
        let snap = Component::snapshot();
        assert!(nonces(&snap).is_empty());
        assert_eq!(snap.estimate, 0.0);
        assert!(snap.lanes.iter().all(|l| l.head == u32::MAX));
    }
}
#[test]
fn exhausted_search_reports_done_without_wrapping() {
    Component::start_search(input(), 2).unwrap();
    STATE.with_borrow_mut(|s| {
        if let Some(Job::Search(_, _, _, next)) = &mut s.job {
            *next = BATCHES;
        }
    });
    assert_eq!(Component::step(u32::MAX), Ok(Progress::Done));
    assert_eq!(Component::fingerprint(), ::soteria::opcodes::FINGERPRINT);
}

fn nonces(snapshot: &Snapshot) -> Vec<u32> {
    snapshot.solutions.iter().map(|s| s.nonce).collect()
}

#[test]
fn attempts_count_actual_work_and_reset() {
    let mut input = input();
    input.params.threshold = u32::MAX;
    input.params.gadgets = 0;
    Component::start_solve(input.clone()).unwrap();
    assert_eq!(Component::snapshot().attempts, 0);
    assert_eq!(Component::step(32), Ok(Progress::Done));
    assert_eq!(Component::snapshot().attempts, 12);
    assert!(Component::snapshot().solutions.iter().all(|s| s.epoch == 0));
    assert_eq!(Component::step(32), Ok(Progress::Done));
    assert_eq!(Component::snapshot().attempts, 12);
    Component::start_search(input, 2).unwrap();
    assert!(Component::snapshot().solutions.is_empty());
    assert_eq!(Component::snapshot().attempts, 0);
    assert_eq!(Component::step(2), Ok(Progress::Working));
    assert_eq!(Component::snapshot().attempts, 8);
    assert!(Component::snapshot().solutions.iter().all(|s| s.epoch == 0));
    STATE.with_borrow_mut(|s| {
        if let Some(Job::Search(_, _, _, next)) = s.job.as_mut() {
            *next = BATCHES - 1;
        }
    });
    assert_eq!(Component::step(32), Ok(Progress::Done));
    assert_eq!(Component::snapshot().attempts, 1u64 << 32);
    assert_eq!(Component::step(32), Ok(Progress::Done));
    assert_eq!(Component::snapshot().attempts, 1u64 << 32);
    set(None);
    assert_eq!(Component::snapshot().attempts, 0);
    assert!(Component::snapshot().solutions.is_empty());
    assert_eq!(Component::semantics_version(), ::soteria::SEMANTICS_VERSION);
}
