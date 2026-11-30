use super::*;
fn input() -> ChallengeInput {
    ChallengeInput {
        seed: 11,
        challenge: vec![4; 32],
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
            threshold: 1 << 26,
            solutions: 2,
            chained: true,
            fold: true,
            fill: true,
            block: 8,
        },
    }
}
#[test]
fn typed_verify_accepts_solution_and_rejects_wrong_proof() {
    let input = input();
    let (c, ch) = prepare(input.clone()).unwrap();
    let nonces = c.solve(&ch, 10000).unwrap();
    assert_eq!(
        Component::verify(ProofInput {
            input: input.clone(),
            solutions: solutions(nonces.clone())
        }),
        Ok(true)
    );
    let mut bad = solutions(nonces.clone());
    bad[1].nonce = (0..10_000)
        .find(|&nonce| !c.verify(&ch, &[nonces[0], nonce]))
        .expect("a nonce that fails the threshold");
    assert_eq!(
        Component::verify(ProofInput {
            input: input.clone(),
            solutions: bad
        }),
        Ok(false)
    );
    let mut other_input = input.clone();
    other_input.seed += 1;
    assert_eq!(
        Component::verify(ProofInput {
            input: other_input,
            solutions: solutions(nonces)
        }),
        Ok(false)
    );
    assert_eq!(
        Component::verify(ProofInput {
            input,
            solutions: vec![]
        }),
        Ok(false)
    );
}
#[test]
fn typed_best_matches_vm_and_rejects_duplicate_or_excess_nonces() {
    let input = input();
    let (c, ch) = prepare(input.clone()).unwrap();
    let mut best = ::soteria::best::Best::new(16);
    c.search_best(&ch, &mut best, 0..64);
    assert_eq!(
        Component::verify_best(ProofInput {
            input: input.clone(),
            solutions: solutions(best.nonces())
        }),
        Ok(best.estimate().unwrap())
    );
    let mut epoch_proof = ProofInput {
        input: input.clone(),
        solutions: solutions(best.nonces()),
    };
    epoch_proof.solutions[0].epoch = 1;
    assert_eq!(Component::verify_best(epoch_proof.clone()), Ok(0.0));
    epoch_proof.solutions[0].epoch = 0;
    assert_eq!(
        Component::verify_best(epoch_proof),
        Ok(best.estimate().unwrap())
    );
    for nonces in [vec![], vec![1], vec![1, 1], (0..33).collect()] {
        assert_eq!(
            Component::verify_best(ProofInput {
                input: input.clone(),
                solutions: solutions(nonces)
            }),
            Ok(0.0)
        );
    }
}
#[test]
fn invalid_inputs_return_typed_errors_from_both_verifiers() {
    for length in [0, 31, 33] {
        let mut input = input();
        input.challenge.resize(length, 0);
        let proof = ProofInput {
            input,
            solutions: vec![],
        };
        assert_eq!(
            Component::verify(proof.clone()),
            Err(Failure::InvalidChallengeLength)
        );
        assert_eq!(
            Component::verify_best(proof),
            Err(Failure::InvalidChallengeLength)
        );
    }
    let mut input = input();
    input.params.mix.sha = u32::MAX;
    let proof = ProofInput {
        input,
        solutions: vec![],
    };
    assert_eq!(
        Component::verify(proof.clone()),
        Err(Failure::InvalidParams)
    );
    assert_eq!(Component::verify_best(proof), Err(Failure::InvalidParams));
    assert_eq!(Component::fingerprint(), ::soteria::opcodes::FINGERPRINT);
}

fn solutions(nonces: Vec<u32>) -> Vec<soteria::challenge::types::Solution> {
    nonces
        .into_iter()
        .map(|nonce| soteria::challenge::types::Solution { epoch: 0, nonce })
        .collect()
}

#[test]
fn epoch_proofs_match_vm_and_best_rejects_nonzero_epochs() {
    let mut input = input();
    input.seed = 7;
    input.challenge = vec![9; 32];
    input.params.gadgets = 0;
    input.params.threshold = 1 << 28;
    input.params.solutions = 1;
    let (c, ch) = prepare(input.clone()).unwrap();
    let nonce = (0..10_000)
        .find(|&nonce| {
            c.verify_proofs(&ch, &[::soteria::gadgets::Proof { epoch: 1, nonce }])
                && !c.verify_proofs(&ch, &[::soteria::gadgets::Proof { epoch: 0, nonce }])
        })
        .expect("epoch-specific proof");
    let mut proof = ProofInput {
        input,
        solutions: vec![soteria::challenge::types::Solution { epoch: 1, nonce }],
    };
    assert_eq!(Component::verify(proof.clone()), Ok(true));
    assert_eq!(Component::verify_best(proof.clone()), Ok(0.0));
    proof.solutions[0].epoch = 0;
    assert_eq!(Component::verify(proof), Ok(false));
    assert_eq!(Component::semantics_version(), ::soteria::SEMANTICS_VERSION);
}

#[test]
fn invalid_parameter_boundaries_are_errors_from_both_verifiers() {
    for kind in 0..10 {
        let mut input = input();
        match kind {
            0 => input.params.scratchpad = 300,
            1 => input.params.scratchpad = 128,
            2 => input.params.threshold = 0,
            3 => input.params.solutions = 0,
            4 => input.params.solutions = ::soteria::input::MAX_SOLUTIONS + 1,
            5 => input.params.gadgets = ::soteria::input::MAX_GADGETS as u32 + 1,
            6 => input.params.block = 1,
            7 => input.params.block = 32,
            8 => {
                input.params.mix = soteria::challenge::types::Mix {
                    alu: 0,
                    taps: 0,
                    float: 0,
                    memory: 0,
                    lanes: 0,
                    sha: 0,
                }
            }
            _ => input.params.scratchpad = ::soteria::MEM_SIZE as u32 * 2,
        }
        let proof = ProofInput {
            input,
            solutions: vec![],
        };
        assert_eq!(
            Component::verify(proof.clone()),
            Err(Failure::InvalidParams)
        );
        assert_eq!(Component::verify_best(proof), Err(Failure::InvalidParams));
    }
}
