//! Typed WIT guest for verifying threshold and best-effort proofs.
#![cfg(target_arch = "wasm32")]

wit_bindgen::generate!({ path: "../../wit", world: "soteria-server" });
use crate::soteria::challenge::types::ChallengeInput;
use ::soteria::gadgets::Challenge;

struct Component;
export!(Component);

impl Guest for Component {
    fn verify(proof: ProofInput) -> Result<bool, Failure> {
        let (c, challenge) = prepare(proof.input)?;
        let proofs: Vec<_> = proof
            .solutions
            .into_iter()
            .map(|s| ::soteria::gadgets::Proof {
                epoch: s.epoch,
                nonce: s.nonce,
            })
            .collect();
        Ok(c.verify_proofs(&challenge, &proofs))
    }

    fn verify_best(proof: ProofInput) -> Result<f64, Failure> {
        let (c, challenge) = prepare(proof.input)?;
        if proof.solutions.iter().any(|s| s.epoch != 0) {
            return Ok(0.0);
        }
        let nonces: Vec<_> = proof.solutions.into_iter().map(|s| s.nonce).collect();
        Ok(c.verify_best(&challenge, &nonces).unwrap_or(0.0))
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
