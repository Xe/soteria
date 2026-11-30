//! Shared validation for typed challenge inputs, before constructing a VM.
use crate::gadgets::Params;
use crate::MEM_SIZE;

pub const MAX_GADGETS: usize = 4096;
pub const MAX_SOLUTIONS: u32 = 256;
pub const MAX_WEIGHT: u32 = 1 << 16;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidParams,
    InvalidChallengeLength,
}

pub fn validate(params: &Params, challenge: &[u8]) -> Result<[u8; 32], Error> {
    let challenge = challenge
        .try_into()
        .map_err(|_| Error::InvalidChallengeLength)?;
    let m = params.mix;
    let weights = [m.alu, m.taps, m.float, m.memory, m.lanes, m.sha];
    if params.gadgets > MAX_GADGETS
        || weights.iter().any(|&w| w > MAX_WEIGHT)
        || weights.iter().all(|&w| w == 0)
        || !params.scratchpad.is_power_of_two()
        || !(256..=MEM_SIZE as u32).contains(&params.scratchpad)
        || params.threshold == 0
        || !(1..=MAX_SOLUTIONS).contains(&params.solutions)
        || !matches!(params.block, 0 | 2..=31)
    {
        return Err(Error::InvalidParams);
    }
    Ok(challenge)
}
