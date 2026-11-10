use odra::casper_types::U256;
use odra::prelude::*;

/// Allowance for one `(owner, token, spender)`. `U256::MAX` is unlimited.
#[odra::odra_type]
#[derive(Default)]
pub struct PackedAllowance {
    pub amount: U256,
    /// Last valid second (inclusive).
    pub expiration: u64,
    /// Next nonce a `permit` signature must use.
    pub nonce: u64,
}

/// One entry in a `lockdown` call.
#[odra::odra_type]
pub struct TokenSpenderPair {
    pub token: Address,
    pub spender: Address,
}
