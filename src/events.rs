use odra::casper_types::U256;
use odra::prelude::*;

/// `owner` set an allowance directly with `approve`.
#[odra::event]
pub struct Approval {
    pub owner: Address,
    pub token: Address,
    pub spender: Address,
    pub amount: U256,
    pub expiration: u64,
}

/// A signed `PermitSingle` set an allowance.
#[odra::event]
pub struct Permit {
    pub owner: Address,
    pub token: Address,
    pub spender: Address,
    pub amount: U256,
    pub expiration: u64,
    pub nonce: u64,
}

/// An allowance transfer moved tokens; lets indexers skip joining token events
/// and track the remaining allowance.
#[odra::event]
pub struct AllowanceTransfer {
    pub owner: Address,
    pub spender: Address,
    pub token: Address,
    pub to: Address,
    pub amount: U256,
}

/// A signature transfer moved tokens; lets indexers skip joining token events.
#[odra::event]
pub struct PermittedTransfer {
    pub owner: Address,
    pub spender: Address,
    pub token: Address,
    pub to: Address,
    pub amount: U256,
    pub nonce: U256,
}

/// A signature transfer with a typed witness moved tokens. `witness` is the
/// `hashStruct` of the witness value the owner signed.
#[odra::event]
pub struct PermittedWitnessTransfer {
    pub owner: Address,
    pub spender: Address,
    pub token: Address,
    pub to: Address,
    pub amount: U256,
    pub nonce: U256,
    pub witness: [u8; 32],
}

/// `owner` cancelled unordered nonces with `invalidate_unordered_nonces`;
/// `nonces` lists only those this call newly marked used.
#[odra::event]
pub struct UnorderedNonceInvalidation {
    pub owner: Address,
    pub nonces: Vec<U256>,
}

/// `owner` skipped allowance nonces with `invalidate_nonces`.
#[odra::event]
pub struct NonceInvalidation {
    pub owner: Address,
    pub token: Address,
    pub spender: Address,
    pub new_nonce: u64,
    pub old_nonce: u64,
}

/// `owner` zeroed an allowance with `lockdown`.
#[odra::event]
pub struct Lockdown {
    pub owner: Address,
    pub token: Address,
    pub spender: Address,
}
