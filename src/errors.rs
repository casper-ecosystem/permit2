//! Permit2 errors. Codes start at 38,000 so they do not collide with CEP-18
//! (60,001–60,003), CEP-2612 (36,000–36,001) or CEP-3009 (37,000–37,007).

use odra::prelude::*;

#[odra::odra_error]
pub enum Error {
    /// `now > deadline` (or `now > sig_deadline`).
    SignatureExpired = 38_000,
    /// The signature bytes are malformed, or do not sign the rebuilt digest.
    InvalidSignature = 38_001,
    /// The account hash of `public_key` is not `owner`.
    InvalidSigner = 38_002,
    /// The unordered nonce was already used.
    NonceAlreadyUsed = 38_003,
    /// The ordered allowance nonce does not match, or would not increase.
    InvalidNonce = 38_004,
    /// `now > allowance.expiration`.
    AllowanceExpired = 38_005,
    /// The transfer amount exceeds the stored allowance.
    InsufficientAllowance = 38_006,
    /// `requested_amount` exceeds the signed `amount`.
    AmountExceedsPermitted = 38_007,
    /// `invalidate_nonces` tried to skip more than 65,535 nonces, or
    /// `invalidate_unordered_nonces` got more than 256.
    ExcessiveInvalidation = 38_008,
}
