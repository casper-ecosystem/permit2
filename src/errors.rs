//! Permit2 errors. The range is clear of every error in odra-modules.

use odra::prelude::*;

#[odra::odra_error]
pub enum Error {
    /// `now > deadline` (or `now > sig_deadline`).
    SignatureExpired = 40_500,
    /// The signature bytes are malformed, or do not sign the rebuilt digest.
    InvalidSignature = 40_501,
    /// The account hash of `public_key` is not `owner`.
    InvalidSigner = 40_502,
    /// The unordered nonce was already used.
    NonceAlreadyUsed = 40_503,
    /// The ordered allowance nonce does not match, or would not increase.
    InvalidNonce = 40_504,
    /// `now > allowance.expiration`.
    AllowanceExpired = 40_505,
    /// The transfer amount exceeds the stored allowance.
    InsufficientAllowance = 40_506,
    /// `requested_amount` exceeds the signed `amount`.
    AmountExceedsPermitted = 40_507,
    /// `invalidate_nonces` tried to skip more than 65,535 nonces, or
    /// `invalidate_unordered_nonces` got more than 256.
    ExcessiveInvalidation = 40_508,
}
