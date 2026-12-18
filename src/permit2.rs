//! Uniswap Permit2 ported to CEP-18 tokens on Casper. Owners approve this contract
//! once per token, then give spenders access in one of two ways:
//! - Signature transfers (`permit_transfer_from`, `permit_witness_transfer_from`):
//!   a single-use EIP-712 signature moves tokens directly. Unordered nonces.
//! - Allowances (`approve`, `permit`, `transfer_from`): an expiring per-spender
//!   allowance, set by a direct call or a signed `PermitSingle`. Ordered nonces.
//!
//! The deployer becomes the contract admin. "Admin" always means the Permit2
//! administrator; "owner" always means a token owner. The admin role is backed
//! by Odra's `Ownable2Step`, so its events and errors still say "owner".
//! Only the admin can pause. While paused, transfers and new allowances revert
//! with `UnpausedRequired`; revocations (`lockdown`, `invalidate_nonces`,
//! `invalidate_unordered_nonces`) keep working so token owners can protect
//! themselves during an incident. As in Uniswap, `lockdown` keeps the permit
//! nonce: to revoke a spender fully, call `invalidate_nonces` first, then
//! `lockdown`.
use crate::eip712::{
    self, PermitDetails, PermitSingle, PermitTransferFrom, PermitWitnessTransferFrom,
    TokenPermissions,
};
use crate::errors::Error;
use crate::events::{
    AllowanceTransfer, Approval, Lockdown, NonceInvalidation, Permit, PermittedTransfer,
    PermittedWitnessTransfer, UnorderedNonceInvalidation,
};
use crate::types::{PackedAllowance, TokenSpenderPair};
use casper_eip_712::{hash_typed_data, DomainSeparator};
use odra::casper_types::{
    bytesrepr::{Bytes, FromBytes},
    crypto::Signature,
    PublicKey, U256,
};
use odra::named_keys::{compound_key_value_storage, single_value_storage};
use odra::prelude::*;
use odra::ContractRef;
use odra_modules::access::Ownable2Step;
use odra_modules::cep96::{Cep96, Cep96ContractMetadata};
use odra_modules::security::Pauseable;

/// The only CEP-18 entry point Permit2 calls. Argument names match Odra's
/// `Cep18::transfer_from` and the reference CEP-18 build.
#[odra::external_contract]
pub trait Cep18Token {
    fn transfer_from(&mut self, owner: &Address, recipient: &Address, amount: &U256);
}

/// Most nonces `invalidate_nonces` may skip in one call.
const MAX_NONCE_INVALIDATION: u64 = 65_535;

/// Most nonces `invalidate_unordered_nonces` takes in one call, so it stays
/// within gas limits. One Uniswap mask cancels at most this many.
pub const MAX_UNORDERED_NONCE_INVALIDATION: usize = 256;

/// Named keys, so off-chain readers can query state without Odra's layout.
/// `used_nonces` is a dictionary keyed by
/// `hex(blake2b(owner.to_bytes() ‖ nonce.to_bytes()))`.
const CHAIN_NAME_KEY: &str = "chain_name";
const USED_NONCES_KEY: &str = "used_nonces";

single_value_storage!(
    Permit2ChainNameStorage,
    String,
    CHAIN_NAME_KEY,
    ExecutionError::KeyNotFound
);

compound_key_value_storage!(
    Permit2UsedNoncesStorage,
    USED_NONCES_KEY,
    Address,
    U256,
    bool
);

#[odra::module(
    events = [
        Approval,
        Permit,
        AllowanceTransfer,
        PermittedTransfer,
        PermittedWitnessTransfer,
        UnorderedNonceInvalidation,
        NonceInvalidation,
        Lockdown
    ],
    errors = Error
)]
pub struct Permit2 {
    /// CAIP-2 chain name used in the EIP-712 domain.
    chain_name: SubModule<Permit2ChainNameStorage>,
    /// Unordered signature nonces: `(owner, nonce) -> used`. Single-use.
    used_nonces: SubModule<Permit2UsedNoncesStorage>,
    /// `(owner, token, spender) -> allowance`.
    allowances: Mapping<(Address, Address, Address), PackedAllowance>,
    /// The contract admin, transferred in two steps. Only the admin can pause.
    admin: SubModule<Ownable2Step>,
    /// Emergency stop for transfers and new allowances.
    pauseable: SubModule<Pauseable>,
    /// CEP-96 contract metadata, fixed at `init`.
    metadata: SubModule<Cep96>,
}

#[odra::module]
impl Permit2 {
    delegate! {
        to self.pauseable {
            /// Whether the contract is paused.
            fn is_paused(&self) -> bool;
        }

        to self.metadata {
            /// CEP-96: name, description, icon, and URI of the project.
            fn contract_name(&self) -> Option<String>;
            fn contract_description(&self) -> Option<String>;
            fn contract_icon_uri(&self) -> Option<String>;
            fn contract_project_uri(&self) -> Option<String>;
        }
    }

    /// Stores the CAIP-2 chain name, e.g. `casper:casper-test`, makes the
    /// caller the contract admin, and stores the CEP-96 metadata.
    pub fn init(
        &mut self,
        chain_name: String,
        contract_name: Option<String>,
        contract_description: Option<String>,
        contract_icon_uri: Option<String>,
        contract_project_uri: Option<String>,
    ) {
        self.chain_name.set(chain_name);
        self.used_nonces.init();
        let installer = self.env().caller();
        self.admin.init(installer);
        self.metadata.init(
            contract_name,
            contract_description,
            contract_icon_uri,
            contract_project_uri,
        );
    }

    /// The active contract admin, the only account that can pause and unpause.
    pub fn get_admin(&self) -> Address {
        self.admin.get_owner()
    }

    /// The account offered the admin role that has not accepted it yet.
    pub fn get_pending_admin(&self) -> Option<Address> {
        self.admin.get_pending_owner()
    }

    /// Admin only. Offers the admin role to `new_admin`, replacing any pending
    /// offer. The caller stays admin until `new_admin` calls `accept_admin`.
    pub fn transfer_admin(&mut self, new_admin: Address) {
        self.admin.transfer_ownership(&new_admin);
    }

    /// Pending admin only. Completes the transfer started by `transfer_admin`.
    pub fn accept_admin(&mut self) {
        self.admin.accept_ownership();
    }

    /// Admin only. Stops transfers and new allowances. Reverts with
    /// `UnpausedRequired` if already paused.
    pub fn pause(&mut self) {
        self.assert_admin();
        self.pauseable.pause();
    }

    /// Admin only. Resumes normal operation. Reverts with `PausedRequired` if
    /// not paused.
    pub fn unpause(&mut self) {
        self.assert_admin();
        self.pauseable.unpause();
    }

    /// The CAIP-2 chain name stored at `init` and signed in every EIP-712 domain.
    pub fn chain_name(&self) -> String {
        self.chain_name.get()
    }

    /// The EIP-712 domain separator, for SDKs to check their digests against.
    pub fn domain_separator(&self) -> Bytes {
        Bytes::from(self.domain().separator_hash().to_vec())
    }

    /// Signature transfer: moves `requested_amount` of `token` from `owner` to `to`.
    /// The signature authorizes `amount` for the caller as spender. `nonce` is unordered
    /// and single-use; `deadline` is in seconds and inclusive.
    #[allow(clippy::too_many_arguments)]
    pub fn permit_transfer_from(
        &mut self,
        token: Address,
        amount: U256,
        nonce: U256,
        deadline: u64,
        owner: Address,
        public_key: PublicKey,
        signature: Bytes,
        to: Address,
        requested_amount: U256,
    ) {
        self.pauseable.require_not_paused();
        if requested_amount > amount {
            self.env().revert(Error::AmountExceedsPermitted);
        }
        self.require_not_expired(deadline);
        self.use_unordered_nonce(owner, nonce);

        let spender = self.env().caller();
        let message = PermitTransferFrom {
            permitted: TokenPermissions { token, amount },
            spender,
            nonce,
            deadline,
        };
        let digest = hash_typed_data(&self.domain(), &message);
        self.verify_signer(owner, &public_key, &signature, digest);

        self.env().emit_event(PermittedTransfer {
            owner,
            spender,
            token,
            to,
            amount: requested_amount,
            nonce,
        });
        Cep18TokenContractRef::new(self.env(), token).transfer_from(&owner, &to, &requested_amount);
    }

    /// Signature transfer with a typed witness.
    /// Like `permit_transfer_from`, but the signature also covers `witness`, the
    /// `hashStruct` of an application-defined value, and `witness_type_string`, which
    /// is appended to the `PermitWitnessTransferFrom` stub to form the signed type
    /// (`"<Type> witness)<Type>(...)TokenPermissions(...)"`). The string is not parsed
    /// here: a string that was not signed fails with `InvalidSignature`. Shares the
    /// unordered nonce space with `permit_transfer_from`.
    #[allow(clippy::too_many_arguments)]
    pub fn permit_witness_transfer_from(
        &mut self,
        token: Address,
        amount: U256,
        nonce: U256,
        deadline: u64,
        owner: Address,
        public_key: PublicKey,
        signature: Bytes,
        to: Address,
        requested_amount: U256,
        witness: [u8; 32],
        witness_type_string: String,
    ) {
        self.pauseable.require_not_paused();
        if requested_amount > amount {
            self.env().revert(Error::AmountExceedsPermitted);
        }
        self.require_not_expired(deadline);
        self.use_unordered_nonce(owner, nonce);

        let spender = self.env().caller();
        let message = PermitWitnessTransferFrom {
            permitted: TokenPermissions { token, amount },
            spender,
            nonce,
            deadline,
            witness,
            witness_type_string,
        };
        let digest = eip712::hash_witness_typed_data(&self.domain(), &message);
        self.verify_signer(owner, &public_key, &signature, digest);

        self.env().emit_event(PermittedWitnessTransfer {
            owner,
            spender,
            token,
            to,
            amount: requested_amount,
            nonce,
            witness,
        });
        Cep18TokenContractRef::new(self.env(), token).transfer_from(&owner, &to, &requested_amount);
    }

    /// Whether `owner` has already used unordered nonce `nonce`.
    pub fn is_nonce_used(&self, owner: Address, nonce: U256) -> bool {
        self.used_nonces.get_or_default(&owner, &nonce)
    }

    /// Marks each of the caller's unordered `nonces` used, so signatures carrying
    /// them can no longer be submitted. Nonces already used are skipped. At most
    /// 256 per call.
    pub fn invalidate_unordered_nonces(&mut self, nonces: Vec<U256>) {
        if nonces.len() > MAX_UNORDERED_NONCE_INVALIDATION {
            self.env().revert(Error::ExcessiveInvalidation);
        }
        let owner = self.env().caller();
        let mut invalidated = Vec::new();
        for nonce in nonces {
            if !self.used_nonces.get_or_default(&owner, &nonce) {
                self.used_nonces.set(&owner, &nonce, true);
                invalidated.push(nonce);
            }
        }
        if !invalidated.is_empty() {
            self.env().emit_event(UnorderedNonceInvalidation {
                owner,
                nonces: invalidated,
            });
        }
    }

    /// Sets the caller's allowance for `spender` on `token`. Keeps the permit nonce.
    /// `expiration` is in seconds and inclusive; `0` means the current block only.
    pub fn approve(&mut self, token: Address, spender: Address, amount: U256, expiration: u64) {
        self.pauseable.require_not_paused();
        let owner = self.env().caller();
        let key = (owner, token, spender);
        let expiration = self.effective_expiration(expiration);
        let mut allowed = self.allowances.get_or_default(&key);
        allowed.amount = amount;
        allowed.expiration = expiration;
        self.allowances.set(&key, allowed);
        self.env().emit_event(Approval {
            owner,
            token,
            spender,
            amount,
            expiration,
        });
    }

    /// Sets an allowance from `owner`'s signed `PermitSingle`. Anyone may submit.
    /// `nonce` must equal the stored nonce, which is then incremented.
    #[allow(clippy::too_many_arguments)]
    pub fn permit(
        &mut self,
        owner: Address,
        public_key: PublicKey,
        signature: Bytes,
        token: Address,
        spender: Address,
        amount: U256,
        expiration: u64,
        nonce: u64,
        sig_deadline: u64,
    ) {
        self.pauseable.require_not_paused();
        self.require_not_expired(sig_deadline);

        let key = (owner, token, spender);
        let mut allowed = self.allowances.get_or_default(&key);
        if nonce != allowed.nonce {
            self.env().revert(Error::InvalidNonce);
        }
        let Some(next_nonce) = nonce.checked_add(1) else {
            self.env().revert(Error::InvalidNonce)
        };

        let message = PermitSingle {
            details: PermitDetails {
                token,
                amount,
                expiration,
                nonce,
            },
            spender,
            sig_deadline,
        };
        let digest = hash_typed_data(&self.domain(), &message);
        self.verify_signer(owner, &public_key, &signature, digest);

        let expiration = self.effective_expiration(expiration);
        allowed.amount = amount;
        allowed.expiration = expiration;
        allowed.nonce = next_nonce;
        self.allowances.set(&key, allowed);
        self.env().emit_event(Permit {
            owner,
            token,
            spender,
            amount,
            expiration,
            nonce,
        });
    }

    /// Allowance transfer: the caller spends its allowance from `owner`.
    pub fn transfer_from(&mut self, owner: Address, to: Address, amount: U256, token: Address) {
        self.pauseable.require_not_paused();
        let spender = self.env().caller();
        let key = (owner, token, spender);
        let mut allowed = self.allowances.get_or_default(&key);
        if self.env().get_block_time_secs() > allowed.expiration {
            self.env().revert(Error::AllowanceExpired);
        }
        if allowed.amount != U256::MAX {
            if amount > allowed.amount {
                self.env().revert(Error::InsufficientAllowance);
            }
            allowed.amount -= amount;
            self.allowances.set(&key, allowed);
        }
        self.env().emit_event(AllowanceTransfer {
            owner,
            spender,
            token,
            to,
            amount,
        });
        Cep18TokenContractRef::new(self.env(), token).transfer_from(&owner, &to, &amount);
    }

    /// Amount, expiration and next permit nonce for `(owner, token, spender)`.
    pub fn allowance(&self, owner: Address, token: Address, spender: Address) -> PackedAllowance {
        self.allowances.get_or_default(&(owner, token, spender))
    }

    /// Sets the caller's allowance amount to zero for each `(token, spender)`.
    /// As in Uniswap, the permit nonce and expiration are unchanged, so an unused
    /// signed `PermitSingle` still restores the allowance until its `sig_deadline`.
    /// To revoke fully, first call `invalidate_nonces` past the highest nonce
    /// signed for the pair, then `lockdown`.
    pub fn lockdown(&mut self, approvals: Vec<TokenSpenderPair>) {
        let owner = self.env().caller();
        for TokenSpenderPair { token, spender } in approvals {
            let key = (owner, token, spender);
            let mut allowed = self.allowances.get_or_default(&key);
            allowed.amount = U256::zero();
            self.allowances.set(&key, allowed);
            self.env().emit_event(Lockdown {
                owner,
                token,
                spender,
            });
        }
    }

    /// Moves the caller's permit nonce for `(token, spender)` forward to `new_nonce`,
    /// so signed permits with lower nonces can never be used. At most 65,535 per call.
    pub fn invalidate_nonces(&mut self, token: Address, spender: Address, new_nonce: u64) {
        let owner = self.env().caller();
        let key = (owner, token, spender);
        let mut allowed = self.allowances.get_or_default(&key);
        let old_nonce = allowed.nonce;
        if new_nonce <= old_nonce {
            self.env().revert(Error::InvalidNonce);
        }
        if new_nonce - old_nonce > MAX_NONCE_INVALIDATION {
            self.env().revert(Error::ExcessiveInvalidation);
        }
        allowed.nonce = new_nonce;
        self.allowances.set(&key, allowed);
        self.env().emit_event(NonceInvalidation {
            owner,
            token,
            spender,
            new_nonce,
            old_nonce,
        });
    }
}

impl Permit2 {
    /// Reverts with `CallerNotTheOwner` unless the caller is the contract admin.
    fn assert_admin(&self) {
        self.admin.assert_owner(&self.env().caller());
    }

    /// Uniswap semantics: an expiration of `0` means "now".
    fn effective_expiration(&self, expiration: u64) -> u64 {
        if expiration == 0 {
            self.env().get_block_time_secs()
        } else {
            expiration
        }
    }

    /// Marks `nonce` used for `owner`, reverting if it already is.
    fn use_unordered_nonce(&mut self, owner: Address, nonce: U256) {
        if self.used_nonces.get_or_default(&owner, &nonce) {
            self.env().revert(Error::NonceAlreadyUsed);
        }
        self.used_nonces.set(&owner, &nonce, true);
    }

    fn domain(&self) -> DomainSeparator {
        eip712::domain_separator(self.chain_name.get(), self.env().self_address())
    }

    /// Reverts with `SignatureExpired` once `now > deadline` (seconds).
    fn require_not_expired(&self, deadline: u64) {
        if self.env().get_block_time_secs() > deadline {
            self.env().revert(Error::SignatureExpired);
        }
    }

    /// Reverts unless `public_key` belongs to `owner` and signed `digest`.
    fn verify_signer(
        &self,
        owner: Address,
        public_key: &PublicKey,
        signature: &Bytes,
        digest: [u8; 32],
    ) {
        if Address::from(public_key.clone()) != owner {
            self.env().revert(Error::InvalidSigner);
        }
        // Parse first so malformed bytes get our error, not Odra's generic one.
        if Signature::from_bytes(signature.as_slice()).is_err() {
            self.env().revert(Error::InvalidSignature);
        }
        let message = Bytes::from(digest.to_vec());
        if !self.env().verify_signature(&message, signature, public_key) {
            self.env().revert(Error::InvalidSignature);
        }
    }
}
