use super::helpers::*;
use crate::errors::Error;
use crate::events::PermittedTransfer;
use odra::casper_types::{bytesrepr::Bytes, U256};
use odra::prelude::*;
use odra_modules::cep18::errors::Error as Cep18Error;

const AMOUNT: u64 = 1_000;

fn amount() -> U256 {
    U256::from(AMOUNT)
}

#[test]
fn spender_pulls_signed_amount() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);

    f.submit_transfer(f.bob, &t, f.charlie, amount()).unwrap();

    assert_eq!(f.token.balance_of(&f.charlie), amount());
    assert_eq!(
        f.token.balance_of(&f.alice),
        U256::from(INITIAL_BALANCE - AMOUNT)
    );
    assert!(f.env.emitted_event(
        &f.permit2,
        PermittedTransfer {
            owner: f.alice,
            spender: f.bob,
            token: f.token.address(),
            to: f.charlie,
            amount: amount(),
            nonce: U256::zero(),
        }
    ));
}

#[test]
fn spender_may_pull_less_than_signed() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);

    f.submit_transfer(f.bob, &t, f.charlie, U256::from(400u64))
        .unwrap();

    assert_eq!(f.token.balance_of(&f.charlie), U256::from(400u64));
}

#[test]
fn requested_above_signed_amount_reverts() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount() + U256::one());

    assert_eq!(result, Err(Error::AmountExceedsPermitted.into()));
}

#[test]
fn nonce_cannot_be_reused() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    f.submit_transfer(f.bob, &t, f.charlie, amount()).unwrap();

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::NonceAlreadyUsed.into()));
}

#[test]
fn nonce_is_marked_used() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 60;
    let t = f.sign_transfer(f.bob, amount(), U256::from(258u64), deadline);
    f.submit_transfer(f.bob, &t, f.charlie, amount()).unwrap();

    assert!(f.permit2.is_nonce_used(f.alice, U256::from(258u64)));
    assert!(!f.permit2.is_nonce_used(f.alice, U256::from(2u64)));

    // Any other nonce is still usable, in any order.
    let t2 = f.sign_transfer(f.bob, amount(), U256::from(2u64), deadline);
    f.submit_transfer(f.bob, &t2, f.charlie, amount()).unwrap();
    assert!(f.permit2.is_nonce_used(f.alice, U256::from(2u64)));
}

#[test]
fn nonces_are_per_owner() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    f.submit_transfer(f.bob, &t, f.charlie, amount()).unwrap();

    assert!(f.permit2.is_nonce_used(f.alice, U256::zero()));
    assert!(!f.permit2.is_nonce_used(f.bob, U256::zero()));
}

#[test]
fn largest_nonce_is_usable() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::MAX, now_secs(&f.env) + 60);

    f.submit_transfer(f.bob, &t, f.charlie, amount()).unwrap();

    assert!(f.permit2.is_nonce_used(f.alice, U256::MAX));
}

#[test]
fn deadline_is_inclusive() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env));

    assert!(f.submit_transfer(f.bob, &t, f.charlie, amount()).is_ok());
}

#[test]
fn expired_signature_reverts() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) - 1);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::SignatureExpired.into()));
}

#[test]
fn deadline_is_measured_in_seconds() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 60;
    let t1 = f.sign_transfer(f.bob, amount(), U256::from(1u64), deadline);
    let t2 = f.sign_transfer(f.bob, amount(), U256::from(2u64), deadline);

    f.env.advance_block_time(59_000);
    assert!(f.submit_transfer(f.bob, &t1, f.charlie, amount()).is_ok());

    f.env.advance_block_time(2_000);
    let result = f.submit_transfer(f.bob, &t2, f.charlie, amount());
    assert_eq!(result, Err(Error::SignatureExpired.into()));
}

#[test]
fn other_spender_cannot_use_signature() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);

    let result = f.submit_transfer(f.charlie, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn tampered_amount_reverts() {
    let mut f = setup();
    let mut t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    t.amount = amount() * U256::from(2u64);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn tampered_token_reverts() {
    let mut f = setup();
    let other_token = deploy_token(&f.env);
    let mut t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    t.token = other_token.address();

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn public_key_must_belong_to_owner() {
    let mut f = setup();
    let mut t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    t.public_key = f.env.public_key(&f.bob);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSigner.into()));
}

#[test]
fn malformed_signature_reverts() {
    let mut f = setup();
    let mut t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    t.signature = Bytes::from(vec![1u8, 2, 3]);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn signature_is_bound_to_chain_name() {
    let mut f = setup();
    // `transfer_digest` signs for CHAIN_NAME; this deployment uses another chain.
    f.permit2 = deploy_permit2(&f.env, "casper:casper");
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn signature_is_bound_to_deployment() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    f.permit2 = deploy_permit2(&f.env, CHAIN_NAME);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn token_failure_reverts_and_keeps_nonce_unused() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    f.token.approve(&f.permit2.address(), &U256::zero());
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);

    let result = f.submit_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Cep18Error::InsufficientAllowance.into()));
    assert!(!f.permit2.is_nonce_used(f.alice, U256::zero()));
}

#[test]
fn owner_as_recipient_is_rejected_by_token() {
    let mut f = setup();
    let t = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);

    let result = f.submit_transfer(f.bob, &t, f.alice, amount());

    assert_eq!(result, Err(Cep18Error::CannotTargetSelfUser.into()));
}

#[test]
fn secp256k1_owner_can_sign_transfers() {
    let mut f = setup();
    let (secret_key, public_key) = secp256k1_keypair();
    let owner = Address::from(public_key.clone());
    f.token.mint(&owner, &amount());
    f.token
        .force_approve(&owner, &f.permit2.address(), &U256::MAX);

    let deadline = now_secs(&f.env) + 60;
    let digest = transfer_digest(
        f.permit2.address(),
        f.token.address(),
        amount(),
        f.bob,
        U256::zero(),
        deadline,
    );
    let t = SignedTransfer {
        token: f.token.address(),
        amount: amount(),
        nonce: U256::zero(),
        deadline,
        owner,
        public_key: public_key.clone(),
        signature: sign_with(&secret_key, &public_key, digest),
    };

    f.submit_transfer(f.bob, &t, f.charlie, amount()).unwrap();

    assert_eq!(f.token.balance_of(&f.charlie), amount());
    assert_eq!(f.token.balance_of(&owner), U256::zero());
}
