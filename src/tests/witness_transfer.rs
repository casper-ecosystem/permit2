use super::helpers::*;
use crate::errors::Error;
use crate::events::{PermittedTransfer, PermittedWitnessTransfer};
use odra::casper_types::U256;
use odra::prelude::*;
use odra_modules::cep18::errors::Error as Cep18Error;

const AMOUNT: u64 = 1_000;

fn amount() -> U256 {
    U256::from(AMOUNT)
}

fn witness(f: &Fixture) -> [u8; 32] {
    test_witness(f.charlie, U256::from(42u64))
}

#[test]
fn spender_pulls_with_witness() {
    let mut f = setup();
    let w = witness(&f);
    let t = f.sign_witness_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60, w);

    f.submit_witness_transfer(f.bob, &t, f.charlie, amount())
        .unwrap();

    assert_eq!(f.token.balance_of(&f.charlie), amount());
    assert_eq!(
        f.token.balance_of(&f.alice),
        U256::from(INITIAL_BALANCE - AMOUNT)
    );
    assert!(f.permit2.is_nonce_used(f.alice, U256::zero()));
    assert!(f.env.emitted_event(
        &f.permit2,
        PermittedWitnessTransfer {
            owner: f.alice,
            spender: f.bob,
            token: f.token.address(),
            to: f.charlie,
            amount: amount(),
            nonce: U256::zero(),
            witness: w,
        }
    ));
    assert!(!f.env.emitted_event(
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
fn witness_nonce_cannot_be_reused() {
    let mut f = setup();
    let t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );
    f.submit_witness_transfer(f.bob, &t, f.charlie, amount())
        .unwrap();

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::NonceAlreadyUsed.into()));
}

#[test]
fn plain_transfer_nonce_blocks_witness_transfer() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 60;
    let plain = f.sign_transfer(f.bob, amount(), U256::zero(), deadline);
    let typed = f.sign_witness_transfer(f.bob, amount(), U256::zero(), deadline, witness(&f));
    f.submit_transfer(f.bob, &plain, f.charlie, amount())
        .unwrap();

    let result = f.submit_witness_transfer(f.bob, &typed, f.charlie, amount());

    assert_eq!(result, Err(Error::NonceAlreadyUsed.into()));
}

#[test]
fn witness_transfer_nonce_blocks_plain_transfer() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 60;
    let plain = f.sign_transfer(f.bob, amount(), U256::zero(), deadline);
    let typed = f.sign_witness_transfer(f.bob, amount(), U256::zero(), deadline, witness(&f));
    f.submit_witness_transfer(f.bob, &typed, f.charlie, amount())
        .unwrap();

    let result = f.submit_transfer(f.bob, &plain, f.charlie, amount());

    assert_eq!(result, Err(Error::NonceAlreadyUsed.into()));
}

#[test]
fn expired_witness_signature_reverts() {
    let mut f = setup();
    let t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) - 1,
        witness(&f),
    );

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::SignatureExpired.into()));
}

#[test]
fn witness_requested_above_signed_amount_reverts() {
    let mut f = setup();
    let t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount() + U256::one());

    assert_eq!(result, Err(Error::AmountExceedsPermitted.into()));
}

#[test]
fn tampered_witness_reverts() {
    let mut f = setup();
    let mut t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );
    t.witness[0] ^= 1;

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn tampered_witness_type_string_reverts() {
    let mut f = setup();
    let mut t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );
    t.witness_type_string.push(' ');

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn empty_witness_type_string_reverts() {
    let mut f = setup();
    let mut t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );
    t.witness_type_string = String::new();

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn other_spender_cannot_use_witness_signature() {
    let mut f = setup();
    let t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );

    let result = f.submit_witness_transfer(f.charlie, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn witness_public_key_must_belong_to_owner() {
    let mut f = setup();
    let mut t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );
    t.transfer.public_key = f.env.public_key(&f.bob);

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSigner.into()));
}

#[test]
fn plain_signature_fails_at_witness_entry_point() {
    let mut f = setup();
    let plain = f.sign_transfer(f.bob, amount(), U256::zero(), now_secs(&f.env) + 60);
    let t = SignedWitnessTransfer {
        transfer: plain,
        witness: witness(&f),
        witness_type_string: TEST_WITNESS_TYPE_STRING.to_string(),
    };

    let result = f.submit_witness_transfer(f.bob, &t, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn witness_signature_fails_at_plain_entry_point() {
    let mut f = setup();
    let t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );

    let result = f.submit_transfer(f.bob, &t.transfer, f.charlie, amount());

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn token_failure_keeps_witness_nonce_unused() {
    let mut f = setup();
    let t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );

    let result = f.submit_witness_transfer(f.bob, &t, f.alice, amount());

    assert_eq!(result, Err(Cep18Error::CannotTargetSelfUser.into()));
    assert!(!f.permit2.is_nonce_used(f.alice, U256::zero()));
}

#[test]
fn secp256k1_owner_can_sign_witness_transfers() {
    let mut f = setup();
    let (secret_key, public_key) = secp256k1_keypair();
    let owner = Address::from(public_key.clone());
    f.token.mint(&owner, &amount());
    f.token
        .force_approve(&owner, &f.permit2.address(), &U256::MAX);

    let deadline = now_secs(&f.env) + 60;
    let w = witness(&f);
    let digest = witness_transfer_digest(
        f.permit2.address(),
        f.token.address(),
        amount(),
        f.bob,
        U256::zero(),
        deadline,
        w,
        TEST_WITNESS_TYPE_STRING,
    );
    let t = SignedWitnessTransfer {
        transfer: SignedTransfer {
            token: f.token.address(),
            amount: amount(),
            nonce: U256::zero(),
            deadline,
            owner,
            public_key: public_key.clone(),
            signature: sign_with(&secret_key, &public_key, digest),
        },
        witness: w,
        witness_type_string: TEST_WITNESS_TYPE_STRING.to_string(),
    };

    f.submit_witness_transfer(f.bob, &t, f.charlie, amount())
        .unwrap();

    assert_eq!(f.token.balance_of(&f.charlie), amount());
    assert_eq!(f.token.balance_of(&owner), U256::zero());
}

#[test]
fn contract_spender_pulls_with_witness() {
    let f = setup();
    let mut spender = deploy_test_spender(&f.env, f.permit2.address());
    let w = witness(&f);
    let t = f.sign_witness_transfer(
        spender.address(),
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        w,
    );

    f.env.set_caller(f.bob);
    let s = &t.transfer;
    spender.forward_witness_transfer(
        s.token,
        s.amount,
        s.nonce,
        s.deadline,
        s.owner,
        s.public_key.clone(),
        s.signature.clone(),
        f.charlie,
        amount(),
        t.witness,
        t.witness_type_string.clone(),
    );

    assert_eq!(f.token.balance_of(&f.charlie), amount());
    assert!(f.permit2.is_nonce_used(f.alice, U256::zero()));
    assert!(f.env.emitted_event(
        &f.permit2,
        PermittedWitnessTransfer {
            owner: f.alice,
            spender: spender.address(),
            token: f.token.address(),
            to: f.charlie,
            amount: amount(),
            nonce: U256::zero(),
            witness: w,
        }
    ));
}

#[test]
fn contract_spender_gets_permit2_errors() {
    let f = setup();
    let mut spender = deploy_test_spender(&f.env, f.permit2.address());
    let t = f.sign_witness_transfer(
        f.bob,
        amount(),
        U256::zero(),
        now_secs(&f.env) + 60,
        witness(&f),
    );

    f.env.set_caller(f.bob);
    let s = &t.transfer;
    let result = spender.try_forward_witness_transfer(
        s.token,
        s.amount,
        s.nonce,
        s.deadline,
        s.owner,
        s.public_key.clone(),
        s.signature.clone(),
        f.charlie,
        amount(),
        t.witness,
        t.witness_type_string.clone(),
    );

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}
