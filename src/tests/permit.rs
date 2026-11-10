use super::helpers::*;
use crate::errors::Error;
use crate::events::Permit;
use crate::types::PackedAllowance;
use odra::casper_types::U256;
use odra::prelude::*;

#[test]
fn anyone_can_submit_a_permit() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 1_000;
    let p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        expiration,
        0,
        now_secs(&f.env) + 60,
    );

    f.submit_permit(f.charlie, &p).unwrap();

    assert_eq!(
        f.permit2.allowance(f.alice, f.token.address(), f.bob),
        PackedAllowance {
            amount: U256::from(500u64),
            expiration,
            nonce: 1
        }
    );
    assert!(f.env.emitted_event(
        &f.permit2,
        Permit {
            owner: f.alice,
            token: f.token.address(),
            spender: f.bob,
            amount: U256::from(500u64),
            expiration,
            nonce: 0,
        }
    ));

    f.env.set_caller(f.bob);
    f.permit2
        .transfer_from(f.alice, f.charlie, U256::from(500u64), f.token.address());
    assert_eq!(f.token.balance_of(&f.charlie), U256::from(500u64));
}

#[test]
fn permit_cannot_be_replayed() {
    let mut f = setup();
    let p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        now_secs(&f.env) + 1_000,
        0,
        now_secs(&f.env) + 60,
    );
    f.submit_permit(f.charlie, &p).unwrap();

    assert_eq!(
        f.submit_permit(f.charlie, &p),
        Err(Error::InvalidNonce.into())
    );
}

#[test]
fn permit_nonce_must_be_the_next_one() {
    let mut f = setup();
    let p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        now_secs(&f.env) + 1_000,
        1,
        now_secs(&f.env) + 60,
    );

    assert_eq!(
        f.submit_permit(f.charlie, &p),
        Err(Error::InvalidNonce.into())
    );
}

#[test]
fn permits_apply_in_nonce_order() {
    let mut f = setup();
    let sig_deadline = now_secs(&f.env) + 60;
    let first = f.sign_permit(
        f.bob,
        U256::from(1u64),
        now_secs(&f.env) + 1_000,
        0,
        sig_deadline,
    );
    let second = f.sign_permit(
        f.bob,
        U256::from(2u64),
        now_secs(&f.env) + 1_000,
        1,
        sig_deadline,
    );

    f.submit_permit(f.charlie, &first).unwrap();
    f.submit_permit(f.charlie, &second).unwrap();

    let allowed = f.permit2.allowance(f.alice, f.token.address(), f.bob);
    assert_eq!(allowed.amount, U256::from(2u64));
    assert_eq!(allowed.nonce, 2);
}

#[test]
fn expired_sig_deadline_reverts() {
    let mut f = setup();
    let p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        now_secs(&f.env) + 1_000,
        0,
        now_secs(&f.env) - 1,
    );

    assert_eq!(
        f.submit_permit(f.charlie, &p),
        Err(Error::SignatureExpired.into())
    );
}

#[test]
fn permit_public_key_must_belong_to_owner() {
    let mut f = setup();
    let mut p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        now_secs(&f.env) + 1_000,
        0,
        now_secs(&f.env) + 60,
    );
    p.public_key = f.env.public_key(&f.charlie);

    assert_eq!(
        f.submit_permit(f.charlie, &p),
        Err(Error::InvalidSigner.into())
    );
}

#[test]
fn permit_spender_is_part_of_the_signature() {
    let mut f = setup();
    let mut p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        now_secs(&f.env) + 1_000,
        0,
        now_secs(&f.env) + 60,
    );
    p.spender = f.charlie;

    assert_eq!(
        f.submit_permit(f.charlie, &p),
        Err(Error::InvalidSignature.into())
    );
}

#[test]
fn permit_zero_expiration_means_now() {
    let mut f = setup();
    let p = f.sign_permit(f.bob, U256::from(500u64), 0, 0, now_secs(&f.env) + 60);

    f.submit_permit(f.charlie, &p).unwrap();

    assert_eq!(
        f.permit2
            .allowance(f.alice, f.token.address(), f.bob)
            .expiration,
        now_secs(&f.env)
    );
}

#[test]
fn secp256k1_owner_can_sign_permits() {
    let mut f = setup();
    let (secret_key, public_key) = secp256k1_keypair();
    let owner = Address::from(public_key.clone());
    let expiration = now_secs(&f.env) + 1_000;
    let sig_deadline = now_secs(&f.env) + 60;
    let digest = permit_single_digest(
        f.permit2.address(),
        f.token.address(),
        U256::from(500u64),
        expiration,
        0,
        f.bob,
        sig_deadline,
    );
    let p = SignedPermit {
        owner,
        public_key: public_key.clone(),
        signature: sign_with(&secret_key, &public_key, digest),
        token: f.token.address(),
        spender: f.bob,
        amount: U256::from(500u64),
        expiration,
        nonce: 0,
        sig_deadline,
    };

    f.submit_permit(f.charlie, &p).unwrap();

    assert_eq!(
        f.permit2.allowance(owner, f.token.address(), f.bob).amount,
        U256::from(500u64)
    );
}

#[test]
fn permit_signature_does_not_work_as_transfer_signature() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 60;
    let p = f.sign_permit(f.bob, U256::from(500u64), deadline, 0, deadline);
    let t = SignedTransfer {
        token: p.token,
        amount: p.amount,
        nonce: U256::zero(),
        deadline,
        owner: p.owner,
        public_key: p.public_key.clone(),
        signature: p.signature.clone(),
    };

    let result = f.submit_transfer(f.bob, &t, f.charlie, U256::from(500u64));

    assert_eq!(result, Err(Error::InvalidSignature.into()));
}

#[test]
fn transfer_signature_does_not_work_as_permit_signature() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 60;
    let t = f.sign_transfer(f.bob, U256::from(500u64), U256::zero(), deadline);
    let p = SignedPermit {
        owner: t.owner,
        public_key: t.public_key.clone(),
        signature: t.signature.clone(),
        token: t.token,
        spender: f.bob,
        amount: t.amount,
        expiration: deadline,
        nonce: 0,
        sig_deadline: deadline,
    };

    assert_eq!(
        f.submit_permit(f.charlie, &p),
        Err(Error::InvalidSignature.into())
    );
}

#[test]
fn approve_after_permit_keeps_nonce() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 1_000;
    let p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        expiration,
        0,
        now_secs(&f.env) + 60,
    );
    f.submit_permit(f.charlie, &p).unwrap();

    f.env.set_caller(f.alice);
    f.permit2
        .approve(f.token.address(), f.bob, U256::from(10u64), expiration);

    let allowed = f.permit2.allowance(f.alice, f.token.address(), f.bob);
    assert_eq!(allowed.nonce, 1);
    assert_eq!(allowed.amount, U256::from(10u64));
}
