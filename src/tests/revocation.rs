use super::helpers::*;
use crate::errors::Error;
use crate::events::{Lockdown, NonceInvalidation, UnorderedNonceInvalidation};
use crate::types::TokenSpenderPair;
use odra::casper_types::U256;
use odra::prelude::*;

#[test]
fn lockdown_zeroes_amounts_only() {
    let mut f = setup();
    let other_token = deploy_token(&f.env);
    let expiration = now_secs(&f.env) + 100;
    f.env.set_caller(f.alice);
    f.permit2
        .approve(f.token.address(), f.bob, U256::from(500u64), expiration);
    f.permit2.approve(
        other_token.address(),
        f.charlie,
        U256::from(700u64),
        expiration,
    );

    f.permit2.lockdown(vec![
        TokenSpenderPair {
            token: f.token.address(),
            spender: f.bob,
        },
        TokenSpenderPair {
            token: other_token.address(),
            spender: f.charlie,
        },
    ]);

    let bob_allowance = f.permit2.allowance(f.alice, f.token.address(), f.bob);
    assert_eq!(bob_allowance.amount, U256::zero());
    assert_eq!(bob_allowance.expiration, expiration);
    assert_eq!(
        f.permit2
            .allowance(f.alice, other_token.address(), f.charlie)
            .amount,
        U256::zero()
    );
    assert!(f.env.emitted_event(
        &f.permit2,
        Lockdown {
            owner: f.alice,
            token: f.token.address(),
            spender: f.bob
        }
    ));
    assert!(f.env.emitted_event(
        &f.permit2,
        Lockdown {
            owner: f.alice,
            token: other_token.address(),
            spender: f.charlie
        }
    ));

    f.env.set_caller(f.bob);
    let result =
        f.permit2
            .try_transfer_from(f.alice, f.charlie, U256::from(1u64), f.token.address());
    assert_eq!(result, Err(Error::InsufficientAllowance.into()));
}

#[test]
fn lockdown_only_touches_callers_allowances() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;
    f.env.set_caller(f.alice);
    f.permit2
        .approve(f.token.address(), f.bob, U256::from(500u64), expiration);

    f.env.set_caller(f.charlie);
    f.permit2.lockdown(vec![TokenSpenderPair {
        token: f.token.address(),
        spender: f.bob,
    }]);

    assert_eq!(
        f.permit2
            .allowance(f.alice, f.token.address(), f.bob)
            .amount,
        U256::from(500u64)
    );
}

#[test]
fn invalidate_nonces_blocks_outstanding_permit() {
    let mut f = setup();
    let p = f.sign_permit(
        f.bob,
        U256::from(500u64),
        now_secs(&f.env) + 1_000,
        0,
        now_secs(&f.env) + 60,
    );

    f.env.set_caller(f.alice);
    f.permit2.invalidate_nonces(f.token.address(), f.bob, 1);

    assert_eq!(
        f.permit2.allowance(f.alice, f.token.address(), f.bob).nonce,
        1
    );
    assert!(f.env.emitted_event(
        &f.permit2,
        NonceInvalidation {
            owner: f.alice,
            token: f.token.address(),
            spender: f.bob,
            new_nonce: 1,
            old_nonce: 0,
        }
    ));
    assert_eq!(
        f.submit_permit(f.charlie, &p),
        Err(Error::InvalidNonce.into())
    );
}

#[test]
fn invalidate_nonces_must_increase() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    f.permit2.invalidate_nonces(f.token.address(), f.bob, 5);

    let same = f.permit2.try_invalidate_nonces(f.token.address(), f.bob, 5);
    let lower = f.permit2.try_invalidate_nonces(f.token.address(), f.bob, 4);

    assert_eq!(same, Err(Error::InvalidNonce.into()));
    assert_eq!(lower, Err(Error::InvalidNonce.into()));
}

#[test]
fn invalidate_nonces_is_capped_per_call() {
    let mut f = setup();
    f.env.set_caller(f.alice);

    let too_far = f
        .permit2
        .try_invalidate_nonces(f.token.address(), f.bob, 65_536);
    assert_eq!(too_far, Err(Error::ExcessiveInvalidation.into()));

    f.permit2
        .invalidate_nonces(f.token.address(), f.bob, 65_535);
    assert_eq!(
        f.permit2.allowance(f.alice, f.token.address(), f.bob).nonce,
        65_535
    );
}

fn nonces(values: &[u64]) -> Vec<U256> {
    values.iter().map(|&n| U256::from(n)).collect()
}

fn unordered_invalidation(f: &Fixture, values: Vec<U256>) -> UnorderedNonceInvalidation {
    UnorderedNonceInvalidation {
        owner: f.alice,
        nonces: values,
    }
}

#[test]
fn invalidated_nonce_blocks_transfers() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 100;
    let amount = U256::from(100u64);
    let t = f.sign_transfer(f.bob, amount, U256::from(7u64), deadline);
    let w = f.sign_witness_transfer(
        f.bob,
        amount,
        U256::from(8u64),
        deadline,
        test_witness(f.charlie, U256::from(1u64)),
    );

    f.env.set_caller(f.alice);
    f.permit2.invalidate_unordered_nonces(nonces(&[7, 8]));

    assert!(f.permit2.is_nonce_used(f.alice, U256::from(7u64)));
    assert!(f.permit2.is_nonce_used(f.alice, U256::from(8u64)));
    assert!(f
        .env
        .emitted_event(&f.permit2, unordered_invalidation(&f, nonces(&[7, 8]))));
    assert_eq!(
        f.submit_transfer(f.bob, &t, f.charlie, amount),
        Err(Error::NonceAlreadyUsed.into())
    );
    assert_eq!(
        f.submit_witness_transfer(f.bob, &w, f.charlie, amount),
        Err(Error::NonceAlreadyUsed.into())
    );
}

#[test]
fn invalidation_skips_used_nonces() {
    let mut f = setup();
    let amount = U256::from(100u64);
    let t = f.sign_transfer(f.bob, amount, U256::one(), now_secs(&f.env) + 100);
    f.submit_transfer(f.bob, &t, f.charlie, amount).unwrap();

    f.env.set_caller(f.alice);
    f.permit2.invalidate_unordered_nonces(nonces(&[1, 2, 3]));

    assert!(f
        .env
        .emitted_event(&f.permit2, unordered_invalidation(&f, nonces(&[2, 3]))));
    for n in [1u64, 2, 3] {
        assert!(f.permit2.is_nonce_used(f.alice, U256::from(n)));
    }
}

#[test]
fn duplicate_nonces_are_listed_once() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    f.permit2.invalidate_unordered_nonces(nonces(&[4, 4]));

    assert!(f
        .env
        .emitted_event(&f.permit2, unordered_invalidation(&f, nonces(&[4]))));
}

#[test]
fn reinvalidation_emits_nothing() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    f.permit2.invalidate_unordered_nonces(nonces(&[5]));
    let events = f.env.events_count(&f.permit2);

    f.permit2.invalidate_unordered_nonces(nonces(&[5]));

    assert_eq!(f.env.events_count(&f.permit2), events);
}

#[test]
fn empty_invalidation_is_a_no_op() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    let events = f.env.events_count(&f.permit2);

    f.permit2.invalidate_unordered_nonces(vec![]);

    assert_eq!(f.env.events_count(&f.permit2), events);
}

#[test]
fn invalidation_only_affects_caller() {
    let mut f = setup();
    let amount = U256::from(100u64);
    let t = f.sign_transfer(f.bob, amount, U256::from(9u64), now_secs(&f.env) + 100);

    f.env.set_caller(f.charlie);
    f.permit2.invalidate_unordered_nonces(nonces(&[9]));

    assert!(f.permit2.is_nonce_used(f.charlie, U256::from(9u64)));
    assert!(!f.permit2.is_nonce_used(f.alice, U256::from(9u64)));
    f.submit_transfer(f.bob, &t, f.charlie, amount).unwrap();
    assert_eq!(f.token.balance_of(&f.charlie), amount);
}

#[test]
fn largest_nonce_can_be_invalidated() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    f.permit2.invalidate_unordered_nonces(vec![U256::MAX]);

    assert!(f.permit2.is_nonce_used(f.alice, U256::MAX));
}

#[test]
fn invalidates_up_to_the_cap() {
    let mut f = setup();
    let all: Vec<U256> = (0..256u64).map(U256::from).collect();
    f.env.set_caller(f.alice);
    f.permit2.invalidate_unordered_nonces(all.clone());

    assert!(f.permit2.is_nonce_used(f.alice, U256::zero()));
    assert!(f.permit2.is_nonce_used(f.alice, U256::from(255u64)));
    assert!(f
        .env
        .emitted_event(&f.permit2, unordered_invalidation(&f, all)));
}

#[test]
fn over_the_cap_reverts() {
    let mut f = setup();
    f.env.set_caller(f.alice);

    let result = f
        .permit2
        .try_invalidate_unordered_nonces((0..257u64).map(U256::from).collect());

    assert_eq!(result, Err(Error::ExcessiveInvalidation.into()));
    assert!(!f.permit2.is_nonce_used(f.alice, U256::zero()));
}
