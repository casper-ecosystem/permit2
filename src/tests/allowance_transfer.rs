use super::helpers::*;
use crate::errors::Error;
use crate::events::{AllowanceTransfer, Approval};
use crate::types::PackedAllowance;
use odra::casper_types::U256;
use odra::prelude::*;

fn approve_bob(f: &mut Fixture, amount: U256, expiration: u64) {
    f.env.set_caller(f.alice);
    f.permit2
        .approve(f.token.address(), f.bob, amount, expiration);
}

#[test]
fn approve_stores_allowance_and_emits_event() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;

    approve_bob(&mut f, U256::from(500u64), expiration);

    assert_eq!(
        f.permit2.allowance(f.alice, f.token.address(), f.bob),
        PackedAllowance {
            amount: U256::from(500u64),
            expiration,
            nonce: 0
        }
    );
    assert!(f.env.emitted_event(
        &f.permit2,
        Approval {
            owner: f.alice,
            token: f.token.address(),
            spender: f.bob,
            amount: U256::from(500u64),
            expiration,
        }
    ));
}

#[test]
fn zero_expiration_means_current_block_only() {
    let mut f = setup();
    approve_bob(&mut f, U256::from(500u64), 0);
    assert_eq!(
        f.permit2
            .allowance(f.alice, f.token.address(), f.bob)
            .expiration,
        now_secs(&f.env)
    );

    f.env.set_caller(f.bob);
    f.permit2
        .transfer_from(f.alice, f.charlie, U256::from(100u64), f.token.address());

    f.env.advance_block_time(1_000);
    let result =
        f.permit2
            .try_transfer_from(f.alice, f.charlie, U256::from(100u64), f.token.address());
    assert_eq!(result, Err(Error::AllowanceExpired.into()));
}

#[test]
fn spender_transfers_within_allowance_and_emits_event() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;
    approve_bob(&mut f, U256::from(500u64), expiration);

    f.env.set_caller(f.bob);
    f.permit2
        .transfer_from(f.alice, f.charlie, U256::from(200u64), f.token.address());

    assert_eq!(f.token.balance_of(&f.charlie), U256::from(200u64));
    assert_eq!(
        f.permit2
            .allowance(f.alice, f.token.address(), f.bob)
            .amount,
        U256::from(300u64)
    );
    assert!(f.env.emitted_event(
        &f.permit2,
        AllowanceTransfer {
            owner: f.alice,
            spender: f.bob,
            token: f.token.address(),
            to: f.charlie,
            amount: U256::from(200u64),
        }
    ));
}

#[test]
fn transfer_above_allowance_reverts() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;
    approve_bob(&mut f, U256::from(500u64), expiration);

    f.env.set_caller(f.bob);
    let result =
        f.permit2
            .try_transfer_from(f.alice, f.charlie, U256::from(501u64), f.token.address());

    assert_eq!(result, Err(Error::InsufficientAllowance.into()));
}

#[test]
fn expiration_is_inclusive_then_expires() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;
    approve_bob(&mut f, U256::from(500u64), expiration);
    f.env.set_caller(f.bob);

    f.env.advance_block_time(100_000);
    f.permit2
        .transfer_from(f.alice, f.charlie, U256::from(1u64), f.token.address());

    f.env.advance_block_time(1_000);
    let result =
        f.permit2
            .try_transfer_from(f.alice, f.charlie, U256::from(1u64), f.token.address());
    assert_eq!(result, Err(Error::AllowanceExpired.into()));
}

#[test]
fn unlimited_allowance_is_not_decremented() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;
    approve_bob(&mut f, U256::MAX, expiration);

    f.env.set_caller(f.bob);
    f.permit2
        .transfer_from(f.alice, f.charlie, U256::from(200u64), f.token.address());

    assert_eq!(
        f.permit2
            .allowance(f.alice, f.token.address(), f.bob)
            .amount,
        U256::MAX
    );
}

#[test]
fn unapproved_spender_reverts() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;
    approve_bob(&mut f, U256::from(500u64), expiration);

    // Charlie has no allowance of his own: the default record has expiration 0.
    f.env.set_caller(f.charlie);
    let result =
        f.permit2
            .try_transfer_from(f.alice, f.charlie, U256::from(1u64), f.token.address());

    assert_eq!(result, Err(Error::AllowanceExpired.into()));
}

#[test]
fn approve_keeps_the_permit_nonce() {
    let mut f = setup();
    let expiration = now_secs(&f.env) + 100;
    approve_bob(&mut f, U256::from(500u64), expiration);
    approve_bob(&mut f, U256::from(10u64), expiration);

    assert_eq!(
        f.permit2.allowance(f.alice, f.token.address(), f.bob).nonce,
        0
    );
    assert_eq!(
        f.permit2
            .allowance(f.alice, f.token.address(), f.bob)
            .amount,
        U256::from(10u64)
    );
}
