//! The contract admin (two-step transfer) and the admin-only pause switch.
//! Odra's `Ownable2Step` backs the admin role, so its events and errors say "owner".
use super::helpers::*;
use crate::types::TokenSpenderPair;
use odra::casper_types::U256;
use odra::prelude::*;
use odra_modules::access::errors::Error as AccessError;
use odra_modules::access::events::{OwnershipTransferStarted, OwnershipTransferred};
use odra_modules::security::errors::Error as PauseError;
use odra_modules::security::events::{Paused, Unpaused};

fn pause(f: &mut Fixture) {
    f.env.set_caller(f.admin);
    f.permit2.pause();
}

#[test]
fn deployer_is_admin() {
    let f = setup();
    assert_eq!(f.permit2.get_admin(), f.admin);
    assert_eq!(f.permit2.get_pending_admin(), None);
    assert!(f.env.emitted_event(
        &f.permit2,
        OwnershipTransferred {
            previous_owner: None,
            new_owner: Some(f.admin),
        }
    ));
}

#[test]
fn starts_unpaused() {
    let f = setup();
    assert!(!f.permit2.is_paused());
}

#[test]
fn admin_can_pause_and_unpause() {
    let mut f = setup();
    pause(&mut f);
    assert!(f.permit2.is_paused());
    assert!(f.env.emitted_event(&f.permit2, Paused { account: f.admin }));

    f.permit2.unpause();
    assert!(!f.permit2.is_paused());
    assert!(f
        .env
        .emitted_event(&f.permit2, Unpaused { account: f.admin }));
}

#[test]
fn non_admin_cannot_pause() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    assert_eq!(
        f.permit2.try_pause(),
        Err(AccessError::CallerNotTheOwner.into())
    );
    assert!(!f.permit2.is_paused());
}

#[test]
fn non_admin_cannot_unpause() {
    let mut f = setup();
    pause(&mut f);
    f.env.set_caller(f.alice);
    assert_eq!(
        f.permit2.try_unpause(),
        Err(AccessError::CallerNotTheOwner.into())
    );
    assert!(f.permit2.is_paused());
}

#[test]
fn pause_twice_reverts() {
    let mut f = setup();
    pause(&mut f);
    assert_eq!(
        f.permit2.try_pause(),
        Err(PauseError::UnpausedRequired.into())
    );
}

#[test]
fn unpause_when_not_paused_reverts() {
    let mut f = setup();
    f.env.set_caller(f.admin);
    assert_eq!(
        f.permit2.try_unpause(),
        Err(PauseError::PausedRequired.into())
    );
}

#[test]
fn admin_transfer_takes_two_steps() {
    let mut f = setup();
    f.env.set_caller(f.admin);
    f.permit2.transfer_admin(f.bob);
    assert!(f.env.emitted_event(
        &f.permit2,
        OwnershipTransferStarted {
            previous_owner: Some(f.admin),
            new_owner: Some(f.bob),
        }
    ));

    // Until bob accepts, the current admin keeps the role.
    assert_eq!(f.permit2.get_admin(), f.admin);
    assert_eq!(f.permit2.get_pending_admin(), Some(f.bob));
    f.env.set_caller(f.bob);
    assert_eq!(
        f.permit2.try_pause(),
        Err(AccessError::CallerNotTheOwner.into())
    );

    f.permit2.accept_admin();
    assert_eq!(f.permit2.get_admin(), f.bob);
    assert_eq!(f.permit2.get_pending_admin(), None);
    assert!(f.env.emitted_event(
        &f.permit2,
        OwnershipTransferred {
            previous_owner: Some(f.admin),
            new_owner: Some(f.bob),
        }
    ));

    // Only the new admin can pause now.
    f.env.set_caller(f.admin);
    assert_eq!(
        f.permit2.try_pause(),
        Err(AccessError::CallerNotTheOwner.into())
    );
    f.env.set_caller(f.bob);
    f.permit2.pause();
    assert!(f.permit2.is_paused());
}

#[test]
fn only_pending_admin_can_accept() {
    let mut f = setup();
    f.env.set_caller(f.admin);
    f.permit2.transfer_admin(f.bob);

    f.env.set_caller(f.charlie);
    assert_eq!(
        f.permit2.try_accept_admin(),
        Err(AccessError::CallerNotTheNewOwner.into())
    );
    assert_eq!(f.permit2.get_admin(), f.admin);
}

#[test]
fn non_admin_cannot_transfer_admin() {
    let mut f = setup();
    f.env.set_caller(f.alice);
    assert_eq!(
        f.permit2.try_transfer_admin(f.alice),
        Err(AccessError::CallerNotTheOwner.into())
    );
    assert_eq!(f.permit2.get_pending_admin(), None);
}

#[test]
fn pause_blocks_signature_transfers() {
    let mut f = setup();
    let deadline = now_secs(&f.env) + 100;
    let amount = U256::from(100u64);
    let t = f.sign_transfer(f.bob, amount, U256::from(1u64), deadline);
    let witness = test_witness(f.charlie, amount);
    let w = f.sign_witness_transfer(f.bob, amount, U256::from(2u64), deadline, witness);

    pause(&mut f);
    let (bob, charlie) = (f.bob, f.charlie);
    assert_eq!(
        f.submit_transfer(bob, &t, charlie, amount),
        Err(PauseError::UnpausedRequired.into())
    );
    assert_eq!(
        f.submit_witness_transfer(bob, &w, charlie, amount),
        Err(PauseError::UnpausedRequired.into())
    );
    assert!(!f.permit2.is_nonce_used(f.alice, U256::from(1u64)));

    // The same signatures work again once unpaused.
    f.env.set_caller(f.admin);
    f.permit2.unpause();
    f.submit_transfer(bob, &t, charlie, amount).unwrap();
    f.submit_witness_transfer(bob, &w, charlie, amount).unwrap();
    assert_eq!(f.token.balance_of(&f.charlie), amount * 2);
}

#[test]
fn pause_blocks_allowance_paths() {
    let mut f = setup();
    let token = f.token.address();
    let expiration = now_secs(&f.env) + 100;
    let amount = U256::from(100u64);

    f.env.set_caller(f.alice);
    f.permit2.approve(token, f.bob, amount, expiration);
    let p = f.sign_permit(f.charlie, amount, expiration, 0, expiration);

    pause(&mut f);
    f.env.set_caller(f.alice);
    assert_eq!(
        f.permit2.try_approve(token, f.charlie, amount, expiration),
        Err(PauseError::UnpausedRequired.into())
    );
    let bob = f.bob;
    assert_eq!(
        f.submit_permit(bob, &p),
        Err(PauseError::UnpausedRequired.into())
    );
    f.env.set_caller(f.bob);
    assert_eq!(
        f.permit2.try_transfer_from(f.alice, f.bob, amount, token),
        Err(PauseError::UnpausedRequired.into())
    );
    assert_eq!(f.permit2.allowance(f.alice, token, f.bob).amount, amount);
}

#[test]
fn revocation_still_works_while_paused() {
    let mut f = setup();
    let token = f.token.address();
    let expiration = now_secs(&f.env) + 100;

    f.env.set_caller(f.alice);
    f.permit2
        .approve(token, f.bob, U256::from(100u64), expiration);

    pause(&mut f);
    f.env.set_caller(f.alice);
    f.permit2.lockdown(vec![TokenSpenderPair {
        token,
        spender: f.bob,
    }]);
    f.permit2.invalidate_nonces(token, f.bob, 5);
    f.permit2
        .invalidate_unordered_nonces(vec![U256::from(9u64)]);

    let allowance = f.permit2.allowance(f.alice, token, f.bob);
    assert_eq!(allowance.amount, U256::zero());
    assert_eq!(allowance.nonce, 5);
    assert!(f.permit2.is_nonce_used(f.alice, U256::from(9u64)));
}
