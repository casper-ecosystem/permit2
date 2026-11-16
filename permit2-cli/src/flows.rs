//! Signed Permit2 flows: build the EIP-712 digest for a deployed Permit2, sign
//! it with an account key held by the host env, and submit it.
use casper_eip_712::{hash_typed_data, DomainSeparator};
use odra::casper_types::{bytesrepr::Bytes, U256};
use odra::host::HostEnv;
use odra::prelude::*;
use permit2::eip712::{self, PermitDetails, PermitSingle, PermitTransferFrom, TokenPermissions};
use permit2::permit2::Permit2HostRef;

/// A `PermitTransferFrom` to sign, plus how much of it the spender pulls and where.
pub struct TransferRequest {
    pub token: Address,
    pub amount: U256,
    pub nonce: U256,
    pub deadline: u64,
    pub to: Address,
    pub requested_amount: U256,
}

/// A `PermitSingle` to sign; the nonce is read from the contract.
pub struct PermitRequest {
    pub token: Address,
    pub spender: Address,
    pub amount: U256,
    pub expiration: u64,
    pub sig_deadline: u64,
}

/// `owner` signs `request` for `spender`, then `spender` submits it.
pub fn permit_transfer_from(
    env: &HostEnv,
    permit2: &mut Permit2HostRef,
    owner: Address,
    spender: Address,
    request: &TransferRequest,
) -> OdraResult<()> {
    let message = PermitTransferFrom {
        permitted: TokenPermissions {
            token: request.token,
            amount: request.amount,
        },
        spender,
        nonce: request.nonce,
        deadline: request.deadline,
    };
    let signature = sign(env, owner, hash_typed_data(&domain(permit2), &message));

    env.set_caller(spender);
    permit2.try_permit_transfer_from(
        request.token,
        request.amount,
        request.nonce,
        request.deadline,
        owner,
        env.public_key(&owner),
        signature,
        request.to,
        request.requested_amount,
    )
}

/// `owner` signs `request` with the current allowance nonce, then `submitter`
/// submits it. Returns the nonce that was consumed.
pub fn permit(
    env: &HostEnv,
    permit2: &mut Permit2HostRef,
    owner: Address,
    submitter: Address,
    request: &PermitRequest,
) -> OdraResult<u64> {
    let nonce = permit2
        .allowance(owner, request.token, request.spender)
        .nonce;
    let message = PermitSingle {
        details: PermitDetails {
            token: request.token,
            amount: request.amount,
            expiration: request.expiration,
            nonce,
        },
        spender: request.spender,
        sig_deadline: request.sig_deadline,
    };
    let signature = sign(env, owner, hash_typed_data(&domain(permit2), &message));

    env.set_caller(submitter);
    permit2.try_permit(
        owner,
        env.public_key(&owner),
        signature,
        request.token,
        request.spender,
        request.amount,
        request.expiration,
        nonce,
        request.sig_deadline,
    )?;
    Ok(nonce)
}

/// The EIP-712 domain of a deployed Permit2.
pub fn domain(permit2: &Permit2HostRef) -> DomainSeparator {
    eip712::domain_separator(permit2.chain_name(), permit2.address())
}

/// Signs a 32-byte EIP-712 digest with `signer`'s key held by the host env.
pub fn sign(env: &HostEnv, signer: Address, digest: [u8; 32]) -> Bytes {
    env.sign_message(&Bytes::from(digest.to_vec()), &signer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use odra::host::{Deployer, HostEnv};
    use permit2::permit2::{Permit2, Permit2InitArgs};
    use permit2::testing::token::{TestToken, TestTokenHostRef, TestTokenInitArgs};

    const CHAIN_NAME: &str = "casper:casper-test";

    struct Fixture {
        env: HostEnv,
        permit2: Permit2HostRef,
        token: TestTokenHostRef,
        owner: Address,
        spender: Address,
        recipient: Address,
    }

    /// Permit2 install arguments without CEP-96 metadata.
    fn init_args(chain_name: &str) -> Permit2InitArgs {
        Permit2InitArgs {
            chain_name: chain_name.to_string(),
            contract_name: None,
            contract_description: None,
            contract_icon_uri: None,
            contract_project_uri: None,
        }
    }

    fn setup() -> Fixture {
        let env = odra_test::env();
        let owner = env.get_account(0);
        let spender = env.get_account(1);
        let recipient = env.get_account(2);
        let permit2 = Permit2::deploy(&env, init_args(CHAIN_NAME));
        let mut token = TestToken::deploy(
            &env,
            TestTokenInitArgs {
                symbol: "TST".to_string(),
                name: "Test Token".to_string(),
                decimals: 9,
            },
        );
        token.mint(&owner, &U256::from(1_000u64));
        env.set_caller(owner);
        token.approve(&permit2.address(), &U256::MAX);
        env.advance_block_time(1_000_000);
        Fixture {
            env,
            permit2,
            token,
            owner,
            spender,
            recipient,
        }
    }

    fn transfer(f: &Fixture, nonce: U256) -> TransferRequest {
        TransferRequest {
            token: f.token.address(),
            amount: U256::from(100u64),
            nonce,
            deadline: f.env.block_time_secs() + 60,
            to: f.recipient,
            requested_amount: U256::from(60u64),
        }
    }

    #[test]
    fn signed_transfer_moves_tokens_and_burns_nonce() {
        let mut f = setup();
        let request = transfer(&f, U256::zero());

        permit_transfer_from(&f.env, &mut f.permit2, f.owner, f.spender, &request).unwrap();

        assert_eq!(f.token.balance_of(&f.recipient), U256::from(60u64));
        assert!(f.permit2.is_nonce_used(f.owner, U256::zero()));
    }

    #[test]
    fn signed_permit_stores_allowance_with_current_nonce() {
        let mut f = setup();
        let request = PermitRequest {
            token: f.token.address(),
            spender: f.spender,
            amount: U256::from(500u64),
            expiration: f.env.block_time_secs() + 3_600,
            sig_deadline: f.env.block_time_secs() + 60,
        };

        let used = permit(&f.env, &mut f.permit2, f.owner, f.spender, &request).unwrap();
        assert_eq!(used, 0);
        let used = permit(&f.env, &mut f.permit2, f.owner, f.spender, &request).unwrap();
        assert_eq!(used, 1);

        let allowance = f.permit2.allowance(f.owner, f.token.address(), f.spender);
        assert_eq!(allowance.amount, U256::from(500u64));
        assert_eq!(allowance.expiration, request.expiration);
        assert_eq!(allowance.nonce, 2);
    }

    #[test]
    fn digests_use_the_deployed_chain_name() {
        let mut f = setup();
        let mut other = Permit2::deploy(&f.env, init_args("casper:casper"));
        f.env.set_caller(f.owner);
        f.token.approve(&other.address(), &U256::MAX);
        let request = transfer(&f, U256::zero());

        permit_transfer_from(&f.env, &mut other, f.owner, f.spender, &request).unwrap();

        assert_eq!(f.token.balance_of(&f.recipient), U256::from(60u64));
    }
}
