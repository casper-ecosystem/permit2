//! Scenarios for `odra-cli`, public so CLIs for contracts built on Permit2
//! can register them and reuse the account and argument helpers.
mod approve_permit2;
mod deploy_test_token;
mod invalidate_unordered_nonces;
mod permit;
mod permit_transfer_from;
mod transfer_from;

pub use approve_permit2::ApprovePermit2;
pub use deploy_test_token::DeployTestToken;
pub use invalidate_unordered_nonces::InvalidateUnorderedNonces;
pub use permit::Permit;
pub use permit_transfer_from::PermitTransferFrom;
pub use transfer_from::TransferFrom;

use odra::casper_types::{bytesrepr::FromBytes, CLTyped, U256};
use odra::host::HostEnv;
use odra::prelude::{Address, Addressable};
use odra::schema::{casper_contract_schema::NamedCLType, NamedCLTyped};
use odra_cli::{
    scenario::{Args, Error},
    CommandArg, ContractProvider, DeployedContractsContainer,
};
use permit2::testing::token::TestToken;

pub const MOTES_PER_CSPR: u64 = 1_000_000_000;
/// Gas for deploying a contract.
pub const DEPLOY_GAS: u64 = 500 * MOTES_PER_CSPR;
/// Gas for a plain entry-point call.
pub const CALL_GAS: u64 = 5 * MOTES_PER_CSPR;
/// Gas for a call that rebuilds an EIP-712 digest and verifies a signature.
pub const SIGNED_CALL_GAS: u64 = 10 * MOTES_PER_CSPR;
/// Gas for a `permit_transfer_from` call.
pub const PERMIT_TRANSFER_FROM_CALL_GAS: u64 = 3 * MOTES_PER_CSPR;
/// Extra gas per nonce for `invalidate_unordered_nonces`: twice the per-nonce
/// cost measured on the Casper backend (0.38 CSPR for 1 nonce, 44.65 for 256).
pub const GAS_PER_INVALIDATED_NONCE: u64 = 35 * MOTES_PER_CSPR / 100;

/// Account 0 (`ODRA_CASPER_LIVENET_SECRET_KEY_PATH`) owns the tokens and signs.
pub fn owner(env: &HostEnv) -> Address {
    env.get_account(0)
}

/// Account 1 (`ODRA_CASPER_LIVENET_KEY_1`) is the spender that submits calls.
pub fn spender(env: &HostEnv) -> Address {
    env.get_account(1)
}

/// Account 2 (`ODRA_CASPER_LIVENET_KEY_2`) is the client that signs permits and approvals.
pub fn client(env: &HostEnv) -> Address {
    env.get_account(2)
}

/// Value of an optional scenario argument.
pub fn optional<T: NamedCLTyped + FromBytes + CLTyped>(
    args: &Args,
    name: &str,
) -> Result<Option<T>, Error> {
    Ok(args.get_many::<T>(name)?.into_iter().next())
}

/// A uniformly random unordered nonce. Permit2 nonces are unordered, so a
/// 256-bit random value needs no lookup to avoid collisions.
pub fn random_nonce() -> Result<U256, Error> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|err| Error::OdraError {
        message: format!("cannot generate a random nonce: {err}"),
    })?;
    Ok(U256::from_big_endian(&bytes))
}

pub fn token_arg() -> CommandArg {
    CommandArg::new(
        "token",
        "CEP-18 token address. Defaults to the deployed TestToken.",
        NamedCLType::Key,
    )
}

/// The `--token` argument, or the TestToken from the contracts file.
pub fn token(
    args: &Args,
    env: &HostEnv,
    container: &DeployedContractsContainer,
) -> Result<Address, Error> {
    match optional::<Address>(args, "token")? {
        Some(token) => Ok(token),
        None => Ok(container.contract_ref::<TestToken>(env)?.address()),
    }
}
