//! Permit2 deployment for `odra-cli` deploy scripts.
use crate::config;
use crate::scenarios::DEPLOY_GAS;
use odra::host::HostEnv;
use odra::prelude::Addressable;
use odra_cli::{deploy, DeployedContractsContainer, DeployerExt};
use permit2::permit2::{Permit2, Permit2HostRef, Permit2InitArgs};

/// Returns the Permit2 recorded in the contracts file, or deploys one,
/// non-upgradable: users give it standing maximum approvals, so nobody should
/// hold a key that can change its code.
pub fn load_or_deploy_permit2(
    env: &HostEnv,
    container: &mut DeployedContractsContainer,
) -> Result<Permit2HostRef, deploy::Error> {
    let chain_name =
        config::chain_name_from_env().map_err(|message| deploy::Error::OdraError { message })?;

    let permit2 =
        Permit2::load_or_deploy(env, Permit2InitArgs { chain_name }, container, DEPLOY_GAS)?;

    odra_cli::log(format!(
        "✓ Permit2 at {} (chain name {})",
        permit2.address().to_formatted_string(),
        permit2.chain_name()
    ));
    Ok(permit2)
}
