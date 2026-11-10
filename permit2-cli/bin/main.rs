use odra::host::HostEnv;
use odra_cli::{deploy, DeployedContractsContainer, OdraCli};
use permit2::permit2::Permit2;
use permit2::testing::token::TestToken;
use permit2_cli::deploy::load_or_deploy_permit2;
use permit2_cli::scenarios::{
    ApprovePermit2, DeployTestToken, InvalidateUnorderedNonces, Permit, PermitTransferFrom,
    TransferFrom,
};

/// Deploys Permit2, non-upgradable.
pub struct DeployScript;

impl deploy::DeployScript for DeployScript {
    fn deploy(
        &self,
        env: &HostEnv,
        container: &mut DeployedContractsContainer,
    ) -> Result<(), deploy::Error> {
        load_or_deploy_permit2(env, container)?;
        Ok(())
    }
}

pub fn main() {
    OdraCli::new()
        .about("Permit2 for Casper CEP-18 tokens. The CLI.")
        .deploy(DeployScript)
        .contract::<Permit2>()
        .contract::<TestToken>()
        .scenario(DeployTestToken)
        .scenario(ApprovePermit2)
        .scenario(PermitTransferFrom)
        .scenario(InvalidateUnorderedNonces)
        .scenario(Permit)
        .scenario(TransferFrom)
        .build()
        .run();
}
