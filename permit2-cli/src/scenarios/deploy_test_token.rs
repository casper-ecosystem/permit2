use super::{client, optional, owner, CALL_GAS, DEPLOY_GAS};
use odra::casper_types::U256;
use odra::host::{Deployer, HostEnv};
use odra::prelude::{Address, Addressable};
use odra::schema::casper_contract_schema::NamedCLType;
use odra_cli::{
    scenario::{Args, Error, Scenario, ScenarioMetadata},
    CommandArg, ContractProvider, DeployedContractsContainer,
};
use permit2::testing::token::{TestToken, TestTokenInitArgs};

/// 1,000,000 tokens with 9 decimals.
const DEFAULT_MINT: u64 = 1_000_000_000_000_000;

pub struct DeployTestToken;

impl ScenarioMetadata for DeployTestToken {
    const NAME: &'static str = "DeployTestToken";
    const DESCRIPTION: &'static str =
        "Deploys TestToken (anyone can mint; local and test networks only) and mints to the client";
}

impl Scenario for DeployTestToken {
    fn args(&self) -> Vec<CommandArg> {
        vec![
            CommandArg::new(
                "amount",
                "Amount to mint, in the smallest unit (default 1,000,000 tokens)",
                NamedCLType::U256,
            ),
            CommandArg::new(
                "recipient",
                "Who receives the minted tokens (default account 2)",
                NamedCLType::Key,
            ),
        ]
    }

    fn run(
        &self,
        env: &HostEnv,
        container: &DeployedContractsContainer,
        args: Args,
    ) -> Result<(), Error> {
        let amount = optional::<U256>(&args, "amount")?.unwrap_or(U256::from(DEFAULT_MINT));
        let recipient = optional::<Address>(&args, "recipient")?.unwrap_or(client(env));

        let mut token = match container.contract_ref::<TestToken>(env) {
            Ok(token) => {
                odra_cli::log(format!(
                    "Using existing TestToken at {}",
                    token.address().to_formatted_string()
                ));
                token
            }
            Err(_) => {
                env.set_gas(DEPLOY_GAS);
                let token = TestToken::try_deploy(
                    env,
                    TestTokenInitArgs {
                        symbol: "TST".to_string(),
                        name: "Test Token".to_string(),
                        decimals: 9,
                    },
                )?;
                container.add_contract(&token)?;
                odra_cli::log(format!(
                    "✓ TestToken deployed at {}",
                    token.address().to_formatted_string()
                ));
                token
            }
        };

        env.set_caller(owner(env));
        env.set_gas(CALL_GAS);
        token.try_mint(&recipient, &amount)?;
        odra_cli::log(format!(
            "✓ Minted {amount} to {}",
            recipient.to_formatted_string()
        ));
        Ok(())
    }
}
