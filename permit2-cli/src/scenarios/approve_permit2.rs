use super::{client, optional, token, token_arg, CALL_GAS};
use odra::casper_types::U256;
use odra::host::{HostEnv, HostRef};
use odra::prelude::Addressable;
use odra::schema::casper_contract_schema::NamedCLType;
use odra_cli::{
    scenario::{Args, Error, Scenario, ScenarioMetadata},
    CommandArg, ContractProvider, DeployedContractsContainer,
};
use odra_modules::cep18_token::Cep18HostRef;
use permit2::permit2::Permit2;

pub struct ApprovePermit2;

impl ScenarioMetadata for ApprovePermit2 {
    const NAME: &'static str = "ApprovePermit2";
    const DESCRIPTION: &'static str =
        "Client (account 2) approves Permit2 as a spender on a CEP-18 token, once per token";
}

impl Scenario for ApprovePermit2 {
    fn args(&self) -> Vec<CommandArg> {
        vec![
            token_arg(),
            CommandArg::new(
                "amount",
                "Allowance for Permit2 (default U256::MAX; 0 revokes)",
                NamedCLType::U256,
            ),
        ]
    }

    fn run(
        &self,
        env: &HostEnv,
        container: &DeployedContractsContainer,
        args: Args,
    ) -> Result<(), Error> {
        let permit2 = container.contract_ref::<Permit2>(env)?;
        let token = token(&args, env, container)?;
        let amount = optional::<U256>(&args, "amount")?.unwrap_or(U256::MAX);

        let mut cep18 = Cep18HostRef::new(token, env.clone());
        env.set_caller(client(env));
        env.set_gas(CALL_GAS);
        cep18.try_approve(&permit2.address(), &amount)?;

        odra_cli::log(format!(
            "✓ {} approved Permit2 {} for {amount} on {}",
            client(env).to_formatted_string(),
            permit2.address().to_formatted_string(),
            token.to_formatted_string()
        ));
        Ok(())
    }
}
