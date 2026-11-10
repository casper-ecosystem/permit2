use super::{client, spender, token, token_arg, CALL_GAS};
use odra::casper_types::U256;
use odra::host::HostEnv;
use odra::prelude::Address;
use odra::schema::casper_contract_schema::NamedCLType;
use odra_cli::{
    scenario::{Args, Error, Scenario, ScenarioMetadata},
    CommandArg, ContractProvider, DeployedContractsContainer,
};
use permit2::permit2::Permit2;

pub struct TransferFrom;

impl ScenarioMetadata for TransferFrom {
    const NAME: &'static str = "TransferFrom";
    const DESCRIPTION: &'static str =
        "Spender (account 1) spends its Permit2 allowance from the client (account 2)";
}

impl Scenario for TransferFrom {
    fn args(&self) -> Vec<CommandArg> {
        vec![
            token_arg(),
            CommandArg::new("amount", "Amount to transfer", NamedCLType::U256).required(),
            CommandArg::new("to", "Recipient of the tokens", NamedCLType::Key).required(),
        ]
    }

    fn run(
        &self,
        env: &HostEnv,
        container: &DeployedContractsContainer,
        args: Args,
    ) -> Result<(), Error> {
        let mut permit2 = container.contract_ref::<Permit2>(env)?;
        let token = token(&args, env, container)?;
        let amount = args.get_single::<U256>("amount")?;
        let to = args.get_single::<Address>("to")?;

        env.set_caller(spender(env));
        env.set_gas(CALL_GAS);
        permit2.try_transfer_from(client(env), to, amount, token)?;

        odra_cli::log(format!(
            "✓ Transferred {amount} of {} to {}",
            token.to_formatted_string(),
            to.to_formatted_string()
        ));
        Ok(())
    }
}
