use super::{client, optional, spender, token, token_arg, SIGNED_CALL_GAS};
use crate::flows::{self, PermitRequest};
use odra::casper_types::U256;
use odra::host::HostEnv;
use odra::prelude::Address;
use odra::schema::casper_contract_schema::NamedCLType;
use odra_cli::{
    scenario::{Args, Error, Scenario, ScenarioMetadata},
    CommandArg, ContractProvider, DeployedContractsContainer,
};
use permit2::permit2::Permit2;

/// Default allowance lifetime.
const DEFAULT_EXPIRATION_SECS: u64 = 86_400;
/// Default signature lifetime.
const DEFAULT_SIG_DEADLINE_SECS: u64 = 3_600;

pub struct Permit;

impl ScenarioMetadata for Permit {
    const NAME: &'static str = "Permit";
    const DESCRIPTION: &'static str =
        "Client (account 2) signs an allowance for a spender; account 1 submits it";
}

impl Scenario for Permit {
    fn args(&self) -> Vec<CommandArg> {
        vec![
            token_arg(),
            CommandArg::new(
                "amount",
                "Allowance amount (U256::MAX is unlimited)",
                NamedCLType::U256,
            )
            .required(),
            CommandArg::new(
                "spender",
                "Who may spend the allowance (default account 1)",
                NamedCLType::Key,
            ),
            CommandArg::new(
                "expiration",
                "Allowance expiration in Unix seconds (default: now + 1 day; 0 = this block only)",
                NamedCLType::U64,
            ),
            CommandArg::new(
                "sig_deadline",
                "Signature deadline in Unix seconds (default: now + 1 hour)",
                NamedCLType::U64,
            ),
        ]
    }

    fn run(
        &self,
        env: &HostEnv,
        container: &DeployedContractsContainer,
        args: Args,
    ) -> Result<(), Error> {
        let mut permit2 = container.contract_ref::<Permit2>(env)?;
        let now = env.block_time_secs();
        let request = PermitRequest {
            token: token(&args, env, container)?,
            spender: optional::<Address>(&args, "spender")?.unwrap_or(spender(env)),
            amount: args.get_single::<U256>("amount")?,
            expiration: optional::<u64>(&args, "expiration")?
                .unwrap_or(now + DEFAULT_EXPIRATION_SECS),
            sig_deadline: optional::<u64>(&args, "sig_deadline")?
                .unwrap_or(now + DEFAULT_SIG_DEADLINE_SECS),
        };

        env.set_gas(SIGNED_CALL_GAS);
        let nonce = flows::permit(env, &mut permit2, client(env), spender(env), &request)?;

        odra_cli::log(format!(
            "✓ Allowance of {} on {} for {} until {} (nonce {nonce} used)",
            request.amount,
            request.token.to_formatted_string(),
            request.spender.to_formatted_string(),
            request.expiration
        ));
        Ok(())
    }
}
