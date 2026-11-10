use super::{
    client, optional, random_nonce, spender, token, token_arg, PERMIT_TRANSFER_FROM_CALL_GAS,
};
use crate::flows::{self, TransferRequest};
use odra::casper_types::U256;
use odra::host::HostEnv;
use odra::prelude::Address;
use odra::schema::casper_contract_schema::NamedCLType;
use odra_cli::{
    scenario::{Args, Error, Scenario, ScenarioMetadata},
    CommandArg, ContractProvider, DeployedContractsContainer,
};
use permit2::permit2::Permit2;

/// Default signature lifetime.
const DEFAULT_DEADLINE_SECS: u64 = 3_600;

pub struct PermitTransferFrom;

impl ScenarioMetadata for PermitTransferFrom {
    const NAME: &'static str = "PermitTransferFrom";
    const DESCRIPTION: &'static str =
        "Client (account 2) signs a one-time transfer; spender (account 1) submits it";
}

impl Scenario for PermitTransferFrom {
    fn args(&self) -> Vec<CommandArg> {
        vec![
            token_arg(),
            CommandArg::new("amount", "Signed maximum amount", NamedCLType::U256).required(),
            CommandArg::new("to", "Recipient of the tokens", NamedCLType::Key).required(),
            CommandArg::new(
                "requested_amount",
                "Amount the spender pulls (default: the signed amount)",
                NamedCLType::U256,
            ),
            CommandArg::new(
                "nonce",
                "Unordered nonce (default: random)",
                NamedCLType::U256,
            ),
            CommandArg::new(
                "deadline",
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
        let client = client(env);
        let amount = args.get_single::<U256>("amount")?;
        let request = TransferRequest {
            token: token(&args, env, container)?,
            amount,
            nonce: match optional::<U256>(&args, "nonce")? {
                Some(nonce) => nonce,
                None => random_nonce()?,
            },
            deadline: optional::<u64>(&args, "deadline")?
                .unwrap_or(env.block_time_secs() + DEFAULT_DEADLINE_SECS),
            to: args.get_single::<Address>("to")?,
            requested_amount: optional::<U256>(&args, "requested_amount")?.unwrap_or(amount),
        };

        env.set_gas(PERMIT_TRANSFER_FROM_CALL_GAS);
        flows::permit_transfer_from(env, &mut permit2, client, spender(env), &request)?;

        odra_cli::log(format!(
            "✓ Transferred {} of {} to {} (nonce {}, deadline {})",
            request.requested_amount,
            request.token.to_formatted_string(),
            request.to.to_formatted_string(),
            request.nonce,
            request.deadline
        ));
        Ok(())
    }
}
