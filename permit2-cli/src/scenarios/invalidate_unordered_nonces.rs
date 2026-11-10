use super::{client, CALL_GAS, GAS_PER_INVALIDATED_NONCE};
use odra::casper_types::U256;
use odra::host::HostEnv;
use odra::schema::casper_contract_schema::NamedCLType;
use odra_cli::{
    scenario::{Args, Error, Scenario, ScenarioMetadata},
    CommandArg, ContractProvider, DeployedContractsContainer,
};
use permit2::permit2::{Permit2, MAX_UNORDERED_NONCE_INVALIDATION};

pub struct InvalidateUnorderedNonces;

impl ScenarioMetadata for InvalidateUnorderedNonces {
    const NAME: &'static str = "InvalidateUnorderedNonces";
    const DESCRIPTION: &'static str =
        "Client (account 2) cancels unordered nonces so signatures carrying them can't be submitted";
}

impl Scenario for InvalidateUnorderedNonces {
    fn args(&self) -> Vec<CommandArg> {
        vec![CommandArg::new(
            "nonce",
            "Unordered nonce to cancel; repeat for several",
            NamedCLType::U256,
        )
        .list()
        .required()]
    }

    fn run(
        &self,
        env: &HostEnv,
        container: &DeployedContractsContainer,
        args: Args,
    ) -> Result<(), Error> {
        let mut permit2 = container.contract_ref::<Permit2>(env)?;
        let client = client(env);
        let nonces = args.get_many::<U256>("nonce")?;
        if nonces.len() > MAX_UNORDERED_NONCE_INVALIDATION {
            return Err(Error::OdraError {
                message: format!(
                    "{} nonces given; at most {MAX_UNORDERED_NONCE_INVALIDATION} per call",
                    nonces.len()
                ),
            });
        }
        let already_used: Vec<U256> = nonces
            .iter()
            .copied()
            .filter(|nonce| permit2.is_nonce_used(client, *nonce))
            .collect();

        env.set_caller(client);
        env.set_gas(CALL_GAS + nonces.len() as u64 * GAS_PER_INVALIDATED_NONCE);
        permit2.try_invalidate_unordered_nonces(nonces.clone())?;

        let mut cancelled: Vec<U256> = Vec::new();
        for nonce in nonces {
            if !already_used.contains(&nonce) && !cancelled.contains(&nonce) {
                cancelled.push(nonce);
            }
        }
        let skipped = if already_used.is_empty() {
            String::new()
        } else {
            format!(" (already used, skipped: {already_used:?})")
        };
        odra_cli::log(format!(
            "✓ Cancelled nonces {cancelled:?} for {}{skipped}",
            client.to_formatted_string()
        ));
        Ok(())
    }
}
