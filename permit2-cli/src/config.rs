//! Deploy-time configuration read from the environment.

/// Overrides the chain name stored in Permit2 and signed in every EIP-712 domain.
pub const CHAIN_NAME_OVERRIDE_VAR: &str = "PERMIT2_CHAIN_NAME";
/// Network name Odra's livenet backend connects to, e.g. `casper-test`.
pub const NETWORK_NAME_VAR: &str = "ODRA_CASPER_LIVENET_CHAIN_NAME";

/// Chain name for `Permit2::init`: the override if set, otherwise the CAIP-2
/// form `casper:<network>` of the network Odra is connected to.
pub fn resolve_chain_name(
    override_name: Option<String>,
    network_name: Option<String>,
) -> Result<String, String> {
    let non_empty = |value: Option<String>| value.filter(|v| !v.is_empty());
    if let Some(name) = non_empty(override_name) {
        return Ok(name);
    }
    non_empty(network_name)
        .map(|network| format!("casper:{network}"))
        .ok_or_else(|| {
            format!("Set {CHAIN_NAME_OVERRIDE_VAR} or {NETWORK_NAME_VAR} in your .env file")
        })
}

/// [`resolve_chain_name`] using the process environment.
pub fn chain_name_from_env() -> Result<String, String> {
    resolve_chain_name(
        std::env::var(CHAIN_NAME_OVERRIDE_VAR).ok(),
        std::env::var(NETWORK_NAME_VAR).ok(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_wins() {
        let name = resolve_chain_name(
            Some("casper:custom".to_string()),
            Some("casper-test".to_string()),
        );
        assert_eq!(name, Ok("casper:custom".to_string()));
    }

    #[test]
    fn network_name_becomes_caip2() {
        let name = resolve_chain_name(None, Some("casper-test".to_string()));
        assert_eq!(name, Ok("casper:casper-test".to_string()));
    }

    #[test]
    fn missing_both_is_an_error() {
        assert!(resolve_chain_name(None, None).is_err());
    }

    #[test]
    fn empty_values_are_ignored() {
        let name = resolve_chain_name(Some(String::new()), Some("casper".to_string()));
        assert_eq!(name, Ok("casper:casper".to_string()));
        assert!(resolve_chain_name(None, Some(String::new())).is_err());
    }
}
