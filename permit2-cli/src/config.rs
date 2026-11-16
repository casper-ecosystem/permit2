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

/// CEP-96 metadata variables. Permit2 stores them at install; they cannot
/// change afterwards.
pub const CONTRACT_NAME_VAR: &str = "PERMIT2_CONTRACT_NAME";
pub const CONTRACT_DESCRIPTION_VAR: &str = "PERMIT2_CONTRACT_DESCRIPTION";
pub const CONTRACT_ICON_URI_VAR: &str = "PERMIT2_CONTRACT_ICON_URI";
pub const CONTRACT_PROJECT_URI_VAR: &str = "PERMIT2_CONTRACT_PROJECT_URI";

/// Used when [`CONTRACT_NAME_VAR`] is unset or empty.
pub const DEFAULT_CONTRACT_NAME: &str = "Permit2";
/// Used when [`CONTRACT_DESCRIPTION_VAR`] is unset or empty.
pub const DEFAULT_CONTRACT_DESCRIPTION: &str =
    "Signature-based approvals and transfers for CEP-18 tokens";

/// CEP-96 metadata for `Permit2::init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    pub icon_uri: Option<String>,
    pub project_uri: Option<String>,
}

/// Name and description fall back to the defaults; the URIs are left unset
/// when not given. Empty values count as unset.
pub fn resolve_contract_metadata(
    name: Option<String>,
    description: Option<String>,
    icon_uri: Option<String>,
    project_uri: Option<String>,
) -> ContractMetadata {
    let non_empty = |value: Option<String>| value.filter(|v| !v.is_empty());
    ContractMetadata {
        name: non_empty(name).or_else(|| Some(DEFAULT_CONTRACT_NAME.to_string())),
        description: non_empty(description)
            .or_else(|| Some(DEFAULT_CONTRACT_DESCRIPTION.to_string())),
        icon_uri: non_empty(icon_uri),
        project_uri: non_empty(project_uri),
    }
}

/// [`resolve_contract_metadata`] using the process environment.
pub fn contract_metadata_from_env() -> ContractMetadata {
    resolve_contract_metadata(
        std::env::var(CONTRACT_NAME_VAR).ok(),
        std::env::var(CONTRACT_DESCRIPTION_VAR).ok(),
        std::env::var(CONTRACT_ICON_URI_VAR).ok(),
        std::env::var(CONTRACT_PROJECT_URI_VAR).ok(),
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

    #[test]
    fn metadata_defaults_name_and_description_only() {
        let metadata = resolve_contract_metadata(None, Some(String::new()), None, None);
        assert_eq!(
            metadata,
            ContractMetadata {
                name: Some(DEFAULT_CONTRACT_NAME.to_string()),
                description: Some(DEFAULT_CONTRACT_DESCRIPTION.to_string()),
                icon_uri: None,
                project_uri: None,
            }
        );
    }

    #[test]
    fn metadata_values_override_defaults() {
        let metadata = resolve_contract_metadata(
            Some("Name".to_string()),
            Some("Description".to_string()),
            Some("https://example.com/icon.svg".to_string()),
            Some(String::new()),
        );
        assert_eq!(
            metadata,
            ContractMetadata {
                name: Some("Name".to_string()),
                description: Some("Description".to_string()),
                icon_uri: Some("https://example.com/icon.svg".to_string()),
                project_uri: None,
            }
        );
    }
}
