use super::helpers::*;
use crate::permit2::{Permit2, Permit2InitArgs};
use odra::casper_types::bytesrepr::Bytes;
use odra::host::Deployer;
use odra::prelude::*;

#[test]
fn init_stores_chain_name() {
    let f = setup();
    assert_eq!(f.permit2.chain_name(), CHAIN_NAME.to_string());
}

#[test]
fn on_chain_domain_separator_matches_off_chain() {
    let f = setup();
    let expected = crate::eip712::domain_separator(CHAIN_NAME.to_string(), f.permit2.address())
        .separator_hash();
    assert_eq!(f.permit2.domain_separator(), Bytes::from(expected.to_vec()));
}

#[test]
fn each_deployment_has_its_own_domain() {
    let f = setup();
    let other = deploy_permit2(&f.env, CHAIN_NAME);
    assert_ne!(f.permit2.domain_separator(), other.domain_separator());
}

#[test]
fn init_stores_cep96_metadata() {
    let f = setup();
    assert_eq!(f.permit2.contract_name(), Some(CONTRACT_NAME.to_string()));
    assert_eq!(
        f.permit2.contract_description(),
        Some(CONTRACT_DESCRIPTION.to_string())
    );
    assert_eq!(
        f.permit2.contract_icon_uri(),
        Some(CONTRACT_ICON_URI.to_string())
    );
    assert_eq!(
        f.permit2.contract_project_uri(),
        Some(CONTRACT_PROJECT_URI.to_string())
    );
}

#[test]
fn cep96_metadata_is_optional() {
    let f = setup();
    let permit2 = Permit2::deploy(
        &f.env,
        Permit2InitArgs {
            chain_name: CHAIN_NAME.to_string(),
            contract_name: Some(CONTRACT_NAME.to_string()),
            contract_description: None,
            contract_icon_uri: None,
            contract_project_uri: None,
        },
    );
    assert_eq!(permit2.contract_name(), Some(CONTRACT_NAME.to_string()));
    assert_eq!(permit2.contract_description(), None);
    assert_eq!(permit2.contract_icon_uri(), None);
    assert_eq!(permit2.contract_project_uri(), None);
}

#[test]
fn cep96_metadata_is_per_deployment() {
    let f = setup();
    let other = Permit2::deploy(
        &f.env,
        Permit2InitArgs {
            chain_name: CHAIN_NAME.to_string(),
            contract_name: Some("Other".to_string()),
            contract_description: None,
            contract_icon_uri: None,
            contract_project_uri: None,
        },
    );
    assert_eq!(other.contract_name(), Some("Other".to_string()));
    assert_eq!(f.permit2.contract_name(), Some(CONTRACT_NAME.to_string()));
}
