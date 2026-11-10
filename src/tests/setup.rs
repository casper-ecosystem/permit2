use super::helpers::*;
use odra::casper_types::bytesrepr::Bytes;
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
