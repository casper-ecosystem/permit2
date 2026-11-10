//! Test-only contracts with no access control: never deploy them outside tests
//! and test networks. They live outside `cfg(test)` because the Casper backend
//! and `permit2-cli` need them built as WASM.
pub mod spender;
pub mod token;
