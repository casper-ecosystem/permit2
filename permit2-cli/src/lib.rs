//! Logic behind the Permit2 CLI, kept out of `bin/` so it can be tested
//! against Odra's test VM and reused by CLIs for contracts built on Permit2.
pub mod config;
pub mod deploy;
pub mod flows;
pub mod scenarios;
