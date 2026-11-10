#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
extern crate alloc;

pub mod eip712;
pub mod errors;
pub mod events;
pub mod permit2;
pub mod testing;
pub mod types;

#[cfg(test)]
mod tests;
