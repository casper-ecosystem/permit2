//! Test-only spender contract. It forwards a signed witness transfer to Permit2
//! with no checks, so tests can run Permit2 with a contract package as the
//! caller, as the x402 proxy will: never deploy this outside tests.
use crate::permit2::Permit2ContractRef;
use odra::casper_types::{bytesrepr::Bytes, PublicKey, U256};
use odra::prelude::*;
use odra::ContractRef;

#[odra::module]
pub struct TestSpender {
    permit2: Var<Address>,
}

#[odra::module]
impl TestSpender {
    pub fn init(&mut self, permit2: Address) {
        self.permit2.set(permit2);
    }

    /// Calls `permit_witness_transfer_from` on Permit2 with these arguments. The
    /// spender Permit2 sees is this contract.
    #[allow(clippy::too_many_arguments)]
    pub fn forward_witness_transfer(
        &mut self,
        token: Address,
        amount: U256,
        nonce: U256,
        deadline: u64,
        owner: Address,
        public_key: PublicKey,
        signature: Bytes,
        to: Address,
        requested_amount: U256,
        witness: [u8; 32],
        witness_type_string: String,
    ) {
        let permit2 = self.permit2.get().unwrap_or_revert(&self.env());
        Permit2ContractRef::new(self.env(), permit2).permit_witness_transfer_from(
            token,
            amount,
            nonce,
            deadline,
            owner,
            public_key,
            signature,
            to,
            requested_amount,
            witness,
            witness_type_string,
        );
    }
}
