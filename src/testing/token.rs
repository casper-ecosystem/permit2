//! Test-only CEP-18 token. `mint` and `force_approve` have no access control:
//! never deploy this outside tests.
use odra::casper_types::U256;
use odra::prelude::*;
use odra_modules::cep18_token::Cep18;

#[odra::module]
pub struct TestToken {
    token: SubModule<Cep18>,
}

#[odra::module]
impl TestToken {
    pub fn init(&mut self, symbol: String, name: String, decimals: u8) {
        self.token.init(symbol, name, decimals, U256::zero());
    }

    /// Mints `amount` to `owner` without any checks.
    pub fn mint(&mut self, owner: &Address, amount: &U256) {
        self.token.raw_mint(owner, amount);
    }

    /// Sets `owner`'s allowance for `spender` without a signature from `owner`.
    /// Lets tests approve on behalf of keys that are not Odra test accounts.
    pub fn force_approve(&mut self, owner: &Address, spender: &Address, amount: &U256) {
        self.token.raw_approve(owner, spender, amount);
    }

    pub fn balance_of(&self, address: &Address) -> U256 {
        self.token.balance_of(address)
    }

    pub fn allowance(&self, owner: &Address, spender: &Address) -> U256 {
        self.token.allowance(owner, spender)
    }

    pub fn approve(&mut self, spender: &Address, amount: &U256) {
        self.token.approve(spender, amount);
    }

    pub fn transfer_from(&mut self, owner: &Address, recipient: &Address, amount: &U256) {
        self.token.transfer_from(owner, recipient, amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use odra::host::Deployer;

    #[test]
    fn mint_and_force_approve() {
        let env = odra_test::env();
        let alice = env.get_account(0);
        let bob = env.get_account(1);
        let mut token = TestToken::deploy(
            &env,
            TestTokenInitArgs {
                symbol: "TST".to_string(),
                name: "Test Token".to_string(),
                decimals: 9,
            },
        );

        token.mint(&alice, &U256::from(100u64));
        token.force_approve(&alice, &bob, &U256::from(40u64));

        assert_eq!(token.balance_of(&alice), U256::from(100u64));
        assert_eq!(token.allowance(&alice, &bob), U256::from(40u64));
    }
}
