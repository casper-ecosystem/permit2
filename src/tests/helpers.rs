//! Shared fixture and off-chain signing helpers for Permit2 tests.
use crate::eip712::{
    self, encode_address, encode_u256, PermitDetails, PermitSingle, PermitTransferFrom,
    PermitWitnessTransferFrom, TokenPermissions,
};
use crate::permit2::{Permit2, Permit2HostRef, Permit2InitArgs};
use crate::testing::spender::{TestSpender, TestSpenderHostRef, TestSpenderInitArgs};
use crate::testing::token::{TestToken, TestTokenHostRef, TestTokenInitArgs};
use casper_eip_712::{hash_typed_data, keccak256};
use odra::casper_types::{
    bytesrepr::{Bytes, ToBytes},
    crypto, PublicKey, SecretKey, U256,
};
use odra::host::{Deployer, HostEnv};
use odra::prelude::*;

pub const CHAIN_NAME: &str = "casper:casper-test";
/// Fixture start time: 1_000 s. Odra's host clock is in milliseconds.
pub const START_TIME_MS: u64 = 1_000_000;
pub const INITIAL_BALANCE: u64 = 1_000_000;
/// CEP-96 metadata the fixture installs Permit2 with.
pub const CONTRACT_NAME: &str = "Permit2";
pub const CONTRACT_DESCRIPTION: &str = "Signature-based approvals and transfers for CEP-18 tokens";
pub const CONTRACT_ICON_URI: &str = "https://example.com/permit2.svg";
pub const CONTRACT_PROJECT_URI: &str = "https://example.com/permit2";

pub struct Fixture {
    pub env: HostEnv,
    pub permit2: Permit2HostRef,
    pub token: TestTokenHostRef,
    /// Deployer of Permit2, and so its owner.
    pub admin: Address,
    /// Token holder and signer. Has approved Permit2 for `U256::MAX`.
    pub alice: Address,
    /// Spender that submits Permit2 calls.
    pub bob: Address,
    /// Recipient or unrelated third party.
    pub charlie: Address,
}

pub fn setup() -> Fixture {
    let env = odra_test::env();
    let alice = env.get_account(0);
    let bob = env.get_account(1);
    let charlie = env.get_account(2);
    let admin = env.get_account(3);

    env.set_caller(admin);
    let permit2 = deploy_permit2(&env, CHAIN_NAME);
    let mut token = deploy_token(&env);
    token.mint(&alice, &U256::from(INITIAL_BALANCE));

    env.set_caller(alice);
    token.approve(&permit2.address(), &U256::MAX);

    env.advance_block_time(START_TIME_MS);
    Fixture {
        env,
        permit2,
        token,
        admin,
        alice,
        bob,
        charlie,
    }
}

pub fn deploy_permit2(env: &HostEnv, chain_name: &str) -> Permit2HostRef {
    Permit2::deploy(
        env,
        Permit2InitArgs {
            chain_name: chain_name.to_string(),
            contract_name: Some(CONTRACT_NAME.to_string()),
            contract_description: Some(CONTRACT_DESCRIPTION.to_string()),
            contract_icon_uri: Some(CONTRACT_ICON_URI.to_string()),
            contract_project_uri: Some(CONTRACT_PROJECT_URI.to_string()),
        },
    )
}

pub fn deploy_token(env: &HostEnv) -> TestTokenHostRef {
    TestToken::deploy(
        env,
        TestTokenInitArgs {
            symbol: "TST".to_string(),
            name: "Test Token".to_string(),
            decimals: 9,
        },
    )
}

pub fn deploy_test_spender(env: &HostEnv, permit2: Address) -> TestSpenderHostRef {
    TestSpender::deploy(env, TestSpenderInitArgs { permit2 })
}

pub fn now_secs(env: &HostEnv) -> u64 {
    env.block_time_secs()
}

/// Signs `digest` with the key of an Odra test account (ed25519).
pub fn sign_as(env: &HostEnv, signer: Address, digest: [u8; 32]) -> Bytes {
    env.sign_message(&Bytes::from(digest.to_vec()), &signer)
}

/// Signs `digest` with any key, for example a secp256k1 key.
pub fn sign_with(secret_key: &SecretKey, public_key: &PublicKey, digest: [u8; 32]) -> Bytes {
    Bytes::from(
        crypto::sign(digest, secret_key, public_key)
            .to_bytes()
            .unwrap(),
    )
}

/// A deterministic secp256k1 key pair that is not an Odra test account.
pub fn secp256k1_keypair() -> (SecretKey, PublicKey) {
    let secret_key = SecretKey::secp256k1_from_bytes([7u8; 32]).unwrap();
    let public_key = PublicKey::from(&secret_key);
    (secret_key, public_key)
}

/// Off-chain `PermitTransferFrom` digest, as the SDK will build it.
pub fn transfer_digest(
    permit2: Address,
    token: Address,
    amount: U256,
    spender: Address,
    nonce: U256,
    deadline: u64,
) -> [u8; 32] {
    let domain = eip712::domain_separator(CHAIN_NAME.to_string(), permit2);
    let msg = PermitTransferFrom {
        permitted: TokenPermissions { token, amount },
        spender,
        nonce,
        deadline,
    };
    hash_typed_data(&domain, &msg)
}

/// Witness type string for [`test_witness`]: the witness field, then the witness
/// type and `TokenPermissions` in alphabetical order.
pub const TEST_WITNESS_TYPE_STRING: &str = "TestWitness witness)TestWitness(address recipient,uint256 value)TokenPermissions(address token,uint256 amount)";

/// `hashStruct` of `TestWitness(address recipient,uint256 value)`.
pub fn test_witness(recipient: Address, value: U256) -> [u8; 32] {
    let mut data = Vec::with_capacity(96);
    data.extend_from_slice(&keccak256(b"TestWitness(address recipient,uint256 value)"));
    data.extend_from_slice(&encode_address(recipient));
    data.extend_from_slice(&encode_u256(value));
    keccak256(&data)
}

/// Off-chain `PermitWitnessTransferFrom` digest, as the SDK will build it.
#[allow(clippy::too_many_arguments)]
pub fn witness_transfer_digest(
    permit2: Address,
    token: Address,
    amount: U256,
    spender: Address,
    nonce: U256,
    deadline: u64,
    witness: [u8; 32],
    witness_type_string: &str,
) -> [u8; 32] {
    let domain = eip712::domain_separator(CHAIN_NAME.to_string(), permit2);
    let msg = PermitWitnessTransferFrom {
        permitted: TokenPermissions { token, amount },
        spender,
        nonce,
        deadline,
        witness,
        witness_type_string: witness_type_string.to_string(),
    };
    eip712::hash_witness_typed_data(&domain, &msg)
}

/// Off-chain `PermitSingle` digest, as the SDK will build it.
pub fn permit_single_digest(
    permit2: Address,
    token: Address,
    amount: U256,
    expiration: u64,
    nonce: u64,
    spender: Address,
    sig_deadline: u64,
) -> [u8; 32] {
    let domain = eip712::domain_separator(CHAIN_NAME.to_string(), permit2);
    let msg = PermitSingle {
        details: PermitDetails {
            token,
            amount,
            expiration,
            nonce,
        },
        spender,
        sig_deadline,
    };
    hash_typed_data(&domain, &msg)
}

/// Arguments of a signed `permit_transfer_from`, minus `to` and `requested_amount`.
pub struct SignedTransfer {
    pub token: Address,
    pub amount: U256,
    pub nonce: U256,
    pub deadline: u64,
    pub owner: Address,
    pub public_key: PublicKey,
    pub signature: Bytes,
}

/// Arguments of a signed `permit_witness_transfer_from`, minus `to` and `requested_amount`.
pub struct SignedWitnessTransfer {
    pub transfer: SignedTransfer,
    pub witness: [u8; 32],
    pub witness_type_string: String,
}

/// Arguments of a signed `permit`.
pub struct SignedPermit {
    pub owner: Address,
    pub public_key: PublicKey,
    pub signature: Bytes,
    pub token: Address,
    pub spender: Address,
    pub amount: U256,
    pub expiration: u64,
    pub nonce: u64,
    pub sig_deadline: u64,
}

impl Fixture {
    /// Alice signs a `PermitTransferFrom` of `amount` for `spender`.
    pub fn sign_transfer(
        &self,
        spender: Address,
        amount: U256,
        nonce: U256,
        deadline: u64,
    ) -> SignedTransfer {
        let token = self.token.address();
        let digest = transfer_digest(
            self.permit2.address(),
            token,
            amount,
            spender,
            nonce,
            deadline,
        );
        SignedTransfer {
            token,
            amount,
            nonce,
            deadline,
            owner: self.alice,
            public_key: self.env.public_key(&self.alice),
            signature: sign_as(&self.env, self.alice, digest),
        }
    }

    /// Alice signs a `PermitWitnessTransferFrom` of `amount` for `spender`, with
    /// [`TEST_WITNESS_TYPE_STRING`].
    pub fn sign_witness_transfer(
        &self,
        spender: Address,
        amount: U256,
        nonce: U256,
        deadline: u64,
        witness: [u8; 32],
    ) -> SignedWitnessTransfer {
        let token = self.token.address();
        let digest = witness_transfer_digest(
            self.permit2.address(),
            token,
            amount,
            spender,
            nonce,
            deadline,
            witness,
            TEST_WITNESS_TYPE_STRING,
        );
        SignedWitnessTransfer {
            transfer: SignedTransfer {
                token,
                amount,
                nonce,
                deadline,
                owner: self.alice,
                public_key: self.env.public_key(&self.alice),
                signature: sign_as(&self.env, self.alice, digest),
            },
            witness,
            witness_type_string: TEST_WITNESS_TYPE_STRING.to_string(),
        }
    }

    /// Alice signs a `PermitSingle` for `spender` on the fixture token.
    pub fn sign_permit(
        &self,
        spender: Address,
        amount: U256,
        expiration: u64,
        nonce: u64,
        sig_deadline: u64,
    ) -> SignedPermit {
        let token = self.token.address();
        let digest = permit_single_digest(
            self.permit2.address(),
            token,
            amount,
            expiration,
            nonce,
            spender,
            sig_deadline,
        );
        SignedPermit {
            owner: self.alice,
            public_key: self.env.public_key(&self.alice),
            signature: sign_as(&self.env, self.alice, digest),
            token,
            spender,
            amount,
            expiration,
            nonce,
            sig_deadline,
        }
    }

    /// Calls `permit_transfer_from` as `caller`, sending `requested` to `to`.
    pub fn submit_transfer(
        &mut self,
        caller: Address,
        t: &SignedTransfer,
        to: Address,
        requested: U256,
    ) -> OdraResult<()> {
        self.env.set_caller(caller);
        self.permit2.try_permit_transfer_from(
            t.token,
            t.amount,
            t.nonce,
            t.deadline,
            t.owner,
            t.public_key.clone(),
            t.signature.clone(),
            to,
            requested,
        )
    }

    /// Calls `permit_witness_transfer_from` as `caller`, sending `requested` to `to`.
    pub fn submit_witness_transfer(
        &mut self,
        caller: Address,
        t: &SignedWitnessTransfer,
        to: Address,
        requested: U256,
    ) -> OdraResult<()> {
        self.env.set_caller(caller);
        let s = &t.transfer;
        self.permit2.try_permit_witness_transfer_from(
            s.token,
            s.amount,
            s.nonce,
            s.deadline,
            s.owner,
            s.public_key.clone(),
            s.signature.clone(),
            to,
            requested,
            t.witness,
            t.witness_type_string.clone(),
        )
    }

    /// Calls `permit` as `caller`.
    pub fn submit_permit(&mut self, caller: Address, p: &SignedPermit) -> OdraResult<()> {
        self.env.set_caller(caller);
        self.permit2.try_permit(
            p.owner,
            p.public_key.clone(),
            p.signature.clone(),
            p.token,
            p.spender,
            p.amount,
            p.expiration,
            p.nonce,
            p.sig_deadline,
        )
    }
}
