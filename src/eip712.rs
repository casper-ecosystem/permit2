//! EIP-712 typed data for Permit2, built on `casper-eip-712`.
//!
//! Structs nest as in Uniswap's Permit2: each referenced type is appended to
//! the parent type string, and a nested field is encoded as its `hashStruct`.
use alloc::{string::String, vec::Vec};
use casper_eip_712::{
    encode_uint64, keccak256, DomainBuilder, DomainFieldValue, DomainSeparator, Eip712Struct,
};
use odra::casper_types::{KeyTag, U256};
use odra::prelude::*;

pub const DOMAIN_NAME: &str = "Permit2";
pub const DOMAIN_VERSION: &str = "1";

pub const TOKEN_PERMISSIONS_TYPE: &str = "TokenPermissions(address token,uint256 amount)";
pub const PERMIT_TRANSFER_FROM_TYPE: &str = "PermitTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline)TokenPermissions(address token,uint256 amount)";
pub const PERMIT_DETAILS_TYPE: &str =
    "PermitDetails(address token,uint256 amount,uint256 expiration,uint256 nonce)";
pub const PERMIT_SINGLE_TYPE: &str = "PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)PermitDetails(address token,uint256 amount,uint256 expiration,uint256 nonce)";

/// Prefix of the `PermitWitnessTransferFrom` type string. The signed type string
/// is this stub followed by the witness type string (`"<Type> witness)<Type>(...)..."`).
pub const PERMIT_WITNESS_TRANSFER_FROM_TYPE_STUB: &str =
    "PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,";

// keccak256(TOKEN_PERMISSIONS_TYPE)
pub const TOKEN_PERMISSIONS_TYPEHASH: [u8; 32] = [
    0x61, 0x83, 0x58, 0xac, 0x3d, 0xb8, 0xdc, 0x27, 0x4f, 0x0c, 0xd8, 0x82, 0x9d, 0xa7, 0xe2, 0x34,
    0xbd, 0x48, 0xcd, 0x73, 0xc4, 0xa7, 0x40, 0xae, 0xde, 0x1a, 0xde, 0xc9, 0x84, 0x6d, 0x06, 0xa1,
];
// keccak256(PERMIT_TRANSFER_FROM_TYPE)
pub const PERMIT_TRANSFER_FROM_TYPEHASH: [u8; 32] = [
    0x93, 0x9c, 0x21, 0xa4, 0x8a, 0x8d, 0xbe, 0x3a, 0x9a, 0x24, 0x04, 0xa1, 0xd4, 0x66, 0x91, 0xe4,
    0xd3, 0x9f, 0x65, 0x83, 0xd6, 0xec, 0x6b, 0x35, 0x71, 0x46, 0x04, 0xc9, 0x86, 0xd8, 0x01, 0x06,
];
// keccak256(PERMIT_DETAILS_TYPE)
pub const PERMIT_DETAILS_TYPEHASH: [u8; 32] = [
    0x16, 0x34, 0x33, 0xca, 0x58, 0xb6, 0x6e, 0x32, 0xf8, 0xd9, 0x0c, 0xe3, 0xf5, 0x2c, 0xde, 0x71,
    0xbe, 0x9d, 0x8b, 0x07, 0xa7, 0x7c, 0xda, 0x0e, 0x86, 0x8e, 0x3e, 0xea, 0xed, 0x10, 0x2b, 0x75,
];
// keccak256(PERMIT_SINGLE_TYPE)
pub const PERMIT_SINGLE_TYPEHASH: [u8; 32] = [
    0xf9, 0x67, 0xc8, 0x8c, 0x4a, 0xf3, 0x75, 0x71, 0x8d, 0x43, 0xbc, 0xb7, 0x4d, 0xc1, 0x2c, 0x10,
    0x9b, 0xfc, 0x1a, 0x0c, 0x2a, 0xa7, 0xb5, 0x82, 0xe3, 0x67, 0xf7, 0xbc, 0x6b, 0xa6, 0xfc, 0x57,
];

/// Domain bound to the chain and to this Permit2 deployment's package hash.
pub fn domain_separator(chain_name: String, contract: Address) -> DomainSeparator {
    DomainBuilder::new()
        .name(DOMAIN_NAME)
        .version(DOMAIN_VERSION)
        .custom_field("chain_name", DomainFieldValue::String(chain_name))
        .custom_field(
            "contract_package_hash",
            DomainFieldValue::Bytes32(contract.value()),
        )
        .build()
}

/// `keccak256(tag ‖ hash)`: tag 0 for accounts and 1 for contract packages,
/// so an account and a contract with the same bytes never collide.
pub fn encode_address(addr: Address) -> [u8; 32] {
    let mut bytes = [0u8; 33];
    bytes[0] = match addr {
        Address::Account(_) => KeyTag::Account as u8,
        Address::Contract(_) => KeyTag::Hash as u8,
    };
    bytes[1..].copy_from_slice(&addr.value());
    casper_eip_712::encode_address(casper_eip_712::Address::Casper(bytes))
}

pub fn encode_u256(value: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    value.to_big_endian(&mut out);
    out
}

pub struct TokenPermissions {
    pub token: Address,
    pub amount: U256,
}

impl Eip712Struct for TokenPermissions {
    fn type_string() -> &'static str {
        TOKEN_PERMISSIONS_TYPE
    }

    fn type_hash() -> [u8; 32] {
        TOKEN_PERMISSIONS_TYPEHASH
    }

    fn encode_data(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&encode_address(self.token));
        data.extend_from_slice(&encode_u256(self.amount));
        data
    }
}

pub struct PermitTransferFrom {
    pub permitted: TokenPermissions,
    pub spender: Address,
    pub nonce: U256,
    pub deadline: u64,
}

impl Eip712Struct for PermitTransferFrom {
    fn type_string() -> &'static str {
        PERMIT_TRANSFER_FROM_TYPE
    }

    fn type_hash() -> [u8; 32] {
        PERMIT_TRANSFER_FROM_TYPEHASH
    }

    fn encode_data(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(128);
        data.extend_from_slice(&self.permitted.hash_struct());
        data.extend_from_slice(&encode_address(self.spender));
        data.extend_from_slice(&encode_u256(self.nonce));
        data.extend_from_slice(&encode_uint64(self.deadline));
        data
    }
}

/// A `PermitTransferFrom` extended with a typed witness, as in Uniswap's
/// `permitWitnessTransferFrom`.
///
/// It cannot implement [`Eip712Struct`]: that trait needs a `&'static str` type
/// string, while this one depends on the runtime `witness_type_string`.
pub struct PermitWitnessTransferFrom {
    pub permitted: TokenPermissions,
    pub spender: Address,
    pub nonce: U256,
    pub deadline: u64,
    /// `hashStruct` of the witness value, appended as the last field.
    pub witness: [u8; 32],
    /// Witness field declaration and type definitions, appended to
    /// [`PERMIT_WITNESS_TRANSFER_FROM_TYPE_STUB`].
    pub witness_type_string: String,
}

impl PermitWitnessTransferFrom {
    /// `keccak256(PERMIT_WITNESS_TRANSFER_FROM_TYPE_STUB ‖ witness_type_string)`.
    pub fn type_hash(&self) -> [u8; 32] {
        let mut full = Vec::with_capacity(
            PERMIT_WITNESS_TRANSFER_FROM_TYPE_STUB.len() + self.witness_type_string.len(),
        );
        full.extend_from_slice(PERMIT_WITNESS_TRANSFER_FROM_TYPE_STUB.as_bytes());
        full.extend_from_slice(self.witness_type_string.as_bytes());
        keccak256(&full)
    }

    /// `keccak256(typeHash ‖ hashStruct(permitted) ‖ spender ‖ nonce ‖ deadline ‖ witness)`.
    pub fn hash_struct(&self) -> [u8; 32] {
        let mut data = Vec::with_capacity(192);
        data.extend_from_slice(&self.type_hash());
        data.extend_from_slice(&self.permitted.hash_struct());
        data.extend_from_slice(&encode_address(self.spender));
        data.extend_from_slice(&encode_u256(self.nonce));
        data.extend_from_slice(&encode_uint64(self.deadline));
        data.extend_from_slice(&self.witness);
        keccak256(&data)
    }
}

/// `keccak256(0x19 ‖ 0x01 ‖ domainSeparator ‖ hashStruct(message))`.
pub fn hash_witness_typed_data(
    domain: &DomainSeparator,
    message: &PermitWitnessTransferFrom,
) -> [u8; 32] {
    let mut data = Vec::with_capacity(66);
    data.extend_from_slice(&[0x19, 0x01]);
    data.extend_from_slice(&domain.separator_hash());
    data.extend_from_slice(&message.hash_struct());
    keccak256(&data)
}

pub struct PermitDetails {
    pub token: Address,
    pub amount: U256,
    pub expiration: u64,
    pub nonce: u64,
}

impl Eip712Struct for PermitDetails {
    fn type_string() -> &'static str {
        PERMIT_DETAILS_TYPE
    }

    fn type_hash() -> [u8; 32] {
        PERMIT_DETAILS_TYPEHASH
    }

    fn encode_data(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(128);
        data.extend_from_slice(&encode_address(self.token));
        data.extend_from_slice(&encode_u256(self.amount));
        data.extend_from_slice(&encode_uint64(self.expiration));
        data.extend_from_slice(&encode_uint64(self.nonce));
        data
    }
}

pub struct PermitSingle {
    pub details: PermitDetails,
    pub spender: Address,
    pub sig_deadline: u64,
}

impl Eip712Struct for PermitSingle {
    fn type_string() -> &'static str {
        PERMIT_SINGLE_TYPE
    }

    fn type_hash() -> [u8; 32] {
        PERMIT_SINGLE_TYPEHASH
    }

    fn encode_data(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(96);
        data.extend_from_slice(&self.details.hash_struct());
        data.extend_from_slice(&encode_address(self.spender));
        data.extend_from_slice(&encode_uint64(self.sig_deadline));
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use casper_eip_712::{hash_typed_data, Eip712Struct};
    use odra::casper_types::{account::AccountHash, contracts::ContractPackageHash};

    fn account(byte: u8) -> Address {
        Address::Account(AccountHash::new([byte; 32]))
    }

    fn contract(byte: u8) -> Address {
        Address::Contract(ContractPackageHash::new([byte; 32]))
    }

    fn sample_transfer() -> PermitTransferFrom {
        PermitTransferFrom {
            permitted: TokenPermissions {
                token: contract(1),
                amount: U256::from(500u64),
            },
            spender: account(2),
            nonce: U256::from(7u64),
            deadline: 1_000,
        }
    }

    #[test]
    fn typehashes_match_type_strings() {
        assert_eq!(
            keccak256(TOKEN_PERMISSIONS_TYPE.as_bytes()),
            TOKEN_PERMISSIONS_TYPEHASH
        );
        assert_eq!(
            keccak256(PERMIT_TRANSFER_FROM_TYPE.as_bytes()),
            PERMIT_TRANSFER_FROM_TYPEHASH
        );
        assert_eq!(
            keccak256(PERMIT_DETAILS_TYPE.as_bytes()),
            PERMIT_DETAILS_TYPEHASH
        );
        assert_eq!(
            keccak256(PERMIT_SINGLE_TYPE.as_bytes()),
            PERMIT_SINGLE_TYPEHASH
        );
    }

    #[test]
    fn account_and_contract_with_same_bytes_encode_differently() {
        assert_ne!(encode_address(account(9)), encode_address(contract(9)));
    }

    #[test]
    fn address_encoding_is_keccak_of_tag_and_hash() {
        let mut raw = [9u8; 33];
        raw[0] = 0x01;
        assert_eq!(encode_address(contract(9)), keccak256(&raw));
        raw[0] = 0x00;
        assert_eq!(encode_address(account(9)), keccak256(&raw));
    }

    #[test]
    fn nested_struct_is_encoded_as_its_hash() {
        let msg = sample_transfer();
        let mut expected = Vec::new();
        expected.extend_from_slice(&PERMIT_TRANSFER_FROM_TYPEHASH);
        expected.extend_from_slice(&msg.permitted.hash_struct());
        expected.extend_from_slice(&encode_address(msg.spender));
        expected.extend_from_slice(&encode_u256(msg.nonce));
        expected.extend_from_slice(&casper_eip_712::encode_uint64(msg.deadline));
        assert_eq!(msg.hash_struct(), keccak256(&expected));
    }

    #[test]
    fn every_transfer_field_changes_the_digest() {
        let domain = domain_separator("casper:casper-test".to_string(), contract(3));
        let base = hash_typed_data(&domain, &sample_transfer());

        let mut m = sample_transfer();
        m.permitted.token = contract(4);
        assert_ne!(hash_typed_data(&domain, &m), base);

        let mut m = sample_transfer();
        m.permitted.amount = U256::from(501u64);
        assert_ne!(hash_typed_data(&domain, &m), base);

        let mut m = sample_transfer();
        m.spender = account(5);
        assert_ne!(hash_typed_data(&domain, &m), base);

        let mut m = sample_transfer();
        m.nonce = U256::from(8u64);
        assert_ne!(hash_typed_data(&domain, &m), base);

        let mut m = sample_transfer();
        m.deadline = 1_001;
        assert_ne!(hash_typed_data(&domain, &m), base);
    }

    #[test]
    fn domain_binds_chain_name_and_contract() {
        let a = domain_separator("casper:casper-test".to_string(), contract(3)).separator_hash();
        let b = domain_separator("casper:casper".to_string(), contract(3)).separator_hash();
        let c = domain_separator("casper:casper-test".to_string(), contract(4)).separator_hash();
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn permit_single_and_transfer_digests_differ_for_same_values() {
        let domain = domain_separator("casper:casper-test".to_string(), contract(3));
        let single = PermitSingle {
            details: PermitDetails {
                token: contract(1),
                amount: U256::from(500u64),
                expiration: 0,
                nonce: 7,
            },
            spender: account(2),
            sig_deadline: 1_000,
        };
        assert_ne!(
            hash_typed_data(&domain, &single),
            hash_typed_data(&domain, &sample_transfer())
        );
    }

    fn to_hex(bytes: [u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Reference vectors computed with an independent, standard EIP-712 encoder
    // (keccak256; Casper address = keccak256(tag ‖ 32-byte hash)). They are the
    // reference for the TypeScript SDK.
    #[test]
    fn golden_digest_vectors() {
        let domain = domain_separator("casper:casper-test".to_string(), contract(0x33));
        assert_eq!(
            to_hex(domain.separator_hash()),
            "e1f1655ad0239b294905bbbcd1c3fc241f3021e56eae13c29accdf3e4286f055"
        );

        let transfer = PermitTransferFrom {
            permitted: TokenPermissions {
                token: contract(0x11),
                amount: U256::from(500u64),
            },
            spender: account(0x22),
            nonce: U256::from(7u64),
            deadline: 1000,
        };
        assert_eq!(
            to_hex(hash_typed_data(&domain, &transfer)),
            "4f84ca195caea8538b516c5b8392be40d1e625242738f61b0b8c255387550833"
        );

        let single = PermitSingle {
            details: PermitDetails {
                token: contract(0x11),
                amount: U256::MAX,
                expiration: 2000,
                nonce: 3,
            },
            spender: account(0x22),
            sig_deadline: 1500,
        };
        assert_eq!(
            to_hex(hash_typed_data(&domain, &single)),
            "57a384b2550ed543ff6f860932942cc5e6f39cdd9f64a5f18cf1910c5964872c"
        );
    }

    const TEST_WITNESS_TYPE_STRING: &str = "TestWitness witness)TestWitness(address recipient,uint256 value)TokenPermissions(address token,uint256 amount)";

    fn sample_witness_transfer() -> PermitWitnessTransferFrom {
        PermitWitnessTransferFrom {
            permitted: TokenPermissions {
                token: contract(0x11),
                amount: U256::from(500u64),
            },
            spender: account(0x22),
            nonce: U256::from(7u64),
            deadline: 1_000,
            witness: [0xab; 32],
            witness_type_string: TEST_WITNESS_TYPE_STRING.to_string(),
        }
    }

    #[test]
    fn witness_type_hash_is_stub_plus_witness_type_string() {
        let msg = sample_witness_transfer();
        let full = format!("{PERMIT_WITNESS_TRANSFER_FROM_TYPE_STUB}{TEST_WITNESS_TYPE_STRING}");
        assert_eq!(msg.type_hash(), keccak256(full.as_bytes()));
    }

    #[test]
    fn witness_is_encoded_last() {
        let msg = sample_witness_transfer();
        let mut expected = Vec::new();
        expected.extend_from_slice(&msg.type_hash());
        expected.extend_from_slice(&msg.permitted.hash_struct());
        expected.extend_from_slice(&encode_address(msg.spender));
        expected.extend_from_slice(&encode_u256(msg.nonce));
        expected.extend_from_slice(&encode_uint64(msg.deadline));
        expected.extend_from_slice(&msg.witness);
        assert_eq!(msg.hash_struct(), keccak256(&expected));
    }

    #[test]
    fn witness_digest_matches_golden_vector() {
        let domain = domain_separator("casper:casper-test".to_string(), contract(0x33));
        assert_eq!(
            to_hex(hash_witness_typed_data(&domain, &sample_witness_transfer())),
            "31ee40e9b58e43eeb663aa9a3de12723b66db005f93b54751995be0fa5870855"
        );
    }

    #[test]
    fn witness_and_type_string_change_the_digest() {
        let domain = domain_separator("casper:casper-test".to_string(), contract(0x33));
        let base = hash_witness_typed_data(&domain, &sample_witness_transfer());
        let mut m = sample_witness_transfer();
        m.witness[0] ^= 1;
        assert_ne!(hash_witness_typed_data(&domain, &m), base);
        let mut m = sample_witness_transfer();
        m.witness_type_string.push(' ');
        assert_ne!(hash_witness_typed_data(&domain, &m), base);
    }
}
