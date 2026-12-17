# Permit2 for Casper CEP-18 tokens

Odra implementation of Uniswap-style Permit2 for CEP-18 tokens.

## Entry points

| Entry point | Mode | Caller |
| --- | --- | --- |
| `init(chain_name, contract_name, contract_description, contract_icon_uri, contract_project_uri)` | Setup | Deployer (becomes admin) |
| `chain_name()`, `domain_separator()` | View | Anyone |
| `contract_name()`, `contract_description()`, `contract_icon_uri()`, `contract_project_uri()` | View (CEP-96) | Anyone |
| `permit_transfer_from(token, amount, nonce, deadline, owner, public_key, signature, to, requested_amount)` | Signature | Spender |
| `permit_witness_transfer_from(token, amount, nonce, deadline, owner, public_key, signature, to, requested_amount, witness, witness_type_string)` | Signature | Spender |
| `is_nonce_used(owner, nonce)` | View | Anyone |
| `invalidate_unordered_nonces(nonces)` | Signature | Owner |
| `approve(token, spender, amount, expiration)` | Allowance | Owner |
| `permit(owner, public_key, signature, token, spender, amount, expiration, nonce, sig_deadline)` | Allowance | Anyone |
| `transfer_from(owner, to, amount, token)` | Allowance | Spender |
| `allowance(owner, token, spender)` | View | Anyone |
| `lockdown(approvals)`, `invalidate_nonces(token, spender, new_nonce)` | Allowance | Owner |
| `get_admin()`, `get_pending_admin()`, `is_paused()` | View | Anyone |
| `pause()`, `unpause()` | Admin | Admin |
| `transfer_admin(new_admin)` | Admin | Admin |
| `accept_admin()` | Admin | Pending admin |

"Owner" always means a token owner; "admin" is the Permit2 contract administrator.

## Signing

EIP-712 typed data, domain `{ name: "Permit2", version: "1", chain_name, contract_package_hash }`.

```
PermitTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline)TokenPermissions(address token,uint256 amount)
PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)PermitDetails(address token,uint256 amount,uint256 expiration,uint256 nonce)
```

Address fields are 33-byte Casper values (`tag ‖ hash`, tag `00` account, `01` contract package) hashed with keccak256, so generic ethers/viem EIP-712 encoders cannot build these digests. Use the `casper-eip-712` TypeScript package and pass its Casper domain types (`name`, `version`, `chain_name`, `contract_package_hash`) explicitly.

The owner signs the 32-byte EIP-712 digest with Casper's `crypto::sign`: ed25519, or secp256k1 (ECDSA over the SHA-256 of the digest, 64-byte signature, no recovery byte). The signature is passed with its 1-byte algorithm tag (`01` ed25519, `02` secp256k1). Ethereum `eth_signTypedData_v4` output will not verify. The spender of `permit_transfer_from` is the caller.

`permit_witness_transfer_from` is `permit_transfer_from` plus a typed `witness` (the 32-byte `hashStruct` of an application-defined value) and a `witness_type_string`; it shares the nonce space with `permit_transfer_from` and emits `PermittedWitnessTransfer`. The signed type is `PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,` followed by `witness_type_string` (`"<Type> witness)<Type>(...)TokenPermissions(...)"`, referenced types in alphabetical order), and Permit2 does not parse the string: one that was not signed fails with `InvalidSignature`.

## Semantics

- Times are in seconds and inclusive: valid while `now <= deadline`.
- Allowance `expiration = 0` means the current block only. `amount = U256::MAX` is unlimited.
- Unordered nonces: any unused `U256`, single-use per owner, usable in any order. Each used nonce is one entry in the `used_nonces` named-key dictionary, keyed by `hex(blake2b(owner.to_bytes() ‖ nonce.to_bytes()))` (Casper `bytesrepr`), so off-chain readers can check it without calling the contract. The chain name is in the `chain_name` named key.
- `deadline`, `sig_deadline`, `expiration` and the permit `nonce` are `u64` on-chain although typed `uint256` in the signed data, so values above `u64::MAX` (e.g. Uniswap's `MaxUint256` sig deadline) can never be submitted.
- `invalidate_unordered_nonces` marks up to 256 of the caller's unordered nonces used, skips ones already used, and emits `UnorderedNonceInvalidation` with only the newly used nonces (none if nothing changed); more than 256 reverts with `ExcessiveInvalidation`. The transaction's runtime-args size usually binds first: Casper's Wasm lanes allow at most 1,024 bytes of args, and a random 256-bit nonce serializes to 33 bytes, so about 30 random nonces fit in one transaction (256 fit only when the nonces are small).
- `invalidate_nonces` reverts with `InvalidNonce` unless `new_nonce` is greater than the current nonce, and with `ExcessiveInvalidation` if it skips more than 65,535 nonces.
- `lockdown` sets the amount of each `(token, spender)` to zero and, as in Uniswap, leaves the permit nonce and expiration unchanged. An unused signed `PermitSingle` for the pair therefore still restores the allowance until its `sig_deadline`. To revoke a spender fully, for example after its key leaks, first call `invalidate_nonces(token, spender, new_nonce)` with `new_nonce` above the highest nonce the owner signed for the pair (usually the current nonce from `allowance` plus one), then `lockdown`. In the other order, a permit submitted between the two calls restores the allowance.
- Metadata (CEP-96): `init` takes an optional `contract_name`, `contract_description`, `contract_icon_uri` and `contract_project_uri`, stored in the CEP-96 named keys of the same names.
- Admin: the deployer is the admin. The role moves in two steps: `transfer_admin` names a pending admin, who must call `accept_admin`; until then the current admin keeps full control. The role cannot be renounced, so the contract can never be left paused with no one able to unpause it. It is backed by Odra's `Ownable2Step`, which is why its events and error names below say "owner".
- Pause (Odra `Pauseable`): while paused, `permit_transfer_from`, `permit_witness_transfer_from`, `approve`, `permit` and `transfer_from` revert with 21001 `UnpausedRequired`, before any nonce is consumed. Revocations (`lockdown`, `invalidate_nonces`, `invalidate_unordered_nonces`) and views keep working. `pause` when paused reverts with 21001; `unpause` when not paused with 21000 `PausedRequired`. `pause`, `unpause` and `transfer_admin` from anyone but the admin get 20001 `CallerNotTheOwner`; `accept_admin` from anyone but the pending admin gets 20002 `CallerNotTheNewOwner`.
- Errors: 40500 `SignatureExpired`, 40501 `InvalidSignature`, 40502 `InvalidSigner`, 40503 `NonceAlreadyUsed`, 40504 `InvalidNonce`, 40505 `AllowanceExpired`, 40506 `InsufficientAllowance`, 40507 `AmountExceedsPermitted`, 40508 `ExcessiveInvalidation`.

## Security considerations

Permit2 accepts a signature only from the key whose account hash is `owner`. It does not read the account's associated keys, their weights or its action thresholds.

- **Key rotation.** A Casper account hash is derived from the account's original public key and never changes. That key keeps signing valid transfers and permits after it is removed from the account's associated keys, and a rotated-in key cannot sign them at all. If you rotate out a key, for example after a compromise, revoke the Permit2 allowance by calling `approve(Permit2, 0)` on each CEP-18 token. `lockdown` and nonce invalidation are not enough, because the old key can sign new permits.
- **Multi-key accounts.** The original key alone can authorize transfers, whatever its weight and the account's thresholds. Accounts that rely on weighted keys or multisig, such as treasuries, should not approve Permit2.

## Events

Emitted through the Casper Event Standard (CES).

| Event | Emitted by | Fields |
| --- | --- | --- |
| `Approval` | `approve` | `owner`, `token`, `spender`, `amount`, `expiration` |
| `Permit` | `permit` | `owner`, `token`, `spender`, `amount`, `expiration`, `nonce` |
| `AllowanceTransfer` | `transfer_from` | `owner`, `spender`, `token`, `to`, `amount` |
| `PermittedTransfer` | `permit_transfer_from` | `owner`, `spender`, `token`, `to`, `amount`, `nonce` |
| `PermittedWitnessTransfer` | `permit_witness_transfer_from` | `PermittedTransfer` fields + `witness` |
| `UnorderedNonceInvalidation` | `invalidate_unordered_nonces` | `owner`, `nonces` |
| `NonceInvalidation` | `invalidate_nonces` | `owner`, `token`, `spender`, `new_nonce`, `old_nonce` |
| `Lockdown` | `lockdown`, once per pair | `owner`, `token`, `spender` |
| `OwnershipTransferStarted` | `transfer_admin` | `previous_owner` (current admin), `new_owner` (pending admin) |
| `OwnershipTransferred` | `init`, `accept_admin` | `previous_owner` (old admin), `new_owner` (new admin) |
| `Paused` / `Unpaused` | `pause` / `unpause` | `account` |

- `spender` is the caller of Permit2. The token's own transfer event names Permit2 as the spender, and a CEP-18 token may not emit events at all.
- An allowance can be tracked from events alone: `Approval` and `Permit` set it, `AllowanceTransfer` subtracts `amount` (unless the allowance is `U256::MAX`), and `Lockdown` sets the amount to zero without changing the nonce.
- `expiration` is the stored value: an `expiration` of `0` is already replaced by the block time. `Permit.nonce` is the nonce the permit consumed; the next one is `nonce + 1`.
- `witness` is the 32-byte `hashStruct` the owner signed. A spender that emits the readable witness values in its own event lets observers check them against this hash.
- `UnorderedNonceInvalidation.nonces` lists only the nonces the call newly marked used; nothing is emitted if none changed.

## Develop

Requires `nightly-2026-01-01` (pinned in `rust-toolchain`) with the `wasm32-unknown-unknown` target, `cargo-odra`, `wasm-strip` and `wasm-opt`.

```bash
cargo +nightly-2026-01-01 install cargo-odra --locked --force --ignore-rust-version
```

```bash
just test          # OdraVM
just test-casper   # real Casper execution engine
just build         # wasm/Permit2.wasm
```

`wasm/Permit2.wasm` is about 209 KB (214,247 bytes).

`TestToken` is a test-only CEP-18 with unrestricted `mint` and `force_approve`. Never deploy it to mainnet; the CLI deploys it only through the `DeployTestToken` scenario, for local and test networks.

## CLI

`permit2-cli` (built on `odra-cli`) deploys Permit2 and runs the signed flows against a live network. Contract addresses are recorded in `resources/<network>-contracts.toml`.

Setup: build the Wasm (`just build`), then copy `.env.example` to `.env` and fill in the node, network and key paths. Account 0 (`ODRA_CASPER_LIVENET_SECRET_KEY_PATH`) is the deployer (and so the Permit2 admin), token owner and signer for `Permit`; account 1 (`ODRA_CASPER_LIVENET_KEY_1`) is the spender that submits calls; account 2 (`ODRA_CASPER_LIVENET_KEY_2`) is the client that approves Permit2 and signs `PermitTransferFrom`.

```bash
just cli deploy                                   # Permit2, non-upgradable, chain name casper:<network>
just cli scenario DeployTestToken                 # test networks only: TestToken + 1,000,000 TST to account 0
just cli scenario ApprovePermit2                  # account 2 approves Permit2 on the token (U256::MAX)
just cli scenario PermitTransferFrom --amount 1000 --to <account-hash-...>
just cli scenario InvalidateUnorderedNonces --nonce 3 --nonce 7   # cancel account 0's unordered nonces
just cli scenario Permit --amount 5000            # signed allowance for account 1
just cli scenario TransferFrom --amount 2000 --to <account-hash-...>
just cli contract Permit2 allowance --owner <account-hash-...> --token <hash-...> --spender <account-hash-...>
```

Scenarios default `--token` to the deployed `TestToken`; pass `--token <hash-...>` for any other CEP-18. `PermitTransferFrom` picks a random unordered nonce unless `--nonce` is given. Run `just cli scenario <Name> --help` for every option.

The deploy script stores `casper:<ODRA_CASPER_LIVENET_CHAIN_NAME>` as the EIP-712 chain name. Set `PERMIT2_CHAIN_NAME` to store a different value; it cannot be changed after deployment. The CEP-96 metadata comes from `PERMIT2_CONTRACT_NAME`, `PERMIT2_CONTRACT_DESCRIPTION`, `PERMIT2_CONTRACT_ICON_URI` and `PERMIT2_CONTRACT_PROJECT_URI`; name and description default to `Permit2` and a short description, and the URIs stay unset unless given. These are also fixed at deployment.

`permit2-cli` is also a library: CLIs for contracts built on Permit2 reuse its deploy step (`deploy::load_or_deploy_permit2`), scenarios (`scenarios::{DeployTestToken, ApprovePermit2, ...}`), account and argument helpers, and signing (`flows::{domain, sign}`).
