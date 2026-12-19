# snarkVM-t-address

This fork of snarkVM adds transparent Aleo accounts, public transfers, staking and a prototype shielded credits pool on a development network. Validators sign with ECDSA P-521 or ML-DSA-65 alongside legacy Schnorr validators during migration. [snarkVM baseline](https://github.com/aleo-labs-protocol/snarkVM/commit/e6917e83ec0ad652bf98eb6ddbac30f3f4478c6a)

At devnet block 1,200, existing Aleo wallets can delegate to a registered t-address validator. Each delegator chooses a legacy, P-521 or ML-DSA-65 withdrawal address. The four-validator rehearsal for the SHA-256 prototype exercised all six combinations and checked replay from genesis through block 1,679.

## One identity for public balances and private delivery

This development prototype explores the identity design in [proposal 4055](https://github.com/aleo-labs-protocol/snarkVM/issues/4055) for the [address migration problem](https://github.com/aleo-labs-protocol/snarkVM/issues/4054). Use a **fresh development ledger**. Previous prototype addresses, signatures, balances and notes are incompatible. Existing 63-character Aleo addresses and their Schnorr signatures keep their encodings.

A wallet generates a signing key and an independent ML-KEM-768 view key. It gives the 115-character short address to a public payer. A private payer needs the 2,165-character long address. Both use Aleo's extended-length Bech32m and start with the same 109 characters, including `aleo1`. Each has its own checksum. Parse the long address with `ZAddress` and call `identity()` to get the short address. Truncating the text does not work.

The prototype uses these version and domain choices. All tags are one byte.

```text
spend_hash = BLAKE2b-512("aleo_spend_public_key" || signing_scheme || signing_public_key)
nk_pub = Poseidon4(serial_key_domain, nk)
kem_binding = 0x01 || SHA3-256("aleo_receive" || SHA3-256(ML-KEM-768 public key) || nk_pub)
short = 0x00 || BLAKE2b-512("aleo_identity" || spend_hash || kem_binding)
long  = short || spend_hash || 0x01 || nk_pub || ML-KEM-768 public key
```

The wallet derives the serial-number secret `nk` from the 64-byte view seed with a separate BLAKE2b domain. Keep that seed private. It lets the holder read notes and track spends. Signing still requires the spending key. This format omits the optional address diversification salt. Two long forms reveal whether they share a spending key or a receiving key.

Devices without encryption support use `KemBinding::NONE` (33 zero bytes). The constructors below select this public-only identity. Use `ZSigningKey::address` for a receiving account. Changing the KEM binding changes the identity, even with the same signing key. A signing device needs only the binding and its signing key.

| Account scheme | Tag | Public-key encoding | Constructor |
| --- | --- | --- | --- |
| ML-DSA-65 | `0x01` | 1,952-byte FIPS 204 public key | `TAddress::from_ml_dsa_65_public_key` |
| ECDSA P-521 | `0x02` | 67-byte compressed SEC1 point | `TAddress::from_p521_public_key` |

For public-only P-521 account authorization, pass the canonical unsigned body to `sign_p521_builtin_call` or `TAddress::verify_p521_builtin_call`. Both hash the ASCII prefix `aleo/builtin/v1` followed by the body with SHA-512. The signer returns 132 bytes, with `r` and low-`s` as 66-byte big-endian integers. The verifier checks the supplied public key against the claimed account and rejects high-`s` signatures. P-521 is a classical account scheme.

Run the address conformance tests from the repository root.

```sh
cargo test --locked -p snarkvm-console-account --test t_address
```

The fixture contains the public key from ML-DSA-65 group 2, case 26. Its expected address is `aleo1qrtg6qw4dlnmejzh7xs79qwgl8mlrtxhm0kn84kkxwsl08pjyeuj9rtjef8xwp93wth55wp6cx8v5r5ktfcq8y7qt9zcmy4nynfxcgzt0zygdn`. [NIST ACVP fixture](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/expectedResults.json)

The P-521 fixture uses the SEC 2 generator as its public key. Its expected address is `aleo1qpyp8ntg4a6zxtgv3pyfmf7cj052trnwyqtasz8w4j2wscs78pr0p96mglpdx93kxguf6ea69f9mdg4sz96qzqkax93nduyclvejhs5v2rs0vg`. The test checks an independently generated RFC 6979 signature over the account-call transcript.

## Using address and signature in Aleo instructions

In a development build, `address` in finalize scopes, constructors, views and mappings accepts either a legacy address or the short identity. Only a wallet handles the long form. The VM stores both account types under `credits.aleo/account`. Programs keep their existing identifiers and addresses. There is no alias table or automatic migration.

* Legacy typed literals keep their tags and bytes. Tags 18 and 19 encode a short address and an identity signature. Two short addresses compare by their 65 bytes. Legacy addresses compare by their x-coordinate and precede all short identities. Use `lt`, `lte`, `gt` or `gte` directly. Field and group casts and fixed-width serialization reject new values.
* `sign.verify` checks the legacy Schnorr signature or reconstructs the signer's identity from `scheme || signing_public_key || kem_binding || signature`. A mismatched identity fails. For new program signatures use `IdentitySignature::sign_program` on `Value::to_bytes_le()`. The signed message includes the KEM binding and the domain is `aleo/sign.verify/v1`. Built-in transactions and validator messages have separate domains.
* The development schedule activates these values and V26 pricing at block 120 and the shielded pool at 128. Default builds leave both disabled. Finalize estimates use the maximum address and signature sizes of 65 and 5,295 bytes, including in arrays and nested structs. This also affects programs using legacy values. A mapping write from `address` to `u64` costs 17,300 microcredits before the compute discount, up from 14,000. Requote fees for the activation block. Native calls charge for the actual signed size and scheme. Use `minimum_base_fee_for` with the signing scheme for an exact quote.
* Proved functions and closures still use legacy addresses, Schnorr signers and legacy record owners. No deployed programs are re-keyed. Use the signed native calls for transfers. There is no general proofless entry into arbitrary finalize scopes. The Leo compiler, a stored FullAddress type, bridge messages and application-specific role migrations are separate work.

```sh
cargo test --locked -p snarkvm-synthesizer --features dev-network --lib test_identity_instructions
```

## Moving an existing account

The old and new accounts have separate balances. For private credits, first call `credits.aleo/transfer_private_to_public` with the legacy record and a legacy recipient. Once that spend settles, sign a native `transfer_in` to the new short address. The new signer can then shield funds to the long address, leaving enough public credits to pay fees. Both public steps are visible. There is no automatic forwarding of records, allowances, staking positions or roles.

A program whose entire constructor is `assert.eq program_owner <legacy address>;` can change administrator in one upgrade. Replace the address in that guard with the short identity and pass the upgraded program, the current administrator's private key and the successor's signer and KEM binding to `VM::deploy_with_identity_owner`. The fee payer is a separate legacy account and may be the departing administrator. Both parties sign the same chain-specific handoff. The deployment ID covers the updated program, edition and new owner. The VM checks the prior administrator against the last deployed edition. A verification-key amendment preserves the administrator.

Later upgrades pass `None` for the former administrator and require the successor's signature. The program ID, program address and existing mapping keys stay in place. Other constructor policies require their own migration design.

## Z-addresses for private payments

The long form is 1,346 bytes. Bytes 0–64 hold the short identity, 65–128 the spend hash, 129 the KEM tag, 130–161 the serial-key commitment and 162–1345 the public encryption key. Parsing checks the key encoding and recomputes the identity. The long form exceeds the standard Bech32m length limit. Use the full parser and verify the destination with the recipient.

A wallet calls `DeliveryRequest::new` with its own long form for change. `address_input` puts the short identity in the typed input and adds the receiving keys from a supplied long form to a local table. Use `add_destination` for a known payee read from state. `ZTransfer::prove_request` resolves the output identities and sends change to the signer. A missing entry or public-only recipient fails before proving. The table stays off chain. This API serves the native Z pool. Arbitrary Varuna record casts still accept legacy owners only.

Authenticate the entire Z-address before sending. A checksum cannot establish ownership. Keep the independent 64-byte view seed with the wallet backup. Rotating the view key changes the destination. Earlier payments still require the earlier view key.

### Sending and receiving credits

1. Generate an independent `ZViewKey`. Use `ZSigningKey::address` to combine its public key with a signing identity. A recipient needs the view key to read payments and the signing key to spend. Fund the signer's T account for fees before spending.
2. Use `ZTransfer::shield` to create one encrypted note from public credits. For every Z transaction call `ZTransfer::sign` with the chain genesis, a canonical state root, expiry, priority fee, fresh salt, signing key and the signer’s KEM binding. Wrap the result with `Transaction::from_builtin` and submit it. Wait for an accepted receipt.
3. Scan accepted `z_transfer` outputs in block, transaction and output order. Call `ZRecord::open` with the genesis, destination and view key. Keep the opening private. Use `ZInput::from_history` with all accepted commitments through a confirmed transaction to build an inclusion path. Check `z_spent` for the opening's nullifier.
4. Call `ZTransfer::pay` to spend one note. The wallet sends the requested amount and returns any remainder to a Z-address with the same identity as the input. A full spend has a single output. Use `ZTransfer::unshield` to withdraw one whole note to the signing T account.

### What validators check

The native `z_transfer` call uses tag 11. The signed body commits to the length and digest of the payload, including its proof and encrypted outputs. The T signature authenticates the transaction and fixes the spending identity for an input. The signer pays the fee from the public T balance. Each transaction pays its serialized size in microcredits plus the signature verification cost, a provisional 100,000 microcredit finalize charge and the priority fee.

A hiding Varuna proof checks inclusion under a known root, derives a unique nullifier for the input and checks that the input plus public deposit equals the outputs plus public withdrawal. The circuit constrains each private amount to a positive 64-bit integer for an active note. Each output carries an ML-KEM-768 ciphertext, a Poseidon commitment to the owner, amount and secret blind, and a masked amount. The proof checks the mask using the same blind and a hash of the ciphertext.

The VM maintains a 32-level append-only commitment tree in `credits_t.aleo`. The mappings `z_notes`, `z_frontier` and `z_roots` track indices, partial subtrees and accepted anchors. The `z_metadata` mapping holds the note count at `0u8` and pool balance at `1u8`. The VM rejects confirmed duplicate commitments and spent nullifiers at admission. It checks again during finalization. If two transactions race to spend one note in a block, the second action rolls back and pays only its fee.

### Privacy and limits

The T signer, fee, deposit and withdrawal amounts, output count and nullifier are public. The proof hides the input position, output owners and payment split. Public withdrawals and small pools can still reveal these relationships. Spending publishes the hash of the encryption key and the serial-key commitment. Validators check both against the authenticated identity. The circuit checks the commitment against a private serial key and derives the nullifier from that key and the note commitment. The sender cannot derive it from the original opening alone. Reusing receiving keys can link spends. Z outputs carry no sender ciphertext.

The wallet derives the blind using BLAKE2b-512 over a domain, network, genesis, full Z-address and fresh ML-KEM shared secret. The recipient checks the opening against the commitment. The circuit does not verify ML-KEM encapsulation or that the blind belongs to the intended recipient. A malformed delivery can lock funds permanently. Use disposable devnet funds only. Varuna is the existing Aleo prover and provides no post-quantum proof guarantee.

### Verification

The local ledger test rejects a program before activation, requotes its deployment fee and accepts it at block 120. Its constructor compared a legacy address to a short identity, verified an ML-DSA-65 signature with `sign.verify` and stored a balance under the short identity. A second ledger replayed the serialized blocks from genesis and matched the state roots and balance. The public transfer and shielded settlement tests also passed on this format. The earlier four-validator rehearsal used the previous address encoding.

Run the [ledger replay test](ledger/src/tests.rs) and [proof binding test](ledger/block/src/transaction/builtin/z_transfer.rs) with the development schedule.

```sh
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger --features dev-network --lib -- \
  test_identity_program_activation_and_replay test_z_pool_settlement_and_replay
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger-block --features snarkvm-console/dev-network --lib test_z_proof_binding
```

### Offline wallet envelopes

`ZPayment` is a separate AES-GCM format for wallet interoperability tests. These envelopes carry no ledger value. Only an accepted transaction creates a spendable on-chain note.

1. Generate a `ZViewKey` independently of the signing key. Use `ZSigningKey::address` locally or construct a `ZAddress` from the two public keys and the serial-key commitment. Share only the address.
2. Call `ZPayment::<N>::seal` with the genesis hash, destinations and positive microcredit amounts. Each output uses a fresh ML-KEM-768 shared secret for one AES-256-GCM encryption. The authenticated data binds the network, genesis, header, output position, complete address and KEM ciphertext. There is no sender ciphertext.
3. Check the delivery against an independently authenticated payment ID with `ZPayment::decode`. Use `open` with the destination and view key to read the amount. Anyone can create a new delivery, so successful decryption alone cannot establish that funds were received on-chain.
4. Use `ZNote::spend` with the matching signing key to prepare a payment and return any change to the original Z-address. `verify_spend` checks the signature over the input payment ID, output index and new payment ID. Keep the detached authorization private because it contains the signer's public key.

The wallet envelope is an experimental format. Its 35-byte header contains a version byte, a little-endian 16-bit output count and 32 random bytes. Each 1,124-byte output contains the KEM ciphertext, a 12-byte nonce, the encrypted 8-byte amount and a 16-byte authentication tag.

The [wallet tests](console/account/tests/z_payment.rs) show both signing schemes, a payment with change and a follow-up spend. The second command runs bidirectional interoperability checks with Node.js 24.7 or later.

```sh
cargo test --locked -p snarkvm-console-account --test z_address --test z_payment
cargo test --locked -p snarkvm-console-account --test z_payment -- --ignored z_payment_interop
```

## ARC-0051 proof of concept

The development VM runs `mldsa65.verify`, `mldsa65.verify.ctx` and `ecdsa.verify.p521.sha512` in finalize, constructors and views. V25 activates the opcodes and the 8,192-element array limit. The default development schedule activates V25 at height 28.

The opcode tests cover NIST ACVP and Wycheproof vectors, ML-DSA contexts and both forms of a P-521 signature. They also feed signatures from the native T-address signers through the program opcodes with the original signing context or domain. The VM tests deploy programs across the V25 boundary, run their finalize scopes and check the stored results. [ARC-0051 proposal](https://github.com/aleo-labs-protocol/ARCs/pull/160)

```sh
cargo test --locked -p snarkvm-synthesizer-program --test lib -- \
  instruction::ecdsa_p521:: instruction::mldsa65::
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-synthesizer --features dev-network \
  --lib -- --include-ignored vm::tests::test_v25::
```

## Public transfers on a development ledger

A legacy account signs `transfer_in` with its Aleo key and pays the fee from its public balance. A transparent account signs `transfer` or `transfer_out` with ML-DSA-65 or P-521 and pays from its transparent balance. ML-DSA-65 uses the pure FIPS 204 signing interface with the context `aleo/builtin/v1` and the canonical unsigned body as its message.

The `dev-network` build initializes the native staking mappings in `credits_t.aleo` at height 120. The minimum base fee is the sum of three costs. Storage costs one microcredit for each byte of the signed transaction. The finalize cost is that of the `credits.aleo` function with the same state changes, for example `transfer_public` for a transfer. The signature cost is the price of the finalize opcode for the signer's scheme: `sign.verify`, `mldsa65.verify` or `ecdsa.verify.p521.sha512`. The finalize cost counts toward the transaction and block spend limits. Built-in transactions have no per-block count limit; they share the batch transmission limit with executions. The payer authorizes the amount, base fee, priority fee, network, genesis, state root, expiry and salt together. The transaction ID commits to this intent. A confirmed action failure keeps only the fee debit. Both confirmed outcomes keep the same intent ID. A failed admission can be resubmitted. If the ledger records an ID as aborted, the node's existing duplicate rules require a fresh salt and signature for another attempt.

Run the canonical wire fixture and the local ledger test from this checkout. The ledger test exercises the activation boundary, both account schemes, replay and fee accounting. [100-credit transfer fixture](ledger/block/tests/fixtures/builtin_transfer_in_v1.json)

```sh
cargo test --locked -p snarkvm-ledger-block --test builtin_transfer
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger --features dev-network,rocks \
  --lib test_builtin_public_transfers_on_local_ledger
```

A companion snarkOS build must use the same VM revision and typed mapping keys. Query public balances using `credits.aleo/account` and either the 63-character address or the 115-character short form. Wallets must retain the KEM binding to sign as a receiving account. The public-only signing helpers derive a different identity from the same signing key.

<p align="center">
    <img alt="snarkVM" width="1412" src=".resources/snarkVM-banner.png">
</p>

<p align="center">
    <a href="https://github.com/aleo-labs-protocol/snarkVM/actions/workflows/ci.yml?query=branch%3Astaging"><img src="https://github.com/aleo-labs-protocol/snarkVM/actions/workflows/ci.yml/badge.svg?branch=staging"></a>
    <a href="https://codecov.io/gh/ProvableHQ/snarkVM"><img src="https://codecov.io/gh/ProvableHQ/snarkVM/branch/master/graph/badge.svg?token=cck8tS9HpO"/></a>
    <a href="https://discord.gg/aleo"><img src="https://img.shields.io/discord/700454073459015690?logo=discord"/></a>
    <a href="https://twitter.com/AleoHQ"><img src="https://img.shields.io/twitter/follow/AleoHQ?style=social"/></a>
    <a href="https://github.com/ProvableHQ/snarkVM"><img src="https://img.shields.io/badge/contributors-41-ee8449"/></a>
</p>

## Table of Contents

* [1. Overview](#1-overview)
* [2. Build Guide](#2-build-guide)
* [3. Contributors](#3-contributors)
* [4. License](#4-license)

## 1. Overview

| Package             | crates.io                                                                                                         | docs.rs                                                                                              |       `std`        |       `wasm`       | Description                                   |
|:-------------------:|:-----------------------------------------------------------------------------------------------------------------:|:----------------------------------------------------------------------------------------------------:|:------------------:|:------------------:|:----------------------------------------------|
| snarkvm             | [![crates.io](https://img.shields.io/crates/v/snarkvm)            ](https://crates.io/crates/snarkvm)             | [![docs.rs](https://img.shields.io/docsrs/snarkvm)            ](https://docs.rs/snarkvm)             | :white_check_mark: | :white_check_mark: | Meta-package that contains all other crates   |
| snarkvm-algorithms  | [![crates.io](https://img.shields.io/crates/v/snarkvm-algorithms) ](https://crates.io/crates/snarkvm-algorithms)  | [![docs.rs](https://img.shields.io/docsrs/snarkvm-algorithms) ](https://docs.rs/snarkvm-algorithms)  | :white_check_mark: | :white_check_mark: |                                               |
| snarkvm-circuit     | [![crates.io](https://img.shields.io/crates/v/snarkvm-circuit)    ](https://crates.io/crates/snarkvm-circuit)     | [![docs.rs](https://img.shields.io/docsrs/snarkvm-circuit)    ](https://docs.rs/snarkvm-circuit)     | :white_check_mark: | :white_check_mark: | Arithmetic circuits for snarkVM               |
| snarkvm-console     | [![crates.io](https://img.shields.io/crates/v/snarkvm-console)    ](https://crates.io/crates/snarkvm-console)     | [![docs.rs](https://img.shields.io/docsrs/snarkvm-console)    ](https://docs.rs/snarkvm-console)     | :white_check_mark: | :white_check_mark: |                                               |
| snarkvm-curves      | [![crates.io](https://img.shields.io/crates/v/snarkvm-curves)     ](https://crates.io/crates/snarkvm-curves)      | [![docs.rs](https://img.shields.io/docsrs/snarkvm-curves)     ](https://docs.rs/snarkvm-curves)      | :white_check_mark: | :white_check_mark: | Cryptographic curves for snarkVM              |
| snarkvm-fields      | [![crates.io](https://img.shields.io/crates/v/snarkvm-fields)     ](https://crates.io/crates/snarkvm-fields)      | [![docs.rs](https://img.shields.io/docsrs/snarkvm-fields)     ](https://docs.rs/snarkvm-fields)      | :white_check_mark: | :white_check_mark: | Arithmetic fields for snarkVM                 |
| snarkvm-ledger      | [![crates.io](https://img.shields.io/crates/v/snarkvm-ledger)     ](https://crates.io/crates/snarkvm-ledger)      | [![docs.rs](https://img.shields.io/docsrs/snarkvm-ledger)     ](https://docs.rs/snarkvm-ledger)      | :white_check_mark: | :white_check_mark: | Ledger implementation for the Aleo blockchain |
| snarkvm-parameters  | [![crates.io](https://img.shields.io/crates/v/snarkvm-parameters) ](https://crates.io/crates/snarkvm-parameters)  | [![docs.rs](https://img.shields.io/docsrs/snarkvm-parameters) ](https://docs.rs/snarkvm-parameters)  | :white_check_mark: | :white_check_mark: |                                               |
| snarkvm-synthesizer | [![crates.io](https://img.shields.io/crates/v/snarkvm-synthesizer)](https://crates.io/crates/snarkvm-synthesizer) | [![docs.rs](https://img.shields.io/docsrs/snarkvm-synthesizer)](https://docs.rs/snarkvm-synthesizer) | :white_check_mark: | :white_check_mark: | Program synthesizer for snarkVM               |
| snarkvm-utilities   | [![crates.io](https://img.shields.io/crates/v/snarkvm-utilities)  ](https://crates.io/crates/snarkvm-utilities)   | [![docs.rs](https://img.shields.io/docsrs/snarkvm-utilities)  ](https://docs.rs/snarkvm-utilities)   | :white_check_mark: | :white_check_mark: | Helper functions for snarkVM                   |
| snarkvm-wasm        | [![crates.io](https://img.shields.io/crates/v/snarkvm-wasm)       ](https://crates.io/crates/snarkvm-wasm)        | [![docs.rs](https://img.shields.io/docsrs/snarkvm-wasm)       ](https://docs.rs/snarkvm-wasm)        | :white_check_mark: | :white_check_mark: | WASM bindings for snarkVM                     |
  
For more information, visit [Welcome to Aleo](https://github.com/AleoNet/welcome) to get started.

## 2. Build Guide

### 2.1 Install Rust

We recommend installing Rust using [rustup](https://www.rustup.rs/). You can install `rustup` as follows:

- macOS or Linux:
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  ```

  For macOS users, you will need to subsequently install the following packages:
  ```bash
  brew install pkgconf
  brew install openssl
  ```

- Windows (64-bit):

  Download the [Windows 64-bit executable](https://win.rustup.rs/x86_64) or
  [Windows 32-bit executable](https://win.rustup.rs/i686) and follow the on-screen instructions.

### 2.2 Using snarkVM as a Library

snarkVM is primarily designed to be used as a library in Rust projects. Add it to your `Cargo.toml` with your favourite published version:

```toml
[dependencies]
snarkvm = "<major>.<minor>.<patch>"
```

### 2.3 Build from Source Code

You can also build snarkVM from source:

```bash
# Fetch the repository's development (staging) branch
git clone --branch staging --single-branch https://github.com/ProvableHQ/snarkVM.git 
cd snarkVM
# Build the library
cargo build --release
```

## 3. Contributors

Thank you for helping make snarkVM better!  
[🧐 What do the emojis mean?](https://allcontributors.org/docs/en/emoji-key)

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/howardwu"><img src="https://avatars.githubusercontent.com/u/9260812?v=4?s=100" width="100px;" alt="Howard Wu"/><br /><sub><b>Howard Wu</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkVM/commits?author=howardwu" title="Code">💻</a> <a href="#maintenance-howardwu" title="Maintenance">🚧</a> <a href="#ideas-howardwu" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Ahowardwu" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/raychu86"><img src="https://avatars.githubusercontent.com/u/14917648?v=4?s=100" width="100px;" alt="Raymond Chu"/><br /><sub><b>Raymond Chu</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=raychu86" title="Code">💻</a> <a href="#maintenance-raychu86" title="Maintenance">🚧</a> <a href="#ideas-raychu86" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Araychu86" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/d0cd"><img src="https://avatars.githubusercontent.com/u/23022326?v=4?s=100" width="100px;" alt="d0cd"/><br /><sub><b>d0cd</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=d0cd" title="Code">💻</a> <a href="#maintenance-d0cd" title="Maintenance">🚧</a> <a href="#ideas-d0cd" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Ad0cd" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Pratyush"><img src="https://avatars.githubusercontent.com/u/3220730?v=4?s=100" width="100px;" alt="Pratyush Mishra"/><br /><sub><b>Pratyush Mishra</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=Pratyush" title="Code">💻</a> <a href="#maintenance-Pratyush" title="Maintenance">🚧</a> <a href="#ideas-Pratyush" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3APratyush" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://victorsintnicolaas.com/"><img src="https://avatars.githubusercontent.com/u/24724627?v=4?s=100" width="100px;" alt="vicsn"/><br /><sub><b>vicsn</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=vicsn" title="Code">💻</a> <a href="#maintenance-vicsn" title="Maintenance">🚧</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=vicsn" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Avicsn" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/ljedrz"><img src="https://avatars.githubusercontent.com/u/3750347?v=4?s=100" width="100px;" alt="ljedrz"/><br /><sub><b>ljedrz</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=ljedrz" title="Code">💻</a> <a href="#tool-ljedrz" title="Tools">🔧</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Aljedrz" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/iamalwaysuncomfortable"><img src="https://avatars.githubusercontent.com/u/26438809?v=4?s=100" width="100px;" alt="Mike Turner"/><br /><sub><b>Mike Turner</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=iamalwaysuncomfortable" title="Code">💻</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=iamalwaysuncomfortable" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Aiamalwaysuncomfortable" title="Reviewed Pull Requests">👀</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/collinc97"><img src="https://avatars.githubusercontent.com/u/16715212?v=4?s=100" width="100px;" alt="Collin Chin"/><br /><sub><b>Collin Chin</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=collinc97" title="Code">💻</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=collinc97" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/pulls?q=is%3Apr+reviewed-by%3Acollinc97" title="Reviewed Pull Requests">👀</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://alessandrocoglio.info"><img src="https://avatars.githubusercontent.com/u/2409151?v=4?s=100" width="100px;" alt="Alessandro Coglio"/><br /><sub><b>Alessandro Coglio</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=acoglio" title="Code">💻</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=acoglio" title="Documentation">📖</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=acoglio" title="Tests">⚠️</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/niklaslong"><img src="https://avatars.githubusercontent.com/u/13221615?v=4?s=100" width="100px;" alt="Niklas Long"/><br /><sub><b>Niklas Long</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=niklaslong" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/jules"><img src="https://avatars.githubusercontent.com/u/30194392?v=4?s=100" width="100px;" alt="jules"/><br /><sub><b>jules</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=jules" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/amousa11"><img src="https://avatars.githubusercontent.com/u/12452142?v=4?s=100" width="100px;" alt="Ali Mousa"/><br /><sub><b>Ali Mousa</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=amousa11" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://www.chenweikeng.com/"><img src="https://avatars.githubusercontent.com/u/14937807?v=4?s=100" width="100px;" alt="Weikeng Chen"/><br /><sub><b>Weikeng Chen</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=weikengchen" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/evan-schott"><img src="https://avatars.githubusercontent.com/u/53463459?v=4?s=100" width="100px;" alt="Evan Schott"/><br /><sub><b>Evan Schott</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=evan-schott" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Protryon"><img src="https://avatars.githubusercontent.com/u/8600837?v=4?s=100" width="100px;" alt="Max Bruce"/><br /><sub><b>Max Bruce</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=Protryon" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/zhiqiangxu"><img src="https://avatars.githubusercontent.com/u/1265027?v=4?s=100" width="100px;" alt="zhiqiangxu"/><br /><sub><b>zhiqiangxu</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=zhiqiangxu" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/jrchatruc"><img src="https://avatars.githubusercontent.com/u/49622509?v=4?s=100" width="100px;" alt="Javier Rodríguez Chatruc"/><br /><sub><b>Javier Rodríguez Chatruc</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=jrchatruc" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/emmorais"><img src="https://avatars.githubusercontent.com/u/13047772?v=4?s=100" width="100px;" alt="Eduardo Morais"/><br /><sub><b>Eduardo Morais</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=emmorais" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/zvolin"><img src="https://avatars.githubusercontent.com/u/34972409?v=4?s=100" width="100px;" alt="Maciej Zwoliński"/><br /><sub><b>Maciej Zwoliński</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=zvolin" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/ilitteri"><img src="https://avatars.githubusercontent.com/u/67517699?v=4?s=100" width="100px;" alt="Ivan Litteri"/><br /><sub><b>Ivan Litteri</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=ilitteri" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/FranFiuba"><img src="https://avatars.githubusercontent.com/u/5733366?v=4?s=100" width="100px;" alt="Francisco Strambini"/><br /><sub><b>Francisco Strambini</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=FranFiuba" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/HarukaMa"><img src="https://avatars.githubusercontent.com/u/861659?v=4?s=100" width="100px;" alt="Haruka"/><br /><sub><b>Haruka</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/issues?q=author%3AHarukaMa" title="Bug reports">🐛</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=HarukaMa" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/StarLI-Trapdoor"><img src="https://avatars.githubusercontent.com/u/55707687?v=4?s=100" width="100px;" alt="StarLI-Trapdoor"/><br /><sub><b>StarLI-Trapdoor</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=StarLI-Trapdoor" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/vvp"><img src="https://avatars.githubusercontent.com/u/700877?v=4?s=100" width="100px;" alt="Vesa-Ville"/><br /><sub><b>Vesa-Ville</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=vvp" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/joske"><img src="https://avatars.githubusercontent.com/u/532423?v=4?s=100" width="100px;" alt="Jos Dehaes"/><br /><sub><b>Jos Dehaes</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=joske" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/apruden2008"><img src="https://avatars.githubusercontent.com/u/39969542?v=4?s=100" width="100px;" alt="apruden2008"/><br /><sub><b>apruden2008</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=apruden2008" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/evanmarshall"><img src="https://avatars.githubusercontent.com/u/1102811?v=4?s=100" width="100px;" alt="Evan Marshall"/><br /><sub><b>Evan Marshall</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/issues?q=author%3Aevanmarshall" title="Bug reports">🐛</a> <a href="https://github.com/ProvableHQ/snarkvm/commits?author=evanmarshall" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/psivesely"><img src="https://avatars.githubusercontent.com/u/3538418?v=4?s=100" width="100px;" alt="Psi Vesely"/><br /><sub><b>Psi Vesely</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=psivesely" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/swift-mx"><img src="https://avatars.githubusercontent.com/u/80231732?v=4?s=100" width="100px;" alt="swift-mx"/><br /><sub><b>swift-mx</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=swift-mx" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://www.linkedin.com/in/ignacio-avecilla-39386a191/"><img src="https://avatars.githubusercontent.com/u/63374472?v=4?s=100" width="100px;" alt="Nacho Avecilla"/><br /><sub><b>Nacho Avecilla</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=IAvecilla" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/qy3u"><img src="https://avatars.githubusercontent.com/u/65523321?v=4?s=100" width="100px;" alt="qy3u"/><br /><sub><b>qy3u</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=qy3u" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/happysalada"><img src="https://avatars.githubusercontent.com/u/5317234?v=4?s=100" width="100px;" alt="Yt"/><br /><sub><b>Yt</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=happysalada" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/unordered-set"><img src="https://avatars.githubusercontent.com/u/78592281?v=4?s=100" width="100px;" alt="Kostyan"/><br /><sub><b>Kostyan</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=unordered-set" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/stanlagermin"><img src="https://avatars.githubusercontent.com/u/40028493?v=4?s=100" width="100px;" alt="stanlagermin"/><br /><sub><b>stanlagermin</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=stanlagermin" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/sukey2008"><img src="https://avatars.githubusercontent.com/u/35202440?v=4?s=100" width="100px;" alt="Sukey"/><br /><sub><b>Sukey</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=sukey2008" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/AlexZhao6666"><img src="https://avatars.githubusercontent.com/u/136443781?v=4?s=100" width="100px;" alt="Alex Zhao"/><br /><sub><b>Alex Zhao</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=AlexZhao6666" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/ghostant-1017"><img src="https://avatars.githubusercontent.com/u/53888545?v=4?s=100" width="100px;" alt="ghost ant"/><br /><sub><b>ghost ant</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=ghostant-1017" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/psivesely"><img src="https://avatars.githubusercontent.com/u/3538418?v=4?s=100" width="100px;" alt="Psi Vesely"/><br /><sub><b>Psi Vesely</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=psivesely" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/features/security"><img src="https://avatars.githubusercontent.com/u/27347476?v=4?s=100" width="100px;" alt="Dependabot"/><br /><sub><b>Dependabot</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=dependabot" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/apps/dependabot-preview"><img src="https://avatars.githubusercontent.com/u/27347476?v=4?s=100" width="100px;" alt="Dependabot Preview"/><br /><sub><b>Dependabot Preview</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=dependabot-preview" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://allcontributors.org/"><img src="https://avatars.githubusercontent.com/u/46410174?v=4?s=100" width="100px;" alt="All Contributors"/><br /><sub><b>All Contributors</b></sub></a><br /><a href="https://github.com/ProvableHQ/snarkvm/commits?author=all-contributors" title="Documentation">📖</a></td>
    </tr>
  </tbody>
  <tfoot>
    <tr>
      <td align="center" size="13px" colspan="7">
        <img src="https://raw.githubusercontent.com/all-contributors/all-contributors-cli/1b8533af435da9854653492b1327a23a4dbd0a10/assets/logo-small.svg">
          <a href="https://all-contributors.js.org/docs/en/bot/usage">Add your contributions</a>
        </img>
      </td>
    </tr>
  </tfoot>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification. Contributions of any kind welcome!

## 4. License

[![License: GPL v3](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE.md)
