# snarkvm-pq-address

This development branch compares the two migration routes from the 18 December 2026 working draft. It builds on the [published T-address prototype](https://github.com/snarkworld/snarkVM/commit/d0075c8ef9776b5bab46dfbcd30b863d37ede847). The tests use disposable keys and local ledgers. No mainnet activation or migration deadline is set.

## One prefix for three wallet inputs

| Input to `PaymentAddress<N>` | Payload | Bech32m text | Public account |
| --- | --- | --- | --- |
| Legacy | 32 bytes | 63 characters | Original `credits.aleo/account` key |
| Short | Scheme byte and 64-byte BLAKE2b digest | 115 characters | 65-byte `credits.aleo/account` key |
| Long | Short payload and 1,184-byte ML-KEM-768 encapsulation key | 2,010 characters | Same key as the short form |

All three begin with `aleo1`. The short payload is `scheme || BLAKE2b-512(scheme || canonical_public_key)`. Each form has its own six-character checksum. The long form ends its data with three zero padding bits. Decode the address and re-encode its signing identity to recover the short form. Truncating the text loses the checksum. The long form exceeds even the default 1,023-character limit of the Rust Bech32 library. Both new forms use Aleo's extended-length Bech32m implementation. Test length limits and scanning on each wallet, exchange and device. Authenticate the complete destination independently of its checksum.

For a public transfer, parse the wallet text as `BuiltinAddress<N>` and use it as the recipient of `BuiltinAction::Transfer`. The signer authorizes the public account key. The encryption key stays out of the signed intent. Signed transaction JSON requires the canonical short spelling for transparent accounts. The binary transaction format and staking keys match the published BLAKE2b prototype. The earlier `aleot1` spelling belongs to that branch.

For an offline private payment, parse `PaymentAddress<N>` and call `private_destination()`. Legacy and short inputs require additional authenticated information. A saved short identity can verify a long destination using `verify_binding`, the signer's ML-DSA public key, network, genesis and an independently trusted revision. For a saved legacy identifier, obtain the linked identity from a trusted local registry with `registered_signer`. The sender still needs the signed long destination. A directly shared long address needs an authenticated channel.

For a persistent receiving wallet, back up a fresh 64-byte ML-KEM seed independently of the signing key. Restore it with `RecordDecryptionKey::from_seed` and derive the long address with `destination`. Keep older seeds to read earlier payments. The signing identity stays the same when the encryption key rotates.

The sender supplies a unique 32-byte payment context bound to the chain and calls `PrivatePayment::seal` with one destination and amount per output. The recipient obtains the envelope bytes and the authenticated delivery ID. Call `PrivatePayment::decode` to check the delivery and `open` to scan each output with the retained keys. The [two-recipient test](console/account/tests/private_payment.rs) shows the complete sequence.

## One public balance mapping

On a fresh development ledger, built-in transfers, fees, bonds and claims use `credits.aleo/account` for both families. Legacy entries keep their existing storage keys. The new account starts empty until funded. The long and short forms share one key, even after encryption-key rotation. Native staking metadata remains in `credits_t.aleo`. Start a fresh chain for this experiment. There is no migration from an earlier development ledger with a separate transparent balance mapping.

The Rust `AccountAddress<N>` enum is also exported as `BuiltinAddress<N>`. Parse wallet text into this enum and call `mapping_key()` to get a native `address` plaintext. The VM and circuit represent legacy values as `Literal::Address` and short signing identities as `Literal::Transparent`. Legacy literals retain wire variant 0 and their 32-byte payload. Variant 18 carries all 65 bytes of the signing identity. Only the wallet accepts the long form. The optional `to_tagged_plaintext()` adapter supplies a fixed-width byte array to programs that declare an array parameter.

### Proved public transfers

On the default development schedule, a legacy signer can pay a short address through `credits.aleo/transfer_public` or `transfer_public_as_signer` from block 120. The recipient is the first public input. The VM uses that input to select the matching proof keys. It derives the extra keys locally from the credits program and a fixed example of the wider input. The same circuit constrains both supported scheme tags. Legacy recipients keep the existing proof keys. The [ledger test](ledger/src/tests.rs) checks the proof, fees, balances and replay on a second VM. To spend from the new balance, sign a built-in transfer with the corresponding ML-DSA or P-521 key.

### Keep the original 63-character account

This path runs on fresh ledgers built with `dev-network`. Someone who has saved the original address can keep paying it. The balance stays at its original key in `credits.aleo/account`. The replacement key can also control a separate short address, so sending to that short address funds a different balance.

1. **Generate a key.** Use `MlDsa65SigningKey::generate` with a cryptographic RNG for a disposable test key. For a recoverable wallet, securely back up a new random 32-byte seed and use `from_seed`. Derive the replacement identity with `TAddress::from_ml_dsa_65_public_key`.
2. **Register during blocks 120–159.** Set the [built-in body](ledger/block/src/transaction/builtin/mod.rs) signer to `Legacy(owner)` and the action to `RegisterAlias { replacement }`. Set the fee using `minimum_base_fee`. Call `SignedBuiltin::register_alias` and wrap it with `Transaction::from_builtin`. The original key and ML-DSA-65 key both sign the request, including network, genesis, state root, expiry, salt and fees. The VM charges the original account and records a unique pair in `credits_t.aleo/aliases` and `alias_signers`. The pairing is public and permanent.
3. **Wait for block 160.** Registration immediately disables ordinary built-in spending and legacy public balance debits, including public fees, for that owner. Deposits continue. The [VM](synthesizer/src/vm/builtin.rs) closes registration at the start of block 160. It sorts the pairs by the original address bytes, builds a depth-32 Poseidon tree and writes the root once to `credits_t.aleo/alias_root[0u8]`. Each leaf binds the domain, network, genesis, original owner and replacement identity.
4. **Spend from block 161.** Obtain the frozen root and path with `VM::alias_witness(owner)`. Use the same legacy signer field with `TransferAlias { replacement, root, recipient, amount }`. Call `SignedBuiltin::transfer_alias` with the new signing key and path. The [Varuna circuit](synthesizer/snark/src/alias.rs) proves membership and binds the leaf to the payment intent. Validators derive the expected digest from the transaction, check the root and pair against ledger state, and verify the ML-DSA signature outside the circuit. The proof hides the path. The owner, replacement key, recipient and amount are public.

These heights are test settings. The original public balance is locked for ordinary payments between registration and block 161. There is no key rotation, replacement-key recovery or global cutoff for unregistered owners. An account alias grants no authority over staking positions, program upgrades or general executions.

### Protect and spend an existing private credits record

Registering an alias leaves existing records untouched. Ordinary spend proofs hide the owner, so the VM cannot find all of an account's private records from its address. The wallet needs to protect each unspent version 1 `credits.aleo/credits` record it wants the new key to control. The original commitment stays on the ledger throughout protection.

1. **Protect the record.** After registration confirms, fetch the original commitment's state path and call [`AliasRecord::protect`](ledger/block/src/transaction/builtin/record.rs) with that path, its matching state root, the plaintext record and both keys. The [protection circuit](synthesizer/snark/src/alias_record.rs) proves ownership and ledger inclusion and derives the same serial number and tag as a legacy spend. The replacement key signs `protect_record`. The VM stores a hash of the serial and a commitment to the private spending data in `credits_t.aleo/protected_records`. Once confirmed, the VM blocks ordinary spends and private fees using that serial. Inclusion alone does not establish that the record is unspent. Check its spend status before and after protection.
2. **Back up the opening.** Keep the returned `AliasRecord` private. Save its `recovery_serial()` securely with the wallet. To restore it without the original signing key, use `AliasRecord::restore` with the confirmed protection body, original view key, plaintext record and saved serial. The wallet checks the backup against the on-chain protection. If the original signing key is available, `AliasRecord::recover` can derive the opening again.
3. **Pay after the freeze.** Call `AliasRecord::transfer` with the saved opening, ML-DSA key, frozen alias witness, recipient's legacy address and amount. The transaction proves alias membership and proves that the encrypted payment and change conserve the input amount. The VM verifies the signature, removes the protection, records the original serial and tag as spent, and indexes both outputs. The original public account pays the fee. The recipient can use standard Aleo record functions.

The sender's identity, fees and link between protection and spending are public. The recipient and amounts stay encrypted. Each output, including change, is a standard Aleo record with legacy encryption and spending rules. Protecting another record requires the original signing key again. This path does not cover arbitrary program records or version 0 records. The prototype uses Aleo's existing proof system and does not establish post-quantum security for the whole chain.

### Native addresses in Leo

The companion patch targets Leo 4.5.0 at `593acddc4d8bfff132e40de5c27e0bf17c67b424`. Place the patched Leo checkout beside this checkout named `snarkvm-pq-address`. From the Leo checkout, run `cargo build --locked -p leo-lang --bin leo` and add its `target/debug` directory to the front of `PATH`. Run `leo new native_accounts`, replace `native_accounts/src/main.leo` with the following source and run `leo build --offline` inside that package.

```leo
program native_accounts.aleo {
    @noupgrade
    constructor() {}

    mapping saved: address => u64;

    fn same_account(public a: address, public b: address) -> bool {
        return a == b;
    }

    fn is_destination(public owner: address) -> bool {
        return owner == aleo1q95me3zykv46z2nnvhvzsdgve94cvga8x0e6kcsxfmvqrpzkf37sfttyfjq7mnkcy3ztyatl77288j5smh9l33c3k6jp62z9fuhdhcxrgeav7v;
    }

    view fn balance_of(owner: address) -> u64 {
        return saved.get_or_use(owner, 0u64);
    }
}
```

The [VM tests](synthesizer/src/vm/builtin.rs) check local authorization, equality, address literals and mapping reads. The two address families have different circuit layouts. The two public transfers and the private-to-public credits transfer have additional proof keys in this prototype. A user program can evaluate these inputs locally and use them in views. Proving such a program with a wider address argument requires a compatible deployment and key design. Curve operations, existing record ownership and the signer of a proved execution still use legacy keys. A balance lookup confers no spending authority.

## What the comparison exercises

- **Direct migration.** A development VM test transfers Maya's 40 credits from the legacy account into the short account using a long destination. The legacy account pays the network fee from a separate reserve. Maya spends from the short account with ML-DSA. Built-in validator and delegator tests check stake, eligibility, withdrawals and claims.
- **Alias migration.** The [development ledger test](ledger/src/tests.rs) registers two owners, rejects conflicting pairings, seals the tree, and spends from a 63-character account using the new key. A second ledger replays the blocks from bytes. The older in-memory `AliasRegistry` remains a separate wallet experiment. It shares the leaf encoding but uses insertion order and its own nonce rules.
- **Private record spending.** The [ledger test](ledger/src/tests.rs) protects a 10-credit record, rejects a prepared legacy spend, pays 4 credits and returns 6 in change. It checks competing payments, replay, both output commitments and a subsequent `credits.aleo/split` by the recipient.
- **Optional record conversion.** From development height 120, a legacy holder can prove `credits.aleo/transfer_private_to_public` with a short recipient at input 1. The amount and recipient become public. Change stays in a record owned by the legacy address. The [ledger test](ledger/src/tests.rs) creates a 10-credit record, checks that a local alias leaves it intact, spends it with the legacy key and checks both ledgers reject a second spend. The wallet registry has no authority over this proof. The separate exit-window model sets no consensus deadline.
- **Program upgrades.** From the same height, [VM::deploy_with_program_alias](synthesizer/src/vm/deploy.rs) supports an existing program whose constructor consists of `assert.eq program_owner <admin>;`. Supply the legacy administrator key and ML-DSA key on the first paired upgrade. Later upgrades use the stored public certificate and a fresh ML-DSA signature. A separate legacy account can pay the public fee. The program address, original admin identifier and constructor stay fixed. This permanent assignment applies to one program. It confers no rights over other programs, records or balances. There is no key rotation or recovery path in this experiment.
- **Deployment format.** The paired owner uses version 2 and binds the network, genesis, program, original admin and replacement signer. A version 4 deployment includes that signer in the deployment ID, which the ML-DSA key signs as part of the authorization. The VM compares the signer with the last accepted edition. Verification-key amendments retain the edition’s original authority. Ordinary deployments keep their existing wire formats.
- **Private delivery.** The Rust wallet seals each output with a fresh ML-KEM-768 encapsulation. Its 32-byte shared secret keys one AES-256-GCM invocation. The authenticated data binds the domain, payment context, count, index, complete long address and encapsulation. The Rust tests check two independently encrypted outputs, wrong keys, tampering, missing delivery, rotation and ML-DSA spend authorization. A separate Node.js test decrypts an output produced by Rust. Each sample output has a 1,088-byte encapsulation, 12-byte nonce, 73-byte encrypted owner and amount, and a 16-byte tag. These are experimental wallet choices. The envelope adds 32 bytes of payment context and a two-byte count. The application must authenticate the BLAKE2b-512 delivery ID independently and check the required recipients. An intact envelope alone cannot prove that a malicious sender encrypted the right data.

ML-KEM delivery remains a wallet experiment. Integrating it with the ledger still requires authenticated key discovery, proof rules for the new owner and ciphertext formats, a reviewed registry and a transition plan for deployed programs that depend on curve operations.

Run the comparison from the repository root. Only the cross-language test needs Node.js 24.7 or newer with ML-KEM support.

```sh
cargo test --locked -p snarkvm-console-account --test t_address --test alias --test private_payment --test validator --features snarkvm-console-network/dev-network
cargo test --locked -p snarkvm-console-account --lib private_output_authenticates
cargo test --locked -p snarkvm-console-account --test private_payment -- --ignored private_payment_interop
cargo test --locked -p snarkvm-circuit-program --features snarkvm-console/dev-network --lib -- test_account_address_constraints test_native_address_constraints
cargo test --locked -p snarkvm-ledger-block --test builtin_transfer --features snarkvm-console/dev-network
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-synthesizer --features dev-network --lib -- vm::builtin::tests::
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-ledger --features dev-network --lib -- test_builtin_public_transfers_on_local_ledger test_frozen_account_alias_ledger test_alias_private_record_spend
RUST_MIN_STACK=67108864 cargo test --locked -p snarkvm-synthesizer-snark --features snarkvm-console/dev-network,snarkvm-console/filesystem --lib -- alias_circuit_matches_native_membership test_private_alias_conservation_and_ownership
```

## Signing schemes

| Account scheme | Tag | Public-key encoding | Constructor |
| --- | --- | --- | --- |
| ML-DSA-65 | `0x01` | 1,952-byte FIPS 204 public key | `TAddress::from_ml_dsa_65_public_key` |
| ECDSA P-521 | `0x02` | 67-byte compressed SEC1 point | `TAddress::from_p521_public_key` |

For P-521 account authorization, pass the canonical unsigned body to `sign_p521_builtin_call` or `TAddress::verify_p521_builtin_call`. Both hash the ASCII prefix `aleo/builtin/v1` followed by the body with SHA-512. The signer returns 132 bytes, with `r` and low-`s` as 66-byte big-endian integers. The verifier checks the supplied public key against the claimed account and rejects high-`s` signatures. P-521 is a classical account scheme.

The fixture contains the public key from ML-DSA-65 group 2, case 26. Its expected address is `aleo1q95me3zykv46z2nnvhvzsdgve94cvga8x0e6kcsxfmvqrpzkf37sfttyfjq7mnkcy3ztyatl77288j5smh9l33c3k6jp62z9fuhdhcxrgeav7v`. [NIST ACVP fixture](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/expectedResults.json)

The P-521 fixture uses the SEC 2 generator as its public key. Its expected address is `aleo1qf00cwmhv4un4ans295zus4q28v67galvpljt7tg3j8trswz94n5j6ywuggjaw3nu7hhuztwk7qetaz3ldsygqy3ag8j2vcttl05mect554c87`. The test checks an independently generated RFC 6979 signature over the account-call transcript.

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

A legacy account signs `transfer_in` with its Aleo key and pays the fee from its public balance. A transparent account signs `transfer` or `transfer_out` with ML-DSA-65 or P-521 and pays from its entry in the shared mapping. ML-DSA-65 uses the pure FIPS 204 signing interface with the context `aleo/builtin/v1` and the canonical unsigned body as its message.

The `dev-network` build enables tagged account keys and initializes eleven `credits_t.aleo` mappings at height 120. The development base-fee minimum is 1,000 microcredits plus the storage charge for the full signed transaction. The payer authorizes the amount, base fee, priority fee, network, genesis, state root, expiry and salt together. The transaction ID commits to this intent. A confirmed action failure keeps only the fee debit. Both confirmed outcomes keep the same intent ID. A failed admission can be resubmitted. If the ledger records an ID as aborted, the node's existing duplicate rules require a fresh salt and signature for another attempt.

The [100-credit transfer fixture](ledger/block/tests/fixtures/builtin_transfer_in_v1.json) fixes the binary intent and transaction ID. The four-validator results from the SHA-256 prototype and the original companion snarkOS scripts cover earlier formats. This branch requires an updated companion wallet for a live network rehearsal.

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
